'use strict';
const assert = require('node:assert/strict');
const {randomUUID:id, randomBytes} = require('node:crypto');

function definitions(api, singleTenant=false) {
  const base={eventType:'entry.created',action:'create',kind:'create',classification:'general',
    severity:'medium',results:['success'],jurisdictions:[],purposeCode:'service',resourceType:'entry'};
  const policy={startsAt:'occurredAt',policyVersion:'r1'};
  return api.createOutboxEventRegistry([
    {...base,version:'days',retention:{...policy,days:2}},
    {...base,version:'month',retention:{...policy,months:1}}
  ],{singleTenant});
}
function request(occurredAt,definitionVersion='days',singleTenant=false) {
  return {transactionId:id(),correlationId:id(),...(singleTenant?{}:{tenantId:id()}),actor:{type:'service',id:id()},
    intent:{eventType:'entry.created',definitionVersion,kind:'create',deliveryId:id(),occurredAt}};
}
const invalid=[
  ['9999-12-31T23:59:59.000Z','days'],['9999-12-30T00:00:00.000Z','days'],
  ['9999-12-29T23:00:00.000-01:00','days'],['9999-12-01T00:00:00.000Z','month']
];
const valid=[
  ['2028-01-31T09:27:00Z','month','2028-02-29T09:27:00.000Z'],
  ['2026-01-31T09:27:00Z','month','2026-02-28T09:27:00.000Z'],
  ['9999-11-30T23:59:59.999Z','month','9999-12-30T23:59:59.999Z'],
  ['9999-12-30T00:59:59.999+01:00','days','9999-12-31T23:59:59.999Z']
];

// Exercise every public path before asserting, so a differing error on the
// ordinary path cannot hide execution of a deferred business callback.
async function rejectOverflow(box,work,singleTenant=false) {
  const failures=[];
  for(const [at,version] of invalid) {
    const after=request(at,version,singleTenant);
    const full={...after,intent:{...after.intent,resourceId:id(),result:'success'}};
    for (const [method,args] of [['transaction',[full,work]],['transactionAfter',[after,work]],
      ['reconcile',[full]],['reconcileAfter',[after]]]) {
      try {await box[method](...args); failures.push([method,'resolved']);}
      catch(e) {
        if (!(e instanceof TypeError && e.message==='Invalid or unapproved transactional retention end' &&
          e.receipts===undefined)) failures.push([method,e.code || e.name]);
      }
    }
  }
  return failures;
}

async function boundaries(api,name,options) {
  const eventRegistry=definitions(api);
  const box=api['create'+name+'Outbox']({...options,eventRegistry});
  const pg=name==='Postgres', ms=name==='MsSql', mongo=name==='MongoDb';
  const sql=async statement=>{
    if (pg) return (await options.pool.query(statement)).rows;
    if (ms) return (await options.pool.request().query(statement)).recordset;
    const result=await options.pool.query(statement);
    return name==='MySql'?result[0]:result;
  };
  const prefix=pg?options.schemaName+'.':'';
  const db=mongo && options.client.db(options.databaseName);
  const count=async table=>mongo?db.collection(table).countDocuments():
    Number((await sql('SELECT COUNT(*) AS n FROM '+prefix+table))[0].n);
  if(mongo) await db.createCollection('entries');
  else await sql('CREATE TABLE '+prefix+'entries (id VARCHAR(36) PRIMARY KEY)'+(ms||pg?'':' ENGINE=InnoDB'));
  let calls=0;
  const write=async h=>{
    calls++;
    const resourceId=id();
    if(mongo) await h.query({collection:'entries',operation:'insertOne',document:{_id:resourceId}});
    else await h.query('INSERT INTO '+prefix+'entries (id) VALUES ('+(ms?'@p0':pg?'$1':'?')+')',[resourceId]);
    return {value:resourceId,outcome:{result:'success',resourceId}};
  };
  const failures=await rejectOverflow(box,write);
  const totals=async()=>Promise.all(['entries','audit_outbox','audit_outbox_queue','outbox_progress',
    'outbox_streams','audit_events'].map(count));
  assert.deepEqual({calls,failures,rows:await totals()},{calls:0,failures:[],rows:[0,0,0,0,0,0]});
  const [at,version]=valid[0];
  await assert.rejects(box.transactionAfter(request(at,version),async h=>{await write(h);throw new Error();}),
    {code:'AUDIT_OUTBOX_WORK_FAILED'});
  assert.deepEqual(await totals(),[0,0,0,0,0,0]);
  calls=0;
  const expected=new Map();
  for(const [time,revision,deadline] of valid) {
    const descriptor=request(time,revision);
    const results=await Promise.all([box.transactionAfter(descriptor,write),box.transactionAfter(descriptor,write)]);
    assert.deepEqual(results.map(r=>r.status).sort(),['already_committed','committed']);
    const saved=await box.reconcileAfter(descriptor);
    assert.equal(saved.status,'committed');
    for(const r of results) assert.deepEqual(r.receipts,saved.receipts);
    expected.set(descriptor.intent.deliveryId,{deadline,id:results.find(r=>r.status==='committed').value});
  }
  assert.equal(calls,valid.length);
  assert.deepEqual(await totals(),[4,4,4,0,0,0]);
  const key=randomBytes(32);
  const worker=api['create'+name+'OutboxWorker']({...options,integrityKey:key,keyId:'k',serviceName:'test',
    streamId:id(),retentionMode:'registry-only',eventRegistry});
  try {
    const batch=await worker.runOnce();
    assert.equal(batch.succeeded,valid.length);
    const rows=mongo?await db.collection('audit_events').find({}).limit(5).toArray():
      await sql('SELECT event_json FROM '+prefix+'audit_events');
    assert.equal(rows.length,valid.length);
    for(const row of rows) {
      const e=JSON.parse(row.event_json);
      assert.equal(api.verifyEvent(e,key),true);
      const wanted=expected.get(e.eventId);
      assert.equal(e.resource.id,wanted.id);
      assert.equal(e.retention.retainUntil,wanted.deadline);
      expected.delete(e.eventId);
    }
    assert.equal(expected.size,0);
    const verified=await api['verify'+name+'Snapshot']({...options,keys:key,batchSize:1});
    assert.equal(verified.valid,true);
    assert.equal(verified.checked,valid.length);
  } finally {await worker.close();}
}

module.exports={definitions,request,valid,rejectOverflow,boundaries};
