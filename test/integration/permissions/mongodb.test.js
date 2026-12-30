'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {randomBytes, randomUUID} = require('node:crypto');
const {createStore} = require('../../../src/portable/store');
const {createWorker} = require('../../../src/portable/worker');
const {createOutbox} = require('../../../src/portable/outbox');
const {MongoDbAuditTransport} = require('../../../src/transports/mongodb');
const {createAuditLogger} = require('../../../src/logger');
const {verifyEvent} = require('../../../src/integrity');
const {checkMongoDbReadiness} = require('auditweaver');
const {checkSchema} = require('../installed-readiness.cjs');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || ['mongodb'];
const enabled = process.env.AUDIT_INTEGRATION === '1' && process.env.AUDIT_PERMISSIONS === '1' && selected.includes('mongodb');
const denied = error => error.code === 13;
const source = 'audit_outbox', queue = 'audit_outbox_queue', audit = 'audit_events';
const stream = 'outbox_streams', progress = 'outbox_progress';
const policy = 'audit_policy_history', lifecycle = 'audit_lifecycle';
const read = ['find','listIndexes'], append = ['insert','listIndexes'], lookupAppend = [...read,'insert'];
const lock = ['find','update'];
const grants = {
  writer: {[audit]:append},
  auditor: {[audit]:read},
  producer: {[source]:lookupAppend,[queue]:append,[source+'_locks']:lock,business:['find','insert','update','remove']},
  delivery: {[source]:read,[queue]:[...lookupAppend,'update','remove'],[audit]:lookupAppend,
    [progress]:[...lookupAppend,'update'],[stream]:[...lookupAppend,'update'],[stream+'_locks']:lock},
  policy_admin: {[policy]:lookupAppend,[policy+'_locks']:lock},
  lifecycle: {[lifecycle]:lookupAppend,[lifecycle+'_locks']:lock,[audit]:['find','remove'],
    [source]:['find','remove'],[source+'_locks']:lock,[queue]:['find'],[progress]:['find','remove'],[stream]:['find']}
};

const request = () => ({transactionId:randomUUID(),tenantId:randomUUID(),actor:{type:'user',id:randomUUID()},
  correlationId:randomUUID(),intent:{deliveryId:randomUUID(),occurredAt:'2026-12-09T12:34:56.789Z',kind:'update',result:'success'}});

test('MongoDB: authenticated replica set with six scoped roles', {skip:!enabled,timeout:120000}, async t=>{
  const {MongoClient}=require('mongodb');
  const port=Number(process.env.AUDIT_MONGODB_PERMISSIONS_PORT);
  assert.ok(Number.isInteger(port)&&port>0);
  const databaseName='priv_'+randomBytes(8).toString('hex');
  const clients={};
  const connect=async (username,password,authSource)=>{
    const client=new MongoClient('mongodb://127.0.0.1:'+port+'/?directConnection=true',{
      auth:{username,password},authSource,authMechanism:'SCRAM-SHA-256',serverSelectionTimeoutMS:8000});
    clients[username]=client;
    return client.connect();
  };
  const options=role=>({client:clients[role],databaseName,statementTimeoutMs:8000,lockTimeoutMs:5000});
  const store=role=>createStore('mongodb',options(role));
  const get=(role,collection)=>clients[role].db(databaseName).collection(collection);
  const transport=role=>new MongoDbAuditTransport({collection:get(role,audit),statementTimeoutMs:5000});
  const integrityKey=randomBytes(32);
  const admin=await connect('root',process.env.AUDIT_TEST_DB_PASSWORD,'admin');
  const db=admin.db(databaseName);
  try {
    const owner=store('root');
    for(const part of ['outbox','worker','policy','lifecycle']) {
      await owner.initialize(part);
      await owner.initialize(part);
    }
    await db.createCollection('business');
    for(const [role,permissions] of Object.entries(grants)) {
      const password=randomBytes(24).toString('hex');
      const privileges=Object.entries(permissions).map(([collection,actions])=>({resource:{db:databaseName,collection},actions}));
      try {
        await db.command({createRole:role,privileges,roles:[]});
        await db.command({createUser:role,pwd:password,mechanisms:['SCRAM-SHA-256'],roles:[{role,db:databaseName}]});
        await connect(role,password,databaseName);
      } catch { throw new Error('Isolated MongoDB role provisioning failed'); }
    }

    await t.test('readiness requires privileges, identity indexes and the correct role-specific mutex',async()=>{
      const expected={writer:[false,true,false,false],auditor:[true,false,false,false],
        producer:[false,false,true,false],delivery:[true,true,false,true],
        policy_admin:[false,false,false,false],lifecycle:[false,false,false,false]};
      for(const [role,flags] of Object.entries(expected)){
        const health=await store(role).readiness();
        assert.equal(health.reachable,true);
        assert.deepEqual([health.readReady,health.writeReady,health.captureReady,health.workerReady],flags,role);
        assert.equal(JSON.stringify(health).includes(databaseName),false);
      }
      await get('root',queue).dropIndex('capture_order_1');
      assert.equal((await store('producer').readiness()).captureReady,false);
      assert.equal((await store('delivery').readiness()).workerReady,false);
      await owner.initialize('outbox');
      assert.equal((await store('producer').readiness()).captureReady,true);
    });

    await t.test('strict writer checks require listCollections while legacy readiness needs only listIndexes',async()=>{
      // Compare with a separate metadata principal. Keep all runtime grants unchanged.
      const password=randomBytes(24).toString('hex');
      try {
        await db.command({createRole:'catalog',privileges:[
          {resource:{db:databaseName,collection:''},actions:['listCollections']}],roles:[]});
        await db.command({createUser:'schema_probe',pwd:password,mechanisms:['SCRAM-SHA-256'],
          roles:[{role:'writer',db:databaseName},{role:'catalog',db:databaseName}]});
        await connect('schema_probe',password,databaseName);
      } catch { throw new Error('Isolated MongoDB catalog probe provisioning failed'); }
      await assert.rejects(clients.writer.db(databaseName).listCollections({name:audit},{nameOnly:false}).toArray(),denied);
      for(const role of ['writer','schema_probe']){
        const visible=role==='schema_probe';
        const normal=await transport(role).health();
        assert.equal(normal.ready,true);
        assert.equal(normal.writeReady,true);
        assert.equal(Object.hasOwn(normal,'schemaChecked'),false);
        const strict=await new MongoDbAuditTransport({collection:get(role,audit),strictSchema:true}).health();
        assert.equal(strict.ready,visible);
        assert.equal(strict.writable,true);
        for(const health of [strict,await checkMongoDbReadiness({...options(role),strictSchema:true})]){
          assert.equal(health.schemaChecked,visible);
          assert.deepEqual(health.incompatibleColumns,[]);
          assert.equal(health.readReady,false);
          assert.equal(health.writeReady,visible);
        }
        const projected=checkSchema(strict);
        assert.equal(projected.schemaChecked,visible);
        assert.equal(projected.incompatibleColumnCount,0);
      }
      assert.equal(await get('root',audit).countDocuments(),0);
    });

    await t.test('writer and auditor use different grants, bounded retention rechecks hold eligibility',async()=>{
      const writer=transport('writer'),auditor=transport('auditor');
      const logger=createAuditLogger({transport:writer,integrityKey,serviceName:'qualified',
        now:()=>new Date('2026-12-09T12:00:00.123Z')});
      try {
        for(const legalHold of [false,false,true]) await logger.log({eventType:'system.checked',
          retention:{retainUntil:'2026-12-10T12:00:00.123Z',legalHold}});
      } finally { await logger.close(); }
      const rows=await auditor.query();
      assert.equal(rows.length,3);
      assert.ok(rows.every(event=>verifyEvent(event,integrityKey)));
      await assert.rejects(writer.query(),denied);
      await assert.rejects(auditor.append(rows[0]),denied);
      const purge=transport('lifecycle');
      for(const bound of [{limit:1},{batchSize:1}]) {
        assert.deepEqual(await purge.purgeExpired(new Date('2026-12-12'),bound),{deletedCount:1});
      }
      assert.deepEqual(await purge.purgeExpired(new Date('2026-12-12')),{deletedCount:0});
      assert.equal((await auditor.query()).length,1);
    });

    await t.test('source, policy and lifecycle are append only for their assigned principals',async()=>{
      for(const [role,name] of [['producer',source],['policy_admin',policy],['lifecycle',lifecycle],['delivery',source]]){
        const c=get(role,name);
        await assert.rejects(c.updateOne({_id:'absent'},{$set:{marker:1}}),denied);
        await assert.rejects(c.deleteOne({_id:'absent'}),denied);
        await assert.rejects(c.drop(),denied);
      }
      await assert.rejects(get('producer',queue).findOne({}),denied);
      await assert.rejects(get('delivery',source).insertOne({_id:'denied'}),denied);
      await assert.rejects(get('producer',audit).findOne({}),denied);
      await assert.rejects(get('writer',policy).findOne({}),denied);
      await assert.rejects(get('auditor',progress).findOne({}),denied);
    });

    await t.test('producer business DML, source and queue commit atomically, including external rollback',async()=>{
      const capture=createOutbox('mongodb',{...options('producer'),maxStoredEvents:30,maxStoredBytes:1000000});
      const descriptor=request(), marker='synthetic-business-only';
      const document={_id:descriptor.transactionId,marker};
      const insert={collection:'business',operation:'insertOne',document};
      const filter={_id:document._id};
      const receipt=await capture.transaction(descriptor,async handle=>{
        assert.equal((await handle.query(insert)).rowCount,1);
        assert.equal((await handle.query({collection:'business',operation:'updateOne',filter,update:{state:'ok'}})).rowCount,1);
        assert.equal((await handle.query({collection:'business',operation:'findOne',filter})).rows[0].state,'ok');
      });
      assert.equal(receipt.status,'committed');
      assert.equal((await capture.transaction(descriptor,()=>assert.fail())).status,'already_committed');
      assert.equal((await capture.reconcile(descriptor)).status,'committed');
      assert.equal((await get('root',source).findOne({})).intent_json.includes(marker),false);
      await assert.rejects(capture.transaction(request(),async handle=>{
        await handle.query({collection:'business',operation:'deleteOne',filter});
        throw new Error('force rollback');
      }));
      assert.ok(await get('root','business').findOne(filter));
      const extra=request();
      const session=clients.producer.startSession();
      try {
        await assert.rejects(capture.captureInTransaction(session,extra));
        session.startTransaction({readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});
        assert.equal((await capture.captureInTransaction(session,extra)).status,'provisional');
        await session.abortTransaction();
        session.startTransaction({readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});
        await assert.rejects(capture.captureInTransaction(session,descriptor));
        assert.equal(session.inTransaction(),false);
      } finally { await session.endSession(); }
      assert.equal((await capture.reconcile(extra)).status,'not_observed');
      assert.equal(await get('root',source).countDocuments(),1);
      assert.equal(await get('root',queue).countDocuments(),1);
    });

    await t.test('delivery grants cover repair, concurrent workers and verified receipts without owner access',async()=>{
      const capture=createOutbox('mongodb',options('producer'));
      const descriptors=Array.from({length:9},request);
      for(const descriptor of descriptors) await capture.transaction(descriptor,()=>undefined);
      const streamId=randomUUID();
      const config={...options('delivery'),streamId,serviceName:'qualified',keyId:'test',
        retentionDays:30,retentionPolicyVersion:'1',integrityKey,groupSize:3,
        authorizeRecovery:(action,credentials)=>credentials==='operator'};
      const workers=[createWorker('mongodb',config),createWorker('mongodb',config)];
      const [worker]=workers;
      try {
        assert.equal((await worker.health()).ready,true);
        const deliveryId=descriptors[0].intent.deliveryId;
        await get('root',queue).deleteOne({_id:deliveryId});
        await assert.rejects(worker.repairQueue('no'),{code:'AUDIT_WORKER_FORBIDDEN'});
        assert.equal((await worker.repairQueue('operator',{dryRun:true})).missing,1);
        assert.equal((await worker.repairQueue('operator')).repaired,1);
        assert.equal((await worker.backlog()).pending,10);
        const results=await Promise.all(workers.map(w=>w.runOnce()));
        assert.equal(results.reduce((sum,r)=>sum+r.succeeded,0),10);
        assert.equal((await worker.reconcile(deliveryId)).status,'succeeded');
        assert.equal((await worker.metrics()).succeeded,10);
        const rows=await transport('auditor').query({streamId});
        assert.equal(rows.length,10);
        assert.ok(rows.every((row,i)=>verifyEvent(row,integrityKey)&&row.integrity.sequence===i+1));
        assert.equal((await worker.backlog()).pending,0);
      } finally { await Promise.all(workers.map(w=>w.close())); }
    });

    await t.test('separate producer instances enforce the last quota slot before business callbacks',async()=>{
      const captures=Array.from({length:2},()=>createOutbox('mongodb',{...options('producer'),maxStoredEvents:11}));
      let calls=0;
      const attempts=await Promise.allSettled(Array.from({length:6},(_,i)=>
        captures[i%2].transaction(request(),()=>{calls++;})));
      assert.equal(attempts.filter(a=>a.status==='fulfilled').length,1);
      for(const result of attempts) if(result.status==='rejected') assert.equal(result.reason.code,'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED');
      assert.equal(calls,1);
      assert.equal(await get('root',source).countDocuments(),11);
      assert.equal(await get('root',queue).countDocuments(),1);
    });

    await t.test('policy and lifecycle append with lock-document fencing and roll back atomically',async()=>{
      const rows=[
        ['policy_admin','policy',policy,{revision:1,revision_id:randomUUID(),actor_ref:'operator',
          reason_code:'review',content_hash:'a'.repeat(64),policy_json:'{}',recorded_at:new Date()}],
        ['lifecycle','lifecycle',lifecycle,{entry_id:'a'.repeat(64),target_table:audit,scope_kind:'single_tenant',
          kind:'run_started',evidence_json:'{}',recorded_at:new Date()}]];
      for(const [role,entity,name,row] of rows){
        const scoped=store(role);
        await scoped.transaction(async tx=>{
          await tx.lock(entity);
          await tx.insert(entity,row);
          assert.equal((await tx.find(entity)).length,1);
          await assert.rejects(scoped.transaction(t=>t.lock(entity)),{code:'AUDIT_STORE_BUSY'});
        },{rollback:true});
        assert.equal(await get('root',name).countDocuments(),0);
      }
    });
  } finally {
    try { await db.dropDatabase(); }
    finally { await Promise.all(Object.values(clients).map(c=>c.close())); }
  }
});
