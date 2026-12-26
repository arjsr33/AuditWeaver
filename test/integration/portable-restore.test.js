'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {randomBytes, randomUUID} = require('node:crypto');
const {tables} = require('../../src/portable/shape');
const {fixture, engines} = require('./portable-fixtures');

const definitions = tables();
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || engines;
const enabled = process.env.AUDIT_INTEGRATION === '1';

function descriptor(tenantId) {
  return {transactionId:randomUUID(), tenantId, actor:{type:'user',id:randomUUID()}, correlationId:randomUUID(),
    intent:{deliveryId:randomUUID(),occurredAt:new Date().toISOString(),kind:'update',result:'success'}};
}

// Test-only logical restore from an isolated, quiescent source into a fresh
// fixture. Run as the test owner, not as any application principal. Neither
// production backup tools nor point-in-time recovery are exercised here.
async function copySql(engine, source, target) {
  const ms = engine==='mssql';
  const quote = name=>{
    assert.match(name,/^[a-z_][a-z0-9_]*$/u);
    return ms ? '['+name+']' : '\x60'+name+'\x60';
  };
  const prefix = quote(source.databaseName)+(ms?'.[dbo].':'.');
  await target.host(async client=>{
    for (const [entity,{name,columns}] of Object.entries(definitions)) {
      // Exclude the generated primary_tx helper column on MySQL/MariaDB.
      const list=Object.keys(columns).map(quote).join(',');
      const table=(ms?'[dbo].':'')+quote(name);
      let statement='INSERT INTO '+table+' ('+list+') SELECT '+list+' FROM '+prefix+quote(name)+';';
      if (ms && entity==='outbox') {
        const identity='SET IDENTITY_INSERT '+table;
        statement=identity+' ON; '+statement+' '+identity+' OFF;';
      }
      if (ms) await client.request().batch(statement);
      else await client.query(statement);
    }
  });
}

async function copyMongo(source,target) {
  // Both databases live on the same disposable replica. Use a single client
  // and session so that source and destination share the transaction.
  const db=name=>target.options.client.db(name);
  const from=name=>db(source.databaseName).collection(name);
  const to=name=>db(target.databaseName).collection(name);
  await target.host(async session=>{
    for (const {name} of Object.values(definitions)) {
      const rows=await from(name).find({},{session}).limit(8).toArray();
      assert.ok(rows.length>0 && rows.length<8);
      const result=await to(name).insertMany(rows,{session});
      assert.equal(result.insertedCount,rows.length);
    }
    for(const entity of ['outbox','stream','policy','lifecycle']) {
      const name=definitions[entity].name+'_locks';
      const row=await from(name).findOne({_id:'mutex'},{session});
      assert.ok(Number.isSafeInteger(row.revision));
      const result=await to(name).replaceOne({_id:'mutex'},row,{session});
      assert.equal(result.matchedCount,1);
      assert.deepEqual(await to(name).findOne({_id:'mutex'},{session}),row);
    }
  });
}

async function exercise(engine, source, target) {
  const {api,engineName}=source;
  const key=randomBytes(32), streamId=randomUUID(), tenantId=randomUUID(), permit=Symbol();
  const history=({options})=>api['create'+engineName+'PolicyHistory']({...options,
    authorize:(_,token)=>token===permit?'reviewer':false});
  const lifecycle=({options})=>api['create'+engineName+'Lifecycle']({...options,
    authorize:(scope,token)=>token===permit && scope.tenantId===tenantId,verify:event=>api.verifyEvent(event,key)});
  const activate=await history(source).activate({expectedRevision:0,revisionId:randomUUID(),reasonCode:'review',
    policy:{id:'restored',version:'1',rules:[{id:'updates',priority:10,
      match:{eventType:['audit.outbox.update']},capture:'required'}]}},permit);
  const capture=f=>api['createPolicyBound'+engineName+'Outbox']({...f.options,
    policyHistory:history(f),policyCredentials:permit,policyRevision:activate});
  const worker=f=>api['create'+engineName+'OutboxWorker']({...f.options,integrityKey:key,streamId,keyId:'v1',
    serviceName:'restore',retentionDays:30,retentionPolicyVersion:'v1',
    policyResolver:api['create'+engineName+'OutboxPolicyResolver']({policyHistory:history(f),policyCredentials:permit})});
  const reference=f=>api['capture'+engineName+'ContinuityReference']({...f.options,keys:key,batchSize:1});
  const compare=api['compare'+engineName+'ContinuityReferences'];
  const delivered=descriptor(tenantId), pending=descriptor(tenantId);
  const original=capture(source);
  await original.transaction(delivered,()=>undefined);
  const initial=worker(source);
  try { assert.equal((await initial.runOnce()).succeeded,1); }
  finally { await initial.close(); }
  const hold={tenantId,holdId:'archive',reasonCode:'review',policyVersion:'retention-1'};
  await lifecycle(source).placeHold(hold,permit);
  await original.transaction(pending,()=>undefined);
  const before=await reference(source);
  assert.equal(before.valid,true);
  assert.equal(before.checked,1);
  for (const name of Object.keys(definitions)) assert.ok(before.tables[name].count>0,name);
  if (engine==='mongodb') await copyMongo(source,target);
  else await copySql(engine,source,target);
  const after=await reference(target);
  assert.deepEqual(compare(before,after),{match:true,changed:[]});

  // A missing queue entry is invisible to event-only verification. Detect it
  // through the reference, repair under the test owner, then resume.
  const where={delivery_id:pending.intent.deliveryId};
  const row=await target.store.transaction(async tx=>{
    const [pending]=await tx.find('queue',where);
    assert.equal(await tx.remove('queue',where),1);
    return pending;
  });
  assert.deepEqual(compare(before,await reference(target)),{match:false,changed:['queue']});
  await target.store.transaction(tx=>tx.insert('queue',row));
  assert.deepEqual(compare(before,await reference(target)),{match:true,changed:[]});
  assert.equal((await history(target).latestRevision(permit)),1);
  await lifecycle(target).releaseHold({...hold,reasonCode:'review_complete'},permit);
  const recovered=capture(target);
  assert.equal((await recovered.transaction(delivered,()=>assert.fail('replayed work'))).status,'already_committed');
  assert.equal((await recovered.reconcile(pending)).status,'committed');
  const fresh=descriptor(tenantId);
  await recovered.transaction(fresh,()=>undefined);
  const orders=await target.store.transaction(tx=>tx.find('queue',{},{order:['capture_order']}));
  assert.equal(orders.length,2);
  assert.equal(orders[0].delivery_id,pending.intent.deliveryId);
  assert.ok(orders[1].capture_order>orders[0].capture_order);
  const resumed=worker(target);
  try {
    const result=await resumed.runOnce();
    assert.equal(result.succeeded,2);
    assert.equal((await resumed.backlog()).pending,0);
    for(const entry of [delivered,pending,fresh]) {
      assert.equal((await resumed.reconcile(entry.intent.deliveryId)).status,'succeeded');
    }
  } finally {await resumed.close();}
  const final=await reference(target);
  assert.equal(final.valid,true);
  assert.equal(final.checked,3);
  assert.equal(final.streams,1);
  assert.deepEqual(compare(before,await reference(source)),{match:true,changed:[]});
}

for(const engine of engines) {
  test(engine+': logical copy to fresh schema, compare restored evidence, resume capture and signing',
    {skip:!enabled||!selected.includes(engine),timeout:120000},
    ()=>fixture(engine,source=>fixture(engine,target=>exercise(engine,source,target))));
}
