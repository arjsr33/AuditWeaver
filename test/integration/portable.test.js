'use strict';

const {test}=require('node:test');
const assert=require('node:assert/strict');
const {randomUUID:id,randomBytes}=require('node:crypto');
const {engines,fixture}=require('./portable-fixtures');
const api=require('auditweaver');

const selected=process.env.AUDIT_INTEGRATION_DATABASES?.split(',')??engines;
const eventRegistry=api.createOutboxEventRegistry([{version:'v1',action:'create',kind:'create',results:['success'],
  classification:'general',severity:'medium',purposeCode:'operations',jurisdictions:['gdpr','ccpa','dpdpa'],
  retention:{days:1,policyVersion:'r1'},eventType:'record.created',resourceType:'record',subjectType:'person'}]);
const request=(tenantId=id())=>({transactionId:id(),tenantId,actor:{type:'user',id:id()},correlationId:id(),
  intent:{eventType:'record.created',definitionVersion:'v1',kind:'create',result:'success',deliveryId:id(),
    occurredAt:'2025-01-01T00:00:00Z',resourceId:id(),subjectId:id(),requestId:id()}});
const old=()=>new Date('2025-01-01T00:00:00Z');
const noop=()=>{};
const credential=Symbol('maintenance');
const labels={reasonCode:'scheduled',policyVersion:'v1'};
const run=(limit=5)=>({...labels,runId:id(),cutoff:new Date(),limit});

async function exercise(engine,t,{options,engineName,store,host}) {
  const call=(suffix,extra={})=>api['create'+engineName+suffix]({...options,...extra});
  const inspect=(entity,where={})=>store.transaction(tx=>tx.find(entity,where),{readOnly:true});
  const keys={a:randomBytes(32),b:randomBytes(32)};
  const signing={integrityKey:keys.a,keyId:'a',serviceName:'example',eventRegistry};
  const workerOptions={...signing,streamId:id(),retentionDays:1,retentionPolicyVersion:'v1'};
  const snapshot=(extra={})=>api['verify'+engineName+'Snapshot']({...options,batchSize:1,keys,...extra});
  const outbox=call('Outbox',{eventRegistry});
  const lifecycle=call('Lifecycle',{protectOutbox:{},maxEventBytes:262144,
    authorize:(_,c)=>c===credential,verify:e=>api.verifyEvent(e,keys)});

  await t.test('role readiness, atomic business rollback, deferred capture, restricted replay and quotas',async()=>{
    const status=await api['check'+engineName+'Readiness'](options);
    assert.equal(status.ready,true,JSON.stringify(status));
    const mongo=engine==='mongodb',ms=engine==='mssql';
    if(mongo)await options.client.db(options.databaseName).createCollection('business');
    else {
      const ddl='CREATE TABLE business (id VARCHAR(36) PRIMARY KEY)';
      if(ms)await options.pool.request().batch(ddl);
      else await options.pool.query(ddl+' ENGINE=InnoDB');
    }
    const value=id();
    const write=h=>mongo?h.query({collection:'business',operation:'insertOne',document:{_id:value}}):
      h.query('INSERT INTO business (id) VALUES ('+(ms?'@p0':'?')+')',[value]);
    const raw=request();
    await assert.rejects(outbox.transaction(raw,async h=>{await write(h);throw new Error('synthetic-private-message');}),
      e=>e.code==='AUDIT_OUTBOX_WORK_FAILED'&&!e.message.includes('synthetic'));
    assert.equal((await outbox.reconcile(raw)).status,'not_observed');
    assert.equal((await inspect('queue')).length,0);
    const deferred=request();
    delete deferred.intent.resourceId;delete deferred.intent.result;
    // Drop the acknowledgement after a real native commit. Preserve the
    // caller's descriptor, then reconcile with the normal public factory.
    const uncertain=require('../../src/portable/outbox').createOutbox(engine,{...options,eventRegistry},false,()=>({
      async transaction(work,settings) {
        await store.transaction(work,settings);
        throw Object.assign(new Error('synthetic-private-message'),{status:'unknown'});
      }
    }));
    await assert.rejects(uncertain.transactionAfter(deferred,async h=>{
      await write(h);
      return {value,outcome:{result:'success',resourceId:value}};
    }),{status:'unknown',code:'AUDIT_OUTBOX_COMMIT_UNKNOWN'});
    assert.equal((await outbox.reconcileAfter(deferred)).status,'committed');
    assert.equal((await outbox.transactionAfter(deferred,()=>assert.fail())).status,'already_committed');
    const limited=call('Outbox',{eventRegistry,maxStoredEvents:2,maxStoredBytes:4096});
    await limited.transaction(raw,noop);
    assert.equal((await limited.transaction(raw,()=>assert.fail())).status,'already_committed');
    await assert.rejects(limited.transaction({...raw,intent:{...raw.intent,resourceId:id()}},noop),{code:'AUDIT_OUTBOX_IDENTITY_MISMATCH'});
    let ran=false;
    await assert.rejects(limited.transaction(request(),()=>{ran=true;}),{code:'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED'});
    assert.equal(ran,false);
    await assert.rejects(outbox.transaction({...raw,intent:{...raw.intent,metadata:{}}},noop));
    const external=request();
    const capture=c=>outbox.captureInTransaction(c,external,[request().intent]);
    assert.equal((await host(capture,false)).status,'provisional');
    assert.equal((await outbox.reconcile(external)).status,'not_observed');
    assert.equal((await host(capture)).receipts.length,2);
    assert.equal((await outbox.reconcile(external)).receipts.length,2);
    assert.equal((await inspect('queue')).length,4);
  });

  await t.test('pinned policy replay, exclusion, delivery, whole-transaction compaction and protected head',async()=>{
    const policyHistory=call('PolicyHistory',{authorize:(_,c)=>c===credential?'reviewer':false});
    const policyCredentials=credential;
    const activate=(n,capture)=>policyHistory.activate({revisionId:id(),expectedRevision:n-1,reasonCode:'approved',
      policy:{id:'rules',version:String(n),rules:[{id:'write',priority:10,match:{eventType:['record.created']},capture}]}},credential);
    const bind=policyRevision=>api['createPolicyBound'+engineName+'Outbox']({...options,eventRegistry,
      policyHistory,policyCredentials,policyRevision});
    const bound=bind(await activate(1,'required'));
    const tx=request(),sibling=request().intent;
    const captured=await bound.transaction(tx,async h=>h.capture(sibling));
    const excluded=bind(await activate(2,'exclude'));
    await assert.rejects(excluded.transaction(request(),noop),{code:'AUDIT_POLICY_SUPPRESSED'});
    assert.equal(await policyHistory.latestRevision(credential),2);
    const policyResolver=api['create'+engineName+'OutboxPolicyResolver']({policyHistory,policyCredentials});
    const worker=call('OutboxWorker',{...workerOptions,policyResolver});
    try {
      // Both legacy unbound and historical policy decisions in one store.
      const report=await worker.runOnce();
      assert.equal(report.succeeded,6,JSON.stringify(report));
      const [head]=await inspect('stream');
      assert.equal(head.last_event_id,sibling.deliveryId);
      const [event]=await inspect('audit',{event_id:tx.intent.deliveryId});
      assert.equal(JSON.parse(event.event_json).eventType,'record.created');
      assert.equal((await snapshot()).valid,true);
      const guard={...labels,tenantId:tx.tenantId,holdId:id()};
      await lifecycle.placeHold(guard,credential);
      const first=await lifecycle.compactOutbox(run(),credential);
      assert.equal(first.compactedCount,4);
      await lifecycle.releaseHold(guard,credential);
      // GN-03: a secondary event at the head protects its entire transaction.
      const protectedRun=await lifecycle.compactOutbox(run(),credential);
      assert.equal(protectedRun.compactedCount,0);
      assert.equal(protectedRun.compactedTransactions,0);
      const observed=await bound.reconcile(tx);
      assert.equal(observed.status,'committed');
      assert.deepEqual(observed.receipts,captured.receipts);
      for(const receipt of captured.receipts) {
        assert.equal((await worker.reconcile(receipt.deliveryId)).status,'succeeded');
      }
      assert.equal((await bound.transaction(tx,()=>assert.fail('replayed protected group'))).status,'already_committed');
      assert.equal((await inspect('queue')).length,0);
      assert.equal((await inspect('progress')).length,2);

      // Advancing the stream unpins the group. A separate tenant hold
      // must still prevent compaction until explicitly released.
      const later={...guard,holdId:id()};
      await lifecycle.placeHold(later,credential);
      const next=request();
      await outbox.transaction(next,noop);
      assert.equal((await worker.runOnce()).succeeded,1);
      assert.equal((await inspect('stream'))[0].last_event_id,next.intent.deliveryId);
      assert.equal((await lifecycle.compactOutbox(run(),credential)).compactedCount,0);
      await lifecycle.releaseHold(later,credential);
      assert.equal((await lifecycle.compactOutbox(run(1),credential)).compactedCount,0);
      const compact=run();
      const done=await lifecycle.compactOutbox(compact,credential);
      assert.equal(done.compactedCount,2);
      assert.equal(done.compactedTransactions,1);
      assert.deepEqual(await lifecycle.compactOutbox(compact,credential),done);
      assert.equal((await lifecycle.getCompactionRun({runId:compact.runId},credential)).length,2);
      assert.equal((await bound.reconcile(tx)).status,'not_observed');
      assert.equal((await lifecycle.compactOutbox(run(),credential)).compactedCount,0);
      assert.equal((await outbox.reconcile(next)).status,'committed');
      assert.equal((await worker.reconcile(next.intent.deliveryId)).status,'succeeded');
      assert.equal((await outbox.transaction(next,()=>assert.fail('replayed protected head'))).status,'already_committed');
      assert.equal((await inspect('queue')).length,0);
      assert.equal((await inspect('progress')).length,1);
      assert.equal((await inspect('audit')).length,7);
      assert.equal((await snapshot()).valid,true);
    } finally {await worker.close();}
  });

  await t.test('provisional signed rollback, key rotation, missing key, checkpoint and indexed-column comparison',async()=>{
    const tenant=id(),tx=request(tenant);
    const signer=call('TransactionSigner',{...signing,now:old});
    const extra=request().intent;
    const append=c=>signer.append(c,tx,[extra]);
    assert.equal((await host(append,false)).status,'provisional');
    assert.equal((await inspect('audit',{tenant_id:tenant})).length,0);
    const signed=await host(append);
    assert.equal(api.verifyChain(signed.events,keys).valid,true);
    await assert.rejects(host(append));
    const rotated=call('TransactionSigner',{...signing,integrityKey:keys.b,keyId:'b'});
    await host(c=>rotated.append(c,request()));
    const check=await snapshot();
    assert.equal(check.valid,true,JSON.stringify(check));
    assert.equal((await snapshot({keys:{b:keys.b}})).valid,false);
    assert.equal((await snapshot({expectedDigest:'a'.repeat(64)})).reason,'checkpoint_mismatch');
    assert.deepEqual(await snapshot({expectedDigest:check.sha256}),check);
    const change=event_type=>store.transaction(db=>db.update('audit',{event_id:tx.intent.deliveryId},{event_type}));
    assert.equal(await change('inconsistent'),1);
    assert.equal((await snapshot()).reason,'index_mismatch');
    await change('record.created');
    assert.equal((await snapshot()).valid,true);
  });

  await t.test('authorized tenant and event holds, concurrent purge, signed boundaries and durable failures',async()=>{
    const raw=request();
    const {tenantId}=raw;
    const signer=call('TransactionSigner',{...signing,now:old});
    await host(c=>signer.append(c,raw,[request().intent]));
    const hold={...labels,tenantId,holdId:id()};
    const scoped={...hold,holdId:id(),eventId:raw.intent.deliveryId};
    const purge=()=>lifecycle.purge({...run(),tenantId},credential);
    await assert.rejects(lifecycle.placeHold(hold),{code:'AUDIT_LIFECYCLE_UNAUTHORIZED'});
    await lifecycle.placeHold(hold,credential);
    await Promise.all([lifecycle.placeHold(scoped,credential),purge().then(r=>assert.equal(r.blockedByHold,true))]);
    assert.equal((await inspect('audit',{tenant_id:tenantId})).length,2);
    await lifecycle.releaseHold(hold,credential);
    const attempt=await purge();
    assert.equal(attempt.deletedCount,1);
    assert.notEqual(attempt.boundaries[0].eventId,scoped.eventId);
    await lifecycle.releaseHold(scoped,credential);
    const last=await purge();
    assert.equal(last.boundaries[0].eventId,scoped.eventId);
    assert.equal((await lifecycle.getRun({tenantId,runId:last.runId},credential)).length,2);
    const future={...run(),tenantId,cutoff:new Date(Date.now()+600000)};
    await assert.rejects(lifecycle.purge(future,credential),{code:'AUDIT_LIFECYCLE_FAILED'});
    assert.equal((await lifecycle.getRun({tenantId,runId:future.runId},credential))[1].kind,'run_failed');
  });
}

for(const engine of engines)test(engine+': same-database transactions',
  {skip:process.env.AUDIT_INTEGRATION!=='1'||!selected.includes(engine),timeout:120000},
  t=>fixture(engine,context=>exercise(engine,t,context)));
