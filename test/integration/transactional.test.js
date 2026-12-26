'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes,randomUUID: id } = require('node:crypto');
const api = require('auditweaver');
const enabled = process.env.AUDIT_INTEGRATION==='1' && (!process.env.AUDIT_INTEGRATION_DATABASES ||
  process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));
const common = {version:'v1',action:'create',kind:'create',results:['success'],classification:'general',
  severity:'medium',purposeCode:'operations',jurisdictions:['gdpr','ccpa','dpdpa'],retention:{days:12,policyVersion:'r1'}};
const definitions=[
  {...common,eventType:'record.created',resourceType:'record',subjectType:'person'},
  {...common,eventType:'account.failed',action:'login',kind:'authentication',classification:'security',results:['failure','denied'],allowAnonymous:true},
  ...['given','withdrawn'].map(consent=>({...common,eventType:'consent.'+consent,classification:'consent',action:consent,consent,subjectType:'person'})),
  {...common,eventType:'request.processed',action:'process',classification:'consumer_request',purposeCode:'rights',
    subjectType:'person',reasonCodes:['unverified'],results:['success','denied']}
];
const registry=api.createOutboxEventRegistry(definitions);
const subjectId=id();
const intent=(change={})=>({eventType:'record.created',definitionVersion:'v1',kind:'create',result:'success',deliveryId:id(),
  occurredAt:'2026-12-01T12:00:00Z',resourceId:id(),subjectId,requestId:id(),...change});
const request=()=>({transactionId:id(),tenantId:id(),actor:{type:'user',id:id()},correlationId:id(),intent:intent()});
function scenario(name,work) {
  test(name,{skip:!enabled,timeout:60000},async()=>{
    const {Pool}=require('pg');
    const pool=new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',
      password:process.env.AUDIT_TEST_DB_PASSWORD,database:'auditweaver_test',max:8,connectionTimeoutMillis:5000,statement_timeout:15000});
    const schemaName='e_'+randomBytes(8).toString('hex');
    const cfg={pool,schemaName,eventRegistry:registry};
    const signing={schemaName,eventRegistry:registry,keyId:'v1',integrityKey:randomBytes(32),serviceName:'tests'};
    const worker={...cfg,...signing,streamId:id(),retentionDays:60,retentionPolicyVersion:'default'};
    const table=n=>schemaName+'.'+n;
    const storage=new api.PostgresAuditTransport({client:pool,schemaName});
    try {
      await pool.query('CREATE SCHEMA '+schemaName);
      await pool.query(api.buildPostgresSchema('audit_events',schemaName));
      await pool.query(api.buildPostgresOutboxSchema('audit_outbox',schemaName));
      await pool.query(api.buildPostgresOutboxWorkerSchema({schemaName}));
      await pool.query('CREATE TABLE '+table('business')+' (id UUID DEFAULT gen_random_uuid() PRIMARY KEY, note TEXT)');
      await work({cfg,signing,worker,pool,schemaName,storage,table});
    } finally {await pool.query('DROP SCHEMA '+schemaName+' CASCADE');await pool.end();}
  });
}
scenario('deferred result, generated IDs, concurrent replay, privacy, query, export and reconciliation',async({cfg,pool,table,worker,storage})=>{
  const outbox=api.createPostgresOutbox(cfg),tx=request();
  delete tx.intent.result;delete tx.intent.resourceId;
  const secret='synthetic-private-body';
  let calls=0;
  const work=async handle=>{
    calls++;
    const r=await handle.query('INSERT INTO '+table('business')+' (note) VALUES ($1) RETURNING id',[secret]);
    return {outcome:{result:'success',resourceId:r.rows[0].id},value:r.rows[0].id};
  };
  const pair=await Promise.all([outbox.transactionAfter(tx,work),outbox.transactionAfter(tx,work)]);
  assert.equal(calls,1);
  assert.equal(pair.filter(x=>x.status==='already_committed').length,1);
  assert.equal((await outbox.reconcileAfter(tx)).status,'committed');
  await assert.rejects(outbox.transactionAfter({...tx,tenantId:id()},work));
  assert.equal(calls,1);
  await assert.rejects(outbox.transactionAfter({...tx,transactionId:id(),intent:{...tx.intent,deliveryId:id()}},async h=>{
    await work(h);return {outcome:{result:'success',resourceId:id(),body:secret}};
  }));
  assert.equal((await pool.query('SELECT * FROM '+table('business'))).rowCount,1);
  const w=api.createPostgresOutboxWorker(worker);
  let batch;await api.runAuditWorker(w,{once:true,onBatch:counts=>{batch=counts;}});
  assert.equal(batch.succeeded,1);
  const [e]=await storage.query({eventType:tx.intent.eventType,subjectId,tenantId:tx.tenantId});
  assert.equal(e.resource.type,'record');assert.equal(e.resource.id,pair.find(x=>x.value).value);
  assert.equal(e.actor.id,tx.actor.id);assert.equal(e.subject.id,subjectId);
  assert.equal(e.request.requestId,tx.intent.requestId);
  assert.equal(e.retention.policyVersion,'r1');
  assert.equal(Date.parse(e.retention.retainUntil)-Date.parse(e.createdAt),12*86400000);
  assert.deepEqual(e.compliance.jurisdictions,common.jurisdictions);
  assert.equal(api.verifyEvent(e,worker.integrityKey),true);
  assert.equal(api.verifyEvent({...e,action:'changed'},worker.integrityKey),false);
  const logger=api.createAuditLogger({transport:storage,integrityKey:worker.integrityKey});
  const ctx=api.createAuditContext(), keys=worker.integrityKey, expectedCheckpoint=api.createCheckpoint(e);
  const exportRows=ctx.bindExporter(logger,{keys,authorize:()=>true});
  await ctx.run({tenantId:tx.tenantId,actor:tx.actor,correlationId:tx.correlationId},async()=>{
    for (const format of ['json','csv']) {
      const {content,manifest}=await exportRows({format,expectedCheckpoint});
      assert.ok(content.includes(tx.intent.eventType));
      assert.ok(api.verifyExport(content,manifest,{tenantId:tx.tenantId,keys,expectedCheckpoint}).valid);
    }
  });
  await ctx.run({tenantId:id(),actor:tx.actor,correlationId:id()},async()=>{
    assert.deepEqual(await ctx.bind(logger).query(),[]);
    await assert.rejects(exportRows({expectedCheckpoint}));
  });
  for (const n of ['audit_outbox','outbox_progress','audit_events']) {
    assert.ok(!JSON.stringify((await pool.query('SELECT * FROM '+table(n))).rows).includes(secret));
  }
  await w.close();await logger.close();
});

scenario('application-owned SAVEPOINT stays provisional through rollback, commit, duplicates and multiple changes',async({cfg,pool,storage,worker})=>{
  const outbox=api.createPostgresOutbox(cfg),client=await pool.connect(),tx=request();
  const {assertRollback,assertDelivery}=require("../../examples/postgres-assertions.cjs");
  try {
    await assert.rejects(outbox.captureInTransaction(pool,tx));
    await assert.rejects(outbox.captureInTransaction(client,tx));
    await client.query('BEGIN');
    const provisional=await outbox.captureInTransaction(client,tx,[intent()]);
    assert.equal(provisional.status,'provisional');assert.equal(provisional.receipts.length,2);
    assert.equal((await outbox.reconcile(tx)).status,'not_observed');
    await client.query('ROLLBACK');
    assert.equal((await outbox.reconcile(tx)).status,'not_observed');
    await assertRollback(outbox,tx);
    await client.query('BEGIN');await outbox.captureInTransaction(client,tx,[intent()]);await client.query('COMMIT');
    assert.equal((await outbox.reconcile(tx)).receipts.length,2);
    await client.query('BEGIN');
    await assert.rejects(outbox.captureInTransaction(client,tx),{code:'AUDIT_OUTBOX_DUPLICATE_EXTERNAL'});
    await client.query('ROLLBACK');
    const w=api.createPostgresOutboxWorker(worker);
    assert.equal((await w.runOnce()).succeeded,2);
    await assertDelivery(w,tx.intent.deliveryId);
    assert.ok(api.verifyChain(await storage.query({streamId:worker.streamId}),worker.integrityKey).valid);
    await w.close();
  } finally {client.release(true);}
});

scenario('independent signed streams do not advance on rollback and allow anonymous post-rollback evidence',async({signing,pool,storage})=>{
  const client=await pool.connect(),tx=request();
  const signer=api.createPostgresTransactionSigner(signing);
  try {
    await assert.rejects(signer.append(client,tx));
    await client.query('BEGIN');
    const provisional=await signer.append(client,tx,[intent()]);
    assert.equal(provisional.status,'provisional');assert.equal(provisional.checkpoint.sequence,2);
    assert.deepEqual(await storage.query(),[]);
    await client.query('ROLLBACK');
    assert.deepEqual(await storage.query(),[]);
    const other=await pool.connect();
    try {
      await other.query('BEGIN');
      const failure={...tx,actor:{type:'anonymous'},transactionId:id(),intent:{deliveryId:id(),occurredAt:tx.intent.occurredAt,
        eventType:'account.failed',kind:'authentication',definitionVersion:'v1',result:'denied'}};
      const signed=await signer.append(other,failure);
      await other.query('COMMIT');
      assert.equal(signed.checkpoint.sequence,1);
      assert.notEqual(signed.checkpoint.streamId,provisional.checkpoint.streamId);
      const [e]=await storage.query();
      assert.deepEqual(e.actor,{type:'anonymous'});assert.equal(e.outcome.result,'denied');
      assert.equal(e.metadata,null);assert.equal(e.classification,'security');
      assert.equal(api.verifyEvent(e,signing.integrityKey),true);
    } finally {other.release(true);}
  } finally {client.release(true);}
});

scenario('worker orders eligible rows by capture, reports safe metrics and gates replay after restored configuration',async({cfg,worker,storage,pool,table})=>{
  const outbox=api.createPostgresOutbox(cfg);
  const token=Symbol('operator');
  const settings={...worker,maxEvents:1,maxAttempts:1,warnPending:2,authorizeRecovery:(_,value)=>token===value};
  const w=api.createPostgresOutboxWorker(settings);
  assert.ok((await outbox.health()).ready);
  assert.ok((await w.health()).ready);
  const older=request(),newer=request();
  older.intent.deliveryId='ffffffff-ffff-4fff-bfff-ffffffffffff';
  newer.intent.deliveryId='00000000-0000-4000-8000-000000000000';
  for (const tx of [older,newer]) await outbox.transaction(tx,()=>{});
  const m=await w.metrics();
  assert.equal(m.pending,2);assert.equal(m.capacityWarning,true);assert.ok(m.oldestPendingMs>=0);
  assert.ok(!JSON.stringify(m).includes(older.intent.deliveryId));
  assert.equal((await w.runOnce()).receipts[0].deliveryId,older.intent.deliveryId);
  const broken=api.createPostgresOutboxWorker({...settings,eventRegistry:api.createOutboxEventRegistry([
    {...definitions[0],retention:{days:2,policyVersion:'drift'}}
  ])});
  assert.equal((await broken.runOnce()).quarantined,1);
  assert.equal((await w.metrics()).pendingDelta,-2);
  await assert.rejects(w.inspectQuarantine({}),{code:'AUDIT_WORKER_FORBIDDEN'});
  await assert.rejects(w.recover(newer.intent.deliveryId,false),{code:'AUDIT_WORKER_FORBIDDEN'});
  await assert.rejects(api.summarizeQuarantine(w,{}),{code:'AUDIT_WORKER_FORBIDDEN'});
  const list=await w.inspectQuarantine(token);
  assert.deepEqual(await api.summarizeQuarantine(w,token,1),{
    sampled:1,limitReached:true,attempts:list[0].attempts,recoveries:list[0].recoveries
  });
  assert.equal(list.length,1);assert.equal(list[0].deliveryId,newer.intent.deliveryId);
  assert.ok(!JSON.stringify(list).includes(subjectId));
  await assert.rejects(broken.recover(newer.intent.deliveryId,token));
  await assert.rejects(w.recover(older.intent.deliveryId,token));
  assert.equal((await w.recover(newer.intent.deliveryId,token)).status,'pending');
  await assert.rejects(w.recover(newer.intent.deliveryId,token));
  assert.equal((await w.runOnce()).succeeded,1);
  assert.equal((await w.reconcile(newer.intent.deliveryId)).status,'succeeded');
  const stats=await w.metrics();
  assert.equal(stats.attempts,3);assert.equal(stats.retries,1);
  assert.equal(stats.recoveries,1);assert.equal(stats.succeeded,2);assert.ok(stats.meanDeliveryMs>=0);
  assert.equal((await storage.query({streamId:worker.streamId})).length,2);
  await pool.query('ALTER TABLE '+table('outbox_progress')+' RENAME COLUMN prepared_json TO unavailable');
  assert.equal((await w.health()).ready,false);assert.equal((await outbox.health()).ready,true);
  await w.close();await broken.close();await assert.rejects(w.runOnce());
});

scenario('single tenant consumer lifecycle, denied reason and consent changes survive registered capture',async({cfg,worker,storage})=>{
  const eventRegistry=api.createOutboxEventRegistry(definitions,{singleTenant:true});
  const outbox=api.createPostgresOutbox({...cfg,eventRegistry});
  const tx=request();
  await assert.rejects(outbox.transaction(tx,()=>{}));
  delete tx.tenantId;
  const change=eventType=>{
    const next=intent({eventType});
    delete next.resourceId;return next;
  };
  tx.intent=change('consent.given');
  const received={type:'access',phase:'received',correlationId:id(),requestedAt:tx.intent.occurredAt};
  const response={...received,phase:'responded',respondedAt:'2026-12-02T12:00:00Z',decision:'denied',denialReason:'unverified'};
  for(const bad of [{...response,denialReason:'arbitrary text'},{...response,respondedAt:'2026-11-01T00:00:00Z'},
    {...received,decision:'denied'},{...received,channel:'free text'}]){
    assert.throws(()=>api.prepareOutboxIntent({...change('request.processed'),consumerRequest:bad},eventRegistry));
  }
  await outbox.transaction(tx,async handle=>{
    await handle.capture(change('consent.withdrawn'));
    await handle.capture({...change('request.processed'),consumerRequest:received});
    await handle.capture({...change('request.processed'),result:'denied',consumerRequest:response});
  });
  const w=api.createPostgresOutboxWorker({...worker,eventRegistry});
  assert.equal((await w.runOnce()).succeeded,4);
  const events=await storage.query({streamId:worker.streamId});
  assert.ok(events.every(e=>e.tenantId===undefined));
  assert.equal(events[0].eventDefinition.consent,'given');assert.equal(events[1].eventDefinition.consent,'withdrawn');
  assert.equal(events[3].consumerRequest.denialReason,'unverified');
  assert.equal(events[3].consumerRequest.correlationId,received.correlationId);
  assert.equal(events[3].compliance.purposeCode,'rights');
  assert.equal(api.summarizeConsumerRequestMetrics(events).access.denied,1);
  assert.ok(api.verifyChain(events,worker.integrityKey).valid);await w.close();
});

scenario('policy binds registered facts, historical retention, revision and suppression before commit',async({cfg,worker,pool,storage,schemaName,table})=>{
  await pool.query(api.buildPostgresPolicySchema({schemaName}));
  const policyCredentials={};
  const policyHistory=api.createPostgresPolicyHistory({pool,schemaName,authorize:(_,c)=>c===policyCredentials?'reviewer':false});
  const activate=(version,capture)=>policyHistory.activate({revisionId:id(),expectedRevision:version-1,reasonCode:'deploy',
    policy:{id:'business',version:String(version),rules:[{id:'writes',priority:10,capture,match:{eventType:['record.created'],
      classification:['general'],severity:['medium'],subjectType:['person'],purposeCode:['operations'],result:['success'],jurisdiction:['gdpr']}}]}},policyCredentials);
  const history={policyHistory,policyCredentials};
  const bind=policyRevision=>api.createPolicyBoundPostgresOutbox({...cfg,...history,policyRevision});
  const original=bind(await activate(1,'required'));
  const tx=request();await original.transaction(tx,()=>{});
  const next=bind(await activate(2,'exclude'));
  const rejected=request();delete rejected.intent.resourceId;delete rejected.intent.result;
  await assert.rejects(next.transactionAfter(rejected,async h=>{
    const r=await h.query('INSERT INTO '+table('business')+' DEFAULT VALUES RETURNING id');
    return {outcome:{resourceId:r.rows[0].id,result:'success'}};
  }));
  assert.equal((await pool.query('SELECT * FROM '+table('business'))).rowCount,0);
  const eventRegistry=api.createOutboxEventRegistry([...definitions,{...definitions[0],version:'v2',retention:{days:20,policyVersion:'r2'}}]);
  const w=api.createPostgresOutboxWorker({...worker,eventRegistry,policyResolver:api.createPostgresOutboxPolicyResolver(history)});
  assert.equal((await w.runOnce()).succeeded,1);
  const [e]=await storage.query();
  assert.equal(e.policyDecision.capture,'required');assert.equal(e.policyDecision.activationSequence,1);
  assert.equal(e.retention.policyVersion,'r1');assert.equal(e.metadata,null);
  assert.ok(api.verifyEvent(e,worker.integrityKey));await w.close();
});

scenario('multi-key snapshot detects missing key, index drift and incomplete restores',async({pool,schemaName,storage,table})=>{
  const keys={v1:randomBytes(32),v2:randomBytes(32)};
  for(const keyId of Object.keys(keys)) {
    const logger=api.createAuditLogger({transport:storage,integrityKey:keys[keyId],keyId});
    for(let i=0;i<3;i++) await logger.log({eventType:'record.updated'});
    await logger.close();
  }
  const snapshot=extra=>api.verifyPostgresSnapshot({pool,schemaName,keys,batchSize:1,...extra});
  const baseline=await snapshot();
  assert.deepEqual([baseline.valid,baseline.checked,baseline.streams],[true,6,2]);
  assert.equal((await snapshot({keys:{v2:keys.v2}})).reason,'invalid_signature');
  assert.equal((await snapshot({maxEvents:4})).reason,'snapshot_limit');
  const expectedDigest=baseline.sha256;
  assert.deepEqual(await snapshot({expectedDigest,batchSize:4}),baseline);
  await pool.query('UPDATE '+table('audit_events')+" SET event_type='changed'");
  assert.equal((await snapshot()).reason,'index_mismatch');
  await pool.query('UPDATE '+table('audit_events')+" SET event_type='record.updated'");
  await pool.query('DELETE FROM '+table('audit_events')+' WHERE sequence_number=3');
  assert.equal((await snapshot({expectedDigest})).reason,'checkpoint_mismatch');
  assert.equal((await snapshot()).valid,true);
});

scenario('schema upgrade preserves pending rows and separates writer, capture, delivery and auditor privileges',async({pool,schemaName,table,cfg,worker,signing})=>{
  const tx=request();
  await api.createPostgresOutbox(cfg).transaction(tx,()=>{});
  await pool.query('DROP TRIGGER IF EXISTS "audit_outbox_enqueue_trg" ON '+table('audit_outbox'));
  await pool.query('DROP TRIGGER IF EXISTS "audit_outbox_immutable" ON '+table('audit_outbox'));
  await pool.query('DROP TABLE IF EXISTS '+table('audit_outbox_queue'));
  await pool.query('ALTER TABLE '+table('audit_outbox')+' DROP COLUMN capture_order, DROP COLUMN captured_at, DROP COLUMN lock_guard');
  await pool.query('ALTER TABLE '+table('outbox_progress')+' DROP COLUMN delivered_at, DROP COLUMN prior_attempts, DROP COLUMN recoveries, DROP COLUMN last_recovery_at');
  const diag=client=>api.checkPostgresReadiness({client,schemaName});
  assert.equal((await diag(pool)).workerReady,false);
  const sql=api.buildPostgresOutboxMigration({schemaName,fromVersion:1});
  await pool.query('BEGIN;'+sql+'COMMIT;');
  assert.equal((await diag(pool)).workerReady,true);
  assert.equal((await api.createPostgresOutbox(cfg).reconcile(tx)).status,'committed');
  const roles=['writer','capture','delivery','reader'].map(r=>schemaName+'_'+r);
  const [writer,capture,delivery,reader]=roles;
  const scoped=role=>({async connect(){
    const client=await pool.connect();await client.query('SET ROLE '+role);
    return {query:(...args)=>client.query(...args),release:()=>client.release(true)};
  }});
  try {
    for(const role of roles) await pool.query('CREATE ROLE '+role);
    await pool.query('GRANT USAGE ON SCHEMA '+schemaName+' TO '+roles.join(','));
    await pool.query('GRANT INSERT ON '+table('audit_events')+' TO '+writer);
    await pool.query('GRANT SELECT ON '+table('audit_events')+' TO '+reader);
    await pool.query('GRANT SELECT,INSERT ON '+table('audit_outbox')+' TO '+capture);
    await pool.query('GRANT INSERT ON '+table('audit_outbox_queue')+' TO '+capture);
    await pool.query('GRANT SELECT,UPDATE(lock_guard) ON '+table('audit_outbox')+' TO '+delivery);
    await pool.query('GRANT SELECT,INSERT,DELETE ON '+table('audit_outbox_queue')+' TO '+delivery);
    await pool.query('GRANT SELECT,INSERT,UPDATE ON '+table('outbox_progress')+','+table('outbox_streams')+' TO '+delivery);
    await pool.query('GRANT SELECT,INSERT ON '+table('audit_events')+' TO '+delivery);
    const client=await scoped(writer).connect();
    try {
      assert.deepEqual(await diag(client),{reachable:true,writeReady:true,readReady:false,captureReady:false,workerReady:false});
      const signer=api.createPostgresTransactionSigner(signing);
      await client.query('BEGIN');
      const provisional=await signer.append(client,request());
      await client.query('ROLLBACK');
      await client.query('BEGIN');
      const event=await signer.append(client,request());
      await client.query('COMMIT');
      assert.equal(event.checkpoint.sequence,1);
      assert.notEqual(event.checkpoint.streamId,provisional.checkpoint.streamId);
    } finally {client.release();}
    const outbox=api.createPostgresOutbox({...cfg,pool:scoped(capture)});
    assert.ok((await outbox.health()).ready);await outbox.transaction(request(),()=>{});
    const quota=api.createPostgresOutbox({...cfg,pool:scoped(capture),maxStoredEvents:2});
    assert.equal((await quota.health()).ready,false);
    if (Number((await pool.query('SHOW server_version_num')).rows[0].server_version_num)>=170000) {
      await pool.query('GRANT MAINTAIN ON '+table('audit_outbox')+' TO '+capture);
      assert.equal((await quota.health()).ready,true);
      await assert.rejects(quota.transaction(request(),()=>{}),{code:'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED'});
    }
    const w=api.createPostgresOutboxWorker({...worker,pool:scoped(delivery)});
    assert.ok((await w.health()).ready);
    assert.equal((await w.runOnce()).succeeded,2);
    assert.equal((await w.metrics()).succeeded,2);
    const observed=await api.verifyPostgresSnapshot({pool:scoped(reader),schemaName,keys:worker.integrityKey});
    assert.deepEqual([observed.valid,observed.checked,observed.streams],[true,3,2]);
    await pool.query('REVOKE UPDATE(lock_guard) ON '+table('audit_outbox')+' FROM '+delivery);
    assert.equal((await w.health()).ready,false);
    await w.close();
  } finally {
    for (const role of roles) await pool.query('DROP OWNED BY '+role+'; DROP ROLE '+role);
  }
});

scenario('continuous arrivals cannot displace an older eligible source row',async({cfg,worker,storage})=>{
  const outbox=api.createPostgresOutbox(cfg);
  const w=api.createPostgresOutboxWorker({...worker,maxEvents:1});
  const pending=[];
  for (let i=0;i<30;i++) {
    const tx=request();tx.intent.deliveryId=(99999999-i)+'-0000-4000-8000-000000000000';
    await outbox.transaction(tx,()=>{});pending.push(tx.intent.deliveryId);
    if (i>=10) assert.equal((await w.runOnce()).receipts[0].deliveryId,pending.shift());
  }
  const workers=[w,api.createPostgresOutboxWorker({...worker,maxEvents:1})];
  for(let i=0;i<10;i++) await Promise.all(workers.map(worker=>worker.runOnce()));
  assert.equal((await w.metrics()).pending,0);
  const events=await storage.query({streamId:worker.streamId});
  assert.equal(new Set(events.map(e=>e.eventId)).size,30);
  assert.equal(api.verifyChain(events,worker.integrityKey).valid,true);
  await Promise.all(workers.map(worker=>worker.close()));
});

scenario('authorized lifecycle respects later holds and preserves outbox replay and stream heads after expiry',async({cfg,schemaName,pool,worker,storage})=>{
  const tx=request(),tenantId=tx.tenantId;
  const eventRegistry=api.createOutboxEventRegistry([{...definitions[0],retention:{months:1,policyVersion:'calendar'}}]);
  const outbox=api.createPostgresOutbox({...cfg,eventRegistry});
  await outbox.transaction(tx,()=>{});
  const now=()=>new Date('2024-01-31T00:00:00Z');
  const w=api.createPostgresOutboxWorker({...worker,eventRegistry,now});
  assert.equal((await w.runOnce()).succeeded,1);
  const [captured]=await storage.query();
  assert.equal(captured.retention.retainUntil,'2024-02-29T00:00:00.000Z');
  const logger=api.createAuditLogger({transport:storage,integrityKey:worker.integrityKey,now});
  const direct=await logger.log({tenantId,eventType:'separate.event',retention:{duration:{days:1}}});
  await logger.close();
  await pool.query(api.buildPostgresLifecycleSchema({schemaName}));
  const token=Symbol('authorized');
  const lc=api.createPostgresLifecycle({pool,schemaName,protectOutbox:{},authorize:(_,c)=>c===token,verify:e=>api.verifyEvent(e,worker.integrityKey)});
  const scope={tenantId,reasonCode:'review',policyVersion:'r1'};
  const hold={...scope,eventId:direct.eventId,holdId:id()};
  const run=()=>({...scope,runId:id(),cutoff:'2024-12-31T00:00:00Z',limit:20});
  await assert.rejects(lc.purge(run(),{}));
  await lc.placeHold(hold,token);
  assert.equal((await lc.purge(run(),token)).deletedCount,0);
  await lc.releaseHold(hold,token);
  const report=await lc.purge(run(),token);
  assert.equal(report.deletedCount,1);
  assert.equal(report.boundaries[0].eventId,direct.eventId);
  assert.equal(report.protectOutbox.progressTableName,'outbox_progress');
  assert.equal((await w.reconcile(captured.eventId)).status,'succeeded');
  assert.equal((await outbox.transaction(tx,()=>{throw new Error();})).status,'already_committed');
  await w.close();
});

scenario('checked-out direct logger closes before commit, rollback denial uses separate pool exactly once',async({pool,schemaName,table,storage,signing})=>{
  const {transact}=require('../../examples/express-injected.cjs');
  const {assertRole,assertNoCanary,assertSnapshot,assertStream}=require('../../examples/postgres-assertions.cjs');
  const {Pool}=require('pg');
  const denialPool=new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',
    password:process.env.AUDIT_TEST_DB_PASSWORD,database:'auditweaver_test',max:1,connectionTimeoutMillis:5000});
  const {integrityKey,keyId,serviceName}=signing;
  const secret='synthetic-canary';
  try {
    const record=decision=>transact({pool,denialPool,schemaName,identity:request(),signing:{integrityKey,keyId,serviceName},
      work:async client=>{
        await client.query('INSERT INTO '+table('business')+'(note) VALUES ($1)',[secret]);
        return decision;
      }});
    assert.equal((await record('denied')).status,'denied');
    assert.equal((await record('invalid')).status,'rolled_back');
    const result=await record('allowed');
    assert.equal(result.status,'committed');
    assert.equal((await pool.query('SELECT * FROM '+table('business'))).rowCount,1);
    await assertRole(storage,true,true);
    const rows=await storage.query();
    assert.equal(rows.length,2);
    assert.equal(rows.filter(e=>e.outcome.result==='denied').length,1);
    assertNoCanary(rows,secret);
    assertStream([result.event],integrityKey,api.createCheckpoint(result.event));
    await assertSnapshot({pool,schemaName,keys:{[keyId]:integrityKey}});
  } finally {await denialPool.end();}
});

scenario('lost acknowledgement after a deferred commit requires reconciliation before a retry',async({cfg,pool,table})=>{
  let lost=false;
  const uncertain=api.createPostgresOutbox({...cfg,pool:{async connect(){
    const client=await pool.connect();
    return {release:destroy=>client.release(destroy),async query(...args){
      const result=await client.query(...args);
      if (args[0]==='COMMIT' && !lost) {lost=true;throw new Error('private-driver-detail');}
      return result;
    }};
  }}});
  const tx=request();delete tx.intent.result;delete tx.intent.resourceId;
  let calls=0;
  const work=async h=>{
    calls++;
    const r=await h.query('INSERT INTO '+table('business')+' DEFAULT VALUES RETURNING id');
    return {outcome:{result:'success',resourceId:r.rows[0].id}};
  };
  await assert.rejects(uncertain.transactionAfter(tx,work),e=>e.status==='unknown' && e.code==='AUDIT_OUTBOX_COMMIT_UNKNOWN' &&
    !e.message.includes('private-driver-detail'));
  const current=api.createPostgresOutbox(cfg);
  assert.equal((await current.reconcileAfter(tx)).status,'committed');
  assert.equal((await current.transactionAfter(tx,work)).status,'already_committed');
  assert.equal(calls,1);
  assert.equal((await pool.query('SELECT * FROM '+table('business'))).rowCount,1);
});

scenario('a stale authorized policy cache backs off one row while other deliveries make progress',async({cfg,worker,schemaName,pool,storage})=>{
  await pool.query(api.buildPostgresPolicySchema({schemaName}));
  const policyCredentials={},history=api.createPostgresPolicyHistory({pool,schemaName,authorize:()=> 'approved'});
  const old=await history.load(policyCredentials);
  const policyRevision=await history.activate({revisionId:id(),expectedRevision:0,reasonCode:'deploy',
    policy:{id:'test',version:'1',rules:[{id:'save',priority:1,match:{},capture:'required'}]}},policyCredentials);
  const bound=api.createPolicyBoundPostgresOutbox({...cfg,policyCredentials,policyHistory:history,policyRevision});
  await bound.transaction(request(),()=>{});
  await api.createPostgresOutbox(cfg).transaction(request(),()=>{});
  let stale=true,t=Date.now();
  const policyResolver=api.createPostgresOutboxPolicyResolver({policyCredentials,policyHistory:{async load(credentials){
    return stale?old:history.load(credentials);
  }}});
  const w=api.createPostgresOutboxWorker({...worker,policyResolver,now:()=>new Date(t)});
  const batch=await w.runOnce();
  assert.equal(batch.retried,1);assert.equal(batch.succeeded,1);assert.equal(batch.quarantined,0);
  stale=false;t+=10000;
  assert.equal((await w.runOnce()).succeeded,1);
  const events=await storage.query({streamId:worker.streamId});
  assert.equal(events[1].policyDecision.activationSequence,1);
  assert.ok(api.verifyChain(events,worker.integrityKey).valid);
  await w.close();
});

scenario('bounded grouped delivery preserves signed order, tenant identities and individual receipts across lost COMMIT replies',
  async ({cfg,pool,table,worker,storage})=>{
    const outbox=api.createPostgresOutbox(cfg);
    const requests=Array.from({length:66},()=>request());
    const canary='synthetic-business-body-only';
    for(const entry of requests) await outbox.transaction(entry,h=>h.query('INSERT INTO '+table('business')+' (note) VALUES ($1)',[canary]));
    let selections=0,writes=0,largest=0,lost=0;
    const observed={async connect(){
      const c=await pool.connect();
      let written=false;
      return {release:destroy=>c.release(destroy),async query(sql,params){
        const result=await c.query(sql,params);
        if(sql.includes('SKIP LOCKED')) selections++;
        if(sql.startsWith('INSERT INTO')&&sql.includes('"audit_events"')){
          written=true;writes++;largest=Math.max(largest,result.rowCount);
        }
        if(sql==='COMMIT'&&written&&!lost){lost++;throw new Error(canary);}
        return result;
      }};
    }};
    const w=api.createPostgresOutboxWorker({...worker,pool:observed,maxEvents:66});
    const batch=await w.runOnce();
    assert.equal(lost,1);
    assert.equal(batch.succeeded,66);
    assert.equal(batch.unknown+batch.retried+batch.quarantined,0);
    assert.equal(selections,3);assert.equal(writes,3);assert.equal(largest,32);
    const ids=requests.map(r=>r.intent.deliveryId);
    assert.deepEqual(batch.receipts.map(r=>r.deliveryId),ids);
    const events=await storage.query({streamId:worker.streamId,limit:100});
    assert.deepEqual(events.map(e=>e.eventId),ids);
    assert.deepEqual(events.map(e=>e.tenantId),requests.map(r=>r.tenantId));
    assert.deepEqual(batch.receipts.map(r=>r.eventHash),events.map(e=>e.integrity.hash));
    assert.equal(api.verifyChain(events,worker.integrityKey).valid,true);
    assert.equal((await api.verifyPostgresSnapshot({pool,schemaName:cfg.schemaName,keys:worker.integrityKey,batchSize:8})).checked,66);
    const progress=await pool.query('SELECT * FROM '+table('outbox_progress'));
    assert.equal(progress.rows.every(r=>r.attempts===1 && r.status==='succeeded'),true);
    assert.equal(JSON.stringify([progress.rows,batch,events,await w.metrics()]).includes(canary),false);
    assert.equal((await w.runOnce()).succeeded,0);
    await w.close();
  });

scenario('documented post-restore trigger check, dry-run repairQueue, bounded runOnce delivery and backlog/metrics convergence',
  async ({cfg,pool,table,worker,storage})=>{
    const token=Symbol('ops-recovery');
    const outbox=api.createPostgresOutbox(cfg);
    const r1=request(),r2=request();
    await outbox.transaction(r1,()=>{});
    await outbox.transaction(r2,()=>{});

    // Simulate damaged v2 trigger coverage (column-restricted trigger) and restore queue drift (missing r1 + orphan on r1 order).
    await pool.query('DROP TRIGGER audit_outbox_immutable ON '+table('audit_outbox'));
    await pool.query('CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE OF intent_json ON '+table('audit_outbox')+' FOR EACH ROW EXECUTE FUNCTION '+table('audit_outbox_deny_mutation')+'()');
    const [{capture_order:ord1}]=(await pool.query('DELETE FROM '+table('audit_outbox_queue')+' WHERE delivery_id=$1 RETURNING capture_order',[r1.intent.deliveryId])).rows;
    await pool.query('INSERT INTO '+table('audit_outbox_queue')+' (delivery_id,capture_order) VALUES ($1,$2)',[id(),ord1]);

    const w=api.createPostgresOutboxWorker({...worker,authorizeRecovery:(_a,c)=>c===token});
    try {
      // Role readiness and worker.health().ready both fail until targeted v2 trigger repair is applied.
      const damagedRole=await api.checkPostgresReadiness({client:pool,schemaName:cfg.schemaName});
      assert.equal(damagedRole.captureReady,false);
      assert.equal(damagedRole.workerReady,false);
      assert.equal((await w.health()).ready,false);

      // Targeted v2 trigger repair (never rerunning v1 migration on a v2 schema).
      await pool.query('DROP TRIGGER IF EXISTS "audit_outbox_immutable" ON '+table('audit_outbox'));
      await pool.query('CREATE TRIGGER "audit_outbox_immutable" BEFORE UPDATE ON '+table('audit_outbox')+' FOR EACH ROW EXECUTE FUNCTION '+table('audit_outbox_deny_mutation')+'()');
      assert.equal((await api.checkPostgresReadiness({client:pool,schemaName:cfg.schemaName})).workerReady,true);
      assert.equal((await w.health()).ready,true);

      // Follow the documented recovery recipe: dryRun -> inspect missing/stale -> bounded repair -> runOnce() -> backlog/metrics convergence.
      const dry=await w.repairQueue(token,{dryRun:true,limit:250});
      assert.deepEqual(dry,{missing:1,repaired:0,stale:1,pruned:0,mayHaveMore:false,dryRun:true});
      const fixed=await w.repairQueue(token,{dryRun:false,limit:250});
      assert.deepEqual(fixed,{missing:1,repaired:1,stale:1,pruned:1,mayHaveMore:false,dryRun:false});
      const batch=await w.runOnce();
      assert.equal(batch.succeeded,2);
      assert.equal(batch.retried+batch.quarantined+batch.unknown,0);
      assert.deepEqual(batch.receipts.map(r=>r.deliveryId),[r1.intent.deliveryId,r2.intent.deliveryId]);
      assert.equal((await w.backlog()).pending,0);
      assert.equal((await w.metrics()).pending,0);
      assert.equal(api.verifyChain(await storage.query({streamId:worker.streamId}),worker.integrityKey).valid,true);
    } finally {
      await w.close();
    }
  });
