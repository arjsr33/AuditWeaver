'use strict';

const assert = require('node:assert/strict');
const {randomBytes, randomUUID: id} = require('node:crypto');
const {fork} = require('node:child_process');
const {once} = require('node:events');
const {setTimeout: delay} = require('node:timers/promises');
const sql = require('mssql');
const api = require('auditweaver');

const registry = api.createOutboxEventRegistry([{version:'v1', action:'create', kind:'create', results:['success'],
  classification:'general', severity:'medium', purposeCode:'operations', jurisdictions:[],
  retention:{days:1,policyVersion:'r1'}, eventType:'record.created', resourceType:'record'}]);
const credentials = Symbol('maintenance');
const descriptor = tenantId => ({transactionId:id(),tenantId,actor:{type:'user',id:id()},correlationId:id(),
  intent:{eventType:'record.created',definitionVersion:'v1',kind:'create',result:'success',deliveryId:id(),
    occurredAt:new Date().toISOString(), resourceId:id()}});
const settings = pool => ({pool,sql,eventRegistry:registry});
const history = pool => api.createMsSqlPolicyHistory({pool,sql,authorize:(_,token)=>token===credentials?'reviewer':false});
const bind = (pool,policyRevision) => api.createPolicyBoundMsSqlOutbox({...settings(pool),
  policyHistory:history(pool),policyCredentials:credentials,policyRevision});
const lifecycle = (pool,state) => api.createMsSqlLifecycle({pool,sql,protectOutbox:{},
  authorize:(scope,token)=>scope.tenantId===state.tenantId && token===credentials,
  verify:e=>api.verifyEvent(e,state.keys)});
const worker = (pool,streamId,key,now) => api.createMsSqlOutboxWorker({...settings(pool),streamId,
  integrityKey:key,keyId:'new',serviceName:'restore',retentionDays:1,retentionPolicyVersion:'r1',
  policyResolver:api.createMsSqlOutboxPolicyResolver({policyHistory:history(pool),policyCredentials:credentials}),
  maxEvents:1,leaseMs:1500,now});
const reference = (pool,keys) => api.captureMsSqlContinuityReference({pool,sql,keys,batchSize:1});
const business = raw => tx => tx.query('INSERT INTO business (id) VALUES (@p0)',[raw.transactionId]);

// A forked worker dies while delivering its durable claim. The parent supplies
// ephemeral inputs via IPC, never CLI arguments, workspace files or output.
async function killAfterClaim(config,streamId,key) {
  const child=fork(__filename,[],{serialization:'advanced',silent:true,timeout:30000,killSignal:'SIGTERM'});
  const exit=once(child,'exit');
  child.send({config,streamId,key});
  const [code,signal]=await exit;
  assert.equal(code,null);
  assert.equal(signal,'SIGKILL');
}

if(require.main===module && process.send && process.env.AUDIT_INTEGRATION==='1') {
  process.once('message',async ({config,streamId,key})=>{
    if(config.server!=='127.0.0.1'||config.database!=='aw_db')process.exit(2);
    try {
      const pool=await new sql.ConnectionPool(config).connect();
      let reads=0;
      const current=worker(pool,streamId,key,()=>{
        // First two reads are in the claim transaction. Third is in delivery.
        if(++reads===3)process.kill(process.pid,'SIGKILL');
        return new Date();
      });
      await current.runOnce();
    } finally { process.exit(1); }
  });
}

async function seed(pool,config) {
  for(const part of ['', 'Outbox', 'OutboxWorker', 'Policy', 'Lifecycle']) {
    for(const ddl of api['buildMsSql'+part+'Schema']().split('\n-- auditweaver:batch\n')) {
      await pool.request().batch(ddl);
    }
  }
  await pool.request().batch('CREATE TABLE business (id VARCHAR(36) PRIMARY KEY)');
  const tenantId=id(), streamId=id(), keys={old:randomBytes(32),new:randomBytes(32)};
  const state={tenantId,streamId,keys,hold:{tenantId,holdId:id(),reasonCode:'review',policyVersion:'r1'}};
  const signer=api.createMsSqlTransactionSigner({...settings(pool),integrityKey:keys.old,keyId:'old',
    serviceName:'restore',now:()=>new Date('2025-01-01T00:00:00Z')});
  const initial=descriptor(tenantId);
  initial.intent.occurredAt='2025-01-01T00:00:00Z';
  const transaction=pool.transaction();
  await transaction.begin();
  try { await signer.append(transaction,initial); }
  catch(error) { await transaction.rollback(); throw error; }
  await transaction.commit();
  const activate=(expectedRevision,capture)=>history(pool).activate({expectedRevision,revisionId:id(),reasonCode:'review',
    policy:{id:'restore',version:String(expectedRevision+1),rules:[{id:'writes',priority:10,
      match:{eventType:['record.created']},capture}]}},credentials);
  state.policy=await activate(0,'required');
  const capture=bind(pool,state.policy);
  const rolledBack=state.rolledBack=descriptor(tenantId);
  await assert.rejects(capture.transaction(rolledBack,async tx=>{
    await business(rolledBack)(tx); throw new Error('synthetic rollback');
  }),{code:'AUDIT_OUTBOX_WORK_FAILED'});
  const delivered=state.delivered=descriptor(tenantId);
  await capture.transaction(delivered,business(delivered));
  const first=worker(pool,streamId,keys.new);
  try { assert.equal((await first.runOnce()).succeeded,1); }
  finally { await first.close(); }
  await lifecycle(pool,state).placeHold(state.hold,credentials);
  const prepared=state.prepared=descriptor(tenantId);
  await capture.transaction(prepared,business(prepared));
  await killAfterClaim(config,streamId,keys.new);
  const pending=state.pending=descriptor(tenantId);
  await capture.transaction(pending,business(pending));
  state.excluded=await activate(1,'exclude');
  const row=(await pool.request().query(`SELECT prepared_hash FROM outbox_progress WHERE
    status='pending' AND attempts=1 AND lease_token IS NOT NULL AND prepared_json IS NOT NULL`)).recordset;
  assert.equal(row.length,1);
  assert.match(row[0].prepared_hash,/^[a-f0-9]{64}$/u);
  state.preparation=row[0].prepared_hash;
  state.before=await reference(pool,keys);
  assert.equal(state.before.valid,true);
  assert.equal(state.before.checked,2);
  assert.equal(Object.keys(state.before.tables).length,7);
  for(const table of Object.values(state.before.tables))assert.ok(table.count>0);
  assert.equal(state.before.tables.queue.count,2);
  return state;
}

async function resume(pool,state) {
  const start=Date.now();
  const {keys,tenantId,streamId,delivered,pending,prepared,rolledBack}=state;
  const restored=await reference(pool,keys);
  assert.deepEqual(api.compareMsSqlContinuityReferences(state.before,restored),{match:true,changed:[]});
  assert.equal((await api.verifyMsSqlSnapshot({pool,sql,keys:{new:keys.new}})).valid,false);
  assert.equal((await api.verifyMsSqlSnapshot({pool,sql,keys,expectedDigest:state.before.sha256})).valid,true);
  assert.equal((await api.checkMsSqlReadiness({pool,sql})).ready,true);
  const capture=bind(pool,state.policy);
  assert.equal((await history(pool).latestRevision(credentials)),2);
  await assert.rejects(bind(pool,state.excluded).transaction(descriptor(tenantId),()=>assert.fail()),{code:'AUDIT_POLICY_SUPPRESSED'});
  assert.equal((await capture.reconcile(rolledBack)).status,'not_observed');
  const ids=(await pool.request().query('SELECT id FROM business')).recordset.map(row=>row.id);
  assert.deepEqual(new Set(ids),new Set([delivered,prepared,pending].map(r=>r.transactionId)));
  for(const raw of [delivered,prepared,pending]) {
    assert.equal((await capture.reconcile(raw)).status,'committed');
    assert.equal((await capture.transaction(raw,()=>assert.fail())).status,'already_committed');
  }
  await assert.rejects(capture.transaction({...pending,intent:{...pending.intent,resourceId:id()}},()=>assert.fail()),
    {code:'AUDIT_OUTBOX_IDENTITY_MISMATCH'});
  const held=await lifecycle(pool,state).purge({tenantId,limit:5,runId:id(),cutoff:new Date(),
    policyVersion:'r1',reasonCode:'review'},credentials);
  assert.equal(held.blockedByHold,true);
  assert.equal(held.deletedCount,0);
  const fresh=descriptor(tenantId);
  await api.createMsSqlOutbox(settings(pool)).transaction(fresh,business(fresh));
  const resumed=worker(pool,streamId,keys.new);
  try {
    const deadline=Date.now()+15000;
    while((await resumed.backlog()).pending && Date.now()<deadline) {
      const result=await resumed.runOnce();
      assert.equal(result.quarantined+result.retried+result.unknown,0);
      if(!result.succeeded)await delay(100);
    }
    assert.equal((await resumed.backlog()).pending,0);
    const seen=[];
    for(const raw of [delivered,prepared,pending,fresh]) {
      const receipt=await resumed.reconcile(raw.intent.deliveryId);
      assert.equal(receipt.status,'succeeded');
      assert.equal(receipt.attempts,raw===prepared?2:1);
      seen.push(receipt.sequence);
    }
    assert.deepEqual(seen.sort((a,b)=>a-b),[1,2,3,4]);
    assert.equal(seen.length,4);
  } finally { await resumed.close(); }
  const same=await pool.request().input('id',sql.VarChar(36),prepared.intent.deliveryId)
    .query('SELECT prepared_hash FROM outbox_progress WHERE delivery_id=@id');
  assert.equal(same.recordset[0].prepared_hash,state.preparation);
  const last=await reference(pool,keys);
  assert.equal(last.valid,true);
  assert.equal(last.checked,5);
  assert.equal(last.streams,2);
  assert.equal(last.tables.queue.count,0);
  return {sevenTablesMatch:true,historyRevisions:2,held:true,rollbackPreserved:true,verified:last.checked,
    streams:last.streams,missingKeyRejected:true,preparedClaimSurvivedSIGKILL:true,preparedHashPreserved:true,
    exactReplaySuppressed:3,conflictRejected:true,queueAfter:0,reconciliationMs:Date.now()-start};
}

module.exports={seed,resume};
