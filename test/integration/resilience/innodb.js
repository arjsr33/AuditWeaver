'use strict';

// Only disposable, isolated local Docker instances. For prerequisites, exact
// coverage and failure boundaries see innodb.md in this directory.
const assert = require('node:assert/strict');
const { fork } = require('node:child_process');
const { randomBytes, randomUUID: id } = require('node:crypto');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { driver, withCluster } = require('./innodb-fixture');
const api = require('auditweaver');

const database = 'auditweaver_test';
const authorization = Symbol();
const engines = { mysql:'MySql', mariadb:'MariaDb' };
const descriptor = tenantId => ({
  transactionId:id(), tenantId, actor:{type:'user',id:id()}, correlationId:id(),
  intent:{deliveryId:id(),kind:'update',result:'success',occurredAt:new Date().toISOString()}
});
let stage = 'prerequisites';

function services(engine, pool) {
  const name = engines[engine];
  const make = (part,extra) => api['create'+name+part]({pool,...extra});
  const policyHistory = make('PolicyHistory',{authorize:(_,auth)=>auth===authorization?'reviewer':false});
  const policy = {policyHistory,policyCredentials:authorization};
  return {
    policyHistory,
    activate: n=>policyHistory.activate({revisionId:id(),expectedRevision:n-1,reasonCode:'approved',
      policy:{id:'restore',version:String(n),rules:[
        {id:'writes',priority:10,match:{eventType:['audit.outbox.update']},capture:'required'}]}},authorization),
    capture: (policyRevision,source=pool)=>api['createPolicyBound'+name+'Outbox']({pool:source,...policy,policyRevision}),
    lifecycle: (tenantId,keys)=>make('Lifecycle',{protectOutbox:{},verify:e=>api.verifyEvent(e,keys),
      authorize:(scope,auth)=>auth===authorization&&scope.tenantId===tenantId}),
    worker: settings=>make('OutboxWorker',{policyResolver:api['create'+name+'OutboxPolicyResolver'](policy),
      serviceName:'drill',retentionDays:30,retentionPolicyVersion:'r1',leaseMs:2000,...settings}),
    reference: keys=>api['capture'+name+'ContinuityReference']({pool,keys,batchSize:1}),
    compare: api['compare'+name+'ContinuityReferences'],
    snapshot: (keys,expectedDigest)=>api['verify'+name+'Snapshot']({pool,keys,expectedDigest,batchSize:1}),
    readiness: ()=>api['check'+name+'Readiness']({pool})
  };
}

async function withDatabase(engine, server, work) {
  const config = {...server.config,database};
  const pool = driver(engine).createPool(config);
  try {
    const query = async (sql,values=[])=>{
      const response = await pool.query(sql,values);
      return engine==='mysql'?response[0]:response;
    };
    return await work({...services(engine,pool),config,pool,query});
  } finally { await pool.end(); }
}

async function initialize(engine, ctx) {
  for (const part of ['', 'Outbox', 'OutboxWorker', 'Policy', 'Lifecycle']) {
    const ddl = api['build'+engines[engine]+part+'Schema']();
    for (const statement of ddl.split('\n-- auditweaver:batch\n')) await ctx.query(statement);
  }
  await ctx.query('CREATE TABLE business (operation_id CHAR(36) PRIMARY KEY) ENGINE=InnoDB');
  assert.equal((await ctx.readiness()).ready,true);
}

function business(item) {
  return async tx=>{ await tx.query('INSERT INTO business (operation_id) VALUES (?)',[item.transactionId]); };
}

// Forward COMMIT to the real driver, then lose only its acknowledgement.
// A fresh connection must resolve the original descriptor before any retry.
function loseAck(pool) {
  return { async getConnection() {
    const client = await pool.getConnection();
    const query = client.query.bind(client);
    client.query = async sql=>{
      const result = await query(sql);
      if (sql==='COMMIT') throw new Error('synthetic acknowledgement loss');
      return result;
    };
    return client;
  }};
}

async function interruptedDelivery(engine,config,settings) {
  const child = fork(__filename,['--worker'],{silent:true,serialization:'advanced',timeout:45000});
  const ended = once(child,'exit');
  child.send({engine,config,settings});
  const [,signal] = await ended;
  assert.equal(signal,'SIGKILL');
}

async function workerProcess({engine,config,settings}) {
  const pool = driver(engine).createPool(config);
  let calls = 0;
  const worker = services(engine,pool).worker({...settings,now() {
    // The third clock read occurs in the delivery transaction after the
    // committed lease. Verify this boundary in the surviving process too.
    if (++calls===3) process.kill(process.pid,'SIGKILL');
    return new Date();
  }});
  try { await worker.runOnce(); }
  finally { await worker.close(); await pool.end(); }
  throw new Error('Expected interruption');
}

async function issue(ctx, settings, expected) {
  const worker = ctx.worker(settings);
  try {
    assert.equal((await worker.health()).ready,true);
    const report = await worker.runOnce();
    assert.equal(report.succeeded,expected);
    assert.equal(report.retried+report.unknown+report.quarantined,0);
    assert.equal((await worker.backlog()).pending,0);
  } finally { await worker.close(); }
}

async function prepare(engine,ctx) {
  await initialize(engine,ctx);
  const tenantId = id();
  const [rolledBack,historical,delivered,prepared,pending] = Array.from({length:5},()=>descriptor(tenantId));
  const keys = {v1:randomBytes(32),v2:randomBytes(32)};
  const settings = {streamId:id(),keyId:'v2',integrityKey:keys.v2};
  const hold = {tenantId,holdId:id(),reasonCode:'review',policyVersion:'r1'};
  const revision = await ctx.activate(1);
  const capture = ctx.capture(revision);
  stage = 'rollback-and-commit';
  await assert.rejects(capture.transaction(rolledBack,async tx=>{
    await business(rolledBack)(tx);
    throw new Error('rollback');
  }),{code:'AUDIT_OUTBOX_WORK_FAILED'});
  assert.equal((await capture.reconcile(rolledBack)).status,'not_observed');
  await capture.transaction(historical,business(historical));
  await issue(ctx,{streamId:id(),keyId:'v1',integrityKey:keys.v1},1);
  await capture.transaction(delivered,business(delivered));
  await issue(ctx,settings,1);
  await ctx.lifecycle(tenantId,keys).placeHold(hold,authorization);
  stage = 'prepared-lease-kill';
  await capture.transaction(prepared,business(prepared));
  await interruptedDelivery(engine,ctx.config,settings);
  const [claim] = await ctx.query('SELECT * FROM outbox_progress WHERE delivery_id=?',[prepared.intent.deliveryId]);
  assert.equal(claim.status,'pending');
  assert.equal(Number(claim.attempts),1);
  assert.ok(claim.lease_token && claim.lease_until && claim.prepared_hash && claim.prepared_json);
  stage = 'ambiguous-commit';
  const uncertain = ctx.capture(revision,loseAck(ctx.pool));
  await assert.rejects(uncertain.transaction(pending,business(pending)),{status:'unknown',code:'AUDIT_OUTBOX_COMMIT_UNKNOWN'});
  const current = await ctx.activate(2);
  const before = await ctx.reference(keys);
  assert.equal(before.valid,true);
  assert.equal(before.checked,2);
  assert.equal(before.streams,2);
  assert.equal(Object.keys(before.tables).length,7);
  for (const table of Object.values(before.tables)) assert.ok(table.count>0);
  assert.equal(before.tables.outbox.count,4);
  assert.equal(before.tables.queue.count,2);
  return {rolledBack,historical,delivered,prepared,pending,keys,settings,hold,revision,current,before,claim};
}

// A raw DATETIME from a driver may be interpreted in the host time zone.
// The worker uses UTC on the promoted or restored database. Wait for that
// same clock, without altering the lease or synthesizing a later time.
async function waitForLease(ctx, claim) {
  const deadline = performance.now() + 10000;
  for (;;) {
    const rows = await ctx.query(
      'SELECT p.lease_until <= UTC_TIMESTAMP(3) AND q.available_at <= UTC_TIMESTAMP(3) AS eligible ' +
      'FROM outbox_progress p JOIN audit_outbox_queue q ON q.delivery_id=p.delivery_id ' +
      'WHERE p.delivery_id=? AND p.lease_token=?', [claim.delivery_id,claim.lease_token]);
    assert.equal(rows.length,1);
    if (Number(rows[0].eligible) === 1) return;
    assert.ok(performance.now() < deadline,'Prepared delivery did not become eligible');
    await delay(25);
  }
}

async function resume(ctx,proof) {
  const {rolledBack,historical,delivered,prepared,pending,keys,settings,hold,revision,current,before,claim} = proof;
  const {tenantId} = hold;
  assert.equal((await ctx.readiness()).ready,true);
  const reference = await ctx.reference(keys);
  assert.deepEqual(ctx.compare(before,reference),{match:true,changed:[]});
  assert.equal((await ctx.snapshot(keys,before.sha256)).valid,true);
  assert.equal((await ctx.snapshot({v2:keys.v2},before.sha256)).valid,false);
  assert.equal((await ctx.snapshot(keys,'0'.repeat(64))).reason,'checkpoint_mismatch');
  const original = [historical,delivered,prepared,pending];
  const businessIds = async ()=>new Set((await ctx.query('SELECT operation_id FROM business')).map(row=>row.operation_id));
  assert.deepEqual(await businessIds(),new Set(original.map(row=>row.transactionId)));
  const lifecycle = ctx.lifecycle(tenantId,keys);
  const blocked = await lifecycle.purge({tenantId,reasonCode:'review',policyVersion:'r1',runId:id(),
    cutoff:new Date(),limit:10},authorization);
  assert.equal(blocked.blockedByHold,true);
  assert.equal(blocked.deletedCount,0);
  await lifecycle.releaseHold(hold,authorization);
  assert.equal(await ctx.policyHistory.latestRevision(authorization),2);
  const capture = ctx.capture(revision);
  assert.equal((await capture.reconcile(rolledBack)).status,'not_observed');
  assert.equal((await capture.reconcile(pending)).status,'committed');
  for (const item of original) {
    assert.equal((await capture.transaction(item,()=>assert.fail('unexpected callback'))).status,'already_committed');
  }
  await assert.rejects(capture.transaction({...pending,intent:{...pending.intent,result:'failure'}},()=>assert.fail()),
    {code:'AUDIT_OUTBOX_IDENTITY_MISMATCH'});
  const fresh = descriptor(tenantId);
  await ctx.capture(current).transaction(fresh,business(fresh));
  const queue = await ctx.query('SELECT delivery_id FROM audit_outbox_queue ORDER BY capture_order');
  assert.deepEqual(Array.from(queue,r=>r.delivery_id),[prepared,pending,fresh].map(row=>row.intent.deliveryId));
  const started = performance.now();
  await waitForLease(ctx,claim);
  await issue(ctx,settings,3);
  const reconciliationMs = Math.round(performance.now()-started);
  const [resumed] = await ctx.query('SELECT * FROM outbox_progress WHERE delivery_id=?',[prepared.intent.deliveryId]);
  assert.equal(resumed.status,'succeeded');
  assert.equal(Number(resumed.attempts),2);
  assert.equal(resumed.prepared_hash,claim.prepared_hash);
  assert.equal(resumed.prepared_json,claim.prepared_json);
  const events = await ctx.query('SELECT event_id FROM audit_events');
  assert.equal(events.length,5);
  assert.deepEqual(new Set(events.map(x=>x.event_id)),new Set([...original,fresh].map(x=>x.intent.deliveryId)));
  const worker = ctx.worker(settings);
  try {
    for(const [i,item] of [delivered,prepared,pending,fresh].entries()){
      const receipt = await worker.reconcile(item.intent.deliveryId);
      assert.equal(receipt.status,'succeeded');
      assert.equal(receipt.sequence,i+1);
    }
    assert.equal((await worker.runOnce()).receipts.length,0);
  } finally { await worker.close(); }
  const final = await ctx.reference(keys);
  assert.equal(final.valid,true);
  assert.equal(final.checked,5);
  assert.equal(final.streams,2);
  assert.equal(final.tables.queue.count,0);
  assert.equal(final.tables.progress.count,5);
  assert.deepEqual(await businessIds(),new Set([...original,fresh].map(row=>row.transactionId)));
  return {comparedTables:7,heldPurgeBlocked:true,rolledBackAbsent:true,commitUnknownReconciled:true,
    suppressedReplays:4,conflictingReplayRejected:true,policyRevisions:2,historicalKeyRequired:true,
    preparedContentPreserved:true,verified:final.checked,streams:final.streams,remaining:0,reconciliationMs};
}

async function drill(engine,mode) {
  assert.ok([undefined,'--crash'].includes(mode));
  const crash = mode==='--crash';
  assert.ok(Object.hasOwn(engines,engine));
  assert.equal(process.env.AUDIT_INTEGRATION,'1');
  return withCluster(engine,async({create,replicate,transfer,imageId})=>{
    stage = 'start';
    const source = create('writer'), replica = create('replica');
    const versions = await Promise.all([source.boot(1),replica.boot(2)]);
    assert.equal(versions[0],versions[1]);
    stage = 'replication';
    const sync = await replicate(source,replica);
    await source.query('CREATE DATABASE auditweaver_test CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
    stage = 'schema';
    const proof = await withDatabase(engine,source,ctx=>prepare(engine,ctx));
    stage = 'catch-up';
    const position = await sync();
    const start = performance.now();
    await source.shutdown(crash);
    stage = 'promote';
    await replica.query('STOP REPLICA');
    await replica.query('RESET REPLICA ALL');
    await replica.query('SET GLOBAL read_only=OFF');
    assert.equal((await replica.query('SHOW REPLICA STATUS')).length,0);
    const promotionMs = Math.round(performance.now()-start);
    const promoted = await withDatabase(engine,replica,ctx=>resume(ctx,proof));
    await replica.shutdown();
    stage = 'physical-copy';
    const copyStart = performance.now();
    const restored = create('restored');
    await transfer(source.name,restored.name);
    assert.equal(await restored.boot(1),versions[0]);
    const restoreMs = Math.round(performance.now()-copyStart);
    stage = 'restore';
    const physical = await withDatabase(engine,restored,ctx=>resume(ctx,proof));
    stage = 'cleanup';
    return {engine,version:versions[0],imageId,node:process.version,verifiedTLS:true,
      workerSignal:'SIGKILL',synchronized:position,sourceStopped:true,sourceExit:crash?'SIGKILL':'clean',
      promotionMs,promoted,restoreMs,physical};
  });
}

if (require.main===module) {
  if (process.argv[2]==='--worker' && process.send) {
    process.once('message',input=>workerProcess(input).catch(()=>process.exit(1)));
  } else {
    drill(process.argv[2],process.argv[3]).then(result=>console.log(JSON.stringify({...result,ok:true}))).catch(error=>{
      // Never include driver errors, SQL, URLs, credentials or assertion values.
      const line = /innodb(?:-fixture)?\.js:(\d+):/u.exec(error.stack??'')?.[1];
      console.error(JSON.stringify({ok:false,stage,line}));
      process.exitCode=1;
    });
  }
}
