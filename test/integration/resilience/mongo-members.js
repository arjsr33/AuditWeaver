'use strict';

// Container-only test process. Docker provides a private loopback interface,
// isolated process namespace and disposable data volume. Never accept a URI,
// path or credentials from an application.
const assert = require('node:assert/strict');
const {fork,spawn,execFileSync} = require('node:child_process');
const {randomBytes,randomUUID:id,createHash} = require('node:crypto');
const {once} = require('node:events');
const {mkdirSync,rmSync,statSync,mkdtempSync,readFileSync} = require('node:fs');
const {setTimeout:delay} = require('node:timers/promises');
const {MongoClient} = require('mongodb');
const api = require('auditweaver');

const members = [0,1,2].map(_id=>({_id,host:'localhost:'+(27100+_id)}));
const uri = 'mongodb://'+members.map(m=>m.host).join(',')+'/?replicaSet=aw';
const databaseName = 'aw_recovery';
const settings = {family:4,serverSelectionTimeoutMS:30000,connectTimeoutMS:3000,
  socketTimeoutMS:30000,heartbeatFrequencyMS:500};
const permit = Symbol('review');
const tenantId = id();
const keys = {historical:randomBytes(32),current:randomBytes(32)};
const current = {streamId:id(),integrityKey:keys.current,keyId:'current',serviceName:'resilience',
  leaseMs:3000,retentionDays:30,retentionPolicyVersion:'1'};
const guard = {tenantId,holdId:'retain',reasonCode:'review',policyVersion:'1'};
let phase = 'start';
const checks = {};
const elapsed = start=>Math.round(performance.now()-start);

function descriptor() {
  return {transactionId:id(),tenantId,actor:{type:'user',id:id()},correlationId:id(),
    intent:{deliveryId:id(),occurredAt:new Date().toISOString(),kind:'update',result:'success'}};
}
function insert(entry) {
  return tx=>tx.query({operation:'insertOne',collection:'business',
    document:{_id:entry.transactionId,value:'business-only-marker'}});
}
function components(client,config=current) {
  const db = client.db(databaseName), options = {client,databaseName};
  const history = api.createMongoDbPolicyHistory({...options,authorize:(_,proof)=>proof===permit?'test':false});
  const policy = {policyHistory:history,policyCredentials:permit};
  const activate = (expectedRevision,capture)=>history.activate({revisionId:id(),expectedRevision,reasonCode:'approved',
    policy:{id:'trace',version:String(expectedRevision+1),rules:[{id:'write',priority:1,
      match:{eventType:['audit.outbox.update']},capture}]}},permit);
  const producer = (policyRevision,custom=client)=>api.createPolicyBoundMongoDbOutbox({
    ...options,client:custom,...policy,policyRevision});
  const lifecycle = api.createMongoDbLifecycle({...options,protectOutbox:{},
    authorize:(scope,proof)=>proof===permit&&scope.tenantId===tenantId,verify:event=>api.verifyEvent(event,keys)});
  const worker = ()=>api.createMongoDbOutboxWorker({...options,...config,
    policyResolver:api.createMongoDbOutboxPolicyResolver(policy)});
  const reference = ()=>api.captureMongoDbContinuityReference({...options,keys,batchSize:1});
  return {db,options,history,activate,producer,lifecycle,worker,reference};
}

function server(path,member) {
  const folder=path+'/'+member._id;
  mkdirSync(folder,{recursive:true});
  const proc=spawn('mongod',['--bind_ip','127.0.0.1','--port',member.host.split(':')[1],
    '--dbpath',folder,'--replSet','aw','--oplogSize','64','--wiredTigerCacheSizeGB','0.25',
    '--setParameter','shutdownTimeoutMillisForSignaledShutdown=100'],{stdio:'ignore'});
  const exited=once(proc,'exit');
  return async (signal='SIGTERM')=>{
    assert.ok(proc.kill(signal));
    const [code,exitSignal]=await exited;
    if(signal==='SIGTERM')assert.equal(code,0);
    else assert.equal(exitSignal,signal);
  };
}
async function waitFor(check) {
  const until=performance.now()+60000;
  do {
    const result=await check();
    if(result)return result;
    await delay(200);
  } while(performance.now()<until);
  throw new Error('Timeout');
}
async function initiate() {
  const single=async (member,run)=>{
    const client=new MongoClient('mongodb://'+member.host,{...settings,directConnection:true});
    try { await client.connect();return await run(client.db('admin')); }
    finally { await client.close(); }
  };
  await Promise.all(members.map(m=>single(m,db=>db.command({ping:1}))));
  await single(members[0],db=>db.command({replSetInitiate:{_id:'aw',members,
    settings:{electionTimeoutMillis:4000,heartbeatIntervalMillis:500}}}));
}
async function primary(client,live) {
  return waitFor(async()=>{
    const status=await client.db('admin').command({replSetGetStatus:1});
    const leader=status.members.find(m=>m.self && m.stateStr==='PRIMARY');
    const ready=status.members.filter(m=>m.stateStr==='SECONDARY' && m.health===1);
    return leader && ready.length===live-1 && {id:leader._id,term:Number(status.term)};
  });
}
async function checkpoint(db,live) {
  await db.collection('barriers').insertOne({_id:id()},{writeConcern:{w:live,j:true,wtimeoutMS:30000}});
}
async function locks(db) {
  const values={};
  for(const table of ['audit_outbox','outbox_streams','audit_policy_history','audit_lifecycle']){
    const doc=await db.collection(table+'_locks').findOne({_id:'mutex'});
    assert.ok(Number.isSafeInteger(doc.revision));
    values[table]=doc.revision;
  }
  return values;
}

async function historicalBatch({options}) {
  const registry=api.createOutboxEventRegistry([{version:'v1',action:'create',kind:'create',results:['success'],
    classification:'general',severity:'medium',purposeCode:'operations',jurisdictions:[],
    retention:{days:1,policyVersion:'r1'},eventType:'record.created',resourceType:'record'}]);
  const signer=api.createMongoDbTransactionSigner({...options,eventRegistry:registry,integrityKey:keys.historical,
    keyId:'historical',serviceName:'resilience',now:()=>new Date('2025-01-01T00:00:00Z')});
  const entry=descriptor();
  entry.intent={...entry.intent,kind:'create',eventType:'record.created',definitionVersion:'v1',
    resourceId:id(),occurredAt:'2025-01-01T00:00:00Z'};
  const session=options.client.startSession();
  try {
    session.startTransaction({readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});
    assert.equal((await signer.append(session,entry)).status,'provisional');
    await session.commitTransaction();
  } finally {await session.endSession();}
}

// Discard the successful response after the driver's real commit. This is a
// deterministic missing-ack test, separate from the actual server loss.
function withoutAcknowledgement(client) {
  return {
    db:name=>client.db(name),startSession() {
      const session=client.startSession(),commit=session.commitTransaction.bind(session);
      session.commitTransaction=async()=>{await commit();throw new Error('lost ack');};
      return session;
    }
  };
}

async function crashAfterClaim(config) {
  const client=new MongoClient(uri,{...settings,monitorCommands:true});
  let claim=false;
  client.on('commandStarted',event=>{
    if(event.commandName==='insert'&&event.command.insert==='outbox_progress')claim=true;
  });
  client.on('commandSucceeded',event=>{
    if(claim&&event.commandName==='commitTransaction')process.kill(process.pid,'SIGKILL');
  });
  await client.connect();
  await components(client,config).worker().runOnce();
  throw new Error('Worker did not reach the durable claim');
}

async function stage(ctx) {
  const {db,history,producer,lifecycle,worker,activate}=ctx;
  await history.initialize();
  const revision=await activate(0,'required');
  const outbox=producer(revision);
  await outbox.initialize();
  await lifecycle.initialize();
  await db.createCollection('business');
  const initial=worker();
  const done=descriptor(),rolled=descriptor(),pending=descriptor();
  try {
    await initial.initialize();
    await historicalBatch(ctx);
    await assert.rejects(outbox.transaction(rolled,async tx=>{
      await insert(rolled)(tx);
      throw new Error('abort');
    }),{code:'AUDIT_OUTBOX_WORK_FAILED'});
    assert.equal((await outbox.reconcile(rolled)).status,'not_observed');
    assert.equal((await outbox.transaction(done,insert(done))).status,'committed');
    assert.equal((await initial.runOnce()).succeeded,1);
  } finally {await initial.close();}
  await lifecycle.placeHold(guard,permit);
  const uncertain=producer(revision,withoutAcknowledgement(ctx.options.client));
  await assert.rejects(uncertain.transaction(pending,insert(pending)),
    {status:'unknown',code:'AUDIT_OUTBOX_COMMIT_UNKNOWN'});
  assert.equal((await outbox.reconcile(pending)).status,'committed');
  phase='worker-crash';
  const child=fork(__filename,['worker'],{serialization:'advanced',stdio:['ignore','ignore','ignore','ipc']});
  const exit=once(child,'exit');
  child.send(current);
  assert.equal((await exit)[1],'SIGKILL');
  const progress=await db.collection('outbox_progress').findOne({_id:pending.intent.deliveryId});
  assert.equal(progress.status,'pending');
  assert.ok(progress.lease_token && progress.prepared_json && progress.prepared_hash);
  assert.equal(progress.attempts,1);
  checks.workerCrashAfterCommit=true;
  checks.lostAcknowledgementReconciled=true;
  return {done,pending,revision,rolled,progress};
}

async function verify(ctx,before,mutex,expected,count) {
  const {db,reference,options,history,lifecycle,producer}=ctx;
  assert.equal((await api.checkMongoDbReadiness(options)).ready,true);
  const actual=await reference();
  assert.deepEqual(api.compareMongoDbContinuityReferences(before,actual),{match:true,changed:[]});
  assert.deepEqual(await locks(db),mutex);
  assert.equal(await history.latestRevision(permit),count===2?1:2);
  const selected=producer(expected.revision);
  const {done,pending,rolled,progress}=expected;
  const docs=await db.collection('business').find({}).limit(6).toArray();
  assert.equal(docs.length,count);
  for(const item of [done,pending,...(count===3?[expected.queued]:[])]) {
    assert.ok(docs.some(doc=>doc._id===item.transactionId));
    assert.equal((await selected.reconcile(item)).status,'committed');
    assert.equal((await selected.transaction(item,()=>assert.fail())).status,'already_committed');
  }
  assert.equal((await selected.reconcile(rolled)).status,'not_observed');
  await assert.rejects(selected.transaction({...done,correlationId:id()},()=>assert.fail()),
    err=>['AUDIT_OUTBOX_IDENTITY_MISMATCH','AUDIT_OUTBOX_STORED_CONTENT_INVALID'].includes(err.code));
  const state=await db.collection('outbox_progress').findOne({_id:pending.intent.deliveryId});
  assert.deepEqual(state,progress);
  const run=await lifecycle.purge({tenantId,reasonCode:'test',policyVersion:'1',limit:10,runId:id(),cutoff:new Date()},permit);
  assert.ok(run.blockedByHold && run.deletedCount===0);
  assert.equal((await api.verifyMongoDbSnapshot({...options,keys:{current:keys.current}})).valid,false);
  assert.equal((await api.verifyMongoDbSnapshot({...options,keys,expectedDigest:before.sha256})).valid,true);
  checks.replayAndMismatchChecked=true;
  checks.holdsPreserved=true;
  checks.rollbackExcluded=true;
  checks.historicalKeyRequired=true;
}

async function drain(ctx,expected) {
  const {pending,queued,done,progress}=expected;
  const {db,reference,worker,producer,activate}=ctx;
  const resumed=worker();
  try {
    assert.equal((await resumed.health()).ready,true);
    assert.equal((await resumed.backlog()).pending,2);
    await waitFor(async()=>(await db.command({hello:1})).localTime>progress.lease_until);
    assert.equal((await resumed.runOnce()).succeeded,2);
    const fresh=descriptor();
    const next=producer(await activate(2,'required'));
    assert.equal((await next.transaction(fresh,insert(fresh))).status,'committed');
    assert.equal((await resumed.runOnce()).succeeded,1);
    assert.equal((await resumed.runOnce()).receipts.length,0);
    assert.equal((await resumed.backlog()).pending,0);
    const signed=await db.collection('outbox_progress').findOne({_id:pending.intent.deliveryId});
    assert.equal(signed.prepared_json,progress.prepared_json);
    assert.equal(signed.prepared_hash,progress.prepared_hash);
    assert.equal(signed.attempts,2);
    checks.originalPreparedContentPreserved=true;
    let sequence=0,order=0;
    for(const entry of [done,pending,queued,fresh]) {
      const receipt=await resumed.reconcile(entry.intent.deliveryId);
      assert.equal(receipt.status,'succeeded');
      assert.equal(receipt.sequence,++sequence);
      const source=await db.collection('audit_outbox').findOne({_id:entry.intent.deliveryId});
      assert.ok(source.capture_order>order);
      order=source.capture_order;
      assert.ok(!source.intent_json.includes('business-only-marker'));
    }
    const final=await reference();
    assert.ok(final.valid);
    assert.equal(final.checked,5);
    assert.equal(final.streams,2);
    assert.equal(final.tables.queue.count,0);
    assert.equal(final.tables.progress.count,4);
    assert.equal(final.tables.outbox.count,4);
    assert.equal(final.tables.policy.count,3);
    assert.equal(await db.collection('business').countDocuments({}),4);
    checks.confirmedBusinessCommits=4;
    checks.verifiedEvents=final.checked;
    checks.streams=final.streams;
    checks.finalDigest=final.sha256;
    checks.duplicateDeliveries=0;
    checks.remainingPending=0;
  } finally {await resumed.close();}
}

async function drill() {
  const dir=mkdtempSync('/tmp/isolated-rs-');
  const original=dir+'/original',destination=dir+'/restored',archive=dir+'/physical.tgz';
  phase='start-members';
  const nodes=members.map(member=>server(original,member));
  phase='initiate';
  await initiate();
  let client=new MongoClient(uri,settings);
  await client.connect();
  phase='initial-replication';
  await primary(client,3);
  const version=(await client.db('admin').command({buildInfo:1})).version;
  assert.match(version,/^7\./u);
  let ctx=components(client);
  phase='seed';
  const expected=await stage(ctx);
  phase='physical-reference';
  const before=await ctx.reference(),mutex=await locks(ctx.db);
  assert.ok(before.valid && before.checked===2 && Object.keys(before.tables).length===7);
  for(const table of Object.values(before.tables))assert.ok(table.count>0);
  await checkpoint(ctx.db,3);
  await client.close();
  phase='clean-stop';
  await Promise.all(nodes.map(stop=>stop()));
  phase='physical-backup';
  const start=performance.now();
  // All processes exited cleanly. Include the full WiredTiger files, journals
  // and local replica metadata for every voter. No logical export or import.
  execFileSync('tar',['--sparse','--hole-detection=raw','-czf',archive,'-C',original,'.'],{stdio:'ignore'});
  checks.physicalArchiveBytes=statSync(archive).size;
  assert.ok(checks.physicalArchiveBytes>0 && checks.physicalArchiveBytes<33554432);
  checks.physicalArchiveSha256=createHash('sha256').update(readFileSync(archive)).digest('hex');
  checks.coldBackupMs=elapsed(start);
  rmSync(original,{recursive:true});
  phase='physical-restore';
  const restoring=performance.now();
  mkdirSync(destination);
  execFileSync('tar',['-xzf',archive,'-C',destination],{stdio:'ignore'});
  const restored=members.map(member=>server(destination,member));
  client=new MongoClient(uri,settings);
  await client.connect();
  const leader=await primary(client,3);
  checks.restoreToWritableMs=elapsed(restoring);
  ctx=components(client);
  phase='verify-restore';
  await verify(ctx,before,mutex,expected,2);
  checks.physicalReferenceMatch=true;
  checks.restoreThroughVerificationMs=elapsed(restoring);
  phase='post-restore-write';
  expected.queued=descriptor();
  const outbox=ctx.producer(expected.revision);
  await outbox.transaction(expected.queued,insert(expected.queued));
  const excluded=ctx.producer(await ctx.activate(1,'exclude'));
  await assert.rejects(excluded.transaction(descriptor(),()=>assert.fail()),{code:'AUDIT_POLICY_SUPPRESSED'});
  const live=await ctx.reference(),liveMutex=await locks(ctx.db);
  assert.ok(live.valid && live.tables.queue.count===2 && live.tables.policy.count===2);
  await checkpoint(ctx.db,3);
  assert.deepEqual(await primary(client,3),leader);
  phase='kill-primary';
  const lost=performance.now();
  await restored[leader.id]('SIGKILL');
  phase='automatic-election';
  const promoted=await primary(client,2);
  assert.notEqual(promoted.id,leader.id);
  assert.ok(promoted.term>leader.term);
  checks.failoverMs=elapsed(lost);
  checks.termBefore=leader.term;
  checks.termAfter=promoted.term;
  checks.automaticElection=true;
  phase='verify-election';
  await verify(ctx,live,liveMutex,expected,3);
  checks.electionReferenceMatch=true;
  phase='resume-delivery';
  const resume=performance.now();
  await drain(ctx,expected);
  await checkpoint(ctx.db,2);
  checks.resumeThroughVerificationMs=elapsed(resume);
  phase='cleanup';
  await client.close();
  await Promise.all(restored.filter((_,i)=>i!==leader.id).map(stop=>stop()));
  return {ok:true,engine:'mongodb',version,node:process.version,driver:require('mongodb/package.json').version,
    replicaMembers:3,checks};
}

function fail(error) {
  const line=/mongo-members\.js:(\d+)/u.exec(String(error.stack))?.[1];
  console.log(JSON.stringify({ok:false,phase,line}));
  process.exit(1);
}
if(require.main===module) {
  if(__filename!=='/auditweaver/mongo-members.js')throw new Error('Use node test/integration/resilience/mongo.js');
  if(process.argv[2]==='worker')process.once('message',config=>crashAfterClaim(config).catch(fail));
  else drill().then(report=>console.log(JSON.stringify(report))).catch(fail);
}
