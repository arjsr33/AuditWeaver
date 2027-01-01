'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const api = require('auditweaver');
const { createAuditLoggerFactory, createAuditTimings, createAuditLogger, inspectAuditCapacity } = api;

const now = () => new Date('2026-12-12T00:00:00Z');
const silent = { async append() {} };
const event = { eventType: 'record.viewed', actor: { id: 'synthetic-actor' } };
const canary = 'synthetic-private-value';

test('compiled configuration snapshots defaults and keys, each transport gets its own signed stream', async () => {
  const key = randomBytes(32);
  const options = {
    now, integrityKey: Buffer.from(key), pseudonymizationKey: randomBytes(32), pseudonymScope: 'tenant',
    privacyKeyId: 'privacy', jurisdictions: ['gdpr'], redaction: {hashKeys: ['id']},
    retentionPolicies: {short:{days:1}}, retentionSchedule: {
      version: 'r1', defaultKey: 'general', rules: [{id:'record',priority:1,key:'short',eventType:event.eventType}]
    }, retentionLimits: { maxRules: 1 }
  };
  const reference = createAuditLogger({...options,transport:silent});
  const factory = createAuditLoggerFactory(options);
  assert(Object.isFrozen(factory));
  assert.deepEqual(Object.keys(factory), ['create']);
  options.integrityKey.fill(0);
  options.pseudonymizationKey.fill(0);
  options.jurisdictions.length = 0;
  options.redaction.hashKeys.length = 0;
  options.retentionSchedule.rules.length = 0;
  options.retentionPolicies.short.days = 20;
  options.retentionLimits.maxRules = 999;
  assert.deepEqual(inspectAuditCapacity(factory).metrics.retentionRules, { used:1, limit:1, remaining:0, warning:true });
  const [left, right] = [[], []];
  const a = factory.create({async append(row){left.push(row);}});
  const b = factory.create({async append(row){right.push(row);}});
  const tenant = {...event,tenantId:'one'};
  const [first, second, other, expected] = await Promise.all([
    a.log(tenant), a.log(tenant), b.log({...tenant,tenantId:'two'}), reference.log(tenant)
  ]);
  assert.deepEqual(left, [first,second]);
  assert.deepEqual(right, [other]);
  assert.notEqual(first.integrity.streamId,other.integrity.streamId);
  assert.equal(first.actor.id,expected.actor.id);
  assert.notEqual(first.actor.id,event.actor.id);
  assert.notEqual(first.actor.id,other.actor.id);
  assert.deepEqual(first.compliance,expected.compliance);
  assert.deepEqual(first.retention,expected.retention);
  assert.equal(first.retention.retainUntil,'2026-12-13T00:00:00.000Z');
  for (const [logger,events] of [[a,left],[b,right]]) {
    assert.equal(api.verifyChain(events,key,{expectedCheckpoint:logger.getCheckpoint()}).valid,true);
    assert.equal(inspectAuditCapacity(logger).metrics.retentionRules.limit,1);
    await logger.close();
  }
  await reference.close();
});

test('factory validation fails before opening a stream and timings require a real collector', () => {
  const base = {integrityKey:randomBytes(32)};
  for (const bad of [{transport:silent},{timings:{}},{retentionLimits:{}},{maxPeding:1},
    {get environment(){throw new Error(canary);}}]) {
    assert.throws(()=>createAuditLoggerFactory(Object.defineProperties({...base},Object.getOwnPropertyDescriptors(bad))),TypeError);
  }
  const factory = createAuditLoggerFactory(base);
  assert.throws(()=>factory.create({}),TypeError);
  assert.throws(()=>factory.create(silent,{}),TypeError);
  assert.throws(()=>createAuditTimings({}),TypeError);
  assert.throws(()=>createAuditLogger({...base,transport:silent,timings:{}}),TypeError);
  assert.throws(()=>createAuditLoggerFactory({...base,timings:{...createAuditTimings()}}),TypeError);
});

test('bounded numeric timings preserve error identity, queue capacity and independent logger fault states', async () => {
  const timings = createAuditTimings();
  const snapshot = timings.snapshot();
  const failure = new Error(canary);
  const factory = createAuditLoggerFactory({integrityKey:randomBytes(32),timings,maxPending:2});
  const transport = {async append(){throw failure;}};
  assert.equal(await timings.measureConnection(async()=>transport),transport);
  await assert.rejects(timings.measureConnection(async()=>{throw failure;}),e=>e===failure);
  const broken = factory.create(transport);
  await assert.rejects(broken.log({typo:canary}));
  const first = broken.log(event);
  const second = broken.log(event);
  assert.deepEqual(inspectAuditCapacity(broken).metrics.pending,{used:2,limit:2,remaining:0,warning:true});
  await assert.rejects(broken.log(event),/backpressure/);
  await assert.rejects(first,e=>e===failure);
  await assert.rejects(second,e=>e.cause===failure);
  await assert.rejects(broken.close(),e=>e.cause===failure);
  assert.equal(broken.getCheckpoint(),null);
  assert.equal(inspectAuditCapacity(broken).metrics.pending.used,0);
  const healthy = factory.create(silent);
  assert.equal((await healthy.log(event)).integrity.sequence,1);
  await healthy.close();
  const stats = timings.snapshot();
  assert.equal(snapshot.append.count,0);
  assert(Object.isFrozen(stats));
  assert(!JSON.stringify(stats).includes(canary));
  const expected = {connectionWait:[2,1],prepare:[4,1],queueWait:[3,1],sign:[2,0],append:[2,1]};
  assert.deepEqual(Object.keys(stats).sort(),Object.keys(expected).sort());
  for (const [name,[count,failed]] of Object.entries(expected)) {
    const row = stats[name];
    assert(Object.isFrozen(row));
    assert.deepEqual(Object.keys(row).sort(), ['count','failed','maxMs','totalMs']);
    assert.equal(row.count,count);
    assert.equal(row.failed,failed);
    assert(Number.isFinite(row.totalMs) && row.totalMs >= row.maxMs && row.maxMs >= 0);
  }
});

test('oversized signed event is counted once and cannot advance the checkpoint or reach storage', async () => {
  const timings = createAuditTimings();
  const base = {now,integrityKey:randomBytes(32),transport:silent};
  const reference = createAuditLogger(base);
  const maxEventBytes = Buffer.byteLength(JSON.stringify(await reference.log(event))) - 1;
  await reference.close();
  const logger = createAuditLogger({...base,timings,maxEventBytes});
  await assert.rejects(logger.log(event),/Signed event exceeds maxEventBytes/);
  await logger.close();
  const {prepare,sign,append} = timings.snapshot();
  assert.equal(prepare.failed,0);
  assert.equal(sign.failed,1);
  assert.equal(append.count,0);
  assert.equal(logger.getCheckpoint(),null);
});

const registry = api.createOutboxEventRegistry([{
  eventType:'record.create',version:'v1',action:'create',kind:'create',results:['success'],classification:'general',
  severity:'low',purposeCode:'ops',jurisdictions:[],resourceType:'record',retention:{days:7,policyVersion:'r1'}
}]);
const signing = {now,integrityKey:randomBytes(32),eventRegistry:registry,keyId:'k1',serviceName:'svc'};
function intent() {
  return {deliveryId:randomUUID(),occurredAt:now().toISOString(),eventType:'record.create',definitionVersion:'v1',
    kind:'create',result:'success',resourceId:randomUUID()};
}
function transaction() {
  return {transactionId:randomUUID(),correlationId:randomUUID(),actor:{type:'user',id:randomUUID()},tenantId:randomUUID(),intent:intent()};
}
function mockClient(missing=0,rollbackFailure=false) {
  const commands = [], rows = [];
  return {
    commands, rows,
    async query(sql,values) {
      const command=sql.split(' ')[0];
      commands.push(command);
      if (command==='ROLLBACK' && rollbackFailure) throw new Error(canary);
      if (command!=='INSERT') return {command};
      assert.equal(values.length%13,0);
      for (let i=12;i<values.length;i+=13) rows.push(JSON.parse(values[i]));
      return {rowCount:values.length/13-missing};
    }
  };
}

test('opt-in PostgreSQL grouping retains complete provisional signatures and independent stream checkpoints', async () => {
  for (const options of [{},{batch:false},{batch:true}]) {
    const timings = createAuditTimings();
    const signer = api.createPostgresTransactionSigner({...signing,...options,timings});
    const clients = [mockClient(),mockClient()];
    const receipts = await Promise.all(clients.map(c=>signer.append(c,transaction(),[intent(),intent()])));
    for (const [index,receipt] of receipts.entries()) {
      const inserts = options.batch ? ['INSERT'] : ['INSERT','INSERT','INSERT'];
      assert.deepEqual(clients[index].commands,['SAVEPOINT',...inserts,'RELEASE']);
      assert.equal(receipt.status,'provisional');
      assert.equal(receipt.events.length,3);
      assert.deepEqual(clients[index].rows,receipt.events);
      assert.equal(api.verifyChain(receipt.events,signing.integrityKey,{expectedCheckpoint:receipt.checkpoint}).valid,true);
    }
    assert.notEqual(receipts[0].checkpoint.streamId,receipts[1].checkpoint.streamId);
    assert.equal(timings.snapshot().prepare.count,6);
    assert.equal(timings.snapshot().sign.count,6);
    assert.equal(timings.snapshot().append.count,options.batch ? 2 : 6);
  }
});

test('incomplete grouped write rolls back the savepoint, exposes no provisional success or raw errors', async () => {
  const timings = createAuditTimings();
  const signer = api.createPostgresTransactionSigner({...signing,batch:true,timings});
  const partial = mockClient(1);
  await assert.rejects(signer.append(partial,transaction(),[intent()]),{code:'AUDIT_SIGNER_FAILED',status:'failed'});
  assert.deepEqual(partial.commands,['SAVEPOINT','INSERT','ROLLBACK','RELEASE']);
  await assert.rejects(signer.append(mockClient(1,true),transaction(),[intent()]),e=>
    e.code==='AUDIT_SIGNER_TRANSACTION_UNKNOWN' && e.status==='unknown' && !e.message.includes(canary));
  const next = await signer.append(mockClient(),transaction());
  assert.equal(next.checkpoint.sequence,1);
  assert.notEqual(partial.rows[0].integrity.streamId,next.checkpoint.streamId);
  assert.equal(timings.snapshot().append.failed,2);
  assert.throws(()=>api.createPostgresTransactionSigner({...signing,batch:'true'}),TypeError);
  for (const engine of ['Postgres','MySql','MariaDb','MsSql','MongoDb']) {
    assert.throws(()=>api['create'+engine+'TransactionSigner']({...signing,timings:{}}),/createAuditTimings/);
  }
});
