'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID: id, randomBytes } = require('node:crypto');
const api = require('auditweaver');
const { engines, fixture } = require('./portable-fixtures');
const { postgres } = require('./registry-fixture');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || ['postgres', ...engines];
const incomplete = 'AUDIT_WORKER_REGISTRY_INCOMPLETE';
const mismatch = 'AUDIT_WORKER_REGISTRY_MISMATCH';
const definition = { eventType: 'item.created', version: 'v1', action: 'create', kind: 'create',
  classification: 'general', severity: 'medium', results: ['success'], jurisdictions: ['gdpr'],
  retention: { days: 12, policyVersion: 'r1' }, purposeCode: 'operations' };
// Keep 256 prior revisions while delivering a capture with the newest one.
const history = Array.from({ length: 256 }, (_, i) => ({ ...structuredClone(definition), version: 'old-' + i }));
const registry = api.createOutboxEventRegistry([...history, definition], { maxDefinitions: 257 });
const other = api.createOutboxEventRegistry([{ ...definition, action: 'register' }]);

async function delay({ options, store }, ids) {
  if (store) {
    const available_at = new Date(Date.now() + 3600000);
    await store.transaction(tx => tx.update('queue', { delivery_id: ids }, { available_at }));
  } else {
    const schema = options.schemaName;
    await options.pool.query('INSERT INTO ' + schema + '.outbox_progress ' +
      '(delivery_id, content_hash, status, attempts, started_at, next_attempt_at) ' +
      "SELECT delivery_id, content_hash, 'pending', 1, now(), now() + interval '1 hour' FROM " +
      schema + '.audit_outbox WHERE delivery_id=ANY($1::uuid[])', [ids]);
  }
}

async function check(context) {
  const { engineName, options } = context;
  const base = { ...options, integrityKey: randomBytes(32), keyId: 'v1', streamId: id(), serviceName: 'test',
    eventRegistry: registry, retentionMode: 'registry-only', registryScanLimit: 1, maxEvents: 1 };
  const workers = [];
  const make = changes => {
    const worker = api['create' + engineName + 'OutboxWorker']({ ...base, ...changes });
    workers.push(worker);
    return worker;
  };
  const capture = async (eventRegistry = registry) => {
    const outbox = api['create' + engineName + 'Outbox']({ ...options, eventRegistry });
    const deliveryId = id();
    await outbox.transaction({ transactionId: id(), tenantId: id(), correlationId: id(), actor: { type: 'user', id: id() },
      intent: { deliveryId, occurredAt: new Date().toISOString(), kind: 'create', result: 'success',
        eventType: definition.eventType, definitionVersion: definition.version } }, async () => {});
    return deliveryId;
  };
  const run = (worker, batches, onBatch) => api.runAuditWorker(worker, {
    signal: AbortSignal.timeout(15000), startupDrainBatches: batches, onBatch
  });
  try {
    const worker = make();
    const ids = [await capture(), await capture(), await capture()];
    assert.equal((await worker.health()).code, incomplete);
    await assert.rejects(api.runAuditWorker(worker, { once: true }), { code: incomplete });
    await assert.rejects(run(worker, 1), { code: incomplete });
    assert.equal((await worker.backlog()).pending, 2);
    assert.equal((await worker.metrics()).attempts, 1);
    const controller = new AbortController(), batches = [];
    await api.runAuditWorker(worker, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
      startupDrainBatches: 1, onBatch(batch) {
        batches.push(batch.succeeded);
        if (batches.length === 2) controller.abort();
      } });
    assert.deepEqual(batches, [1, 1]);
    assert.equal((await worker.backlog()).pending, 0);
    for (const key of ids) assert.equal((await worker.reconcile(key)).status, 'succeeded');

    // Conflict beyond the scanned prefix. The whole locked group must be
    // paused without leases or attempts. A prior committed group may stand.
    const good = await capture(), bad = await capture(other);
    const grouped = make({ maxEvents: 2, groupSize: 2 });
    const before = await grouped.metrics();
    await assert.rejects(run(grouped, 2), { code: mismatch });
    assert.equal((await grouped.metrics()).attempts, before.attempts);
    await assert.rejects(run(worker, 1), { code: mismatch });
    assert.equal((await worker.reconcile(good)).status, 'succeeded');
    assert.equal((await worker.reconcile(bad)).status, 'not_observed');
    assert.equal((await worker.metrics()).quarantined, 0);
    let calls = 0;
    await assert.rejects(run(worker, 1, () => calls++), { code: mismatch });
    assert.equal(calls, 0);
    assert.equal((await make({ eventRegistry: other }).runOnce()).succeeded, 1);

    // Delayed rows still count towards registry readiness. No due work
    // means one idle batch and a failed recheck, not a busy poll loop.
    await delay(context, [await capture(), await capture()]);
    const prior = await worker.metrics();
    assert.equal(prior.pending, 2);
    await assert.rejects(run(worker, 10, () => calls++), { code: incomplete });
    assert.equal(calls, 1);
    assert.equal((await worker.metrics()).attempts, prior.attempts);
  } finally { await Promise.all(workers.map(worker => worker.close())); }
}

for (const engine of ['postgres', ...engines]) {
  test(engine + ': bounded strict startup with overflow, conflicts and delayed work', {
    skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes(engine), timeout: 90000
  }, () => engine === 'postgres' ? postgres(check) : fixture(engine, check));
}

test('postgres: reference worker reads explicit expanded budgets from the definitions file', {
  skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes('postgres'), timeout: 90000
}, async () => {
  const { mkdtempSync,writeFileSync,rmSync }=require('node:fs');
  const { join }=require('node:path');
  const { tmpdir }=require('node:os');
  const { run }=require('../../examples/worker/run.cjs');
  await postgres(async ({options:{pool,schemaName}})=>{
    const dir=mkdtempSync(join(tmpdir(),'auditweaver-worker-'));
    const key=randomBytes(32);
    try {
      const db=join(dir,'db'), secrets=join(dir,'test-key'), config=join(dir,'definitions.json');
      const url=new URL('postgresql://postgres@127.0.0.1/auditweaver_test');
      url.port=process.env.AUDIT_POSTGRES_PORT||'15432';
      url.password=process.env.AUDIT_TEST_DB_PASSWORD;
      writeFileSync(db,url.href,{mode:0o600});
      writeFileSync(secrets,key,{mode:0o600});
      writeFileSync(config,JSON.stringify({definitions:[...history,definition],maxDefinitions:257,
        maxRegistryBytes:1048576,registryCompatibility:'strict',registryScanLimit:10}));
      const outbox=api.createPostgresOutbox({pool,schemaName,eventRegistry:registry});
      const input={transactionId:id(),tenantId:id(),correlationId:id(),actor:{type:'user',id:id()},
        intent:{deliveryId:id(),eventType:definition.eventType,definitionVersion:definition.version,
          kind:definition.kind,result:'success',occurredAt:new Date().toISOString()}};
      await outbox.transaction(input,async()=>{});
      await run({AUDIT_DATABASE_FILE:db,AUDIT_KEY_FILE:secrets,AUDIT_DEFINITIONS_FILE:config,
        AUDIT_KEY_ID:'a',AUDIT_SCHEMA:schemaName,AUDIT_STREAM_ID:id(),AUDIT_SERVICE:'demo',AUDIT_ONCE:'1',
        AUDIT_LEGACY_DAYS:'30',AUDIT_LEGACY_REVISION:'r1'});
      const verified=await api.verifyPostgresSnapshot({pool,schemaName,keys:key});
      assert.equal(verified.valid,true);
      assert.equal(verified.checked,1);
    } finally {rmSync(dir,{recursive:true,force:true});}
  });
});
