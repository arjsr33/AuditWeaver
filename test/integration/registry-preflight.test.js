'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID: id, randomBytes } = require('node:crypto');
const { engines, fixture } = require('./portable-fixtures');
const api = require('auditweaver');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || ['postgres', ...engines];
const definition = { eventType: 'item.created', version: 'v1', action: 'create', kind: 'create',
  classification: 'general', severity: 'medium', results: ['success'], jurisdictions: ['gdpr'],
  retention: { days: 12, policyVersion: 'r1' }, purposeCode: 'operations' };
const registry = api.createOutboxEventRegistry([definition]);
const single = api.createOutboxEventRegistry([definition], { singleTenant: true });
const mismatch = 'AUDIT_WORKER_REGISTRY_MISMATCH';

const { postgres } = require('./registry-fixture');

async function malformedSources({ pool, schemaName }, sample, worker) {
  const { envelopeHash } = require('../../src/delivery/postgres-outbox');
  const { canonicalStringify } = require('../../src/integrity');
  const table = schemaName + '.audit_outbox';
  const source = (await pool.query('SELECT intent_json FROM ' + table + ' WHERE delivery_id=$1', [sample])).rows[0];
  for (const patch of [{ extra: true }, { actor: { type: 'unsupported', id: id() } }, { actor: { type: 'user', id: id(), extra: true } }]) {
    const deliveryId = id(), transactionId = id();
    const text = canonicalStringify({ ...JSON.parse(source.intent_json), transactionId, deliveryId,
      definitionHash: 'a'.repeat(64), ...patch });
    await pool.query('INSERT INTO ' + table + ' (delivery_id, transaction_id, is_primary, content_hash, intent_json) ' +
      'VALUES ($1,$2,true,$3,$4)', [deliveryId, transactionId, envelopeHash(3, text), text]);
  }
  assert.equal((await worker.health()).registryStatus, 'compatible');
  const invalid = await worker.runOnce();
  assert.equal(invalid.quarantined, 3);
  assert.deepEqual(invalid.receipts.map(r => r.code), Array(3).fill('AUDIT_WORKER_SOURCE_INVALID'));
}

async function staleHints({ store, options }, ids, remove) {
  if (store) return store.transaction(async tx => {
    if (remove) return tx.remove('queue', { delivery_id: ids });
    const rows = await tx.find('outbox', { delivery_id: ids });
    await tx.insert('queue', rows.map(({ delivery_id, capture_order }) => ({ delivery_id, capture_order, available_at: new Date(0) })));
  });
  const table = options.schemaName + '.audit_outbox';
  await options.pool.query((remove ? 'DELETE FROM ' + table + '_queue' :
    'INSERT INTO ' + table + '_queue (delivery_id,capture_order) SELECT delivery_id,capture_order FROM ' + table) +
    ' WHERE delivery_id=ANY($1::uuid[])', [ids]);
}

async function check(context) {
  const { engineName, options } = context;
  const base = { ...options, integrityKey: randomBytes(32), keyId: 'v1', streamId: id(), serviceName: 'test' };
  const fallback = { retentionDays: 30, retentionPolicyVersion: 'fallback' };
  const strict = { ...fallback, registryCompatibility: 'strict' };
  const workers = [];
  const make = changes => {
    const value = api['create' + engineName + 'OutboxWorker']({ ...base, ...changes });
    workers.push(value);
    return value;
  };
  const capture = async (eventRegistry, count = 1, policy, actor = { type: 'user', id: id() }) => {
    const outbox = api[(policy ? 'createPolicyBound' : 'create') + engineName + 'Outbox']({
      ...options, eventRegistry, maxEvents: 129, ...policy
    });
    const intent = { deliveryId: id(), occurredAt: new Date().toISOString(), result: 'success', kind: 'create',
      ...(eventRegistry ? { eventType: definition.eventType, definitionVersion: definition.version } : {}) };
    await outbox.transaction({ transactionId: id(), ...(eventRegistry?.singleTenant ? {} : { tenantId: id() }),
      correlationId: id(), actor, intent }, async tx => {
      for (let i = 1; i < count; i++) await tx.capture({ ...intent, deliveryId: id() });
    });
    return intent.deliveryId;
  };
  const paused = async worker => {
    const status = await worker.health();
    assert.deepEqual(status, { reachable: true, workerReady: true, ready: false,
      registryReady: false, registryStatus: 'incompatible', registryChecked: 1, code: mismatch });
    await assert.rejects(api.runAuditWorker(worker, { once: true }), { code: mismatch });
    assert.deepEqual(await worker.runOnce(), { succeeded: 0, retried: 0, quarantined: 0, unknown: 0,
      bytes: 0, receipts: [], code: mismatch });
  };
  try {
    const without = make(strict);
    assert.equal((await without.health()).ready, true);
    // Arrives after healthy startup. Repeated calls must not consume attempts.
    const first = await capture(registry);
    assert.equal((await without.runOnce()).code, mismatch);
    await paused(without);
    for (const other of [
      api.createOutboxEventRegistry([{ ...definition, version: 'v2' }]),
      api.createOutboxEventRegistry([{ ...definition, action: 'register' }]),
      single
    ]) await paused(make({ ...strict, eventRegistry: other }));
    const second = await capture(registry);
    const limited = make({ ...strict, eventRegistry: registry, registryScanLimit: 1 });
    assert.deepEqual(await limited.health(), { reachable: true, workerReady: true, ready: false,
      registryReady: false, registryStatus: 'incomplete', registryChecked: 1, code: 'AUDIT_WORKER_REGISTRY_INCOMPLETE' });
    const fixed = make({ retentionMode: 'registry-only', eventRegistry: registry, registryScanLimit: 2 });
    assert.deepEqual(await fixed.health(), { reachable: true, workerReady: true, ready: true,
      registryReady: true, registryStatus: 'compatible', registryChecked: 2 });
    const before = await fixed.metrics();
    assert.equal(before.attempts, 0);
    assert.equal(before.quarantined, 0);
    assert.equal(before.pending, 2);
    assert.equal((await fixed.runOnce()).succeeded, 2);
    for (const key of [first, second]) assert.equal((await fixed.reconcile(key)).status, 'succeeded');
    // Retained history is not part of the active scan. A v1 capture needs
    // real fallback retention and must never inherit a registry default.
    assert.equal((await without.health()).registryChecked, 0);
    await capture();
    await paused(fixed);
    assert.equal((await fixed.metrics()).attempts, 2);
    assert.equal((await without.runOnce()).succeeded, 1);
    assert.equal((await fixed.backlog()).pending, 0);

    const quarantined = await capture(registry);
    assert.equal((await make(fallback).runOnce()).quarantined, 1);
    const recovery = make({ ...strict, authorizeRecovery: () => true });
    await assert.rejects(recovery.recover(quarantined, {}), { code: mismatch });
    const stale = [first, quarantined];
    await staleHints(context, stale, false);
    await capture(registry);
    const checked = await make({ ...strict, registryScanLimit: 1 }).health();
    assert.equal(checked.registryStatus, 'incompatible');
    assert.equal(checked.registryChecked, 1);
    assert.equal(checked.code, mismatch);
    await staleHints(context, stale, true);
    assert.equal((await fixed.runOnce()).succeeded, 1);
    if (engineName === 'Postgres') await malformedSources(options, first, without);

    // Same two rows. One locked batch must pause atomically, while an earlier
    // committed batch must retain its receipt when a later batch pauses.
    const configured = { ...strict, eventRegistry: registry };
    const good = await capture(registry);
    const other = await capture(single);
    const prior = await fixed.metrics();
    const mixed = await make({ ...configured, groupSize: 32 }).runOnce();
    assert.equal(mixed.code, mismatch);
    assert.deepEqual(mixed.receipts, []);
    const after = await fixed.metrics();
    assert.equal(after.attempts, prior.attempts);
    assert.equal(after.quarantined, prior.quarantined);
    const separate = await make({ ...configured, groupSize: 1 }).runOnce();
    assert.equal(separate.code, mismatch);
    assert.equal(separate.succeeded, 1);
    assert.deepEqual(separate.receipts.map(r => r.deliveryId), [good]);
    await paused(fixed);
    const resumed = await make({ ...strict, eventRegistry: single }).runOnce();
    assert.equal(resumed.succeeded, 1);
    assert.deepEqual(resumed.receipts.map(r => r.deliveryId), [other]);

    const anonymous = api.createOutboxEventRegistry([{ ...definition, allowAnonymous: true }]);
    await capture(anonymous, 1, undefined, { type: 'anonymous' });
    await paused(without);
    assert.equal((await make({ ...strict, eventRegistry: anonymous }).runOnce()).succeeded, 1);

    if (engineName === 'Postgres') await options.pool.query(api.buildPostgresPolicySchema({ schemaName: options.schemaName }));
    const policyCredentials = Symbol('test');
    const policyHistory = api['create' + engineName + 'PolicyHistory']({ ...options,
      authorize: (_, secret) => secret === policyCredentials ? 'reviewer' : false });
    const policyRevision = await policyHistory.activate({ revisionId: id(), expectedRevision: 0, reasonCode: 'approved',
      policy: { id: 'rules', version: '1', rules: [{ id: 'create', priority: 10,
        match: { eventType: [definition.eventType] }, capture: 'required' }] } }, policyCredentials);
    const bound = await capture(registry, 1, { policyHistory, policyCredentials, policyRevision });
    assert.equal((await fixed.health()).code, 'AUDIT_WORKER_POLICY_NOT_READY');
    assert.equal((await fixed.runOnce()).code, 'AUDIT_WORKER_POLICY_NOT_READY');
    assert.equal((await fixed.reconcile(bound)).status, 'not_observed');
    const policyResolver = api['create' + engineName + 'OutboxPolicyResolver']({ policyHistory, policyCredentials });
    assert.equal((await make({ ...configured, policyResolver }).runOnce()).succeeded, 1);

    // Inspect active pages without spending any delivery attempts.
    const attempts = (await fixed.metrics()).attempts;
    const scan = async (limit, expected, code) => {
      const status = await make({ ...configured, registryScanLimit: limit }).health();
      assert.equal(status.registryStatus, expected);
      assert.equal(status.registryChecked, limit);
      assert.equal(status.ready, expected === 'compatible');
      assert.equal(status.code, code);
    };
    await capture(registry, 127);
    await scan(127, 'compatible');
    await capture(registry);
    await scan(127, 'incomplete', 'AUDIT_WORKER_REGISTRY_INCOMPLETE');
    await scan(128, 'compatible');
    await capture(single);
    await scan(128, 'incomplete', 'AUDIT_WORKER_REGISTRY_INCOMPLETE');
    await scan(129, 'incompatible', mismatch);
    assert.equal((await fixed.metrics()).attempts, attempts);
  } finally { await Promise.all(workers.map(worker => worker.close())); }
}

for (const engine of ['postgres', ...engines]) {
  test(engine + ': strict registry compatibility', {
    skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes(engine), timeout: 90000
  }, () => engine === 'postgres' ? postgres(check) : fixture(engine, check));
}

async function forwardVersion({engineName, options, store}) {
  const {envelopeHash} = require('../../src/delivery/postgres-outbox');
  const {canonicalStringify} = require('../../src/integrity');
  async function seed(corrupt) {
    const deliveryId = id(), transactionId = id();
    const text = canonicalStringify({version:4, transactionId, deliveryId, isPrimary:true, future:{fields:['status']}});
    const hash = envelopeHash(corrupt ? 3 : 4, text);
    if (store) {
      await store.transaction(async tx => tx.enqueue({delivery_id:deliveryId, transaction_id:transactionId,
        is_primary:true, content_hash:hash, intent_json:text, intent_bytes:Buffer.byteLength(text), captured_at:await tx.now()}));
    } else {
      await options.pool.query('INSERT INTO ' + options.schemaName + '.audit_outbox ' +
        '(delivery_id,transaction_id,is_primary,content_hash,intent_json) VALUES ($1,$2,true,$3,$4)',
      [deliveryId, transactionId, hash, text]);
    }
    return deliveryId;
  }
  const base = {...options, integrityKey:randomBytes(32), keyId:'v1', streamId:id(), serviceName:'test',
    retentionDays:30, retentionPolicyVersion:'legacy'};
  const create = api['create' + engineName + 'OutboxWorker'];
  const workers = [create(base), create({...base,registryCompatibility:'strict'})];
  const code = 'AUDIT_WORKER_UPGRADE_REQUIRED';
  try {
    for (const worker of workers) {
      await seed(true);
      const batch = await worker.runOnce();
      assert.equal(batch.quarantined, 1);
      assert.equal(batch.receipts[0].code, 'AUDIT_WORKER_SOURCE_INVALID');
      assert.equal((await worker.health()).ready, true);
    }
    const delivery = await seed(false);
    assert.equal((await workers[1].health()).code, code);
    for (const worker of workers) {
      const before = await worker.metrics();
      await assert.rejects(api.runAuditWorker(worker, {once:true}), {code});
      assert.deepEqual(await worker.runOnce(), {succeeded:0,retried:0,quarantined:0,unknown:0,bytes:0,receipts:[],code});
      const after = await worker.metrics();
      assert.equal(after.attempts, before.attempts);
      assert.equal(after.quarantined, before.quarantined);
      assert.equal((await worker.reconcile(delivery)).status, 'not_observed');
    }
  } finally { await Promise.all(workers.map(worker => worker.close())); }
}

for (const engine of ['postgres', ...engines]) {
  test(engine + ': default and strict claims preserve intact forward versions', {
    skip:process.env.AUDIT_INTEGRATION !== '1' || !selected.includes(engine), timeout:90000
  }, () => engine === 'postgres' ? postgres(forwardVersion) : fixture(engine, forwardVersion));
}
