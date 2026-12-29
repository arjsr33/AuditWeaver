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
const mismatch = 'AUDIT_WORKER_REGISTRY_MISMATCH';

const { postgres } = require('./registry-fixture');

async function check({ engineName, options }) {
  const base = { ...options, integrityKey: randomBytes(32), keyId: 'v1', streamId: id(), serviceName: 'test' };
  const fallback = { retentionDays: 30, retentionPolicyVersion: 'fallback' };
  const strict = { ...fallback, registryCompatibility: 'strict' };
  const workers = [];
  const make = changes => {
    const value = api['create' + engineName + 'OutboxWorker']({ ...base, ...changes });
    workers.push(value);
    return value;
  };
  const capture = async (eventRegistry) => {
    const outbox = api['create' + engineName + 'Outbox']({ ...options, eventRegistry });
    const intent = { deliveryId: id(), occurredAt: new Date().toISOString(), result: 'success', kind: 'create',
      ...(eventRegistry ? { eventType: definition.eventType, definitionVersion: definition.version } : {}) };
    await outbox.transaction({ transactionId: id(), tenantId: id(), correlationId: id(),
      actor: { type: 'user', id: id() }, intent }, async () => {});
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
      api.createOutboxEventRegistry([definition], { singleTenant: true })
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
  } finally { await Promise.all(workers.map(worker => worker.close())); }
}

for (const engine of ['postgres', ...engines]) {
  test(engine + ': strict registry compatibility', {
    skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes(engine), timeout: 90000
  }, () => engine === 'postgres' ? postgres(check) : fixture(engine, check));
}
