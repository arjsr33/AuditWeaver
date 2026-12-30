'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID: id } = require('node:crypto');
const { createOutboxEventRegistry, runAuditWorker } = require('auditweaver');
const { registryGuard } = require('../src/delivery/registry-preflight');
const { preparedEnvelope, prepareTransaction, envelopeHash, readStored } = require('../src/delivery/postgres-outbox');
const { canonicalStringify } = require('../src/integrity');

const definition = { eventType: 'record.created', version: 'v1', action: 'create', kind: 'create',
  results: ['success'], classification: 'general', severity: 'medium', purposeCode: 'operations',
  jurisdictions: ['gdpr'], retention: { days: 12, policyVersion: 'r1' } };
const registry = createOutboxEventRegistry([definition]);
const single = createOutboxEventRegistry([definition], { singleTenant: true });
const strict = { registryCompatibility: 'strict' };
const ready = { reachable: true, workerReady: true, ready: true };
const mismatch = 'AUDIT_WORKER_REGISTRY_MISMATCH';

function source(eventRegistry, bound = false) {
  const tx = prepareTransaction({
    transactionId: id(), ...(eventRegistry?.singleTenant ? {} : { tenantId: id() }),
    actor: { type: 'service', id: id() }, correlationId: id(),
    intent: { deliveryId: id(), occurredAt: new Date().toISOString(), kind: 'create', result: 'success',
      ...(eventRegistry ? { eventType: 'record.created', definitionVersion: 'v1' } : {}) }
  }, eventRegistry);
  const policy = bound ? { version: 1, revision: 1, revisionId: id(), policyId: 'policy', policyVersion: 'v1',
    contentHash: 'a'.repeat(64), decisionHash: 'b'.repeat(64), capture: 'include' } : undefined;
  const { content, contentHash } = preparedEnvelope(tx, tx.intent, true, policy, eventRegistry);
  return { delivery_id: tx.intent.deliveryId, transaction_id: tx.transactionId, is_primary: true,
    content_hash: contentHash, intent_json: content };
}

test('default readiness and claim shape stay unchanged without the opt-in guard', async () => {
  const legacy = registryGuard({});
  assert.deepEqual(await legacy.health({ ...ready }, () => assert.fail('unexpected scan')), ready);
  assert.equal(legacy.conflict(source(registry)), undefined);
});

test('registry preflight distinguishes valid incompatible v3, mixed history and missing policy resolvers', () => {
  const mixed = registryGuard({ ...strict, eventRegistry: registry });
  const required = registryGuard({ retentionMode: 'registry-only', eventRegistry: registry });
  const resolved = registryGuard({ ...strict, eventRegistry: registry, policyResolver: () => {} });
  assert.equal(mixed.conflict(source()), undefined);
  assert.equal(required.conflict(source()), mismatch);
  assert.equal(required.conflict(source(undefined, true)), mismatch);
  assert.equal(required.conflict(source(registry)), undefined);
  assert.equal(mixed.conflict(source(single)), mismatch);
  assert.equal(registryGuard({ ...strict, eventRegistry: single }).conflict(source(registry)), mismatch);
  for (const row of [source(undefined, true), source(registry, true)]) {
    assert.equal(mixed.conflict(row), 'AUDIT_WORKER_POLICY_NOT_READY');
    assert.equal(resolved.conflict(row), undefined);
  }
});

test('corrupt sources remain subject to authoritative source validation, never become configuration conflicts', () => {
  const guard = registryGuard(strict);
  const row = source(registry);
  assert.equal(guard.conflict(row), mismatch);
  const recode = patch => {
    const intent_json = canonicalStringify({ ...JSON.parse(row.intent_json), ...patch });
    return { intent_json, content_hash: envelopeHash(3, intent_json) };
  };
  for (const patch of [{ delivery_id: id() }, { transaction_id: id() }, { is_primary: false },
    { content_hash: '0'.repeat(64) }, { intent_json: ' '.repeat(4097) }, { intent_json: '{' },
    recode({ eventType: '$invalid' }), recode({ definitionVersion: '' }), recode({ definitionHash: 'invalid' }),
    recode({ correlationId: 'bad' }), recode({ occurredAt: 'invalid' })]) {
    const edited = { ...row, ...patch };
    assert.equal(guard.conflict(edited), undefined);
    assert.throws(() => readStored(edited, row.transaction_id, registry));
  }
});

test('keyset readiness is bounded, reports incomplete explicitly and fails closed on a page error', async () => {
  const normal = source(registry);
  const rows = Array.from({ length: 257 }, (_, i) => ({ ...(i === 256 ? source(single) : normal), capture_order: i + 1 }));
  const calls = [];
  const page = async (after = 0, upper, size) => {
    calls.push([after, upper, size]);
    return { rows: rows.slice(after, after + size), upper: upper ?? rows.length };
  };
  const config = { ...strict, eventRegistry: registry };
  const guard = registryGuard(config);
  const bad = await guard.health(ready, page);
  assert.deepEqual(calls, [[0, undefined, 129], [128, 257, 129], [256, 257, 129]]);
  assert.deepEqual(bad, { ...ready, ready: false, registryChecked: 257, registryReady: false,
    registryStatus: 'incompatible', code: mismatch });
  const limited = registryGuard({ ...config, registryScanLimit: 256 });
  assert.deepEqual(await limited.health(ready, page), { ...ready, ready: false, registryChecked: 256,
    registryReady: false, registryStatus: 'incomplete', code: 'AUDIT_WORKER_REGISTRY_INCOMPLETE' });
  const failed = await guard.health(ready, async (...args) => {
    if (args[0]) throw new Error('private source detail');
    return page(...args);
  });
  assert.deepEqual(failed, { ...ready, ready: false, registryChecked: 128,
    registryReady: false, registryStatus: 'unchecked' });
  rows.pop();
  assert.equal((await limited.health(ready, page)).registryReady, true);
});

test('supervision stops on a sanitized configuration conflict without discarding earlier batch counts', async () => {
  const batch = { succeeded: 2, retried: 0, quarantined: 0, unknown: 0 };
  for (const code of [mismatch, 'AUDIT_WORKER_REGISTRY_INCOMPLETE', 'AUDIT_WORKER_POLICY_NOT_READY']) {
    const startup = { health: async () => ({ ready: false, code }), runOnce: () => assert.fail('unexpected run') };
    await assert.rejects(runAuditWorker(startup, { once: true }), { code });
    const worker = { health: async () => ready, runOnce: async () => ({ ...batch, code, private: 'hidden' }) };
    let observed;
    await assert.rejects(runAuditWorker(worker, { once: true, onBatch: b => { observed = b; } }), { code });
    assert.deepEqual(observed, batch);
  }
});

test('restart checks delayed and leased pending work, then rechecks an expired lease before writes', async () => {
  const { workerForStore } = require('../src/portable/worker');
  const { randomBytes } = require('node:crypto');
  const first = { ...source(registry), capture_order: 1 };
  const later = { ...source(single), capture_order: 2 };
  const rows = [first, later];
  const pending = { delivery_id: later.delivery_id, status: 'pending', attempts: 1,
    lease_until: new Date(5000), next_attempt_at: new Date(4000) };
  let current = 0, writes = 0;
  const write = () => { writes++; };
  const tx = {
    now: () => new Date(current),
    find(entity, where, opts) {
      if (entity === 'queue') {
        if (opts.order[0] === '-capture_order') return [later];
        const selected = where.available_at && current < +pending.lease_until ? [first] : rows;
        return selected.map(({ delivery_id, capture_order }) => ({ delivery_id, capture_order }));
      }
      if (entity === 'outbox') return rows.filter(row => where.delivery_id.includes(row.delivery_id));
      if (entity === 'progress' && !where.status) return [pending];
      return [];
    },
    insert: write, update: write, remove: write, replaceMany: write
  };
  const worker = workerForStore('mysql', { ...strict, eventRegistry: registry, integrityKey: randomBytes(32),
    keyId: 'v1', streamId: id(), serviceName: 'tests', retentionDays: 1, retentionPolicyVersion: 'v1' }, {
    readiness: async () => ready, transaction: work => work(tx)
  });
  try {
    const health = await worker.health();
    assert.equal(health.registryChecked, 2);
    assert.equal(health.code, mismatch);
    current = 6000;
    const outcome = await worker.runOnce();
    assert.equal(outcome.code, mismatch);
    assert.equal(outcome.succeeded, 0);
    assert.equal(outcome.quarantined, 0);
    assert.equal(writes, 0);
    assert.equal(pending.attempts, 1);
  } finally { await worker.close(); }
});

test('a missing registry cannot mask unsupported envelope and actor shapes', () => {
  const row = source(registry);
  const guard = registryGuard(strict);
  const configured = registryGuard({ ...strict, eventRegistry: registry });
  const recode = patch => {
    const intent_json = canonicalStringify({ ...JSON.parse(row.intent_json), ...patch });
    return { ...row, intent_json, content_hash: envelopeHash(3, intent_json) };
  };
  for (const patch of [{ extra: true }, { actor: { type: 'unsupported', id: id() } },
    { actor: { type: 'job', id: id(), extra: true } }, { actor: { type: 'anonymous', id: id() } },
    { actor: { type: 'user' } }, { actor: null }, { actor: [] }]) {
    const invalid = recode(patch);
    assert.equal(guard.conflict(invalid), undefined);
    assert.equal(configured.conflict(recode({ ...patch, definitionHash: 'a'.repeat(64) })), undefined);
    assert.throws(() => readStored(invalid, row.transaction_id, registry), { code: 'AUDIT_OUTBOX_STORED_CONTENT_INVALID' });
  }
  for (const type of ['user','service','system','job']) {
    assert.equal(guard.conflict(recode({ actor: { type, id: id() } })), mismatch);
  }
  const anonymous = createOutboxEventRegistry([{ ...definition, allowAnonymous: true }]);
  const valid = recode({ actor: { type: 'anonymous' }, definitionHash: JSON.parse(source(anonymous).intent_json).definitionHash });
  assert.equal(guard.conflict(valid), mismatch);
  assert.doesNotThrow(() => readStored(valid, row.transaction_id, anonymous));
});

test('portable registry accounting advances past stale hints with a separate bounded scan ceiling', async () => {
  const { workerForStore } = require('../src/portable/worker');
  const { randomBytes } = require('node:crypto');
  const active = source(registry);
  const stale = Array.from({ length: 256 }, (_, i) => ({ delivery_id: id(), status: i % 2 ? 'succeeded' : 'quarantined' }));
  let rows, visits;
  const tx = {
    find(entity, where, opts) {
      if (entity === 'queue') {
        if (opts.order[0] === '-capture_order') return [rows.at(-1)];
        const offset = opts.after?.[0] ?? 0;
        const page = rows.slice(offset, offset + opts.limit);
        visits += page.length;
        if (visits > 300) throw new Error('scan did not stop');
        return page;
      }
      if (entity === 'outbox') return where.delivery_id.includes(active.delivery_id) ? [active] : [];
      if (entity === 'progress') return stale.filter(r => where.delivery_id.includes(r.delivery_id));
      return [];
    }
  };
  const probe = async (sequence, eventRegistry) => {
    rows = sequence.map(({ delivery_id }, i) => ({ delivery_id, capture_order: i + 1 }));
    visits = 0;
    const worker = workerForStore('mysql', { ...strict, eventRegistry, registryScanLimit: 1, integrityKey: randomBytes(32),
      keyId: 'v1', streamId: id(), serviceName: 'tests', retentionDays: 1, retentionPolicyVersion: 'v1' }, {
      readiness: async () => ready, transaction: work => work(tx)
    });
    try { return await worker.health(); } finally { await worker.close(); }
  };
  const pair = stale.slice(0,2);
  assert.deepEqual(await probe([...pair, active]), { ...ready, ready: false, registryReady: false,
    registryStatus: 'incompatible', registryChecked: 1, code: mismatch });
  assert.deepEqual(await probe([active, ...pair], registry), { ...ready, registryReady: true,
    registryStatus: 'compatible', registryChecked: 1 });
  assert.equal((await probe(pair)).registryChecked, 0);
  assert.deepEqual(await probe([...stale, active]), { ...ready, ready: false, registryReady: false,
    registryStatus: 'incomplete', registryChecked: 0, code: 'AUDIT_WORKER_REGISTRY_INCOMPLETE' });
  assert.ok(visits <= 132);
});
