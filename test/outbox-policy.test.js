'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { createPolicyRegistry } = require('../src/policy');
const { createPostgresOutbox } = require('../src/delivery/postgres-outbox');
const { createPolicyBoundPostgresOutbox, createPostgresOutboxPolicyResolver, normalizeOutboxPolicyBinding,
  isOutboxPolicyAdmission, isOutboxPolicyResolver, isOutboxPolicyError } = require('../src/delivery/policy-bound-outbox');

function request(overrides = {}) {
  return { transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() }, correlationId: randomUUID(),
    intent: { deliveryId: randomUUID(), occurredAt: '2026-12-09T00:00:00Z', kind: 'update', result: 'success' }, ...overrides };
}
function policy(version = '1', capture = 'required') {
  return { id: 'business-events', version, rules: [{ id: 'updates', priority: 10, match: { eventType: ['audit.outbox.update'] }, capture }] };
}
function history() {
  const registry = createPolicyRegistry(); const revisions = []; const credentials = Object.freeze({ token: 'synthetic-private-policy-credential' });
  let reads = 0;
  return { credentials, registry, get reads() { return reads; },
    activate(configuration) {
      const snapshot = registry.register(configuration); registry.activate(snapshot.id, snapshot.version);
      const reference = Object.freeze({ revision: revisions.length + 1, revisionId: randomUUID(), contentHash: snapshot.contentHash });
      revisions.push(reference); return reference;
    },
    loader: { async load(provided) {
      reads++; if (provided !== credentials) throw new Error('synthetic-private-policy-credential');
      return { registry, revisions: [...revisions] };
    } }
  };
}
function fakePool() {
  const state = { rows: new Map(), connects: 0, business: 0 };
  return { state, pool: { async connect() {
    state.connects++; let rows; let business;
    return { async query(sql, values = []) {
      if (sql === 'BEGIN' || sql === 'BEGIN ISOLATION LEVEL READ COMMITTED') { rows = new Map(state.rows); business = state.business; return { command: 'BEGIN' }; }
      if (sql === 'ROLLBACK') { rows = null; return { command: 'ROLLBACK' }; }
      if (sql === 'COMMIT') { state.rows = rows; state.business = business; return { command: 'COMMIT' }; }
      if (typeof sql === 'object') { business++; return { command: 'SELECT', rows: [] }; }
      if (sql.includes('INSERT INTO')) {
        const [delivery_id, transaction_id, is_primary, content_hash, intent_json] = values;
        if (rows.has(delivery_id)) return { rowCount: 0, rows: [] };
        rows.set(delivery_id, { delivery_id, transaction_id, is_primary, content_hash, intent_json });
        return { rowCount: 1, rows: [{ delivery_id, queued_id: delivery_id }] };
      }
      if (sql.startsWith('SELECT')) {
        const visible = rows ?? state.rows;
        return { rows: [...visible.values()].filter((row) => sql.includes('WHERE delivery_id') ? row.delivery_id === values[0] || (row.transaction_id === values[1] && row.is_primary) : row.transaction_id === values[0]) };
      }
      assert.fail('Unexpected fixture query');
    }, release() {} };
  } } };
}
function bound(configuration, fixture, reference, overrides = {}) {
  return createPolicyBoundPostgresOutbox({ pool: fixture.pool, policyHistory: configuration.loader,
    policyCredentials: configuration.credentials, policyRevision: reference, ...overrides });
}

test('capture binds one immutable historical revision before work and exact replay survives later policy activation', async () => {
  const configuration = history(); const reference = configuration.activate(policy()); const fixture = fakePool();
  const outbox = bound(configuration, fixture, reference);
  const input = request();
  const result = await outbox.transaction(input, async (transaction) => {
    assert.equal(configuration.reads, 1);
    configuration.activate(policy('2', 'exclude'));
    await transaction.query('SELECT $1', ['synthetic-business-parameter']);
    await transaction.capture({ ...input.intent, deliveryId: randomUUID() });
  });
  assert.equal(result.status, 'committed');
  for (const row of fixture.state.rows.values()) {
    const envelope = JSON.parse(row.intent_json);
    assert.equal(envelope.version, 2); assert.equal(envelope.policyBinding.revision, 1);
    assert.equal(envelope.policyBinding.contentHash, reference.contentHash);
    assert.equal(envelope.policyBinding.capture, 'required');
    assert.equal(row.intent_json.includes('synthetic-business-parameter'), false);
    assert.equal(row.intent_json.includes('synthetic-private-policy-credential'), false);
    assert.equal(row.intent_json.includes('rules'), false);
  }
  const restarted = bound(configuration, fixture, reference);
  assert.equal((await restarted.transaction(input, () => assert.fail('Committed business work repeated'))).status, 'already_committed');
  assert.equal((await restarted.reconcile(input)).status, 'committed');
  assert.equal(fixture.state.business, 1);
  // A pinned outbox caches its verified immutable selection across transactions and reconciliations.
  const readsAfterWarmup = configuration.reads;
  await restarted.transaction(request(), () => {});
  await restarted.reconcile(input);
  assert.equal(configuration.reads, readsAfterWarmup);
});

test('exclusion blocks primary work before the pool and additional exclusion rolls back its transaction', async () => {
  const configuration = history();
  const reference = configuration.activate({ id: 'business-events', version: '1', rules: [
    { id: 'updates', priority: 10, match: { eventType: ['audit.outbox.update'] }, capture: 'required' },
    { id: 'excluded-deletes', priority: 10, match: { eventType: ['audit.outbox.delete'] }, capture: 'exclude' }
  ] });
  const fixture = fakePool(); const outbox = bound(configuration, fixture, reference);
  const input = request();
  await assert.rejects(outbox.transaction({ ...input, intent: { ...input.intent, kind: 'delete' } }, () => assert.fail('Excluded work ran')), { code: 'AUDIT_OUTBOX_POLICY_REJECTED' });
  assert.equal(fixture.state.connects, 0);
  await assert.rejects(outbox.transaction(input, async (transaction) => {
    await transaction.query('SELECT $1', ['synthetic-business-parameter']);
    await transaction.capture({ ...input.intent, deliveryId: randomUUID(), kind: 'delete' });
  }));
  assert.equal(fixture.state.rows.size, 0); assert.equal(fixture.state.business, 0);
});

test('resolver preloads authorized history and verifies the captured decision instead of the currently active policy', async () => {
  const configuration = history(); const reference = configuration.activate(policy()); const fixture = fakePool();
  await bound(configuration, fixture, reference).transaction(request(), () => {});
  const envelope = JSON.parse([...fixture.state.rows.values()][0].intent_json);
  const resolver = createPostgresOutboxPolicyResolver({ policyHistory: configuration.loader, policyCredentials: configuration.credentials });
  assert.equal(isOutboxPolicyResolver(resolver), true);
  await assert.rejects(resolver(envelope), { code: 'AUDIT_OUTBOX_POLICY_NOT_READY' });
  configuration.activate(policy('2', 'exclude'));
  await resolver.ready();
  const reads = configuration.reads;
  const decision = await resolver(envelope);
  assert.equal(decision.policy.version, '1'); assert.equal(decision.capture, 'required'); assert.equal(decision.activationSequence, 1);
  assert.equal(configuration.reads, reads, 'resolution does not acquire a database connection');
  assert.equal(Object.isFrozen(decision), true);
  for (const override of [{ decisionHash: '0'.repeat(64) }, { contentHash: '0'.repeat(64) }, { policyVersion: '2' }, { capture: 'include' }]) {
    await assert.rejects(resolver({ ...envelope, policyBinding: { ...envelope.policyBinding, ...override } }), { code: 'AUDIT_OUTBOX_POLICY_BINDING_INVALID' });
  }
  assert.equal(await resolver({ version: 1 }), undefined, 'old intents do not acquire retroactive policy claims');
});

test('a post-preload new revision is an explicit refreshable cache miss rather than an invalid source', async () => {
  const configuration = history(); const first = configuration.activate(policy()); const fixture = fakePool();
  const resolver = createPostgresOutboxPolicyResolver({ policyHistory: configuration.loader, policyCredentials: configuration.credentials });
  await resolver.ready();
  const second = configuration.activate(policy('2'));
  await bound(configuration, fixture, second).transaction(request(), () => {});
  const envelope = JSON.parse([...fixture.state.rows.values()][0].intent_json);
  await assert.rejects(resolver(envelope), (error) => isOutboxPolicyError(error) && error.code === 'AUDIT_OUTBOX_POLICY_REVISION_NOT_LOADED');
  await resolver.ready();
  assert.equal((await resolver(envelope)).activationSequence, second.revision);
  assert.notEqual(first.contentHash, second.contentHash);
});

test('history authorization, revision mismatches and caller-forged hooks fail closed without raw credentials or persistence', async () => {
  const configuration = history(); const reference = configuration.activate(policy()); const fixture = fakePool();
  const unauthorized = bound(configuration, fixture, reference, { policyCredentials: {} });
  await assert.rejects(unauthorized.transaction(request(), () => assert.fail('Unauthorized work ran')), (error) =>
    error.code === 'AUDIT_OUTBOX_POLICY_REJECTED' && !`${error.message} ${JSON.stringify(error)}`.includes('synthetic-private-policy-credential'));
  await assert.rejects(bound(configuration, fixture, { ...reference, contentHash: '0'.repeat(64) }).transaction(request(), () => {}), { code: 'AUDIT_OUTBOX_POLICY_REJECTED' });
  assert.equal(fixture.state.connects, 0);
  assert.throws(() => createPolicyBoundPostgresOutbox({ pool: fixture.pool, policyHistory: configuration.loader }), TypeError);
  assert.throws(() => createPostgresOutbox({ pool: fixture.pool, policyAdmission: { begin() {} } }), TypeError);
  assert.equal(isOutboxPolicyAdmission({ begin() {} }), false);
  assert.equal(isOutboxPolicyResolver(async () => ({})), false);
});

test('binding validation rejects unknown, unsafe, hidden and executable fields without invoking getters', () => {
  const binding = { version: 1, revision: 1, revisionId: randomUUID(), policyId: 'business', policyVersion: '1',
    contentHash: 'a'.repeat(64), decisionHash: 'b'.repeat(64), capture: 'required' };
  assert.equal(Object.isFrozen(normalizeOutboxPolicyBinding(binding)), true);
  for (const changed of [{ ...binding, capture: 'exclude' }, { ...binding, revision: 0 }, { ...binding, payload: 'synthetic-secret' },
    { ...binding, policyId: 'x'.repeat(101) }, { ...binding, decisionHash: 'short' }]) assert.throws(() => normalizeOutboxPolicyBinding(changed), TypeError);
  let invoked = false; const getter = { ...binding };
  Object.defineProperty(getter, 'contentHash', { enumerable: true, get() { invoked = true; return 'a'.repeat(64); } });
  assert.throws(() => normalizeOutboxPolicyBinding(getter), TypeError);
  const hidden = { ...binding }; Object.defineProperty(hidden, 'secret', { value: 'synthetic-secret' });
  assert.throws(() => normalizeOutboxPolicyBinding(hidden), TypeError);
  assert.equal(invoked, false);
});
