'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { prepareSelectedChanges, guardSelectedChanges } = require('../src/changes');
const { createAuditLogger, MemoryAuditTransport, verifyEvent, createAuditContext } = require('../src');
const { createPolicyRegistry } = require('../src/policy');

function field(path = 'profile.displayName', key = 'display', capture = 'names') { return { path, key, capture }; }
function update(overrides = {}) {
  return { kind: 'update', before: { profile: { displayName: 'earlier' } }, after: { profile: { displayName: 'later' } }, fields: [field()], ...overrides };
}
function policies(fields) {
  const registry = createPolicyRegistry();
  registry.register({ id: 'selected-changes', version: '1', rules: [{ id: 'updates', priority: 0, capture: 'required', match: { eventType: ['profile.updated'] }, fields }] });
  registry.activate('selected-changes', '1'); return registry;
}

test('selected diff defaults to changed names and facts without returning original snapshots or values', () => {
  const raw = update();
  const result = prepareSelectedChanges(raw);
  assert.deepEqual(result.changes, { fields: ['profile.displayName'] });
  assert.deepEqual(result.data.selectedChanges.display, { path: 'profile.displayName', change: 'updated', priorPresent: true, nextPresent: true });
  assert.equal(JSON.stringify(result).includes('earlier'), false);
  assert.equal(JSON.stringify(result).includes('later'), false);
  assert.equal(Object.isFrozen(result.data.selectedChanges.display), true);
  raw.after.profile.displayName = 'changed-after-preparation';
  assert.equal(JSON.stringify(result).includes('changed-after-preparation'), false);
  assert.deepEqual(prepareSelectedChanges(update({ after: { profile: { displayName: 'earlier' } } })).changes.fields, []);
});

test('missing and null differ; create/delete snapshots are explicit while unavailable update preimages reject', () => {
  const selected = [field('value', 'valueField', 'value')];
  const added = prepareSelectedChanges({ kind: 'create', after: { value: null }, fields: selected }, { allowValueCapture: true });
  assert.deepEqual(added.data.selectedChanges.valueField, { path: 'value', change: 'added', priorPresent: false, nextPresent: true, next: null });
  const removed = prepareSelectedChanges({ kind: 'delete', before: { value: 0 }, fields: selected }, { allowValueCapture: true });
  assert.deepEqual(removed.data.selectedChanges.valueField, { path: 'value', change: 'removed', priorPresent: true, nextPresent: false, prior: 0 });
  const missing = prepareSelectedChanges(update({ before: {}, after: {}, fields: selected }), { allowValueCapture: true });
  assert.deepEqual(missing.changes.fields, []);
  assert.throws(() => prepareSelectedChanges({ kind: 'update', after: {}, fields: [] }), /both snapshots/);
  assert.throws(() => prepareSelectedChanges({ kind: 'create', before: {}, after: {}, fields: [] }), /after snapshot/);
  assert.throws(() => prepareSelectedChanges({ kind: 'delete', before: {}, after: {}, fields: [] }), /before snapshot/);
});

test('scalar values require an explicit preparation opt-in and are bounded; mask/hash are final policy actions', () => {
  assert.throws(() => prepareSelectedChanges(update({ fields: [field('profile.displayName', 'display', 'value')] })), /opt-in/);
  const captured = prepareSelectedChanges(update({ fields: [field('profile.displayName', 'display', 'value')] }), { allowValueCapture: true });
  assert.equal(captured.data.selectedChanges.display.prior, 'earlier');
  assert.equal(captured.data.selectedChanges.display.next, 'later');
  assert.throws(() => prepareSelectedChanges(update({ fields: [field('profile.displayName', 'display', 'hash')] }), { allowValueCapture: true }), /capture mode/);
  assert.throws(() => prepareSelectedChanges(update({ after: { profile: { displayName: 'x'.repeat(513) } }, fields: [field('profile.displayName', 'display', 'value')] }), { allowValueCapture: true }), RangeError);
});

test('arrays and objects are atomic names/count summaries and never complete value snapshots', () => {
  const arrays = prepareSelectedChanges(update({ before: { roles: ['one'] }, after: { roles: ['two', 'three'] }, fields: [field('roles', 'roleList')] }));
  assert.deepEqual(arrays.data.selectedChanges.roleList, { path: 'roles', change: 'updated', priorPresent: true, nextPresent: true, priorCount: 1, nextCount: 2 });
  assert.equal(JSON.stringify(arrays).includes('three'), false);
  const objects = prepareSelectedChanges(update({ before: { profile: { displayName: 'one' } }, after: { profile: { displayName: 'two' } }, fields: [field('profile', 'profileField')] }));
  assert.deepEqual(objects.changes.fields, ['profile']);
  assert.equal(JSON.stringify(objects).includes('two'), false);
  for (const path of ['roles', 'profile']) {
    assert.throws(() => prepareSelectedChanges(update({ before: { roles: [], profile: {} }, after: { roles: ['x'], profile: { changed: true } }, fields: [field(path, 'selected', 'value')] }), { allowValueCapture: true }), /scalar leaves/);
  }
  assert.throws(() => prepareSelectedChanges(update({ before: { items: [{}] }, after: { items: [{}] }, fields: [field('items.value', 'selected')] })), /traverse arrays/);
});

test('bulk facts are bounded declared summaries without per-item or before/after capture', () => {
  const bulk = prepareSelectedChanges({ kind: 'bulk', fields: [field('profile.status', 'status')], bulk: { kind: 'update', count: 23 } });
  assert.deepEqual(bulk.changes.fields, ['profile.status']);
  assert.deepEqual(bulk.bulk, { kind: 'update', count: 23 });
  assert.deepEqual(bulk.data.selectedChanges.summary, bulk.bulk);
  for (const count of [-1, 1.5, 1000001, '2']) assert.throws(() => prepareSelectedChanges({ kind: 'bulk', fields: [], bulk: { kind: 'update', count } }), TypeError);
  assert.throws(() => prepareSelectedChanges({ kind: 'bulk', before: {}, fields: [], bulk: { kind: 'update', count: 1 } }), TypeError);
  assert.throws(() => prepareSelectedChanges({ kind: 'bulk', fields: [field('value', 'selected', 'value')], bulk: { kind: 'update', count: 1 } }, { allowValueCapture: true }), TypeError);
});

test('mandatory secret containers are skipped before recursion and protected paths cannot be selected', () => {
  let invoked = 0;
  const before = { profile: {} };
  const after = { profile: {} };
  Object.defineProperty(after.profile, 'access_token', { enumerable: true, get() { invoked++; throw new Error('synthetic-secret'); } });
  after.profile['client-secret'] = { nested: 'synthetic-secret' };
  const hiddenCycle = {}; hiddenCycle.self = hiddenCycle;
  after.profile.credentials = hiddenCycle;
  const selected = prepareSelectedChanges({ kind: 'update', before, after, fields: [field('profile', 'profileField')] });
  assert.deepEqual(selected.changes.fields, []);
  assert.equal(JSON.stringify(selected).includes('synthetic-secret'), false);
  assert.equal(invoked, 0);
  for (const path of ['password', 'profile.access_token', 'profile.credentials.nested', '__proto__.value', 'profile.constructor', 'items.0.value', 'items.*.value']) {
    assert.throws(() => prepareSelectedChanges(update({ fields: [field(path, 'selected')] })), TypeError);
  }
});

test('selected getters/toJSON/proxies/cycles and unbounded work reject without executing application serialization', () => {
  let invoked = 0;
  const accessor = { profile: {} };
  Object.defineProperty(accessor.profile, 'displayName', { enumerable: true, get() { invoked++; return 'secret'; } });
  assert.throws(() => prepareSelectedChanges(update({ after: accessor })), TypeError);
  const serializer = { displayName: 'new', toJSON() { invoked++; return 'secret'; } };
  assert.throws(() => prepareSelectedChanges(update({ after: { profile: serializer }, fields: [field('profile', 'profileField')] })), TypeError);
  const proxy = new Proxy({}, { get() { invoked++; return 'secret'; } });
  assert.throws(() => prepareSelectedChanges(update({ after: proxy })), TypeError);
  const cycle = {}; cycle.self = cycle;
  assert.throws(() => prepareSelectedChanges(update({ after: { profile: cycle }, fields: [field('profile', 'profileField')] })), TypeError);
  assert.throws(() => prepareSelectedChanges(update({ fields: Array.from({ length: 101 }, (_, index) => field(`field${index}`, `key${index}`)) })), TypeError);
  assert.throws(() => prepareSelectedChanges(update({ fields: [field(), field()] })), TypeError);
  assert.throws(() => prepareSelectedChanges(update({ after: { profile: { displayName: 'x'.repeat(262145) } } })), RangeError);
  assert.equal(invoked, 0);
});

test('preparation never authorizes persistence; the logger requires a policy for its reserved selected-change namespace', async () => {
  const transport = new MemoryAuditTransport();
  const logger = createAuditLogger({ transport, integrityKey: Buffer.alloc(32, 23) });
  const prepared = prepareSelectedChanges(update({ fields: [field('profile.displayName', 'display', 'value')] }), { allowValueCapture: true });
  await assert.rejects(logger.log({ eventType: 'profile.updated', data: prepared.data }), /policy/iu);
  assert.equal(transport.records.length, 0);
  await logger.close();
});

test('the reserved namespace rejects fabricated structures and preserves default/additive source privacy across aliases', async () => {
  for (const data of [{ selectedChanges: { arbitrary: 'unstructured-value' } },
    { selectedChanges: { field: { path: 'password', change: 'added', priorPresent: false, nextPresent: true, next: 'synthetic-secret' } } },
    { selectedChanges: { field: { path: 'status', change: 'added', priorPresent: true, nextPresent: true, next: 'value' } } }]) {
    assert.throws(() => guardSelectedChanges(data), TypeError);
  }
  const storage = new MemoryAuditTransport();
  const logger = createAuditLogger({ transport: storage, integrityKey: Buffer.alloc(32, 25), policyRegistry: policies([
    { path: 'data.selectedChanges.selected.next', action: 'allow' }
  ]), redaction: { redactKeys: ['internalCredential'], hashKeys: ['customerReference'] } });
  for (const source of ['internalCredential', 'customerReference', 'email']) {
    const prepared = prepareSelectedChanges({ kind: 'create', after: { [source]: 'synthetic-sensitive-value' }, fields: [field(source, 'selected', 'value')] }, { allowValueCapture: true });
    await assert.rejects(logger.log({ eventType: 'profile.updated', data: prepared.data }), /redaction|pseudonymization/u);
  }
  assert.equal(storage.records.length, 0);
  const names = prepareSelectedChanges({ kind: 'create', after: { email: 'synthetic-sensitive-value' }, fields: [field('email', 'selected')] });
  assert.doesNotThrow(() => guardSelectedChanges(names.data));
  await logger.close();
});

test('actual matched policy independently controls selected scalar capture and hash isolation at the bound adapter boundary', async () => {
  const storage = new MemoryAuditTransport();
  const key = Buffer.alloc(32, 24);
  const registry = policies([
    { path: 'data.selectedChanges.reference.next', action: 'hash' },
    { path: 'data.selectedChanges.display.next', action: 'mask' }
  ]);
  const logger = createAuditLogger({ transport: storage, integrityKey: key, policyRegistry: registry });
  const context = createAuditContext();
  const bound = context.bind(logger);
  const prepared = prepareSelectedChanges({ kind: 'update', before: { reference: 'old-identifier', display: 'earlier-name' },
    after: { reference: 'synthetic-identifier', display: 'synthetic-private-name' },
    fields: [field('reference', 'reference', 'value'), field('display', 'display', 'value')] }, { allowValueCapture: true });
  const records = [];
  for (const tenantId of ['tenant-a', 'tenant-b']) {
    await context.run({ tenantId, actor: { type: 'user', id: 'opaque-actor' }, correlationId: 'request-1' }, async () => {
      records.push(await bound.log({ eventType: 'profile.updated', operation: { kind: 'update', phase: 'statement', result: 'success',
        occurredAt: '2026-12-09T00:00:00Z', changes: prepared.changes }, data: prepared.data }));
    });
  }
  assert.match(records[0].data.selectedChanges.reference.next, /^hmac:[a-f0-9]{64}$/u);
  assert.notEqual(records[0].data.selectedChanges.reference.next, records[1].data.selectedChanges.reference.next);
  assert.equal(records[0].data.selectedChanges.display.next, '[MASKED]');
  assert.deepEqual(records[0].operation.changes.fields, ['reference', 'display']);
  for (const marker of ['old-identifier', 'synthetic-identifier', 'earlier-name', 'synthetic-private-name']) assert.equal(JSON.stringify(storage.records).includes(marker), false);
  assert.equal(storage.records.every((event) => verifyEvent(event, key)), true);
  await logger.close();
  // Even prepared values disappear when no matched policy directive approves them.
  const denied = createAuditLogger({ transport: new MemoryAuditTransport(), integrityKey: key, policyRegistry: policies([]) });
  const minimal = await denied.log({ eventType: 'profile.updated', data: prepared.data });
  assert.equal(minimal.data, null);
  await denied.close();
});
