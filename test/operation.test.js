'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeOperation } = require('../src/operation');

function operation(overrides = {}) {
  return { kind: 'update', phase: 'statement', result: 'success', occurredAt: '2026-12-09T12:30:00.123+05:30',
    id: 'operation-1', sourceId: 'accounts-db', ...overrides };
}

test('explicit operation facts normalize business occurrence time independently and snapshot only selected field names', () => {
  const raw = operation({ sensitivity: 'confidential', dataCategories: ['account', 'contact'], changes: { fields: ['profile.name', 'roles'] } });
  const normalized = normalizeOperation(raw);
  assert.equal(normalized.occurredAt, '2026-12-09T07:00:00.123Z');
  assert.equal(normalized.phase, 'statement');
  assert.equal(normalized.result, 'success');
  assert.equal(Object.isFrozen(normalized.changes.fields), true);
  raw.changes.fields[0] = 'different';
  raw.dataCategories.push('personal');
  assert.deepEqual(normalized.changes.fields, ['profile.name', 'roles']);
  assert.deepEqual(normalized.dataCategories, ['account', 'contact']);
  assert.equal(normalizeOperation(undefined), undefined);
});

test('the declared operation vocabulary covers business and security boundaries without implying capture', () => {
  for (const kind of ['create', 'update', 'delete', 'authentication', 'authorization', 'permission_change', 'admin', 'export', 'share']) {
    assert.equal(normalizeOperation(operation({ kind })).kind, kind);
  }
  assert.equal(normalizeOperation(operation({ kind: 'read', sensitivity: 'restricted' })).kind, 'read');
  assert.throws(() => normalizeOperation(operation({ kind: 'read' })), TypeError);
  assert.throws(() => normalizeOperation(operation({ kind: 'read', sensitivity: 'public' })), TypeError);
  assert.throws(() => normalizeOperation(operation({ kind: 'raw' })), TypeError);
});

test('attempt and unknown phases cannot invent resolved outcomes; statement success never becomes commit', () => {
  for (const phase of ['attempt', 'unknown']) {
    assert.equal(normalizeOperation(operation({ phase, result: 'unknown' })).result, 'unknown');
    for (const result of ['success', 'failure', 'denied', 'error']) assert.throws(() => normalizeOperation(operation({ phase, result })), TypeError);
  }
  for (const result of ['success', 'failure', 'denied', 'error', 'unknown']) {
    assert.equal(normalizeOperation(operation({ phase: 'statement', result })).result, result);
  }
  assert.equal(normalizeOperation(operation({ transactionId: 'tx-1' })).phase, 'statement');
  assert.throws(() => normalizeOperation(operation({ phase: undefined })), TypeError);
  assert.throws(() => normalizeOperation(operation({ result: undefined })), TypeError);
});

test('commit and rollback evidence require explicit transaction identity and consistent business result', () => {
  const committed = normalizeOperation(operation({ phase: 'commit', transactionId: 'tx-1' }), 'success');
  assert.equal(committed.phase, 'commit');
  const rolledBack = normalizeOperation(operation({ phase: 'rollback', result: 'failure', transactionId: 'tx-1' }), 'failure');
  assert.equal(rolledBack.phase, 'rollback');
  for (const phase of ['commit', 'rollback']) {
    const result = phase === 'commit' ? 'success' : 'failure';
    assert.throws(() => normalizeOperation(operation({ phase, result })), TypeError);
    for (const other of ['success', 'failure', 'denied', 'error', 'unknown'].filter((item) => item !== result)) {
      assert.throws(() => normalizeOperation(operation({ phase, result: other, transactionId: 'tx-1' })), TypeError);
    }
  }
  assert.throws(() => normalizeOperation(operation(), 'unknown'), /contradicts/);
});

test('bulk summaries are bounded and cannot retain per-item data or apply to a non-bulk operation', () => {
  for (const kind of ['create', 'read', 'update', 'delete', 'mixed']) {
    const normalized = normalizeOperation(operation({ kind: 'bulk', sensitivity: 'restricted', bulk: { kind, count: 0 } }));
    assert.deepEqual(normalized.bulk, { kind, count: 0 });
  }
  assert.throws(() => normalizeOperation(operation({ kind: 'bulk' })), TypeError);
  assert.throws(() => normalizeOperation(operation({ bulk: { kind: 'update', count: 1 } })), TypeError);
  for (const count of [-1, 0.5, 1000001, Infinity, '1', null]) {
    assert.throws(() => normalizeOperation(operation({ kind: 'bulk', bulk: { kind: 'update', count } })), TypeError);
  }
  assert.throws(() => normalizeOperation(operation({ kind: 'bulk', bulk: { kind: 'update', count: 1, items: ['synthetic-secret'] } })), TypeError);
});

test('operation allowlists, path constraints and bounds reject unsupported evidence without payload echo', () => {
  const secret = 'synthetic-secret-must-not-reach-errors';
  for (const extra of [{ correlationId: secret }, { before: secret }, { after: secret }, { transaction: { arbitrary: secret } }]) {
    assert.throws(() => normalizeOperation(operation(extra)), (error) => error instanceof TypeError && !error.message.includes(secret));
  }
  for (const field of ['', 'a..b', '__proto__.value', 'profile.constructor.id', 'prototype', 'users.0.name', 'users.*.name', 'a'.repeat(201)]) {
    assert.throws(() => normalizeOperation(operation({ changes: { fields: [field] } })), TypeError);
  }
  for (const fields of [['a', 'a'], Array.from({ length: 101 }, (_, index) => `field${index}`), ['a', null]]) {
    assert.throws(() => normalizeOperation(operation({ changes: { fields } })), TypeError);
  }
  assert.throws(() => normalizeOperation(operation({ changes: { fields: ['a'], values: secret } })), TypeError);
  for (const categories of [['account', 'account'], ['not a label'], Array(33).fill('category')]) {
    assert.throws(() => normalizeOperation(operation({ dataCategories: categories })), TypeError);
  }
  for (const id of ['', ' x', 'x\n', 'x'.repeat(201), null, 1]) assert.throws(() => normalizeOperation(operation({ id })), TypeError);
  for (const occurredAt of ['2026-02-30T00:00:00Z', '2026-12-09', null, new Date(NaN)]) assert.throws(() => normalizeOperation(operation({ occurredAt })), TypeError);
  const largeFields = Array.from({ length: 100 }, (_, index) => `field${index}.${'a'.repeat(64)}.${'b'.repeat(64)}.${'c'.repeat(48)}`);
  assert.throws(() => normalizeOperation(operation({ changes: { fields: largeFields } })), RangeError);
});

test('normalization rejects executable values, hidden properties and prototype keys without invocation', () => {
  let invoked = 0;
  const getter = operation();
  Object.defineProperty(getter, 'result', { enumerable: true, get() { invoked++; return 'success'; } });
  assert.throws(() => normalizeOperation(getter), TypeError);
  const fields = [];
  Object.defineProperty(fields, '0', { enumerable: true, get() { invoked++; return 'secret'; } });
  assert.throws(() => normalizeOperation(operation({ changes: { fields } })), TypeError);
  assert.throws(() => normalizeOperation(operation({ toJSON() { invoked++; return {}; } })), TypeError);
  const date = new Date('2026-12-09T00:00:00Z');
  Object.defineProperty(date, 'toJSON', { value() { invoked++; return 'secret'; } });
  assert.equal(normalizeOperation(operation({ occurredAt: date })).occurredAt, '2026-12-09T00:00:00.000Z');
  const hidden = operation();
  Object.defineProperty(hidden, 'unrecognized', { value: 'secret' });
  assert.throws(() => normalizeOperation(hidden), TypeError);
  assert.throws(() => normalizeOperation(Object.assign(operation(), JSON.parse('{"__proto__":{"secret":1}}'))), TypeError);
  const symbol = operation();
  symbol[Symbol('hidden')] = 'secret';
  assert.throws(() => normalizeOperation(symbol), TypeError);
  const cyclic = operation();
  cyclic.changes = { fields: [cyclic] };
  assert.throws(() => normalizeOperation(cyclic), TypeError);
  assert.equal(invoked, 0);
});
