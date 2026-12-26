'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildPostgresLifecycleSchema, createPostgresLifecycle } = require('../src/lifecycle/postgres');

function config(overrides = {}) {
  return { pool: { async connect() { assert.fail('Database access was not expected'); } }, authorize: () => true, verify: () => true, ...overrides };
}
function hold(overrides = {}) { return { tenantId: 'tenant-a', holdId: 'hold-1', policyVersion: 'retention-1', reasonCode: 'review', ...overrides }; }
function purge(overrides = {}) { return { tenantId: 'tenant-a', runId: 'run-1', cutoff: '2026-12-01T00:00:00Z', limit: 10, policyVersion: 'retention-1', reasonCode: 'expiry', ...overrides }; }

test('lifecycle requires separate authorization, verification and dedicated transaction clients', () => {
  assert.throws(() => createPostgresLifecycle({}), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ verify: undefined })), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ authorize: undefined })), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ pool: { query() {} } })), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ timeoutMs: 0 })), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ lockTimeoutMs: 6000 })), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ maxEventBytes: 0 })), TypeError);
  assert.throws(() => createPostgresLifecycle(config({ maxEventBytes: 16 * 1024 * 1024 + 1 })), TypeError);
  assert.equal(Object.isFrozen(createPostgresLifecycle(config({ maxEventBytes: 512 * 1024 }))), true);
  assert.equal(Object.isFrozen(createPostgresLifecycle(config())), true);
});

test('invalid or unbounded tenant jobs reject before authorization or database access', async () => {
  let authorized = 0;
  const manager = createPostgresLifecycle(config({ authorize() { authorized++; return true; } }));
  for (const overrides of [{ tenantId: '' }, { limit: 0 }, { limit: 1001 }, { limit: 0.5 }, { limit: undefined },
    { cutoff: '2026-02-30T00:00:00Z' }, { cutoff: '2026-12-01' }, { runId: '' }, { reasonCode: 'raw message with secrets' },
    { filter: { $ne: null } }, { global: true }]) await assert.rejects(manager.purge(purge(overrides)), TypeError);
  const getter = purge(); let invoked = false;
  Object.defineProperty(getter, 'tenantId', { enumerable: true, get() { invoked = true; return 'tenant-a'; } });
  await assert.rejects(manager.purge(getter), TypeError);
  assert.equal(invoked, false);
  assert.equal(authorized, 0);
});

test('denied and failing authorization remains sanitized and cannot reach the maintenance database', async () => {
  const secret = 'synthetic-secret-driver-message';
  for (const authorize of [() => false, () => ({ allowed: true }), () => { throw new Error(secret); }]) {
    const manager = createPostgresLifecycle(config({ authorize }));
    await assert.rejects(manager.placeHold(hold(), {}), (error) => error.code === 'AUDIT_LIFECYCLE_UNAUTHORIZED' && !String(error).includes(secret));
  }
  const manager = createPostgresLifecycle(config({ authorize: ({ tenantId }, token) => tenantId === token.tenantId }));
  await assert.rejects(manager.purge(purge(), { tenantId: 'tenant-b' }), { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' });
});

test('hold values bind separately, use a transaction advisory lock and append immutable evidence without touching audit events', async () => {
  const calls = [];
  const rows = [];
  let releases = 0;
  const manager = createPostgresLifecycle(config({ schemaName: 'scope', tableName: 'events', pool: { async connect() {
    return { async query(sql, values) {
      calls.push({ sql, values });
      if (sql.startsWith('SELECT kind')) return { rows };
      if (sql.startsWith('INSERT')) rows.push({ kind: values[3], evidence_json: values[6] });
      return { rows: [], rowCount: 1 };
    }, release() { releases++; } };
  } } }));
  const tenantId = "tenant-' OR 1=1 --";
  const placed = await manager.placeHold(hold({ tenantId }));
  assert.equal(placed.tenantId, tenantId);
  assert.equal(Object.isFrozen(placed), true);
  assert.equal(calls.some((call) => call.sql.includes(tenantId)), false);
  assert.deepEqual(calls.find((call) => call.sql.includes('pg_advisory_xact_lock')).values, ['auditweaver:lifecycle:v1:scope.events']);
  assert.equal(calls[0].sql, 'BEGIN ISOLATION LEVEL READ COMMITTED');
  assert.equal(calls.at(-1).sql, 'COMMIT');
  assert.equal(calls.some((call) => /UPDATE|DELETE/u.test(call.sql)), false);
  assert.equal(releases, 1);
});

test('released hold references cannot be reused to falsely acknowledge a newly active hold', async () => {
  const prior = hold();
  const manager = createPostgresLifecycle(config({ pool: { async connect() {
    return { async query(sql) {
      if (sql.startsWith('SELECT kind')) return { rows: [{ kind: 'hold', evidence_json: JSON.stringify({ ...prior, target: 'public.audit_events', kind: 'hold' }) },
        { kind: 'release', evidence_json: '{}' }] };
      return { rows: [] };
    }, release() {} };
  } } }));
  await assert.rejects(manager.placeHold(hold()), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
});

test('database and release failures expose no raw messages; authorization and connect waits are bounded', async () => {
  const secret = 'synthetic-secret-sql-parameters';
  const manager = createPostgresLifecycle(config({ pool: { async connect() {
    return { async query() { throw new Error(secret); }, release() { throw new Error(secret); } };
  } } }));
  await assert.rejects(manager.placeHold(hold()), (error) => error.code === 'AUDIT_LIFECYCLE_UNKNOWN' && !String(error).includes(secret));
  const noConnection = createPostgresLifecycle(config({ timeoutMs: 100, lockTimeoutMs: 100, pool: { connect: () => new Promise(() => {}) } }));
  await assert.rejects(noConnection.placeHold(hold()), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
  const noAuthorization = createPostgresLifecycle(config({ timeoutMs: 100, lockTimeoutMs: 100, authorize: () => new Promise(() => {}) }));
  await assert.rejects(noAuthorization.purge(purge()), { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' });
});

test('migration schema rejects arbitrary identifiers and protects ledger update/delete/truncate through immutable triggers', () => {
  for (const key of ['schemaName', 'registryTable']) {
    assert.throws(() => buildPostgresLifecycleSchema({ [key]: 'x; DROP TABLE users' }), TypeError);
  }
  const ddl = buildPostgresLifecycleSchema({ schemaName: 'scope', registryTable: 'lifecycle' });
  assert.match(ddl, /BEFORE UPDATE OR DELETE/u);
  assert.match(ddl, /BEFORE TRUNCATE/u);
  assert.match(ddl, /run_terminal/u);
  assert.match(ddl, /evidence_json/u);
  assert.equal(ddl.includes('audit_events'), false);
});
