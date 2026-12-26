'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('../src/delivery/postgres-worker');

function options(pool = { async connect() { throw new Error('not configured'); } }) {
  return { pool, streamId: randomUUID(), integrityKey: randomBytes(32), keyId: 'worker-key-1',
    serviceName: 'worker-test', retentionDays: 180, retentionPolicyVersion: 'retention-v1' };
}

test('worker schema binds state to stable delivery and stream identities with explicit bounded claim metadata', () => {
  const schema = buildPostgresOutboxWorkerSchema({ schemaName: 'worker_schema', progressTableName: 'progress', streamTableName: 'streams' });
  for (const field of ['delivery_id UUID PRIMARY KEY', 'lease_token UUID', 'lease_until TIMESTAMPTZ',
    'prepared_json TEXT', 'attempts INTEGER', 'next_attempt_at TIMESTAMPTZ', 'last_code VARCHAR', 'event_hash CHAR', 'stream_id UUID PRIMARY KEY']) {
    assert(schema.includes(field), field);
  }
  assert.match(schema, /status IN \('pending','succeeded','quarantined'\)/u);
  assert.match(schema, /9007199254740991/u);
  for (const field of ['schemaName', 'progressTableName', 'streamTableName']) {
    for (const value of ['', 'a;DROP', 'schema.table', 'x'.repeat(41)]) {
      assert.throws(() => buildPostgresOutboxWorkerSchema({ [field]: value }), TypeError);
    }
  }
});

test('worker requires explicit strong signing and retention configuration before any connection', () => {
  let connects = 0;
  const pool = { async connect() { connects++; throw new Error(); } };
  for (const changed of [
    { streamId: 'not-a-uuid' }, { integrityKey: randomBytes(16) }, { keyId: '' }, { serviceName: '' },
    { retentionDays: 0 }, { retentionDays: Infinity }, { retentionDays: 1.5 }, { retentionPolicyVersion: '' },
    { maxEvents: 0 }, { maxEvents: 1001 }, { maxBytes: 4095 }, { maxBytes: 17 * 1024 * 1024 },
    { maxAttempts: 0 }, { maxAttempts: 101 }, { leaseMs: 99 }, { maxElapsedMs: 0 },
    { baseDelayMs: 100, maxDelayMs: 99 }, { now: '2026-12-09' }, { auditTableName: 'bad;name' },
    { statementTimeoutMs: 0 }, { lockTimeoutMs: -1 }
  ]) assert.throws(() => createPostgresOutboxWorker({ ...options(pool), ...changed }), TypeError);
  assert.equal(connects, 0);
});

test('worker applies optional statementTimeoutMs and lockTimeoutMs transaction-locally', async () => {
  const calls = [];
  const worker = createPostgresOutboxWorker({
    ...options({ async connect() {
      return { async query(sql, values) {
        calls.push({ sql, values });
        if (sql === 'BEGIN' || sql === 'BEGIN ISOLATION LEVEL READ COMMITTED') return { command: 'BEGIN' };
        if (sql === 'COMMIT') return { command: 'COMMIT' };
        return { rows: [], rowCount: 0 };
      }, release() {} };
    } }),
    statementTimeoutMs: 5000, lockTimeoutMs: 2000
  });
  const result = await worker.runOnce();
  assert.equal(result.unknown, 0);
  assert.equal(calls[0].sql, 'BEGIN ISOLATION LEVEL READ COMMITTED');
  assert.match(calls[1].sql, /set_config\('statement_timeout', \$1, TRUE\), set_config\('lock_timeout', \$2, TRUE\)/u);
  assert.deepEqual(calls[1].values, ['5000ms', '2000ms']);
  await worker.close();
});

test('unavailable storage produces bounded unknown status without leaking connection errors', async () => {
  const secret = 'synthetic-connection-secret-must-not-escape-worker';
  let calls = 0;
  const worker = createPostgresOutboxWorker(options({ async connect() {
    calls++;
    const problem = new Error(secret);
    problem.code = 'AUDIT_WORKER_FOREIGN_DRIVER_CODE';
    throw problem;
  } }));
  const result = await worker.runOnce();
  assert.deepEqual(result, { succeeded: 0, retried: 0, quarantined: 0, unknown: 1, bytes: 0, receipts: [] });
  assert.equal(calls, 1, 'A run must not spin or retry invisibly when connection acquisition fails');
  assert.equal(JSON.stringify(result).includes(secret), false);
  assert(Object.isFrozen(result));
  await assert.rejects(worker.reconcile(randomUUID()), (error) => {
    assert.equal(error.code, 'AUDIT_WORKER_CONNECTION_FAILED');
    assert.equal(error.cause, undefined);
    assert.equal(`${error.message} ${error.stack} ${JSON.stringify(error)}`.includes(secret), false);
    return true;
  });
  await worker.close();
});

test('one worker run is admitted at a time and close drains it without creating an unbounded queue', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const worker = createPostgresOutboxWorker(options({ async connect() { await gate; throw new Error('synthetic outage'); } }));
  const first = worker.runOnce();
  await assert.rejects(worker.runOnce(), { code: 'AUDIT_WORKER_BACKPRESSURE' });
  let closed = false;
  const closing = worker.close().then(() => { closed = true; });
  await assert.rejects(worker.runOnce(), { code: 'AUDIT_WORKER_CLOSED' });
  await Promise.resolve();
  assert.equal(closed, false);
  release();
  await Promise.all([first, closing]);
  assert.equal(closed, true);
});

test('malformed reconciliation identifiers reject before accessing the database', async () => {
  let calls = 0;
  const worker = createPostgresOutboxWorker(options({ async connect() { calls++; throw new Error(); } }));
  for (const value of [null, undefined, 1, 'raw-email@example.test', 'x'.repeat(10000)]) {
    await assert.rejects(worker.reconcile(value), TypeError);
  }
  assert.equal(calls, 0);
  await worker.close();
});
