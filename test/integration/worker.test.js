'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const { createPostgresOutbox, buildPostgresOutboxSchema } = require('../../src/delivery/postgres-outbox');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('../../src/delivery/postgres-worker');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../src/transports/postgres');
const { verifyEvent, verifyChain, createCheckpoint } = require('../../src/integrity');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
const options = { skip: process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && !selected.includes('postgres')), timeout: 60000 };
const secret = 'synthetic-worker-driver-secret-must-not-persist';

async function fixture(work) {
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD, 'AUDIT_TEST_DB_PASSWORD is required');
  const { Pool } = require('pg');
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 8,
    connectionTimeoutMillis: 10000, statement_timeout: 15000, query_timeout: 20000 });
  const schemaName = `worker_test_${randomBytes(8).toString('hex')}`;
  const table = (name) => `"${schemaName}"."${name}"`;
  const key = randomBytes(32);
  const workers = [];
  let epoch = Date.parse('2026-12-09T12:00:00.000Z');
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(buildPostgresOutboxSchema('outbox', schemaName));
    await pool.query(buildPostgresSchema('audit_events', schemaName));
    await pool.query(buildPostgresOutboxWorkerSchema({ schemaName }));
    const outbox = createPostgresOutbox({ pool, schemaName, tableName: 'outbox' });
    const defaults = { pool, schemaName, outboxTableName: 'outbox', auditTableName: 'audit_events', streamId: randomUUID(),
      integrityKey: key, keyId: 'worker-test-key', serviceName: 'worker-integration', retentionDays: 30,
      retentionPolicyVersion: 'worker-retention-v1', now: () => new Date(epoch) };
    const transport = new PostgresAuditTransport({ client: pool, schemaName });
    const seed = async (count = 1) => {
      const requests = [];
      for (let index = 0; index < count; index++) {
        const request = { transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
          correlationId: randomUUID(), intent: { deliveryId: randomUUID(), occurredAt: '2026-12-09T11:59:00.123Z', kind: 'update', result: 'success' } };
        await outbox.transaction(request, async () => {});
        requests.push(request);
      }
      return requests;
    };
    const worker = (extra = {}) => {
      const value = createPostgresOutboxWorker({ ...defaults, ...extra });
      workers.push(value);
      return value;
    };
    await work({ pool, schemaName, table, key, transport, seed, worker, defaults, tick: (milliseconds) => { epoch += milliseconds; } });
  } finally {
    for (const worker of workers) await worker.close();
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
  }
}

function interceptedPool(pool, intercept) {
  return { async connect() {
    const client = await pool.connect();
    const state = {};
    return {
      query(statement, values) { return intercept(client, state, statement, values); },
      release(destroyed) { client.release(destroyed); }
    };
  } };
}

test('PostgreSQL worker: bounded batches, stable identities, restart and complete signed stream', options, async () => fixture(async (f) => {
  const requests = await f.seed(3);
  const first = f.worker({ maxEvents: 2 });
  const batch = await first.runOnce();
  assert.equal(batch.succeeded, 2);
  assert.equal(batch.receipts.length, 2);
  assert.equal(batch.unknown, 0);
  await first.close();
  const restarted = f.worker({ maxEvents: 2 });
  assert.equal((await restarted.runOnce()).succeeded, 1);
  assert.equal((await restarted.runOnce()).succeeded, 0);
  const records = await f.transport.query({ streamId: f.defaults.streamId });
  assert.equal(records.length, 3);
  assert.equal(verifyChain(records, f.key, { expectedCheckpoint: createCheckpoint(records.at(-1)) }).valid, true);
  assert.equal(records.every((event) => event.eventId === event.operation.id && event.operation.phase === 'statement'), true);
  assert.equal(records.every((event) => verifyEvent(event, f.key)), true);
  assert.deepEqual(new Set(records.map((event) => event.eventId)), new Set(requests.map((request) => request.intent.deliveryId)));
  const reconciled = await restarted.reconcile(batch.receipts[0].deliveryId);
  assert.equal(reconciled.status, 'succeeded');
  assert.equal(reconciled.eventHash, batch.receipts[0].eventHash);
  assert.equal((await restarted.reconcile(randomUUID())).status, 'not_observed');
  const stream = (await f.pool.query(`SELECT * FROM ${f.table('outbox_streams')}`)).rows[0];
  assert.equal(Number(stream.sequence_number), 3);
}));

test('PostgreSQL worker: concurrent instances serialize one durable stream without duplicate delivery', options, async () => fixture(async (f) => {
  await f.seed(6);
  const results = await Promise.all([f.worker().runOnce(), f.worker().runOnce()]);
  assert.equal(results.reduce((count, result) => count + result.succeeded, 0), 6);
  assert.equal(results.reduce((count, result) => count + result.unknown, 0), 0);
  const records = await f.transport.query({ streamId: f.defaults.streamId });
  assert.equal(records.length, 6);
  assert.equal(new Set(records.map((event) => event.eventId)).size, 6);
  assert.equal(verifyChain(records, f.key).valid, true);
  assert.equal((await f.pool.query(`SELECT delivery_id FROM ${f.table('outbox_progress')} WHERE status = 'succeeded'`)).rowCount, 6);
}));

test('PostgreSQL worker: retry state survives restart and reuses original minimized prepared event', options, async () => fixture(async (f) => {
  const [request] = await f.seed();
  const offline = interceptedPool(f.pool, async (client, state, statement, values) => {
    if (statement.startsWith(`INSERT INTO ${f.table('audit_events')}`)) throw new Error(secret);
    return client.query(statement, values);
  });
  const first = await f.worker({ pool: offline, maxEvents: 1, baseDelayMs: 100 }).runOnce();
  assert.equal(first.retried, 1);
  assert.equal(first.receipts[0].code, 'AUDIT_WORKER_DELIVERY_FAILED');
  assert.equal((await f.transport.query()).length, 0);
  const pending = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')}`)).rows[0];
  assert.equal(pending.attempts, 1);
  assert.equal(pending.status, 'pending');
  assert.equal(JSON.stringify(pending).includes(secret), false);
  assert.equal((await f.worker().runOnce()).succeeded, 0);
  f.tick(101);
  const restarted = f.worker({ maxEvents: 1 });
  assert.equal((await restarted.runOnce()).succeeded, 1);
  const delivered = (await f.transport.query())[0];
  assert.equal(delivered.eventId, request.intent.deliveryId);
  assert.equal(delivered.createdAt, JSON.parse(pending.prepared_json).createdAt);
  assert.equal(delivered.retention.retainUntil, JSON.parse(pending.prepared_json).retention.retainUntil);
  assert.equal((await f.pool.query(`SELECT prepared_json FROM ${f.table('outbox_progress')}`)).rows[0].prepared_json, pending.prepared_json);
  assert.equal((await restarted.reconcile(request.intent.deliveryId)).attempts, 2);
}));

test('PostgreSQL worker: repeated failures quarantine with bounded attempts and sanitized evidence', options, async () => fixture(async (f) => {
  await f.seed();
  const offline = interceptedPool(f.pool, async (client, state, statement, values) => {
    if (statement.startsWith(`INSERT INTO ${f.table('audit_events')}`)) throw new Error(secret);
    return client.query(statement, values);
  });
  const worker = f.worker({ pool: offline, maxAttempts: 2, maxEvents: 1, baseDelayMs: 100 });
  assert.equal((await worker.runOnce()).retried, 1);
  f.tick(101);
  assert.equal((await worker.runOnce()).quarantined, 1);
  f.tick(1000);
  const later = await worker.runOnce();
  assert.equal(later.quarantined, 0);
  const row = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')}`)).rows[0];
  assert.equal(row.status, 'quarantined');
  assert.equal(row.attempts, 2);
  assert.equal(JSON.stringify(row).includes(secret), false);
  assert.equal((await f.transport.query()).length, 0);
  assert.equal((await f.pool.query(`SELECT * FROM ${f.table('outbox_streams')}`)).rowCount, 0);
}));

test('PostgreSQL worker: committed acknowledgement loss reconciles to one exact persisted event', options, async () => fixture(async (f) => {
  const [request] = await f.seed();
  let lost = false;
  const ambiguous = interceptedPool(f.pool, async (client, state, statement, values) => {
    const result = await client.query(statement, values);
    if (statement.startsWith(`INSERT INTO ${f.table('audit_events')}`)) state.inserted = true;
    if (statement === 'COMMIT' && state.inserted && !lost) {
      lost = true;
      client.connection.stream.destroy();
      throw new Error(secret);
    }
    return result;
  });
  const result = await f.worker({ pool: ambiguous, maxEvents: 1 }).runOnce();
  assert.equal(lost, true);
  assert.equal(result.succeeded, 1);
  assert.equal(result.unknown, 0);
  const restarted = f.worker();
  assert.equal((await restarted.reconcile(request.intent.deliveryId)).status, 'succeeded');
  assert.equal((await restarted.runOnce()).succeeded, 0);
  const records = await f.transport.query({ streamId: f.defaults.streamId });
  assert.equal(records.length, 1);
  assert.equal(verifyChain(records, f.key).valid, true);
  assert.equal(JSON.stringify(result).includes(secret), false);
}));

test('PostgreSQL worker: abandoned durable claim resumes after lease expiry with stable prepared content', options, async () => fixture(async (f) => {
  await f.seed();
  let lost = false;
  const crashAfterClaim = interceptedPool(f.pool, async (client, state, statement, values) => {
    const result = await client.query(statement, values);
    if (statement.startsWith(`INSERT INTO ${f.table('outbox_progress')}`)) state.claimed = true;
    if (statement === 'COMMIT' && state.claimed && !lost) {
      lost = true;
      client.connection.stream.destroy();
      throw new Error(secret);
    }
    return result;
  });
  const result = await f.worker({ pool: crashAfterClaim, maxEvents: 1, leaseMs: 100 }).runOnce();
  assert.equal(result.unknown, 1);
  const pending = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')}`)).rows[0];
  assert.equal(pending.status, 'pending');
  assert.equal((await f.worker({ leaseMs: 100 }).runOnce()).succeeded, 0);
  f.tick(101);
  assert.equal((await f.worker({ leaseMs: 100 }).runOnce()).succeeded, 1);
  const resumed = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')}`)).rows[0];
  assert.equal(resumed.attempts, 2);
  assert.equal(resumed.prepared_json, pending.prepared_json);
  assert.equal((await f.transport.query()).length, 1);
}));

test('PostgreSQL worker: an expired owner cannot append or overwrite a newer durable claim', options, async () => fixture(async (f) => {
  await f.seed();
  function gatedPool() {
    let connections = 0;
    let entered;
    let resume;
    const reached = new Promise((resolve) => { entered = resolve; });
    const gate = new Promise((resolve) => { resume = resolve; });
    const pool = { async connect() {
      const client = await f.pool.connect();
      const index = ++connections;
      return { async query(statement, values) {
        const result = await client.query(statement, values);
        if (statement === 'BEGIN' && index === 2) { entered(); await gate; }
        return result;
      }, release(destroyed) { client.release(destroyed); } };
    } };
    return { pool, reached, resume };
  }
  const older = gatedPool();
  const newer = gatedPool();
  const oldRun = f.worker({ pool: older.pool, maxEvents: 1, leaseMs: 100 }).runOnce();
  let newRun;
  try {
    await older.reached;
    f.tick(101);
    newRun = f.worker({ pool: newer.pool, maxEvents: 1, leaseMs: 100 }).runOnce();
    await newer.reached;
    const claimed = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')}`)).rows[0];
    assert.equal(claimed.attempts, 2);
    older.resume();
    const stale = await oldRun;
    assert.equal(stale.succeeded, 0);
    assert.equal((await f.transport.query()).length, 0);
    const fenced = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')}`)).rows[0];
    assert.equal(fenced.lease_token, claimed.lease_token);
    assert.equal(fenced.prepared_json, claimed.prepared_json);
    newer.resume();
    assert.equal((await newRun).succeeded, 1);
    const records = await f.transport.query({ streamId: f.defaults.streamId });
    assert.equal(records.length, 1);
    assert.equal(verifyChain(records, f.key).valid, true);
  } finally {
    older.resume(); newer.resume();
    await Promise.allSettled([oldRun, newRun].filter(Boolean));
  }
}));

test('PostgreSQL worker: source/prepared tampering and elapsed budgets quarantine before append', options, async () => fixture(async (f) => {
  const [source] = await f.seed();
  await f.pool.query(`UPDATE ${f.table('outbox')} SET content_hash = $2 WHERE delivery_id = $1`, [source.intent.deliveryId, '0'.repeat(64)]);
  const sourceResult = await f.worker().runOnce();
  assert.equal(sourceResult.quarantined, 1);
  assert.equal(sourceResult.receipts[0].code, 'AUDIT_WORKER_SOURCE_INVALID');
  const [prepared] = await f.seed();
  const offline = interceptedPool(f.pool, async (client, state, statement, values) => {
    if (statement.startsWith(`INSERT INTO ${f.table('audit_events')}`)) throw new Error(secret);
    return client.query(statement, values);
  });
  await f.worker({ pool: offline, maxEvents: 1 }).runOnce();
  const pending = (await f.pool.query(`SELECT * FROM ${f.table('outbox_progress')} WHERE delivery_id = $1`, [prepared.intent.deliveryId])).rows[0];
  const changed = JSON.parse(pending.prepared_json);
  changed.eventType = 'tampered';
  await f.pool.query(`UPDATE ${f.table('outbox_progress')} SET prepared_json = $2 WHERE delivery_id = $1`, [prepared.intent.deliveryId, JSON.stringify(changed)]);
  f.tick(101);
  const tampered = await f.worker().runOnce();
  assert.equal(tampered.quarantined, 1);
  assert.equal(tampered.receipts[0].code, 'AUDIT_WORKER_PREPARED_INVALID');
  await f.seed();
  await f.worker({ pool: offline, maxEvents: 1, maxElapsedMs: 100 }).runOnce();
  f.tick(101);
  const exhausted = await f.worker({ maxElapsedMs: 100 }).runOnce();
  assert.equal(exhausted.quarantined, 1);
  assert.equal(exhausted.receipts[0].code, 'AUDIT_WORKER_EXHAUSTED');
  assert.equal((await f.transport.query()).length, 0);
}));

test('PostgreSQL worker: byte limits stop a batch and corrupted signed stream heads do not advance', options, async () => fixture(async (f) => {
  await f.seed(4);
  const worker = f.worker({ maxBytes: 4096 });
  const first = await worker.runOnce();
  assert.ok(first.succeeded > 0 && first.succeeded < 4);
  assert.ok(first.bytes <= 4096);
  const rest = await worker.runOnce();
  assert.ok(rest.bytes <= 4096);
  while ((await worker.runOnce()).succeeded > 0) { /* Drain bounded batches. */ }
  const records = await f.transport.query({ streamId: f.defaults.streamId });
  assert.equal(records.length, 4);
  const last = records.at(-1);
  const altered = structuredClone(last);
  altered.metadata.tampered = true;
  await f.pool.query(`UPDATE ${f.table('audit_events')} SET event_json = $2 WHERE event_id = $1`, [last.eventId, JSON.stringify(altered)]);
  await assert.rejects(worker.reconcile(last.eventId), { code: 'AUDIT_WORKER_IDENTITY_MISMATCH' });
  await f.seed();
  const stopped = await worker.runOnce();
  assert.equal(stopped.quarantined, 1);
  assert.equal(stopped.receipts[0].code, 'AUDIT_WORKER_STREAM_INVALID');
  assert.equal((await f.transport.query()).length, 4);
  assert.equal(Number((await f.pool.query(`SELECT sequence_number FROM ${f.table('outbox_streams')}`)).rows[0].sequence_number), 4);
}));
