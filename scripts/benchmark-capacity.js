'use strict';

const { performance } = require('node:perf_hooks');
const { randomBytes, randomUUID, createHash } = require('node:crypto');
const { Pool } = require('pg');
const { createPostgresOutbox, buildPostgresOutboxSchema } = require('../src/delivery/postgres-outbox');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('../src/delivery/postgres-worker');
const { PostgresAuditTransport, buildPostgresSchema } = require('../src/transports/postgres');
const { verifyChain } = require('../src/integrity');

// Fixed budgets for the disposable PostgreSQL workload.
const BUDGET = Object.freeze({ captures: 512, concurrency: 8, maxStoredEvents: 512, maxStoredBytes: 524288,
  pressureAttempts: 128, pressureConcurrency: 16, captureReplays: 64, mismatchedReplays: 8,
  byteAttempts: 64, byteConcurrency: 8, independentByteLimit: 16384, deliveryFailures: 16,
  deliveryBatchEvents: 64, deliveryBatchBytes: 262144, captureP50Ms: 100, captureP95Ms: 300,
  captureP99Ms: 750, capturePerSecond: 20, rejectionP95Ms: 500, rejectionP99Ms: 1000,
  deliveryAmortizedP99Ms: 500, deliveryPerSecond: 10, totalElapsedMs: 120000,
  physicalRelationGrowthBytes: 33554432, rssGrowthBytes: 201326592, maxEnvelopeBytes: 4096 });

function check(condition, code) {
  if (!condition) throw Object.assign(new Error('Capacity qualification invariant failed'), { code });
}

async function concurrent(items, capacity, work) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(capacity, items.length) }, async () => {
    while (next < items.length) { const index = next++; await work(items[index], index); }
  }));
}

function latency(samples, elapsedMs) {
  const sorted = [...samples].sort((a, b) => a - b);
  const percentile = (fraction) => Number(sorted[Math.ceil(sorted.length * fraction) - 1].toFixed(3));
  return { samples: sorted.length, elapsedMs: Number(elapsedMs.toFixed(3)), perSecond: Number((sorted.length * 1000 / elapsedMs).toFixed(3)),
    p50Ms: percentile(0.5), p95Ms: percentile(0.95), p99Ms: percentile(0.99), maxMs: Number(sorted.at(-1).toFixed(3)) };
}

async function main() {
  check(process.env.AUDIT_INTEGRATION === '1' && process.env.AUDIT_TEST_DB_PASSWORD, 'CAPACITY_EXPLICIT_SERVICE_REQUIRED');
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 10,
    connectionTimeoutMillis: 5000, statement_timeout: 5000, query_timeout: 10000 });
  const schemaName = `capacity_${randomBytes(8).toString('hex')}`;
  const table = (name) => `"${schemaName}"."${name}"`;
  const key = randomBytes(32);
  const streamId = randomUUID();
  const workers = [];
  const batchAdmission = process.argv.includes('--batch-admission');
  const report = { batchAdmission, budget: BUDGET, node: process.version, driver: require('pg/package.json').version,
    fixture: { captures: BUDGET.captures, concurrency: BUDGET.concurrency, warmup: 0, rssSampleIntervalMs: 10 }, results: {} };
  const bodyMarker = 'synthetic-business-body-not-permitted-in-audit-';
  const body = bodyMarker + 'x'.repeat(480);
  const digest = (values) => createHash('sha256').update([...values].sort().join('\n')).digest('hex');
  const request = () => ({ transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
    correlationId: randomUUID(), intent: { deliveryId: randomUUID(), occurredAt: new Date().toISOString(), kind: 'update', result: 'success' } });
  const totals = async (name) => {
    const row = (await pool.query(`SELECT COUNT(*) AS events, COALESCE(SUM(OCTET_LENGTH(intent_json)),0) AS bytes FROM ${table(name)}`)).rows[0];
    return { events: Number(row.events), canonicalBytes: Number(row.bytes) };
  };
  const sizes = async () => {
    const relations = (await pool.query('SELECT c.relname AS name, pg_relation_size(c.oid) AS heap_bytes, pg_indexes_size(c.oid) AS index_bytes, ' +
      "pg_total_relation_size(c.oid) AS total_bytes FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind='r' ORDER BY c.relname", [schemaName]))
      .rows.map((row) => ({ name: row.name, heapBytes: Number(row.heap_bytes), indexBytes: Number(row.index_bytes), totalBytes: Number(row.total_bytes) }));
    return { relations, totalRelationBytes: relations.reduce((sum, row) => sum + row.totalBytes, 0),
      totalIndexBytes: relations.reduce((sum, row) => sum + row.indexBytes, 0),
      databaseBytes: Number((await pool.query('SELECT pg_database_size(current_database()) AS bytes')).rows[0].bytes) };
  };
  let sampler;
  let baselineRss;
  let peakRss;
  const sampleRss = () => { peakRss = Math.max(peakRss, process.memoryUsage().rss); };
  let measuredStart;
  try {
    report.server = (await pool.query('SHOW server_version')).rows[0].server_version;
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(buildPostgresOutboxSchema('outbox', schemaName));
    await pool.query(buildPostgresOutboxSchema('byte_outbox', schemaName));
    await pool.query(buildPostgresSchema('audit_events', schemaName));
    await pool.query(buildPostgresOutboxWorkerSchema({ schemaName }));
    await pool.query(`CREATE TABLE ${table('business')} (id UUID PRIMARY KEY, body TEXT NOT NULL)`);
    await pool.query(`CREATE TABLE ${table('byte_business')} (id UUID PRIMARY KEY, body TEXT NOT NULL)`);
    report.results.empty = await sizes();
    const outbox = createPostgresOutbox({ pool, schemaName, tableName: 'outbox', batchAdmission, maxStoredEvents: BUDGET.maxStoredEvents,
      maxStoredBytes: BUDGET.maxStoredBytes, statementTimeoutMs: 5000, lockTimeoutMs: 5000 });
    const requests = Array.from({ length: BUDGET.captures }, request);
    let businessExecutions = 0;
    baselineRss = peakRss = process.memoryUsage().rss;
    sampler = setInterval(sampleRss, 10);
    sampler.unref();
    measuredStart = performance.now();

    const captureSamples = [];
    const captureStart = performance.now();
    await concurrent(requests, BUDGET.concurrency, async (descriptor) => {
      const started = performance.now();
      const result = await outbox.transaction(descriptor, async (tx) => {
        businessExecutions++;
        await tx.query(`INSERT INTO ${table('business')} (id, body) VALUES ($1,$2)`, [descriptor.transactionId, body]);
      });
      check(result.status === 'committed', 'CAPACITY_NEW_CAPTURE_NOT_COMMITTED');
      captureSamples.push(performance.now() - started);
      sampleRss();
    });
    report.results.capture = latency(captureSamples, performance.now() - captureStart);
    const admitted = await totals('outbox');
    check(admitted.events === BUDGET.captures && admitted.canonicalBytes <= BUDGET.maxStoredBytes, 'CAPACITY_MAIN_SOURCE_LIMIT');
    check(businessExecutions === BUDGET.captures, 'CAPACITY_MAIN_BUSINESS_COUNT');
    report.results.mainSource = admitted;

    let pressureWork = 0;
    const pressureSamples = [];
    const pressureStart = performance.now();
    await concurrent(Array.from({ length: BUDGET.pressureAttempts }, request), BUDGET.pressureConcurrency, async (descriptor) => {
      const started = performance.now();
      let rejected = false;
      try { await outbox.transaction(descriptor, () => { pressureWork++; }); }
      catch (error) { rejected = error.code === 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED'; }
      check(rejected, 'CAPACITY_FULL_SOURCE_DID_NOT_REJECT');
      pressureSamples.push(performance.now() - started);
      sampleRss();
    });
    report.results.pressure = { ...latency(pressureSamples, performance.now() - pressureStart), rejected: pressureSamples.length, businessCallbacks: pressureWork };
    check(pressureWork === 0 && (await totals('outbox')).events === BUDGET.captures, 'CAPACITY_PRESSURE_RAN_BUSINESS_WORK');

    const replaySamples = [];
    const replayStart = performance.now();
    await concurrent(requests.slice(0, BUDGET.captureReplays), BUDGET.concurrency, async (descriptor) => {
      const started = performance.now();
      const replay = await outbox.transaction(descriptor, () => { pressureWork++; });
      check(replay.status === 'already_committed', 'CAPACITY_CAPTURE_REPLAY_CHANGED');
      replaySamples.push(performance.now() - started);
    });
    report.results.replay = latency(replaySamples, performance.now() - replayStart);
    for (const descriptor of requests.slice(0, BUDGET.mismatchedReplays)) {
      let rejected = false;
      try { await outbox.transaction({ ...descriptor, intent: { ...descriptor.intent, kind: 'delete' } }, () => { pressureWork++; }); }
      catch (error) { rejected = error.code === 'AUDIT_OUTBOX_IDENTITY_MISMATCH'; }
      check(rejected, 'CAPACITY_MISMATCH_NOT_REJECTED');
    }
    check(pressureWork === 0, 'CAPACITY_REPLAY_RAN_BUSINESS_WORK');
    check(Number((await pool.query(`SELECT COUNT(*) AS count FROM ${table('business')}`)).rows[0].count) === BUDGET.captures, 'CAPACITY_BUSINESS_DUPLICATE');

    const byteOutbox = createPostgresOutbox({ pool, schemaName, tableName: 'byte_outbox', batchAdmission, maxStoredEvents: 1024,
      maxStoredBytes: BUDGET.independentByteLimit, statementTimeoutMs: 5000, lockTimeoutMs: 5000 });
    let byteAdmitted = 0;
    let byteRejected = 0;
    let byteWork = 0;
    await concurrent(Array.from({ length: BUDGET.byteAttempts }, request), BUDGET.byteConcurrency, async (descriptor) => {
      try {
        const result = await byteOutbox.transaction(descriptor, async (tx) => {
          byteWork++;
          await tx.query(`INSERT INTO ${table('byte_business')} (id, body) VALUES ($1,$2)`, [descriptor.transactionId, body]);
        });
        check(result.status === 'committed', 'CAPACITY_BYTE_CAPTURE_NOT_COMMITTED');
        byteAdmitted++;
      } catch (error) {
        if (error.code !== 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED') throw error;
        byteRejected++;
      }
      sampleRss();
    });
    const byteSource = await totals('byte_outbox');
    check(byteAdmitted > 0 && byteRejected > 0 && byteAdmitted + byteRejected === BUDGET.byteAttempts &&
      byteSource.events === byteAdmitted && byteSource.canonicalBytes <= BUDGET.independentByteLimit && byteWork === byteAdmitted,
    'CAPACITY_INDEPENDENT_BYTE_LIMIT');
    check(Number((await pool.query(`SELECT COUNT(*) AS count FROM ${table('byte_business')}`)).rows[0].count) === byteAdmitted, 'CAPACITY_BYTE_BUSINESS_COUNT');
    report.results.bytePressure = { admitted: byteAdmitted, rejected: byteRejected, businessCallbacks: byteWork, ...byteSource };
    report.results.afterCaptureAndPressure = await sizes();

    let workerEpoch = Date.now();
    const workerOptions = { pool, schemaName, outboxTableName: 'outbox', streamId, integrityKey: key, keyId: 'capacity-key',
      serviceName: 'capacity-benchmark', retentionDays: 30, retentionPolicyVersion: 'capacity-v1', maxAttempts: 3,
      baseDelayMs: 1, maxDelayMs: 1, maxEvents: BUDGET.deliveryBatchEvents, maxBytes: BUDGET.deliveryBatchBytes,
      now: () => new Date(workerEpoch) };
    let injected = 0;
    const failingPool = { async connect() {
      const client = await pool.connect();
      return { async query(statement, values) {
        if (typeof statement === 'string' && statement.startsWith(`INSERT INTO ${table('audit_events')}`) && injected < BUDGET.deliveryFailures) {
          injected++;
          throw new Error('synthetic-capacity-driver-failure');
        }
        return client.query(statement, values);
      }, release(destroyed) { client.release(destroyed); } };
    } };
    const deliveryStart = performance.now();
    const first = createPostgresOutboxWorker({ ...workerOptions, pool: failingPool, maxEvents: BUDGET.deliveryFailures });
    workers.push(first);
    const failed = await first.runOnce();
    check(failed.retried === BUDGET.deliveryFailures && failed.succeeded === 0 && failed.unknown === 0 && failed.quarantined === 0,
      'CAPACITY_RETRY_SETUP');
    check(Number((await pool.query(`SELECT COUNT(*) AS count FROM ${table('audit_events')}`)).rows[0].count) === 0, 'CAPACITY_FAILURE_ADVANCED_AUDIT');
    const pendingRows = (await pool.query(`SELECT * FROM ${table('outbox_progress')}`)).rows;
    check(!JSON.stringify(pendingRows).includes(bodyMarker) && !JSON.stringify(pendingRows).includes('synthetic-capacity-driver-failure') &&
      pendingRows.every((row) => row.last_code === 'AUDIT_WORKER_DELIVERY_FAILED'), 'CAPACITY_RETRY_ERROR_SECRET_LEAK');
    const prepared = new Map(pendingRows.map((row) => [row.delivery_id, row.prepared_json]));
    check(prepared.size === BUDGET.deliveryFailures, 'CAPACITY_PREPARED_RETRY_COUNT');
    await first.close();
    workerEpoch += 2;
    const restarted = createPostgresOutboxWorker(workerOptions);
    workers.push(restarted);
    const deliverySamples = [];
    let delivered = 0;
    let runs = 0;
    let endpoint;
    while (delivered < BUDGET.captures && runs++ < 64) {
      const started = performance.now();
      const result = await restarted.runOnce();
      const elapsed = performance.now() - started;
      check(result.succeeded > 0 && result.succeeded <= BUDGET.deliveryBatchEvents && result.bytes <= BUDGET.deliveryBatchBytes &&
        result.retried === 0 && result.quarantined === 0 && result.unknown === 0, 'CAPACITY_DELIVERY_BOUNDS');
      delivered += result.succeeded;
      deliverySamples.push(...Array(result.succeeded).fill(elapsed / result.succeeded));
      for (const receipt of result.receipts) {
        if (!endpoint || receipt.sequence > endpoint.sequence) endpoint = { streamId: receipt.streamId, sequence: receipt.sequence, hash: receipt.eventHash };
      }
      sampleRss();
    }
    check(delivered === BUDGET.captures && (await restarted.runOnce()).succeeded === 0, 'CAPACITY_DELIVERY_COUNT');
    report.results.delivery = { ...latency(deliverySamples, performance.now() - deliveryStart), injectedFailures: injected,
      successfulBatches: runs, amortizedSamples: true };
    const progress = (await pool.query(`SELECT delivery_id, prepared_json, attempts, status FROM ${table('outbox_progress')}`)).rows;
    check(progress.length === BUDGET.captures && progress.every((row) => row.status === 'succeeded'), 'CAPACITY_PROGRESS_COUNT');
    for (const row of progress) {
      if (prepared.has(row.delivery_id)) check(row.prepared_json === prepared.get(row.delivery_id) && row.attempts === 2, 'CAPACITY_PREPARED_CHANGED_ON_RETRY');
      else check(row.attempts === 1, 'CAPACITY_UNEXPECTED_RETRY');
    }
    const records = await new PostgresAuditTransport({ client: pool, schemaName }).query({ streamId, limit: 1000 });
    check(records.length === BUDGET.captures && verifyChain(records, key, { expectedCheckpoint: endpoint }).valid, 'CAPACITY_CHAIN_VERIFICATION');
    check(new Set(records.map((event) => event.eventId)).size === BUDGET.captures &&
      digest(records.map((event) => event.eventId)) === digest(requests.map((descriptor) => descriptor.intent.deliveryId)), 'CAPACITY_DELIVERY_IDENTITY');
    for (const row of progress) {
      check(!row.prepared_json.includes(bodyMarker) && !row.prepared_json.includes('synthetic-capacity-driver-failure'), 'CAPACITY_PREPARED_SECRET_LEAK');
    }
    const source = (await pool.query(`SELECT intent_json FROM ${table('outbox')}`)).rows;
    check(source.every((row) => !row.intent_json.includes(bodyMarker)), 'CAPACITY_SOURCE_SECRET_LEAK');
    check(!JSON.stringify(records).includes(bodyMarker), 'CAPACITY_AUDIT_SECRET_LEAK');
    report.results.verified = { records: records.length, stablePreparedRetries: prepared.size, sourceIdentitySetSha256: digest(records.map((event) => event.eventId)),
      signedCheckpoint: endpoint, largestEnvelopeBytes: Math.max(...records.map((event) => Buffer.byteLength(JSON.stringify(event)))) };
    report.results.retainedAfterDelivery = await totals('outbox');
    check(report.results.retainedAfterDelivery.events === BUDGET.maxStoredEvents &&
      report.results.retainedAfterDelivery.canonicalBytes <= BUDGET.maxStoredBytes, 'CAPACITY_RETENTION_CHANGED');
    let stillBounded = false;
    try { await outbox.transaction(request(), () => { pressureWork++; }); } catch (error) { stillBounded = error.code === 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED'; }
    check(stillBounded && pressureWork === 0, 'CAPACITY_POST_DELIVERY_ADMISSION_CHANGED');
    report.results.afterDelivery = await sizes();
    sampleRss();
    report.results.totalElapsedMs = Number((performance.now() - measuredStart).toFixed(3));
    report.results.physicalRelationGrowthBytes = report.results.afterDelivery.totalRelationBytes - report.results.empty.totalRelationBytes;
    report.results.memory = { baselineRssBytes: baselineRss, peakRssBytes: peakRss, sampledGrowthBytes: peakRss - baselineRss };
    const capture = report.results.capture;
    const rejection = report.results.pressure;
    const delivery = report.results.delivery;
    report.metBudget = capture.p50Ms <= BUDGET.captureP50Ms && capture.p95Ms <= BUDGET.captureP95Ms && capture.p99Ms <= BUDGET.captureP99Ms &&
      capture.perSecond >= BUDGET.capturePerSecond && rejection.p95Ms <= BUDGET.rejectionP95Ms && rejection.p99Ms <= BUDGET.rejectionP99Ms &&
      delivery.p99Ms <= BUDGET.deliveryAmortizedP99Ms && delivery.perSecond >= BUDGET.deliveryPerSecond &&
      report.results.totalElapsedMs <= BUDGET.totalElapsedMs && report.results.physicalRelationGrowthBytes <= BUDGET.physicalRelationGrowthBytes &&
      report.results.memory.sampledGrowthBytes <= BUDGET.rssGrowthBytes && report.results.verified.largestEnvelopeBytes <= BUDGET.maxEnvelopeBytes;
    if (!report.metBudget) process.exitCode = 1;
  } catch (error) {
    report.metBudget = false;
    report.failureCode = typeof error.code === 'string' && /^[A-Z0-9_]{1,80}$/u.test(error.code) ? error.code : 'CAPACITY_UNEXPECTED_FAILURE';
    if (measuredStart) report.results.elapsedAtFailureMs = Number((performance.now() - measuredStart).toFixed(3));
    process.exitCode = 1;
  } finally {
    if (sampler) clearInterval(sampler);
    for (const worker of workers) await worker.close();
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); report.schemaRemoved = true; }
    finally { await pool.end(); }
    console.log(JSON.stringify(report, null, 2));
  }
}

main().catch(() => { console.error('Capacity qualification did not finish; no raw database error is emitted'); process.exitCode = 1; });
