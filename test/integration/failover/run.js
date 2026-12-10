'use strict';

// Explicit local qualification runner; npm tests and library entry points do not invoke it.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { randomBytes, randomUUID, createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Client, Pool } = require('pg');
const { createPostgresOutbox, buildPostgresOutboxSchema } = require('../../../src/delivery/postgres-outbox');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('../../../src/delivery/postgres-worker');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../../src/transports/postgres');
const { verifyChain, verifyEvent, canonicalStringify } = require('../../../src/integrity');

const runId = randomBytes(8).toString('hex');
const primaryName = `auditweaver-failover-primary-${runId}`;
const standbyName = `auditweaver-failover-standby-${runId}`;
const networkName = `auditweaver-failover-${runId}`;
const role = `aw_rep_${runId}`;
const slot = `aw_slot_${runId}`;
const password = randomBytes(32).toString('hex');
const replicationPassword = randomBytes(32).toString('hex');
const DATA = '/var/lib/postgresql/data';
const root = path.resolve(__dirname, '../../..');
let stage = 'image';
let failedStage;
let image;
let primaryPool, standbyPool, promotedPool;
let cancelled = false;
const workers = [];

process.once('SIGINT', () => { cancelled = true; });
process.once('SIGTERM', () => { cancelled = true; });

function docker(args, environment = process.env, timeout = 30000) {
  if (cancelled && args[0] !== 'rm' && args[0] !== 'inspect' && args[0] !== 'network') throw new Error('Qualification cancelled');
  try {
    return execFileSync('docker', args, { env: environment, encoding: 'utf8', timeout,
      maxBuffer: 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (problem) {
    const safe = new Error('Owned Docker operation failed');
    safe.code = /no space left on device/iu.test(String(problem.stderr)) ? 'LOCAL_STORAGE_FULL' : 'OWNED_DOCKER_OPERATION_FAILED';
    safe.operation = args[0];
    throw safe;
  }
}

function announce(next) {
  stage = next;
  process.stdout.write(`${JSON.stringify({ stage, status: 'running' })}\n`);
}

const pause = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));

function connection(endpoint) {
  return { ...endpoint, user: 'postgres', password, database: 'auditweaver_test',
    connectionTimeoutMillis: 2000, query_timeout: 10000, statement_timeout: 7000,
    options: '-c synchronous_commit=remote_apply' };
}

function endpoint(container) {
  const host = docker(['inspect', '--format', `{{(index .NetworkSettings.Networks "${networkName}").IPAddress}}`, container]);
  assert.match(host, /^(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9.]+$/u);
  return { host, port: 5432 };
}

async function ready(target) {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (cancelled) throw new Error('Qualification cancelled');
    const client = new Client(connection(target));
    try {
      await client.connect();
      return (await client.query('SHOW server_version')).rows[0].server_version;
    } catch { await pause(250); }
    finally { await client.end().catch(() => {}); }
  }
  throw new Error('Disposable PostgreSQL readiness deadline exceeded');
}

async function waitFor(read, predicate) {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (cancelled) throw new Error('Qualification cancelled');
    const value = await read();
    if (predicate(value)) return value;
    await pause(250);
  }
  throw new Error('Replication deadline exceeded');
}

function request() {
  return { transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
    correlationId: randomUUID(), intent: { deliveryId: randomUUID(), occurredAt: new Date().toISOString(), kind: 'update', result: 'success' } };
}

function checkpoint(receipt) {
  assert.equal(receipt.status, 'succeeded');
  return Object.freeze({ streamId: receipt.streamId, sequence: receipt.sequence, hash: receipt.eventHash });
}

function createPool(target) {
  const pool = new Pool({ ...connection(target), max: 4 });
  pool.on('error', () => {}); // All qualification decisions use explicit bounded queries below.
  return pool;
}

function ownedContainer(name) {
  try { return docker(['inspect', '--format', '{{index .Config.Labels "auditweaver.failover-run"}}', name]) === runId; }
  catch { return false; }
}

async function run() {
  const summary = { ok: false, checks: {} };
  const sourceFiles = ['src/delivery/postgres-outbox.js', 'src/delivery/postgres-worker.js', 'src/integrity.js'];
  const fingerprints = () => Object.fromEntries(sourceFiles.map((file) =>
    [file, createHash('sha256').update(fs.readFileSync(path.join(root, file))).digest('hex')]));
  const originalSource = fingerprints();
  let cleanupComplete = true;
  try {
    image = docker(['image', 'inspect', 'postgres:17-alpine', '--format', '{{.Id}}']);
    assert.match(image, /^sha256:[a-f0-9]{64}$/u);
    summary.imageId = image;
    summary.node = process.version;
    summary.driver = require('pg/package.json').version;

    announce('primary');
    docker(['network', 'create', '--internal', '--label', `auditweaver.failover-run=${runId}`, networkName]);
    stage = 'primary-container';
    docker(['run', '--detach', '--pull=never', '--name', primaryName, '--network', networkName,
      '--label', `auditweaver.failover-run=${runId}`,
      '--tmpfs', `${DATA}:rw,size=536870912`, '--env', 'POSTGRES_PASSWORD', '--env', 'POSTGRES_DB', image,
      'postgres', '-c', 'listen_addresses=0.0.0.0', '-c', 'wal_level=replica', '-c', 'max_wal_senders=4',
      '-c', 'max_replication_slots=4', '-c', 'max_wal_size=128MB', '-c', 'min_wal_size=32MB',
      '-c', 'shared_buffers=32MB', '-c', 'max_connections=20'],
    { ...process.env, POSTGRES_PASSWORD: password, POSTGRES_DB: 'auditweaver_test' });
    stage = 'primary-endpoint';
    const primaryEndpoint = endpoint(primaryName);
    stage = 'primary-ready';
    summary.primaryVersion = await ready(primaryEndpoint);
    assert.match(summary.primaryVersion, /^17\./u);
    primaryPool = createPool(primaryEndpoint);
    const schemaName = `failover_${runId}`;
    const table = (name) => `"${schemaName}"."${name}"`;
    stage = 'primary-schema';
    await primaryPool.query(`CREATE SCHEMA "${schemaName}"`);
    await primaryPool.query(buildPostgresOutboxSchema('outbox', schemaName));
    await primaryPool.query(buildPostgresSchema('audit_events', schemaName));
    await primaryPool.query(buildPostgresOutboxWorkerSchema({ schemaName }));
    await primaryPool.query(`CREATE TABLE ${table('business')} (id UUID PRIMARY KEY, value INTEGER NOT NULL)`);
    // Generated hexadecimal credentials are never printed or checked into the repo.
    stage = 'primary-replication-role';
    await primaryPool.query(`CREATE ROLE "${role}" WITH REPLICATION LOGIN PASSWORD '${replicationPassword}'`);
    docker(['exec', primaryName, 'sh', '-c', 'printf "host replication all all scram-sha-256\\n" >> "$PGDATA/pg_hba.conf"']);
    await primaryPool.query('SELECT pg_reload_conf()');
    const key = randomBytes(32);
    const config = { schemaName, outboxTableName: 'outbox', streamId: randomUUID(), integrityKey: key,
      keyId: 'failover-key-v1', serviceName: 'failover-qualification', environment: 'test', retentionDays: 30,
      retentionPolicyVersion: 'failover-retention-v1', maxEvents: 1, leaseMs: 1000, maxElapsedMs: 3600000 };
    const worker = (pool, extra = {}) => {
      const value = createPostgresOutboxWorker({ ...config, pool, ...extra });
      workers.push(value);
      return value;
    };
    const capture = (pool, descriptor, value) => createPostgresOutbox({ pool, schemaName, tableName: 'outbox',
      statementTimeoutMs: 5000, lockTimeoutMs: 2000 }).transaction(descriptor,
    (tx) => tx.query(`INSERT INTO ${table('business')} (id, value) VALUES ($1, $2)`, [descriptor.transactionId, value]));
    stage = 'primary-first-event';
    const initial = request();
    await capture(primaryPool, initial, 1);
    const first = await worker(primaryPool).runOnce();
    assert.equal(first.succeeded, 1);
    const independentFirst = checkpoint(first.receipts[0]);
    summary.checks.initialCheckpoint = independentFirst;

    announce('physical-basebackup');
    docker(['run', '--detach', '--pull=never', '--name', standbyName, '--network', networkName,
      '--label', `auditweaver.failover-run=${runId}`,
      '--tmpfs', `${DATA}:rw,size=536870912`, '--entrypoint', 'sleep', image, 'infinity']);
    docker(['exec', '--user', 'root', standbyName, 'chown', 'postgres:postgres', DATA]);
    docker(['exec', '--user', 'root', standbyName, 'chmod', '0700', DATA]);
    docker(['exec', '--user', 'postgres', '--env', 'PGPASSWORD', standbyName,
      'pg_basebackup', '--dbname', `host=${primaryName} port=5432 user=${role} application_name=aw_standby`,
      '--pgdata', DATA, '--format=plain', '--wal-method=stream', '--checkpoint=fast', '--write-recovery-conf',
      '--create-slot', '--slot', slot, '--no-password'], { ...process.env, PGPASSWORD: replicationPassword });
    docker(['exec', '--user', 'postgres', '--env', 'PGPASSWORD', standbyName, 'pg_ctl', '-D', DATA,
      '-l', '/tmp/standby.log', '-o', '-c listen_addresses=0.0.0.0 -c hot_standby=on -c max_wal_size=128MB -c min_wal_size=32MB -c shared_buffers=32MB -c max_connections=20',
      '-w', '-t', '10', 'start'], { ...process.env, PGPASSWORD: replicationPassword });
    const standbyEndpoint = endpoint(standbyName);
    summary.standbyVersion = await ready(standbyEndpoint);
    standbyPool = createPool(standbyEndpoint);
    assert.equal((await standbyPool.query('SELECT pg_is_in_recovery() AS recovering')).rows[0].recovering, true);
    await waitFor(() => primaryPool.query("SELECT application_name, state FROM pg_stat_replication WHERE application_name = 'aw_standby'"),
      (result) => result.rows.some((row) => row.state === 'streaming'));
    await primaryPool.query("ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (aw_standby)'");
    await primaryPool.query('SELECT pg_reload_conf()');
    await waitFor(() => primaryPool.query("SELECT sync_state FROM pg_stat_replication WHERE application_name = 'aw_standby'"),
      (result) => result.rows.some((row) => row.sync_state === 'sync'));
    assert.equal((await primaryPool.query('SHOW synchronous_commit')).rows[0].synchronous_commit, 'remote_apply');
    summary.checks.synchronousRemoteApply = true;

    announce('replicated-clock-skew-claim');
    const pending = request();
    await capture(primaryPool, pending, 2);
    const fastTimestamp = Date.now() + 60000;
    const losesClaimAcknowledgement = { async connect() {
      const client = await primaryPool.connect();
      return { async query(statement, values) {
        const result = await client.query(statement, values);
        if (statement === 'COMMIT') throw new Error('Injected claim acknowledgement loss');
        return result;
      }, release(destroyed) { client.release(destroyed); } };
    } };
    assert.equal((await worker(losesClaimAcknowledgement, { now: () => new Date(fastTimestamp) }).runOnce()).unknown, 1);
    const savedProgress = (await primaryPool.query(`SELECT prepared_json, lease_until FROM ${table('outbox_progress')} WHERE delivery_id = $1`,
      [pending.intent.deliveryId])).rows[0];
    assert.equal(JSON.parse(savedProgress.prepared_json).createdAt, new Date(fastTimestamp).toISOString());
    const deferredBefore = await worker(primaryPool).runOnce();
    assert.deepEqual([deferredBefore.succeeded, deferredBefore.retried, deferredBefore.quarantined, deferredBefore.unknown], [0, 0, 0, 0]);
    assert(new Date(savedProgress.lease_until).getTime() > Date.now());
    const lsn = (await primaryPool.query('SELECT pg_current_wal_lsn() AS lsn')).rows[0].lsn;
    await waitFor(() => standbyPool.query('SELECT pg_last_wal_replay_lsn() AS lsn, pg_wal_lsn_diff(pg_last_wal_replay_lsn(), $1::pg_lsn) >= 0 AS caught_up', [lsn]),
      (result) => result.rows[0].caught_up === true);
    summary.checks.replayedThroughLsn = lsn;
    summary.checks.clockSkewMs = 60000;
    summary.checks.normalClockDeferredFutureLease = true;

    announce('stop-old-primary-and-promote');
    for (const value of workers) await value.close();
    await primaryPool.end(); primaryPool = null;
    docker(['stop', '--time', '5', primaryName]);
    assert.equal(docker(['inspect', '--format', '{{.State.Running}}', primaryName]), 'false');
    summary.checks.oldPrimaryStoppedBeforePromotion = true;
    const beforeTimeline = Number((await standbyPool.query('SELECT timeline_id FROM pg_control_checkpoint()')).rows[0].timeline_id);
    docker(['exec', '--user', 'postgres', standbyName, 'pg_ctl', '-D', DATA, '-w', '-t', '10', 'promote']);
    await waitFor(() => standbyPool.query('SELECT pg_is_in_recovery() AS recovering'), (result) => result.rows[0].recovering === false);
    await standbyPool.query('CHECKPOINT');
    const afterTimeline = Number((await standbyPool.query('SELECT timeline_id FROM pg_control_checkpoint()')).rows[0].timeline_id);
    assert(afterTimeline > beforeTimeline);
    summary.checks.timelineBefore = beforeTimeline;
    summary.checks.timelineAfter = afterTimeline;
    await standbyPool.end(); standbyPool = null;
    promotedPool = createPool(standbyEndpoint);
    const transport = new PostgresAuditTransport({ client: promotedPool, schemaName });
    const prefix = await transport.query({ streamId: config.streamId });
    assert.equal(prefix.length, 1);
    assert.equal(prefix[0].eventId, initial.intent.deliveryId);
    assert.equal(verifyChain(prefix, key, { expectedCheckpoint: independentFirst }).valid, true);

    announce('recover-on-promoted-writer');
    const deferredAfter = await worker(promotedPool).runOnce();
    assert.deepEqual([deferredAfter.succeeded, deferredAfter.retried, deferredAfter.quarantined, deferredAfter.unknown], [0, 0, 0, 0],
      'Future-lease deferral must not be confused with failure or quarantine');
    const recovered = await worker(promotedPool, { now: () => new Date(fastTimestamp + 2000) }).runOnce();
    assert.equal(recovered.succeeded, 1);
    assert.equal(recovered.receipts[0].eventId, pending.intent.deliveryId);
    const events = await transport.query({ streamId: config.streamId });
    assert.equal(events.length, 2);
    assert.equal(events[1].createdAt, JSON.parse(savedProgress.prepared_json).createdAt);
    const recoveredUnsigned = { ...events[1] };
    delete recoveredUnsigned.integrity;
    assert.equal(canonicalStringify(recoveredUnsigned), savedProgress.prepared_json);
    assert.equal(events[1].operation.occurredAt, pending.intent.occurredAt);
    assert.equal((await promotedPool.query(`SELECT prepared_json FROM ${table('outbox_progress')} WHERE delivery_id = $1`,
      [pending.intent.deliveryId])).rows[0].prepared_json, savedProgress.prepared_json);
    const independentSecond = checkpoint(recovered.receipts[0]);
    assert.equal(verifyChain(events.slice(1), key, { previousCheckpoint: independentFirst, expectedCheckpoint: independentSecond }).valid, true);
    assert.equal((await promotedPool.query(`SELECT id FROM ${table('business')} WHERE id = $1`, [pending.transactionId])).rowCount, 1);
    const outbox = createPostgresOutbox({ pool: promotedPool, schemaName, tableName: 'outbox' });
    assert.equal((await outbox.transaction(pending, () => assert.fail('Promoted primary replayed committed business work'))).status, 'already_committed');
    await assert.rejects(outbox.transaction({ ...pending, intent: { ...pending.intent, kind: 'delete' } },
      () => assert.fail('Conflicting replay executed work')), { code: 'AUDIT_OUTBOX_IDENTITY_MISMATCH' });
    const finalRequest = request();
    await capture(promotedPool, finalRequest, 3);
    const finalDelivery = await worker(promotedPool).runOnce();
    assert.equal(finalDelivery.succeeded, 1);
    const independentFinal = checkpoint(finalDelivery.receipts[0]);
    const complete = await transport.query({ streamId: config.streamId });
    assert.equal(complete.length, 3);
    assert.equal(complete.every((event) => verifyEvent(event, key)), true);
    assert(Date.parse(complete[1].createdAt) > Date.parse(complete[2].createdAt));
    assert.equal(verifyChain(complete, key, { expectedCheckpoint: independentFinal }).valid, true);
    assert.equal(verifyChain(complete.slice(0, -1), key, { expectedCheckpoint: independentFinal }).valid, false);
    assert.equal(Number((await promotedPool.query(`SELECT sequence_number FROM ${table('outbox_streams')} WHERE stream_id = $1`,
      [config.streamId])).rows[0].sequence_number), 3);
    summary.checks.events = 3;
    summary.checks.originalPreparedContentPreserved = true;
    summary.checks.exactReplaySuppressed = true;
    summary.checks.conflictingReplayRejected = true;
    summary.checks.independentFinalCheckpoint = independentFinal;
    summary.checks.truncationRejected = true;
    summary.checks.sequenceSurvivesWallClockRegression = true;
    summary.sourceSha256 = fingerprints();
    assert.deepEqual(summary.sourceSha256, originalSource);
    summary.ok = true;
  } finally {
    if (!summary.ok) failedStage = stage;
    announce('cleanup');
    for (const value of workers) await value.close().catch(() => { cleanupComplete = false; });
    for (const pool of [primaryPool, standbyPool, promotedPool]) if (pool) await pool.end().catch(() => { cleanupComplete = false; });
    for (const name of [standbyName, primaryName]) {
      if (ownedContainer(name)) {
        try { docker(['rm', '--force', '--volumes', name]); } catch { cleanupComplete = false; }
      }
    }
    let ownedNetwork = false;
    try { ownedNetwork = docker(['network', 'inspect', '--format', '{{index .Labels "auditweaver.failover-run"}}', networkName]) === runId; }
    catch { /* Setup may have failed before creating a network. */ }
    if (ownedNetwork) {
      try { docker(['network', 'rm', networkName]); } catch { cleanupComplete = false; }
    }
    try {
      if (docker(['ps', '--all', '--quiet', '--filter', `label=auditweaver.failover-run=${runId}`]) ||
        docker(['network', 'ls', '--quiet', '--filter', `label=auditweaver.failover-run=${runId}`])) cleanupComplete = false;
    } catch { cleanupComplete = false; }
    summary.cleanup = cleanupComplete ? 'complete' : 'incomplete';
    if (!cleanupComplete) summary.ok = false;
  }
  return summary;
}

run().then((summary) => {
  process.stdout.write(`${JSON.stringify(summary)}\n`);
  if (!summary.ok) process.exitCode = 1;
}).catch((problem) => {
  const diagnostic = ['LOCAL_STORAGE_FULL', 'OWNED_DOCKER_OPERATION_FAILED'].includes(problem.code) ? problem.code :
    /^[0-9A-Z]{5}$/u.test(problem.code ?? '') ? problem.code : 'CHECK_OR_RUNTIME_FAILURE';
  process.stderr.write(`${JSON.stringify({ ok: false, code: 'FAILOVER_QUALIFICATION_FAILED', stage: failedStage ?? stage,
    diagnostic, operation: problem.operation, credentialsLogged: false })}\n`);
  process.exitCode = 1;
});
