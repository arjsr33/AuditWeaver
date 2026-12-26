'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { fork, execFileSync } = require('node:child_process');
const path = require('node:path');
const { createPostgresOutbox, buildPostgresOutboxSchema } = require('../../../src/delivery/postgres-outbox');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('../../../src/delivery/postgres-worker');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../../src/transports/postgres');
const { createCheckpoint, verifyChain, verifyEvent } = require('../../../src/integrity');

const container = process.env.AUDIT_RECOVERY_CONTAINER;
const options = { skip: process.env.AUDIT_INTEGRATION !== '1' || !container, timeout: 180000 };
const docker = (args, input) => execFileSync('docker', args, { input, maxBuffer: 16 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'] });

async function killAt(config, stage) {
  const child = fork(path.join(__dirname, 'worker-child.js'), [], { env: { ...process.env,
    AUDIT_RECOVERY_WORKER_CONFIG: JSON.stringify(config) }, execArgv: [], stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
  const timeout = setTimeout(() => child.kill('SIGKILL'), 15000);
  try {
    const observed = await new Promise((resolve, reject) => {
      child.once('message', resolve);
      child.once('exit', () => reject(new Error('Recovery child exited before its requested boundary')));
    });
    assert.equal(observed.stage, stage);
    child.kill('SIGKILL');
    assert.equal((await exited).signal, 'SIGKILL');
  } finally {
    clearTimeout(timeout);
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited;
  }
}

test('PostgreSQL worker: actual SIGKILL windows, database restart and backup restore preserve source identity and trusted checkpoints', options, async () => {
  assert.match(container, /^auditweaver-worker-recovery-[a-f0-9]{10}$/u);
  const inspected = JSON.parse(docker(['inspect', container]).toString())[0];
  assert.equal(inspected.Config.Labels['auditweaver.recovery'], 'true');
  assert.equal(inspected.NetworkSettings.Ports['5432/tcp'][0].HostIp, '127.0.0.1');
  const { Pool, Client } = require('pg');
  const connection = { host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT), user: 'postgres',
    password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 5,
    connectionTimeoutMillis: 2000, statement_timeout: 10000 };
  let pool = new Pool(connection);
  const retained = [];
  const schemas = [];
  const restoredDatabase = `restore_${randomBytes(5).toString('hex')}`;
  let restored = false;
  const clock = Date.parse('2026-12-09T12:00:00.000Z');
  const request = () => ({ transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
    correlationId: randomUUID(), intent: { deliveryId: randomUUID(), occurredAt: '2026-12-09T11:59:59.123Z', kind: 'update', result: 'success' } });
  try {
    for (const size of [1, 4]) for (const window of ['before_append', 'after_append', 'after_commit']) {
      const schemaName = `recovery_${randomBytes(8).toString('hex')}`;
      const table = (name) => `"${schemaName}"."${name}"`;
      await pool.query(`CREATE SCHEMA "${schemaName}"`);
      schemas.push(schemaName);
      await pool.query(buildPostgresOutboxSchema('outbox', schemaName));
      await pool.query(buildPostgresSchema('audit_events', schemaName));
      await pool.query(buildPostgresOutboxWorkerSchema({ schemaName }));
      const key = randomBytes(32);
      const config = { schemaName, streamId: randomUUID(), keyId: 'recovery-test-key', serviceName: 'worker-recovery',
        retentionDays: 30, retentionPolicyVersion: 'recovery-v1', environment: 'test', maxEvents: size, leaseMs: size === 1 ? 100 : 30000 };
      const workerOptions = () => ({ ...config, pool, outboxTableName: 'outbox', integrityKey: key, now: () => new Date(clock + config.leaseMs + 1) });
      const seed = request();
      await createPostgresOutbox({ pool, tableName: 'outbox', schemaName }).transaction(seed, async () => {});
      const baseline = createPostgresOutboxWorker(workerOptions());
      assert.equal((await baseline.runOnce()).succeeded, 1);
      await baseline.close();
      let transport = new PostgresAuditTransport({ client: pool, schemaName });
      const baselineEvent = (await transport.query({ streamId: config.streamId }))[0];
      const trustedPrevious = Object.freeze(createCheckpoint(baselineEvent)); // Held outside the database across restart/restore.
      const group = Array.from({ length: size }, request);
      const delivery = group[0];
      const outbox = createPostgresOutbox({ pool, tableName: 'outbox', schemaName });
      for (const entry of group) await outbox.transaction(entry, async () => {});
      await killAt({ ...config, integrityKey: key.toString('base64'), timestamp: new Date(clock).toISOString(), window }, window);
      const ids = group.map(entry => entry.intent.deliveryId);
      const progress = async () => (await pool.query(`SELECT * FROM ${table('outbox_progress')} WHERE delivery_id = ANY($1::uuid[])`, [ids])).rows;
      const pending = await progress();
      assert.equal(pending.length, size);
      assert.ok(pending.every(row => row.status === (window === 'after_commit' ? 'succeeded' : 'pending')));
      const prepared = new Map(pending.map(row => [row.delivery_id, row.prepared_json]));
      assert.equal((await transport.query()).length, window === 'after_commit' ? size + 1 : 1);
      assert.equal(Number((await pool.query(`SELECT sequence_number FROM ${table('outbox_streams')}`)).rows[0].sequence_number),
        window === 'after_commit' ? size + 1 : 1);

      // Stop host connections, restart this explicitly marked disposable database,
      // and reconnect. The bind-mounted data directory survives container restart.
      await pool.end();
      docker(['restart', container]);
      // Docker may allocate a different ephemeral host port on each start.
      connection.port = Number(docker(['port', container, '5432/tcp']).toString().trim().split(':').at(-1));
      process.env.AUDIT_POSTGRES_PORT = String(connection.port);
      let ready = false;
      for (let attempt = 0; attempt < 40; attempt++) {
        const client = new Client(connection);
        try { await client.connect(); await client.query('SELECT 1'); ready = true; break; } catch {
          await new Promise((resolve) => setTimeout(resolve, 250));
        } finally { await client.end(); }
      }
      assert.equal(ready, true);
      pool = new Pool(connection);
      const restarted = createPostgresOutboxWorker(workerOptions());
      assert.equal((await restarted.runOnce()).succeeded, window === 'after_commit' ? 0 : size);
      const receipt = await restarted.reconcile(delivery.intent.deliveryId);
      assert.equal(receipt.status, 'succeeded');
      assert.equal((await restarted.runOnce()).succeeded, 0);
      transport = new PostgresAuditTransport({ client: pool, schemaName });
      const events = await transport.query({ streamId: config.streamId });
      assert.equal(events.length, size + 1);
      assert.deepEqual(events.slice(1).map(event => event.eventId), ids);
      for (const event of events.slice(1)) assert.equal(event.createdAt, JSON.parse(prepared.get(event.eventId)).createdAt);
      const saved = await progress();
      assert.equal(saved.length, size);
      assert.ok(saved.every(row => row.status === 'succeeded' && row.prepared_json === prepared.get(row.delivery_id)));
      assert.equal(verifyChain(events.slice(1), key, { previousCheckpoint: trustedPrevious,
        expectedCheckpoint: createCheckpoint(events.at(-1)) }).valid, true);
      const replay = await createPostgresOutbox({ pool, tableName: 'outbox', schemaName }).transaction(delivery,
        () => assert.fail('Recovered committed source work must not execute again'));
      assert.equal(replay.status, 'already_committed');
      await assert.rejects(createPostgresOutbox({ pool, tableName: 'outbox', schemaName }).transaction(
        { ...delivery, intent: { ...delivery.intent, kind: 'delete' } }, () => assert.fail('Mismatched recovered source ran work')),
      { code: 'AUDIT_OUTBOX_IDENTITY_MISMATCH' });
      await restarted.close();
      retained.push({ config, key, deliveryId: delivery.intent.deliveryId, prepared,
        trustedPrevious, trustedFinal: Object.freeze(createCheckpoint(events.at(-1))) });
    }

    // pg_dump takes a consistent logical snapshot; restore into a different disposable
    // database, then reconcile using the externally retained keys/checkpoints.
    const dump = docker(['exec', container, 'pg_dump', '-U', 'postgres', '-d', 'auditweaver_test', '--format=custom', '--no-owner', '--no-acl']);
    assert.ok(dump.length > 0);
    docker(['exec', container, 'createdb', '-U', 'postgres', restoredDatabase]);
    restored = true;
    docker(['exec', '-i', container, 'pg_restore', '-U', 'postgres', '-d', restoredDatabase, '--no-owner', '--no-acl'], dump);
    const restoredPool = new Pool({ ...connection, database: restoredDatabase });
    try {
      for (const state of retained) {
        const transport = new PostgresAuditTransport({ client: restoredPool, schemaName: state.config.schemaName });
        const records = await transport.query({ streamId: state.config.streamId });
        assert.equal(records.length, state.config.maxEvents + 1);
        assert.equal(records[1].eventId, state.deliveryId);
        assert.equal(records.every((event) => verifyEvent(event, state.key)), true);
        assert.equal(verifyChain(records, state.key, { expectedCheckpoint: state.trustedFinal }).valid, true);
        assert.equal(verifyChain(records.slice(1), state.key, { previousCheckpoint: state.trustedPrevious,
          expectedCheckpoint: state.trustedFinal }).valid, true);
        assert.equal((await restoredPool.query(`SELECT prepared_json FROM "${state.config.schemaName}"."outbox_progress" WHERE delivery_id = $1`,
          [state.deliveryId])).rows[0].prepared_json, state.prepared.get(state.deliveryId));
        const worker = createPostgresOutboxWorker({ ...state.config, pool: restoredPool, outboxTableName: 'outbox',
          integrityKey: state.key, now: () => new Date(clock + 1000) });
        try {
          for (const id of state.prepared.keys()) assert.equal((await worker.reconcile(id)).status, 'succeeded');
          assert.equal((await worker.runOnce()).succeeded, 0);
          // A restored signed envelope altered afterwards cannot pass reconciliation.
          const changed = structuredClone(records[1]);
          changed.metadata.changed_after_restore = true;
          await restoredPool.query(`UPDATE "${state.config.schemaName}"."audit_events" SET event_json = $2 WHERE event_id = $1`,
            [state.deliveryId, JSON.stringify(changed)]);
          await assert.rejects(worker.reconcile(state.deliveryId), { code: 'AUDIT_WORKER_IDENTITY_MISMATCH' });
        } finally { await worker.close(); }
      }
    } finally { await restoredPool.end(); }
  } finally {
    await pool.end().catch(() => {});
    const cleanup = new Pool(connection);
    try {
      for (const schemaName of schemas) await cleanup.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
    } catch {
      // The outer runner removes this entire explicitly disposable database/data
      // directory even if restart/readiness failed before SQL cleanup was possible.
    } finally { await cleanup.end(); }
    if (restored) docker(['exec', container, 'dropdb', '-U', 'postgres', restoredDatabase]);
  }
});
