'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID: id } = require('node:crypto');
const api = require('auditweaver');

const enabled = process.env.AUDIT_INTEGRATION === '1' &&
  (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));

const definition = {
  eventType: 'record.created',
  version: 'v1',
  action: 'create',
  kind: 'create',
  results: ['success', 'denied'],
  classification: 'general',
  severity: 'medium',
  purposeCode: 'operations',
  jurisdictions: ['gdpr'],
  resourceType: 'record',
  resourceOptionalOnFailure: true,
  retention: { days: 1, policyVersion: 'r1' }
};
const registry = api.createOutboxEventRegistry([definition]);

function request(overrides = {}) {
  return {
    transactionId: id(),
    tenantId: id(),
    actor: { type: 'user', id: id() },
    correlationId: id(),
    intent: {
      eventType: 'record.created',
      definitionVersion: 'v1',
      kind: 'create',
      result: 'success',
      deliveryId: id(),
      occurredAt: '2026-12-01T12:00:00.000Z',
      resourceId: id(),
      ...overrides.intent
    },
    ...overrides
  };
}

function withSchema(name, work) {
  test(`Audit remediation live PG: ${name}`, { skip: !enabled, timeout: 60000 }, async () => {
    const { Pool } = require('pg');
    const pool = new Pool({
      host: '127.0.0.1',
      port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
      user: 'postgres',
      password: process.env.AUDIT_TEST_DB_PASSWORD,
      database: 'auditweaver_test',
      max: 8,
      connectionTimeoutMillis: 5000,
      statement_timeout: 20000
    });
    const schemaName = `rem_${randomBytes(8).toString('hex')}`;
    const table = (t) => `"${schemaName}"."${t}"`;
    try {
      await pool.query(`CREATE SCHEMA "${schemaName}"`);
      await pool.query(api.buildPostgresSchema('audit_events', schemaName));
      await pool.query(api.buildPostgresOutboxSchema('audit_outbox', schemaName));
      await pool.query(api.buildPostgresOutboxWorkerSchema({ schemaName }));
      await work({ pool, schemaName, table });
    } finally {
      try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
    }
  });
}

withSchema('AW-F01/F08/F10/F15: active queue decouples selection, backlog() is fast, groupSize configurable and BEFORE UPDATE blocks lock_guard mutation', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  for (let i = 0; i < 40; i++) await outbox.transaction(request(), () => {});

  assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('audit_outbox_queue')}`)).rows[0].count), 40);
  const worker = api.createPostgresOutboxWorker({
    pool,
    schemaName,
    eventRegistry: registry,
    streamId: id(),
    integrityKey: key,
    keyId: 'v1',
    serviceName: 'remediation',
    retentionDays: 30,
    retentionPolicyVersion: 'r1',
    groupSize: 16,
    maxEvents: 16
  });
  try {
    const before = await worker.backlog();
    assert.equal(before.pending, 40);
    assert.equal(before.quarantined, 0);
    assert.ok(before.oldestPendingMs >= 0);

    const first = await worker.runOnce();
    assert.equal(first.succeeded, 16);
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('audit_outbox_queue')}`)).rows[0].count), 24);

    while ((await worker.runOnce()).succeeded > 0) { /* drain */ }
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('audit_outbox_queue')}`)).rows[0].count), 0);
    assert.equal((await worker.backlog()).pending, 0);

    // BEFORE UPDATE trigger blocks UPDATE even on lock_guard (AW-F15).
    await assert.rejects(
      pool.query(`UPDATE ${table('audit_outbox')} SET lock_guard = DEFAULT`),
      /Audit outbox records are immutable/u
    );
  } finally {
    await worker.close();
  }
});

withSchema('AW-F02/F06/F11: index-backed protectOutbox purge, compactOutbox unpins expired events, lifecycle needs SELECT+DELETE only, and singleTenant lifecycle works', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const streamId = id();
  await pool.query(api.buildPostgresLifecycleSchema({ schemaName }));
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const tenantId = id();
  const r1 = request({ tenantId });
  const r2 = request({ tenantId });
  await outbox.transaction(r1, () => {});
  await outbox.transaction(r2, () => {});

  const past = new Date('2025-01-01T00:00:00.000Z');
  const worker = api.createPostgresOutboxWorker({
    pool,
    schemaName,
    eventRegistry: registry,
    streamId,
    integrityKey: key,
    keyId: 'v1',
    serviceName: 'remediation',
    retentionDays: 1,
    retentionPolicyVersion: 'r1',
    now: () => past
  });
  assert.equal((await worker.runOnce()).succeeded, 2);
  await worker.close();

  // Create a strict least-privilege lifecycle role with ZERO UPDATE on audit_events.
  const lcRole = `${schemaName}_lc_min`;
  await pool.query(`CREATE ROLE ${lcRole}`);
  const scoped = {
    async connect() {
      const client = await pool.connect();
      await client.query(`SET ROLE ${lcRole}`);
      return { query: (...a) => client.query(...a), release: () => client.release(true) };
    }
  };
  try {
    await pool.query(`GRANT USAGE ON SCHEMA "${schemaName}" TO ${lcRole}`);
    await pool.query(`GRANT SELECT, DELETE ON ${table('audit_events')} TO ${lcRole}`);
    await pool.query(`GRANT SELECT, INSERT ON ${table('audit_lifecycle')} TO ${lcRole}`);
    await pool.query(`GRANT SELECT, DELETE ON ${table('audit_outbox')}, ${table('outbox_progress')} TO ${lcRole}`);
    await pool.query(`GRANT SELECT ON ${table('audit_outbox_queue')}, ${table('outbox_streams')} TO ${lcRole}`);

    const token = Symbol('lc');
    const lifecycle = api.createPostgresLifecycle({
      pool: scoped,
      schemaName,
      protectOutbox: {},
      authorize: (_scope, t) => t === token,
      verify: (e) => api.verifyEvent(e, key)
    });

    // Event-scoped hold must succeed with ZERO UPDATE privilege on audit_events (AW-F06).
    await lifecycle.placeHold({ tenantId, eventId: r1.intent.deliveryId, holdId: 'h1', reasonCode: 'check', policyVersion: 'r1' }, token);
    await lifecycle.releaseHold({ tenantId, eventId: r1.intent.deliveryId, holdId: 'h1', reasonCode: 'done', policyVersion: 'r1' }, token);

    // Before compaction, both outbox-delivered rows are protected.
    const beforeCompact = await lifecycle.purge({
      tenantId, runId: 'purge-before', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1'
    }, token);
    assert.equal(beforeCompact.deletedCount, 0);

    // Compact delivered outbox rows older than 2026-01-01: r1 is retired, r2 is preserved because it is the active stream head!
    const compacted = await lifecycle.compactOutbox({
      runId: 'compact-1', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1'
    }, token);
    assert.equal(compacted.compactedCount, 1);

    // Now lifecycle.purge deletes r1 while continuing to protect stream head r2!
    const afterCompact = await lifecycle.purge({
      tenantId, runId: 'purge-after', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1'
    }, token);
    assert.equal(afterCompact.deletedCount, 1);
    assert.equal(afterCompact.boundaries[0].eventId, r1.intent.deliveryId);

    // Single-tenant lifecycle on tenant_id IS NULL events (AW-F11).
    const storage = new api.PostgresAuditTransport({ client: pool, schemaName });
    const logger = api.createAuditLogger({ transport: storage, integrityKey: key, now: () => past });
    const singleEvent = await logger.log({ eventType: 'single.event', retention: { duration: { days: 1 } } });
    await logger.close();

    const singleLc = api.createPostgresLifecycle({
      pool: scoped,
      schemaName,
      singleTenant: true,
      protectOutbox: {},
      authorize: (scope, t) => t === token && scope.tenantId === null,
      verify: (e) => api.verifyEvent(e, key)
    });
    await singleLc.placeHold({ eventId: singleEvent.eventId, holdId: 'sh1', reasonCode: 'review', policyVersion: 'r1' }, token);
    assert.equal((await singleLc.purge({ runId: 'sp1', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, token)).deletedCount, 0);
    await singleLc.releaseHold({ eventId: singleEvent.eventId, holdId: 'sh1', reasonCode: 'done', policyVersion: 'r1' }, token);
    const singlePurged = await singleLc.purge({ runId: 'sp2', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, token);
    assert.equal(singlePurged.deletedCount, 1);
    assert.equal(singlePurged.tenantId, null);
    assert.equal(singlePurged.boundaries[0].eventId, singleEvent.eventId);
  } finally {
    await pool.query(`DROP OWNED BY ${lcRole}; DROP ROLE ${lcRole}`);
  }
});

withSchema('AW-F04: transactionAfter under REPEATABLE READ session default runs work strictly once', async ({ pool, schemaName, table }) => {
  await pool.query(`CREATE TABLE ${table('biz')} (id UUID DEFAULT gen_random_uuid() PRIMARY KEY)`);
  const rrPool = {
    async connect() {
      const client = await pool.connect();
      await client.query('SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      return {
        query: (...a) => client.query(...a),
        release: () => client.release(true)
      };
    }
  };
  const outbox = api.createPostgresOutbox({ pool: rrPool, schemaName, eventRegistry: registry });
  const tx = request();
  delete tx.intent.result;
  delete tx.intent.resourceId;
  let calls = 0;
  const work = async (handle) => {
    calls++;
    const inserted = await handle.query(`INSERT INTO ${table('biz')} DEFAULT VALUES RETURNING id`);
    return { outcome: { result: 'success', resourceId: inserted.rows[0].id }, value: inserted.rows[0].id };
  };
  const [a, b] = await Promise.all([outbox.transactionAfter(tx, work), outbox.transactionAfter(tx, work)]);
  assert.equal(calls, 1);
  assert.equal([a, b].filter((r) => r.status === 'committed').length, 1);
  assert.equal([a, b].filter((r) => r.status === 'already_committed').length, 1);
  assert.equal((await pool.query(`SELECT count(*) FROM ${table('biz')}`)).rows[0].count, '1');
});

withSchema('AW-F05: misconfigured rotated keyId reusing streamId fails health, suspends claims across repeated polls without quarantining any row', async ({ pool, schemaName, table }) => {
  const key1 = randomBytes(32);
  const key2 = randomBytes(32);
  const streamId = id();
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  await outbox.transaction(request(), () => {});

  const w1 = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId, integrityKey: key1, keyId: 'k1',
    serviceName: 'remediation', retentionDays: 30, retentionPolicyVersion: 'r1'
  });
  assert.equal((await w1.health()).ready, true);
  assert.equal((await w1.runOnce()).succeeded, 1);
  await w1.close();

  // Seed 40 fresh rows, then misconfigure worker with rotated keyId k2 reusing active streamId.
  for (let i = 0; i < 40; i++) await outbox.transaction(request(), () => {});
  let epoch = Date.now();
  const misconfigured = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId, integrityKey: key2, keyId: 'k2',
    serviceName: 'remediation', retentionDays: 30, retentionPolicyVersion: 'r1',
    now: () => new Date(epoch)
  });
  // Wrong-key worker must report NOT ready before polling even begins.
  assert.equal((await misconfigured.health()).ready, false);
  // Repeated polling across simulated time advances must NEVER claim, burn retries, or quarantine innocent rows.
  for (let i = 0; i < 10; i++) {
    const r = await misconfigured.runOnce();
    assert.equal(r.succeeded, 0);
    assert.equal(r.retried, 0);
    assert.equal(r.quarantined, 0);
    assert.equal(r.unknown, 1);
    epoch += 5000;
  }
  await misconfigured.close();

  // Zero fresh rows were touched in outbox_progress or quarantined.
  assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('outbox_progress')}`)).rows[0].count), 1);
  assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('outbox_progress')} WHERE status = 'quarantined'`)).rows[0].count), 0);

  // Fixing the worker config (restoring k1 on streamId) delivers all 40 cleanly!
  const fixed = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId, integrityKey: key1, keyId: 'k1',
    serviceName: 'remediation', retentionDays: 30, retentionPolicyVersion: 'r1',
    now: () => new Date(epoch)
  });
  assert.equal((await fixed.health()).ready, true);
  let total = 0;
  for (;;) {
    const r = await fixed.runOnce();
    total += r.succeeded;
    if (!r.succeeded) break;
  }
  assert.equal(total, 40);
  await fixed.close();
  const storage = new api.PostgresAuditTransport({ client: pool, schemaName });
  const events = await storage.query({ streamId, limit: 100 });
  assert.equal(events.length, 41);
  assert.equal(api.verifyChain(events, key1).valid, true);
});

withSchema('AW-F06/F10/F13: strict lock_guard readiness, policy_admin SELECT+INSERT only, cached policyResolver, and partitioned audit_events health', async ({ pool, schemaName, table }) => {
  await pool.query(api.buildPostgresPolicySchema({ schemaName }));
  const badRole = `${schemaName}_bad_del`;
  const broadRole = `${schemaName}_broad_del`;
  const policyRole = `${schemaName}_pol_adm`;
  const roles = [badRole, broadRole, policyRole];
  const connectAs = (role) => ({
    async connect() {
      const client = await pool.connect();
      await client.query(`SET ROLE ${role}`);
      return { query: (...a) => client.query(...a), release: () => client.release(true) };
    }
  });
  try {
    for (const r of roles) {
      await pool.query(`CREATE ROLE ${r}`);
      await pool.query(`GRANT USAGE ON SCHEMA "${schemaName}" TO ${r}`);
    }
    for (const r of [badRole, broadRole]) {
      await pool.query(`GRANT SELECT, INSERT, UPDATE ON ${table('outbox_progress')}, ${table('outbox_streams')} TO ${r}`);
      await pool.query(`GRANT SELECT, INSERT, DELETE ON ${table('audit_outbox_queue')} TO ${r}`);
      await pool.query(`GRANT SELECT, INSERT ON ${table('audit_events')} TO ${r}`);
    }
    // badRole has UPDATE(intent_json) ONLY — missing lock_guard!
    await pool.query(`GRANT SELECT, UPDATE(intent_json) ON ${table('audit_outbox')} TO ${badRole}`);
    // broadRole has UPDATE(lock_guard, intent_json) — over-privileged!
    await pool.query(`GRANT SELECT, UPDATE(lock_guard, intent_json) ON ${table('audit_outbox')} TO ${broadRole}`);
    // policyRole has strictly SELECT, INSERT on audit_policy_history!
    await pool.query(`GRANT SELECT, INSERT ON ${table('audit_policy_history')} TO ${policyRole}`);

    for (const r of [badRole, broadRole]) {
      const client = await connectAs(r).connect();
      try {
        const ready = await api.checkPostgresReadiness({ client, schemaName });
        assert.equal(ready.workerReady, false, `${r} must not report workerReady`);
      } finally {
        client.release();
      }
    }

    const creds = Symbol('policy');
    const history = api.createPostgresPolicyHistory({
      pool: connectAs(policyRole),
      schemaName,
      authorize: (_a, c) => (c === creds ? 'admin' : false)
    });
    const rev = await history.activate({
      revisionId: id(),
      expectedRevision: 0,
      reasonCode: 'init',
      policy: { id: 'p', version: '1', rules: [{ id: 'r', priority: 1, match: {}, capture: 'required' }] }
    }, creds);
    assert.equal(rev.revision, 1);

    // Partitioned audit table (relkind = 'p') recognized by transport.health() (AW-F13).
    await pool.query(`CREATE TABLE ${table('part_events')} (
      event_id VARCHAR(255) COLLATE "C" NOT NULL,
      stream_id VARCHAR(100) COLLATE "C" NOT NULL,
      sequence_number BIGINT NOT NULL,
      event_type VARCHAR(120) COLLATE "C" NOT NULL,
      classification VARCHAR(60) COLLATE "C" NOT NULL,
      service_name VARCHAR(120) COLLATE "C" NOT NULL,
      actor_id VARCHAR(255) COLLATE "C" NULL,
      subject_id VARCHAR(255) COLLATE "C" NULL,
      tenant_id VARCHAR(200) COLLATE "C" NULL,
      created_at TIMESTAMPTZ(3) NOT NULL,
      retention_until TIMESTAMPTZ(3) NOT NULL,
      legal_hold BOOLEAN NOT NULL,
      event_json TEXT NOT NULL,
      UNIQUE (event_id, created_at),
      UNIQUE (stream_id, sequence_number, created_at)
    ) PARTITION BY RANGE (created_at)`);
    const partHealth = await new api.PostgresAuditTransport({ client: pool, schemaName, tableName: 'part_events' }).health();
    assert.equal(partHealth.tablePresent, true);
    assert.equal(partHealth.readable, true);
    assert.equal(partHealth.writable, true);
    assert.deepEqual(partHealth.missingColumns, []);
  } finally {
    for (const r of roles) await pool.query(`DROP OWNED BY ${r}; DROP ROLE ${r}`);
  }
});

withSchema('AW-F09/F12: keyset snapshot avoids disk sort and transactionAfter supports resourceOptionalOnFailure', async ({ pool, schemaName }) => {
  const key = randomBytes(32);
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const tx = request();
  delete tx.intent.result;
  delete tx.intent.resourceId;
  const denied = await outbox.transactionAfter(tx, async () => ({ outcome: { result: 'denied' } }));
  assert.equal(denied.status, 'committed');

  const worker = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'remediation', retentionDays: 30, retentionPolicyVersion: 'r1'
  });
  assert.equal((await worker.runOnce()).succeeded, 1);
  await worker.close();

  const storage = new api.PostgresAuditTransport({ client: pool, schemaName });
  const [ev] = await storage.query();
  assert.equal(ev.outcome.result, 'denied');
  assert.equal(ev.resource, null);

  // Add a few more events across two streams and verify keyset snapshot with statementTimeoutMs.
  const logger = api.createAuditLogger({ transport: storage, integrityKey: key, keyId: 'v1' });
  for (let i = 0; i < 15; i++) await logger.log({ eventType: 'record.updated' });
  await logger.close();

  const snap1 = await api.verifyPostgresSnapshot({ pool, schemaName, keys: { v1: key }, batchSize: 1, statementTimeoutMs: 10000 });
  const snap4 = await api.verifyPostgresSnapshot({ pool, schemaName, keys: { v1: key }, batchSize: 4, statementTimeoutMs: 10000 });
  const snap64 = await api.verifyPostgresSnapshot({ pool, schemaName, keys: { v1: key }, batchSize: 64, statementTimeoutMs: 10000 });
  assert.equal(snap1.valid, true);
  assert.equal(snap1.checked, 16);
  assert.equal(snap1.streams, 2);
  assert.equal(snap4.sha256, snap1.sha256);
  assert.equal(snap64.sha256, snap1.sha256);
});

withSchema('R1: committed tenant-wide and event-scoped legal holds survive concurrent purge under READ COMMITTED, REPEATABLE READ, and SERIALIZABLE defaults', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  await pool.query(api.buildPostgresLifecycleSchema({ schemaName }));
  const past = new Date('2025-01-01T00:00:00.000Z');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const worker = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'r1-test', retentionDays: 1, retentionPolicyVersion: 'r1', now: () => past
  });
  const baseLc = api.createPostgresLifecycle({
    pool, schemaName, protectOutbox: {}, authorize: () => true, verify: (e) => api.verifyEvent(e, key)
  });
  try {
    for (const isolation of ['read committed', 'repeatable read', 'serializable']) {
      for (const scoped of [false, true]) {
        const tenantId = id();
        const r1 = request({ tenantId });
        const r2 = request({ tenantId });
        await outbox.transaction(r1, () => {});
        await outbox.transaction(r2, () => {});
        assert.equal((await worker.runOnce()).succeeded, 2);
        await baseLc.compactOutbox({ runId: `c-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1' }, {});

        let locks = 0;
        const racingPool = {
          async connect() {
            const c = await pool.connect();
            await c.query(`SET default_transaction_isolation = '${isolation}'`);
            return {
              release: () => c.release(true),
              async query(sql, args) {
                if (typeof sql === 'string' && sql.includes('pg_advisory_xact_lock') && ++locks === 2) {
                  assert.equal((await c.query('SHOW transaction_isolation')).rows[0].transaction_isolation, 'read committed');
                  await baseLc.placeHold({
                    tenantId, holdId: `h-${id()}`, reasonCode: 'review', policyVersion: 'r1',
                    ...(scoped ? { eventId: r1.intent.deliveryId } : {})
                  }, {});
                }
                return c.query(sql, args);
              }
            };
          }
        };
        const rLc = api.createPostgresLifecycle({
          pool: racingPool, schemaName, protectOutbox: {}, authorize: () => true, verify: (e) => api.verifyEvent(e, key)
        });
        const report = await rLc.purge({
          tenantId, runId: `p-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1'
        }, {});
        assert.equal(report.deletedCount, 0, `${isolation} (${scoped ? 'event' : 'tenant'}) must not delete held event`);
        assert.equal(report.blockedByHold, !scoped);
        const stillThere = (await pool.query(`SELECT 1 FROM ${table('audit_events')} WHERE event_id = $1`, [r1.intent.deliveryId])).rowCount;
        assert.equal(stillThere, 1, `held event must physically remain under ${isolation}`);
      }
    }
  } finally {
    await worker.close();
  }
});

withSchema('R2: named tenants __single_tenant__ and __outbox__ never collide with singleTenant or global compaction scopes, and v1 migration blocks legacy collisions', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  await pool.query(api.buildPostgresLifecycleSchema({ schemaName }));
  const sharedHoldId = `hold-${id()}`;
  const sharedRunId = `run-${id()}`;
  const single = api.createPostgresLifecycle({
    pool, schemaName, singleTenant: true, protectOutbox: {},
    authorize: (scope) => scope.scopeKind === 'single_tenant' || scope.scopeKind === 'outbox',
    verify: (e) => api.verifyEvent(e, key)
  });
  await single.placeHold({ holdId: sharedHoldId, reasonCode: 'review', policyVersion: 'r1' }, {});

  // Named tenant literally called '__single_tenant__' MUST NOT be able to release the single-tenant hold!
  const namedSingle = api.createPostgresLifecycle({
    pool, schemaName, protectOutbox: {},
    authorize: (scope) => scope.scopeKind === 'tenant' && scope.tenantId === '__single_tenant__',
    verify: (e) => api.verifyEvent(e, key)
  });
  await assert.rejects(
    namedSingle.releaseHold({ tenantId: '__single_tenant__', holdId: sharedHoldId, reasonCode: 'done', policyVersion: 'r1' }, {}),
    { code: 'AUDIT_LIFECYCLE_UNKNOWN' }
  );
  // Same holdId CAN be placed independently by named tenant '__single_tenant__' without conflict!
  const namedPlaced = await namedSingle.placeHold({ tenantId: '__single_tenant__', holdId: sharedHoldId, reasonCode: 'review', policyVersion: 'r1' }, {});
  assert.equal(namedPlaced.scopeKind, 'tenant');
  await namedSingle.releaseHold({ tenantId: '__single_tenant__', holdId: sharedHoldId, reasonCode: 'done', policyVersion: 'r1' }, {});
  // Single-tenant hold is STILL active!
  assert.equal((await single.purge({ runId: `sp-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {})).blockedByHold, true);

  // Global compaction run MUST NOT be readable by named tenant '__outbox__' via getRun!
  await single.compactOutbox({ runId: sharedRunId, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1' }, {});
  const namedOutbox = api.createPostgresLifecycle({
    pool, schemaName, protectOutbox: {},
    authorize: (scope) => scope.scopeKind === 'tenant' && scope.tenantId === '__outbox__',
    verify: (e) => api.verifyEvent(e, key)
  });
  assert.deepEqual(await namedOutbox.getRun({ tenantId: '__outbox__', runId: sharedRunId }, {}), []);
  // Dedicated authorized compaction reader returns the global run cleanly!
  const compactionRows = await single.getCompactionRun({ runId: sharedRunId }, {});
  assert.deepEqual(compactionRows.map((r) => r.kind), ['run_started', 'run_succeeded']);

  // Verify buildPostgresLifecycleMigration blocks when legacy v1 table contains sentinel collisions, and succeeds when clean.
  await pool.query(`CREATE TABLE ${table('legacy_lc')} (
    record_id UUID PRIMARY KEY, target_table TEXT NOT NULL, tenant_id VARCHAR(200) COLLATE "C" NOT NULL,
    kind TEXT NOT NULL, hold_id VARCHAR(100) COLLATE "C", run_id VARCHAR(100) COLLATE "C", event_id VARCHAR(255) COLLATE "C",
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(), evidence_json TEXT NOT NULL
  )`);
  await pool.query(`INSERT INTO ${table('legacy_lc')} (record_id, target_table, tenant_id, kind, hold_id, evidence_json) VALUES ($1,'t','__single_tenant__','hold','h1','{}')`, [id()]);
  await assert.rejects(
    pool.query(api.buildPostgresLifecycleMigration({ schemaName, registryTable: 'legacy_lc', fromVersion: 1 })),
    /ambiguous tenant_id sentinels/u
  );
  await pool.query(`DELETE FROM ${table('legacy_lc')}`);
  await pool.query(`INSERT INTO ${table('legacy_lc')} (record_id, target_table, tenant_id, kind, hold_id, evidence_json) VALUES ($1,'t','tenant-1','hold','h1','{}')`, [id()]);
  await pool.query(`BEGIN; ${api.buildPostgresLifecycleMigration({ schemaName, registryTable: 'legacy_lc', fromVersion: 1 })} COMMIT;`);
  const migrated = await pool.query(`SELECT scope_kind, tenant_id FROM ${table('legacy_lc')}`);
  assert.deepEqual(migrated.rows, [{ scope_kind: 'tenant', tenant_id: 'tenant-1' }]);
});

withSchema('R3: disabled triggers fail readiness, checked CTE capture prevents silent stranding, and repairQueue restores missing rows preserving order and leases', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const token = Symbol('ops');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const worker = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'r3-test', retentionDays: 30, retentionPolicyVersion: 'r1',
    authorizeRecovery: (_a, c) => c === token
  });
  try {
    // Disabling enqueue trigger immediately fails BOTH captureReady and workerReady!
    await pool.query(`ALTER TABLE ${table('audit_outbox')} DISABLE TRIGGER "audit_outbox_enqueue_trg"`);
    let status = await api.checkPostgresReadiness({ client: pool, schemaName });
    assert.equal(status.captureReady, false);
    assert.equal(status.workerReady, false);
    assert.equal((await outbox.health()).ready, false);
    assert.equal((await worker.health()).ready, false);

    // Even if capture runs while trigger is disabled mid-flight, checked CTE STILL enqueues atomically!
    const r1 = request();
    assert.equal((await outbox.transaction(r1, () => {})).status, 'committed');
    assert.equal((await worker.backlog()).pending, 1);

    // Re-enable enqueue trigger, disable immutability trigger -> readiness MUST also fail!
    await pool.query(`ALTER TABLE ${table('audit_outbox')} ENABLE TRIGGER "audit_outbox_enqueue_trg"`);
    await pool.query(`ALTER TABLE ${table('audit_outbox')} DISABLE TRIGGER "audit_outbox_immutable"`);
    status = await api.checkPostgresReadiness({ client: pool, schemaName });
    assert.equal(status.captureReady, false);
    assert.equal(status.workerReady, false);
    await pool.query(`ALTER TABLE ${table('audit_outbox')} ENABLE TRIGGER "audit_outbox_immutable"`);
    assert.equal((await worker.health()).ready, true);

    // Pre-existing conflicting queue row causes capture to fail closed and roll back!
    const rConflict = request();
    await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, 999999)`, [rConflict.intent.deliveryId]);
    await assert.rejects(outbox.transaction(rConflict, () => {}), { code: 'AUDIT_OUTBOX_TRANSACTION_FAILED' });
    assert.equal((await pool.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [rConflict.intent.deliveryId])).rowCount, 0);

    // Simulate restore/drift leaving r1 missing from audit_outbox_queue + stale orphaned entry rConflict in queue.
    const r2 = request();
    await outbox.transaction(r2, () => {});
    await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1`, [r1.intent.deliveryId]);
    assert.equal((await worker.backlog()).pending, 1); // r2 only (r1 missing, rConflict orphaned)

    const dry = await worker.repairQueue(token, { dryRun: true });
    assert.equal(dry.missing, 1);
    assert.equal(dry.repaired, 0);
    assert.equal(dry.stale, 1);
    assert.equal(dry.pruned, 0);

    const fixed = await worker.repairQueue(token);
    assert.equal(fixed.missing, 1);
    assert.equal(fixed.repaired, 1);
    assert.equal(fixed.stale, 1);
    assert.equal(fixed.pruned, 1);

    const drained = await worker.runOnce();
    assert.equal(drained.succeeded, 2);
    // Original capture order preserved: r1 delivered before r2!
    assert.deepEqual(drained.receipts.map((r) => r.deliveryId), [r1.intent.deliveryId, r2.intent.deliveryId]);
  } finally {
    await worker.close();
  }
});

withSchema('R4 & R6: whole-transaction atomic compaction never orphans multi-event primaries and opt-in includeLegacyUnaged retires null-delivered_at rows', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  await pool.query(api.buildPostgresLifecycleSchema({ schemaName }));
  const past = new Date('2025-01-01T00:00:00.000Z');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const worker = api.createPostgresOutboxWorker({
    pool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'r4r6-test', retentionDays: 1, retentionPolicyVersion: 'r1', now: () => past
  });
  const authScopes = [];
  const lc = api.createPostgresLifecycle({
    pool, schemaName, protectOutbox: {},
    authorize: (scope) => { authScopes.push(scope); return true; },
    verify: (e) => api.verifyEvent(e, key)
  });
  try {
    // Multi-event transaction: primary + additional capture (additional becomes live stream head).
    const tenantId = id();
    const primary = request({ tenantId });
    let callbacks = 0;
    const work = async (tx) => {
      callbacks++;
      await tx.capture({ ...primary.intent, deliveryId: id() });
    };
    const committed = await outbox.transaction(primary, work);
    assert.equal(committed.receipts.length, 2);
    assert.equal((await worker.runOnce()).succeeded, 2);

    // Compaction MUST NOT retire primary while additional is the active stream head (R4)!
    const cBlocked = await lc.compactOutbox({ runId: 'c-blocked', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1' }, {});
    assert.equal(cBlocked.compactedCount, 0);
    assert.equal((await outbox.reconcile(primary)).status, 'committed');
    assert.equal((await outbox.transaction(primary, work)).status, 'already_committed');
    assert.equal(callbacks, 1);

    // Advance stream head with a newer transaction so the 2-event transaction becomes fully eligible.
    const newer = request({ tenantId });
    await outbox.transaction(newer, () => {});
    assert.equal((await worker.runOnce()).succeeded, 1);

    // limit: 1 MUST NOT split the 2-event transaction!
    const cNoSplit = await lc.compactOutbox({ runId: 'c-nosplit', cutoff: '2026-01-01T00:00:00.000Z', limit: 1, reasonCode: 'compact', policyVersion: 'r1' }, {});
    assert.equal(cNoSplit.compactedCount, 0);
    assert.equal(cNoSplit.mayHaveMore, true);

    // limit: 2 retires BOTH members atomically as 1 complete transaction!
    const cWhole = await lc.compactOutbox({ runId: 'c-whole', cutoff: '2026-01-01T00:00:00.000Z', limit: 2, reasonCode: 'compact', policyVersion: 'r1' }, {});
    assert.equal(cWhole.compactedCount, 2);
    assert.equal(cWhole.compactedTransactions, 1);

    // Simulate pre-upgrade legacy succeeded row (delivered_at IS NULL, older captured_at) + newer stream head (R6).
    await pool.query(`UPDATE ${table('outbox_progress')} SET delivered_at = NULL WHERE delivery_id = $1`, [newer.intent.deliveryId]);
    await pool.query(`ALTER TABLE ${table('audit_outbox')} DISABLE TRIGGER "audit_outbox_immutable"`);
    await pool.query(`UPDATE ${table('audit_outbox')} SET captured_at = '2025-01-01T00:00:00.000Z' WHERE delivery_id = $1`, [newer.intent.deliveryId]);
    await pool.query(`ALTER TABLE ${table('audit_outbox')} ENABLE TRIGGER "audit_outbox_immutable"`);
    const headTx = request({ tenantId });
    await outbox.transaction(headTx, () => {});
    assert.equal((await worker.runOnce()).succeeded, 1);

    // metrics().unagedSucceeded exposes the exact count of legacy null-delivered_at rows!
    assert.equal((await worker.metrics()).unagedSucceeded, 1);
    // Default compaction leaves legacy unaged rows untouched!
    assert.equal((await lc.compactOutbox({ runId: 'c-def', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1' }, {})).compactedCount, 0);
    // Explicit authorized includeLegacyUnaged: true retires it without fabricating delivered_at and unpins audit_events for purge!
    const cLegacy = await lc.compactOutbox({
      runId: 'c-legacy', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1', includeLegacyUnaged: true
    }, {});
    assert.equal(cLegacy.compactedCount, 1);
    assert.equal(cLegacy.includeLegacyUnaged, true);
    assert.equal(authScopes.at(-1).includeLegacyUnaged, true);
    assert.equal((await worker.metrics()).unagedSucceeded, 0);
    const purged = await lc.purge({ tenantId, runId: 'p-legacy', cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
    assert.equal(purged.deletedCount, 3); // primary + additional + legacy newer; headTx still protected!
  } finally {
    await worker.close();
  }
});

withSchema('A1: migrated v1 lifecycle holds/runs replay and release cleanly without altering historical bytes, while rejecting contradictory history', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const registryTable = 'migrated_lc';
  const lcTable = table(registryTable);
  const tenantId = id();
  const past = new Date('2025-01-01T00:00:00.000Z');
  const storage = new api.PostgresAuditTransport({ client: pool, schemaName });
  const logger = api.createAuditLogger({ transport: storage, integrityKey: key, now: () => past });
  const ev1 = await logger.log({ eventType: 'record.created', tenantId, retention: { duration: { days: 1 } } });
  const ev2 = await logger.log({ eventType: 'record.created', tenantId, retention: { duration: { days: 1 } } });
  await logger.close();

  // Construct exact 0.0.3 (v1) lifecycle schema and populate immutable v1 records (no scopeKind in JSON).
  const target = `${schemaName}.audit_events`;
  await pool.query(`CREATE TABLE ${lcTable} (
    record_id UUID PRIMARY KEY,
    target_table TEXT NOT NULL,
    tenant_id VARCHAR(200) COLLATE "C" NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('hold', 'release', 'run_started', 'run_succeeded', 'run_failed')),
    hold_id VARCHAR(100) COLLATE "C",
    run_id VARCHAR(100) COLLATE "C",
    event_id VARCHAR(255) COLLATE "C",
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
    evidence_json TEXT NOT NULL CHECK (octet_length(evidence_json) <= 1048576 AND json_typeof(evidence_json::json) = 'object'),
    CHECK ((kind IN ('hold', 'release') AND hold_id IS NOT NULL AND run_id IS NULL)
      OR (kind IN ('run_started', 'run_succeeded', 'run_failed') AND run_id IS NOT NULL AND hold_id IS NULL))
  );
  CREATE UNIQUE INDEX "${registryTable}_hold" ON ${lcTable} (target_table, tenant_id, hold_id) WHERE kind = 'hold';
  CREATE UNIQUE INDEX "${registryTable}_release" ON ${lcTable} (target_table, tenant_id, hold_id) WHERE kind = 'release';
  CREATE UNIQUE INDEX "${registryTable}_run_started" ON ${lcTable} (target_table, tenant_id, run_id) WHERE kind = 'run_started';
  CREATE UNIQUE INDEX "${registryTable}_run_terminal" ON ${lcTable} (target_table, tenant_id, run_id) WHERE kind IN ('run_succeeded', 'run_failed');
  CREATE OR REPLACE FUNCTION ${table(`${registryTable}_deny_mutation`)}() RETURNS trigger LANGUAGE plpgsql AS $b$
  BEGIN RAISE EXCEPTION 'Audit lifecycle records are append-only'; END; $b$;
  CREATE TRIGGER "${registryTable}_immutable" BEFORE UPDATE OR DELETE ON ${lcTable} FOR EACH ROW EXECUTE FUNCTION ${table(`${registryTable}_deny_mutation`)}();
  CREATE TRIGGER "${registryTable}_no_truncate" BEFORE TRUNCATE ON ${lcTable} FOR EACH STATEMENT EXECUTE FUNCTION ${table(`${registryTable}_deny_mutation`)}();`);

  const tenantHold = { tenantId, reasonCode: 'review', policyVersion: 'r1', holdId: `th-${id()}` };
  const eventHold = { tenantId, reasonCode: 'case', policyVersion: 'r1', holdId: `eh-${id()}`, eventId: ev2.eventId };
  const releasedHold = { tenantId, reasonCode: 'old', policyVersion: 'r1', holdId: `rh-${id()}` };
  const priorRelease = { ...releasedHold, reasonCode: 'closed' };
  const priorPurge = { tenantId, reasonCode: 'expiry', policyVersion: 'r1', runId: `pr-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 100 };

  const insertV1 = (kind, holdId, runId, eventId, evidence) => pool.query(
    `INSERT INTO ${lcTable} (record_id, target_table, tenant_id, kind, hold_id, run_id, event_id, evidence_json) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [id(), target, tenantId, kind, holdId, runId, eventId, JSON.stringify(evidence)]
  );
  await insertV1('hold', tenantHold.holdId, null, null, { ...tenantHold, target, kind: 'hold' });
  await insertV1('hold', eventHold.holdId, null, eventHold.eventId, { ...eventHold, target, kind: 'hold' });
  await insertV1('hold', releasedHold.holdId, null, null, { ...releasedHold, target, kind: 'hold' });
  await insertV1('release', priorRelease.holdId, null, null, { ...priorRelease, target, kind: 'release' });
  await insertV1('run_started', null, priorPurge.runId, null, { ...priorPurge, target, status: 'started' });
  await insertV1('run_succeeded', null, priorPurge.runId, null, { ...priorPurge, target, status: 'succeeded', blockedByHold: true, deletedCount: 0, mayHaveMore: false, boundaries: [] });

  const beforeBytes = (await pool.query(`SELECT record_id, evidence_json FROM ${lcTable} ORDER BY record_id`)).rows;

  // Upgrade via buildPostgresLifecycleMigration({ fromVersion: 1 }) and verify rerunning fails closed.
  await pool.query(`BEGIN; ${api.buildPostgresLifecycleMigration({ schemaName, registryTable, fromVersion: 1 })} COMMIT;`);
  await assert.rejects(
    pool.query(`BEGIN; ${api.buildPostgresLifecycleMigration({ schemaName, registryTable, fromVersion: 1 })} COMMIT;`),
    /already upgraded|already exists/u
  );

  // Verify historical JSON bytes remained byte-for-byte untouched after migration.
  assert.deepEqual((await pool.query(`SELECT record_id, evidence_json FROM ${lcTable} ORDER BY record_id`)).rows, beforeBytes);

  const v2 = api.createPostgresLifecycle({
    pool, schemaName, registryTable, protectOutbox: {},
    authorize: () => true,
    verify: (e) => api.verifyEvent(e, key)
  });

  // Historical run read preserves untouched legacy JSON without fabricating scopeKind in stored evidence.
  const histRun = await v2.getRun({ tenantId, runId: priorPurge.runId }, {});
  assert.equal(histRun.length, 2);
  assert.equal(Object.hasOwn(histRun[0].evidence, 'scopeKind'), false);

  // Idempotent replays of migrated holds, releases, and purge runs succeed; different-content retries reject.
  const replayedHold = await v2.placeHold(tenantHold, {});
  assert.equal(replayedHold.kind, 'hold');
  await assert.rejects(v2.placeHold({ ...tenantHold, reasonCode: 'different' }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
  const replayedEventHold = await v2.placeHold(eventHold, {});
  assert.equal(replayedEventHold.eventId, ev2.eventId);
  await assert.rejects(v2.placeHold({ ...eventHold, eventId: ev1.eventId }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
  const replayedRelease = await v2.releaseHold(priorRelease, {});
  assert.equal(replayedRelease.kind, 'release');
  await assert.rejects(v2.placeHold(releasedHold, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
  const replayedPurge = await v2.purge(priorPurge, {});
  assert.equal(replayedPurge.status, 'succeeded');
  assert.equal(replayedPurge.blockedByHold, true);
  await assert.rejects(v2.purge({ ...priorPurge, limit: 50 }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });

  // Releasing migrated tenant-wide hold succeeds, replays idempotently, and unblocks purge ONLY for ev1 (ev2 still event-held).
  const relTenant = await v2.releaseHold({ ...tenantHold, reasonCode: 'done' }, {});
  assert.equal(relTenant.kind, 'release');
  assert.equal(relTenant.scopeKind, 'tenant');
  assert.deepEqual(await v2.releaseHold({ ...tenantHold, reasonCode: 'done' }, {}), relTenant);
  await assert.rejects(v2.releaseHold({ ...tenantHold, reasonCode: 'other' }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });

  const afterTenantRelease = await v2.purge({ tenantId, runId: `p1-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(afterTenantRelease.blockedByHold, false);
  assert.equal(afterTenantRelease.deletedCount, 1);
  assert.equal(afterTenantRelease.boundaries[0].eventId, ev1.eventId);

  // Event-specific migrated hold cannot be released with wrong/missing eventId; releasing with exact eventId enables purging ev2.
  await assert.rejects(v2.releaseHold({ tenantId, holdId: eventHold.holdId, reasonCode: 'done', policyVersion: 'r1' }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
  await assert.rejects(v2.releaseHold({ tenantId, holdId: eventHold.holdId, eventId: ev1.eventId, reasonCode: 'done', policyVersion: 'r1' }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
  const relEvent = await v2.releaseHold({ ...eventHold, reasonCode: 'done' }, {});
  assert.equal(relEvent.kind, 'release');
  assert.equal(relEvent.eventId, ev2.eventId);

  const afterEventRelease = await v2.purge({ tenantId, runId: `p2-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(afterEventRelease.deletedCount, 1);
  assert.equal(afterEventRelease.boundaries[0].eventId, ev2.eventId);

  // All original v1 historical rows remain byte-for-byte unchanged!
  const persistedOld = (await pool.query(
    `SELECT record_id, evidence_json FROM ${lcTable} WHERE record_id = ANY($1::uuid[]) ORDER BY record_id`,
    [beforeBytes.map((r) => r.record_id)]
  )).rows;
  assert.deepEqual(persistedOld, beforeBytes);

  // Contradictory legacy history (missing scopeKind on single_tenant or mismatched tenantId in JSON) MUST be rejected.
  const badHoldId = `bad-${id()}`;
  await pool.query(
    `INSERT INTO ${lcTable} (record_id, target_table, scope_kind, tenant_id, kind, hold_id, evidence_json) VALUES ($1,$2,'tenant',$3,'hold',$4,$5)`,
    [id(), target, tenantId, badHoldId, JSON.stringify({ tenantId: 'other-tenant', reasonCode: 'r', policyVersion: 'p', holdId: badHoldId, target, kind: 'hold' })]
  );
  await assert.rejects(v2.releaseHold({ tenantId, holdId: badHoldId, reasonCode: 'done', policyVersion: 'p' }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });

  const badSingleHoldId = `bads-${id()}`;
  await pool.query(
    `INSERT INTO ${lcTable} (record_id, target_table, scope_kind, tenant_id, kind, hold_id, evidence_json) VALUES ($1,$2,'single_tenant',NULL,'hold',$3,$4)`,
    [id(), target, badSingleHoldId, JSON.stringify({ tenantId: null, reasonCode: 'r', policyVersion: 'p', holdId: badSingleHoldId, target, kind: 'hold' })]
  );
  const singleV2 = api.createPostgresLifecycle({ pool, schemaName, registryTable, singleTenant: true, authorize: () => true, verify: (e) => api.verifyEvent(e, key) });
  await assert.rejects(singleV2.releaseHold({ holdId: badSingleHoldId, reasonCode: 'done', policyVersion: 'p' }, {}), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
});

withSchema('A2: repairQueue coordinates with concurrent recover(), resolves capture-order orphan conflicts, preserves leases and reports locked skips', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const token = Symbol('ops');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const baseWorker = {
    pool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'a2-test', retentionDays: 30, retentionPolicyVersion: 'r1',
    authorizeRecovery: (_a, c) => c === token
  };

  // Part 1: repairRace — concurrent recover() between stale candidate selection and deletion MUST NOT be pruned!
  const r1 = request();
  await outbox.transaction(r1, () => {});
  const failingPool = {
    async connect() {
      const c = await pool.connect();
      return {
        release: (d) => c.release(d),
        query: (sql, args) => {
          if (typeof sql === 'string' && sql.startsWith('INSERT INTO') && sql.includes('"audit_events"')) {
            return Promise.reject(new Error('synthetic storage interruption'));
          }
          return c.query(sql, args);
        }
      };
    }
  };
  const failWorker = api.createPostgresOutboxWorker({ ...baseWorker, pool: failingPool, maxAttempts: 1 });
  assert.equal((await failWorker.runOnce()).quarantined, 1);
  await failWorker.close();

  // Restore drift leaves stale queue entry for the quarantined row.
  await pool.query(`INSERT INTO ${table('audit_outbox_queue')} SELECT delivery_id, capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [r1.intent.deliveryId]);

  const recoveryWorker = api.createPostgresOutboxWorker(baseWorker);
  let recoveredStatus = null;
  const racingRepairWorker = api.createPostgresOutboxWorker({
    ...baseWorker,
    pool: {
      async connect() {
        const c = await pool.connect();
        return {
          release: (d) => c.release(d),
          async query(sql, args) {
            const res = await c.query(sql, args);
            if (!recoveredStatus && typeof sql === 'string' && sql.startsWith('SELECT q.delivery_id FROM') && sql.includes('LEFT JOIN') && res.rows.length) {
              recoveredStatus = (await recoveryWorker.recover(r1.intent.deliveryId, token)).status;
            }
            return res;
          }
        };
      }
    }
  });
  try {
    const firstRepair = await racingRepairWorker.repairQueue(token);
    assert.equal(recoveredStatus, 'pending');
    assert.equal(firstRepair.pruned, 0, 'repairQueue must not prune a row concurrently recovered to pending');
    const delivered = await recoveryWorker.runOnce();
    assert.equal(delivered.succeeded, 1, 'recovered row must remain selectable and deliver on first runOnce()');
    assert.equal(delivered.receipts[0].deliveryId, r1.intent.deliveryId);
    assert.equal((await recoveryWorker.backlog()).pending, 0);
    assert.equal((await recoveryWorker.metrics()).pending, 0);

    // Part 2: capture-order orphan conflict resolved in a single pass with no misleading completion flag!
    const r2 = request();
    await outbox.transaction(r2, () => {});
    const [{ capture_order: ord2 }] = (await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1 RETURNING capture_order`, [r2.intent.deliveryId])).rows;
    await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, $2)`, [id(), ord2]);

    const conflictRepair = await recoveryWorker.repairQueue(token);
    assert.equal(conflictRepair.pruned, 1);
    assert.equal(conflictRepair.repaired, 1);
    assert.equal(conflictRepair.mayHaveMore, false);
    const delivered2 = await recoveryWorker.runOnce();
    assert.equal(delivered2.succeeded, 1);
    assert.equal(delivered2.receipts[0].deliveryId, r2.intent.deliveryId);
    assert.equal((await recoveryWorker.backlog()).pending, 0);
    assert.equal((await recoveryWorker.metrics()).pending, 0);

    // Part 3: held lock during repair skips locked row safely and reports mayHaveMore: true!
    const r3 = request();
    await outbox.transaction(r3, () => {});
    const failWorker3 = api.createPostgresOutboxWorker({ ...baseWorker, pool: failingPool, maxAttempts: 1 });
    assert.equal((await failWorker3.runOnce()).quarantined, 1);
    await failWorker3.close();
    await pool.query(`INSERT INTO ${table('audit_outbox_queue')} SELECT delivery_id, capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [r3.intent.deliveryId]);

    const locker = await pool.connect();
    try {
      await locker.query('BEGIN');
      await locker.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = $1 FOR UPDATE`, [r3.intent.deliveryId]);
      const lockedRepair = await recoveryWorker.repairQueue(token);
      assert.equal(lockedRepair.pruned, 0);
      assert.equal(lockedRepair.mayHaveMore, true, 'skipped locked stale row must report mayHaveMore: true');
      await locker.query('ROLLBACK');
    } finally {
      locker.release();
    }
    // After lock release, repair prunes it cleanly, AND if an orphan occupies a quarantined row's order, recover() fails closed rather than silently stranding.
    assert.equal((await recoveryWorker.repairQueue(token)).pruned, 1);
    const [{ capture_order: ord3 }] = (await pool.query(`SELECT capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [r3.intent.deliveryId])).rows;
    await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, $2)`, [id(), ord3]);
    await assert.rejects(recoveryWorker.recover(r3.intent.deliveryId, token), { code: 'AUDIT_WORKER_RECOVERY_REJECTED' });
    assert.equal((await recoveryWorker.repairQueue(token)).pruned, 1);
    assert.equal((await recoveryWorker.recover(r3.intent.deliveryId, token)).status, 'pending');
    assert.equal((await recoveryWorker.runOnce()).succeeded, 1);

    // Part 4: concurrent repairQueue calls + active lease preservation!
    const batch = [];
    for (let i = 0; i < 6; i++) {
      const reqItem = request();
      await outbox.transaction(reqItem, () => {});
      batch.push(reqItem);
    }
    await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = ANY($1::uuid[])`, [batch.map((b) => b.intent.deliveryId)]);
    const wA = api.createPostgresOutboxWorker(baseWorker);
    const wB = api.createPostgresOutboxWorker(baseWorker);
    try {
      const [repA, repB] = await Promise.all([wA.repairQueue(token), wB.repairQueue(token)]);
      assert.equal(repA.repaired + repB.repaired, 6);
      const deliveredBatch = await recoveryWorker.runOnce();
      assert.equal(deliveredBatch.succeeded, 6);
      assert.deepEqual(deliveredBatch.receipts.map((r) => r.deliveryId), batch.map((b) => b.intent.deliveryId));
    } finally {
      await wA.close();
      await wB.close();
    }

    // Part 5: active lease preservation during repairQueue (prepared_json, attempts, lease_token/lease_until untouched).
    let epoch = Date.parse('2026-12-01T12:00:00.000Z');
    const rLease = request();
    await outbox.transaction(rLease, () => {});
    let lostCommit = false;
    const crashAfterClaimPool = {
      async connect() {
        const c = await pool.connect();
        let claimed = false;
        return {
          release: (d) => c.release(d),
          async query(sql, args) {
            const res = await c.query(sql, args);
            if (typeof sql === 'string' && sql.startsWith('INSERT INTO') && sql.includes('"outbox_progress"')) claimed = true;
            if (sql === 'COMMIT' && claimed && !lostCommit) {
              lostCommit = true;
              c.connection.stream.destroy();
              throw new Error('simulated claim commit drop');
            }
            return res;
          }
        };
      }
    };
    const claimer = api.createPostgresOutboxWorker({ ...baseWorker, pool: crashAfterClaimPool, leaseMs: 10000, maxEvents: 1, now: () => new Date(epoch) });
    assert.equal((await claimer.runOnce()).unknown, 1);
    await claimer.close();
    const beforeLease = (await pool.query(`SELECT attempts, lease_token, lease_until, prepared_json FROM ${table('outbox_progress')} WHERE delivery_id = $1`, [rLease.intent.deliveryId])).rows[0];
    assert.ok(beforeLease.lease_token);
    await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1`, [rLease.intent.deliveryId]);
    const leaseRepair = await recoveryWorker.repairQueue(token);
    assert.equal(leaseRepair.repaired, 1);
    const afterLease = (await pool.query(`SELECT attempts, lease_token, lease_until, prepared_json FROM ${table('outbox_progress')} WHERE delivery_id = $1`, [rLease.intent.deliveryId])).rows[0];
    assert.deepEqual(afterLease, beforeLease, 'repairQueue must preserve active leases, attempts and prepared_json');
    const clockWorker = api.createPostgresOutboxWorker({ ...baseWorker, leaseMs: 10000, now: () => new Date(epoch) });
    try {
      assert.equal((await clockWorker.runOnce()).succeeded, 0, 'active lease must still block premature delivery');
      epoch += 11000;
      const afterExpiry = await clockWorker.runOnce();
      assert.equal(afterExpiry.succeeded, 1);
      assert.equal(afterExpiry.receipts[0].deliveryId, rLease.intent.deliveryId);
    } finally {
      await clockWorker.close();
    }
  } finally {
    await recoveryWorker.close();
    await racingRepairWorker.close();
  }
});

withSchema('A3: concurrent stream advancement, compaction and expiry during health() and runOnce() never falsely suspend a healthy worker', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const streamId = id();
  const tenantId = id();
  const past = new Date('2025-01-01T00:00:00.000Z');
  await pool.query(api.buildPostgresLifecycleSchema({ schemaName }));
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const baseWorker = {
    pool, schemaName, eventRegistry: registry, streamId, integrityKey: key, keyId: 'v1',
    serviceName: 'a3-test', retentionDays: 1, retentionPolicyVersion: 'r1', now: () => past
  };
  const lc = api.createPostgresLifecycle({
    pool, schemaName, protectOutbox: {}, authorize: () => true, verify: (e) => api.verifyEvent(e, key)
  });

  const advanceAndPurgeOldHead = async () => {
    const prevHeadId = (await pool.query(`SELECT last_event_id FROM ${table('outbox_streams')} WHERE stream_id = $1`, [streamId])).rows[0]?.last_event_id;
    assert.ok(prevHeadId, 'stream must have an active head before advancement');
    await outbox.transaction(request({ tenantId }), () => {});
    const helper = api.createPostgresOutboxWorker(baseWorker);
    let delivered;
    try { delivered = (await helper.runOnce()).succeeded; } finally { await helper.close(); }
    const compacted = (await lc.compactOutbox({ runId: `c-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1' }, {})).compactedCount;
    const deleted = (await lc.purge({ tenantId, runId: `p-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {})).deletedCount;
    assert.equal(delivered, 1);
    assert.ok(compacted >= 1);
    assert.ok(deleted >= 1);
    assert.equal((await pool.query(`SELECT 1 FROM ${table('audit_events')} WHERE event_id = $1`, [prevHeadId])).rowCount, 0, 'former head must be physically purged');
    return { delivered, compacted, deleted, prevHeadId };
  };

  await outbox.transaction(request({ tenantId }), () => {});
  const seedWorker = api.createPostgresOutboxWorker(baseWorker);
  assert.equal((await seedWorker.runOnce()).succeeded, 1);
  await seedWorker.close();

  // Case 1: concurrent advancement + compaction + purge overlapping with worker.health()
  let healthTriggered = false;
  let healthPreflightQueries = 0;
  const healthProxyPool = {
    async connect() {
      const c = await pool.connect();
      return {
        release: (d) => c.release(d),
        async query(sql, args) {
          const isPreflightHead = typeof sql === 'string' && sql.includes('"outbox_streams"') && !sql.includes('FOR UPDATE') && !sql.includes('INSERT INTO');
          if (isPreflightHead) healthPreflightQueries++;
          const res = await c.query(sql, args);
          if (!healthTriggered && isPreflightHead && res.rows.length) {
            healthTriggered = true;
            await advanceAndPurgeOldHead();
          }
          return res;
        }
      };
    }
  };
  const wHealth = api.createPostgresOutboxWorker({ ...baseWorker, pool: healthProxyPool });
  try {
    const h1 = await wHealth.health();
    const h2 = await wHealth.health();
    assert.equal(healthTriggered, true, 'maintenance transition must actually occur during health preflight');
    assert.equal(h1.ready, true, 'healthy worker must remain ready when former head is legitimately retired');
    assert.equal(h2.ready, true);
    assert.equal(healthPreflightQueries, 2, 'each health() must use one snapshot-consistent head+envelope query');
    await outbox.transaction(request({ tenantId }), () => {});
    const drained = await wHealth.runOnce();
    assert.equal(drained.unknown, 0);
    assert.equal(drained.succeeded, 1);
  } finally {
    await wHealth.close();
  }

  // Case 2: concurrent advancement + compaction + purge overlapping with worker.runOnce() preflight
  let runTriggered = false;
  const runProxyPool = {
    async connect() {
      const c = await pool.connect();
      return {
        release: (d) => c.release(d),
        async query(sql, args) {
          const isPreflightHead = typeof sql === 'string' && sql.includes('"outbox_streams"') && !sql.includes('FOR UPDATE') && !sql.includes('INSERT INTO');
          const res = await c.query(sql, args);
          if (!runTriggered && isPreflightHead && res.rows.length) {
            runTriggered = true;
            await advanceAndPurgeOldHead();
            await outbox.transaction(request({ tenantId }), () => {});
          }
          return res;
        }
      };
    }
  };
  const wRun = api.createPostgresOutboxWorker({ ...baseWorker, pool: runProxyPool });
  try {
    const r = await wRun.runOnce();
    assert.equal(runTriggered, true, 'maintenance transition must actually occur during runOnce preflight');
    assert.equal(r.unknown, 0);
    assert.equal(r.succeeded, 1);
    assert.equal((await wRun.health()).ready, true);
  } finally {
    await wRun.close();
  }

  // Negative control: genuine deleted current head (without advancing stream) MUST still fault and suspend claims without quarantining.
  await outbox.transaction(request({ tenantId }), () => {});
  const headId = (await pool.query(`SELECT last_event_id FROM ${table('outbox_streams')} WHERE stream_id = $1`, [streamId])).rows[0].last_event_id;
  await pool.query(`DELETE FROM ${table('audit_events')} WHERE event_id = $1`, [headId]);
  const broken = api.createPostgresOutboxWorker(baseWorker);
  try {
    assert.equal((await broken.health()).ready, false);
    const p1 = await broken.runOnce();
    const p2 = await broken.runOnce();
    assert.deepEqual([p1.succeeded, p1.retried, p1.quarantined, p1.unknown], [0, 0, 0, 1]);
    assert.deepEqual([p2.succeeded, p2.retried, p2.quarantined, p2.unknown], [0, 0, 0, 1]);
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('outbox_progress')} WHERE status = 'quarantined'`)).rows[0].count), 0);
  } finally {
    await broken.close();
  }
});

withSchema('A5: checkPostgresReadiness rejects column-restricted, conditional, statement-level, misbound, or wrong-timing triggers on fresh and migrated schemas under least privilege', async ({ pool, schemaName, table }) => {
  const src = table('audit_outbox');
  const immFn = table('audit_outbox_deny_mutation');
  const enqFn = table('audit_outbox_enqueue');
  const check = (client = pool, schema = schemaName) => api.checkPostgresReadiness({ client, schemaName: schema });

  const initial = await check();
  assert.equal(initial.captureReady, true);
  assert.equal(initial.workerReady, true);

  // Create a dummy no-op trigger function to test misbound function detection.
  await pool.query(`CREATE FUNCTION ${table('noop_trg')}() RETURNS trigger LANGUAGE plpgsql AS $b$ BEGIN RETURN NEW; END; $b$`);

  const badImmutableCases = [
    ['column-restricted UPDATE OF intent_json', `CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE OF intent_json ON ${src} FOR EACH ROW EXECUTE FUNCTION ${immFn}()`],
    ['conditional WHEN clause', `CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE ON ${src} FOR EACH ROW WHEN (OLD.is_primary = true) EXECUTE FUNCTION ${immFn}()`],
    ['statement-level trigger', `CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE ON ${src} FOR EACH STATEMENT EXECUTE FUNCTION ${immFn}()`],
    ['AFTER UPDATE instead of BEFORE UPDATE', `CREATE TRIGGER audit_outbox_immutable AFTER UPDATE ON ${src} FOR EACH ROW EXECUTE FUNCTION ${immFn}()`],
    ['extra DELETE event', `CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE OR DELETE ON ${src} FOR EACH ROW EXECUTE FUNCTION ${immFn}()`],
    ['misbound function', `CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE ON ${src} FOR EACH ROW EXECUTE FUNCTION ${table('noop_trg')}()`]
  ];
  for (const [label, ddl] of badImmutableCases) {
    await pool.query(`DROP TRIGGER audit_outbox_immutable ON ${src}`);
    await pool.query(ddl);
    const status = await check();
    assert.equal(status.captureReady, false, `captureReady must reject immutable trigger: ${label}`);
    assert.equal(status.workerReady, false, `workerReady must reject immutable trigger: ${label}`);
  }
  // Replica-only mode must also be rejected.
  await pool.query(`DROP TRIGGER audit_outbox_immutable ON ${src}`);
  await pool.query(`CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE ON ${src} FOR EACH ROW EXECUTE FUNCTION ${immFn}()`);
  await pool.query(`ALTER TABLE ${src} ENABLE REPLICA TRIGGER audit_outbox_immutable`);
  let repStatus = await check();
  assert.equal(repStatus.captureReady, false);
  assert.equal(repStatus.workerReady, false);
  await pool.query(`ALTER TABLE ${src} ENABLE TRIGGER audit_outbox_immutable`);
  assert.equal((await check()).workerReady, true);

  const badEnqueueCases = [
    ['conditional WHEN clause', `CREATE TRIGGER audit_outbox_enqueue_trg AFTER INSERT ON ${src} FOR EACH ROW WHEN (NEW.is_primary = true) EXECUTE FUNCTION ${enqFn}()`],
    ['statement-level trigger', `CREATE TRIGGER audit_outbox_enqueue_trg AFTER INSERT ON ${src} FOR EACH STATEMENT EXECUTE FUNCTION ${enqFn}()`],
    ['BEFORE INSERT instead of AFTER INSERT', `CREATE TRIGGER audit_outbox_enqueue_trg BEFORE INSERT ON ${src} FOR EACH ROW EXECUTE FUNCTION ${enqFn}()`],
    ['extra UPDATE event', `CREATE TRIGGER audit_outbox_enqueue_trg AFTER INSERT OR UPDATE ON ${src} FOR EACH ROW EXECUTE FUNCTION ${enqFn}()`],
    ['misbound function', `CREATE TRIGGER audit_outbox_enqueue_trg AFTER INSERT ON ${src} FOR EACH ROW EXECUTE FUNCTION ${table('noop_trg')}()`]
  ];
  for (const [label, ddl] of badEnqueueCases) {
    await pool.query(`DROP TRIGGER audit_outbox_enqueue_trg ON ${src}`);
    await pool.query(ddl);
    const status = await check();
    assert.equal(status.captureReady, false, `captureReady must reject enqueue trigger: ${label}`);
    assert.equal(status.workerReady, false, `workerReady must reject enqueue trigger: ${label}`);
  }
  await pool.query(`DROP TRIGGER audit_outbox_enqueue_trg ON ${src}`);
  await pool.query(`CREATE TRIGGER audit_outbox_enqueue_trg AFTER INSERT ON ${src} FOR EACH ROW EXECUTE FUNCTION ${enqFn}()`);
  assert.equal((await check()).captureReady, true);

  // Verify least-privilege producer and delivery roles observe exact expected flags (read-only catalog check, zero writes).
  const prodRole = `${schemaName}_a5_prod`;
  const delRole = `${schemaName}_a5_del`;
  await pool.query(`CREATE ROLE ${prodRole}; CREATE ROLE ${delRole};`);
  try {
    await pool.query(`GRANT USAGE ON SCHEMA "${schemaName}" TO ${prodRole}, ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT ON ${src} TO ${prodRole}; GRANT INSERT ON ${table('audit_outbox_queue')} TO ${prodRole}`);
    await pool.query(`GRANT SELECT, UPDATE(lock_guard) ON ${src} TO ${delRole}; GRANT SELECT, INSERT, DELETE ON ${table('audit_outbox_queue')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT, UPDATE ON ${table('outbox_progress')}, ${table('outbox_streams')} TO ${delRole}; GRANT SELECT, INSERT ON ${table('audit_events')} TO ${delRole}`);

    const probeAs = async (role) => {
      const c = await pool.connect();
      try {
        await c.query(`SET ROLE ${role}`);
        return await check(c);
      } finally { c.release(true); }
    };
    const prodOk = await probeAs(prodRole);
    assert.deepEqual(prodOk, { reachable: true, captureReady: true, workerReady: false, readReady: false, writeReady: false });
    const delOk = await probeAs(delRole);
    assert.deepEqual(delOk, { reachable: true, captureReady: false, workerReady: true, readReady: true, writeReady: true });

    // Restricting trigger to one column must immediately flip BOTH least-privilege roles to false!
    await pool.query(`DROP TRIGGER audit_outbox_immutable ON ${src}`);
    await pool.query(`CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE OF intent_json ON ${src} FOR EACH ROW EXECUTE FUNCTION ${immFn}()`);
    assert.equal((await probeAs(prodRole)).captureReady, false);
    assert.equal((await probeAs(delRole)).workerReady, false);

    // Also verify migrated v1 -> v2 schema passes full trigger readiness and rejects restricted trigger.
    const migSchema = `${schemaName}_mig`;
    await pool.query(`CREATE SCHEMA "${migSchema}"`);
    try {
      await pool.query(api.buildPostgresSchema('audit_events', migSchema));
      await pool.query(`CREATE TABLE "${migSchema}"."audit_outbox" (
        delivery_id UUID NOT NULL PRIMARY KEY, transaction_id UUID NOT NULL, is_primary BOOLEAN NOT NULL,
        content_hash CHAR(64) COLLATE "C" NOT NULL, intent_json TEXT NOT NULL
      ); CREATE UNIQUE INDEX "audit_outbox_primary_tx" ON "${migSchema}"."audit_outbox" (transaction_id) WHERE is_primary = TRUE;`);
      await pool.query(`CREATE TABLE "${migSchema}"."outbox_progress" (
        delivery_id UUID PRIMARY KEY, content_hash CHAR(64) COLLATE "C" NOT NULL, status VARCHAR(16) NOT NULL,
        attempts INTEGER NOT NULL, started_at TIMESTAMPTZ(3) NOT NULL, next_attempt_at TIMESTAMPTZ(3) NOT NULL,
        lease_token UUID NULL, lease_until TIMESTAMPTZ(3) NULL, last_code VARCHAR(80) NULL, prepared_json TEXT NULL,
        event_id UUID NULL, event_hash CHAR(64) NULL, stream_id UUID NULL, sequence_number BIGINT NULL
      );`);
      await pool.query(`CREATE TABLE "${migSchema}"."outbox_streams" (
        stream_id UUID PRIMARY KEY, key_id VARCHAR(80) NOT NULL, sequence_number BIGINT NOT NULL,
        event_hash CHAR(64) NULL, last_event_id UUID NULL
      );`);
      await pool.query(`BEGIN; ${api.buildPostgresOutboxMigration({ schemaName: migSchema, fromVersion: 1 })} COMMIT;`);
      const migReady = await check(pool, migSchema);
      assert.equal(migReady.captureReady, true);
      assert.equal(migReady.workerReady, true);
      await pool.query(`DROP TRIGGER audit_outbox_immutable ON "${migSchema}"."audit_outbox"`);
      await pool.query(`CREATE TRIGGER audit_outbox_immutable BEFORE UPDATE OF intent_json ON "${migSchema}"."audit_outbox" FOR EACH ROW EXECUTE FUNCTION "${migSchema}"."audit_outbox_deny_mutation"()`);
      const migBad = await check(pool, migSchema);
      assert.equal(migBad.captureReady, false);
      assert.equal(migBad.workerReady, false);
    } finally {
      await pool.query(`DROP SCHEMA IF EXISTS "${migSchema}" CASCADE`);
    }
  } finally {
    await pool.query(`DROP OWNED BY ${prodRole}; DROP ROLE ${prodRole}`);
    await pool.query(`DROP OWNED BY ${delRole}; DROP ROLE ${delRole}`);
  }
});

withSchema('B1: post-restore continuity gate blocks purge when post-snapshot holds are missing, and forward recovery protects holds until valid release', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const tenantId = id();
  const past = new Date('2025-01-01T00:00:00.000Z');
  const liveTable = 'b1_live_lc';
  const staleTable = 'b1_stale_lc';
  const storage = new api.PostgresAuditTransport({ client: pool, schemaName });
  const logger = api.createAuditLogger({ transport: storage, integrityKey: key, now: () => past });
  const ev1 = await logger.log({ eventType: 'record.created', tenantId, retention: { duration: { days: 1 } } });
  const ev2 = await logger.log({ eventType: 'record.created', tenantId, retention: { duration: { days: 1 } } });
  await logger.close();

  // Populate identical v1 schema on both live and simulated pre-migration restored snapshot.
  const createV1 = (tbl) => `CREATE TABLE ${table(tbl)} (
    record_id UUID PRIMARY KEY, target_table TEXT NOT NULL, tenant_id VARCHAR(200) COLLATE "C" NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('hold','release','run_started','run_succeeded','run_failed')),
    hold_id VARCHAR(100) COLLATE "C", run_id VARCHAR(100) COLLATE "C", event_id VARCHAR(255) COLLATE "C",
    created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
    evidence_json TEXT NOT NULL CHECK (octet_length(evidence_json) <= 1048576 AND json_typeof(evidence_json::json) = 'object')
  );`;
  await pool.query(createV1(liveTable));
  await pool.query(createV1(staleTable));
  await pool.query(`BEGIN ISOLATION LEVEL READ COMMITTED; ${api.buildPostgresLifecycleMigration({ schemaName, registryTable: liveTable, fromVersion: 1 })} COMMIT;`);
  await pool.query(`BEGIN ISOLATION LEVEL READ COMMITTED; ${api.buildPostgresLifecycleMigration({ schemaName, registryTable: staleTable, fromVersion: 1 })} COMMIT;`);

  // On live v2 ledger, add post-snapshot tenant-only writes: tenant hold, event hold, release, and blocked purge run.
  const liveLc = api.createPostgresLifecycle({
    pool, schemaName, registryTable: liveTable, authorize: () => true, verify: (e) => api.verifyEvent(e, key)
  });
  const tenantHold = { tenantId, holdId: `th-${id()}`, reasonCode: 'review', policyVersion: 'r1' };
  const eventHold = { tenantId, holdId: `eh-${id()}`, eventId: ev2.eventId, reasonCode: 'case', policyVersion: 'r1' };
  const tempHold = { tenantId, holdId: `tmp-${id()}`, reasonCode: 'temp', policyVersion: 'r1' };
  await liveLc.placeHold(tenantHold, {});
  await liveLc.placeHold(eventHold, {});
  await liveLc.placeHold(tempHold, {});
  await liveLc.releaseHold({ ...tempHold, reasonCode: 'done' }, {});
  const blockedOnLive = await liveLc.purge({ tenantId, runId: `live-p1-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(blockedOnLive.blockedByHold, true);
  assert.equal(blockedOnLive.deletedCount, 0);

  // Confirm the broken Round 3 criterion (non-tenant scope count === 0) would have falsely passed!
  const nonTenantCount = Number((await pool.query(`SELECT count(*) FROM ${table(liveTable)} WHERE scope_kind <> 'tenant'`)).rows[0].count);
  assert.equal(nonTenantCount, 0);
  const independentInventory = (await pool.query(`SELECT record_id FROM ${table(liveTable)} ORDER BY record_id`)).rows.map((r) => r.record_id);
  const liveBytesBefore = (await pool.query(`SELECT record_id, evidence_json FROM ${table(liveTable)} ORDER BY record_id`)).rows;

  // Replacement restore-continuity gate: purge authorization verifies ledger continuity against independent inventory.
  const continuityGate = async (targetRegistry) => {
    const present = new Set((await pool.query(`SELECT record_id FROM ${table(targetRegistry)}`)).rows.map((r) => r.record_id));
    return independentInventory.every((recId) => present.has(recId));
  };
  const guardedStaleLc = api.createPostgresLifecycle({
    pool, schemaName, registryTable: staleTable,
    authorize: async (scope) => (scope.action === 'purge' ? continuityGate(staleTable) : true),
    verify: (e) => api.verifyEvent(e, key)
  });

  // Incomplete restored ledger MUST block purge (fail closed) and leave both events intact —
  // even if the two active holds are re-registered onto staleTable (which creates new record_ids
  // and still lacks the historical release and run records!).
  await guardedStaleLc.placeHold(tenantHold, {});
  await guardedStaleLc.placeHold(eventHold, {});
  await assert.rejects(
    guardedStaleLc.purge({ tenantId, runId: `stale-p1-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {}),
    { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' }
  );
  assert.equal(Number((await pool.query(`SELECT count(*) FROM ${table('audit_events')}`)).rows[0].count), 2);

  // Forward recovery on live ledger protects both holds, and permits deletion ONLY after valid release without altering historical rows.
  const guardedLiveLc = api.createPostgresLifecycle({
    pool, schemaName, registryTable: liveTable,
    authorize: async (scope) => (scope.action === 'purge' ? continuityGate(liveTable) : true),
    verify: (e) => api.verifyEvent(e, key)
  });
  await guardedLiveLc.releaseHold({ ...tenantHold, reasonCode: 'done' }, {});
  const pAfterTenant = await guardedLiveLc.purge({ tenantId, runId: `live-p2-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(pAfterTenant.deletedCount, 1);
  assert.equal(pAfterTenant.boundaries[0].eventId, ev1.eventId);

  await guardedLiveLc.releaseHold({ ...eventHold, reasonCode: 'done' }, {});
  const pAfterEvent = await guardedLiveLc.purge({ tenantId, runId: `live-p3-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(pAfterEvent.deletedCount, 1);
  assert.equal(pAfterEvent.boundaries[0].eventId, ev2.eventId);

  // Historical rows were never rewritten.
  const persisted = (await pool.query(`SELECT record_id, evidence_json FROM ${table(liveTable)} WHERE record_id = ANY($1::uuid[]) ORDER BY record_id`, [independentInventory])).rows;
  assert.deepEqual(persisted, liveBytesBefore);
});

withSchema('B2: buildPostgresLifecycleMigration fences concurrent v1 writers before inventory, rejects unsafe isolation, enforces lockTimeoutMs, and blocks resumed v1 writers after cutover', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const target = `${schemaName}.audit_events`;
  const createV1Table = async (reg) => {
    await pool.query(`CREATE TABLE ${table(reg)} (
      record_id UUID PRIMARY KEY, target_table TEXT NOT NULL, tenant_id VARCHAR(200) COLLATE "C" NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('hold','release','run_started','run_succeeded','run_failed')),
      hold_id VARCHAR(100) COLLATE "C", run_id VARCHAR(100) COLLATE "C", event_id VARCHAR(255) COLLATE "C",
      created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
      evidence_json TEXT NOT NULL CHECK (octet_length(evidence_json) <= 1048576 AND json_typeof(evidence_json::json) = 'object')
    );
    CREATE UNIQUE INDEX "${reg}_hold" ON ${table(reg)} (target_table, tenant_id, hold_id) WHERE kind = 'hold';
    CREATE UNIQUE INDEX "${reg}_release" ON ${table(reg)} (target_table, tenant_id, hold_id) WHERE kind = 'release';
    CREATE UNIQUE INDEX "${reg}_run_started" ON ${table(reg)} (target_table, tenant_id, run_id) WHERE kind = 'run_started';
    CREATE UNIQUE INDEX "${reg}_run_terminal" ON ${table(reg)} (target_table, tenant_id, run_id) WHERE kind IN ('run_succeeded','run_failed');`);
  };

  // Case 1 & 2: Overlapping uncommitted v1 writer inserting BOTH reserved names ('__single_tenant__' and '__outbox__')
  // MUST block migration until commit, then migration MUST reject and leave original v1 ledger intact!
  for (const reserved of ['__single_tenant__', '__outbox__']) {
    const reg = `b2_race_${reserved.replace(/[^a-z]/gu, '')}`;
    await createV1Table(reg);
    const writer = await pool.connect();
    const migrator = await pool.connect();
    let blocked = false;
    let migPromise;
    try {
      await writer.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      const holdId = `h-${id()}`;
      await writer.query(
        `INSERT INTO ${table(reg)} (record_id, target_table, tenant_id, kind, hold_id, evidence_json) VALUES ($1,$2,$3,'hold',$4,$5)`,
        [id(), target, reserved, holdId, JSON.stringify({ tenantId: reserved, reasonCode: 'r', policyVersion: 'p', holdId, target, kind: 'hold' })]
      );
      await migrator.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      migPromise = migrator.query(api.buildPostgresLifecycleMigration({ schemaName, registryTable: reg, fromVersion: 1 }))
        .then(async () => { await migrator.query('COMMIT'); return 'committed'; })
        .catch(async (err) => { await migrator.query('ROLLBACK'); return err.message; });
      for (let i = 0; i < 120; i++) {
        const [{ waiting }] = (await pool.query('SELECT $1::int = ANY(pg_blocking_pids($2)) AS waiting', [writer.processID, migrator.processID])).rows;
        if (waiting) { blocked = true; break; }
        await sleep(10);
      }
      assert.equal(blocked, true, `v1 writer inserting ${reserved} must block migration lock`);
      await writer.query('COMMIT');
      const migOutcome = await migPromise;
      assert.match(migOutcome, /ambiguous tenant_id sentinels/u, `migration must reject committed ${reserved} hold`);
      // Original v1 ledger & hold remain 100% intact (no scope_kind column added).
      assert.equal((await pool.query(`SELECT 1 FROM ${table(reg)} WHERE tenant_id = $1`, [reserved])).rowCount, 1);
      assert.equal((await pool.query('SELECT 1 FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 AND column_name = \'scope_kind\'', [schemaName, reg])).rowCount, 0);
    } finally {
      if (migPromise) await migPromise.catch(() => {});
      writer.release(true);
      migrator.release(true);
    }
  }

  // Case 3: Overlapping v1 sentinel writer that ROLLS BACK allows clean migration; unsafe isolation fails closed;
  // lockTimeoutMs aborts cleanly under contention and retries cleanly; resumed v1 client is hard-fenced after cutover!
  const regClean = 'b2_clean_mig';
  await createV1Table(regClean);
  const normalTenant = id();
  const pastDate = new Date('2025-01-01T00:00:00.000Z');
  const storage = new api.PostgresAuditTransport({ client: pool, schemaName });
  const logger = api.createAuditLogger({ transport: storage, integrityKey: key, now: () => pastDate });
  const evUnheld = await logger.log({ eventType: 'record.created', tenantId: normalTenant, retention: { duration: { days: 1 } } });
  const evHeld = await logger.log({ eventType: 'record.created', tenantId: normalTenant, retention: { duration: { days: 1 } } });
  await logger.close();
  const legacyHoldId = `lh-${id()}`;
  const legacyEventHoldId = `leh-${id()}`;
  const legacyTenantHoldJson = JSON.stringify({ tenantId: normalTenant, reasonCode: 'review', policyVersion: 'r1', holdId: legacyHoldId, target, kind: 'hold' });
  const legacyEventHoldJson = JSON.stringify({ tenantId: normalTenant, reasonCode: 'case', policyVersion: 'r1', holdId: legacyEventHoldId, eventId: evHeld.eventId, target, kind: 'hold' });
  await pool.query(
    `INSERT INTO ${table(regClean)} (record_id, target_table, tenant_id, kind, hold_id, event_id, evidence_json) VALUES ($1,$2,$3,'hold',$4,NULL,$5), ($6,$2,$3,'hold',$7,$8,$9)`,
    [id(), target, normalTenant, legacyHoldId, legacyTenantHoldJson, id(), legacyEventHoldId, evHeld.eventId, legacyEventHoldJson]
  );

  // Unsafe session isolation (REPEATABLE READ and SERIALIZABLE) MUST reject before altering schema!
  for (const iso of ['REPEATABLE READ', 'SERIALIZABLE']) {
    const c = await pool.connect();
    try {
      await c.query(`BEGIN ISOLATION LEVEL ${iso}`);
      await assert.rejects(
        c.query(api.buildPostgresLifecycleMigration({ schemaName, registryTable: regClean, fromVersion: 1 })),
        /requires READ COMMITTED/u
      );
      await c.query('ROLLBACK');
    } finally { c.release(true); }
  }

  // Bounded lockTimeoutMs times out cleanly (55P03) when a writer holds a lock, then succeeds on retry after rollback!
  const holder = await pool.connect();
  const timedMig = await pool.connect();
  try {
    await holder.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await holder.query(
      `INSERT INTO ${table(regClean)} (record_id, target_table, tenant_id, kind, hold_id, evidence_json) VALUES ($1,$2,'__single_tenant__','hold',$3,$4)`,
      [id(), target, `rb-${id()}`, JSON.stringify({ tenantId: '__single_tenant__', reasonCode: 'r', policyVersion: 'p', holdId: 'x', target, kind: 'hold' })]
    );
    await timedMig.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await assert.rejects(
      timedMig.query(api.buildPostgresLifecycleMigration({ schemaName, registryTable: regClean, fromVersion: 1, lockTimeoutMs: 150 })),
      { code: '55P03' }
    );
    await timedMig.query('ROLLBACK');
    // Writer rolls back -> retry migration commits cleanly!
    await holder.query('ROLLBACK');
    await timedMig.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await timedMig.query(api.buildPostgresLifecycleMigration({ schemaName, registryTable: regClean, fromVersion: 1, lockTimeoutMs: 2000 }));
    await timedMig.query('COMMIT');
  } finally {
    holder.release(true);
    timedMig.release(true);
  }

  // Resuming old v1 clients omitting scope_kind (hold OR purge run_started) MUST fail closed (NOT NULL 23502) after cutover!
  await assert.rejects(
    pool.query(
      `INSERT INTO ${table(regClean)} (record_id, target_table, tenant_id, kind, hold_id, evidence_json) VALUES ($1,$2,$3,'hold',$4,$5)`,
      [id(), target, normalTenant, `stale-${id()}`, '{}']
    ),
    { code: '23502' }
  );
  await assert.rejects(
    pool.query(
      `INSERT INTO ${table(regClean)} (record_id, target_table, tenant_id, kind, run_id, evidence_json) VALUES ($1,$2,$3,'run_started',$4,$5)`,
      [id(), target, normalTenant, `stale-run-${id()}`, '{}']
    ),
    { code: '23502' }
  );

  // Legitimate legacy tenant-wide AND event-scoped holds preserve original evidence bytes and release cleanly under v2!
  const v2 = api.createPostgresLifecycle({ pool, schemaName, registryTable: regClean, authorize: () => true, verify: (e) => api.verifyEvent(e, key) });
  const blockedAll = await v2.purge({ tenantId: normalTenant, runId: `b2-p1-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(blockedAll.blockedByHold, true);
  assert.equal(blockedAll.deletedCount, 0);
  const releasedTenant = await v2.releaseHold({ tenantId: normalTenant, holdId: legacyHoldId, reasonCode: 'done', policyVersion: 'r1' }, {});
  assert.equal(releasedTenant.kind, 'release');
  // Event-scoped legacy hold still protects evHeld while unheld evUnheld can be purged.
  const partial = await v2.purge({ tenantId: normalTenant, runId: `b2-p2-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(partial.deletedCount, 1);
  assert.equal(partial.boundaries[0].eventId, evUnheld.eventId);
  // Wrong eventId release fails closed; exact eventId release succeeds and permits purge.
  await assert.rejects(
    v2.releaseHold({ tenantId: normalTenant, holdId: legacyEventHoldId, eventId: id(), reasonCode: 'done', policyVersion: 'r1' }, {}),
    { code: 'AUDIT_LIFECYCLE_UNKNOWN' }
  );
  const releasedEvent = await v2.releaseHold({ tenantId: normalTenant, holdId: legacyEventHoldId, eventId: evHeld.eventId, reasonCode: 'done', policyVersion: 'r1' }, {});
  assert.equal(releasedEvent.kind, 'release');
  const afterEventRelease = await v2.purge({ tenantId: normalTenant, runId: `b2-p3-${id()}`, cutoff: '2026-01-01T00:00:00.000Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {});
  assert.equal(afterEventRelease.deletedCount, 1);
  assert.equal(afterEventRelease.boundaries[0].eventId, evHeld.eventId);
  // Original v1 hold evidence_json bytes were never modified.
  const savedV1 = (await pool.query(`SELECT hold_id, evidence_json FROM ${table(regClean)} WHERE kind = 'hold' ORDER BY hold_id`)).rows;
  assert.deepEqual(new Map(savedV1.map((r) => [r.hold_id, r.evidence_json])), new Map([
    [legacyHoldId, legacyTenantHoldJson],
    [legacyEventHoldId, legacyEventHoldJson]
  ]));
});

withSchema('B3: repairQueue signals mayHaveMore when missing eligible rows are locked in dryRun and write modes, across locked-only, mixed, and concurrent dry+write passes', async ({ pool, schemaName, table }) => {
  const key = randomBytes(32);
  const token = Symbol('ops-b3');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const baseWorker = {
    pool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'b3-test', retentionDays: 30, retentionPolicyVersion: 'r1',
    authorizeRecovery: (_a, c) => c === token
  };

  // Case 1 (busyMissing): 1 missing eligible row locked FOR UPDATE -> dry, apply, and repeated stop MUST all report mayHaveMore: true!
  const r1 = request();
  await outbox.transaction(r1, () => {});
  await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1`, [r1.intent.deliveryId]);
  const w = api.createPostgresOutboxWorker(baseWorker);
  const c1 = await pool.connect();
  try {
    await c1.query('BEGIN');
    assert.equal((await c1.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = $1 FOR UPDATE`, [r1.intent.deliveryId])).rowCount, 1);
    const dry1 = await w.repairQueue(token, { limit: 10, dryRun: true });
    const apply1 = await w.repairQueue(token, { limit: 10 });
    const stop1 = await w.repairQueue(token, { limit: 10 });
    assert.equal(dry1.mayHaveMore, true, 'dryRun must report mayHaveMore: true when an eligible missing row is locked');
    assert.equal(apply1.mayHaveMore, true, 'write repair must report mayHaveMore: true when an eligible missing row is locked');
    assert.equal(stop1.mayHaveMore, true, 'repeated write repair must not falsely report completion while locked missing row remains');
    assert.equal(apply1.repaired, 0);
    await c1.query('ROLLBACK');
  } finally { c1.release(); }
  const retry1 = await w.repairQueue(token, { limit: 10 });
  assert.equal(retry1.repaired, 1);
  assert.equal(retry1.mayHaveMore, false);
  assert.equal((await w.runOnce()).succeeded, 1);

  // Case 2 (mixed): 2 missing eligible rows (1 locked, 1 unlocked) -> apply repairs 1 and reports mayHaveMore: true; stop reports 0 repaired & mayHaveMore: true!
  const r2a = request();
  const r2b = request();
  await outbox.transaction(r2a, () => {});
  await outbox.transaction(r2b, () => {});
  await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = ANY($1::uuid[])`, [[r2a.intent.deliveryId, r2b.intent.deliveryId]]);
  const c2 = await pool.connect();
  try {
    await c2.query('BEGIN');
    assert.equal((await c2.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = $1 FOR UPDATE`, [r2a.intent.deliveryId])).rowCount, 1);
    const dry2 = await w.repairQueue(token, { limit: 10, dryRun: true });
    assert.equal(dry2.mayHaveMore, true);
    const apply2 = await w.repairQueue(token, { limit: 10 });
    assert.equal(apply2.repaired, 1);
    assert.equal(apply2.mayHaveMore, true);
    const stop2 = await w.repairQueue(token, { limit: 10 });
    assert.equal(stop2.repaired, 0);
    assert.equal(stop2.mayHaveMore, true);
    await c2.query('ROLLBACK');
  } finally { c2.release(); }
  assert.equal((await w.runOnce()).succeeded, 1);
  const retry2 = await w.repairQueue(token, { limit: 10 });
  assert.equal(retry2.repaired, 1);
  assert.equal(retry2.mayHaveMore, false);
  assert.equal((await w.runOnce()).succeeded, 1);
  assert.equal((await w.metrics()).pending, 0);

  // Case 3 (twoRepairs): concurrent dryRun + write repair -> overlap actually observed, writer signals mayHaveMore: true, then retry delivers once!
  const r3 = request();
  await outbox.transaction(r3, () => {});
  await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1`, [r3.intent.deliveryId]);
  let overlapResult = null;
  const inspectWorker = api.createPostgresOutboxWorker({
    ...baseWorker,
    pool: {
      async connect() {
        const c = await pool.connect();
        return {
          release: (d) => c.release(d),
          async query(sql, args) {
            const res = await c.query(sql, args);
            if (!overlapResult && typeof sql === 'string' && sql.includes('FOR UPDATE OF o SKIP LOCKED') && res.rowCount === 1) {
              overlapResult = await w.repairQueue(token, { limit: 10 });
            }
            return res;
          }
        };
      }
    }
  });
  try {
    const dry3 = await inspectWorker.repairQueue(token, { limit: 10, dryRun: true });
    assert.ok(overlapResult, 'overlapping write repair must actually execute during dryRun lock window');
    assert.equal(dry3.missing, 1);
    assert.equal(overlapResult.mayHaveMore, true, 'overlapping repair seeing locked row must report mayHaveMore: true');
    const retry3 = await w.repairQueue(token, { limit: 10 });
    assert.equal(retry3.repaired, 1);
    assert.equal(retry3.mayHaveMore, false);
    const del3 = await w.runOnce();
    assert.equal(del3.succeeded, 1);
    assert.equal(del3.receipts[0].deliveryId, r3.intent.deliveryId);
    assert.equal((await w.metrics()).pending, 0);

    // Case 4 (stale blocker + locked missing + unlocked missing + claim/recover overlap + two workers + least-privilege role):
    const { Pool } = require('pg');
    const rActive = request();
    const rBlocked = request();
    const rLocked = request();
    const rQuarantined = request();
    for (const r of [rActive, rBlocked, rLocked, rQuarantined]) await outbox.transaction(r, () => {});
    // Read real content_hash values from audit_outbox to seed an active leased pending row and a quarantined row cleanly.
    const hashes = new Map((await pool.query(
      `SELECT delivery_id, content_hash FROM ${table('audit_outbox')} WHERE delivery_id = ANY($1::uuid[])`,
      [[rActive.intent.deliveryId, rQuarantined.intent.deliveryId]]
    )).rows.map((row) => [row.delivery_id, row.content_hash]));
    // Put a real prepared pending claim on rActive (simulating active lease/attempts) and ensure repair never mutates it.
    await pool.query(
      `INSERT INTO ${table('outbox_progress')} (delivery_id, content_hash, status, attempts, started_at, next_attempt_at, lease_token, lease_until, prepared_json)
       VALUES ($1, $2, 'pending', 2, clock_timestamp(), clock_timestamp() + interval '5 minutes', $3, clock_timestamp() + interval '5 minutes', '{"keep":true}')`,
      [rActive.intent.deliveryId, hashes.get(rActive.intent.deliveryId), id()]
    );
    const activeBefore = (await pool.query(`SELECT attempts, lease_token, prepared_json FROM ${table('outbox_progress')} WHERE delivery_id = $1`, [rActive.intent.deliveryId])).rows[0];
    // Quarantine rQuarantined cleanly and verify recover + repair overlap.
    await pool.query(
      `INSERT INTO ${table('outbox_progress')} (delivery_id, content_hash, status, attempts, started_at, next_attempt_at, last_code)
       VALUES ($1, $2, 'quarantined', 1, clock_timestamp(), clock_timestamp(), 'AUDIT_WORKER_EXHAUSTED')`,
      [rQuarantined.intent.deliveryId, hashes.get(rQuarantined.intent.deliveryId)]
    );
    await pool.query(`DELETE FROM ${table('audit_outbox_queue')} WHERE delivery_id = ANY($1::uuid[])`,
      [[rActive.intent.deliveryId, rBlocked.intent.deliveryId, rLocked.intent.deliveryId, rQuarantined.intent.deliveryId]]);
    // Insert an orphan stale blocker occupying rBlocked's exact capture_order!
    const blockedOrder = (await pool.query(`SELECT capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [rBlocked.intent.deliveryId])).rows[0].capture_order;
    const orphanId = id();
    await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, $2)`, [orphanId, blockedOrder]);

    // Hold FOR UPDATE locks on rLocked (simulating claim/deliver) AND rQuarantined (simulating recover) while repairing under least-privilege delivery role.
    const delRole = `aw_b3_del_${id().replace(/-/gu, '').slice(0, 12)}`;
    const delPass = `P!${id().replace(/-/gu, '')}`;
    await pool.query(`CREATE ROLE ${delRole} LOGIN PASSWORD '${delPass}'`);
    const delPool = new Pool({
      host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
      user: delRole, password: delPass, database: 'auditweaver_test', max: 4,
      connectionTimeoutMillis: 5000, statement_timeout: 20000
    });
    const wRole1 = api.createPostgresOutboxWorker({ ...baseWorker, pool: delPool });
    const wRole2 = api.createPostgresOutboxWorker({ ...baseWorker, pool: delPool });
    const lockConn = await pool.connect();
    try {
      await pool.query(`GRANT USAGE ON SCHEMA "${schemaName}" TO ${delRole}`);
      await pool.query(`GRANT SELECT, UPDATE(lock_guard) ON ${table('audit_outbox')} TO ${delRole}`);
      await pool.query(`GRANT SELECT, INSERT, DELETE ON ${table('audit_outbox_queue')} TO ${delRole}`);
      await pool.query(`GRANT SELECT, INSERT, UPDATE ON ${table('outbox_progress')}, ${table('outbox_streams')} TO ${delRole}`);
      await pool.query(`GRANT SELECT, INSERT ON ${table('audit_events')} TO ${delRole}`);

      await lockConn.query('BEGIN');
      await lockConn.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = ANY($1::uuid[]) ORDER BY capture_order FOR UPDATE`,
        [[rLocked.intent.deliveryId, rQuarantined.intent.deliveryId]]);
      const dryLP = await wRole1.repairQueue(token, { limit: 10, dryRun: true });
      assert.equal(dryLP.mayHaveMore, true, 'least-privilege dryRun must report mayHaveMore: true under lock contention');
      assert.equal(dryLP.stale, 1);
      assert.equal(dryLP.missing, 3); // rActive + rBlocked + rLocked (rQuarantined is quarantined, not eligible)
      const applyLP = await wRole1.repairQueue(token, { limit: 10 });
      assert.equal(applyLP.pruned, 1, 'orphan capture_order blocker must be pruned');
      assert.equal(applyLP.repaired, 2, 'unlocked rActive and rBlocked must be repaired');
      assert.equal(applyLP.mayHaveMore, true, 'locked rLocked must keep mayHaveMore: true');
      // Verify rActive lease, attempts, and prepared_json were preserved untouched!
      const activeAfter = (await pool.query(`SELECT attempts, lease_token, prepared_json FROM ${table('outbox_progress')} WHERE delivery_id = $1`, [rActive.intent.deliveryId])).rows[0];
      assert.deepEqual(activeAfter, activeBefore);
      await lockConn.query('ROLLBACK');

      // Recover rQuarantined and finish repairing rLocked after contention clears.
      await wRole1.recover(rQuarantined.intent.deliveryId, token);
      const clearLP = await wRole1.repairQueue(token, { limit: 10 });
      assert.equal(clearLP.repaired, 1);
      assert.equal(clearLP.mayHaveMore, false);
      // Clear synthetic future lease on rActive so two concurrent workers deliver all 4 rows cleanly once each!
      await pool.query(`DELETE FROM ${table('outbox_progress')} WHERE delivery_id = $1`, [rActive.intent.deliveryId]);
      const [b1, b2] = await Promise.all([wRole1.runOnce(), wRole2.runOnce()]);
      let total = b1.succeeded + b2.succeeded;
      for (let i = 0; i < 4 && total < 4; i++) total += (await wRole1.runOnce()).succeeded;
      assert.equal(total, 4, 'two concurrent least-privilege workers must deliver all 4 recovered/repaired events exactly once');
      const finalDry = await wRole1.repairQueue(token, { limit: 10, dryRun: true });
      assert.deepEqual(finalDry, { missing: 0, repaired: 0, stale: 0, pruned: 0, mayHaveMore: false, dryRun: true });
      const deliveredIds = new Set((await pool.query(`SELECT event_id FROM ${table('audit_events')} WHERE event_id = ANY($1::text[])`,
        [[rActive.intent.deliveryId, rBlocked.intent.deliveryId, rLocked.intent.deliveryId, rQuarantined.intent.deliveryId]])).rows.map((r) => r.event_id));
      assert.equal(deliveredIds.size, 4);
    } finally {
      await wRole1.close();
      await wRole2.close();
      lockConn.release();
      await delPool.end();
      await pool.query(`DROP OWNED BY ${delRole}; DROP ROLE ${delRole}`);
    }
  } finally {
    await inspectWorker.close();
    await w.close();
  }
});

withSchema('C1: repairQueue handles locked stale queue entries (orphan, wrong-order, MultiXact, concurrent recover) without blocking or broadening delivery grants', async ({ pool, schemaName, table }) => {
  const { Pool } = require('pg');
  const key = randomBytes(32);
  const token = Symbol('ops-c1');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const delRole = `aw_c1_del_${id().replace(/-/gu, '').slice(0, 12)}`;
  const delPass = `P!${id().replace(/-/gu, '')}`;
  await pool.query(`CREATE ROLE ${delRole} LOGIN PASSWORD '${delPass}'`);
  const delPool = new Pool({
    host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: delRole, password: delPass, database: 'auditweaver_test', max: 4,
    connectionTimeoutMillis: 5000, statement_timeout: 20000
  });
  const baseWorker = {
    pool: delPool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'c1-test', retentionDays: 30, retentionPolicyVersion: 'r1',
    lockTimeoutMs: 500, statementTimeoutMs: 5000,
    authorizeRecovery: (_a, c) => c === token
  };
  try {
    await pool.query(`GRANT USAGE ON SCHEMA "${schemaName}" TO ${delRole}`);
    await pool.query(`GRANT SELECT, UPDATE(lock_guard) ON ${table('audit_outbox')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT, DELETE ON ${table('audit_outbox_queue')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT, UPDATE ON ${table('outbox_progress')}, ${table('outbox_streams')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT ON ${table('audit_events')} TO ${delRole}`);

    // Verify documented least-privilege delivery role has NO UPDATE privilege on audit_outbox_queue (42501 on SELECT FOR UPDATE).
    const priv = await delPool.query(`SELECT has_table_privilege(current_user, $1, 'UPDATE') AS can_update`, [table('audit_outbox_queue')]);
    assert.equal(priv.rows[0].can_update, false);
    await assert.rejects(delPool.query(`SELECT 1 FROM ${table('audit_outbox_queue')} FOR UPDATE`), { code: '42501' });

    const w = api.createPostgresOutboxWorker(baseWorker);
    try {
      // Case 1 (orphan) & Case 2 (wrong-order): single-transaction FOR UPDATE lock on audit_outbox_queue!
      for (const isOrphan of [true, false]) {
        const req = request();
        await outbox.transaction(req, () => {});
        const [{ capture_order: ord }] = (await pool.query(`SELECT capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [req.intent.deliveryId])).rows;
        await pool.query(`DELETE FROM ${table('audit_outbox_queue')}`);
        const queuedId = isOrphan ? id() : req.intent.deliveryId;
        const queuedOrd = isOrphan ? ord : Number(ord) + 100;
        await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, $2)`, [queuedId, queuedOrd]);

        const blocker = await pool.connect();
        try {
          await blocker.query('BEGIN');
          assert.equal((await blocker.query(`SELECT 1 FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1 FOR UPDATE`, [queuedId])).rowCount, 1);
          const dry = await w.repairQueue(token, { limit: 10, dryRun: true });
          assert.equal(dry.stale, 1, `dryRun must count locked ${isOrphan ? 'orphan' : 'wrong-order'} queue row`);
          assert.equal(dry.mayHaveMore, true, `dryRun must signal mayHaveMore: true when ${isOrphan ? 'orphan' : 'wrong-order'} queue row is locked`);
          const t0 = Date.now();
          const apply = await w.repairQueue(token, { limit: 10 });
          const elapsed = Date.now() - t0;
          assert.ok(elapsed < 400, `write repair must not wait for 500ms lock timeout (took ${elapsed}ms)`);
          assert.equal(apply.stale, 1);
          assert.equal(apply.pruned, 0);
          assert.equal(apply.repaired, 0);
          assert.equal(apply.mayHaveMore, true);
          // Repeated call while still locked gives consistent no-progress signal.
          const repeat = await w.repairQueue(token, { limit: 10 });
          assert.equal(repeat.stale, 1);
          assert.equal(repeat.pruned, 0);
          assert.equal(repeat.mayHaveMore, true);
          assert.equal((await pool.query(`SELECT 1 FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1`, [queuedId])).rowCount, 1);
          await blocker.query('ROLLBACK');
        } finally { blocker.release(); }

        const retry = await w.repairQueue(token, { limit: 10 });
        assert.equal(retry.stale, 1);
        assert.equal(retry.pruned, 1);
        assert.equal(retry.repaired, 1);
        assert.equal(retry.mayHaveMore, false);
        assert.equal((await w.runOnce()).succeeded, 1);
        assert.deepEqual(await w.repairQueue(token, { limit: 10, dryRun: true }), {
          missing: 0, repaired: 0, stale: 0, pruned: 0, mayHaveMore: false, dryRun: true
        });
      }

      // Case 3 (MultiXact FOR SHARE x2 on orphan queue row + unlocked sibling orphan in same batch):
      // Layer 2 bounded savepoint fallback must prune unlocked sibling and skip MultiXact-locked row with mayHaveMore: true!
      const mxLockedId = id();
      const mxFreeId = id();
      await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, 900001), ($2, 900002)`, [mxLockedId, mxFreeId]);
      const s1 = await pool.connect();
      const s2 = await pool.connect();
      try {
        await s1.query('BEGIN');
        await s2.query('BEGIN');
        await s1.query(`SELECT 1 FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1 FOR SHARE`, [mxLockedId]);
        await s2.query(`SELECT 1 FROM ${table('audit_outbox_queue')} WHERE delivery_id = $1 FOR SHARE`, [mxLockedId]);
        const t0 = Date.now();
        const mxApply = await w.repairQueue(token, { limit: 10 });
        const elapsed = Date.now() - t0;
        assert.ok(elapsed < 450, `MultiXact bounded fallback must stay below 500ms lockTimeoutMs (took ${elapsed}ms)`);
        assert.equal(mxApply.stale, 2);
        assert.equal(mxApply.pruned, 1, 'unlocked sibling orphan must still be pruned');
        assert.equal(mxApply.mayHaveMore, true, 'MultiXact-locked orphan must keep mayHaveMore: true');
        await s1.query('ROLLBACK');
        await s2.query('ROLLBACK');
      } finally { s1.release(); s2.release(); }
      const mxClear = await w.repairQueue(token, { limit: 10 });
      assert.equal(mxClear.stale, 1);
      assert.equal(mxClear.pruned, 1);
      assert.equal(mxClear.mayHaveMore, false);

      // Case 4 (concurrent recover transition on a quarantined row with stale queue entry):
      const reqQ = request();
      await outbox.transaction(reqQ, () => {});
      const [{ content_hash: qHash }] = (await pool.query(`SELECT content_hash FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [reqQ.intent.deliveryId])).rows;
      await pool.query(
        `INSERT INTO ${table('outbox_progress')} (delivery_id, content_hash, status, attempts, started_at, next_attempt_at, last_code)
         VALUES ($1, $2, 'quarantined', 1, clock_timestamp(), clock_timestamp(), 'AUDIT_WORKER_EXHAUSTED')`,
        [reqQ.intent.deliveryId, qHash]
      );
      let repairDuringRecover = null;
      const hookedRecoverWorker = api.createPostgresOutboxWorker({
        ...baseWorker,
        pool: {
          async connect() {
            const c = await delPool.connect();
            return {
              release: (d) => c.release(d),
              async query(sql, args) {
                const res = await c.query(sql, args);
                if (!repairDuringRecover && typeof sql === 'string' && sql.includes("SET status='pending'") && res.rowCount === 1) {
                  repairDuringRecover = await w.repairQueue(token, { limit: 10 });
                }
                return res;
              }
            };
          }
        }
      });
      try {
        await hookedRecoverWorker.recover(reqQ.intent.deliveryId, token);
        assert.ok(repairDuringRecover, 'repairQueue must overlap recover() before commit');
        assert.equal(repairDuringRecover.pruned, 0, 'repairQueue must not prune row being recovered');
        assert.equal(repairDuringRecover.mayHaveMore, true);
        assert.equal((await w.runOnce()).succeeded, 1);
        assert.deepEqual(await w.repairQueue(token, { limit: 10, dryRun: true }), {
          missing: 0, repaired: 0, stale: 0, pruned: 0, mayHaveMore: false, dryRun: true
        });
      } finally { await hookedRecoverWorker.close(); }
    } finally { await w.close(); }
  } finally {
    await delPool.end();
    await pool.query(`DROP OWNED BY ${delRole}; DROP ROLE ${delRole}`);
  }
});

withSchema('C2: repairQueue tracks distinct stale identities across Phase 1 and Phase 2 (repeated blocker, outside-limit blocker, state-changing blocker)', async ({ pool, schemaName, table }) => {
  const { Pool } = require('pg');
  const key = randomBytes(32);
  const token = Symbol('ops-c2');
  const outbox = api.createPostgresOutbox({ pool, schemaName, eventRegistry: registry });
  const delRole = `aw_c2_del_${id().replace(/-/gu, '').slice(0, 12)}`;
  const delPass = `P!${id().replace(/-/gu, '')}`;
  await pool.query(`CREATE ROLE ${delRole} LOGIN PASSWORD '${delPass}'`);
  const delPool = new Pool({
    host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: delRole, password: delPass, database: 'auditweaver_test', max: 4,
    connectionTimeoutMillis: 5000, statement_timeout: 20000
  });
  const baseWorker = {
    pool: delPool, schemaName, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
    serviceName: 'c2-test', retentionDays: 30, retentionPolicyVersion: 'r1',
    lockTimeoutMs: 500, statementTimeoutMs: 5000,
    authorizeRecovery: (_a, c) => c === token
  };
  try {
    await pool.query(`GRANT USAGE ON SCHEMA "${schemaName}" TO ${delRole}`);
    await pool.query(`GRANT SELECT, UPDATE(lock_guard) ON ${table('audit_outbox')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT, DELETE ON ${table('audit_outbox_queue')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT, UPDATE ON ${table('outbox_progress')}, ${table('outbox_streams')} TO ${delRole}`);
    await pool.query(`GRANT SELECT, INSERT ON ${table('audit_events')} TO ${delRole}`);

    const w = api.createPostgresOutboxWorker(baseWorker);
    try {
      // Case 1 (repeated blocker / busySource): A occupies B's capture_order while A is locked in audit_outbox.
      const ra = request();
      const rb = request();
      await outbox.transaction(ra, () => {});
      await outbox.transaction(rb, () => {});
      const [{ capture_order: ordB }] = (await pool.query(`SELECT capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [rb.intent.deliveryId])).rows;
      await pool.query(`DELETE FROM ${table('audit_outbox_queue')}`);
      await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, $2)`, [ra.intent.deliveryId, ordB]);

      const c1 = await pool.connect();
      try {
        await c1.query('BEGIN');
        assert.equal((await c1.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = $1 FOR UPDATE`, [ra.intent.deliveryId])).rowCount, 1);
        const dry1 = await w.repairQueue(token, { limit: 10, dryRun: true });
        const apply1 = await w.repairQueue(token, { limit: 10 });
        assert.equal(dry1.stale, 1);
        assert.equal(dry1.mayHaveMore, true);
        assert.equal(apply1.stale, 1, 'repeated blocker across Phase 1 and Phase 2 must be counted once');
        assert.equal(apply1.pruned, 0);
        assert.equal(apply1.repaired, 0);
        assert.equal(apply1.mayHaveMore, true);
        await c1.query('ROLLBACK');
      } finally { c1.release(); }

      const retry1 = await w.repairQueue(token, { limit: 10 });
      assert.equal(retry1.stale, 1);
      assert.equal(retry1.pruned, 1);
      assert.equal(retry1.repaired, 2);
      assert.equal(retry1.mayHaveMore, false);
      assert.equal((await w.runOnce()).succeeded, 2);
      assert.equal((await w.backlog()).pending, 0);
      assert.equal((await w.metrics()).pending, 0);
      assert.deepEqual(await w.repairQueue(token, { limit: 10, dryRun: true }), {
        missing: 0, repaired: 0, stale: 0, pruned: 0, mayHaveMore: false, dryRun: true
      });

      // Case 2 (new distinct blocker outside initial Phase 1 limit=1):
      const rc = request();
      await outbox.transaction(rc, () => {});
      const [{ capture_order: ordC }] = (await pool.query(`SELECT capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [rc.intent.deliveryId])).rows;
      await pool.query(`DELETE FROM ${table('audit_outbox_queue')}`);
      const orphanEarly = id();
      const orphanBlocking = id();
      await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, 1), ($2, $3)`, [orphanEarly, orphanBlocking, ordC]);
      const apply2 = await w.repairQueue(token, { limit: 1 });
      assert.equal(apply2.stale, 2, 'two distinct stale IDs (Phase 1 + Phase 2 outside-limit blocker) must count as 2');
      assert.equal(apply2.pruned, 2);
      assert.equal(apply2.repaired, 1);
      assert.equal(apply2.mayHaveMore, true);
      assert.equal((await w.runOnce()).succeeded, 1);

      // Case 3 (blocker whose state changes between Phase 1 and Phase 2 — locked in Phase 1, unlocked before Phase 2 blocker recheck!):
      const rd = request();
      const re = request();
      await outbox.transaction(rd, () => {});
      await outbox.transaction(re, () => {});
      const [{ capture_order: ordE }] = (await pool.query(`SELECT capture_order FROM ${table('audit_outbox')} WHERE delivery_id = $1`, [re.intent.deliveryId])).rows;
      await pool.query(`DELETE FROM ${table('audit_outbox_queue')}`);
      await pool.query(`INSERT INTO ${table('audit_outbox_queue')} (delivery_id, capture_order) VALUES ($1, $2)`, [rd.intent.deliveryId, ordE]);

      const c3 = await pool.connect();
      let unlockedMidPass = false;
      const midWorker = api.createPostgresOutboxWorker({
        ...baseWorker,
        pool: {
          async connect() {
            const c = await delPool.connect();
            return {
              release: (d) => c.release(d),
              async query(sql, args) {
                if (!unlockedMidPass && typeof sql === 'string' && sql.includes('q.capture_order = ANY($1::bigint[])')) {
                  unlockedMidPass = true;
                  await c3.query('ROLLBACK');
                }
                return c.query(sql, args);
              }
            };
          }
        }
      });
      try {
        await c3.query('BEGIN');
        assert.equal((await c3.query(`SELECT 1 FROM ${table('audit_outbox')} WHERE delivery_id = $1 FOR UPDATE`, [rd.intent.deliveryId])).rowCount, 1);
        const apply3 = await midWorker.repairQueue(token, { limit: 10 });
        assert.equal(unlockedMidPass, true, 'blocker lock must release between Phase 1 and Phase 2');
        assert.equal(apply3.stale, 1, 'state-changing blocker observed in both phases must still count as 1 distinct stale row');
        assert.equal(apply3.pruned, 1, 'unlocked blocker must be pruned during Phase 2 recheck');
        assert.equal(apply3.repaired, 1, 're must be inserted once rd is pruned');
        assert.equal(apply3.mayHaveMore, true, 'pruning active wrong-order rd in Phase 2 must signal mayHaveMore so rd is re-enqueued');
      } finally {
        c3.release();
        await midWorker.close();
      }
      const finish3 = await w.repairQueue(token, { limit: 10 });
      assert.equal(finish3.repaired, 1);
      assert.equal(finish3.mayHaveMore, false);
      assert.equal((await w.runOnce()).succeeded, 2);
      const snap = await api.verifyPostgresSnapshot({ pool, schemaName, keys: { v1: key } });
      assert.equal(snap.valid, true);
      assert.equal(snap.checked, 5);
    } finally { await w.close(); }
  } finally {
    await delPool.end();
    await pool.query(`DROP OWNED BY ${delRole}; DROP ROLE ${delRole}`);
  }
});

withSchema('D1: repairQueue enforces one shared 16-timeout budget (bulk + individual) across Phase 1 and Phase 2, resets on next call, and preserves least-privilege delivery role', async ({ pool }) => {
  const { Pool } = require('pg');
  const runCase = async (mode, total, locked, overlap = true, checkFreshSecondPass = false) => {
    const suffix = randomBytes(6).toString('hex');
    const db = `d1_${suffix}`;
    const role = `aw_d1_${suffix}`;
    const s = 'rr';
    const key = randomBytes(32);
    const token = Symbol(`d1-${mode}`);
    await pool.query(`CREATE DATABASE ${db}`);
    let dbPool;
    let roleOwned = false;
    let w;
    try {
      dbPool = new Pool({
        host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
        user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: db, max: 7,
        statement_timeout: 15000, connectionTimeoutMillis: 5000
      });
      await dbPool.query(`CREATE ROLE ${role} NOLOGIN`);
      roleOwned = true;
      if (mode === 'restricted') await dbPool.query('REVOKE SELECT ON pg_catalog.pg_locks FROM PUBLIC');
      await dbPool.query(`CREATE SCHEMA ${s}`);
      await dbPool.query(api.buildPostgresSchema('audit_events', s));
      await dbPool.query(api.buildPostgresOutboxSchema('audit_outbox', s));
      await dbPool.query(api.buildPostgresOutboxWorkerSchema({ schemaName: s }));
      for (const grant of [
        `USAGE ON SCHEMA ${s}`,
        `SELECT, UPDATE(lock_guard) ON ${s}.audit_outbox`,
        `SELECT, INSERT, DELETE ON ${s}.audit_outbox_queue`,
        `SELECT, INSERT, UPDATE ON ${s}.outbox_progress, ${s}.outbox_streams`,
        `SELECT, INSERT ON ${s}.audit_events`
      ]) await dbPool.query(`GRANT ${grant} TO ${role}`);

      const o = api.createPostgresOutbox({ pool: dbPool, schemaName: s, eventRegistry: registry });
      for (let i = 0; i < total; i++) await o.transaction(request(), () => {});
      await dbPool.query(`DELETE FROM ${s}.audit_outbox_queue`);
      await dbPool.query(
        `INSERT INTO ${s}.audit_outbox_queue (delivery_id, capture_order)
         SELECT gen_random_uuid(), capture_order + $1::bigint FROM ${s}.audit_outbox ORDER BY capture_order`,
        [overlap ? 0 : 1000]
      );
      const freeId = total > locked
        ? (await dbPool.query(`SELECT delivery_id FROM ${s}.audit_outbox_queue ORDER BY capture_order DESC LIMIT 1`)).rows[0].delivery_id
        : null;

      const trace = { deniedReads: 0, bulkTimeouts: 0, singleTimeouts: 0, freePos: 0, limitsMs: [] };
      const restrictedPool = {
        async connect() {
          const c = await dbPool.connect();
          try {
            await c.query(`SET ROLE ${role}`);
            const priv = (await c.query(`SELECT has_table_privilege('${s}.audit_outbox_queue', 'UPDATE') AS up, has_table_privilege('pg_catalog.pg_locks', 'SELECT') AS vis`)).rows[0];
            assert.equal(priv.up, false, 'delivery role must not hold UPDATE on audit_outbox_queue');
            assert.equal(priv.vis, mode !== 'restricted');
          } catch (e) { c.release(true); throw e; }
          return {
            release: () => c.release(true),
            async query(sql, args) {
              if (typeof sql === 'string' && sql.includes("set_config('lock_timeout', $1, true)") && args) trace.limitsMs.push(args[0]);
              if (freeId && !trace.freePos && typeof sql === 'string' && sql.startsWith('DELETE FROM') && sql.includes('audit_outbox_queue')) {
                trace.freePos = args[0].indexOf(freeId) + 1;
              }
              try { return await c.query(sql, args); }
              catch (err) {
                if (err.code === '42501' && typeof sql === 'string' && sql.includes('pg_catalog.pg_locks')) trace.deniedReads += 1;
                if (err.code === '55P03' && typeof sql === 'string' && sql.startsWith('DELETE FROM') && sql.includes('audit_outbox_queue')) {
                  if (args[0].length === 1) trace.singleTimeouts += 1;
                  else trace.bulkTimeouts += 1;
                }
                throw err;
              }
            }
          };
        }
      };

      w = api.createPostgresOutboxWorker({
        pool: restrictedPool, schemaName: s, eventRegistry: registry, streamId: id(), integrityKey: key, keyId: 'v1',
        serviceName: 'd1-test', retentionDays: 30, retentionPolicyVersion: 'r1',
        lockTimeoutMs: 500, statementTimeoutMs: 5000, authorizeRecovery: (_a, c) => c === token
      });

      const blockers = [];
      let apply;
      let pass2Trace = null;
      try {
        for (let i = 0; i < (mode === 'shared' ? 2 : 1); i++) {
          const c = await dbPool.connect();
          blockers.push(c);
          await c.query('BEGIN');
          const held = await c.query(
            `SELECT delivery_id FROM ${s}.audit_outbox_queue ORDER BY capture_order LIMIT $1 FOR ${mode === 'shared' ? 'SHARE' : 'UPDATE'}`,
            [locked]
          );
          assert.equal(held.rowCount, locked);
        }
        const dry = await w.repairQueue(token, { limit: 100, dryRun: true });
        assert.equal(dry.stale, total);
        if (mode === 'single') assert.equal(dry.mayHaveMore, true);

        trace.deniedReads = 0; trace.bulkTimeouts = 0; trace.singleTimeouts = 0; trace.limitsMs.length = 0;
        apply = await w.repairQueue(token, { limit: 100 });
        const combined = trace.bulkTimeouts + trace.singleTimeouts;
        assert.ok(combined <= 16, `${mode}(overlap=${overlap},total=${total}) combined timeouts ${combined} (${trace.bulkTimeouts} bulk + ${trace.singleTimeouts} single) must be <= 16`);
        assert.equal(apply.mayHaveMore, true);
        assert.equal(apply.stale, total);
        if (mode === 'single') assert.equal(combined, 0);
        if (mode === 'restricted') assert.ok(trace.deniedReads >= 1);
        if (total === 3 && locked === 2) assert.equal(apply.pruned, 1, 'mixed free sibling within budget must prune');
        if (total === 21 && locked === 20 && trace.freePos > 15) assert.equal(apply.pruned, 0, 'free tail row beyond exhaustion defers cleanly');

        // Verify a subsequent repairQueue() call receives a fresh budget (not stuck at 0).
        if (checkFreshSecondPass) {
          trace.bulkTimeouts = 0; trace.singleTimeouts = 0;
          const secondPass = await w.repairQueue(token, { limit: 100 });
          pass2Trace = { bulk: trace.bulkTimeouts, single: trace.singleTimeouts };
          assert.equal(secondPass.mayHaveMore, true);
          assert.equal(pass2Trace.bulk + pass2Trace.single, 16, 'subsequent call must receive a fresh 16-timeout budget');
        }
      } finally {
        for (const c of blockers) {
          try { await c.query('ROLLBACK'); } finally { c.release(); }
        }
      }

      const retry = await w.repairQueue(token, { limit: 100 });
      assert.equal(retry.mayHaveMore, false);
      const delivered = await w.runOnce();
      const secondRun = await w.runOnce();
      assert.equal(delivered.succeeded, total);
      assert.equal(secondRun.succeeded, 0);
      assert.equal(delivered.unknown + delivered.retried + delivered.quarantined, 0);
      const snap = await api.verifyPostgresSnapshot({ pool: dbPool, schemaName: s, keys: { v1: key }, batchSize: 4 });
      assert.equal(snap.valid, true);
      assert.equal(snap.checked, total);
      const finalDry = await w.repairQueue(token, { limit: 100, dryRun: true });
      assert.deepEqual(finalDry, { missing: 0, repaired: 0, stale: 0, pruned: 0, mayHaveMore: false, dryRun: true });
    } finally {
      if (w) await w.close();
      if (dbPool) await dbPool.end();
      await pool.query(`DROP DATABASE ${db}`);
      if (roleOwned) await pool.query(`DROP ROLE ${role}`);
    }
  };

  await runCase('single', 20, 20, true, false);
  await runCase('shared', 3, 2, true, false);
  await runCase('shared', 20, 20, false, false);
  await runCase('shared', 20, 20, true, true);
  await runCase('restricted', 20, 20, true, false);
  await runCase('shared', 21, 20, true, false);
});

withSchema('N1: deliver() consolidates stream-head/duplicate check and completion into <= 8 SQL calls per group with EPQ-safe concurrency and least-privilege grants', async ({ pool }) => {
  const { Pool } = require('pg');
  const suffix = randomBytes(6).toString('hex');
  const db = `n1_${suffix}`;
  const role = `n1_delivery_${suffix}`;
  const s = 'n1_audit';
  await pool.query(`CREATE DATABASE ${db}`);
  let dbPool;
  let roleOwned = false;
  try {
    dbPool = new Pool({
      host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
      user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: db,
      max: 10, statement_timeout: 15000, connectionTimeoutMillis: 5000
    });
    await dbPool.query(`CREATE ROLE ${role} NOLOGIN`);
    roleOwned = true;
    await dbPool.query(`CREATE SCHEMA ${s}`);
    for (const ddl of [
      api.buildPostgresSchema('audit_events', s),
      api.buildPostgresOutboxSchema('audit_outbox', s),
      api.buildPostgresOutboxWorkerSchema({ schemaName: s })
    ]) await dbPool.query(ddl);
    for (const g of [
      `USAGE ON SCHEMA ${s}`,
      `SELECT, UPDATE(lock_guard) ON ${s}.audit_outbox`,
      `SELECT, INSERT, DELETE ON ${s}.audit_outbox_queue`,
      `SELECT, INSERT, UPDATE ON ${s}.outbox_progress, ${s}.outbox_streams`,
      `SELECT, INSERT ON ${s}.audit_events`
    ]) await dbPool.query(`GRANT ${g} TO ${role}`);

    const makeRolePool = (hook) => ({
      async connect() {
        const c = await dbPool.connect();
        try {
          await c.query(`SET ROLE ${role}`);
          const priv = (await c.query(`SELECT has_table_privilege('${s}.audit_outbox_queue','UPDATE') AS q_up, has_table_privilege('${s}.audit_events','UPDATE') AS e_up`)).rows[0];
          assert.equal(priv.q_up, false);
          assert.equal(priv.e_up, false);
        } catch (err) { c.release(true); throw err; }
        return {
          release: () => c.release(true),
          query: (sql, args) => hook ? hook(c, sql, args) : c.query(sql, args)
        };
      }
    });

    const key = require('node:crypto').randomBytes(32);
    const tenantId = id();
    const outbox = api.createPostgresOutbox({ pool: dbPool, schemaName: s });
    const req = () => ({
      transactionId: id(), tenantId, actor: { type: 'service', id: id() }, correlationId: id(),
      intent: { deliveryId: id(), occurredAt: '2026-12-26T00:00:00.000Z', kind: 'create', result: 'success' }
    });

    // Case 1 & 2: 200-event drain query budget at groupSize 32 (<= 116 queries) and groupSize 64 (<= 60 queries)
    for (const [groupSize, maxQueries, expectedCommits] of [[32, 116, 16], [64, 60, 8]]) {
      const streamId = id();
      const sCase = `${s}_g${groupSize}`;
      await dbPool.query(`CREATE SCHEMA ${sCase}`);
      for (const ddl of [
        api.buildPostgresSchema('audit_events', sCase),
        api.buildPostgresOutboxSchema('audit_outbox', sCase),
        api.buildPostgresOutboxWorkerSchema({ schemaName: sCase })
      ]) await dbPool.query(ddl);
      for (const g of [
        `USAGE ON SCHEMA ${sCase}`,
        `SELECT, UPDATE(lock_guard) ON ${sCase}.audit_outbox`,
        `SELECT, INSERT, DELETE ON ${sCase}.audit_outbox_queue`,
        `SELECT, INSERT, UPDATE ON ${sCase}.outbox_progress, ${sCase}.outbox_streams`,
        `SELECT, INSERT ON ${sCase}.audit_events`
      ]) await dbPool.query(`GRANT ${g} TO ${role}`);

      const ob = api.createPostgresOutbox({ pool: dbPool, schemaName: sCase });
      for (let i = 0; i < 200; i++) await ob.transaction(req(), () => {});
      let queries = 0;
      let commits = 0;
      const tracePool = {
        async connect() {
          const c = await dbPool.connect();
          await c.query(`SET ROLE ${role}`);
          return {
            release: () => c.release(true),
            async query(sql, args) {
              queries += 1;
              if (sql === 'COMMIT') commits += 1;
              return c.query(sql, args);
            }
          };
        }
      };
      const w = api.createPostgresOutboxWorker({
        pool: tracePool, schemaName: sCase, streamId, integrityKey: key, keyId: 'v1',
        serviceName: 'n1-budget', retentionDays: 30, retentionPolicyVersion: 'r1',
        groupSize, maxEvents: 100, lockTimeoutMs: 2500, statementTimeoutMs: 10000
      });
      try {
        let delivered = 0;
        while (delivered < 200) {
          const b = await w.runOnce();
          assert.equal(b.retried + b.quarantined + b.unknown, 0);
          delivered += b.succeeded;
        }
        assert.equal(delivered, 200);
        assert.equal(commits, expectedCommits);
        assert.ok(queries <= maxQueries, `groupSize=${groupSize} used ${queries} SQL calls; expected <= ${maxQueries}`);
        const snap = await api.verifyPostgresSnapshot({ pool: dbPool, schemaName: sCase, keys: { v1: key }, batchSize: 64 });
        assert.equal(snap.valid, true);
        assert.equal(snap.checked, 200);
      } finally {
        await w.close();
      }
    }

    // Case 3: EPQ-safe concurrent stream-head advancement (4 workers sharing one stream + deterministic lock-wait overlap)
    const epqStream = id();
    for (let i = 0; i < 64; i++) await outbox.transaction(req(), () => {});
    const workers = Array.from({ length: 4 }, () => api.createPostgresOutboxWorker({
      pool: makeRolePool(), schemaName: s, streamId: epqStream, integrityKey: key, keyId: 'v1',
      serviceName: 'n1-epq', retentionDays: 30, retentionPolicyVersion: 'r1',
      groupSize: 8, maxEvents: 16, lockTimeoutMs: 5000, statementTimeoutMs: 15000
    }));
    try {
      let totalDelivered = 0;
      for (let round = 0; round < 10 && totalDelivered < 64; round++) {
        const batches = await Promise.all(workers.map((w) => w.runOnce()));
        for (const b of batches) {
          assert.equal(b.retried + b.quarantined + b.unknown, 0, 'concurrent EPQ workers must never fault or burn retries');
          totalDelivered += b.succeeded;
        }
      }
      assert.equal(totalDelivered, 64);
      for (const w of workers) assert.equal((await w.health()).ready, true);
      const snap = await api.verifyPostgresSnapshot({ pool: dbPool, schemaName: s, keys: { v1: key }, batchSize: 32 });
      assert.equal(snap.valid, true);
      assert.equal(snap.checked, 64);
      assert.equal(snap.streams, 1);
    } finally {
      await Promise.all(workers.map((w) => w.close()));
    }
  } finally {
    if (dbPool) await dbPool.end();
    await pool.query(`DROP DATABASE ${db}`);
    if (roleOwned) await pool.query(`DROP ROLE ${role}`);
  }
});

withSchema('N2: real TCP wire-level connection interruption during COMMIT (pre-COMMIT rollback and post-COMMIT ambiguous ack), graceful shutdown, and mismatch suspension', async ({ pool }) => {
  const net = require('node:net');
  const { createHash } = require('node:crypto');
  const { Pool } = require('pg');
  const pgPort = Number(process.env.AUDIT_POSTGRES_PORT || 15432);
  const password = process.env.AUDIT_TEST_DB_PASSWORD;
  const s = `n2_${randomBytes(5).toString('hex')}`;

  function createFaultProxy() {
    let mode = null; // null | 'pre-commit' | 'post-commit'
    let skipCommits = 0;
    let triggered = 0;
    const sockets = new Set();
    const server = net.createServer((client) => {
      const upstream = net.createConnection({ host: '127.0.0.1', port: pgPort });
      client.setNoDelay(true);
      upstream.setNoDelay(true);
      sockets.add(client); sockets.add(upstream);
      let armDropAfterCommitAck = false;
      client.on('data', (chunk) => {
        if (mode && chunk.includes(Buffer.from('COMMIT\0'))) {
          if (skipCommits > 0) {
            skipCommits -= 1;
          } else if (mode === 'pre-commit') {
            mode = null;
            triggered += 1;
            client.destroy();
            upstream.destroy();
            return;
          } else if (mode === 'post-commit') {
            mode = null;
            armDropAfterCommitAck = true;
          }
        }
        if (!upstream.destroyed) upstream.write(chunk);
      });
      upstream.on('data', (chunk) => {
        if (armDropAfterCommitAck && chunk.includes(Buffer.from('COMMIT\0'))) {
          armDropAfterCommitAck = false;
          triggered += 1;
          client.destroy();
          upstream.destroy();
          return;
        }
        if (!client.destroyed) client.write(chunk);
      });
      client.on('error', () => { if (!upstream.destroyed) upstream.destroy(); });
      upstream.on('error', () => { if (!client.destroyed) client.destroy(); });
      client.on('end', () => { if (!upstream.destroyed) upstream.end(); });
      upstream.on('end', () => { if (!client.destroyed) client.end(); });
      const clean = () => { sockets.delete(client); sockets.delete(upstream); };
      client.on('close', clean); upstream.on('close', clean);
    });
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        resolve({
          port: server.address().port,
          arm(nextMode, skip = 0) { mode = nextMode; skipCommits = skip; triggered = 0; },
          triggered: () => triggered,
          close: () => new Promise((res) => { for (const sock of sockets) sock.destroy(); server.close(() => res()); })
        });
      });
    });
  }

  const proxy = await createFaultProxy();
  const proxyPool = new Pool({ host: '127.0.0.1', port: proxy.port, user: 'postgres', password, database: 'auditweaver_test', max: 4 });
  proxyPool.on('error', () => {});
  const key = require('node:crypto').randomBytes(32);
  const tenantId = id();
  const streamId = id();
  const makeReq = () => ({
    transactionId: id(), tenantId, actor: { type: 'service', id: id() }, correlationId: id(),
    intent: { deliveryId: id(), occurredAt: '2026-12-26T00:00:00.000Z', kind: 'create', result: 'success' }
  });

  try {
    await pool.query(`CREATE SCHEMA ${s}`);
    await pool.query(`CREATE TABLE ${s}.business (id UUID PRIMARY KEY)`);
    for (const ddl of [
      api.buildPostgresSchema('audit_events', s),
      api.buildPostgresOutboxSchema('audit_outbox', s),
      api.buildPostgresOutboxWorkerSchema({ schemaName: s })
    ]) await pool.query(ddl);

    const directOutbox = api.createPostgresOutbox({ pool, schemaName: s });
    const faultOutbox = api.createPostgresOutbox({ pool: proxyPool, schemaName: s });

    // 1A. Business COMMIT pre-COMMIT TCP drop -> confirmed rollback, zero business rows, clean retry commits once
    const rPre = makeReq();
    const bizPre = id();
    proxy.arm('pre-commit', 0);
    await assert.rejects(
      faultOutbox.transaction(rPre, (h) => h.query(`INSERT INTO ${s}.business(id) VALUES ($1)`, [bizPre])),
      (err) => err.code === 'AUDIT_OUTBOX_COMMIT_UNKNOWN'
    );
    assert.equal(proxy.triggered(), 1);
    assert.equal((await directOutbox.reconcile(rPre)).status, 'not_observed');
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${s}.business WHERE id = $1`, [bizPre])).rows[0].count), 0);
    const retryPre = await directOutbox.transaction(rPre, (h) => h.query(`INSERT INTO ${s}.business(id) VALUES ($1)`, [bizPre]));
    assert.equal(retryPre.status, 'committed');
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${s}.business WHERE id = $1`, [bizPre])).rows[0].count), 1);

    // 1B. Business COMMIT post-COMMIT / pre-ACK TCP drop -> committed, reconcile finds committed, replay runs zero callbacks
    const rPost = makeReq();
    const bizPost = id();
    let postCalls = 0;
    proxy.arm('post-commit', 0);
    await assert.rejects(
      faultOutbox.transaction(rPost, (h) => { postCalls += 1; return h.query(`INSERT INTO ${s}.business(id) VALUES ($1)`, [bizPost]); }),
      (err) => err.code === 'AUDIT_OUTBOX_COMMIT_UNKNOWN'
    );
    assert.equal(proxy.triggered(), 1);
    assert.equal(postCalls, 1);
    assert.equal((await directOutbox.reconcile(rPost)).status, 'committed');
    const replayPost = await directOutbox.transaction(rPost, () => { postCalls += 1; });
    assert.equal(replayPost.status, 'already_committed');
    assert.equal(postCalls, 1);

    // 2A. Worker claim() pre-COMMIT TCP drop -> rolled back claim, zero progress rows, fresh worker delivers cleanly
    const wFaultClaim = api.createPostgresOutboxWorker({
      pool: proxyPool, schemaName: s, streamId, integrityKey: key, keyId: 'v1',
      serviceName: 'n2-tcp', retentionDays: 30, retentionPolicyVersion: 'r1',
      groupSize: 1, maxEvents: 1, leaseMs: 1200, baseDelayMs: 50, maxDelayMs: 100
    });
    proxy.arm('pre-commit', 0);
    const bClaimPre = await wFaultClaim.runOnce();
    assert.equal(proxy.triggered(), 1);
    assert.equal(bClaimPre.unknown, 1);
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${s}.outbox_progress`)).rows[0].count), 0);

    // 2B. Worker claim() post-COMMIT / pre-ACK TCP drop -> progress pending + prepared_json preserved -> delivered once after lease expiry
    proxy.arm('post-commit', 0);
    const bClaimPost = await wFaultClaim.runOnce();
    await wFaultClaim.close();
    assert.equal(proxy.triggered(), 1);
    assert.equal(bClaimPost.unknown, 1);
    const progBefore = (await pool.query(`SELECT delivery_id, status, prepared_json FROM ${s}.outbox_progress`)).rows;
    assert.equal(progBefore.length, 1);
    assert.equal(progBefore[0].status, 'pending');
    const prepDigestBefore = createHash('sha256').update(progBefore[0].prepared_json).digest('hex');
    await new Promise((res) => setTimeout(res, 1400));

    // 3A. Worker deliver() completion pre-COMMIT TCP drop (skip claim COMMIT, drop deliver COMMIT before PG)
    const wFaultDeliver = api.createPostgresOutboxWorker({
      pool: proxyPool, schemaName: s, streamId, integrityKey: key, keyId: 'v1',
      serviceName: 'n2-tcp', retentionDays: 30, retentionPolicyVersion: 'r1',
      groupSize: 1, maxEvents: 1, leaseMs: 1200, baseDelayMs: 50, maxDelayMs: 100
    });
    proxy.arm('pre-commit', 1); // skip claim COMMIT (0), drop deliver COMMIT (1)
    const bDelPre = await wFaultDeliver.runOnce();
    assert.equal(proxy.triggered(), 1);
    assert.equal(bDelPre.succeeded, 0);
    assert.equal(bDelPre.retried, 1);
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${s}.audit_events`)).rows[0].count), 0, 'rolled-back deliver must not advance audit_events');
    await new Promise((res) => setTimeout(res, 120));

    // 3B. Worker deliver() completion post-COMMIT / pre-ACK TCP drop -> reconciles succeeded, exact prepared_json preserved, 0 duplicates
    proxy.arm('post-commit', 1); // skip claim COMMIT (0), drop deliver COMMIT ack (1)
    const bDelPost = await wFaultDeliver.runOnce();
    await wFaultDeliver.close();
    assert.equal(proxy.triggered(), 1);
    assert.equal(bDelPost.succeeded, 1);
    assert.equal(bDelPost.unknown, 0);
    const progAfter = (await pool.query(`SELECT status, prepared_json FROM ${s}.outbox_progress WHERE delivery_id = $1`, [progBefore[0].delivery_id])).rows[0];
    assert.equal(progAfter.status, 'succeeded');
    assert.equal(createHash('sha256').update(progAfter.prepared_json).digest('hex'), prepDigestBefore);

    // 4. Graceful worker.close() with delivery in flight + stream/key mismatch suspension without burning retries
    let closeDuringFlight;
    const delayedPool = {
      async connect() {
        const c = await pool.connect();
        return {
          release: (d) => c.release(d),
          async query(sql, args) {
            if (!closeDuringFlight && typeof sql === 'string' && sql.startsWith('INSERT INTO') && sql.includes('"audit_events"')) {
              closeDuringFlight = wGraceful.close();
              await new Promise((res) => setTimeout(res, 60));
            }
            return c.query(sql, args);
          }
        };
      }
    };
    const wGraceful = api.createPostgresOutboxWorker({
      pool: delayedPool, schemaName: s, streamId, integrityKey: key, keyId: 'v1',
      serviceName: 'n2-tcp', retentionDays: 30, retentionPolicyVersion: 'r1', groupSize: 1, maxEvents: 1
    });
    const bGraceful = await wGraceful.runOnce();
    assert.equal(bGraceful.succeeded, 1);
    await closeDuringFlight;
    await assert.rejects(wGraceful.runOnce(), (err) => err.code === 'AUDIT_WORKER_CLOSED');

    // Add 1 more event and run a wrong-key worker on the same streamId -> must suspend without burning retries
    const rExtra = makeReq();
    await directOutbox.transaction(rExtra, () => {});
    const wWrongKey = api.createPostgresOutboxWorker({
      pool, schemaName: s, streamId, integrityKey: require('node:crypto').randomBytes(32), keyId: 'v2-wrong',
      serviceName: 'n2-tcp', retentionDays: 30, retentionPolicyVersion: 'r1'
    });
    assert.equal((await wWrongKey.health()).ready, false);
    const p1 = await wWrongKey.runOnce();
    const p2 = await wWrongKey.runOnce();
    assert.equal(p1.unknown, 1);
    assert.equal(p2.unknown, 1);
    assert.equal(Number((await pool.query(`SELECT count(*) FROM ${s}.outbox_progress WHERE delivery_id = $1`, [rExtra.intent.deliveryId])).rows[0].count), 0);
    await wWrongKey.close();

    // Deliver the final event with the right worker and verify entire snapshot (3 events, 0 duplicates)
    const wFinal = api.createPostgresOutboxWorker({
      pool, schemaName: s, streamId, integrityKey: key, keyId: 'v1',
      serviceName: 'n2-tcp', retentionDays: 30, retentionPolicyVersion: 'r1'
    });
    assert.equal((await wFinal.runOnce()).succeeded, 1);
    assert.equal((await wFinal.runOnce()).succeeded, 0);
    await wFinal.close();
    const snap = await api.verifyPostgresSnapshot({ pool, schemaName: s, keys: { v1: key }, batchSize: 10 });
    assert.equal(snap.valid, true);
    assert.equal(snap.checked, 3);
    assert.equal(snap.streams, 1);
  } finally {
    await proxyPool.end().catch(() => {});
    await proxy.close();
    await pool.query(`DROP SCHEMA IF EXISTS ${s} CASCADE`).catch(() => {});
  }
});

withSchema('N3: multi-table restore continuity reference helper detects missing post-backup hold even when signed snapshot matches', async ({ pool }) => {
  const { capturePostgresContinuityReference, comparePostgresContinuityReferences } = require('../../examples/postgres-assertions.cjs');
  const s = `n3_${randomBytes(5).toString('hex')}`;
  const key = require('node:crypto').randomBytes(32);
  const keys = { v1: key };
  const tenantId = id();
  const streamId = id();
  const token = Symbol();
  try {
    await pool.query(`CREATE SCHEMA ${s}`);
    await pool.query(`CREATE TABLE ${s}.business (id UUID PRIMARY KEY)`);
    for (const ddl of [
      api.buildPostgresSchema('audit_events', s),
      api.buildPostgresOutboxSchema('audit_outbox', s),
      api.buildPostgresOutboxWorkerSchema({ schemaName: s }),
      api.buildPostgresPolicySchema({ schemaName: s }),
      api.buildPostgresLifecycleSchema({ schemaName: s })
    ]) await pool.query(ddl);

    const outbox = api.createPostgresOutbox({ pool, schemaName: s });
    const worker = api.createPostgresOutboxWorker({
      pool, schemaName: s, streamId, integrityKey: key, keyId: 'v1',
      serviceName: 'n3-continuity', retentionDays: 30, retentionPolicyVersion: 'r1'
    });
    const history = api.createPostgresPolicyHistory({ pool, schemaName: s, authorize: (_i, t) => t === token ? 'auditor' : false });
    const lc = api.createPostgresLifecycle({ pool, schemaName: s, authorize: (_a, t) => t === token, verify: (e) => api.verifyEvent(e, key) });

    await history.activate({
      revisionId: id(), expectedRevision: 0, reasonCode: 'init',
      policy: { id: 'p1', version: '1', rules: [{ id: 'r1', priority: 10, match: { eventType: ['audit.outbox.create'] }, capture: 'required' }] }
    }, token);
    const bizId = id();
    await outbox.transaction({
      transactionId: id(), tenantId, actor: { type: 'service', id: id() }, correlationId: id(),
      intent: { deliveryId: id(), occurredAt: '2026-12-26T00:00:00.000Z', kind: 'create', result: 'success' }
    }, (h) => h.query(`INSERT INTO ${s}.business(id) VALUES ($1)`, [bizId]));
    assert.equal((await worker.runOnce()).succeeded, 1);
    await worker.close();

    await lc.placeHold({ tenantId, holdId: 'hold-1', reasonCode: 'review', policyVersion: 'r1' }, token);
    const refOlder = await capturePostgresContinuityReference({ pool, schemaName: s, keys, extraTables: ['business'] });

    // Place a second hold without changing audit_events
    await lc.placeHold({ tenantId, holdId: 'hold-2', reasonCode: 'review', policyVersion: 'r1' }, token);
    const refRequired = await capturePostgresContinuityReference({ pool, schemaName: s, keys, extraTables: ['business'] });

    assert.equal(refOlder.snapshot.sha256, refRequired.snapshot.sha256, 'signed event snapshot matches even when later hold is absent');
    const diff = comparePostgresContinuityReferences(refRequired, refOlder);
    assert.equal(diff.match, false);
    assert.equal(diff.snapshotMatches, true);
    assert.deepEqual(diff.changedTables, ['audit_lifecycle']);

    const same = comparePostgresContinuityReferences(refRequired, await capturePostgresContinuityReference({ pool, schemaName: s, keys, extraTables: ['business'] }));
    assert.equal(same.match, true);
    assert.deepEqual(same.changedTables, []);
  } finally {
    await pool.query(`DROP SCHEMA IF EXISTS ${s} CASCADE`).catch(() => {});
  }
});

withSchema('protected purge filters mixed tenants, holds and outbox references before applying a small limit',async ({pool,schemaName,table})=>{
  const key=randomBytes(32), tenantId=id();
  const at=new Date('2025-01-01T00:00:00.000Z');
  await pool.query(api.buildPostgresLifecycleSchema({schemaName}));
  const outbox=api.createPostgresOutbox({pool,schemaName,eventRegistry:registry});
  const saved=request({tenantId});
  await outbox.transaction(saved,()=>{});
  const worker=api.createPostgresOutboxWorker({pool,schemaName,eventRegistry:registry,streamId:id(),
    integrityKey:key,keyId:'k',serviceName:'mixed',retentionDays:1,retentionPolicyVersion:'r1',now:()=>at});
  try { assert.equal((await worker.runOnce()).succeeded,1); } finally { await worker.close(); }
  const storage=new api.PostgresAuditTransport({client:pool,schemaName});
  const logger=api.createAuditLogger({integrityKey:key,transport:storage,now:()=>new Date('2025-02-01T00:00:00Z')});
  const log=tenant=>logger.log({eventType:'record.created',tenantId:tenant,retention:{retainUntil:'2025-03-01T00:00:00Z'}});
  const held=await log(tenantId),other=await log(id()),a=await log(tenantId),b=await log(tenantId);
  await logger.close();
  const lifecycle=api.createPostgresLifecycle({pool,schemaName,protectOutbox:{},authorize:()=>true,verify:e=>api.verifyEvent(e,key)});
  await lifecycle.placeHold({tenantId,holdId:'protect',eventId:held.eventId,reasonCode:'review',policyVersion:'p1'});
  const purge=runId=>lifecycle.purge({tenantId,runId,cutoff:'2026-12-20T00:00:00.000Z',limit:1,reasonCode:'expired',policyVersion:'p1'});
  const first=await purge('first');
  assert.equal(first.deletedCount,1);
  assert.deepEqual(await purge('first'),first);
  const second=await purge('second');
  assert.deepEqual([first.boundaries[0].eventId,second.boundaries[0].eventId],[a.eventId,b.eventId].sort());
  assert.equal((await purge('third')).deletedCount,0);
  const retained=(await pool.query(`SELECT event_id FROM ${table('audit_events')} ORDER BY event_id`)).rows.map(row=>row.event_id);
  assert.deepEqual(retained,[other.eventId,held.eventId,saved.intent.deliveryId].sort());
});
