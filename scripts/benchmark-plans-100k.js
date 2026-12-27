'use strict';

// Versioned PostgreSQL 100,000-row query-plan recorder (v2.1.0).
// Plan-only synthetic scale fixture: padded seed rows measure PostgreSQL query plans and buffer I/O only
// and are NEVER presented as genuine signed audit evidence (use scripts/benchmark-transactional.js for that).
//
// Modification history vs Round 1 recorder (v1.0.0):
// - v2.1.0: Repeat the protected selection with mixed and direct-only eligible data.
// - v2.0.0: Updated `compact` SQL selector from `SELECT p.delivery_id FROM` to
//   `SELECT o.transaction_id, p.delivery_id FROM` to capture Round 2+ whole-transaction
//   atomic compaction, and strictly asserts all 8 expected SQL operations are captured and measured.

const assert = require('node:assert/strict');
const { randomBytes, randomUUID: id } = require('node:crypto');
const { resolve } = require('node:path');
const { Pool } = require('pg');
const api = require('..');

const RECORDER_VERSION = '2.1.0';
const EXPECTED_OPERATIONS = Object.freeze([
  'iteration16_claim',
  'claim',
  'backlog_pending',
  'backlog_quarantined',
  'protected_purge',
  'compact',
  'snapshot_first',
  'snapshot_next'
]);

async function main() {
  const env = process.env;
  if (env.AUDIT_DISPOSABLE !== 'YES' || env.AUDIT_INTEGRATION !== '1' || !env.AUDIT_TEST_DB_PASSWORD || !env.AUDIT_POSTGRES_PORT) {
    throw new Error('Use a disposable local PostgreSQL instance with AUDIT_DISPOSABLE=YES AUDIT_INTEGRATION=1 AUDIT_POSTGRES_PORT AUDIT_TEST_DB_PASSWORD');
  }
  if (!process.argv[2]) {
    throw new Error('Provide the path to the extracted iteration-16 baseline candidate directory as argv[2]');
  }
  const old = require(resolve(process.argv[2]));
  const pool = new Pool({
    host: '127.0.0.1',
    port: Number(env.AUDIT_POSTGRES_PORT),
    database: 'auditweaver_test',
    user: 'postgres',
    password: env.AUDIT_TEST_DB_PASSWORD,
    max: 12,
    statement_timeout: 60000,
    connectionTimeoutMillis: 5000
  });
  const schemaName = `plan_${randomBytes(6).toString('hex')}`;
  const t = (name) => `"${schemaName}"."${name}"`;
  const q = async (sql, args) => (await pool.query(sql, args)).rows;
  const key = randomBytes(32);
  const tenantId = id();
  const past = new Date('2022-01-01T00:00:00Z');
  const run = () => ({ reasonCode: 'review', policyVersion: 'plan-v1', runId: id(), cutoff: new Date(Date.now() - 1000), limit: 100 });
  const req = () => ({
    actor: { type: 'service', id: id() },
    tenantId,
    correlationId: id(),
    transactionId: id(),
    intent: { deliveryId: id(), kind: 'create', occurredAt: past.toISOString(), result: 'success' }
  });

  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    for (const sql of [
      api.buildPostgresSchema('audit_events', schemaName),
      api.buildPostgresOutboxSchema('audit_outbox', schemaName),
      api.buildPostgresOutboxWorkerSchema({ schemaName }),
      api.buildPostgresLifecycleSchema({ schemaName })
    ]) {
      await pool.query(sql);
    }

    const options = { pool, schemaName };
    const workerConfig = {
      ...options,
      streamId: id(),
      integrityKey: key,
      keyId: 'v1',
      serviceName: 'plan-recorder',
      retentionDays: 1,
      retentionPolicyVersion: 'r1',
      now: () => past
    };
    const lcConfig = {
      ...options,
      authorize: () => true,
      verify: (event) => api.verifyEvent(event, key),
      protectOutbox: {}
    };

    const add = async (n) => {
      const outbox = api.createPostgresOutbox(options);
      for (let i = 0; i < n; i++) await outbox.transaction(req(), () => {});
    };
    const deliver = async () => {
      const w = api.createPostgresOutboxWorker(workerConfig);
      try { return (await w.runOnce()).succeeded; } finally { await w.close(); }
    };

    const statements = new Map();
    function wrap(isOld = false) {
      return {
        async connect() {
          const client = await pool.connect();
          return {
            release: (destroy) => client.release(destroy),
            query(sql, values) {
              if (typeof sql === 'string') {
                const name = sql.includes('SKIP LOCKED') ? (isOld ? 'iteration16_claim' : 'claim')
                  : sql.startsWith('SELECT count(*) AS pending') ? 'backlog_pending'
                  : sql.startsWith('SELECT count(*) AS quarantined') ? 'backlog_quarantined'
                  : sql.startsWith('SELECT e.event_id, e.event_json') ? 'protected_purge'
                  : sql.startsWith('SELECT o.transaction_id, p.delivery_id FROM') ? 'compact'
                  : sql.startsWith('SELECT event_id,stream_id,sequence_number')
                    ? (sql.includes('WHERE (stream_id') ? 'snapshot_next' : 'snapshot_first')
                  : null;
                if (name && !statements.has(name)) statements.set(name, [sql, values]);
              }
              return client.query(sql, values);
            }
          };
        }
      };
    }

    // Capture actual SQL statements from shipped implementations on a small real workload.
    await add(70);
    assert.equal(await deliver(), 70);
    for (const version of [old, api]) {
      const w = version.createPostgresOutboxWorker({ ...workerConfig, pool: wrap(version === old) });
      await w.runOnce();
      if (version === api) await w.backlog();
      await w.close();
    }
    const lifecycle = api.createPostgresLifecycle({ ...lcConfig, pool: wrap() });
    assert.equal((await lifecycle.purge({ ...run(), tenantId })).deletedCount, 0);
    await lifecycle.compactOutbox(run());
    assert.equal((await api.verifyPostgresSnapshot({ ...options, pool: wrap(), keys: { v1: key } })).valid, true);

    assert.equal(statements.size, EXPECTED_OPERATIONS.length, `Expected all ${EXPECTED_OPERATIONS.length} plan operations, captured ${[...statements.keys()].join(', ')}`);
    for (const op of EXPECTED_OPERATIONS) {
      assert.ok(statements.has(op), `Missing expected plan operation: ${op}`);
    }

    // Populate 100,000 synthetic retained rows + 105 active captures for EXPLAIN (ANALYZE, BUFFERS).
    const tables = ['audit_events', 'audit_outbox', 'outbox_progress', 'audit_outbox_queue', 'outbox_streams'];
    await q(`TRUNCATE ${tables.map(t).join(', ')}`);
    const stream = id();
    await q(`INSERT INTO ${t('audit_outbox')} (delivery_id, transaction_id, is_primary, content_hash, intent_json)
      SELECT gen_random_uuid(), gen_random_uuid(), true, repeat('a', 64), json_build_object('pad', repeat('p', 450))::text
      FROM generate_series(1, 100000)`);
    await q(`INSERT INTO ${t('outbox_progress')} (delivery_id, content_hash, status, attempts, started_at, next_attempt_at, prepared_json, event_id, event_hash, stream_id, sequence_number, delivered_at)
      SELECT delivery_id, content_hash, 'succeeded', 1, '2021-01-01', '2021-01-01', json_build_object('pad', repeat('x', 900))::text, delivery_id, content_hash, $1, capture_order, '2021-01-01'
      FROM ${t('audit_outbox')}`, [stream]);
    await q(`INSERT INTO ${t('audit_events')} (event_id, stream_id, sequence_number, event_type, classification, service_name, tenant_id, created_at, retention_until, legal_hold, event_json)
      SELECT delivery_id::text, $1, capture_order, 'record.created', 'general', 'plan', $2, '2021-01-01'::timestamptz + capture_order * interval '1 ms', '2021-01-02', false, json_build_object('pad', repeat('x', 1000))::text
      FROM ${t('audit_outbox')}`, [stream, tenantId]);
    await q(`INSERT INTO ${t('outbox_streams')} (stream_id, key_id, sequence_number, event_hash, last_event_id)
      SELECT $1, 'v1', capture_order, content_hash, delivery_id FROM ${t('audit_outbox')} ORDER BY capture_order DESC LIMIT 1`, [stream]);
    await q(`TRUNCATE ${t('audit_outbox_queue')}`);
    await add(105);
    for (const name of tables) await q(`VACUUM ANALYZE ${t(name)}`);

    const serverVersion = (await q('SHOW server_version'))[0].server_version;
    const client = await pool.connect();
    const result = {
      recorderVersion: RECORDER_VERSION,
      syntheticPlanFixtureOnly: true,
      postgresVersion: serverVersion,
      node: process.version,
      pg: require('pg/package.json').version,
      retained: 100000,
      active: 105,
      sampleCount: 3,
      groupSize: 32,
      batchSize: 64,
      limit: 100,
      measuredOperations: EXPECTED_OPERATIONS.length,
      plans: {}
    };
    try {
      // Each distribution has 100k expired events. Maintain all retained replay
      // identities while changing how many audit rows are unrelated direct events.
      result.purgeDistributions = {};
      for (const name of [...EXPECTED_OPERATIONS,'mixed','direct']) {
        const extra = name === 'mixed' || name === 'direct';
        if (extra) {
          // Rebuild synthetic audit rows only. No real audit history is updated.
          await q('TRUNCATE '+t('audit_events'));
          const interval = name === 'mixed' ? 20 : 1;
          await q(`INSERT INTO ${t('audit_events')} (event_id, stream_id, sequence_number, event_type, classification, service_name, tenant_id, created_at, retention_until, legal_hold, event_json)
            SELECT CASE WHEN capture_order % $3 = 0 THEN gen_random_uuid()::text ELSE delivery_id::text END,
              $1, capture_order, 'record.created', 'general', 'plan', $2,
              '2021-01-01'::timestamptz + capture_order * interval '1 ms', '2021-01-02', false,
              json_build_object('pad', repeat('x', 1000))::text
            FROM ${t('audit_outbox')} ORDER BY capture_order LIMIT 100000`, [stream, tenantId, interval]);
          await q('VACUUM ANALYZE '+t('audit_events'));
        }
        const [sql, values] = statements.get(extra?'protected_purge':name);
        const args = (values || []).slice();
        if (name === 'snapshot_next') { args[1] = stream; args[2] = 134; }
        const times = [];
        for (let i = 0; i < 3; i++) {
          await client.query('BEGIN');
          const { rows } = await client.query(`EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${sql}`, args);
          await client.query('ROLLBACK');
          const rootPlan = rows[0]['QUERY PLAN'][0];
          const plan = rootPlan.Plan;
          const nodes = (node) => [
            { op: node['Node Type'], table: node['Relation Name'], index: node['Index Name'], rows: node['Actual Rows'], loops: node['Actual Loops'], sort: node['Sort Method'] },
            ...(node.Plans || []).flatMap(nodes)
          ];
          const tree = nodes(plan);
          times.push({
            ms: rootPlan['Execution Time'],
            rows: plan['Actual Rows'],
            hits: plan['Shared Hit Blocks'],
            reads: plan['Shared Read Blocks'],
            tempWrites: plan['Temp Written Blocks'],
            indexes: [...new Set(tree.map((entry) => entry.index).filter(Boolean))],
            tree
          });
        }
        const median = [...times].sort((a, b) => a.ms - b.ms)[1];
        if (extra || name === 'protected_purge') assert.equal(median.rows,extra?100:0);
        const group = extra ? result.purgeDistributions : result.plans;
        group[name] = { observedMs: times.map((entry) => entry.ms), median };
      }
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    assert.equal(Object.keys(result.plans).length, EXPECTED_OPERATIONS.length);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } finally {
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
  }
}

main().catch((error) => {
  console.error(error.code || 'PLAN_RECORDER_FAILED', error.message);
  process.exitCode = 1;
});
