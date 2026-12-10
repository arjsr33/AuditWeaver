'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const { createPolicyBoundPostgresOutbox, createPostgresOutboxPolicyResolver } = require('../../src/delivery/policy-bound-outbox');
const { createPostgresOutbox, buildPostgresOutboxSchema } = require('../../src/delivery/postgres-outbox');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('../../src/delivery/postgres-worker');
const { createPostgresPolicyHistory, buildPostgresPolicySchema } = require('../../src/policy/postgres');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../src/transports/postgres');
const { verifyEvent, verifyChain } = require('../../src/integrity');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
const options = { skip: process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && !selected.includes('postgres')), timeout: 60000 };

function request(kind = 'update') {
  return { transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() }, correlationId: randomUUID(),
    intent: { deliveryId: randomUUID(), occurredAt: '2026-12-09T00:00:00Z', kind, result: 'success' } };
}
function policy(version, capture) {
  return { id: 'business-events', version, rules: [
    { id: 'updates', priority: 10, match: { eventType: ['audit.outbox.update'] }, capture },
    { id: 'deletes', priority: 10, match: { eventType: ['audit.outbox.delete'] }, capture: 'exclude' }
  ] };
}

test('PostgreSQL policy-bound outbox: pre-persistence admission, immutable replay and worker revision binding on a one-client pool', options, async () => {
  const { Pool } = require('pg');
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432), user: 'postgres',
    password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 1, connectionTimeoutMillis: 5000,
    statement_timeout: 10000, query_timeout: 12000 });
  const schemaName = `bound_${randomBytes(8).toString('hex')}`;
  const table = (name) => `"${schemaName}"."${name}"`;
  const credentials = Object.freeze({ token: 'synthetic-private-policy-credentials' });
  const key = randomBytes(32); const streamId = randomUUID(); const workers = [];
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(buildPostgresOutboxSchema('outbox', schemaName));
    await pool.query(buildPostgresSchema('audit_events', schemaName));
    await pool.query(buildPostgresOutboxWorkerSchema({ schemaName }));
    await pool.query(buildPostgresPolicySchema({ schemaName }));
    await pool.query(`CREATE TABLE ${table('business')} (id UUID PRIMARY KEY, business_value TEXT NOT NULL)`);
    const history = createPostgresPolicyHistory({ pool, schemaName, authorize: (_, token) => token === credentials ? 'reviewer-1' : false });
    const revision = await history.activate({ revisionId: randomUUID(), expectedRevision: 0, reasonCode: 'deploy', policy: policy('1', 'required') }, credentials);
    const bound = (reference) => createPolicyBoundPostgresOutbox({ pool, schemaName, tableName: 'outbox', policyHistory: history,
      policyCredentials: credentials, policyRevision: reference });
    const input = request(); const secondary = { ...input.intent, deliveryId: randomUUID() };
    await bound(revision).transaction(input, async (transaction) => {
      await transaction.query(`INSERT INTO ${table('business')} (id, business_value) VALUES ($1,$2)`, [randomUUID(), 'synthetic-business-secret']);
      await transaction.capture(secondary);
    });
    const source = (await pool.query(`SELECT * FROM ${table('outbox')}`)).rows;
    assert.equal(source.length, 2);
    assert.equal(source.every((row) => JSON.parse(row.intent_json).policyBinding.revisionId === revision.revisionId), true);
    assert.equal(JSON.stringify(source).includes('synthetic-business-secret'), false);
    assert.equal(JSON.stringify(source).includes('synthetic-private-policy-credentials'), false);
    assert.equal(JSON.stringify(source).includes('rules'), false);
    const excluded = request('delete');
    await assert.rejects(bound(revision).transaction(excluded, () => assert.fail('Excluded primary business work ran')), { code: 'AUDIT_OUTBOX_POLICY_REJECTED' });
    assert.equal((await pool.query(`SELECT COUNT(*) AS count FROM ${table('outbox')}`)).rows[0].count, '2');
    await assert.rejects(bound(revision).transaction(request(), async (transaction) => {
      await transaction.query(`INSERT INTO ${table('business')} (id, business_value) VALUES ($1,$2)`, [randomUUID(), 'synthetic-rolled-back-secret']);
      await transaction.capture({ ...secondary, deliveryId: randomUUID(), kind: 'delete' });
    }), { code: 'AUDIT_OUTBOX_POLICY_REJECTED' });
    assert.equal((await pool.query(`SELECT COUNT(*) AS count FROM ${table('business')}`)).rows[0].count, '1');
    const next = await history.activate({ revisionId: randomUUID(), expectedRevision: 1, reasonCode: 'rotate', policy: policy('2', 'exclude') }, credentials);
    assert.equal((await bound(revision).transaction(input, () => assert.fail('Committed operation repeated'))).status, 'already_committed');
    assert.equal((await bound(revision).reconcile(input)).status, 'committed');
    await assert.rejects(bound(next).transaction(request(), () => assert.fail('New excluded operation ran')), { code: 'AUDIT_OUTBOX_POLICY_REJECTED' });
    const resolver = createPostgresOutboxPolicyResolver({ policyHistory: history, policyCredentials: credentials });
    const workerOptions = { pool, schemaName, outboxTableName: 'outbox', auditTableName: 'audit_events', streamId,
      integrityKey: key, keyId: 'policy-worker-1', serviceName: 'policy-integration', retentionDays: 30, retentionPolicyVersion: 'retention-1', policyResolver: resolver };
    const worker = createPostgresOutboxWorker(workerOptions); workers.push(worker);
    const delivered = await worker.runOnce();
    assert.equal(delivered.succeeded, 2); assert.equal(delivered.quarantined, 0);
    const storage = new PostgresAuditTransport({ client: pool, schemaName });
    const events = await storage.query({ streamId });
    assert.equal(events.length, 2);
    for (const event of events) {
      assert.equal(event.policyDecision.policy.version, '1'); assert.equal(event.policyDecision.policy.contentHash, revision.contentHash);
      assert.equal(event.policyDecision.activationSequence, 1); assert.equal(event.policyDecision.capture, 'required');
      assert.equal(event.metadata, null); assert.equal(event.data, null);
      assert.equal(verifyEvent(event, key), true);
    }
    assert.equal(verifyChain(events, key).valid, true);
    const restarted = createPostgresOutboxWorker({ ...workerOptions,
      policyResolver: createPostgresOutboxPolicyResolver({ policyHistory: history, policyCredentials: credentials }) }); workers.push(restarted);
    assert.equal((await restarted.reconcile(input.intent.deliveryId)).status, 'succeeded');
    assert.equal((await restarted.runOnce()).succeeded, 0);
    const legacyInput = request();
    await createPostgresOutbox({ pool, schemaName, tableName: 'outbox' }).transaction(legacyInput, () => {});
    assert.equal((await restarted.runOnce()).succeeded, 1);
    const legacy = (await storage.query()).find((event) => event.eventId === legacyInput.intent.deliveryId);
    assert.equal(legacy.policyDecision, undefined, 'v1 does not gain retroactive policy claims');
    const persisted = (await pool.query(`SELECT prepared_json FROM ${table('outbox_progress')}`)).rows;
    assert.equal(JSON.stringify(persisted).includes('synthetic-business-secret'), false);
    assert.equal(JSON.stringify(persisted).includes('synthetic-private-policy-credentials'), false);
  } finally {
    for (const worker of workers) await worker.close();
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
  }
});
