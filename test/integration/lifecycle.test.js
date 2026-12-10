'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createAuditLogger } = require('../../src/logger');
const { verifyEvent } = require('../../src/integrity');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../src/transports/postgres');
const { createPostgresLifecycle, buildPostgresLifecycleSchema } = require('../../src/lifecycle/postgres');

const enabled = process.env.AUDIT_INTEGRATION === '1';
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
const options = { skip: !enabled || Boolean(selected && !selected.includes('postgres')), timeout: 60000 };

test('PostgreSQL lifecycle: hold/purge race, immutable history, signed-envelope boundaries and failure evidence', options, async () => {
  const { Pool } = require('pg');
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432), user: 'postgres',
    password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 6, connectionTimeoutMillis: 5000, query_timeout: 10000 });
  const schema = `lifecycle_${crypto.randomBytes(8).toString('hex')}`;
  const key = crypto.randomBytes(32);
  const authorization = Object.freeze({ tenants: ['tenant-a', 'tenant-b'] });
  const authorize = ({ tenantId }, token) => token === authorization && token.tenants.includes(tenantId);
  const configuration = { pool, schemaName: schema, tableName: 'events', registryTable: 'ledger', authorize, verify: (event) => verifyEvent(event, key) };
  const manager = createPostgresLifecycle(configuration);
  const holdInput = { tenantId: 'tenant-a', holdId: 'review-1', reasonCode: 'review', policyVersion: 'retention-1' };
  const run = (id, overrides = {}) => ({ tenantId: 'tenant-a', runId: id, cutoff: '2026-12-02T00:00:00Z', limit: 100,
    reasonCode: 'expiry', policyVersion: 'retention-1', ...overrides });
  let logger;
  let releaseGate;
  let releaseFailureGate;
  try {
    await pool.query(`CREATE SCHEMA "${schema}"`);
    await pool.query(buildPostgresSchema('events', schema));
    await pool.query(buildPostgresLifecycleSchema({ schemaName: schema, registryTable: 'ledger' }));
    const storage = new PostgresAuditTransport({ client: pool, schemaName: schema, tableName: 'events' });
    logger = createAuditLogger({ integrityKey: key, transport: storage, now: () => new Date('2026-12-01T00:00:00Z') });
    const expired = await logger.log({ eventType: 'expired.event', tenantId: 'tenant-a', retention: { retainUntil: '2026-12-02T00:00:00Z' } });
    const originalHold = await logger.log({ eventType: 'held.event', tenantId: 'tenant-a', retention: { retainUntil: '2026-12-02T00:00:00Z', legalHold: true } });
    const otherTenant = await logger.log({ eventType: 'other.tenant', tenantId: 'tenant-b', retention: { retainUntil: '2026-12-02T00:00:00Z' } });
    const unheld = await logger.log({ eventType: 'unheld.event', tenantId: 'tenant-a', retention: { retainUntil: '2026-12-02T00:00:00Z' } });
    await logger.close(); logger = null;
    let signalInserted;
    const inserted = new Promise((resolve) => { signalInserted = resolve; });
    const gate = new Promise((resolve) => { releaseGate = resolve; });
    const gatedPool = { async connect() {
      const client = await pool.connect();
      return { async query(sql, values) {
        const result = await client.query(sql, values);
        if (sql.startsWith('INSERT') && values[3] === 'hold') { signalInserted(); await gate; }
        return result;
      }, release: (error) => client.release(error) };
    } };
    const holder = createPostgresLifecycle({ ...configuration, pool: gatedPool });
    const placing = holder.placeHold(holdInput, authorization);
    await inserted;
    const purging = manager.purge(run('held-race'), authorization);
    const early = await Promise.race([purging.then(() => 'completed'), new Promise((resolve) => setTimeout(() => resolve('waiting'), 40))]);
    assert.equal(early, 'waiting', 'purge waits for the hold transaction advisory lock');
    releaseGate();
    await placing;
    const blocked = await purging;
    assert.equal(blocked.blockedByHold, true);
    assert.equal(blocked.deletedCount, 0);
    assert.equal((await storage.query({ tenantId: 'tenant-a' })).length, 3);
    assert.deepEqual(await storage.query({ tenantId: 'tenant-b' }), [otherTenant]);
    await manager.releaseHold({ ...holdInput, reasonCode: 'review_complete' }, authorization);
    const eventHold = { ...holdInput, holdId: 'event-review', eventId: expired.eventId };
    await manager.placeHold(eventHold, authorization);
    await assert.rejects(manager.placeHold({ ...holdInput, holdId: 'wrong-tenant-event', eventId: otherTenant.eventId }, authorization), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
    const partial = await manager.purge(run('scoped-hold'), authorization);
    assert.equal(partial.deletedCount, 1);
    assert.equal(partial.boundaries[0].eventId, unheld.eventId);
    assert.equal(partial.blockedByHold, false, 'an event hold still permits eligible unheld events');
    await assert.rejects(manager.releaseHold({ ...eventHold, eventId: originalHold.eventId }, authorization), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
    await manager.releaseHold({ ...eventHold, reasonCode: 'review_complete' }, authorization);
    const purged = await manager.purge(run('expiry-1', { limit: 1 }), authorization);
    assert.equal(purged.deletedCount, 1);
    assert.deepEqual(purged.boundaries, [{ eventId: expired.eventId, streamId: expired.integrity.streamId, sequence: expired.integrity.sequence,
      hash: expired.integrity.hash, prevHash: expired.integrity.prevHash }]);
    assert.deepEqual(await manager.purge(run('expiry-1', { limit: 1 }), authorization), purged, 'same run identity reconciles without another deletion');
    assert.deepEqual(await storage.query({ tenantId: 'tenant-a' }), [originalHold]);
    assert.equal(verifyEvent((await storage.query({ tenantId: 'tenant-a' }))[0], key), true);
    await assert.rejects(manager.placeHold(holdInput, authorization), { code: 'AUDIT_LIFECYCLE_UNKNOWN' });
    const exactBefore = await pool.query(`SELECT evidence_json FROM "${schema}".ledger ORDER BY record_id`);
    await assert.rejects(pool.query(`UPDATE "${schema}".ledger SET evidence_json = '{}'`), /append-only/u);
    await assert.rejects(pool.query(`DELETE FROM "${schema}".ledger`), /append-only/u);
    await assert.rejects(pool.query(`TRUNCATE "${schema}".ledger`), /append-only/u);
    assert.deepEqual((await pool.query(`SELECT evidence_json FROM "${schema}".ledger ORDER BY record_id`)).rows, exactBefore.rows);
    await assert.rejects(manager.purge(run('unauthorized'), {}), { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' });
    const history = await manager.getRun({ tenantId: 'tenant-a', runId: 'expiry-1' }, authorization);
    assert.deepEqual(history.map((record) => record.kind).sort(), ['run_started', 'run_succeeded']);
    await assert.rejects(manager.purge(run('future-cutoff', { tenantId: 'tenant-b', cutoff: '9999-01-01T00:00:00Z' }), authorization), { code: 'AUDIT_LIFECYCLE_FAILED' });
    assert.deepEqual(await storage.query({ tenantId: 'tenant-b' }), [otherTenant]);
    // A real server-side deletion failure must roll back and leave only sanitized terminal evidence.
    await pool.query(`CREATE FUNCTION "${schema}".reject_delete() RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN RAISE EXCEPTION 'synthetic-secret-driver-message'; END $body$`);
    await pool.query(`CREATE TRIGGER reject_delete BEFORE DELETE ON "${schema}".events FOR EACH ROW EXECUTE FUNCTION "${schema}".reject_delete()`);
    await assert.rejects(manager.purge(run('failure-1', { tenantId: 'tenant-b' }), authorization), (error) => {
      assert.equal(error.code, 'AUDIT_LIFECYCLE_FAILED');
      assert.equal(error.report.deletedCount, 0);
      assert.equal(JSON.stringify(error).includes('synthetic-secret'), false); return true;
    });
    assert.deepEqual(await storage.query({ tenantId: 'tenant-b' }), [otherTenant]);
    const failed = await manager.getRun({ tenantId: 'tenant-b', runId: 'failure-1' }, authorization);
    assert.equal(failed.find((record) => record.kind === 'run_failed').evidence.errorCode, 'P0001');
    assert.equal(JSON.stringify(failed).includes('synthetic-secret'), false);
    await pool.query(`DROP TRIGGER reject_delete ON "${schema}".events`);
    // A failed attempt must report the actual successful terminal written by a concurrent retry.
    let failurePending;
    const pendingFailure = new Promise((resolve) => { failurePending = resolve; });
    const failureGate = new Promise((resolve) => { releaseFailureGate = resolve; });
    let connections = 0;
    const pausedFailurePool = { async connect() {
      if (++connections === 4) { failurePending(); await failureGate; }
      return pool.connect();
    } };
    const failingAttempt = createPostgresLifecycle({ ...configuration, pool: pausedFailurePool, verify: () => false });
    const racingRun = run('terminal-race', { tenantId: 'tenant-b' });
    const initiallyFailing = failingAttempt.purge(racingRun, authorization);
    await pendingFailure;
    const winning = await manager.purge(racingRun, authorization);
    releaseFailureGate();
    assert.deepEqual(await initiallyFailing, winning);
    assert.equal(winning.status, 'succeeded');
    assert.equal(winning.deletedCount, 1);
    const terminalRace = await manager.getRun({ tenantId: 'tenant-b', runId: 'terminal-race' }, authorization);
    assert.equal(terminalRace.filter((record) => record.kind !== 'run_started').length, 1);
    // Unsigned selection-index tampering cannot erase an original signed creation-time hold.
    await pool.query(`UPDATE "${schema}".events SET legal_hold = FALSE WHERE event_id = $1`, [originalHold.eventId]);
    await assert.rejects(manager.purge(run('tampered-selection'), authorization), { code: 'AUDIT_LIFECYCLE_FAILED' });
    assert.deepEqual(await storage.query({ tenantId: 'tenant-a' }), [originalHold]);
  } finally {
    if (releaseGate) releaseGate();
    if (releaseFailureGate) releaseFailureGate();
    if (logger) await logger.close();
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await pool.end(); }
  }
});
