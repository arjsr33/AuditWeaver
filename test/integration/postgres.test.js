'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../src/transports/postgres');
const { createAuditLogger } = require('../../src/logger');
const { verifyEvent, verifyChain, createCheckpoint, calculateHash } = require('../../src/integrity');

const enabled = process.env.AUDIT_INTEGRATION === '1';
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');

test('PostgreSQL: signed envelope, exact filters, milliseconds, pagination, duplicates, holds and transaction visibility', {
  skip: !enabled || Boolean(selected && !selected.includes('postgres')), timeout: 60000
}, async () => {
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD, 'AUDIT_TEST_DB_PASSWORD is required');
  const { Pool } = require('pg');
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test',
    max: 3, connectionTimeoutMillis: 10000, statement_timeout: 10000, options: '-c timezone=Asia/Kolkata' });
  const schemaName = `audit_test_${crypto.randomBytes(8).toString('hex')}`;
  const tableName = 'audit_events';
  const key = crypto.randomBytes(32);
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(buildPostgresSchema(tableName, schemaName));
    // Reapplying the same migration is harmless; it does not migrate incompatible old schemas.
    await pool.query(buildPostgresSchema(tableName, schemaName));
    const transport = new PostgresAuditTransport({ client: pool, schemaName, tableName });
    const timestamp = '2026-12-09T12:00:00.123Z';
    const cutoff = '2026-12-10T12:00:00.123Z';
    const logger = createAuditLogger({ transport, integrityKey: key, serviceName: 'integration', now: () => new Date(timestamp) });
    const secret = 'synthetic-pg-secret-must-not-persist';
    const first = await logger.log({ eventType: 'account.changed', tenantId: 'tenant-one', actor: { id: 'actor-one' },
      subject: { id: 'subject-one' }, metadata: { unicode: 'नमस्ते 🌐', zero: 0, no: false, accessToken: secret },
      retention: { retainUntil: cutoff } });
    const held = await logger.log({ eventType: 'account.held', tenantId: 'tenant-two',
      retention: { retainUntil: cutoff, legalHold: true } });
    await logger.close();
    const all = await transport.query({ service: 'integration' });
    assert.equal(all.length, 2);
    assert.deepEqual(all.find((event) => event.eventId === first.eventId), first);
    assert.deepEqual(all.find((event) => event.eventId === held.eventId), held);
    assert.equal(all.every((event) => verifyEvent(event, key)), true);
    assert.equal(JSON.stringify(all).includes(secret), false);
    const stream = await transport.query({ streamId: logger.streamId });
    assert.deepEqual(stream, [first, held]);
    assert.equal(verifyChain(stream, key, { expectedCheckpoint: createCheckpoint(held) }).valid, true);
    assert.deepEqual(await transport.query({ tenantId: 'tenant-one', actorId: 'actor-one', subjectId: 'subject-one',
      streamId: logger.streamId, from: timestamp, to: timestamp }), [first]);
    assert.deepEqual(await transport.query({ actorId: 'Actor-one' }), []);
    assert.deepEqual(await transport.query({ tenantId: "tenant-one' OR 1=1 --" }), []);
    assert.deepEqual(await transport.query({ from: '2026-12-09T12:00:00.124Z' }), []);
    assert.deepEqual((await transport.query({ limit: 1 })).concat(await transport.query({ limit: 1, offset: 1 })), all);
    const raw = await pool.query(`SELECT event_json, created_at FROM "${schemaName}"."${tableName}" WHERE event_id = $1`, [first.eventId]);
    assert.equal(raw.rows[0].event_json, JSON.stringify(first));
    assert.equal(raw.rows[0].created_at.toISOString(), timestamp);
    const indexes = await pool.query('SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND tablename = $2', [schemaName, tableName]);
    assert.equal(indexes.rows.length, 10);
    await assert.rejects(transport.append(first), { code: '23505' });
    await assert.rejects(transport.append({ ...first, eventId: crypto.randomUUID() }), { code: '23505' });
    assert.deepEqual(await transport.purgeExpired('2026-12-10T12:00:00.122Z'), { deletedCount: 0 });
    assert.deepEqual(await transport.purgeExpired(cutoff), { deletedCount: 1 });
    assert.deepEqual(await transport.query(), [held]);

    // Same-millisecond IDs sort opposite to sequence; stream pages must still verify.
    const streamId = crypto.randomUUID();
    const earlier = { ...first, eventId: 'ffffffff-ffff-4fff-afff-ffffffffffff',
      integrity: { ...first.integrity, streamId, sequence: 1, prevHash: null } };
    earlier.integrity.hash = calculateHash(earlier, key);
    const later = { ...first, eventId: '00000000-0000-4000-a000-000000000000',
      integrity: { ...first.integrity, streamId, sequence: 2, prevHash: earlier.integrity.hash } };
    later.integrity.hash = calculateHash(later, key);
    await transport.append(earlier);
    await transport.append(later);
    assert.deepEqual(await transport.query({ streamId }), [earlier, later]);
    const secondPage = await transport.query({ streamId, limit: 1, offset: 1 });
    assert.deepEqual(secondPage, [later]);
    assert.equal(verifyChain(secondPage, key, { previousCheckpoint: createCheckpoint(earlier),
      expectedCheckpoint: createCheckpoint(later) }).valid, true);

    // A pg statement acknowledgement inside BEGIN is provisional. No logger uses this
    // uncommitted client, and no chain advancement or durable-delivery promise is made.
    const client = await pool.connect();
    const transactionTransport = new PostgresAuditTransport({ client, tableName, schemaName });
    const provisional = { ...first, eventId: crypto.randomUUID(),
      integrity: { ...first.integrity, streamId: crypto.randomUUID(), sequence: 1, prevHash: null } };
    provisional.integrity.hash = calculateHash(provisional, key);
    try {
      await client.query('BEGIN');
      await transactionTransport.append(provisional);
      assert.deepEqual(await transport.query({ streamId: provisional.integrity.streamId }), []);
      await client.query('ROLLBACK');
      assert.deepEqual(await transport.query({ streamId: provisional.integrity.streamId }), []);
      await client.query('BEGIN');
      await transactionTransport.append(provisional);
      await client.query('COMMIT');
      assert.deepEqual(await transport.query({ streamId: provisional.integrity.streamId }), [provisional]);
      assert.equal(verifyEvent((await transport.query({ streamId: provisional.integrity.streamId }))[0], key), true);
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  } finally {
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
  }
});
