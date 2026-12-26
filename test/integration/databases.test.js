'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport, MongoDbAuditTransport,
  buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema } = require('../../src/transports');
const { createAuditLogger } = require('../../src/logger');
const { calculateHash, verifyEvent, verifyChain, createCheckpoint } = require('../../src/integrity');

// Explicit opt-in: this suite creates and drops only randomly named test tables/collections.
const enabled = process.env.AUDIT_INTEGRATION === '1';
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || ['mysql', 'mariadb', 'mssql', 'mongodb'];
const password = process.env.AUDIT_TEST_DB_PASSWORD;
const options = (database) => ({ skip: !enabled || !selected.includes(database), timeout: 60000 });
const tableName = () => `audit_test_${crypto.randomBytes(8).toString('hex')}`;

async function exercise(transport) {
  assert.equal((await transport.health()).ready,true);
  const timestamp = '2026-10-29T12:00:00.123Z';
  const cutoff = '2026-10-30T12:00:00.123Z';
  const integrityKey = crypto.randomBytes(32);
  const logger = createAuditLogger({ transport, integrityKey, serviceName: 'integration',
    now: () => new Date(timestamp), tenantId: 'tenant-one' });
  const first = await logger.log({ eventType: 'account.changed', tenantId: 'tenant-one', actor: { id: 'actor-one' },
    subject: { id: 'subject-one' }, metadata: { unicode: 'नमस्ते 🌐', zero: 0, false: false },
    retention: { retainUntil: cutoff } });
  const held = await logger.log({ eventType: 'account.held', tenantId: 'tenant-two', retention: { retainUntil: cutoff, legalHold: true } });
  const records = await transport.query({ service: 'integration' });
  assert.equal(records.length, 2);
  assert.deepEqual(records.find((record) => record.eventId === first.eventId), first);
  assert.deepEqual(records.find((record) => record.eventId === held.eventId), held);
  assert.ok(records.every((record) => verifyEvent(record, integrityKey)));
  const streamRecords = await transport.query({ streamId: first.integrity.streamId });
  assert.deepEqual(streamRecords, [first, held]);
  assert.equal(verifyChain(streamRecords, integrityKey,
    { expectedCheckpoint: createCheckpoint(held) }).valid, true);
  assert.deepEqual(await transport.query({ actorId: 'actor-one', subjectId: 'subject-one', tenantId: 'tenant-one',
    streamId: first.integrity.streamId, from: timestamp, to: timestamp }), [first]);
  assert.equal((await transport.query({ actorId: 'Actor-one' })).length, 0);
  assert.equal((await transport.query({ tenantId: "tenant-one' OR 1=1 --" })).length, 0);
  assert.deepEqual((await transport.query({ limit: 1 })).concat(await transport.query({ limit: 1, offset: 1 })), records);
  await assert.rejects(transport.append(first), 'duplicate event must fail');
  await assert.rejects(transport.append({ ...first, eventId: crypto.randomUUID() }), 'duplicate stream position must fail');
  assert.deepEqual(await transport.purgeExpired(new Date('2026-10-30T12:00:00.122Z')), { deletedCount: 0 });
  assert.deepEqual(await transport.purgeExpired(new Date(cutoff)), { deletedCount: 1 });
  assert.deepEqual(await transport.query(), [held]);

  // Force IDs into reverse lexical order so a timestamp/ID sort deterministically breaks this chain.
  const streamId = crypto.randomUUID();
  const earlier = { ...first, eventId: 'ffffffff-ffff-4fff-afff-ffffffffffff',
    integrity: { ...first.integrity, streamId, sequence: 1, prevHash: null } };
  earlier.integrity.hash = calculateHash(earlier, integrityKey);
  const later = { ...first, eventId: '00000000-0000-4000-a000-000000000000',
    integrity: { ...first.integrity, streamId, sequence: 2, prevHash: earlier.integrity.hash } };
  later.integrity.hash = calculateHash(later, integrityKey);
  await transport.append(earlier);
  await transport.append(later);
  const ordered = await transport.query({ streamId });
  assert.deepEqual(ordered, [earlier, later]);
  assert.equal(verifyChain(ordered, integrityKey, { expectedCheckpoint: createCheckpoint(later) }).valid, true);
  const secondPage = await transport.query({ streamId, limit: 1, offset: 1 });
  assert.deepEqual(secondPage, [later]);
  assert.equal(verifyChain(secondPage, integrityKey, { previousCheckpoint: createCheckpoint(earlier),
    expectedCheckpoint: createCheckpoint(later) }).valid, true);
}

test('MySQL: signed envelope, milliseconds, isolation, pagination, duplicates and holds', options('mysql'), async () => {
  assert.ok(password, 'AUDIT_TEST_DB_PASSWORD is required');
  const dns = require('node:dns');
  const fs = require('node:fs');
  const mysql = require('mysql2/promise');
  const ssl = process.env.AUDIT_MYSQL_CA_FILE
    ? { ca: fs.readFileSync(process.env.AUDIT_MYSQL_CA_FILE, 'utf8'), rejectUnauthorized: true, verifyIdentity: true }
    : undefined;
  const host = ssl ? (process.env.AUDIT_MYSQL_HOST || 'localhost') : '127.0.0.1';
  if (ssl && host === 'localhost') dns.setDefaultResultOrder('ipv4first');
  const pool = mysql.createPool({ host, port: Number(process.env.AUDIT_MYSQL_PORT || 13306),
    user: 'root', password, database: 'auditweaver_test', timezone: 'Z', connectionLimit: 2, connectTimeout: 5000,
    ...(ssl ? { ssl } : {}) });
  const name = tableName();
  try {
    if (ssl) {
      const [cipherRows] = await pool.query("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
      assert.ok(cipherRows[0]?.Value, 'MySQL TLS session must report an active cipher');
    }
    await pool.query(buildMySqlSchema(name));
    await exercise(new MySqlAuditTransport({ execute: (statement, values) => pool.execute(statement, values), tableName: name }));
    if (ssl && process.env.AUDIT_MYSQL_MISMATCH_PORT) {
      const mismatchPool = mysql.createPool({
        host, port: Number(process.env.AUDIT_MYSQL_MISMATCH_PORT),
        user: 'root', password, database: 'auditweaver_test', timezone: 'Z', connectionLimit: 1, connectTimeout: 5000, ssl
      });
      try {
        await assert.rejects(
          mismatchPool.query('SELECT 1'),
          (err) => err.code === 'HANDSHAKE_SSL_ERROR' && /altnames|host(name)?[ /]|certificate.*name/iu.test(err.message)
        );
      } finally {
        await mismatchPool.end().catch(() => {});
      }
    }
    if (ssl && process.env.AUDIT_MYSQL_UNTRUSTED_CA_FILE) {
      const untrustedPool = mysql.createPool({
        host, port: Number(process.env.AUDIT_MYSQL_PORT || 13306),
        user: 'root', password, database: 'auditweaver_test', timezone: 'Z', connectionLimit: 1, connectTimeout: 5000,
        ssl: { ca: fs.readFileSync(process.env.AUDIT_MYSQL_UNTRUSTED_CA_FILE, 'utf8'), rejectUnauthorized: true, verifyIdentity: true }
      });
      try {
        await assert.rejects(
          untrustedPool.query('SELECT 1'),
          (err) => err.code === 'HANDSHAKE_SSL_ERROR' || /self[- ]signed|unable to verify|untrusted|cert/iu.test(err.message)
        );
      } finally {
        await untrustedPool.end().catch(() => {});
      }
    }
  } finally {
    try { await pool.query(`DROP TABLE IF EXISTS \`${name}\``); } catch { /* cleanup best-effort */ }
    finally { await pool.end().catch(() => {}); }
  }
});

test('MariaDB: native driver envelope, precision, isolation, pagination, duplicates and holds', options('mariadb'), async () => {
  assert.ok(password, 'AUDIT_TEST_DB_PASSWORD is required');
  const mariadb = require('mariadb');
  const pool = mariadb.createPool({ host: '127.0.0.1', port: Number(process.env.AUDIT_MARIADB_PORT || 13307),
    user: 'root', password, database: 'auditweaver_test', timezone: 'Z', connectionLimit: 2 });
  const name = tableName();
  try {
    await pool.query(buildMariaDbSchema(name));
    await exercise(new MariaDbAuditTransport({ execute: (statement, values) => pool.query(statement, values), tableName: name }));
  } finally { try { await pool.query(`DROP TABLE IF EXISTS \`${name}\``); } finally { await pool.end(); } }
});

test('SQL Server: typed values, JSON precision, isolation, pagination, duplicates and holds', options('mssql'), async () => {
  assert.ok(password, 'AUDIT_TEST_DB_PASSWORD is required');
  const sql = require('mssql');
  const pool = await new sql.ConnectionPool({ server: '127.0.0.1', port: Number(process.env.AUDIT_MSSQL_PORT || 11433),
    user: 'sa', password, database: 'master', options: { encrypt: true, trustServerCertificate: true, useUTC: true } }).connect();
  const name = tableName();
  try {
    await pool.request().query(buildMsSqlSchema(name));
    await exercise(new MsSqlAuditTransport({ pool, sql, tableName: name }));
  } finally { try { await pool.request().query(`DROP TABLE IF EXISTS [dbo].[${name}]`); } finally { await pool.close(); } }
});

test('MongoDB: majority writes, envelope precision, isolation, pagination, duplicates and holds', options('mongodb'), async () => {
  const { MongoClient } = require('mongodb');
  const client = await new MongoClient(`mongodb://127.0.0.1:${Number(process.env.AUDIT_MONGODB_PORT || 12717)}`, { directConnection:true, serverSelectionTimeoutMS: 10000 }).connect();
  const collection = client.db('auditweaver_test').collection(tableName());
  try {
    const transport = new MongoDbAuditTransport({ collection });
    await transport.initialize();
    await exercise(transport);
  } finally { try { await collection.drop(); } finally { await client.close(); } }
});
