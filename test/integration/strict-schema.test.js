'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes } = require('node:crypto');
const api = require('auditweaver');
const { engines, fixture } = require('./portable-fixtures');

const enabled = engine => process.env.AUDIT_INTEGRATION === '1' &&
  (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes(engine));

async function checkWidths(name, transportOptions, options, alter) {
  const Transport = api[name + 'AuditTransport'];
  const strict = new Transport({ ...transportOptions, strictSchema: true });
  const legacy = new Transport(transportOptions);
  const readiness = api['check' + name + 'Readiness'];
  for (const width of [200, 2, 220]) {
    if (width !== 200) await alter(width);
    const expected = width >= 200;
    const normal = await legacy.health();
    assert.equal(normal.writeReady, true);
    assert.equal(Object.hasOwn(normal, 'schemaChecked'), false);
    assert.equal((await readiness(options)).workerReady, true);
    const health = await strict.health();
    const flags = await readiness({ ...options, strictSchema: true });
    for (const result of [health, flags]) {
      assert.equal(result.schemaChecked, true, JSON.stringify(result));
      assert.deepEqual(result.incompatibleColumns, expected ? [] : ['event_type']);
      assert.equal(result.writeReady, expected);
      assert.equal(result.readReady, expected);
    }
    assert.equal(health.ready, expected);
    assert.equal(health.writable, true);
    assert.equal(flags.workerReady, expected);
    assert.equal(flags.captureReady, true);
  }
}

test('postgres: strict audit schema catches a shortened event_type even with INSERT only',
  { skip: !enabled('postgres'), timeout: 60000 }, async () => {
    const { Client } = require('pg');
    assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
    const client = new Client({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
      database: 'auditweaver_test', user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD,
      connectionTimeoutMillis: 5000, statement_timeout: 5000 });
    const schemaName = 'strict_' + randomBytes(8).toString('hex');
    const role = 'writer_' + schemaName;
    const options = { client, schemaName };
    const table = schemaName + '.audit_events';
    await client.connect();
    try {
      await client.query('CREATE SCHEMA ' + schemaName);
      await client.query(api.buildPostgresSchema('audit_events', schemaName));
      await client.query(api.buildPostgresOutboxSchema('audit_outbox', schemaName));
      await client.query(api.buildPostgresOutboxWorkerSchema({ schemaName }));
      await client.query('CREATE ROLE ' + role);
      await client.query('GRANT USAGE ON SCHEMA ' + schemaName + ' TO ' + role);
      await client.query('GRANT INSERT ON ' + table + ' TO ' + role);
      await checkWidths('Postgres', options, options, async width => {
        await client.query('ALTER TABLE ' + table + ' ALTER COLUMN event_type TYPE VARCHAR(' + width + ')');
        await client.query('SET ROLE ' + role);
        const writer = new api.PostgresAuditTransport({ ...options, strictSchema: true });
        const result = await writer.health();
        assert.equal(result.writeReady, width >= 200);
        assert.equal(result.readReady, false);
        if (width < 200) await assert.rejects(writer.append({
          eventId: 'event', integrity: { sequence: 1, streamId: 'stream' }, classification: 'general',
          createdAt: new Date(), eventType: 'record.created', service: 'example',
          retention: { legalHold: false, retainUntil: new Date() }
        }), { code: '22001' });
        await client.query('RESET ROLE');
      });
      assert.equal((await client.query('SELECT count(*) AS n FROM ' + table)).rows[0].n, '0');
    } finally {
      try {
        await client.query('RESET ROLE');
        await client.query('DROP SCHEMA IF EXISTS ' + schemaName + ' CASCADE');
        await client.query('DROP ROLE IF EXISTS ' + role);
      } finally { await client.end(); }
    }
  });

for (const engine of engines) {
  test(engine + ': strict audit schema checks widths and preserves capture readiness',
    { skip: !enabled(engine), timeout: 60000 }, () => fixture(engine, async ({ engineName, options }) => {
      const db = engine === 'mongodb' && options.client.db(options.databaseName);
      const transport = db ? { collection: db.collection('audit_events') } : options;
      await checkWidths(engineName, transport, options, async width => {
        if (db) {
          await db.command({ collMod: 'audit_events', validator: { $jsonSchema: {
            bsonType: 'object', properties: { event_type: { bsonType: 'string', maxLength: width } }
          } } });
        } else if (engine === 'mssql') {
          if (width === 2) await options.pool.request().batch('DROP INDEX idx_event_type ON dbo.audit_events');
          await options.pool.request().batch('ALTER TABLE dbo.audit_events ALTER COLUMN event_type NVARCHAR(' +
            width + ') COLLATE Latin1_General_100_BIN2 NOT NULL');
        } else {
          await options.pool.query('ALTER TABLE audit_events MODIFY event_type VARCHAR(' + width + ') NOT NULL');
        }
      });
    }));
}
