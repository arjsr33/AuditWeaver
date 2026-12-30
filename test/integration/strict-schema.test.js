'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes } = require('node:crypto');
const api = require('auditweaver');
const { withAuditLogger } = require('../../examples/express-injected.cjs');
const { engines, fixture } = require('./portable-fixtures');

const enabled = engine => process.env.AUDIT_INTEGRATION === '1' &&
  (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes(engine));

async function checkWidths(name, transportOptions, options, alter) {
  const Transport = api[name + 'AuditTransport'];
  const strict = new Transport({ ...transportOptions, strictSchema: true });
  const legacy = new Transport(transportOptions);
  const readiness = api['check' + name + 'Readiness'];
  const optedOut = new Transport({ ...transportOptions, strictSchema: false });
  async function check(incompatible, checked = true) {
    const expected = checked && incompatible.length === 0;
    const normal = await legacy.health();
    assert.equal(normal.writeReady, true);
    assert.equal(Object.hasOwn(normal, 'schemaChecked'), false);
    assert.deepEqual(await optedOut.health(), normal);
    const defaults = await readiness(options);
    assert.equal(defaults.workerReady, true);
    assert.deepEqual(await readiness({ ...options, strictSchema: false }), defaults);
    const health = await strict.health();
    const flags = await readiness({ ...options, strictSchema: true });
    for (const result of [health, flags]) {
      assert.equal(result.schemaChecked, checked, JSON.stringify(result));
      assert.deepEqual(result.incompatibleColumns, incompatible);
      assert.equal(result.writeReady, expected);
      assert.equal(result.readReady, expected);
    }
    assert.equal(health.ready, expected);
    assert.equal(health.writable, true);
    assert.equal(flags.workerReady, expected);
    assert.equal(flags.captureReady, true);
    assert.deepEqual(await legacy.query(), [], 'Readiness must not persist any probe events');
  }
  for (const width of [200, 2, 220]) {
    if (width !== 200) await alter(width);
    await check(width < 200 ? ['event_type'] : []);
  }
  return check;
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
      const check = await checkWidths('Postgres', options, options, async width => {
        await client.query('ALTER TABLE ' + table + ' ALTER COLUMN event_type TYPE VARCHAR(' + width + ')');
        await client.query('SET ROLE ' + role);
        const writer = new api.PostgresAuditTransport({ ...options, strictSchema: true });
        const result = await writer.health();
        assert.equal(result.writeReady, width >= 200);
        assert.equal(result.readReady, false);
        assert.equal(result.schemaChecked, true);
        assert.deepEqual(result.incompatibleColumns, width < 200 ? ['event_type'] : []);
        assert.equal((await new api.PostgresAuditTransport(options).health()).writeReady, true);
        if (width < 200) {
          const logger = api.createAuditLogger({ transport: writer, integrityKey: randomBytes(32) });
          const append = target => target.log({ eventType: 'record.created' });
          let original;
          await assert.rejects(withAuditLogger(logger, append), error => {
            original = error;
            return error.code === '22001';
          });
          await assert.rejects(append(logger), /closed/i);
          await assert.rejects(logger.close(), error => error.cause === original);
        }
        await client.query('RESET ROLE');
      });
      await client.query('ALTER TABLE ' + table + ' ALTER COLUMN retention_until TYPE TIMESTAMPTZ(0), ' +
        'ALTER COLUMN actor_id SET NOT NULL, DROP COLUMN subject_id');
      await client.query('ALTER TABLE ' + table + ' ADD COLUMN subject_id VARCHAR(255) GENERATED ALWAYS AS (actor_id) STORED');
      await check(['actor_id', 'subject_id', 'retention_until']);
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
      const check = await checkWidths(engineName, transport, options, async width => {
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
      if (db) {
        for (const validator of [{ $expr: { $eq: [1, 1] } }, { $jsonSchema: { required: ['extra'] } }]) {
          await db.command({ collMod: 'audit_events', validator, validationAction: 'error' });
          await check([], false);
        }
        await db.command({ collMod: 'audit_events', validationAction: 'warn', validator: {
          $jsonSchema: { properties: { event_type: { maxLength: 2 } } }
        } });
        await check([]);
        return;
      }
      // Each changed column exercises a different constraint, with the two
      // unique identity keys left intact. The event_type capacity exceeds the minimum despite its incompatible encoding.
      if (engine === 'mssql') {
        const ddl = sql => options.pool.request().batch(sql);
        for (const name of ['actor', 'subject', 'retention']) await ddl('DROP INDEX idx_' + name + ' ON dbo.audit_events');
        await ddl('ALTER TABLE dbo.audit_events ALTER COLUMN event_type VARCHAR(500) NOT NULL');
        await ddl('ALTER TABLE dbo.audit_events ALTER COLUMN actor_id NVARCHAR(255) NOT NULL');
        await ddl('ALTER TABLE dbo.audit_events ALTER COLUMN retention_until DATETIME2(2) NOT NULL');
        await ddl('ALTER TABLE dbo.audit_events DROP COLUMN subject_id');
        await ddl('ALTER TABLE dbo.audit_events ADD subject_id AS (CAST(NULL AS NVARCHAR(255)))');
      } else {
        await options.pool.query('ALTER TABLE audit_events MODIFY event_type VARCHAR(220) CHARACTER SET latin1 NOT NULL, ' +
          'MODIFY actor_id VARCHAR(255) NOT NULL, MODIFY retention_until DATETIME(0) NOT NULL, DROP COLUMN subject_id');
        await options.pool.query('ALTER TABLE audit_events ADD COLUMN subject_id VARCHAR(255) GENERATED ALWAYS AS (actor_id) STORED');
      }
      await check(['event_type', 'actor_id', 'subject_id', 'retention_until']);
    }));
}
