'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const api = require('auditweaver');
const { tables } = require('../src/portable/shape');
const { auditHealth } = require('../src/portable/sql-metadata');
const { sqlSchema, mongoSchema } = require('../src/transports/strict-schema');

const engines = ['Postgres', 'MySql', 'MariaDb', 'MsSql', 'MongoDb'];

test('strictSchema is an explicit boolean in direct and unified readiness options', async () => {
  for (const name of engines) {
    for (const strictSchema of [null, 1, 'yes', {}]) {
      assert.throws(() => new api[name + 'AuditTransport']({ strictSchema }), /strictSchema requires a boolean/);
      await assert.rejects(api['check' + name + 'Readiness']({ strictSchema }), /strictSchema requires a boolean/);
    }
  }
});

function pgRows() {
  return Object.entries(tables().audit.columns).map(([attname, spec]) => ({
    attname, is_nullable_flag: Number(spec.endsWith('?')), is_generated_flag: 0,
    data_kind: ({ int: 'int8', bool: 'bool', date: 'timestamptz', text: 'text' })[spec] || 'varchar',
    char_capacity: parseInt(spec.slice(3), 10), date_scale: 3
  }));
}

test('PostgreSQL strict audit metadata accepts wider columns, separates missing fields and never returns catalog values', async () => {
  const rows = pgRows(), queries = [];
  const client = { async query(text) {
    queries.push(text);
    if (text.includes('pg_catalog.pg_class')) return { rows: [{ oid: 1, readable: true, writable: true, usable: true }] };
    if (text.includes('pg_catalog.pg_index')) return { rows: [{ names: ['event_id'] }, { names: ['stream_id', 'sequence_number'] }] };
    return { rows };
  } };
  const legacy = new api.PostgresAuditTransport({ client });
  const strict = new api.PostgresAuditTransport({ client, strictSchema: true });
  const col = name => rows.find(row => row.attname === name);
  assert.equal((await strict.health()).ready, true);
  col('actor_id').char_capacity = -1;
  col('service_name').char_capacity = 300;
  col('event_type').data_kind = 'text';
  col('created_at').date_scale = -1;
  assert.deepEqual((await strict.health()).incompatibleColumns, []);
  col('event_type').data_kind = 'secret_custom_type';
  col('sequence_number').data_kind = 'int4';
  col('subject_id').is_nullable_flag = 0;
  col('tenant_id').is_generated_flag = 1;
  col('created_at').date_scale = 0;
  col('retention_until').data_kind = 'timestamp';
  rows.pop();
  rows.push({ attname: 'secret_custom_name' });
  const health = await strict.health();
  assert.equal(health.schemaChecked, true);
  assert.equal(health.writable, true);
  assert.equal(health.writeReady, false);
  assert.deepEqual(health.missingColumns, ['event_json']);
  assert.deepEqual(health.incompatibleColumns,
    ['sequence_number', 'event_type', 'subject_id', 'tenant_id', 'created_at', 'retention_until']);
  assert.ok(Object.isFrozen(health.incompatibleColumns));
  assert.doesNotMatch(JSON.stringify(health), /secret_custom/);
  assert.deepEqual(await legacy.health(), await new api.PostgresAuditTransport({ client, strictSchema: false }).health());
  assert.ok(queries.every(text => text.startsWith('SELECT')));
});

test('strict readiness remains closed when the audit catalog is unavailable', async () => {
  const offline = async () => { throw new Error('private message'); };
  const client = { query: offline };
  const options = { strictSchema: true };
  const results = [
    await new api.PostgresAuditTransport({ ...options, client }).health(),
    await api.checkPostgresReadiness({ ...options, client }),
    await new api.MySqlAuditTransport({ ...options, execute: offline }).health(),
    await api.checkMariaDbReadiness({ ...options, pool: { getConnection: offline } })
  ];
  for (const health of results) {
    assert.equal(health.readReady, false);
    assert.equal(health.writeReady, false);
    assert.equal(health.schemaChecked, false);
    assert.deepEqual(health.incompatibleColumns, []);
    assert.doesNotMatch(JSON.stringify(health), /private/);
  }
});

test('strict SQL widths account for nvarchar byte lengths, envelope capacity and utf8mb4', () => {
  const flags = { is_generated_flag: 0, is_nullable_flag: 0 };
  const sql = [
    { ...flags, colname: 'event_type', data_kind: 'nvarchar', char_capacity: 400 },
    { ...flags, colname: 'event_json', data_kind: 'nvarchar', char_capacity: -1 },
    { ...flags, colname: 'created_at', data_kind: 'datetime2', date_scale: 7 }
  ];
  assert.deepEqual(sqlSchema(sql, 'mssql').incompatibleColumns, []);
  sql[0].char_capacity = 398;
  sql[1].char_capacity = 8000;
  sql[2].date_scale = 2;
  assert.deepEqual(sqlSchema(sql, 'mssql').incompatibleColumns, ['event_type', 'created_at', 'event_json']);
  const mysql = [
    { ...flags, colname: 'event_type', data_kind: 'varchar', char_capacity: 200n, char_set: 'utf8mb4' },
    { ...flags, colname: 'event_json', data_kind: 'longtext', char_set: 'utf8mb4' },
    { ...flags, colname: 'created_at', data_kind: 'datetime', date_scale: 6 }
  ];
  assert.deepEqual(sqlSchema(mysql, 'mysql').incompatibleColumns, []);
  mysql[0].char_set = 'utf8mb3';
  mysql[1].data_kind = 'text';
  mysql[2].data_kind = 'timestamp';
  assert.deepEqual(sqlSchema(mysql, 'mysql').incompatibleColumns, ['event_type', 'created_at', 'event_json']);
});

test('portable SQL strict probes only read catalogs with an INSERT-only principal', async () => {
  const columns = tables().audit.columns;
  for (const ms of [false, true]) {
    const sql = [];
    const rows = Object.entries(columns).map(([colname, spec]) => ({
      colname, is_generated_flag: 0, is_nullable_flag: Number(spec.endsWith('?')),
      can_read: 0, can_write: 1, can_update: 0, txn: 1,
      data_kind: ({ int: 'bigint', bool: ms ? 'bit' : 'tinyint', date: ms ? 'datetime2' : 'datetime',
        text: ms ? 'nvarchar' : 'longtext' })[spec] || (ms ? 'nvarchar' : 'varchar'),
      char_capacity: spec === 'text' ? -1 : (ms ? 2 : 1) * parseInt(spec.slice(3), 10),
      date_scale: 3, char_set: 'utf8mb4'
    }));
    const inspect = () => auditHealth(async text => {
      sql.push(text);
      if (/sys.indexes|information_schema.STATISTICS/u.test(text)) return [
        { name: 'pk', colname: 'event_id' }, { name: 'stream', colname: 'stream_id' },
        { name: 'stream', colname: 'sequence_number' }
      ];
      return rows;
    }, ms, 'dbo', 'audit_events', Object.keys(columns), true);
    assert.equal((await inspect()).writeReady, true);
    const col = name => rows.find(row => row.colname === name);
    if (ms) col('event_type').data_kind = 'varchar';
    else col('event_type').char_set = 'latin1';
    col('actor_id').is_nullable_flag = 0;
    col('subject_id').is_generated_flag = 1;
    col('retention_until').date_scale = ms ? 2 : 0;
    const result = await inspect();
    assert.deepEqual(result.incompatibleColumns, ['event_type', 'actor_id', 'subject_id', 'retention_until']);
    assert.equal(result.writeReady, false);
    assert.ok(sql.every(text => /^SELECT .* FROM (?:sys\.|information_schema\.)/u.test(text)));
  }
});

test('MongoDB strict readiness requires visible validators, checks nullable fields and fails closed on complex rules', async () => {
  let lookups = 0, writes = 0, options = {};
  const collection = {
    insertOne() { writes++; }, deleteMany() { writes++; }, find() {}, collectionName: 'audit_events',
    listIndexes: () => ({ toArray: async () => [{ name: '_id_' }, { unique: true, key: { stream_id: 1, sequence_number: 1 } }] }),
    db: {
      command: async () => ({ authInfo: { authenticatedUsers: [], authenticatedUserPrivileges: [] } }),
      listCollections: () => {
        lookups++;
        if (!options) throw new Error('missing grant');
        return { toArray: async () => [{ type: 'collection', options }] };
      }
    }
  };
  const strict = new api.MongoDbAuditTransport({ collection, strictSchema: true });
  assert.equal((await new api.MongoDbAuditTransport({ collection }).health()).ready, true);
  assert.equal((await new api.MongoDbAuditTransport({ collection, strictSchema: false }).health()).ready, true);
  assert.equal(lookups, 0);
  assert.equal((await strict.health()).writeReady, true);
  options = { validator: { $jsonSchema: { properties: {
    actor_id: { bsonType: 'string' }, event_type: { maxLength: 2 },
    tenant_id: { bsonType: ['null', 'string'] }, sequence_number: { bsonType: 'number' }
  } } } };
  const health = await strict.health();
  assert.equal(health.writeReady, false);
  assert.deepEqual(health.incompatibleColumns, ['event_type', 'actor_id']);
  assert.deepEqual(mongoSchema({ ...options, validationAction: 'warn' }).incompatibleColumns, []);
  options.validationAction = 'warn';
  assert.equal((await strict.health()).writeReady, true);
  for (options of [null, { validator: { $expr: 'private_expression' } },
    { validator: { $jsonSchema: { required: ['event_id', 'private_required'] } } }]) {
    const result = await strict.health();
    assert.equal(result.schemaChecked, false);
    assert.equal(result.ready, false);
    assert.equal(result.writeReady, false);
    assert.equal(result.readReady, false);
    assert.deepEqual(result.incompatibleColumns, []);
    assert.doesNotMatch(JSON.stringify(result), /private_expression|private_required|missing grant/);
  }
  assert.equal(writes, 0);
});
