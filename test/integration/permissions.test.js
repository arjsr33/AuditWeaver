'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { createAuditLogger } = require('../../src/logger');
const { createAuditContext } = require('../../src/context');
const { verifyEvent, verifyChain } = require('../../src/integrity');
const { MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport, MongoDbAuditTransport,
  buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema } = require('../../src/transports');

// Separate opt-in/authenticated service: the standard unauthenticated Mongo suites
// are unaffected. Provision only against services created by permissions/run.js.
const enabled = process.env.AUDIT_INTEGRATION === '1' && process.env.AUDIT_PERMISSIONS === '1';
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || ['mysql', 'mariadb', 'mssql', 'mongodb'];
const options = (name) => ({ skip: !enabled || !selected.includes(name), timeout: 90000 });
const suffix = () => randomBytes(8).toString('hex');
const credential = () => `Aw_${randomBytes(24).toString('hex')}!`;
const mysqlDenied = (error) => [1044, 1142, 1143, 1227].includes(error.errno);
const mssqlDenied = (error) => [229, 262, 3701, 4902, 15151].includes(error.number);
const mongoDenied = (error) => error.code === 13;

async function provision(work, label) {
  try { return await work(); } catch { throw new Error(`${label} isolated privilege provisioning failed`); }
}

async function strictWriter(writer, reader, strict, alter) {
  // DDL runs on the provisioning account. The health calls have INSERT only.
  for (const [i, width] of [200, 2, 200].entries()) {
    if (i > 0) await alter(width);
    const normal = await writer.health();
    assert.equal(normal.writeReady, true);
    assert.equal(Object.hasOwn(normal, 'schemaChecked'), false);
    const result = await strict.health();
    assert.equal(result.readReady, false);
    assert.equal(result.writable, true);
    assert.equal(result.schemaChecked, true);
    assert.equal(result.writeReady, width === 200);
    assert.deepEqual(result.incompatibleColumns, width === 200 ? [] : ['event_type']);
    assert.deepEqual(await reader.query(), [], 'Probing with an INSERT-only role must leave no rows');
  }
}

async function tenantBoundary({ writer, reader, reapply, tamperTenant }) {
  const key = randomBytes(32);
  const context = createAuditContext();
  const loggers = [];
  const identity = (id) => ({ tenantId: `tenant-${id}`, actor: { type: 'user', id: `actor-${id}` }, correlationId: `correlation-${id}` });
  const secret = 'synthetic-permission-secret-must-not-persist';
  const create = (transport) => {
    const logger = createAuditLogger({ transport, integrityKey: key, serviceName: 'permission-qualification',
      now: () => new Date('2026-12-09T12:00:00.123Z') });
    loggers.push(logger);
    return logger;
  };
  try {
    const writers = [create(writer), create(writer)];
    const boundWriters = writers.map((logger) => context.bind(logger));
    const readLogger = create(reader);
    const boundReader = context.bind(readLogger);
    const events = await Promise.all(['a', 'b'].map((id, index) => context.run(identity(id), () => boundWriters[index].log({
      eventType: 'permission.boundary.checked', metadata: { accessToken: secret },
      retention: { retainUntil: '2026-12-10T12:00:00.123Z', legalHold: id === 'b' }
    }))));
    assert.equal((await reader.health()).ready, true);
    assert.equal((await writer.health()).ready, false, 'Append-only identity cannot perform read/index diagnostics');
    assert.equal(JSON.stringify(await reader.query()).includes(secret), false);
    assert.equal((await reader.query()).length, 2, 'A database reader still has cross-tenant table access; binding supplies the application boundary');
    await reapply();
    assert.deepEqual(new Set((await reader.query()).map((event) => event.eventId)), new Set(events.map((event) => event.eventId)));
    for (const id of ['a', 'b']) {
      const index = id === 'a' ? 0 : 1;
      await context.run(identity(id), async () => {
        const rows = await boundReader.query();
        assert.deepEqual(rows, [events[index]]);
        assert.equal(rows[0].tenantId, identity(id).tenantId);
        assert.equal(rows[0].actor.id, identity(id).actor.id);
        assert.equal(rows[0].correlationId, identity(id).correlationId);
        assert.equal(verifyEvent(rows[0], key), true);
        assert.equal(verifyChain(rows, key, { expectedCheckpoint: writers[index].getCheckpoint() }).valid, true);
        await assert.rejects(boundReader.query({ tenantId: id === 'a' ? 'tenant-b' : 'tenant-a' }), /cannot be supplied or overridden/);
        await assert.rejects(boundReader.query({ tenantId: undefined }), /cannot be supplied or overridden/);
        for (const forged of [{ tenantId: 'tenant-other' }, { actor: { type: 'user', id: 'other' } }, { correlationId: 'other' }]) {
          await assert.rejects(boundWriters[index].log({ eventType: 'permission.override', ...forged }), /cannot be supplied or overridden/);
        }
      });
    }
    await assert.rejects(boundReader.query(), /No active trusted audit context/);
    await assert.rejects(boundWriters[0].log({ eventType: 'permission.missing_context' }), /No active trusted audit context/);
    assert.equal((await reader.query()).length, 2);

    const exporter = context.bindExporter(readLogger, { keys: key, authorize: (scope) => scope.tenantId === 'tenant-a' });
    await context.run(identity('a'), async () => {
      const exported = await exporter({ expectedCheckpoint: writers[0].getCheckpoint() });
      assert.deepEqual(JSON.parse(exported.content), [events[0]]);
      assert.equal(exported.manifest.tenantId, 'tenant-a');
      await assert.rejects(exporter({ expectedCheckpoint: writers[1].getCheckpoint() }), /Incomplete export page/);
      await assert.rejects(exporter({ expectedCheckpoint: writers[0].getCheckpoint(), tenantId: 'tenant-b' }), /unsupported field/);
    });
    await context.run(identity('b'), async () => {
      await assert.rejects(exporter({ expectedCheckpoint: writers[1].getCheckpoint() }), /Tenant export denied/);
    });

    // The complete signed tenant remains unchanged when an administrator tampers
    // with an unsigned selection column. Bound queries must reject that mismatch.
    await tamperTenant(events[1].eventId, 'tenant-a');
    try {
      await context.run(identity('a'), async () => {
        await assert.rejects(boundReader.query(), /outside its tenant scope/);
      });
    } finally { await tamperTenant(events[1].eventId, 'tenant-b'); }
    assert.equal((await reader.query()).every((event) => verifyEvent(event, key)), true);
    return events;
  } finally { for (const logger of loggers) await logger.close(); }
}

for (const [name, Transport, build, driver] of [
  ['mysql', MySqlAuditTransport, buildMySqlSchema, 'mysql2/promise'],
  ['mariadb', MariaDbAuditTransport, buildMariaDbSchema, 'mariadb']
]) {
  test(`${name}: isolated privileges, idempotent schema, legacy preservation and tenant-bound leakage rejection`, options(name), async () => {
    const database = `permissions_${suffix()}`;
    const table = 'audit_events';
    const users = ['writer', 'reader', 'maintenance'].map((kind) => ({ name: `aw_${kind[0]}_${suffix()}`, password: credential() }));
    const dns = require('node:dns');
    const fs = require('node:fs');
    const module = require(driver);
    const mysqlSsl = name === 'mysql' && process.env.AUDIT_MYSQL_CA_FILE
      ? { ca: fs.readFileSync(process.env.AUDIT_MYSQL_CA_FILE, 'utf8'), rejectUnauthorized: true, verifyIdentity: true }
      : undefined;
    const host = mysqlSsl ? (process.env.AUDIT_MYSQL_HOST || 'localhost') : '127.0.0.1';
    if (mysqlSsl && host === 'localhost') dns.setDefaultResultOrder('ipv4first');
    const base = { host, port: Number(process.env[name === 'mysql' ? 'AUDIT_MYSQL_PORT' : 'AUDIT_MARIADB_PORT']),
      user: 'root', password: process.env.AUDIT_TEST_DB_PASSWORD, timezone: 'Z', connectionLimit: 2,
      ...(name === 'mysql' ? { connectTimeout: 5000, ...(mysqlSsl ? { ssl: mysqlSsl } : {}) } : { acquireTimeout: 5000 }) };
    const admin = module.createPool(base);
    const sessions = [];
    const execute = async (pool, statement, values = []) => name === 'mysql' ? (await pool.execute(statement, values))[0] : pool.query(statement, values);
    const transport = (pool, tableName = table) => new Transport({ tableName, execute: (statement, values) =>
      name === 'mysql' ? pool.execute(statement, values) : pool.query(statement, values) });
    let schema;
    try {
      await admin.query(`CREATE DATABASE \`${database}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`);
      schema = module.createPool({ ...base, database });
      await schema.query(build(table));
      await schema.query(build(table));
      const grants = ['INSERT', 'SELECT', 'SELECT, DELETE'];
      for (let index = 0; index < users.length; index++) {
        const user = users[index];
        await provision(() => admin.query(`CREATE USER '${user.name}'@'%' IDENTIFIED BY ?`, [user.password]), name);
        await admin.query(`GRANT ${grants[index]} ON \`${database}\`.\`${table}\` TO '${user.name}'@'%'`);
        sessions.push(module.createPool({ ...base, database, user: user.name, password: user.password }));
      }
      const [writer, reader, maintenance] = sessions.map((pool) => transport(pool));
      if (mysqlSsl) {
        const [cipher] = await sessions[0].query("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
        assert.ok(cipher[0]?.Value, 'Expected a verified MySQL writer TLS session');
      }
      await strictWriter(writer, reader, new Transport({ pool: sessions[0], strictSchema: true }), width =>
        schema.query('ALTER TABLE audit_events MODIFY event_type VARCHAR(' + width + ') NOT NULL'));
      const events = await tenantBoundary({ writer, reader, reapply: () => schema.query(build(table)),
        tamperTenant: (eventId, tenantId) => execute(schema, `UPDATE \`${table}\` SET tenant_id = ? WHERE event_id = ?`, [tenantId, eventId]) });
      await assert.rejects(writer.query(), mysqlDenied);
      await assert.rejects(writer.purgeExpired('2026-12-10T12:00:00.123Z'), mysqlDenied);
      await assert.rejects(execute(sessions[0], `UPDATE \`${table}\` SET tenant_id = ? WHERE event_id = ?`, ['forged', events[0].eventId]), mysqlDenied);
      await assert.rejects(sessions[0].query('CREATE TABLE forbidden_table (id INT)'), mysqlDenied);
      await assert.rejects(reader.append(events[0]), mysqlDenied);
      await assert.rejects(reader.purgeExpired('2026-12-10T12:00:00.123Z'), mysqlDenied);
      await assert.rejects(execute(sessions[1], `UPDATE \`${table}\` SET tenant_id = ? WHERE event_id = ?`, ['forged', events[0].eventId]), mysqlDenied);
      await assert.rejects(sessions[1].query(`DROP TABLE \`${table}\``), mysqlDenied);
      await assert.rejects(maintenance.append(events[0]), mysqlDenied);
      await assert.rejects(execute(sessions[2], `UPDATE \`${table}\` SET tenant_id = ? WHERE event_id = ?`, ['forged', events[0].eventId]), mysqlDenied);
      assert.deepEqual(await maintenance.purgeExpired('2026-12-10T12:00:00.123Z'), { deletedCount: 1 });
      assert.deepEqual(await reader.query(), [events[1]], 'Authorized expiry preserves held evidence');

      await schema.query('CREATE TABLE legacy_audit (event_id VARCHAR(255) PRIMARY KEY)');
      await execute(schema, 'INSERT INTO legacy_audit (event_id) VALUES (?)', ['legacy-evidence']);
      await schema.query(build('legacy_audit'));
      assert.equal((await transport(schema, 'legacy_audit').health()).ready, false);
      assert.equal((await execute(schema, 'SELECT event_id FROM legacy_audit'))[0].event_id, 'legacy-evidence');
      await assert.rejects(execute(sessions[1], 'SELECT event_id FROM legacy_audit'), mysqlDenied);
    } finally {
      await Promise.allSettled(sessions.map((pool) => pool.end()));
      if (schema) await schema.end().catch(() => {});
      try {
        await admin.query(`DROP DATABASE IF EXISTS \`${database}\``);
        for (const user of users) await admin.query(`DROP USER IF EXISTS '${user.name}'@'%'`);
      } catch { /* best-effort cleanup on authentication failure */ }
      finally { await admin.end().catch(() => {}); }
    }
  });
}

test('mssql: authenticated SQL logins, idempotent schema, least privileges and tenant-bound leakage rejection', options('mssql'), async () => {
  const sql = require('mssql');
  const database = `permissions_${suffix()}`;
  const users = ['writer', 'reader', 'maintenance'].map((kind) => ({ name: `aw_${kind[0]}_${suffix()}`, password: credential() }));
  const base = { server: '127.0.0.1', port: Number(process.env.AUDIT_MSSQL_PORT), user: 'sa', password: process.env.AUDIT_TEST_DB_PASSWORD,
    database: 'master', options: { encrypt: true, trustServerCertificate: true, useUTC: true }, pool: { max: 3, min: 0 }, requestTimeout: 15000 };
  const admin = await new sql.ConnectionPool(base).connect();
  const sessions = [];
  let schema;
  const transport = (pool, tableName = 'audit_events') => new MsSqlAuditTransport({ pool, sql, tableName });
  try {
    await admin.request().query(`CREATE DATABASE [${database}]`);
    schema = await new sql.ConnectionPool({ ...base, database }).connect();
    await schema.request().query(buildMsSqlSchema());
    await schema.request().query(buildMsSqlSchema());
    const grants = ['INSERT', 'SELECT', 'SELECT, DELETE'];
    for (let index = 0; index < users.length; index++) {
      const user = users[index];
      await provision(() => admin.request().input('loginName', sql.NVarChar(128), user.name).input('loginPassword', sql.NVarChar(128), user.password).query(
        "DECLARE @ddl NVARCHAR(MAX) = N'CREATE LOGIN ' + QUOTENAME(@loginName) + N' WITH PASSWORD = ' + QUOTENAME(@loginPassword, '''') + N', CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF'; EXEC sys.sp_executesql @ddl"), 'SQL Server');
      await schema.request().query(`CREATE USER [${user.name}] FOR LOGIN [${user.name}]; GRANT ${grants[index]} ON OBJECT::[dbo].[audit_events] TO [${user.name}]`);
      sessions.push(await new sql.ConnectionPool({ ...base, database, user: user.name, password: user.password }).connect());
    }
    const [writer, reader, maintenance] = sessions.map((pool) => transport(pool));
    await strictWriter(writer, reader, new MsSqlAuditTransport({ pool: sessions[0], sql, strictSchema: true }), async width => {
      if (width === 2) await schema.request().batch('DROP INDEX idx_event_type ON dbo.audit_events');
      await schema.request().batch('ALTER TABLE dbo.audit_events ALTER COLUMN event_type NVARCHAR(' + width +
        ') COLLATE Latin1_General_100_BIN2 NOT NULL');
      if (width === 200) await schema.request().batch('CREATE INDEX idx_event_type ON dbo.audit_events (event_type, created_at)');
    });
    const events = await tenantBoundary({ writer, reader, reapply: () => schema.request().query(buildMsSqlSchema()),
      tamperTenant: (eventId, tenantId) => schema.request().input('tenant', sql.NVarChar(255), tenantId).input('event', sql.NVarChar(255), eventId)
        .query('UPDATE dbo.audit_events SET tenant_id = @tenant WHERE event_id = @event') });
    await assert.rejects(writer.query(), mssqlDenied);
    await assert.rejects(writer.purgeExpired('2026-12-10T12:00:00.123Z'), mssqlDenied);
    await assert.rejects(sessions[0].request().query("UPDATE dbo.audit_events SET tenant_id = 'forged'"), mssqlDenied);
    await assert.rejects(sessions[0].request().query('CREATE TABLE dbo.forbidden_table (id INT)'), mssqlDenied);
    await assert.rejects(reader.append(events[0]), mssqlDenied);
    await assert.rejects(reader.purgeExpired('2026-12-10T12:00:00.123Z'), mssqlDenied);
    await assert.rejects(sessions[1].request().query("UPDATE dbo.audit_events SET tenant_id = 'forged'"), mssqlDenied);
    await assert.rejects(sessions[1].request().query('DROP TABLE dbo.audit_events'), mssqlDenied);
    await assert.rejects(maintenance.append(events[0]), mssqlDenied);
    await assert.rejects(sessions[2].request().query("UPDATE dbo.audit_events SET tenant_id = 'forged'"), mssqlDenied);
    assert.deepEqual(await maintenance.purgeExpired('2026-12-10T12:00:00.123Z'), { deletedCount: 1 });
    assert.deepEqual(await reader.query(), [events[1]]);
    await schema.request().query("CREATE TABLE dbo.legacy_audit (event_id NVARCHAR(255) PRIMARY KEY); INSERT INTO dbo.legacy_audit VALUES ('legacy-evidence')");
    await schema.request().query(buildMsSqlSchema('legacy_audit'));
    assert.equal((await transport(schema, 'legacy_audit').health()).ready, false);
    assert.equal((await schema.request().query('SELECT event_id FROM dbo.legacy_audit')).recordset[0].event_id, 'legacy-evidence');
    await assert.rejects(sessions[1].request().query('SELECT event_id FROM dbo.legacy_audit'), mssqlDenied);
  } finally {
    for (const pool of sessions) await pool.close();
    if (schema) await schema.close();
    try {
      await admin.request().query(`IF DB_ID(N'${database}') IS NOT NULL BEGIN ALTER DATABASE [${database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [${database}]; END`);
      for (const user of users) await admin.request().query(`IF SUSER_ID(N'${user.name}') IS NOT NULL DROP LOGIN [${user.name}]`);
    } finally { await admin.close(); }
  }
});

test('mongodb: authenticated SCRAM roles, idempotent indexes, denied mutations and tenant-bound leakage rejection', options('mongodb'), async () => {
  const { MongoClient } = require('mongodb');
  const database = `permissions_${suffix()}`;
  const url = `mongodb://127.0.0.1:${Number(process.env.AUDIT_MONGODB_PERMISSIONS_PORT)}/?directConnection=true`;
  const admin = new MongoClient(url, { auth: { username: 'root', password: process.env.AUDIT_TEST_DB_PASSWORD }, authSource: 'admin',
    authMechanism: 'SCRAM-SHA-256', serverSelectionTimeoutMS: 10000 });
  const sessions = [];
  try {
    await admin.connect();
    const db = admin.db(database);
    await db.createCollection('audit_events');
    const adminTransport = new MongoDbAuditTransport({ collection: db.collection('audit_events') });
    await adminTransport.initialize();
    await adminTransport.initialize();
    const actions = [['insert'], ['find', 'listIndexes'], ['find', 'remove']];
    for (let index = 0; index < actions.length; index++) {
      const role = ['writer', 'reader', 'maintenance'][index];
      const password = credential();
      await provision(() => db.command({ createRole: role, privileges: [{ resource: { db: database, collection: 'audit_events' }, actions: actions[index] }], roles: [] }), 'MongoDB');
      await provision(() => db.command({ createUser: role, pwd: password, mechanisms: ['SCRAM-SHA-256'], roles: [{ role, db: database }] }), 'MongoDB');
      sessions.push(await new MongoClient(url, { auth: { username: role, password }, authSource: database,
        authMechanism: 'SCRAM-SHA-256', serverSelectionTimeoutMS: 10000 }).connect());
    }
    const collections = sessions.map((client) => client.db(database).collection('audit_events'));
    const [writer, reader, maintenance] = collections.map((collection) => new MongoDbAuditTransport({ collection }));
    const writerProbe = await writer.health();
    assert.equal(writerProbe.writable, true);
    assert.equal(writerProbe.writeReady, false, 'The identity indexes require listIndexes');
    assert.equal((await reader.health()).readReady, true);
    const events = await tenantBoundary({ writer, reader, reapply: () => adminTransport.initialize(),
      tamperTenant: (eventId, tenantId) => db.collection('audit_events').updateOne({ _id: eventId }, { $set: { tenant_id: tenantId } }) });
    await assert.rejects(writer.query(), mongoDenied);
    await assert.rejects(writer.purgeExpired('2026-12-10T12:00:00.123Z'), mongoDenied);
    await assert.rejects(collections[0].updateOne({ _id: events[0].eventId }, { $set: { tenant_id: 'forged' } }), mongoDenied);
    await assert.rejects(collections[0].createIndex({ forbidden_field: 1 }), mongoDenied);
    await assert.rejects(reader.append(events[0]), mongoDenied);
    await assert.rejects(reader.purgeExpired('2026-12-10T12:00:00.123Z'), mongoDenied);
    await assert.rejects(collections[1].updateOne({ _id: events[0].eventId }, { $set: { tenant_id: 'forged' } }), mongoDenied);
    await assert.rejects(collections[1].drop(), mongoDenied);
    await assert.rejects(maintenance.append(events[0]), mongoDenied);
    await assert.rejects(collections[2].updateOne({ _id: events[0].eventId }, { $set: { tenant_id: 'forged' } }), mongoDenied);
    assert.deepEqual(await maintenance.purgeExpired('2026-12-10T12:00:00.123Z'), { deletedCount: 1 });
    assert.deepEqual(await reader.query(), [events[1]]);
    const anonymous = new MongoClient(url, { serverSelectionTimeoutMS: 10000 });
    try {
      await anonymous.connect();
      await assert.rejects(anonymous.db(database).collection('audit_events').findOne({}), mongoDenied);
    } finally { await anonymous.close(); }
    const wrong = new MongoClient(url, { auth: { username: 'reader', password: credential() }, authSource: database, serverSelectionTimeoutMS: 10000 });
    try { await assert.rejects(wrong.connect(), (error) => error.code === 18); } finally { await wrong.close(); }

    const legacy = db.collection('legacy_audit');
    await legacy.insertOne({ _id: 'legacy-evidence', marker: 'historical' });
    await legacy.createIndex({ stream_id: 1, sequence_number: 1 }, { name: 'uniq_stream_sequence', unique: false, collation: { locale: 'simple' } });
    const incompatible = new MongoDbAuditTransport({ collection: legacy });
    await assert.rejects(incompatible.initialize(), (error) => [85, 86].includes(error.code));
    assert.equal((await incompatible.health()).ready, false);
    assert.deepEqual(await legacy.findOne({ _id: 'legacy-evidence' }), { _id: 'legacy-evidence', marker: 'historical' });
    await assert.rejects(sessions[1].db(database).collection('legacy_audit').findOne({}), mongoDenied);
  } finally {
    for (const client of sessions) await client.close();
    try { await admin.db(database).dropDatabase(); } finally { await admin.close(); }
  }
});
