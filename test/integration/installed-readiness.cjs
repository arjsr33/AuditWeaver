'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { randomBytes, randomUUID: id } = require('node:crypto');
const { mkdtempSync, writeFileSync, rmSync } = require('node:fs');
const { createRequire } = require('node:module');
const { tmpdir } = require('node:os');
const { dirname, join, resolve } = require('node:path');
const process = require('node:process');

let installation;
function install(archive = process.env.AUDIT_TEST_PACKAGE_ARCHIVE) {
  if (installation) return installation;
  const cwd = mkdtempSync(join(tmpdir(), 'aw-installed-readiness-'));
  process.once('exit', () => rmSync(cwd, { recursive: true, force: true }));
  const env = { ...process.env, npm_config_offline: 'true', npm_config_update_notifier: 'false' };
  const settings = { cwd, env, encoding: 'utf8', timeout: 30000 };
  // The authenticated MongoDB permissions harness may run separately without the release artifact.
  if (!archive) {
    const packed = execFileSync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', cwd],
      { ...settings, cwd: dirname(require.resolve('../../package.json')) });
    archive = join(cwd, JSON.parse(packed)[0].filename);
  }
  const manifest = join(cwd, 'package.json');
  writeFileSync(manifest, '{"private":true}');
  execFileSync('npm', ['install', '--ignore-scripts', '--no-fund', '--no-audit', resolve(archive)], settings);
  const consumer = createRequire(manifest);
  const dir = join(cwd, 'node_modules', 'auditweaver');
  assert.equal(consumer.resolve('auditweaver'), join(dir, 'src', 'index.js'));
  writeFileSync(join(cwd, 'probe.cjs'), "module.exports = async () => JSON.parse(require('node:fs').readFileSync('input.json', 'utf8'));");
  installation = { api: consumer('auditweaver'), dir, settings };
  return installation;
}

function checkSchema(health) {
  const { settings } = install();
  writeFileSync(join(settings.cwd, 'input.json'), JSON.stringify({ ...health, message: 'fixture-private', selector: 'fixture-private' }));
  const { stdout, stderr, status } = spawnSync('npx', ['--no-install', 'auditweaver', 'schema', 'check', 'probe.cjs'], settings);
  assert.ok(!stdout.includes('fixture-private') && !stderr.includes('fixture-private'), 'probe data leaked');
  assert.equal(status, health.ready ? 0 : 1);
  return JSON.parse(stdout);
}

module.exports = { checkSchema };

async function width({ engineName, options }, size) {
  if (engineName === 'Postgres') {
    await options.pool.query('ALTER TABLE ' + options.schemaName + '.audit_events ALTER COLUMN event_type TYPE VARCHAR(' + size + ')');
  } else if (engineName === 'MongoDb') {
    await options.client.db(options.databaseName).command({ collMod: 'audit_events', validator: { $jsonSchema: {
      bsonType: 'object', properties: { event_type: { bsonType: 'string', maxLength: size } }
    } } });
  } else if (engineName === 'MsSql') {
    if (size === 2) await options.pool.request().batch('DROP INDEX idx_event_type ON dbo.audit_events');
    await options.pool.request().batch('ALTER TABLE dbo.audit_events ALTER COLUMN event_type NVARCHAR(' +
      size + ') COLLATE Latin1_General_100_BIN2 NOT NULL');
  } else {
    await options.pool.query('ALTER TABLE audit_events MODIFY event_type VARCHAR(' + size + ') NOT NULL');
  }
}

async function writerOnly(check, { pool, schemaName }, ready, example) {
  const client = await pool.connect();
  const role = 'writer_' + schemaName;
  try {
    await client.query('CREATE ROLE ' + role);
    try {
      await client.query('GRANT USAGE ON SCHEMA ' + schemaName + ' TO ' + role);
      await client.query('GRANT INSERT ON ' + schemaName + '.audit_events TO ' + role);
      await client.query('SET ROLE ' + role);
      const state = await check({ client, schemaName, strictSchema: true });
      assert.equal(state.readReady, false);
      assert.equal(state.writeReady, ready);
      const report = checkSchema({ ...state, ready: state.writeReady });
      assert.equal(report.schemaChecked, true);
      assert.equal(report.incompatibleColumnCount, ready ? 0 : 1);
      const writer = await example().probeRole('writer', check, { client, schemaName });
      assert.equal(writer.ready, ready);
      assert.equal(writer.readReady, false);
    } finally {
      await client.query('RESET ROLE');
      await client.query('DROP OWNED BY ' + role);
      await client.query('DROP ROLE ' + role);
    }
  } finally { client.release(true); }
}

async function verify(t, { api, dir }, context) {
  const { engineName, options, admin, databaseName } = context;
  const pg = engineName === 'Postgres';
  const storage = pg ? { client: options.pool, schemaName: options.schemaName } : options;
  const check = api['check' + engineName + 'Readiness'];
  const example = () => require(join(dir, 'examples', 'readiness.cjs'));
  if (!pg && engineName !== 'MongoDb') {
    for (const part of ['', 'Outbox', 'OutboxWorker']) {
      for (const statement of api['build' + engineName + part + 'Schema']().split('\n-- auditweaver:batch\n')) {
        if (engineName === 'MsSql') await options.pool.request().batch(statement);
        else await options.pool.query(statement);
      }
    }
  }
  if (engineName === 'MsSql') await t.test('snapshot availability is independent of aggregate readiness', async () => {
    for (const toggle of ['OFF', 'ON']) {
      await admin.request().batch('ALTER DATABASE [' + databaseName + '] SET ALLOW_SNAPSHOT_ISOLATION ' + toggle);
      const report = checkSchema(await check({ ...storage, strictSchema: true }));
      assert.equal(report.ready, true);
      assert.equal(report.snapshotReady, toggle === 'ON');
      assert.equal((await example().probeRole('snapshot', check, storage)).ready, toggle === 'ON');
    }
  });
  const config = { ...options, integrityKey: randomBytes(32), keyId: 'v1', streamId: id(), serviceName: 'test',
    retentionDays: 30, retentionPolicyVersion: 'fallback', registryCompatibility: 'strict' };
  const worker = api['create' + engineName + 'OutboxWorker'](config);
  let polls = 0;
  const monitored = { health: () => worker.health(), runOnce: () => { polls++; return worker.runOnce(); } };
  try {
    if (engineName === 'MongoDb') {
      await api.createMongoDbOutbox(options).initialize();
      await worker.initialize();
    }
    await width(context, 2);
    await t.test('strict storage reports the count while capture remains ready', async () => {
      const state = await check({ ...storage, strictSchema: true });
      const report = checkSchema({ ...state, ready: state.workerReady });
      assert.equal(report.ready, false);
      assert.equal(report.captureReady, true);
      assert.equal(report.schemaChecked, true);
      assert.equal(report.incompatibleColumnCount, 1);
      assert.ok(!JSON.stringify(report).includes('event_type'));
      assert.equal((await example().probeRole('producer', check, storage)).ready, true);
      assert.equal((await example().probeRole('reader', check, storage)).ready, false);
    });
    if (pg) await t.test('INSERT-only writer detects narrowing', () => writerOnly(check, options, false, example));
    await t.test('empty queue and healthy local worker cannot override narrowed storage', async () => {
      assert.equal((await worker.health()).ready, true);
      await assert.rejects(example().startDelivery(check, storage, monitored, { once: true }), /not ready/);
      assert.equal(polls, 0);
    });
    await width(context, 200);
    if (pg) await t.test('INSERT-only writer sees repaired storage', () => writerOnly(check, options, true, example));
    await t.test('repaired storage allows one poll', async () => {
      await example().startDelivery(check, storage, monitored, { once: true });
      assert.equal(polls, 1);
    });
    const eventRegistry = api.createOutboxEventRegistry([{ eventType: 'item.created', version: 'v1', action: 'create',
      kind: 'create', classification: 'general', severity: 'medium', results: ['success'], jurisdictions: ['gdpr'],
      retention: { days: 12, policyVersion: 'r1' }, purposeCode: 'operations' }]);
    const outbox = api['create' + engineName + 'Outbox']({ ...options, eventRegistry });
    await outbox.transaction({ transactionId: id(), tenantId: id(), correlationId: id(), actor: { type: 'user', id: id() },
      intent: { deliveryId: id(), occurredAt: new Date().toISOString(), result: 'success', kind: 'create',
        eventType: 'item.created', definitionVersion: 'v1' } }, async () => {});
    await t.test('registry mismatch surfaces without exposing selectors or polling', async () => {
      const report = checkSchema(await worker.health());
      assert.equal(report.ready, false);
      assert.equal(report.registryReady, false);
      assert.equal(report.registryStatus, 'incompatible');
      assert.equal(report.registryChecked, 1);
      assert.equal(report.code, 'AUDIT_WORKER_REGISTRY_MISMATCH');
      assert.ok(!JSON.stringify(report).includes('item.created'));
      await assert.rejects(example().startDelivery(check, storage, monitored, { once: true }), /not ready/);
      assert.equal(polls, 1);
    });
  } finally { await worker.close(); }
}

if (require.main === module) {
  const test = require('node:test');
  const { fixture } = require('./portable-fixtures');
  const { postgres } = require('./registry-fixture');
  assert.equal(process.env.AUDIT_INTEGRATION, '1');
  assert.ok(process.argv[2], 'Specify the candidate tarball');
  const installed = install(process.argv[2]);
  // Borrow only the connection and cleanup hooks. Use the installed API for all schemas and checks.
  const engines = { postgres: 'Postgres', mysql: 'MySql', mariadb: 'MariaDb', mssql: 'MsSql', mongodb: 'MongoDb' };
  const connect = (engine, databaseName, admin, options, work) => work({ engineName: engines[engine], databaseName, admin, options });
  for (const engine of Object.keys(engines)) {
    test(engine + ': installed schema checks and startup', { timeout: 90000 }, t => {
      const run = context => verify(t, installed, context);
      return engine === 'postgres' ? postgres(run, installed.api) : fixture(engine, run, connect);
    });
  }
}
