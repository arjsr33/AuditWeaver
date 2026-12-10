'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const path = require('node:path');
const { createAuditContext, createAuditLogger, createPolicyRegistry, PostgresAuditTransport, buildPostgresSchema, verifyEvent } = require('../../src');
const { updateWithSelectedAudit } = require('../../examples/transaction-selected-changes.cjs');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
const options = { skip: process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && !selected.includes('postgres')), timeout: 90000 };
const privatePrefix = 'synthetic-private-source-';

function capturePolicy() {
  const registry = createPolicyRegistry();
  registry.register({ id: 'selected-source', version: '1', rules: [{ id: 'selected-account-fields', priority: 10, match: {}, capture: 'required', fields: [
    { path: 'data.selectedChanges.label.prior', action: 'hash' }, { path: 'data.selectedChanges.label.next', action: 'hash' },
    { path: 'data.selectedChanges.status.prior', action: 'allow' }, { path: 'data.selectedChanges.status.next', action: 'allow' },
    { path: 'metadata.sourceOutcome', action: 'allow' }
  ] }] }); registry.activate('selected-source', '1'); return registry;
}

async function fixture(work) {
  const { Pool } = require('pg');
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432), user: 'postgres',
    password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 6, connectionTimeoutMillis: 5000,
    statement_timeout: 10000, query_timeout: 15000 });
  const schemaName = `selected_${randomBytes(8).toString('hex')}`;
  const key = randomBytes(32), tenantId = randomUUID(), resourceId = randomUUID();
  let logger;
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(`CREATE TABLE "${schemaName}".accounts (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, display_label TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('active','inactive')), row_version INTEGER NOT NULL DEFAULT 1, api_key TEXT NOT NULL)`);
    await pool.query(buildPostgresSchema('audit_events', schemaName));
    await pool.query(`INSERT INTO "${schemaName}".accounts (id,tenant_id,display_label,status,api_key) VALUES ($1,$2,$3,$4,$5)`,
      [resourceId, tenantId, `${privatePrefix}initial`, 'active', `${privatePrefix}credential-never-selected`]);
    const storage = new PostgresAuditTransport({ client: pool, schemaName });
    const policyRegistry = capturePolicy();
    logger = createAuditLogger({ transport: storage, integrityKey: key, policyRegistry, pseudonymScope: 'tenant', privacyKeyId: 'selected-source-1' });
    const context = createAuditContext(), bound = context.bind(logger);
    const authority = (correlationId = randomUUID(), tenant = tenantId) => ({ tenantId: tenant, actor: { type: 'user', id: randomUUID() }, correlationId });
    const configuration = { pool, schemaName, context, bound, authorize: () => true };
    const input = (label, status = 'inactive') => ({ transactionId: randomUUID(), resourceId, label, status });
    await work({ pool, schemaName, key, tenantId, resourceId, logger, storage, policyRegistry, context, bound, authority, configuration, input,
      source: async () => (await pool.query(`SELECT id,tenant_id,display_label,status,row_version FROM "${schemaName}".accounts WHERE id = $1`, [resourceId])).rows[0] });
  } finally {
    if (logger) await logger.close();
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
  }
}

function instrumentedPool(pool, intercept) {
  return { async connect() {
    const client = await pool.connect();
    return { query: (sql, values) => intercept(client, sql, values), release: (destroy) => client.release(destroy) };
  } };
}

test('PostgreSQL selected source: real SELECT FOR UPDATE serializes concurrent preimages and explicit policy protects audit values', options, async (t) => fixture(async (f) => {
  t.diagnostic(`PostgreSQL ${(await f.pool.query('SHOW server_version')).rows[0].server_version}; pg ${require('pg/package.json').version}; Node ${process.version}`);
  const preimages = []; const calls = [];
  let signalLocked, release;
  const locked = new Promise((resolve) => { signalLocked = resolve; });
  const gate = new Promise((resolve) => { release = resolve; });
  let first = true;
  const traced = instrumentedPool(f.pool, async (client, sql, values) => {
    calls.push({ sql, values });
    const result = await client.query(sql, values);
    if (typeof sql === 'string' && sql.startsWith('SELECT') && sql.endsWith('FOR UPDATE')) {
      assert.deepEqual(Object.keys(result.rows[0]).sort(), ['display_label', 'id', 'row_version', 'status', 'tenant_id']);
      preimages.push({ ...result.rows[0] });
      if (first) { first = false; signalLocked(); await gate; }
    }
    return result;
  });
  const a = f.input(`${privatePrefix}alpha`, 'inactive');
  const b = f.input(`${privatePrefix}beta'; --`, 'active');
  let firstWork, secondWork;
  try {
    firstWork = f.context.run(f.authority(), () => updateWithSelectedAudit({ ...f.configuration, pool: traced }, a));
    await locked;
    secondWork = f.context.run(f.authority(), () => updateWithSelectedAudit({ ...f.configuration, pool: traced }, b));
    const beforeRelease = await Promise.race([secondWork.then(() => 'finished'), new Promise((resolve) => setTimeout(() => resolve('waiting'), 40))]);
    assert.equal(beforeRelease, 'waiting', 'the second writer must wait for the first row lock');
    release();
    const results = await Promise.all([firstWork, secondWork]);
    assert.equal(results.every((result) => result.businessOutcome === 'committed'), true);
    assert.deepEqual(preimages.map((row) => [row.display_label, row.row_version]), [[`${privatePrefix}initial`, 1], [a.label, 2]]);
    const source = await f.source();
    assert.equal(source.display_label, b.label); assert.equal(source.status, 'active'); assert.equal(source.row_version, 3);
    assert.equal(calls.filter((call) => call.sql.startsWith('SELECT')).length, 2, 'one explicit approved preimage read per operation');
    assert.equal(calls.filter((call) => call.sql.startsWith('UPDATE')).every((call) => call.sql.includes('RETURNING id, tenant_id, display_label, status, row_version')), true);
    assert.equal(calls.every((call) => !call.sql.includes('api_key') && !call.sql.includes(privatePrefix) && !/SELECT \*/u.test(call.sql)), true);
    const events = await f.storage.query({ limit: 100 });
    assert.equal(events.length, 2);
    assert.deepEqual(new Set(events.map((event) => event.operation.transactionId)), new Set([a.transactionId, b.transactionId]));
    for (const event of events) {
      assert.equal(event.operation.phase, 'commit'); assert.equal(event.outcome.result, 'success');
      assert.deepEqual(event.operation.changes.fields, ['display_label', 'status']);
      assert.match(event.data.selectedChanges.label.prior, /^hmac:[a-f0-9]{64}$/u);
      assert.match(event.data.selectedChanges.label.next, /^hmac:[a-f0-9]{64}$/u);
      assert.equal(verifyEvent(event, f.key), true);
    }
    assert.equal(JSON.stringify(events).includes(privatePrefix), false);
  } finally {
    release();
    await Promise.allSettled([firstWork, secondWork].filter(Boolean));
  }
}));

test('PostgreSQL selected source: denied scope, unavailable/oversized preimages and actual statement errors never persist scalar snapshots', options, async () => fixture(async (f) => {
  let connects = 0;
  const counted = { async connect() { connects++; return f.pool.connect(); } };
  await f.context.run(f.authority(), async () => {
    await assert.rejects(updateWithSelectedAudit({ ...f.configuration, pool: counted, authorize: () => false }, f.input(`${privatePrefix}denied`)), { code: 'AUDIT_SOURCE_DENIED', businessOutcome: 'not_started' });
    let invoked = false;
    const getter = f.input(`${privatePrefix}getter`);
    Object.defineProperty(getter, 'label', { enumerable: true, get() { invoked = true; return `${privatePrefix}getter`; } });
    await assert.rejects(updateWithSelectedAudit({ ...f.configuration, pool: counted }, getter), TypeError);
    const proxy = new Proxy({}, { getPrototypeOf() { invoked = true; return Object.prototype; } });
    await assert.rejects(updateWithSelectedAudit({ ...f.configuration, pool: counted }, proxy), TypeError);
    assert.equal(invoked, false);
  });
  assert.equal(connects, 0); assert.equal((await f.storage.query()).length, 0);
  const original = await f.source();
  const wrongTenant = randomUUID();
  await f.context.run(f.authority(randomUUID(), wrongTenant), async () => {
    await assert.rejects(updateWithSelectedAudit(f.configuration, f.input(`${privatePrefix}wrong-tenant`)), { code: 'AUDIT_SOURCE_ROLLED_BACK', businessOutcome: 'rolled_back' });
  });
  assert.deepEqual(await f.source(), original);
  await f.context.run(f.authority(), async () => {
    await assert.rejects(updateWithSelectedAudit(f.configuration, { ...f.input(`${privatePrefix}missing`), resourceId: randomUUID() }), { code: 'AUDIT_SOURCE_ROLLED_BACK' });
  });
  const oversized = `${privatePrefix}${'x'.repeat(600)}`;
  await f.pool.query(`UPDATE "${f.schemaName}".accounts SET display_label = $1 WHERE id = $2`, [oversized, f.resourceId]);
  await f.context.run(f.authority(), async () => {
    await assert.rejects(updateWithSelectedAudit(f.configuration, f.input(`${privatePrefix}bounded`)), { code: 'AUDIT_SOURCE_ROLLED_BACK', businessOutcome: 'rolled_back' });
  });
  assert.equal((await f.source()).display_label, oversized); assert.equal((await f.source()).row_version, 1);
  await f.pool.query(`CREATE FUNCTION "${f.schemaName}".reject_update() RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN RAISE EXCEPTION 'synthetic-private-source-driver-message'; END $body$`);
  await f.pool.query(`CREATE TRIGGER reject_update BEFORE UPDATE ON "${f.schemaName}".accounts FOR EACH ROW EXECUTE FUNCTION "${f.schemaName}".reject_update()`);
  await f.context.run(f.authority(), async () => {
    await assert.rejects(updateWithSelectedAudit(f.configuration, f.input(`${privatePrefix}driver-failure`)), (error) => {
      assert.equal(error.code, 'AUDIT_SOURCE_ROLLED_BACK'); assert.equal(error.businessOutcome, 'rolled_back');
      assert.equal(`${error.message} ${JSON.stringify(error)} ${error.stack}`.includes(privatePrefix), false); return true;
    });
  });
  const events = await f.storage.query({ limit: 100 });
  assert.equal(events.length, 4);
  assert.equal(events.every((event) => event.operation.phase === 'rollback' && event.outcome.result === 'failure' && event.data === null && verifyEvent(event, f.key)), true);
  assert.equal(JSON.stringify(events).includes(privatePrefix), false);
  assert.equal((await f.source()).display_label, oversized);
}));

test('PostgreSQL selected source: ambiguous commit stays unknown, post-commit audit failure stays committed, runnable demo succeeds', options, async () => fixture(async (f) => {
  let lost = false;
  const uncertain = instrumentedPool(f.pool, async (client, sql, values) => {
    const result = await client.query(sql, values);
    if (sql === 'COMMIT' && !lost) { lost = true; throw new Error(`${privatePrefix}commit-acknowledgement`); }
    return result;
  });
  const committedWithoutAck = f.input(`${privatePrefix}committed-but-unknown`);
  await f.context.run(f.authority(), async () => {
    await assert.rejects(updateWithSelectedAudit({ ...f.configuration, pool: uncertain }, committedWithoutAck), { code: 'AUDIT_SOURCE_COMMIT_UNKNOWN', businessOutcome: 'unknown' });
  });
  assert.equal((await f.source()).display_label, committedWithoutAck.label);
  const unknown = (await f.storage.query())[0];
  assert.equal(unknown.operation.phase, 'unknown'); assert.equal(unknown.outcome.result, 'unknown'); assert.equal(unknown.data, null);
  assert.equal(verifyEvent(unknown, f.key), true);
  const attempted = [];
  const brokenLogger = createAuditLogger({ transport: { async append(event) { attempted.push(event); throw new Error(`${privatePrefix}audit-store-failure`); } },
    integrityKey: f.key, policyRegistry: f.policyRegistry, pseudonymScope: 'tenant', privacyKeyId: 'selected-source-1' });
  const brokenBound = f.context.bind(brokenLogger);
  const afterCommit = f.input(`${privatePrefix}committed-audit-unavailable`, 'active');
  await f.context.run(f.authority(), async () => {
    await assert.rejects(updateWithSelectedAudit({ ...f.configuration, bound: brokenBound }, afterCommit), (error) => {
      assert.equal(error.code, 'AUDIT_SOURCE_AUDIT_FAILED'); assert.equal(error.businessOutcome, 'committed');
      assert.equal(`${error.message} ${JSON.stringify(error)} ${error.stack}`.includes(privatePrefix), false); return true;
    });
  });
  assert.equal((await f.source()).display_label, afterCommit.label);
  assert.equal((await f.source()).row_version, 3);
  assert.equal(attempted.length, 1); assert.equal(attempted[0].operation.phase, 'commit');
  assert.equal(JSON.stringify(attempted).includes(privatePrefix), false);
  assert.equal((await f.storage.query()).length, 1, 'the example cannot fabricate an audit receipt after append fails');
  await assert.rejects(brokenLogger.close(), /persistence/u);
  const url = new URL('postgresql://127.0.0.1/auditweaver_test');
  url.username = 'postgres'; url.password = process.env.AUDIT_TEST_DB_PASSWORD;
  url.port = process.env.AUDIT_POSTGRES_PORT || '15432';
  const result = await promisify(execFile)(process.execPath, [path.resolve(__dirname, '../../examples/transaction-selected-changes.cjs')], {
    env: { ...process.env, AUDIT_EXAMPLE_DATABASE_URL: url.toString(), AUDIT_EXAMPLE_ALLOW_TEMP_SCHEMA: '1' }, timeout: 30000, maxBuffer: 16384
  });
  assert.equal(result.stderr, '');
  const demonstration = JSON.parse(result.stdout);
  assert.equal(demonstration.businessOutcome, 'committed'); assert.equal(demonstration.auditEvents, 1); assert.equal(demonstration.signaturesValid, true);
  assert.deepEqual(demonstration.changedFields, ['display_label', 'status']);
}));
