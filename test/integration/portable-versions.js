'use strict';

// Isolated alternate-version CI. No host, Docker image, connection string or
// privileged username is accepted from the caller.
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { resolve } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const root = resolve(__dirname, '../..');
const matrix = {
  mariadb: { image: 'mariadb:10.11', port: 3306, version: /^10\.11\.\d+[-\w.]*MariaDB[-\w.]*$/iu,
    data: '/var/lib/mysql:rw,size=768m', pattern: '^(mariadb|MariaDB):' },
  mssql: { image: 'mcr.microsoft.com/mssql/server:2019-latest', port: 1433, version: /^15\.0\.\d+\.\d+$/u,
    data: '/var/opt/mssql:rw,size=1024m,uid=10001,gid=0,mode=0770', pattern: '^(mssql|SQL Server):' }
};
// Top-level registrations per engine. Registry preflight checks both strict
// compatibility and preservation of intact forward-version envelopes.
const suites = {
  'databases.test.js': 1,
  'portable.test.js': 1,
  'portable-delivery.test.js': 1,
  'portable-restore.test.js': 1,
  'event-retention.test.js': 1,
  'startup-drain.test.js': 1,
  'strict-schema.test.js': 1,
  'registry-preflight.test.js': 2,
  'permissions.test.js': 1,
  'permissions/sql-parity.test.js': 1
};
const expectedTopLevel = Object.values(suites).reduce((sum, count) => sum + count, 0);

function docker(args, variables = {}) {
  return execFileSync('docker', args, { env: { ...process.env, ...variables }, encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000 }).trim();
}

async function probe(engine, port, password) {
  if (engine === 'mariadb') {
    const client = await require('mariadb').createConnection({
      host: '127.0.0.1', port, user: 'root', password, database: 'auditweaver_test', connectTimeout: 3000
    });
    try { return (await client.query('SELECT VERSION() AS version'))[0].version; }
    finally { await client.end(); }
  }
  const sql = require('mssql');
  const pool = new sql.ConnectionPool({ server: '127.0.0.1', port, user: 'sa', password, database: 'master',
    connectionTimeout: 3000, requestTimeout: 3000, options: { encrypt: true, trustServerCertificate: true } });
  try {
    await pool.connect();
    const result = await pool.request().query("SELECT CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)) AS version");
    return result.recordset[0].version;
  } finally { await pool.close(); }
}

function verifyTap(report) {
  for (const field of ['skipped', 'fail', 'todo', 'cancelled']) {
    assert.ok(report.split('\n').includes('# ' + field + ' 0'));
  }
  assert.equal(report.match(/^ok \d+ - /gmu)?.length, expectedTopLevel);
  // The transaction and delivery suites each require four additional children.
  assert.ok(Number(report.match(/^# pass (\d+)$/mu)?.[1]) >= expectedTopLevel + 8);
}

function qualify(engine, port, password) {
  const env = { ...process.env, AUDIT_INTEGRATION: '1', AUDIT_PERMISSIONS: '1',
    AUDIT_INTEGRATION_DATABASES: engine, AUDIT_TEST_DB_PASSWORD: password,
    ['AUDIT_' + engine.toUpperCase() + '_PORT']: String(port),
    AUDIT_BENCH_EVENTS: '256', AUDIT_BENCH_CONCURRENCY: '4' };
  const run = args => spawnSync(process.execPath, args, { cwd: root, env, encoding: 'utf8', timeout: 600000 });
  const tests = run(['--test', '--test-reporter=tap', '--test-concurrency=1',
    '--test-name-pattern=' + matrix[engine].pattern, ...Object.keys(suites).map(name => 'test/integration/' + name)]);
  // Only emit test names and aggregate counts. Exceptions and driver messages
  // can contain SQL statements or account provisioning arguments.
  for (const line of (tests.stdout || '').split('\n')) {
    if (/^\s*(?:(?:not )?ok \d+ - |# (?:pass|fail|skipped|duration_ms) )/u.test(line)) console.log(line);
  }
  assert.equal(tests.status, 0);
  verifyTap(tests.stdout);
  const bench = run(['test/integration/portable-benchmark.js']);
  assert.equal(bench.status, 0);
  const metrics = JSON.parse(bench.stdout);
  assert.equal(metrics.engine, engine);
  assert.equal(metrics.events, 256);
  assert.equal(metrics.verification.checked, metrics.events);
  assert.ok(metrics.capture.perSecond > 0 && metrics.deliveryAmortized.perSecond > 0);
  console.log(JSON.stringify(metrics));
}

async function main(engine) {
  assert.ok(Object.hasOwn(matrix, engine));
  const spec = matrix[engine];
  const password = 'Aw_' + randomBytes(24).toString('hex') + '!';
  const variables = engine === 'mariadb' ?
    { MARIADB_ROOT_PASSWORD: password, MARIADB_DATABASE: 'auditweaver_test', MARIADB_ROOT_HOST: '%' } :
    { ACCEPT_EULA: 'Y', MSSQL_PID: 'Developer', MSSQL_SA_PASSWORD: password };
  const name = 'auditweaver-alt-' + engine + '-' + randomBytes(6).toString('hex');
  docker(['create', '--name', name, '--publish', '127.0.0.1::' + spec.port,
    '--tmpfs', spec.data, ...Object.keys(variables).flatMap(key => ['--env', key]), spec.image], variables);
  try {
    docker(['start', name]);
    const endpoint = docker(['port', name, spec.port + '/tcp']);
    assert.match(endpoint, /^127\.0\.0\.1:\d+$/u);
    const port = Number(endpoint.split(':')[1]);
    const deadline = Date.now() + 180000;
    let version;
    while (Date.now() < deadline) {
      try { version = await probe(engine, port, password); break; }
      catch { await delay(1000); }
    }
    assert.match(version, spec.version);
    console.log(JSON.stringify({ engine, version, node: process.version, image: docker(['inspect', '--format', '{{.Image}}', name]) }));
    qualify(engine, port, password);
  } finally { docker(['rm', '--force', '--volumes', name]); }
}

if (require.main === module) {
  main(process.argv[2]).catch(() => {
    console.error('Alternate SQL qualification failed. Check service readiness, version, test summary and benchmark.');
    process.exitCode = 1;
  });
}

module.exports = { matrix, suites, verifyTap };
