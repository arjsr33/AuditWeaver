'use strict';

// Private, disposable database qualification infrastructure. Not library runtime.
const { execFileSync, spawn } = require('node:child_process');
const { createRequire } = require('node:module');
const { randomBytes } = require('node:crypto');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');
const requireRoot = createRequire(path.join(root, 'package.json'));
const suffix = randomBytes(5).toString('hex');
const password = `Aw_${randomBytes(24).toString('hex')}!`;
const definitions = [
  ['mysql', 'mysql:8.0', 3306, '/var/lib/mysql', { MYSQL_ROOT_PASSWORD: password, MYSQL_DATABASE: 'auditweaver_test', MYSQL_ROOT_HOST: '%' }],
  ['mariadb', 'mariadb:11.4', 3306, '/var/lib/mysql', { MARIADB_ROOT_PASSWORD: password, MARIADB_DATABASE: 'auditweaver_test', MARIADB_ROOT_HOST: '%' }],
  ['mssql', 'mcr.microsoft.com/mssql/server:2022-latest', 1433, '/var/opt/mssql', { ACCEPT_EULA: 'Y', MSSQL_PID: 'Developer', MSSQL_SA_PASSWORD: password }],
  ['mongodb', 'mongo:7', 27017, '/data/db', { MONGO_INITDB_ROOT_USERNAME: 'root', MONGO_INITDB_ROOT_PASSWORD: password }],
  ['postgres', 'postgres:17-alpine', 5432, '/var/lib/postgresql/data', { POSTGRES_PASSWORD: password, POSTGRES_DB: 'auditweaver_test' }]
];
const created = [];
const ports = {};
const versions = {};
const docker = (args, env = process.env) => execFileSync('docker', args, { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

async function probe(kind) {
  const config = { host: '127.0.0.1', port: ports[kind], user: kind === 'postgres' ? 'postgres' : 'root', password,
    database: 'auditweaver_test' };
  if (kind === 'mysql' || kind === 'mariadb') {
    const client = await requireRoot(kind === 'mysql' ? 'mysql2/promise' : 'mariadb').createConnection({ ...config, connectTimeout: 2000 });
    try {
      const result = await client.query('SELECT VERSION() AS version');
      return kind === 'mysql' ? result[0][0].version : result[0].version;
    } finally { await client.end(); }
  }
  if (kind === 'mssql') {
    const client = new (requireRoot('mssql').ConnectionPool)({ server: config.host, port: config.port, user: 'sa', password,
      database: 'master', connectionTimeout: 2000, requestTimeout: 2000, options: { encrypt: true, trustServerCertificate: true } });
    try {
      await client.connect();
      return (await client.request().query("SELECT CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)) AS version")).recordset[0].version;
    } finally { await client.close(); }
  }
  if (kind === 'mongodb') {
    const client = new (requireRoot('mongodb').MongoClient)(`mongodb://127.0.0.1:${config.port}`, {
      auth: { username: 'root', password }, authSource: 'admin', authMechanism: 'SCRAM-SHA-256', serverSelectionTimeoutMS: 2000
    });
    try { await client.connect(); return (await client.db('admin').command({ buildInfo: 1 })).version; }
    finally { await client.close(); }
  }
  const client = new (requireRoot('pg').Client)({ ...config, connectionTimeoutMillis: 2000 });
  try { await client.connect(); return (await client.query('SHOW server_version')).rows[0].server_version; }
  finally { await client.end(); }
}

async function execute(file, env) {
  const status = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--test', file], { cwd: root, env, stdio: ['ignore', 'inherit', 'inherit'] });
    child.once('error', reject); child.once('exit', resolve);
  });
  if (status !== 0) throw new Error('Permissions qualification command failed');
}

(async () => {
  try {
    for (const [kind, image, port, dataPath, environment] of definitions) {
      const name = `auditweaver-permissions-${kind}-${suffix}`;
      const args = ['run', '--detach', '--rm', '--name', name, '--label', 'auditweaver.permissions=true',
        '-p', `127.0.0.1::${port}`, '--tmpfs', `${dataPath}:rw,size=768m${kind === 'mssql' ? ',uid=10001,gid=0,mode=0770' : ''}`];
      if (kind === 'mongodb') args.push('--tmpfs', '/data/configdb:rw,size=64m');
      for (const key of Object.keys(environment)) args.push('--env', key);
      args.push(image);
      docker(args, { ...process.env, ...environment });
      created.push(name);
      ports[kind] = Number(docker(['port', name, `${port}/tcp`]).split(':').at(-1));
      console.log(`Started private ${kind} permissions service on loopback ${ports[kind]}`);
    }
    await Promise.all(definitions.map(async ([kind]) => {
      const deadline = Date.now() + 180000;
      while (Date.now() < deadline) {
        try { versions[kind] = await probe(kind); console.log(`Ready ${kind}: ${versions[kind]}`); return; }
        catch { await new Promise((resolve) => setTimeout(resolve, 1000)); }
      }
      throw new Error('Disposable permissions service readiness timed out');
    }));
    const env = { ...process.env, AUDIT_INTEGRATION: '1', AUDIT_PERMISSIONS: '1',
      AUDIT_INTEGRATION_DATABASES: 'mysql,mariadb,mssql,mongodb,postgres', AUDIT_TEST_DB_PASSWORD: password,
      AUDIT_MYSQL_PORT: String(ports.mysql), AUDIT_MARIADB_PORT: String(ports.mariadb), AUDIT_MSSQL_PORT: String(ports.mssql),
      AUDIT_MONGODB_PERMISSIONS_PORT: String(ports.mongodb), AUDIT_POSTGRES_PORT: String(ports.postgres) };
    console.log(`Permissions versions: ${JSON.stringify(versions)}; Node ${process.version}`);
    await execute('test/integration/permissions.test.js', env);
    // Relevant capture callback-lifetime regression, independently of worker recovery.
    await execute('test/integration/outbox.test.js', env);
    await execute('test/integration/outbox-policy.test.js', env);
  } finally {
    for (const name of created.reverse()) {
      docker(['rm', '--force', '--volumes', name]);
      console.log(`Removed ${name}`);
    }
  }
})().catch(() => { console.error('Permissions qualification failed; see bounded test output above'); process.exitCode = 1; });
