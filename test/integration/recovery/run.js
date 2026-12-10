'use strict';

// Disposable test infrastructure only. No library module invokes Docker or this script.
const { execFileSync, spawn } = require('node:child_process');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { Client } = require('pg');

const suffix = randomBytes(5).toString('hex');
const container = `auditweaver-worker-recovery-${suffix}`;
const data = mkdtempSync(path.join(tmpdir(), 'auditweaver-worker-recovery-'));
const password = `Aw_${randomBytes(24).toString('hex')}!`;
const image = 'postgres:17-alpine';
const root = path.resolve(__dirname, '../../..');
const docker = (args, env = process.env) => execFileSync('docker', args, { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

async function execute(file, env) {
  const status = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--test', file], { cwd: root, env, stdio: ['ignore', 'inherit', 'inherit'] });
    child.once('error', reject); child.once('exit', resolve);
  });
  if (status !== 0) throw new Error('Recovery qualification command failed');
}

(async () => {
  let started = false;
  try {
    docker(['run', '--detach', '--name', container, '--label', 'auditweaver.recovery=true', '-p', '127.0.0.1::5432',
      '--mount', `type=bind,source=${data},target=/var/lib/postgresql/data`, '--env', 'POSTGRES_PASSWORD', '--env', 'POSTGRES_DB', image],
    { ...process.env, POSTGRES_PASSWORD: password, POSTGRES_DB: 'auditweaver_test' });
    started = true;
    const port = Number(docker(['port', container, '5432/tcp']).split(':').at(-1));
    let ready = false;
    let version;
    for (let attempt = 0; attempt < 60; attempt++) {
      const client = new Client({ host: '127.0.0.1', port, user: 'postgres', password, database: 'auditweaver_test', connectionTimeoutMillis: 2000 });
      try { await client.connect(); version = (await client.query('SHOW server_version')).rows[0].server_version; ready = true; break; }
      catch { await new Promise((resolve) => setTimeout(resolve, 500)); }
      finally { await client.end(); }
    }
    if (!ready) throw new Error('Disposable recovery PostgreSQL did not become ready');
    console.log(`Recovery PostgreSQL ${version}; loopback ${port}; Node ${process.version}`);
    const env = { ...process.env, AUDIT_INTEGRATION: '1', AUDIT_INTEGRATION_DATABASES: 'postgres',
      AUDIT_RECOVERY_CONTAINER: container, AUDIT_POSTGRES_PORT: String(port), AUDIT_TEST_DB_PASSWORD: password };
    await execute('test/integration/outbox.test.js', env);
    await execute('test/integration/outbox-policy.test.js', env);
    await execute('test/integration/worker.test.js', env);
    await execute('test/integration/lifecycle.test.js', env);
    await execute('test/integration/recovery/worker-recovery.test.js', env);
  } finally {
    if (started) docker(['rm', '--force', '--volumes', container]);
    // The test's private bind directory was chowned by the official entrypoint.
    // Restore only that fresh directory's ownership before removing it on the host.
    docker(['run', '--rm', '--user', 'root', '--mount', `type=bind,source=${data},target=/recovery-data`, '--entrypoint', 'chown', image,
      '-R', `${process.getuid()}:${process.getgid()}`, '/recovery-data']);
    rmSync(data, { recursive: true });
    console.log('Removed disposable recovery container and private data directory');
  }
})().catch(() => { console.error('Recovery qualification failed; see bounded test output above'); process.exitCode = 1; });
