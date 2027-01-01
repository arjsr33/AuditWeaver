import assert from 'node:assert/strict';
import {serve} from '@hono/node-server';
import {Hono} from 'hono';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFile, writeFile} from 'node:fs/promises';
import {createServer} from 'node:net';
import {setTimeout as wait} from 'node:timers/promises';
import {observer} from './observer.mjs';

const file = process.env.AUDIT_FIXTURE_FILE;
async function check(name, port) {
  await writeFile(file, '');
  const url = 'http://127.0.0.1:' + port + '/audit?key=private-marker';
  const call = (tenant, redirect) => fetch(url, {redirect:'manual', signal:AbortSignal.timeout(15000),
    headers:{authorization:'fixture-' + tenant, 'x-tenant':'untrusted', ...(redirect ? {'x-redirect':'1'} : {})}});
  const [a,b] = await Promise.all([call('alpha'), call('beta')]);
  assert.deepEqual(await Promise.all([a.text(),b.text()]), ['streamed','streamed']);
  assert.equal((await call('missing')).status, 401);
  assert.equal((await call('alpha', true)).status, 307);
  const text = await readFile(file,'utf8');
  assert.doesNotMatch(text,/fixture-|untrusted|private-marker/);
  const rows = text.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(rows.length, 4);
  assert.deepEqual(rows.slice(0,2).map(r => r.identity.tenantId).sort(), ['alpha','beta']);
  for (const {identity,event} of rows.filter(r => r.event)) {
    assert.equal(identity.actor.id, 'u-' + identity.tenantId);
    assert.equal(event.request.route,'/audit');
  }
  assert.equal(rows[2].code,'AUDIT_HOOK_IDENTITY_MISSING');
  assert.equal(rows[3].event.outcome.httpStatus,307);
  console.log(name, process.version, 'parallel tenants, missing identity, streaming and redirect passed');
}

const app = new Hono();
app.get('/audit', async c => {
  try { return await observer.handle(c.req.raw); }
  finally { await observer.flush(); }
});
const server = serve({fetch:app.fetch, port:0, hostname:'127.0.0.1'});
await once(server,'listening');
try { await check('Hono',server.address().port); }
finally { server.close(); server.closeAllConnections(); }

const probe = createServer().listen(0,'127.0.0.1');
await once(probe,'listening');
const {port} = probe.address();
await new Promise(resolve => probe.close(resolve));
const next = spawn(process.execPath,['node_modules/next/dist/bin/next','start','-H','127.0.0.1','-p',String(port)],
  {stdio:'inherit'});
const exit = once(next,'exit');
try {
  for (let i=0; i<120; i++) {
    assert.equal(next.exitCode,null);
    try { await fetch('http://127.0.0.1:' + port + '/probe',{signal:AbortSignal.timeout(2000)}); break; }
    catch { await wait(250); }
  }
  await check('Next.js',port);
} finally {
  next.kill('SIGTERM');
  const timer = setTimeout(() => next.kill('SIGKILL'),5000);
  await exit;
  clearTimeout(timer);
}

// Both loggers belong to this private host fixture.
const {createRequire} = await import('node:module');
const {PassThrough} = await import('node:stream');
const {dirname,join} = await import('node:path');
const require = createRequire(import.meta.url);
const {pinoReporter,winstonReporter} = require(join(dirname(require.resolve('auditweaver/package.json')),'examples/diagnostics.js'));
const winston = require('winston');
for (const kind of ['pino','winston']) {
  const stream = new PassThrough();
  let output = '';
  stream.on('data',data => {output += data;});
  const logger = kind === 'pino' ? require('pino')({},stream) :
    winston.createLogger({transports:[new winston.transports.Stream({stream})]});
  const report = (kind === 'pino' ? pinoReporter : winstonReporter)(logger,'approved');
  await report({code:'hook_capacity_exceeded',droppedCount:7,details:'private-marker'});
  assert.match(output,/hook_capacity_exceeded/);
  assert.doesNotMatch(output,/private-marker/);
  const prior = output;
  if (kind === 'pino') logger.level = 'silent';
  else logger.silent = true;
  await report({});
  assert.equal(output,prior);
  if (kind === 'winston') logger.close();
  stream.end();
  console.log(kind,'diagnostic projection and disabled sink passed');
}
