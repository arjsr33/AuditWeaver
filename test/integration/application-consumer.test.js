'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { randomBytes, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { copyFileSync, mkdtempSync, realpathSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { basename, dirname, join, resolve } = require('node:path');
const { createRequire } = require('node:module');
const { execFileSync } = require('node:child_process');

const enabled = process.env.AUDIT_INTEGRATION === '1' &&
  (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));

test('an independently installed Express app commits document changes and exposes only authorized audit history', {
  skip: !enabled, timeout: 600000
}, async () => {
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD, 'use the disposable PostgreSQL test database');
  const appDirectory = mkdtempSync(join(tmpdir(), 'auditweaver-consumer-'));
  const cwd = appDirectory;
  const appRequire = createRequire(join(cwd, 'package.json'));
  const runNpm = (args, directory = cwd) => execFileSync('npm', args, {cwd:directory, encoding:'utf8',
    stdio:['ignore','pipe','pipe'], timeout:240000});
  let admin, pool, service, worker, server, created = false;
  const name = 'aw_app_' + randomUUID().replaceAll('-', '');
  try {
    let archive = process.env.AUDIT_TEST_PACKAGE_ARCHIVE;
    if (!archive) {
      archive = join(cwd, require('../../scripts/pack').packPackage(cwd).filename);
    }
    writeFileSync(join(cwd, 'package.json'), '{"name":"document-consumer","version":"1.0.0","private":true}\n');
    runNpm(['install','--ignore-scripts','--no-audit','--no-fund','--prefer-offline',resolve(archive),'express@5.3.0','pg@8.23.1']);
    const installed = dirname(dirname(appRequire.resolve('auditweaver')));
    assert.equal(realpathSync(installed), realpathSync(join(cwd, 'node_modules/auditweaver')));
    assert.equal(basename(appRequire.resolve('express')), 'index.js');
    copyFileSync(join(installed, 'examples/express-postgres.js'), join(cwd, 'documents.js'));
    const { createDocumentApp } = appRequire('./documents.js');
    const api = appRequire('auditweaver');
    const { Pool } = appRequire('pg');
    const connection = { host:'127.0.0.1', port:Number(process.env.AUDIT_POSTGRES_PORT || 15432),
      database:'auditweaver_test', user:'postgres', password:process.env.AUDIT_TEST_DB_PASSWORD,
      connectionTimeoutMillis:5000, statement_timeout:10000 };
    admin = new Pool(connection);
    await admin.query('CREATE DATABASE "' + name + '"');
    created = true;
    pool = new Pool({...connection, database:name});
    const demo = appRequire(join(installed, "examples/approval-rollback.js"));
    assert.deepEqual(await demo.runDemo(pool), {rollback:{status:"pending",intents:0,events:0},
      commit:{status:"approved",intents:1,verified:1}});
    await pool.query(api.buildPostgresSchema());
    await pool.query(api.buildPostgresOutboxSchema());
    await pool.query(api.buildPostgresOutboxWorkerSchema());
    await pool.query("CREATE TABLE app_documents (tenant_id uuid, id uuid, status text NOT NULL, PRIMARY KEY (tenant_id, id))");
    const sessions = new Map();
    function session(tenantId, canApprove, canReview) {
      const token = randomBytes(32).toString('hex');
      sessions.set(token, {tenantId, actorId:randomUUID(), canApprove, canReview});
      return token;
    }
    const tenantA = randomUUID(), tenantB = randomUUID(), id = randomUUID(), missing = randomUUID();
    const editor = session(tenantA, true, false), reviewer = session(tenantA, false, true), other = session(tenantB, true, true);
    await pool.query("INSERT INTO app_documents VALUES ($1,$2,'pending')",[tenantA,id]);
    const key = randomBytes(32);
    const errors = [];
    service = createDocumentApp({pool, integrityKey:key, keyId:'example-key',
      resolveSession: req => sessions.get(req.get('authorization')?.slice(7)),
      onAuditFailure: notice => { errors.push(notice); }});
    worker = api.createPostgresOutboxWorker({pool, streamId:randomUUID(), integrityKey:key, keyId:'example-key',
      serviceName:'documents-api', retentionDays:7, retentionPolicyVersion:'demo-v1'});
    server = service.app.listen(0,'127.0.0.1');
    await once(server, 'listening');
    const base = 'http://127.0.0.1:' + server.address().port;
    const request = (path, token, method = 'GET') => fetch(base+path, {method,
      headers:token ? {authorization:'Bearer '+token} : {}});
    const approve = '/documents/'+id+'/approve';
    assert.equal((await request(approve, undefined, 'POST')).status,401);
    assert.equal((await request(approve, reviewer, 'POST')).status,403);
    const accepted = await request(approve, editor, 'POST');
    assert.equal(accepted.status,200);
    const { transactionId } = await accepted.json();
    assert.equal((await request(approve, other, 'POST')).status,409);
    assert.equal((await request('/documents/'+missing+'/approve', editor, 'POST')).status,409);
    assert.equal((await request(approve, editor, 'POST')).status,409);
    assert.equal((await pool.query('SELECT status FROM app_documents WHERE id=$1',[id])).rows[0].status,'approved');
    assert.equal((await pool.query('SELECT count(*)::int AS n FROM audit_outbox')).rows[0].n,1);
    assert.deepEqual(await (await request('/audit/changes',reviewer)).json(),[]);
    const delivery = await worker.runOnce();
    assert.equal(delivery.succeeded,1);
    assert.equal((await worker.runOnce()).succeeded,0);
    assert.equal((await request('/audit/changes',editor)).status,403);
    const history = await (await request('/audit/changes',reviewer)).json();
    assert.equal(history.length,1);
    assert.equal(history[0].transactionId,transactionId);
    assert.equal(history[0].documentId,id);
    assert.deepEqual(await (await request('/audit/changes?tenantId='+tenantA,other)).json(),[]);
    // A compromised selection index or modified envelope must not become a verified customer-facing change.
    const [entry] = (await pool.query('SELECT event_id, event_json FROM audit_events WHERE event_type = $1',
      ['audit.outbox.update'])).rows;
    const altered = JSON.parse(entry.event_json);
    altered.resource.id = missing;
    await pool.query('UPDATE audit_events SET event_json = $1 WHERE event_id = $2', [JSON.stringify(altered), entry.event_id]);
    const unverified = await request('/audit/changes', reviewer);
    assert.equal(unverified.status, 503);
    assert.deepEqual(await unverified.json(), {code:'HISTORY_UNVERIFIED'});
    await pool.query('UPDATE audit_events SET event_json = $1 WHERE event_id = $2', [entry.event_json, entry.event_id]);
    // Make capture unavailable in the disposable database: the new business change must not commit.
    await pool.query("INSERT INTO app_documents VALUES ($1,$2,'pending')",[tenantA,missing]);
    await pool.query('ALTER TABLE audit_outbox RENAME TO temporarily_unavailable');
    assert.equal((await request('/documents/'+missing+'/approve',editor,'POST')).status,503);
    assert.equal((await pool.query('SELECT status FROM app_documents WHERE id=$1',[missing])).rows[0].status,'pending');
    await new Promise(resolve => server.close(resolve));
    server = undefined;
    await service.close();
    service = undefined;
    assert.deepEqual(errors,[]);
    const stored = (await pool.query('SELECT event_json FROM audit_events')).rows.map(r=>JSON.parse(r.event_json));
    assert(stored.every(event=>api.verifyEvent(event,key)));
    const business = stored.filter(event=>event.eventType==='audit.outbox.update');
    assert.equal(business.length,1);
    assert.equal(business[0].tenantId,tenantA);
    assert.equal(business[0].actor.id,sessions.get(editor).actorId);
    const completion = stored.find(event=>event.request?.route==='/documents/:id/approve' &&
      event.outcome.httpStatus===200 && event.correlationId===business[0].correlationId);
    await pool.query("ALTER TABLE temporarily_unavailable RENAME TO audit_outbox");
    const {createApprovalJob} = appRequire(join(installed, 'examples/approval-job.js'));
    const jobId = randomUUID();
    await pool.query("INSERT INTO app_documents VALUES ($1,$2,'pending')",[tenantA,jobId]);
    const command = {tenantId:tenantA,actor:{type:'user',id:randomUUID()},correlationId:randomUUID(),
      transactionId:randomUUID(),intent:{deliveryId:randomUUID(),resourceId:jobId,kind:'update',result:'success',
        occurredAt:new Date().toISOString()}};
    const jobs = createApprovalJob({outbox:api.createPostgresOutbox({pool}),loadAuthorizedCommand:async () => command});
    assert.equal((await jobs.run(jobId)).status,'committed');
    assert.equal((await jobs.run(jobId)).status,'already_committed');
    assert.equal(await jobs.stop(),true);
    assert.equal((await worker.runOnce()).succeeded,1);
    assert.ok(completion, 'HTTP and business evidence must share the authenticated request correlation');
    assert.equal(completion.actor.id,business[0].actor.id);
    const raw = JSON.stringify(stored);
    for (const token of sessions.keys()) assert(!raw.includes(token));
    assert(stored.some(event => event.outcome.httpStatus === 503));
  } finally {
    try {
      if (server) await new Promise(resolve => server.close(resolve));
      if (service) await service.close();
      if (worker) await worker.close();
    } finally {
      try {
        if (pool) await pool.end();
        if (created) await admin.query('DROP DATABASE "' + name + '"');
      } finally {
        if (admin) await admin.end();
        rmSync(cwd,{recursive:true,force:true});
      }
    }
  }
});
