'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createAuditLogger } = require('../src/logger');
const { MemoryAuditTransport } = require('../src/transports');
const { verifyEvent, verifyChain } = require('../src/integrity');

const key = 'synthetic-independent-review-key-at-least-32-bytes';
const makeLogger = (options = {}) => createAuditLogger({
  integrityKey: key, transport: new MemoryAuditTransport(), ...options
});

test('verification rejects added prototype-related properties instead of silently sanitizing tampering', async () => {
  const logger = makeLogger();
  const event = await logger.log({ eventType: 'test.review', metadata: { safe: true } });
  assert.equal(verifyEvent(event, key), true);
  for (const property of ['__proto__', 'constructor', 'prototype']) {
    for (const nested of [false, true]) {
      const modified = structuredClone(event);
      Object.defineProperty(nested ? modified.metadata : modified, property, {
        value: { injected: 'unsigned-content' }, enumerable: true
      });
      assert.equal(verifyEvent(modified, key), false, `${property}, nested=${nested}`);
      assert.equal(verifyChain([modified], key).valid, false);
    }
  }
});

test('single-stream queries paginate in chain order even when the wall clock moves backwards', async () => {
  let index = 0;
  const logger = makeLogger({ now: () => new Date(Date.UTC(2026, 9, 29) - index++ * 1000) });
  await Promise.all(Array.from({ length: 6 }, () => logger.log({ eventType: 'test.review' })));
  const first = await logger.query({ streamId: logger.streamId, limit: 3 });
  const second = await logger.query({ streamId: logger.streamId, limit: 3, offset: 3 });
  const events = [...first, ...second];
  assert.deepEqual(events.map((event) => event.integrity.sequence), [1, 2, 3, 4, 5, 6]);
  assert.equal(verifyChain(events, key, { expectedCheckpoint: logger.getCheckpoint() }).valid, true);
});

test('redaction bounds and custom hash keys preserve validated outcome semantics', async () => {
  const logger = makeLogger({ redaction: { maxObjectKeys: 1, maxStringLength: 1, hashKeys: ['result'] } });
  const event = await logger.log({
    eventType: 'test.review', outcome: { reasonCode: 'accepted', result: 'failure', httpStatus: 400, durationMs: 0 }
  });
  assert.equal(event.outcome.result, 'failure');
  assert.equal(event.outcome.httpStatus, 400);
  assert.equal(event.outcome.durationMs, 0);
  assert.equal(verifyEvent(event, key), true);
});

test('privacy-request enum and date fields survive aggressive redaction so metrics remain usable', async () => {
  const logger = makeLogger({ redaction: {
    maxObjectKeys: 1, maxStringLength: 1,
    hashKeys: ['type', 'phase', 'decision', 'requestedAt', 'respondedAt']
  } });
  const received = await logger.logDataSubjectRequest({
    eventType: 'privacy.request.received',
    consumerRequest: {
      type: 'delete', phase: 'received', correlationId: 'request-one',
      requestedAt: '2026-10-01T00:00:00.000Z'
    }
  });
  const responded = await logger.logDataSubjectRequest({
    eventType: 'privacy.request.responded',
    consumerRequest: {
      type: 'delete', phase: 'responded', decision: 'fulfilled', correlationId: 'request-one',
      respondedAt: '2026-10-03T00:00:00.000Z'
    }
  });
  assert.equal(received.consumerRequest.type, 'delete');
  assert.equal(received.consumerRequest.phase, 'received');
  assert.equal(received.consumerRequest.requestedAt, '2026-10-01T00:00:00.000Z');
  assert.equal(responded.consumerRequest.phase, 'responded');
  assert.equal(responded.consumerRequest.decision, 'fulfilled');
  assert.equal(responded.consumerRequest.respondedAt, '2026-10-03T00:00:00.000Z');
  const metrics = await logger.getConsumerRequestMetrics();
  assert.equal(metrics.delete.received, 1);
  assert.equal(metrics.delete.compliedInWholeOrPart, 1);
  assert.equal(metrics.delete.meanResponseDays, 2);
});

test('classified helpers reject accessors without evaluating them', async () => {
  const logger = makeLogger();
  for (const method of [
    'logSecurityEvent', 'logAdminAction', 'logDataAccess',
    'logConsentEvent', 'logDataSubjectRequest', 'logBreachEvent'
  ]) {
    let evaluated = false;
    const event = { eventType: 'test.review' };
    Object.defineProperty(event, 'metadata', {
      enumerable: true, get() { evaluated = true; return { private: 'not-evaluated' }; }
    });
    await assert.rejects(logger[method](event), /getters|setters/);
    assert.equal(evaluated, false, method);
  }
  assert.equal(logger.transport.records.length, 0);
});

test('signed verification rejects hidden properties and custom array prototypes', async () => {
  const {randomBytes} = require('node:crypto');
  const {createAuditLogger,MemoryAuditTransport} = require('../src');
  const key = randomBytes(32);
  const logger = createAuditLogger({integrityKey:key,transport:new MemoryAuditTransport()});
  const original = await logger.log({eventType:'verify.shape',data:{items:[1]}});
  for (const property of ['constructor','hidden']) {
    const modified = structuredClone(original);
    Object.defineProperty(modified.data,property,{value:'tamper'});
    assert.equal(verifyEvent(modified,key),false);
  }
  const modified = structuredClone(original);
  Object.setPrototypeOf(modified.data.items,Object.create(Array.prototype));
  assert.equal(verifyEvent(modified,key),false);
});

test('AuditLogger validates redaction, retentionPolicies, policyRegistry and maxEventBytes ceiling eagerly at construction', () => {
  assert.throws(() => makeLogger({ redaction: { maxDepth: -1 } }), TypeError);
  assert.throws(() => makeLogger({ redaction: { hashPrefix: 'bad prefix!' } }), TypeError);
  assert.throws(() => makeLogger({ retentionPolicies: { broken: { days: -5 } } }), TypeError);
  assert.throws(() => makeLogger({ retentionPolicies: { broken: { days: 5, extra: true } } }), TypeError);
  assert.throws(() => makeLogger({ retentionPolicies: { general: undefined } }), TypeError);
  assert.throws(() => makeLogger({ retentionPolicies: { overflow: { years: 10000 } } }), RangeError);
  assert.throws(() => makeLogger({ policyRegistry: {} }), TypeError);
  assert.throws(() => makeLogger({ maxEventBytes: 16 * 1024 * 1024 + 1 }), RangeError);
});

test('maxEventBytes above 256 KiB works consistently with policyRegistry', async () => {
  const { createPolicyRegistry } = require('../src');
  const registry = createPolicyRegistry();
  registry.register({ id: 'large', version: '1', rules: [{ id: 'keep', priority: 1, match: {}, capture: 'include',
    fields: [{ path: 'metadata.tag', action: 'allow' }] }] });
  registry.activate('large', '1');
  const logger = makeLogger({ policyRegistry: registry, maxEventBytes: 512 * 1024, redaction: { maxStringLength: 400000 } });
  const stored = await logger.log({ eventType: 'large.event', metadata: { tag: 'ok', dropped: 'x'.repeat(300000) } });
  assert.deepEqual(stored.metadata, { tag: 'ok' });
  assert.equal(verifyEvent(stored, key), true);
  await logger.close();
});

test('default secret redaction covers common web, auth and database credential keys before recursion', async () => {
  const logger = makeLogger();
  const names = ['jwt', 'bearerToken', 'dbPassword', 'secretKey', 'xApiKey', 'xAuthToken', 'authToken',
    'databaseUrl', 'csrfToken', 'xsrfToken', 'passphrase', 'encryptionKey', 'masterKey', 'webhookSecret',
    'sessionId', 'sessionSecret', 'totp', 'mfaCode', 'recoveryCode'];
  const metadata = Object.fromEntries(names.map((name) => [name, { nested: `synthetic-${name}-value` }]));
  const stored = await logger.log({ eventType: 'secrets.default', metadata });
  for (const name of names) {
    assert.equal(stored.metadata[name], '[REDACTED]', name);
    assert.equal(JSON.stringify(stored).includes(`synthetic-${name}-value`), false, name);
  }
  await logger.close();
});

test('Express validates route-local section types, isolates expired request ALS scopes and preserves correlationId on failure', async () => {
  const http = require('node:http');
  const express = require('express');
  const EventEmitter = require('node:events');
  const { createAuditContext, createExpressAuditMiddleware } = require('../src');

  assert.throws(() => createExpressAuditMiddleware(makeLogger(), { metadata: 'not-an-object' }), TypeError);
  for (const invalidMeta of [new Date(), new Map(), new Proxy({}, {}), Object.defineProperty({}, 'a', { enumerable: true, get() { return 1; } })]) {
    assert.throws(() => createExpressAuditMiddleware(makeLogger(), { metadata: invalidMeta }), TypeError);
  }

  // Hostile req.id objects must not break onFailure reporting.
  const hostileFailures = [];
  const hostileMw = createExpressAuditMiddleware({ log: async () => { throw new Error('write failed'); } }, {
    onFailure: (info) => { hostileFailures.push(info); }
  });
  const hostileRes = new EventEmitter();
  hostileRes.statusCode = 200; hostileRes.writableFinished = true; hostileRes.locals = {};
  hostileMw({ method: 'GET', id: { toString() { throw new Error('hostile-id'); } }, route: { path: '/x' }, headers: {} }, hostileRes, () => {});
  hostileRes.emit('finish');
  await hostileMw.flush();
  assert.equal(hostileFailures.length, 1);
  assert.equal(hostileFailures[0].correlationId, 'express-hook');

  // Express middleware constructed inside a short-lived context.run() must still work after that scope expires.
  const nestedStore = new MemoryAuditTransport();
  const nestedLogger = createAuditLogger({ integrityKey: key, transport: nestedStore });
  const nestedCtx = createAuditContext();
  const nestedFailures = [];
  let nestedMw;
  nestedCtx.run({ tenantId: 'boot', actor: { type: 'system', id: 'boot' }, correlationId: 'boot' }, () => {
    nestedMw = createExpressAuditMiddleware(nestedLogger, {
      trustedContext: { context: nestedCtx, identity: () => ({ tenantId: 't-boot', actor: { type: 'user', id: 'u-boot' }, correlationId: 'c-boot' }) },
      onError: (e) => { nestedFailures.push(e.message); }
    });
  });
  const nestedRes = new EventEmitter();
  nestedRes.statusCode = 200; nestedRes.writableFinished = true; nestedRes.locals = {};
  nestedMw({ method: 'GET', route: { path: '/boot' }, headers: {} }, nestedRes, () => {});
  nestedRes.emit('finish');
  await nestedMw.flush();
  assert.deepEqual(nestedFailures, []);
  assert.equal(nestedStore.records.length, 1);
  assert.equal(nestedStore.records[0].tenantId, 't-boot');
  await nestedLogger.close();

  const store = new MemoryAuditTransport();
  const logger = createAuditLogger({ integrityKey: key, transport: store });
  const failures = [];
  const mw = createExpressAuditMiddleware(logger, { onFailure: (info) => { failures.push(info); } });
  for (const audit of ['not-an-object', { metadata: 'oops' }, { metadata: ['a'] }, { outcome: 'bad' }, { compliance: 'bad' }, { retention: 'bad' }]) {
    const res = new EventEmitter();
    res.statusCode = 200; res.writableFinished = true; res.locals = { audit };
    mw({ method: 'GET', id: 'req-trace-1', route: { path: '/items' }, headers: {} }, res, () => {});
    res.emit('finish');
  }
  await mw.flush();
  assert.equal(store.records.length, 0);
  assert.equal(failures.length, 6);
  assert(failures.every((info) => info.code === 'observation_failed' && info.correlationId === 'req-trace-1'));
  await logger.close();

  // Real Express server where an outer middleware wraps sync next() in context.run().
  const appStore = new MemoryAuditTransport();
  const appLogger = createAuditLogger({ integrityKey: key, transport: appStore });
  const ctx = createAuditContext();
  const appFailures = [];
  const app = express();
  app.use((req, res, next) => {
    res.locals.identity = { tenantId: 't1', actor: { type: 'user', id: 'u1' }, correlationId: 'corr-real-1' };
    ctx.run(res.locals.identity, () => next());
  });
  const appMw = createExpressAuditMiddleware(appLogger, {
    trustedContext: { context: ctx, identity: (_req, res) => res.locals.identity },
    onFailure: (info) => { appFailures.push(info); }
  });
  app.use(appMw);
  app.get('/ping', async (_req, res) => {
    await new Promise((resolve) => setTimeout(resolve, 10));
    res.json({ ok: true });
  });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const resp = await fetch(`http://127.0.0.1:${server.address().port}/ping`);
    assert.equal(resp.status, 200);
    await resp.json();
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await appMw.flush();
    await appLogger.close();
  }
  assert.deepEqual(appFailures, []);
  assert.equal(appStore.records.length, 1);
  assert.equal(appStore.records[0].tenantId, 't1');
  assert.equal(appStore.records[0].correlationId, 'corr-real-1');
});

test('verifyExport rejects extra unapproved manifest or checkpoint fields', async () => {
  const { createAuditContext, verifyExport } = require('../src');
  const logger = makeLogger();
  const ctx = createAuditContext();
  const bound = ctx.bind(logger);
  const exporter = ctx.bindExporter(logger, { keys: key, authorize: () => true });
  let exported;
  await ctx.run({ tenantId: 'tenant-1', actor: { type: 'user', id: 'u1' }, correlationId: 'c1' }, async () => {
    await bound.log({ eventType: 'export.checked' });
    exported = await exporter({ expectedCheckpoint: logger.getCheckpoint(), format: 'json' });
  });
  const opts = { keys: key, expectedCheckpoint: logger.getCheckpoint(), tenantId: 'tenant-1' };
  assert.equal(verifyExport(exported.content, exported.manifest, opts).valid, true);
  assert.equal(verifyExport(exported.content, { ...exported.manifest, extraClaim: 'forged' }, opts).valid, false);
  assert.equal(verifyExport(exported.content, { ...exported.manifest, checkpoint: { ...exported.manifest.checkpoint, extra: 1 } }, opts).valid, false);
  await logger.close();
});

test('PostgreSQL policy history applies configured transaction-local statement and lock timeouts', async () => {
  const { randomUUID } = require('node:crypto');
  const { createPostgresPolicyHistory } = require('../src');
  const calls = [];
  const pool = { async connect() {
    return { async query(sql, values) {
      calls.push({ sql, values });
      return { rows: [], rowCount: 1 };
    }, release() {} };
  } };
  assert.throws(() => createPostgresPolicyHistory({ pool, authorize: () => 'admin', statementTimeoutMs: 0 }), TypeError);
  assert.throws(() => createPostgresPolicyHistory({ pool, authorize: () => 'admin', lockTimeoutMs: -1 }), TypeError);
  const history = createPostgresPolicyHistory({ pool, authorize: () => 'admin', statementTimeoutMs: 5000, lockTimeoutMs: 2000 });
  await history.load('cred');
  assert.equal(calls[0].sql, 'BEGIN ISOLATION LEVEL READ COMMITTED');
  assert.match(calls[1].sql, /set_config\('statement_timeout', \$1, TRUE\), set_config\('lock_timeout', \$2, TRUE\)/u);
  assert.deepEqual(calls[1].values, ['5000ms', '2000ms']);
  assert.equal(calls.at(-1).sql, 'COMMIT');
  calls.length = 0;
  await history.activate({ revisionId: randomUUID(), expectedRevision: 0, reasonCode: 'deploy', policy: { id: 'p', version: '1', rules: [] } }, 'cred');
  assert.equal(calls[0].sql, 'BEGIN ISOLATION LEVEL READ COMMITTED');
  assert.match(calls[1].sql, /set_config\('statement_timeout', \$1, TRUE\), set_config\('lock_timeout', \$2, TRUE\)/u);
  assert.deepEqual(calls[1].values, ['5000ms', '2000ms']);
});
