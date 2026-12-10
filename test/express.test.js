'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const { createExpressAuditMiddleware } = require('../src/express');

function response() {
  const res = new EventEmitter();
  res.statusCode = 200;
  res.locals = {};
  return res;
}
function request() {
  return {
    method: 'GET', originalUrl: '/users/private@example.test?token=secret',
    url: '/users/private@example.test?token=secret',
    headers: { 'x-forwarded-for': 'spoofed', 'x-request-id': 'untrusted', 'user-agent': 'Synthetic Browser' },
    params: { id: 'private@example.test' }, body: { password: 'secret' },
    socket: { remoteAddress: '203.0.113.77' }
  };
}

test('middleware records one minimal completion and does not derive fields from raw URLs or proxy headers', async () => {
  const events = [];
  const middleware = createExpressAuditMiddleware({ log: async (event) => { events.push(event); } });
  const req = request();
  const res = response();
  let nextCalled = false;
  middleware(req, res, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  res.emit('finish');
  res.emit('close');
  await middleware.flush();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, 'http.request.completed');
  assert.equal(events[0].request.route, '[unmatched]');
  assert.equal(events[0].request.requestId, null);
  assert.equal(events[0].request.ip, '203.0.113.77');
  assert.equal(events[0].resource.id, '[unmatched]');
  assert.equal(events[0].outcome.result, 'success');
  for (const value of ['private@example.test', 'spoofed', 'untrusted', 'secret']) assert.equal(JSON.stringify(events).includes(value), false);
  assert.equal(res.listenerCount('finish'), 0);
  assert.equal(res.listenerCount('close'), 0);
});

test('aborted response has one explicit failure and no misleading HTTP status', async () => {
  const events = [];
  const middleware = createExpressAuditMiddleware({ log: async (event) => { events.push(event); } });
  const res = response();
  res.locals.audit = { outcome: { result: 'success' } };
  middleware(request(), res, () => {});
  res.emit('close');
  res.emit('finish');
  await middleware.flush();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, 'http.request.aborted');
  assert.equal(events[0].outcome.result, 'error');
  assert.equal(events[0].outcome.reasonCode, 'connection_closed');
  assert.equal(events[0].outcome.httpStatus, undefined);
});

test('route context, tenant and trusted request identifiers propagate', async () => {
  const events = [];
  const middleware = createExpressAuditMiddleware({ log: async (event) => { events.push(event); } });
  const req = { ...request(), route: { path: '/users/:id' }, id: 'trusted-request-1', ip: '203.0.113.1', user: { id: 7 } };
  const res = response();
  res.locals.audit = {
    eventType: 'user.updated', action: 'update_user', tenantId: 'tenant-1',
    classification: 'admin_change', subject: { id: 'user-42' },
    resource: { type: 'user', id: 'user-42' }, outcome: { reasonCode: 'accepted' },
    compliance: null, retention: null
  };
  middleware(req, res, () => {});
  res.emit('finish');
  await middleware.flush();
  assert.equal(events[0].request.route, '/users/:id');
  assert.equal(events[0].request.requestId, 'trusted-request-1');
  assert.equal(events[0].request.ip, '203.0.113.1');
  assert.equal(events[0].actor.id, '7');
  assert.equal(events[0].tenantId, 'tenant-1');
  assert.equal(events[0].eventType, 'user.updated');
  assert.equal(events[0].outcome.reasonCode, 'accepted');
  assert.deepEqual(events[0].compliance, {});
  assert.deepEqual(events[0].retention, {});
});

test('asynchronous filters, failing hooks and failing writes reach the error callback', async () => {
  for (const failure of ['filter', 'write']) {
    const errors = [];
    const middleware = createExpressAuditMiddleware({ log: async () => { throw new Error('synthetic write error'); } }, {
      shouldLog: async () => { if (failure === 'filter') throw new Error('synthetic filter error'); return true; },
      onError: async (error) => { errors.push(error.message); }
    });
    const res = response();
    middleware(request(), res, () => {});
    res.emit('finish');
    await middleware.flush();
    assert.deepEqual(errors, [`synthetic ${failure} error`]);
  }
  let writes = 0;
  const skipped = createExpressAuditMiddleware({ log: async () => { writes += 1; } }, { shouldLog: async () => false });
  const res = response();
  skipped(request(), res, () => {});
  res.emit('finish');
  await skipped.flush();
  assert.equal(writes, 0);
});

test('missing or failing error handlers emit generic observable warnings without sensitive error text', async () => {
  const warnings = [];
  const original = process.emitWarning;
  process.emitWarning = (message, options) => { warnings.push({ message, ...options }); };
  try {
    for (const onError of [undefined, async () => { throw new Error('private handler payload'); }]) {
      const middleware = createExpressAuditMiddleware({ log: async () => { throw new Error('private database payload'); } }, { onError });
      const res = response();
      middleware(request(), res, () => {});
      res.emit('finish');
      await middleware.flush();
    }
  } finally {
    process.emitWarning = original;
  }
  assert.deepEqual(warnings.map(({ code }) => code), ['AUDIT_WRITE_FAILED', 'AUDIT_ERROR_HANDLER_FAILED']);
  assert.equal(JSON.stringify(warnings).includes('private'), false);
});

test('flush waits for asynchronous completion writes', async () => {
  let finishWrite;
  const middleware = createExpressAuditMiddleware({ log: () => new Promise((resolve) => { finishWrite = resolve; }) });
  const res = response();
  middleware(request(), res, () => {});
  res.emit('finish');
  let flushed = false;
  const flushing = middleware.flush().then(() => { flushed = true; });
  await Promise.resolve();
  assert.equal(flushed, false);
  finishWrite();
  await flushing;
  assert.equal(flushed, true);
});

test('Express validates route-local data without executing accessors', async () => {
  let evaluated = false;
  let writes = 0;
  const failures = [];
  const middleware = createExpressAuditMiddleware({log: async () => { writes++; }}, {
    onFailure: evidence => failures.push(evidence)
  });
  for (const place of ['locals', 'audit', 'metadata', 'outcome']) {
    const res = response();
    res.locals.audit = {metadata:{}, outcome:{}};
    const target = place === 'locals' ? res.locals : place === 'audit' ? res.locals.audit : res.locals.audit[place];
    Object.defineProperty(target, place === 'locals' ? 'audit' : place === 'audit' ? 'route' : 'reasonCode', {
      enumerable: true, get() { evaluated = true; return 'synthetic-private'; }
    });
    middleware(request(), res, () => {});
    res.emit('finish');
  }
  await middleware.flush();
  assert.equal(evaluated, false);
  assert.equal(writes, 0);
  assert.equal(failures.length, 4);
  assert(failures.every(failure => failure.code === 'observation_failed'));
});

test('Express bounds outstanding filters, counts refused completions, and drains failure monitoring on shutdown', async () => {
  let finishFilter, finishObserver;
  const filter = new Promise(resolve => { finishFilter = resolve; });
  const monitor = new Promise(resolve => { finishObserver = resolve; });
  const counts = [];
  let admitted = 0, writes = 0;
  const middleware = createExpressAuditMiddleware({log: async () => { writes++; }}, {
    maxPending: 1,
    shouldLog: async () => { admitted++; await filter; return true; },
    onFailure: async evidence => { assert.equal(evidence.code, 'hook_capacity_exceeded'); counts.push(evidence.droppedCount); await monitor; }
  });
  function complete() {
    const res = response();
    middleware(request(), res, () => {});
    res.emit('finish');
  }
  complete();
  complete();
  await new Promise(resolve => setImmediate(resolve));
  complete();
  complete();
  finishFilter();
  let drained = false;
  const flushing = middleware.flush().then(() => { drained = true; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(drained, false);
  assert.equal(admitted, 1);
  assert.equal(writes, 1);
  finishObserver();
  await flushing;
  assert.deepEqual(counts, [1, 2]);
  complete();
  await middleware.flush();
  assert.equal(admitted, 2);
  assert.equal(writes, 2);
  assert.throws(() => createExpressAuditMiddleware({log() {}}, {maxPending: 0}));
});
