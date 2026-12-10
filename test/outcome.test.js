'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const { randomBytes } = require('node:crypto');
const { createAuditLogger, MemoryAuditTransport, createExpressAuditMiddleware, verifyEvent } = require('../src');

const key = randomBytes(32);
function makeLogger(transport = new MemoryAuditTransport()) {
  return createAuditLogger({ integrityKey: key, transport });
}

test('missing outcome evidence persists as unknown without inferring business success', async () => {
  const logger = makeLogger();
  const inputs = [
    {}, { outcome: null }, { outcome: {} },
    { outcome: { durationMs: 0 } }, { outcome: { reasonCode: 'observed' } }
  ];
  for (const input of inputs) {
    const event = await logger.log({ eventType: 'operation.observed', ...input });
    assert.equal(event.outcome.result, 'unknown');
    assert.equal(verifyEvent(event, key), true);
    assert.equal(Object.isFrozen(event.outcome), true);
  }
  const records = await logger.query({ streamId: logger.streamId });
  assert.equal(records.length, inputs.length);
  assert.equal(records.every((event) => event.outcome.result === 'unknown'), true);
  assert.equal(records[3].outcome.durationMs, 0);
  assert.equal(records[4].outcome.reasonCode, 'observed');
  await logger.close();
});

test('classification alone does not establish success and security retains its documented failure default', async () => {
  const logger = makeLogger();
  for (const method of ['logAdminAction', 'logDataAccess', 'logConsentEvent', 'logDataSubjectRequest', 'logBreachEvent']) {
    const input = { eventType: 'operation.observed' };
    if (method === 'logDataSubjectRequest') input.consumerRequest = { type: 'delete' };
    const event = await logger[method](input);
    assert.equal(event.outcome.result, 'unknown', method);
  }
  const security = await logger.logSecurityEvent({ eventType: 'auth.attempt.rejected' });
  assert.equal(security.outcome.result, 'failure');
  for (const outcome of [{}, { reasonCode: 'observed' }]) {
    const event = await logger.logSecurityEvent({ eventType: 'auth.observed', outcome });
    assert.equal(event.outcome.result, 'unknown', 'An explicit outcome replaces the helper default');
  }
  await logger.close();
});

test('explicit caller outcomes survive normalization and are covered by integrity protection', async () => {
  const logger = makeLogger();
  for (const result of ['success', 'failure', 'denied', 'error', 'unknown']) {
    for (const method of ['log', 'logSecurityEvent']) {
      const event = await logger[method]({ eventType: 'operation.observed', outcome: { result } });
      assert.equal(event.outcome.result, result);
      assert.equal(verifyEvent(event, key), true);
      const changed = structuredClone(event);
      changed.outcome.result = result === 'unknown' ? 'success' : 'unknown';
      assert.equal(verifyEvent(changed, key), false);
    }
  }
  await logger.close();
});

test('HTTP observations remain explicit while a separate business observation stays unknown', async () => {
  const logger = makeLogger();
  const middleware = createExpressAuditMiddleware(logger);
  await logger.log({ eventType: 'business.operation.observed' });
  for (const signal of ['finish', 'close']) {
    const response = new EventEmitter();
    response.statusCode = 204;
    response.locals = {};
    middleware({ method: 'POST', headers: {}, route: { path: '/operations' } }, response, () => {});
    response.emit(signal);
    await middleware.flush();
  }
  const records = await logger.query({ streamId: logger.streamId });
  assert.deepEqual(records.map((event) => [event.eventType, event.outcome.result]), [
    ['business.operation.observed', 'unknown'],
    ['http.request.completed', 'success'],
    ['http.request.aborted', 'error']
  ]);
  assert.equal(records[1].outcome.httpStatus, 204);
  assert.equal(records[2].outcome.httpStatus, undefined);
  assert.equal(records.every((event) => verifyEvent(event, key)), true);
  await logger.close();
});

test('invalid and executable outcomes reject before persistence; unknown events still redact secrets', async () => {
  const appended = [];
  const logger = makeLogger({ append: async (event) => { appended.push(event); } });
  await assert.rejects(logger.log({ eventType: 'operation.observed', outcome: { result: 'committed' } }), /Invalid outcome.result/);
  let invoked = false;
  const outcome = {};
  Object.defineProperty(outcome, 'result', {
    enumerable: true, get() { invoked = true; return 'success'; }
  });
  await assert.rejects(logger.log({ eventType: 'operation.observed', outcome }), /getters|setters/);
  assert.equal(invoked, false);
  assert.equal(appended.length, 0);
  const secret = 'synthetic-outcome-secret-must-not-persist';
  await logger.log({ eventType: 'operation.observed', metadata: { accessToken: secret } });
  assert.equal(appended.length, 1);
  assert.equal(appended[0].outcome.result, 'unknown');
  assert.equal(JSON.stringify(appended).includes(secret), false);
  assert.equal(verifyEvent(appended[0], key), true);
  await logger.close();
});
