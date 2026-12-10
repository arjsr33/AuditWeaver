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
