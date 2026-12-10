const test = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');

const {
  createAuditLogger,
  MemoryAuditTransport,
  createExpressAuditMiddleware,
  summarizeConsumerRequestMetrics
} = require('../src');

function createLogger(transport = new MemoryAuditTransport()) {
  return createAuditLogger({
    serviceName: 'test-service',
    environment: 'test',
    integrityKey: 'synthetic-test-key-at-least-32-bytes',
    transport
  });
}

test('security events are pseudonymized and tamper-evident', async () => {
  const transport = new MemoryAuditTransport();
  const logger = createLogger(transport);

  const event = await logger.logSecurityEvent({
    eventType: 'auth.login.failed',
    action: 'login_failure',
    actor: {
      type: 'anonymous'
    },
    request: {
      ip: '203.0.113.10',
      userAgent: 'Mozilla/5.0'
    },
    metadata: {
      email: 'user@example.com',
      password: 'never-log-this'
    }
  });

  assert.equal(event.classification, 'security');
  assert.match(event.request.ipHash, /^hmac:/);
  assert.equal(event.request.ip, undefined);
  assert.match(event.request.userAgentHash, /^hmac:/);
  assert.match(event.metadata.email, /^hmac:/);
  assert.equal(event.metadata.password, '[REDACTED]');
  assert.equal(event.retention.key, 'security');
  assert.equal(typeof event.integrity.hash, 'string');
  assert.equal(transport.records.length, 1);
});

test('consumer request metrics pair received and responded events', async () => {
  const transport = new MemoryAuditTransport();
  const logger = createLogger(transport);

  await logger.logDataSubjectRequest({
    eventType: 'privacy.request.delete.received',
    action: 'privacy_request_delete_received',
    consumerRequest: {
      type: 'delete',
      phase: 'received',
      correlationId: 'req-1',
      requestedAt: '2026-03-01T00:00:00.000Z'
    },
    subject: {
      type: 'user',
      id: '42'
    }
  });

  await logger.logDataSubjectRequest({
    eventType: 'privacy.request.delete.responded',
    action: 'privacy_request_delete_responded',
    consumerRequest: {
      type: 'delete',
      phase: 'responded',
      correlationId: 'req-1',
      decision: 'fulfilled',
      respondedAt: '2026-03-03T00:00:00.000Z'
    },
    subject: {
      type: 'user',
      id: '42'
    }
  });

  const metrics = summarizeConsumerRequestMetrics(transport.records);

  assert.equal(metrics.delete.received, 1);
  assert.equal(metrics.delete.compliedInWholeOrPart, 1);
  assert.equal(metrics.delete.denied, 0);
  assert.equal(metrics.delete.meanResponseDays, 2);
});

test('express middleware logs on finish using res.locals.audit', async () => {
  const transport = new MemoryAuditTransport();
  const logger = createLogger(transport);
  const middleware = createExpressAuditMiddleware(logger);

  const req = {
    method: 'PATCH',
    originalUrl: '/users/42',
    url: '/users/42',
    params: { id: '42', userId: '42' },
    headers: { 'user-agent': 'Mozilla/5.0', 'x-request-id': 'abc-123' },
    user: { id: '7', user_type: 'admin' },
    ip: '203.0.113.10',
    get(name) {
      return this.headers[name.toLowerCase()];
    }
  };

  const res = new EventEmitter();
  res.statusCode = 204;
  res.locals = {
    audit: {
      eventType: 'user.profile.updated',
      action: 'user_profile_update',
      classification: 'admin_change',
      subject: { type: 'user', id: '42' }
    }
  };

  await new Promise((resolve, reject) => {
    middleware(req, res, (error) => {
      if (error) {
        reject(error);
        return;
      }

      setImmediate(() => {
        res.emit('finish');
        setImmediate(resolve);
      });
    });
  });

  assert.equal(transport.records.length, 1);
  assert.equal(transport.records[0].eventType, 'user.profile.updated');
  assert.equal(transport.records[0].classification, 'admin_change');
  assert.equal(transport.records[0].actor.id, '7');
  assert.equal(transport.records[0].subject.id, '42');
});
