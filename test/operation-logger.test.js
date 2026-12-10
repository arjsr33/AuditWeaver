'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { createAuditLogger, MemoryAuditTransport, verifyEvent } = require('../src');

test('operation and correlation survive signed roundtrip and conflicts fail before append', async () => {
  const key = randomBytes(32);
  const audit = createAuditLogger({integrityKey: key, transport: new MemoryAuditTransport()});
  const operation = {kind:'authorization', phase:'statement', result:'denied', occurredAt: new Date()};
  await audit.logSecurityEvent({eventType:'authorization.checked', operation, correlationId:'req-01'});
  await assert.rejects(audit.log({eventType:'authorization.checked', operation, outcome:{result:'success'}}));
  const records = await audit.query();
  assert.equal(records.length, 1);
  const [record] = records;
  assert.equal(record.outcome.result, 'denied');
  assert.equal(record.operation.occurredAt, operation.occurredAt.toISOString());
  assert(verifyEvent(record, key));
  record.correlationId = 'req-02';
  assert.equal(verifyEvent(record, key), false);
  await audit.close();
});
