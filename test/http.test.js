'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createAuditLogger, createExpressAuditMiddleware, MemoryAuditTransport, verifyChain } = require('../src');

test('real Express requests emit verifiable route-template evidence without request secrets', async () => {
  const key = 'synthetic-http-integration-key-at-least-32-bytes';
  const audit = createAuditLogger({ integrityKey: key, transport: new MemoryAuditTransport() });
  const errors = [];
  const middleware = createExpressAuditMiddleware(audit, { onError: (error) => { errors.push(error); } });
  const app = express();
  app.use(middleware);
  app.use(express.json());
  app.post('/users/:id', (req, res) => {
    req.user = { id: 42, role: 'admin' };
    res.locals.audit = { eventType: 'user.updated', classification: 'admin_change', outcome: { result: 'success' } };
    res.sendStatus(204);
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/users/private-path-value?email=private-query-value`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer private-header-value' },
      body: JSON.stringify({ password: 'private-body-value' })
    });
    assert.equal(response.status, 204);
    await middleware.flush();
    assert.deepEqual(errors, []);
    const records = await audit.query({ streamId: audit.streamId });
    assert.equal(records.length, 1);
    assert.equal(records[0].request.route, '/users/:id');
    assert.equal(records[0].actor.id, '42');
    assert.equal(records[0].outcome.result, 'success');
    for (const value of ['private-path-value', 'private-query-value', 'private-header-value', 'private-body-value']) {
      assert.equal(JSON.stringify(records).includes(value), false);
    }
    assert.equal(verifyChain(records, key, { expectedCheckpoint: audit.getCheckpoint() }).valid, true);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    await middleware.flush();
    await audit.close();
  }
});

test('JSON normalization preserves exact database roundtrip for sparse arrays and negative zero', async () => {
  const key = 'synthetic-json-roundtrip-key-at-least-32-bytes';
  const logger = createAuditLogger({ integrityKey: key, transport: new MemoryAuditTransport() });
  const sparse = [1, 2, undefined, -0];
  delete sparse[1];
  const event = await logger.log({ eventType: 'json.values', data: { value: -0, array: sparse } });
  assert.deepEqual(event.data, { value: 0, array: [1, null, null, 0] });
  assert.deepEqual(JSON.parse(JSON.stringify(event)), event);
});
