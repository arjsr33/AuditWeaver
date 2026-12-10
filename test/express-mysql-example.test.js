'use strict';
const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const {once} = require('node:events');
const test = require('node:test');
const express = require('express');
const {verifyEvent} = require('auditweaver');
const {createExpressMysqlAudit} = require('../examples/express-mysql');

test('Express/MySQL example scopes business routes, skips the health probe and reports post-response failures', async () => {
  const entries = [];
  const notices = [];
  const key = randomBytes(32);
  let rejectWrites = false;
  const setup = createExpressMysqlAudit({
    execute: async (_sql, params) => {
      if (rejectWrites) throw new Error('synthetic-private-driver-message');
      entries.push(JSON.parse(params.at(-1)));
      return [{affectedRows:1}, []];
    },
    integrityKey:key,
    serviceName:'clinic',
    identity:req=>({tenantId:req.auth.tenant,actor:{type:'user',id:req.auth.user},correlationId:'from-server'}),
    onFailure:notice=>notices.push(notice)
  });
  const app = express();
  app.use((req, _res, next) => {
    req.auth = {tenant:'verified-tenant',user:'verified-user'};
    next();
  }, setup.middleware);
  app.get(['/health', '/healthcare'], (_req, res) => res.sendStatus(200));
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  try {
    for (const pathname of ['/health?probe=1', '/healthcare']) {
      assert.equal((await fetch(base + pathname)).status, 200);
    }
    await setup.middleware.flush();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].tenantId, 'verified-tenant');
    assert.equal(entries[0].actor.id, 'verified-user');
    assert(verifyEvent(entries[0], key));

    rejectWrites = true;
    assert.equal((await fetch(base + '/healthcare')).status, 200);
    await setup.middleware.flush();
    assert.equal(notices.length, 1);
    assert.equal(notices[0].category, 'instrumentation');
    assert(!JSON.stringify(notices).includes('synthetic-private-driver-message'));
  } finally {
    await new Promise(resolve => server.close(resolve));
    await setup.middleware.flush();
    if (rejectWrites) await assert.rejects(setup.logger.close(), /persistence failure/u);
    else await setup.logger.close();
  }
});
