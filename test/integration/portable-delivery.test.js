'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { createServer, createConnection } = require('node:net');
const { randomBytes, randomUUID } = require('node:crypto');
const { fixture, engines } = require('./portable-fixtures');
const { workerCases } = require('./portable-worker');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || engines;

function workerConfig() {
  return { streamId: randomUUID(), integrityKey: randomBytes(32), keyId: 'v1',
    serviceName: 'portable-worker', retentionDays: 30, retentionPolicyVersion: 'v1' };
}

async function seed({ api, engineName, options }, count) {
  const outbox = api['create' + engineName + 'Outbox'](options);
  const make = () => ({ deliveryId: randomUUID(), occurredAt: new Date().toISOString(), kind: 'create', result: 'success' });
  const intents = Array.from({ length: count }, make);
  await outbox.transaction({ transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
    correlationId: randomUUID(), intent: intents[0] }, async tx => {
    for (const item of intents.slice(1)) await tx.capture(item);
  });
  return intents.map(item => item.deliveryId);
}

async function concurrent(ctx) {
  const { api, options, store, engineName } = ctx;
  const config = { ...workerConfig(), ...options, groupSize: 4, maxEvents: 4 };
  const ids = await seed(ctx, 12);
  const make = () => api['create' + engineName + 'OutboxWorker'](config);
  const left = make(), right = make();
  try {
    const results = await Promise.all([left.runOnce(), right.runOnce()]);
    assert.equal(results.reduce((n, row) => n + row.unknown + row.quarantined, 0), 0);
    assert.ok(results.some(row => row.succeeded > 0));
    let callbacks = 0;
    const controller = new AbortController();
    await api.runAuditWorker(left, {
      signal: controller.signal, idleBaseMs: 2, idleMaxMs: 10,
      onBatch(batch) {
        assert.equal(batch.retried + batch.unknown + batch.quarantined, 0);
        if (batch.succeeded === 0 || ++callbacks >= 4) controller.abort();
      }
    });
    assert.ok(callbacks > 0);
    assert.equal((await left.backlog()).pending, 0);
    const rows = await store.transaction(tx => tx.find('audit', { stream_id: config.streamId }, { order: ['sequence_number'] }));
    assert.equal(rows.length, ids.length);
    assert.deepEqual(new Set(rows.map(row => row.event_id)), new Set(ids));
    const events = rows.map(row => JSON.parse(row.event_json));
    assert.ok(api.verifyChain(events, config.integrityKey, { expectedCheckpoint: api.createCheckpoint(events.at(-1)) }).valid);
    const restarted = make();
    try {
      assert.equal((await restarted.runOnce()).receipts.length, 0);
      for (const id of ids) assert.equal((await restarted.reconcile(id)).status, 'succeeded');
    } finally { await restarted.close(); }
  } finally { await left.close(); await right.close(); }
}

// Forward only this test's private database connection. Leave driver framing
// and TLS intact, drop the current sockets, then allow fresh connections.
async function relay(port, work) {
  const sockets = new Set();
  function dropCurrent() {
    const count = sockets.size;
    for (const socket of sockets) socket.destroy();
    return count;
  }
  const server = createServer(inbound => {
    const upstream = createConnection({ host: '127.0.0.1', port });
    for (const socket of [inbound, upstream]) {
      sockets.add(socket);
      socket.on('error', () => socket.destroy());
      socket.once('close', () => {
        sockets.delete(socket);
        (socket === inbound ? upstream : inbound).destroy();
      });
    }
    inbound.pipe(upstream).pipe(inbound);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try { return await work(server.address().port, dropCurrent); }
  finally {
    dropCurrent();
    await new Promise(resolve => server.close(resolve));
  }
}

async function disconnect(ctx) {
  const { api, engineName, options, store, port, connectAt } = ctx;
  const [id] = await seed(ctx, 1);
  let epoch = Date.now();
  const create = api['create' + engineName + 'OutboxWorker'];
  const config = { ...workerConfig(), now: () => new Date(epoch), leaseMs: 1000, maxEvents: 1 };
  let reads = 0, dropped = 0, acknowledged = false;
  await relay(port, (relayPort, cut) => connectAt(relayPort, async remote => {
    const worker = create({ ...remote, ...config, now() {
      // The first two reads belong to the durable claim and lease. The next
      // read occurs inside the delivery transaction, before the signed append.
      if (++reads === 3) dropped = cut();
      return new Date(epoch);
    } });
    try {
      assert.equal((await worker.health()).ready, true);
      const batch = await worker.runOnce();
      assert.ok(dropped >= 2);
      assert.equal(batch.quarantined, 0);
      assert.equal(batch.succeeded + batch.retried + batch.unknown, 1);
      assert.doesNotMatch(JSON.stringify(batch), /socket|connection|ECONN|network|query|statement|127\.0\.0\.1/iu);
      for (const receipt of batch.receipts) {
        if (receipt.status === 'pending') assert.match(receipt.code, /^AUDIT_WORKER_(DELIVERY_FAILED|TRANSACTION_UNKNOWN)$/u);
      }
      // A confirmed pre-commit MongoDB transaction abort can be transparently
      // retried. No submitted commit is retried on an ambiguous acknowledgement.
      acknowledged = batch.succeeded === 1;
      if (acknowledged) assert.equal(engineName, 'MongoDb');
    } finally { await worker.close(); }
  }));

  const restarted = create({ ...options, ...config });
  try {
    assert.equal((await restarted.reconcile(id)).status, acknowledged ? 'succeeded' : 'pending');
    epoch += 2000;
    assert.equal((await restarted.runOnce()).succeeded, acknowledged ? 0 : 1);
    const receipt = await restarted.reconcile(id);
    assert.equal(receipt.sequence, 1);
    assert.equal(receipt.attempts, acknowledged ? 1 : 2);
    const evidence = await store.transaction(tx => tx.find('audit', { event_id: id }));
    assert.equal(evidence.length, 1);
    assert.ok(api.verifyEvent(JSON.parse(evidence[0].event_json), config.integrityKey));
  } finally { await restarted.close(); }
}

for (const engine of engines) {
  const settings = { skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes(engine), timeout: 120000 };
  test(engine + ': native outbox worker', settings, async t => fixture(engine, async ctx => {
    await t.test('rollback, lost acknowledgement, quarantine, repair and stream mismatch', () => workerCases(engine, ctx));
    await t.test('concurrent delivery, supervised drain and verified restart', () => concurrent(ctx));
    await t.test('delivery TCP interruption, lease recovery and signed reconciliation', () => disconnect(ctx));
  }));
}
