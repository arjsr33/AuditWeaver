'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { createServer, createConnection } = require('node:net');
const { randomBytes, randomUUID } = require('node:crypto');
const { workerForStore } = require('../../src/portable/worker');
const { fixture, engines } = require('./portable-fixtures');
const { workerCases, interrupt } = require('./portable-worker');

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

// A dedicated fixture starts with empty source and queue windows. Retained
// rows from other tests must not change which side crosses a cursor first.
async function repairCases(engine, ctx) {
  const { api, engineName, options, store } = ctx;
  const key = Symbol();
  const config = { ...workerConfig(), ...options, authorizeRecovery: (_, auth) => auth === key, groupSize: 1 };
  const worker = api['create' + engineName + 'OutboxWorker'](config);
  const read = (table, filter = {}) => store.transaction(tx => tx.find(table, filter));
  const queued = (delivery_id, capture_order) => ({ delivery_id, capture_order, available_at: new Date(0) });
  try {
    const first = await seed(ctx, 4);
    const [a, b] = await store.transaction(tx => tx.find('queue', {}, { order: ['capture_order'] }));
    await store.transaction(async tx => {
      await tx.update('queue', { delivery_id: a.delivery_id }, { capture_order: 999 });
      await tx.remove('queue', { delivery_id: b.delivery_id });
      // Two preceding orphans put both the wrong ID and the wrong order
      // outside the first queue window for these two source identities.
      await tx.insert('queue', [queued(randomUUID(), -2), queued(randomUUID(), -1), queued(randomUUID(), b.capture_order)]);
    });
    const sweep = async dryRun => {
      let repaired = 0, pruned = 0, missing = 0;
      for (let i = 0; i < 12; i++) {
        const batch = await worker.repairQueue(key, { limit: 2, dryRun });
        repaired += batch.repaired;
        pruned += batch.pruned;
        missing += batch.missing;
        if (!batch.mayHaveMore) return { repaired, pruned, missing };
      }
      assert.fail('A quiescent repair must terminate');
    };
    assert.deepEqual(await sweep(true), { repaired: 0, pruned: 0, missing: 2 });
    assert.equal((await read('queue')).length, 6);
    assert.deepEqual(await sweep(false), { repaired: 2, pruned: 4, missing: 2 });
    assert.equal((await worker.runOnce()).succeeded, 4);
    for (const id of first) assert.equal((await worker.reconcile(id)).status, 'succeeded');

    // Queue-only cleanup must work with a one-record claim window. The
    // succeeded receipt, quarantined preparation and signed history remain.
    const [quarantined] = await seed(ctx, 1);
    const faulty = workerForStore(engine, { ...config, maxAttempts: 1 }, interrupt(store, 'append'));
    try { assert.equal((await faulty.runOnce()).quarantined, 1); }
    finally { await faulty.close(); }
    const [source] = await read('outbox', { delivery_id: quarantined });
    const normal = await seed(ctx, 2);
    await store.transaction(tx => tx.insert('queue', [
      queued(randomUUID(), -1), queued(a.delivery_id, a.capture_order), queued(quarantined, source.capture_order)
    ]));
    let result;
    await api.runAuditWorker(worker, { once: true, onBatch: batch => { result = batch; } });
    assert.deepEqual(result, { succeeded: 2, retried: 0, quarantined: 0, unknown: 0 });
    assert.equal((await worker.reconcile(quarantined)).status, 'quarantined');
    assert.equal((await read('queue')).length, 0);

    // A malformed live row is preserved for authorized repair, while
    // unrelated work still reaches the signed stream during the same poll.
    const malformed = await seed(ctx, 2);
    await store.transaction(tx => tx.update('queue', { delivery_id: malformed[0] }, { capture_order: -1 }));
    const disputed = await worker.runOnce();
    assert.equal(disputed.unknown, 1);
    assert.equal(disputed.succeeded, 1);
    assert.equal((await worker.health()).ready, false);
    assert.equal((await read('queue', { delivery_id: malformed[0] })).length, 1);
    assert.equal((await worker.repairQueue(key)).repaired, 1);
    assert.equal((await worker.health()).ready, true);
    assert.equal((await worker.runOnce()).succeeded, 1);

    const expected = [...first, ...normal, ...malformed];
    if (engine !== 'mongodb') {
      // Hold a real row lock in another connection for the duration of
      // repair. Neither a timeout nor a skipped row can be reported clean.
      const [held, free] = await seed(ctx, 2);
      await store.transaction(tx => tx.remove('queue', { delivery_id: free }));
      await store.transaction(async tx => {
        await tx.update('queue', { delivery_id: held }, { available_at: new Date(1) });
        // A skipped terminal receipt must never look like a missing
        // unstarted capture and be reinserted into the active queue.
        const [terminal] = await tx.find('progress', { delivery_id: a.delivery_id }, { lock: true });
        assert.equal(terminal.status, 'succeeded');
        const report = await worker.repairQueue(key);
        assert.equal(report.mayHaveMore, true);
        assert.equal(report.repaired, 1);
        assert.equal(report.pruned, 0);
      });
      assert.equal((await worker.repairQueue(key)).mayHaveMore, false);
      assert.equal((await worker.runOnce()).succeeded, 2);
      expected.push(held, free);
    }
    const events = await store.transaction(tx => tx.find('audit', { stream_id: config.streamId }, { order: ['sequence_number'] }));
    assert.equal(events.length, expected.length);
    assert.deepEqual(new Set(events.map(row => row.event_id)), new Set(expected));
    const signed = events.map(row => JSON.parse(row.event_json));
    assert.equal(api.verifyChain(signed, config.integrityKey, { expectedCheckpoint: api.createCheckpoint(signed.at(-1)) }).valid, true);
    assert.equal((await worker.backlog()).pending, 0);
  } finally { await worker.close(); }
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
    await t.test('bounded repair across cursors, stale queue cleanup and unresolved locks',
      () => fixture(engine, isolated => repairCases(engine, isolated)));
    await t.test('rollback, lost acknowledgement, quarantine, repair and stream mismatch', () => workerCases(engine, ctx));
    await t.test('concurrent delivery, supervised drain and verified restart', () => concurrent(ctx));
    await t.test('delivery TCP interruption, lease recovery and signed reconciliation', () => disconnect(ctx));
  }));
}

test('mongodb: repair uses the tighter configured command deadline for reads and commit', {
  skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes('mongodb'), timeout: 90000
}, () => fixture('mongodb', async ctx => {
  const {MongoClient} = require('mongodb');
  const client = new MongoClient('mongodb://127.0.0.1:' + ctx.port, {
    directConnection: true, monitorCommands: true, serverSelectionTimeoutMS: 10000
  });
  const reads = [], commits = [];
  client.on('commandStarted', ({commandName, command}) => {
    if (commandName === 'find') reads.push(command.maxTimeMS);
    if (commandName === 'commitTransaction') commits.push(command.maxTimeMS);
  });
  try {
    await client.connect();
    const [delivery_id] = await seed(ctx, 1);
    await ctx.store.transaction(tx => tx.remove('queue', { delivery_id }));
    for (const [limits, expected] of [
      [{}, 5000], [{statementTimeoutMs: 1200, lockTimeoutMs: 1750}, 1200],
      [{statementTimeoutMs: 1750, lockTimeoutMs: 1200}, 1200]
    ]) {
      const worker = ctx.api.createMongoDbOutboxWorker({...ctx.options, ...workerConfig(), ...limits, client,
        authorizeRecovery: (action, token) => action === 'recover' && token === 'test'});
      try {
        reads.length = commits.length = 0;
        const dryRun = limits.lockTimeoutMs !== 1200;
        const result = await worker.repairQueue('test', {dryRun});
        assert.equal(result.missing, 1);
        assert.equal(result.repaired, dryRun ? 0 : 1);
        assert.ok(reads.length >= 2 && reads.every(value => value === expected));
        assert.deepEqual(commits, [expected]);
      } finally { await worker.close(); }
    }
    assert.equal((await ctx.store.transaction(tx => tx.find('queue', { delivery_id }))).length, 1);
  } finally { await client.close(); }
}));
