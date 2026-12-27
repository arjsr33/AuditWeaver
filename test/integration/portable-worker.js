'use strict';

const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { workerForStore } = require('../../src/portable/worker');

// Faults are injected immediately after the native INSERT and after the native
// COMMIT. All claims, leases, rollbacks, reads and verification use the live DB.
function interrupt(store, point) {
  return {
    ...store,
    async transaction(work, settings) {
      let appended = false;
      const result = await store.transaction(tx => work({
        ...tx,
        async insert(entity, value) {
          await tx.insert(entity, value);
          if (entity === 'audit') {
            appended = true;
            if (point === 'append') throw new Error('synthetic-unreported-driver-message');
          }
        }
      }), settings);
      if (appended && point === 'ack') throw Object.assign(new Error('unknown commit'), { status: 'unknown' });
      return result;
    }
  };
}

async function workerCases(engine, { api, options, store, engineName }) {
  const workers = [];
  const credentials = Symbol();
  let instant = Date.now();
  const config = { ...options, streamId: randomUUID(), integrityKey: randomBytes(32), keyId: 'v1',
    serviceName: 'delivery', retentionDays: 30, retentionPolicyVersion: 'v1',
    now: () => new Date(instant), baseDelayMs: 100, maxAttempts: 2, warnPending: 1,
    authorizeRecovery: (action, auth) => auth === credentials && ['inspect', 'recover'].includes(action) };
  const make = (extra = {}, point) => {
    const opts = { ...config, ...extra };
    const worker = point ? workerForStore(engine, opts, interrupt(store, point)) :
      api['create' + engineName + 'OutboxWorker'](opts);
    workers.push(worker);
    return worker;
  };
  const outbox = api['create' + engineName + 'Outbox'](options);
  const seed = async () => {
    const id = randomUUID();
    await outbox.transaction({ transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
      correlationId: randomUUID(), intent: { deliveryId: id, kind: 'update', result: 'success',
        occurredAt: new Date(instant).toISOString() } }, async () => {});
    return id;
  };
  const find = (table, where) => store.transaction(tx => tx.find(table, where));
  const update = (id, patch) => store.transaction(tx => tx.update('progress', { delivery_id: id }, patch));
  try {
    const healthy = make();
    assert.equal((await healthy.health()).ready, true);
    const first = await seed();
    const faulty = make({}, 'append');
    assert.equal((await healthy.backlog()).capacityWarning, true);
    const retry = await faulty.runOnce();
    assert.equal(retry.retried, 1);
    assert.doesNotMatch(JSON.stringify(retry), /synthetic-unreported-driver-message/u);
    assert.equal((await find('audit', { event_id: first })).length, 0);
    assert.equal((await find('stream', { stream_id: config.streamId })).length, 0);
    assert.equal((await faulty.runOnce()).receipts.length, 0);
    instant += 100;
    assert.equal((await faulty.runOnce()).quarantined, 1);
    await assert.rejects(healthy.inspectQuarantine(null), { code: 'AUDIT_WORKER_FORBIDDEN' });
    await assert.rejects(healthy.recover(first, null), { code: 'AUDIT_WORKER_FORBIDDEN' });
    const [row] = await healthy.inspectQuarantine(credentials);
    assert.equal(row.deliveryId, first);
    assert.equal(row.attempts, 2);
    assert.equal(row.code, 'AUDIT_WORKER_DELIVERY_FAILED');
    assert.equal((await api.summarizeQuarantine(healthy, credentials)).sampled, 1);
    await healthy.recover(first, credentials);
    assert.equal((await make({}, 'ack').runOnce()).succeeded, 1);
    assert.equal((await healthy.reconcile(first)).sequence, 1);
    assert.equal((await find('audit', { event_id: first })).length, 1);
    assert.equal((await healthy.metrics()).recoveries, 1);

    const second = await seed();
    const wrong = make({ integrityKey: randomBytes(32) });
    assert.equal((await wrong.health()).ready, false);
    assert.equal((await wrong.runOnce()).unknown, 1);
    assert.equal((await wrong.runOnce()).unknown, 1);
    assert.equal((await make({ keyId: 'wrong' }).runOnce()).unknown, 1);
    assert.equal((await find('progress', { delivery_id: second })).length, 0);
    await store.transaction(async tx => {
      const [source] = await tx.find('outbox', { delivery_id: first });
      await tx.insert('queue', { delivery_id: first, capture_order: source.capture_order, available_at: new Date(0) });
      await tx.remove('queue', { delivery_id: second });
    });
    await assert.rejects(healthy.repairQueue(null), { code: 'AUDIT_WORKER_FORBIDDEN' });
    const dry = await healthy.repairQueue(credentials, { dryRun: true });
    assert.equal(dry.missing, 1);
    assert.equal(dry.stale, 1);
    assert.equal(dry.repaired + dry.pruned, 0);
    const repaired = await healthy.repairQueue(credentials);
    assert.equal(repaired.pruned, 1);
    assert.equal(repaired.repaired, 1);
    await api.runAuditWorker(healthy, { once: true });
    assert.equal((await healthy.reconcile(second)).sequence, 2);

    const third = await seed();
    assert.equal((await faulty.runOnce()).retried, 1);
    const [prepared] = await find('progress', { delivery_id: third });
    await update(third, { prepared_hash: '0'.repeat(64) });
    instant += 100;
    assert.equal((await make().runOnce()).quarantined, 1);
    assert.equal((await healthy.reconcile(third)).code, 'AUDIT_WORKER_PREPARED_INVALID');
    await assert.rejects(healthy.recover(third, credentials), { code: 'AUDIT_WORKER_PREPARED_INVALID' });
    await update(third, { prepared_hash: prepared.prepared_hash });
    await healthy.recover(third, credentials);
    assert.equal((await healthy.runOnce()).succeeded, 1);
    assert.equal((await healthy.reconcile(third)).sequence, 3);
    assert.equal((await healthy.backlog()).pending, 0);
  } finally {
    for (const worker of workers) await worker.close();
  }
}

module.exports = { workerCases, interrupt };
