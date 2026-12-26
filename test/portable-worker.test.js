'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { createWorker, workerForStore } = require('../src/portable/worker');

const config = () => ({ streamId: randomUUID(), integrityKey: randomBytes(32), keyId: 'worker-v1',
  serviceName: 'unit', retentionDays: 45, retentionPolicyVersion: 'v1' });

test('portable workers enforce the shared bounded worker configuration before I/O', () => {
  let access = 0;
  const settings = { ...config(), pool: { getConnection() { access++; } } };
  const invalid = [
    { retentionDayz: 30 }, { jurisdictions: ['gdpr'] }, { groupSize: 0 }, { groupSize: 65 },
    { maxBytes: 100 }, { maxAttempts: Infinity }, { authorizeRecovery: true }, { warnPending: 0 },
    { retentionDays: 0 }, { integrityKey: randomBytes(16) }, { streamId: 'invalid' }, { policyResolver() {} },
    { get now() { access++; return () => new Date(); } }
  ];
  for (const patch of invalid) {
    const options = Object.defineProperties({ ...settings }, Object.getOwnPropertyDescriptors(patch));
    assert.throws(() => createWorker('mysql', options), TypeError);
  }
  assert.equal(access, 0);
});

test('portable worker drains a single admitted run and projects uncertain errors without retrying', async () => {
  let attempts = 0, release;
  const gate = new Promise(resolve => { release = resolve; });
  const worker = workerForStore('mysql', config(), {
    async transaction() {
      attempts++;
      await gate;
      throw Object.assign(new Error('synthetic-driver-secret'), { status: 'unknown', code: 'AUDIT_STORE_BUSY' });
    }
  });
  const pending = worker.runOnce();
  await assert.rejects(worker.runOnce(), { code: 'AUDIT_WORKER_BACKPRESSURE' });
  const closing = worker.close();
  await assert.rejects(worker.runOnce(), { code: 'AUDIT_WORKER_CLOSED' });
  release();
  assert.deepEqual(await pending, { succeeded: 0, retried: 0, quarantined: 0, unknown: 1, bytes: 0, receipts: [] });
  await closing;
  assert.equal(attempts, 1);
});

test('portable worker rejects a missing, inconsistent or mismatched predecessor before leasing any work', async () => {
  for (const head of [null, { sequence_number: 0, event_hash: '0'.repeat(64), last_event_id: null },
    { sequence_number: 1, event_hash: '0'.repeat(64), last_event_id: randomUUID() }]) {
    const options = config();
    let transactions = 0, writes = 0;
    const worker = workerForStore('mariadb', options, {
      async readiness() { return { reachable: true, workerReady: true }; },
      async transaction(work) {
        transactions++;
        return work({
          async find(entity) {
            if (entity === 'stream') return head ? [{ ...head, key_id: options.keyId, stream_id: options.streamId }] : [];
            return [{ event_id: randomUUID(), event_json: '{}' }];
          },
          async insert() { writes++; }, async update() { writes++; }, async replaceMany() { writes++; }
        });
      }
    });
    assert.equal((await worker.health()).ready, false);
    assert.equal((await worker.runOnce()).unknown, 1);
    assert.equal((await worker.runOnce()).unknown, 1);
    assert.equal(transactions, 1);
    assert.equal(writes, 0);
    await worker.close();
  }
});

test('portable worker inspection is bounded, authorized and strips driver-controlled fields and codes', async () => {
  const options = { ...config(), authorizeRecovery: (action, token) => action === 'inspect' && token === 1 };
  const row = { delivery_id: randomUUID(), attempts: 2, prior_attempts: 3, recoveries: 1,
    last_code: 'synthetic-driver-secret', prepared_json: 'synthetic-audit-event', next_attempt_at: new Date() };
  let reads = 0;
  const worker = workerForStore('mssql', options, {
    async transaction(work) {
      reads++;
      return work({ async find() { return [row]; } });
    }
  });
  await assert.rejects(worker.inspectQuarantine(0), { code: 'AUDIT_WORKER_FORBIDDEN' });
  await assert.rejects(worker.inspectQuarantine(1, 101), TypeError);
  await assert.rejects(worker.repairQueue(1), { code: 'AUDIT_WORKER_FORBIDDEN' });
  const summary = await worker.inspectQuarantine(1);
  assert.equal(reads, 1);
  assert.deepEqual(summary, [{ deliveryId: row.delivery_id, attempts: 5, recoveries: 1,
    code: 'AUDIT_WORKER_DELIVERY_FAILED', quarantinedAt: row.next_attempt_at.toISOString() }]);
  await worker.close();
});

test('portable queue repair shares one lock failure budget and does not mask unknown commits', async () => {
  let calls = 0;
  const worker = workerForStore('mongodb', { ...config(), authorizeRecovery: () => true }, {
    async transaction(work, settings) {
      assert.equal(settings.lockTimeoutMs, 25);
      calls++;
      throw Object.assign(new Error('synthetic-secret'), { code: 'AUDIT_STORE_BUSY', status: calls > 1 ? 'unknown' : 'failed' });
    }
  });
  await assert.rejects(worker.repairQueue(null, { limit: 0 }), TypeError);
  await assert.rejects(worker.repairQueue(null, { dryRun: 'yes' }), TypeError);
  await assert.rejects(worker.repairQueue(null, { typo: true }), TypeError);
  assert.equal((await worker.repairQueue(null)).mayHaveMore, true);
  assert.equal(calls, 1);
  await assert.rejects(worker.repairQueue(null), { code: 'AUDIT_WORKER_TRANSACTION_UNKNOWN', status: 'unknown' });
  assert.equal(calls, 2);
  await worker.close();
});
