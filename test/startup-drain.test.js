'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runAuditWorker } = require('auditweaver');
const { registryGuard } = require('../src/delivery/registry-preflight');

const incomplete = 'AUDIT_WORKER_REGISTRY_INCOMPLETE';
const mismatch = 'AUDIT_WORKER_REGISTRY_MISMATCH';
const ready = { reachable: true, workerReady: true, ready: true };
const empty = { succeeded: 0, retried: 0, quarantined: 0, unknown: 0 };

function fixture({ scan, run, strict = true } = {}) {
  const guard = registryGuard({ registryCompatibility: strict ? 'strict' : undefined, registryScanLimit: 1 });
  const controller = new AbortController();
  const state = { scans: 0, runs: 0, batches: [] };
  const worker = guard.sealWorker({
    health() {
      const rows = [{ capture_order: 1 }, { capture_order: 2 }];
      const probe = (base = ready, page = async () => ({ rows })) => guard.health(base, page);
      state.scans++;
      return scan ? scan(state.scans, probe) : probe();
    },
    runOnce() {
      state.runs++;
      return { ...empty, receipts: [{ id: 'private' }], ...run?.(state.runs, controller) };
    }
  });
  const options = { signal: controller.signal, startupDrainBatches: 2, onBatch: batch => state.batches.push(batch) };
  return { worker, state, options, controller };
}

test('startup draining requires bounded continuous mode and the original strict worker', async () => {
  const { worker, state, options } = fixture();
  for (const startupDrainBatches of [null, false, 0, -1, 1.5, 10001, Infinity, '1']) {
    await assert.rejects(runAuditWorker(worker, { ...options, startupDrainBatches }), RangeError);
  }
  await assert.rejects(runAuditWorker(worker, { ...options, once: true }), RangeError);
  await assert.rejects(runAuditWorker(worker, { startupDrainBatches: 1 }), /AbortSignal/);
  for (const other of [{ ...worker }, Object.create(worker), fixture({ strict: false }).worker]) {
    await assert.rejects(runAuditWorker(other, options), /native worker/);
  }
  assert.equal(state.scans, 0);
  await assert.rejects(runAuditWorker(worker, { once: true }), { code: incomplete });
  await assert.rejects(runAuditWorker(worker, { signal: options.signal }), { code: incomplete });
  assert.equal(state.runs, 0);
});

test('only a genuine active overflow allows startup work, including with stale hints', async () => {
  const sparse = async (after = 0, upper, size) => ({ rows: Array.from({ length: size }, (_, i) => ({
    capture_order: after + i + 1, terminalHint: !!(after || i)
  })) });
  for (const [scan, error] of [
    [(_, probe) => probe({ ...ready, ready: false }), /not ready/],
    [(_, probe) => probe(ready, async () => { throw new Error('private'); }), /not ready/],
    [(_, probe) => probe(ready, sparse), { code: incomplete }],
    [async (_, probe) => ({ ...await probe() }), { code: incomplete }],
    [() => { throw new Error('private'); }, /health check failed/]
  ]) {
    const { worker, options, state } = fixture({ scan });
    await assert.rejects(runAuditWorker(worker, options), error);
    assert.equal(state.runs, 0);
  }
  const rows = [{ capture_order: 1, terminalHint: true }, { capture_order: 2 }, { capture_order: 3 }];
  const { worker, options, state } = fixture({
    scan: (_, probe) => probe(ready, async (after = 0, upper, size) => ({ rows: rows.slice(after, after + size) }))
  });
  await assert.rejects(runAuditWorker(worker, options), { code: incomplete });
  assert.equal(state.runs, 1);
});

test('no progress triggers one recheck, and progress never resets the startup budget', async () => {
  for (const [counts, expected] of [[{}, 1], [{ retried: 2 }, 1], [{ succeeded: 1 }, 2], [{ quarantined: 1 }, 2]]) {
    const { worker, options, state } = fixture({ run: () => counts });
    await assert.rejects(runAuditWorker(worker, options), { code: incomplete });
    assert.equal(state.scans, 2);
    assert.equal(state.runs, expected);
    assert.deepEqual(state.batches, Array(expected).fill({ ...empty, ...counts }));
  }
});

test('quarantine removes active work, and normal polling starts only after readiness', async () => {
  const { worker, state, options } = fixture({
    scan: (n, probe) => n === 1 ? probe() : probe(ready, async () => ({ rows: [] })),
    run(n, controller) {
      if (n === 3) controller.abort();
      return n === 1 ? { quarantined: 1 } : { succeeded: 1 };
    }
  });
  await runAuditWorker(worker, options);
  assert.equal(state.scans, 2);
  assert.equal(state.runs, 3);
  assert.deepEqual(state.batches.map(b => b.succeeded), [0, 1, 1]);
});

test('startup reports only counts and halts on unknown outcomes, configuration conflicts or quarantine policy', async () => {
  for (const [result, error] of [
    [{ unknown: 1 }, /reconciliation/],
    [{ succeeded: 1, code: mismatch }, { code: mismatch }],
    [{ code: 'AUDIT_WORKER_POLICY_NOT_READY' }, { code: 'AUDIT_WORKER_POLICY_NOT_READY' }],
    [{ quarantined: 1 }, /requires inspection/]
  ]) {
    const { worker, options, state } = fixture({ run: () => result });
    await assert.rejects(runAuditWorker(worker, { ...options, exitOnQuarantine: true }), error);
    assert.equal(state.scans, 1);
    assert.equal(state.runs, 1);
    const { succeeded, retried, quarantined, unknown } = { ...empty, ...result };
    assert.deepEqual(state.batches, [{ succeeded, retried, quarantined, unknown }]);
  }
});

test('startup cancellation drains only the in-flight batch and releases the loop guard', async () => {
  const { worker, state, options } = fixture({ run(n, controller) {
    controller.abort();
    return { succeeded: 1 };
  } });
  await runAuditWorker(worker, { ...options, startupDrainBatches: 10000 });
  assert.equal(state.runs, 1);
  assert.equal(state.scans, 1);
  assert.deepEqual(state.batches, [{ ...empty, succeeded: 1 }]);
  await assert.rejects(runAuditWorker(worker, { once: true }), { code: incomplete });
});
