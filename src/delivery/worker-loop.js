'use strict';

const timers = require('node:timers/promises');
const { optionsFor } = require('../options');

const { checkConfiguration, startupDrainGuard } = require('./registry-preflight');
const active = new WeakSet();

function count(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Invalid worker count');
  return value;
}

// The caller retains ownership of close() and the pool. Never retry a failed
// operation here. Durable attempts and reconciliation belong to the worker.
async function runAuditWorker(worker, options) {
  const { signal, once = false, idleBaseMs = 1000, idleMaxMs = 30000, exitOnQuarantine = false, onBatch, startupDrainBatches } =
    optionsFor(options, ['signal', 'once', 'idleBaseMs', 'idleMaxMs', 'exitOnQuarantine', 'onBatch', 'startupDrainBatches'], 'Worker loop');
  if (typeof worker?.runOnce !== 'function' || typeof worker.health !== 'function' ||
      typeof once !== 'boolean' || typeof exitOnQuarantine !== 'boolean' ||
      (onBatch !== undefined && typeof onBatch !== 'function')) throw new TypeError('Invalid worker loop configuration');
  if ((!once || signal !== undefined) && !(signal instanceof AbortSignal)) throw new TypeError('Worker loop requires an AbortSignal');
  if (![idleBaseMs, idleMaxMs].every(Number.isSafeInteger) || idleBaseMs < 1 || idleBaseMs > idleMaxMs || idleMaxMs > 3600000) {
    throw new RangeError('Worker idle delays must be ordered between 1 and 3600000 ms');
  }
  let canDrain;
  if (startupDrainBatches !== undefined) {
    if (once || !Number.isSafeInteger(startupDrainBatches) || startupDrainBatches < 1 || startupDrainBatches > 10000) {
      throw new RangeError('startupDrainBatches requires continuous mode and an integer from 1 to 10000');
    }
    canDrain = startupDrainGuard(worker);
  }
  if (active.has(worker)) throw new Error('Worker loop already active');
  active.add(worker);
  try {
    if (signal?.aborted) return;
    async function startup(allowDrain) {
      let ready, code, drain;
      try {
        const status = await worker.health();
        ({ ready, code } = status);
        drain = allowDrain?.(status);
      } catch { throw new Error('Worker health check failed'); }
      if (drain) return true;
      checkConfiguration(code);
      if (ready !== true) throw new Error('Worker is not ready');
      return false;
    }

    async function runBatch() {
      let batch, code;
      try {
        const outcome = await worker.runOnce();
        const { succeeded, retried, quarantined, unknown } = outcome;
        code = outcome.code;
        batch = Object.freeze({ succeeded: count(succeeded), retried: count(retried),
          quarantined: count(quarantined), unknown: count(unknown) });
      } catch { throw new Error('Worker batch failed'); }
      try { await onBatch?.(batch); } catch { throw new Error('Worker reporting failed'); }
      if (batch.unknown) throw new Error('Unknown delivery outcome requires reconciliation');
      checkConfiguration(code);
      if (batch.quarantined && exitOnQuarantine) throw new Error('Quarantine requires inspection');
      return batch;
    }

    // A partial scan never grants readiness. Only opt-in native workers can
    // make bounded progress via ordinary, independently checked claims.
    // Stop early on idle or retry-only batches. An incomplete second scan
    // surfaces the existing error instead of silently extending the budget.
    if (await startup(canDrain)) {
      for (let i = 0; i < startupDrainBatches && !signal.aborted; i++) {
        const batch = await runBatch();
        if (!batch.succeeded && !batch.quarantined) break;
      }
      if (signal.aborted) return;
      await startup();
    }
    let idle = idleBaseMs;
    while (!signal?.aborted) {
      const batch = await runBatch();
      if (once || signal.aborted) return;
      if (batch.succeeded || batch.quarantined) { idle = idleBaseMs; continue; }
      try { await timers.setTimeout(idle, undefined, { signal }); }
      catch { if (signal.aborted) return; throw new Error('Worker delay failed'); }
      idle = Math.min(idle * 2, idleMaxMs);
    }
  } finally { active.delete(worker); }
}

async function summarizeQuarantine(worker, credentials, limit = 25) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new RangeError('Inspection limit must be 1 to 100');
  // Delegate authorization on every call, including on an empty queue.
  const rows = await worker.inspectQuarantine(credentials, limit);
  if (!Array.isArray(rows) || rows.length > limit) throw new Error('Invalid quarantine sample');
  let attempts = 0, recoveries = 0;
  for (const row of rows) {
    attempts = count(attempts + count(row.attempts));
    recoveries = count(recoveries + count(row.recoveries));
  }
  return Object.freeze({ sampled: rows.length, limitReached: rows.length === limit, attempts, recoveries });
}

module.exports = { runAuditWorker, summarizeQuarantine };
