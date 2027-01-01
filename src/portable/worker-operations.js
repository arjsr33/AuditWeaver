'use strict';

const { optionsFor } = require('../options');
const { deepFreeze } = require('../validation');
const { uuid, limit } = require('../delivery/worker-shared');

const PAGE = 128;
const index = rows => new Map(rows.map(row => [row.delivery_id, row]));
const ids = rows => rows.map(row => row.delivery_id);

// Bound both memory and each pass through a growing table. These are operating
// statistics: SQL READ COMMITTED readers can observe concurrent state transitions.
async function pages(tx, entity, key, where, visit) {
  const [last] = await tx.find(entity, where, { order: ['-' + key], limit: 1 });
  if (!last) return;
  const filter = { ...where, [key]: { lte: last[key] } };
  let after;
  for (;;) {
    const rows = await tx.find(entity, filter, { order: [key], after, limit: PAGE });
    if (!rows.length) return;
    await visit(rows);
    if (rows.length < PAGE || rows.at(-1)[key] === last[key]) return;
    after = [rows.at(-1)[key]];
  }
}

function operations({ transaction, failure, allow, now, warnPending, unknown, projectCode, engine, repairLockTimeoutMs, beforeQueue, onRepaired }) {
  let previousPending = null;
  const summary = (stats, oldest, stamp) => ({
    ...stats, oldestPendingMs: oldest === Infinity ? null : Math.max(0, stamp - oldest),
    capacityWarning: stats.pending >= warnPending, unknownOutcomes: unknown()
  });

  async function backlog() {
    return transaction(async tx => {
      const stamp = await now(tx);
      let pending = 0, quarantined = 0, oldest = Infinity;
      await pages(tx, 'queue', 'capture_order', {}, async rows => {
        const sources = await tx.find('outbox', { delivery_id: ids(rows) }, { limit: rows.length });
        pending += sources.length;
        for (const row of sources) oldest = Math.min(oldest, +row.captured_at);
      });
      await pages(tx, 'progress', 'delivery_id', { status: 'quarantined' }, rows => { quarantined += rows.length; });
      return Object.freeze(summary({ pending, quarantined }, oldest, stamp));
    }, { readOnly: true });
  }

  async function metrics() {
    const result = await transaction(async tx => {
      const stamp = await now(tx);
      let oldest = Infinity, latency = 0, aged = 0;
      const stats = { retained: 0, sourceBytes: 0, pending: 0, quarantined: 0, succeeded: 0,
        unagedSucceeded: 0, attempts: 0, retries: 0, recoveries: 0 };
      await pages(tx, 'outbox', 'capture_order', {}, async rows => {
        const progress = index(await tx.find('progress', { delivery_id: ids(rows) }, { limit: rows.length }));
        for (const source of rows) {
          stats.retained++;
          stats.sourceBytes += source.intent_bytes;
          const row = progress.get(source.delivery_id);
          if (!row || row.status === 'pending') {
            stats.pending++;
            oldest = Math.min(oldest, +source.captured_at);
          }
          if (!row) continue;
          if (row.status === 'quarantined') stats.quarantined++;
          if (row.status === 'succeeded') {
            stats.succeeded++;
            if (row.delivered_at === null) stats.unagedSucceeded++;
            else { latency += Math.max(0, row.delivered_at - source.captured_at); aged++; }
          }
          const attempts = row.attempts + row.prior_attempts - (row.last_code === 'AUDIT_WORKER_REARMED' ? 1 : 0);
          stats.attempts += attempts;
          stats.retries += Math.max(0, attempts - 1);
          stats.recoveries += row.recoveries;
        }
      });
      return { ...summary(stats, oldest, stamp), meanDeliveryMs: aged ? latency / aged : null };
    }, { readOnly: true });
    const pendingDelta = previousPending === null ? null : result.pending - previousPending;
    previousPending = result.pending;
    return Object.freeze({ ...result, pendingDelta });
  }

  async function inspectQuarantine(credentials, count = 25) {
    await allow('inspect', credentials);
    limit(count, 1, 100);
    return transaction(async tx => {
      const rows = await tx.find('progress', { status: 'quarantined' },
        { order: ['next_attempt_at', 'delivery_id'], limit: count });
      return deepFreeze(rows.map(row => ({
        deliveryId: uuid(row.delivery_id), attempts: limit(row.prior_attempts + row.attempts, 1, Number.MAX_SAFE_INTEGER),
        recoveries: limit(row.recoveries, 0, 100), code: projectCode(row.last_code),
        quarantinedAt: row.next_attempt_at.toISOString()
      })));
    }, { readOnly: true });
  }

  // Scan bounded keyset windows of BOTH tables to detect even an empty or
  // entirely orphaned queue. Dry runs never advance the real repair cursors.
  const cursors = [{}, {}];
  async function repairQueue(credentials, input = {}) {
    await allow('recover', credentials);
    const { limit: size = 250, dryRun = false } = optionsFor(input, ['limit', 'dryRun'], 'Worker queue repair');
    limit(size, 1, 1000);
    if (typeof dryRun !== 'boolean') throw new TypeError('dryRun requires a boolean');
    const current = cursors[Number(dryRun)];
    const empty = { stale: 0, missing: 0, repaired: 0, pruned: 0, mayHaveMore: true, dryRun };
    try {
      const { result, next } = await transaction(async tx => {
        // One transaction, one shared timeout failure budget. On a conflict roll
        // back both phases and leave both cursors at their original positions.
        // Queue and source scans can finish on different passes. Carry any
        // unresolved lock or collision to the end of BOTH scans. A final
        // pass with no local blockers must still schedule a full revisit.
        await beforeQueue(tx);
        let revisit = current.revisit ?? false, probes = 16;
        const ms = engine === 'mssql';
        const timedOut = error => ms && error?.number === 1222;
        async function window(entity) {
          if (current[entity] === null) return [];
          const settings = { order: ['capture_order'], after: current[entity], limit: size + 1 };
          try { return await tx.find(entity, {}, { ...settings, nowait: ms }); }
          catch (error) {
            if (!timedOut(error)) throw error;
            revisit = true;
            return tx.find(entity, {}, { ...settings, skipLocked: true });
          }
        }
        const queued = await window('queue'), sources = await window('outbox');
        const q = queued.slice(0, size), s = sources.slice(0, size);
        const queue = queued.length > size ? [q.at(-1).capture_order] : null;
        const outbox = sources.length > size ? [s.at(-1).capture_order] : null;
        const stale = new Set(), missing = [];

        // A skipped key is not proof of absence. Confirm omitted keys with
        // committed reads. SQL Server can also block a reader, so subdivide
        // failed NOWAIT probes with one shared budget, skipping uncertainty.
        async function locked(entity, keys, key = 'delivery_id') {
          const rows = await tx.find(entity, { [key]: keys },
            { order: ['delivery_id'], lock: true, skipLocked: true, limit: PAGE });
          const present = new Map(rows.map(row => [row[key], row]));
          const busy = new Set();
          async function confirm(absent) {
            if (!absent.length || engine === 'mongodb') return;
            if (!probes) {
              for (const value of absent) busy.add(value);
              return;
            }
            try {
              const observed = await tx.find(entity, { [key]: absent }, { limit: PAGE, nowait: ms });
              for (const row of observed) busy.add(row[key]);
            } catch (error) {
              if (!timedOut(error)) throw error;
              probes--;
              if (absent.length === 1) busy.add(absent[0]);
              else {
                const mid = Math.floor(absent.length / 2);
                await confirm(absent.slice(0, mid));
                await confirm(absent.slice(mid));
              }
            }
          }
          await confirm(keys.filter(k => !present.has(k)));
          if (busy.size) revisit = true;
          return { present, busy };
        }
        for (let i = 0; i < q.length; i += PAGE) {
          const keys = ids(q.slice(i, i + PAGE));
          const candidates = await locked('queue', keys);
          const source = await locked('outbox', keys);
          const progress = await locked('progress', keys);
          const remove = [];
          for (const [id, row] of candidates.present) {
            if (source.busy.has(id) || progress.busy.has(id)) continue;
            const original = source.present.get(id), state = progress.present.get(id);
            const terminal = state?.status === 'succeeded' || state?.status === 'quarantined';
            if (state && !terminal && (state.status !== 'pending' || !original)) {
              revisit = true;
              continue;
            }
            if (terminal || original?.capture_order !== row.capture_order) {
              stale.add(id);
              remove.push(id);
            }
          }
          if (!dryRun && remove.length && await tx.remove('queue', { delivery_id: remove }) !== remove.length) {
            throw failure('AUDIT_WORKER_BUSY');
          }
        }

        for (let i = 0; i < s.length; i += PAGE) {
          const batch = s.slice(i, i + PAGE), keys = ids(batch);
          const active = await locked('queue', keys);
          const occupied = await locked('queue', batch.map(row => row.capture_order), 'capture_order');
          const candidates = await locked('outbox', keys);
          const progress = await locked('progress', keys);
          for (const [id, row] of candidates.present) {
            const order = row.capture_order;
            if (active.busy.has(id) || occupied.busy.has(order) || progress.busy.has(id)) continue;
            const state = progress.present.get(id);
            if ((state && state.status !== 'pending') || active.present.get(id)?.capture_order === order) continue;
            if (!dryRun && (occupied.present.has(order) || active.present.has(id))) {
              revisit = true;
              continue;
            }
            missing.push({ delivery_id: id, capture_order: order,
              available_at: state ? new Date(Math.max(+state.next_attempt_at, +state.lease_until)) : new Date(0) });
          }
        }
        if (!dryRun) {
          for (let i = 0; i < missing.length; i += PAGE) await tx.insert('queue', missing.slice(i, i + PAGE));
        }
        const more = Boolean(queue || outbox);
        return { result: { stale: stale.size, missing: missing.length, repaired: dryRun ? 0 : missing.length,
          pruned: dryRun ? 0 : stale.size, mayHaveMore: revisit || more, dryRun },
        next: more ? { queue, outbox, revisit } : {} };
      }, { lockTimeoutMs: repairLockTimeoutMs }, 0);
      cursors[Number(dryRun)] = next;
      if (!dryRun && !result.mayHaveMore) onRepaired();
      return Object.freeze(result);
    } catch (error) {
      if (error?.code === 'AUDIT_WORKER_BUSY') return Object.freeze(empty);
      throw error;
    }
  }

  return { metrics, backlog, inspectQuarantine, repairQueue };
}

module.exports = { operations };
