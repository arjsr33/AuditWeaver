'use strict';

const { createHmac } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { optionsFor } = require('../options');
const { deepFreeze } = require('../validation');
const { eventColumns } = require('../transports/shared');
const { deliveryKeys, createWorkerCore, NONRETRYABLE, uuid } = require('../delivery/worker-shared');
const { createStore, connectionKeys, initialization } = require('./store');
const { operations } = require('./worker-operations');

const workerKeys = [...new Set([...connectionKeys, ...deliveryKeys, 'outboxTableName',
  'auditTableName', 'progressTableName', 'streamTableName'])];
const { registryGuard } = require('../delivery/registry-preflight');
const failures = new WeakSet();
const publicCodes = new Set([...NONRETRYABLE, 'AUDIT_WORKER_REARMED', 'AUDIT_WORKER_DELIVERY_FAILED',
  'AUDIT_WORKER_POLICY_NOT_READY', 'AUDIT_WORKER_EXHAUSTED', 'AUDIT_WORKER_STREAM_INVALID',
  'AUDIT_WORKER_LEASE_LOST', 'AUDIT_WORKER_TRANSACTION_UNKNOWN']);
function failure(code, status = 'failed') {
  const error = Object.assign(new Error('Outbox delivery did not complete as requested'), { code, status });
  failures.add(error);
  return Object.freeze(error);
}

function projectCode(code) {
  return code === null || publicCodes.has(code) ? code : 'AUDIT_WORKER_DELIVERY_FAILED';
}

function indexed(rows) {
  return new Map(rows.map(row => [row.delivery_id, row]));
}

function createWorker(engine, input = {}) {
  const options = optionsFor(input, workerKeys, 'Outbox worker');
  return workerForStore(engine, options, createStore(engine, options));
}

function workerForStore(engine, options, store) {
  const { key, keyId, streamId, policyResolver, authorizeRecovery, warnPending, maxEvents, maxBytes,
    maxAttempts, leaseMs, maxElapsedMs, groupLimit, clock, preparer, prepareClaim, preparedContent,
    verifyDeliveredJson, signBatch, retryTime, validHead, receipt: makeReceipt } = createWorkerCore(options, failure, failures);
  const registry = registryGuard(options);
  let streamFault = false, queueFault = false, closed = false, running = null, unknownOutcomes = 0;
  const now = options.now ? async () => new Date(clock()) : tx => tx.now();
  const invalidStream = () => failure('AUDIT_WORKER_STREAM_INVALID');
  const lostLease = () => failure('AUDIT_WORKER_LEASE_LOST', 'unknown');
  const isError = (error, code) => failures.has(error) && error.code === code;
  function receipt(row) {
    uuid(row.delivery_id);
    if (!['pending', 'quarantined', 'succeeded'].includes(row.status) ||
        !Number.isSafeInteger(row.attempts) || row.attempts < 1) throw failure('AUDIT_WORKER_SOURCE_INVALID');
    return makeReceipt({ ...row, last_code: projectCode(row.last_code) });
  }

  // Only this private worker's database-only transactions can be retried. A lost
  // commit acknowledgement always goes through reconciliation, never this loop.
  async function transaction(work, settings = {}, retries = 8) {
    for (let attempt = 0;; attempt++) {
      try { return await store.transaction(work, settings); }
      catch (error) {
        if (failures.has(error)) throw error;
        if (error?.status === 'unknown') throw failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown');
        if (error?.code !== 'AUDIT_STORE_BUSY') throw failure('AUDIT_WORKER_DELIVERY_FAILED');
        if (attempt >= retries) throw failure('AUDIT_WORKER_BUSY');
        await delay(Math.min(100, 2 ** attempt) + attempt);
      }
    }
  }

  async function refresh() {
    try { await policyResolver?.ready(); }
    catch { throw failure('AUDIT_WORKER_POLICY_NOT_READY', 'unknown'); }
  }

  // Acquire the stream mutex before creating a genesis or advancing a head.
  // SQL readers hold the existing head lock until they verify its predecessor.
  // MongoDB sees both documents in a single snapshot, including for health().
  // SQL Server may lock different keys on the nonclustered scheduling index
  // and clustered queue. READPAST alone cannot prevent conversion deadlocks
  // during a concurrent UPDATE. Take the generation mutex before either scan.
  async function beforeQueue(tx) {
    if (engine === 'mssql') await tx.lock('stream');
  }

  async function streamHead(tx, writing = false) {
    if (writing && engine !== 'mssql') await tx.lock('stream');
    const where = { stream_id: streamId };
    const readHead = async () => (await tx.find('stream', where, { lock: true, limit: 1 }))[0];
    let head = await readHead();
    if (!head) {
      const [orphan] = await tx.find('audit', where, { limit: 1, maxEventBytes: 131072 });
      if (orphan) {
        // A different worker could have established the first head between reads.
        head = await readHead();
        if (!head) throw invalidStream();
      }
    }
    if (!head) return { sequence: 0, hash: null, exists: false };
    const [previous] = head.last_event_id ? await tx.find('audit', { event_id: head.last_event_id }, { limit: 1, maxEventBytes: 131072 }) : [];
    if (head.stream_id !== streamId || !validHead({ ...head, event_json: previous?.event_json }) ||
        (head.sequence_number && (previous.stream_id !== streamId || previous.sequence_number !== head.sequence_number))) {
      throw invalidStream();
    }
    return { sequence: head.sequence_number, hash: head.event_hash, exists: true };
  }

  // The source digest authenticates identity by comparison with the immutable
  // source. Separately authenticate persisted preparation (including createdAt)
  // across process restarts. A failed comparison never produces a new MAC.
  function preparationMac(id, digest, content) {
    return createHmac('sha256', key).update('auditweaver:prepared:v1\0').update(id)
      .update(digest).update(content).digest('hex');
  }

  function intact(row) {
    if (row.prepared_json === null) {
      return row.prepared_hash === null && ['AUDIT_WORKER_SOURCE_INVALID', 'AUDIT_WORKER_POLICY_NOT_READY',
        'AUDIT_WORKER_CAPACITY_EXCEEDED'].includes(row.last_code);
    }
    return typeof row.prepared_json === 'string' && row.prepared_json.length <= 131072 &&
      preparationMac(row.delivery_id, row.content_hash, row.prepared_json) === row.prepared_hash;
  }

  async function validate(source, row, timestamp, item) {
    if (!source || row.content_hash !== source.content_hash) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    if (!intact(row)) throw failure('AUDIT_WORKER_PREPARED_INVALID');
    return preparedContent(source, row, timestamp.toISOString(), item);
  }

  async function replace(tx, rows) {
    if (rows.length && await tx.replaceMany('progress', rows) !== rows.length) throw lostLease();
  }

  async function lockedRows(tx, ids, selected) {
    const where = { delivery_id: ids };
    const settings = { lock: true, order: ['delivery_id'], limit: ids.length };
    const queue = selected || await tx.find('queue', where, settings);
    const sources = await tx.find('outbox', where, settings);
    const progress = await tx.find('progress', where, settings);
    return { queue: indexed(queue), sources: indexed(sources), progress: indexed(progress) };
  }

  async function single(tx, id) {
    const { queue, sources, progress } = await lockedRows(tx, [id]);
    return { queued: queue.get(id), source: sources.get(id), row: progress.get(id) };
  }

  function newProgress(item, previous, until) {
    const { deliveryId, digest, token, record } = item;
    const content = previous?.prepared_json ?? record.content;
    const mac = previous?.prepared_json != null ? previous.prepared_hash :
      content === null ? null : preparationMac(deliveryId, digest, content);
    return {
      delivery_id: deliveryId, content_hash: previous?.content_hash ?? digest,
      attempts: record.attempts, status: record.status, last_code: record.code,
      prior_attempts: previous?.prior_attempts ?? 0, recoveries: previous?.recoveries ?? 0,
      started_at: new Date(record.startedAt), next_attempt_at: new Date(record.retryAt),
      lease_token: token, lease_until: token ? until : null, prepared_json: content, prepared_hash: mac,
      event_id: null, event_hash: null, stream_id: null, sequence_number: null, delivered_at: null,
      last_recovery_at: previous?.last_recovery_at ?? null
    };
  }

  async function claim(bytes, slots, checkStream) {
    let admitted = 0;
    try {
      return await transaction(async tx => {
        admitted = 0;
        await beforeQueue(tx);
        const timestamp = await now(tx);
        const selected = await tx.find('queue', { available_at: { lte: timestamp } },
          { order: ['capture_order'], limit: Math.min(slots, groupLimit), lock: true, skipLocked: true });
        if (!selected.length) {
          if (checkStream) await streamHead(tx);
          return { items: [] };
        }
        const ids = selected.map(row => uuid(row.delivery_id));
        const { sources, progress } = await lockedRows(tx, ids, selected);
        if (checkStream) await streamHead(tx);
        let remaining = bytes, conflicts = 0;
        const items = [], drop = [], leases = [], deferred = new Map();
        function defer(id, instant) {
          const at = instant.getTime();
          if (!deferred.has(at)) deferred.set(at, []);
          deferred.get(at).push(id);
        }
        for (const queued of selected) {
          const id = queued.delivery_id, source = sources.get(id), previous = progress.get(id);
          // Queue rows are scheduling hints. Remove only rows proven to be
          // terminal or genuinely orphaned under these same locks/snapshot.
          if (previous?.status === 'succeeded' || previous?.status === 'quarantined' || (!source && !previous)) {
            drop.push(id);
            continue;
          }
          if (!source || source.capture_order !== queued.capture_order || (previous && previous.status !== 'pending')) {
            // Preserve disputed live work for an authorized repair. Move it
            // aside so it cannot abort unrelated claims behind it.
            defer(id, new Date(+timestamp + leaseMs));
            conflicts++;
            continue;
          }
          if (previous && (previous.next_attempt_at > timestamp || previous.lease_until > timestamp)) {
            defer(id, new Date(Math.max(+previous.next_attempt_at, +previous.lease_until)));
            continue;
          }
          const code = registry.conflict(source);
          if (code) return { code };
          const item = await prepareClaim(source, previous, timestamp.toISOString(), remaining);
          if (!item) break;
          if (previous && !intact(previous)) {
            item.record.content = previous.prepared_json;
            item.expected = item.token = null;
            item.record.status = 'quarantined';
            item.record.code = 'AUDIT_WORKER_PREPARED_INVALID';
          }
          remaining -= item.bytes;
          items.push(item);
          if (item.token) leases.push(id);
          else if (item.record.status === 'quarantined') drop.push(id);
          else defer(id, new Date(item.record.retryAt));
        }
        admitted = items.length;
        const until = new Date(+(await now(tx)) + leaseMs);
        const inserts = [], updates = [];
        for (const item of items) {
          const previous = progress.get(item.deliveryId);
          const row = newProgress(item, previous, until);
          (previous ? updates : inserts).push(row);
          if (!item.token) item.receipt = receipt(row);
        }
        if (inserts.length) await tx.insert('progress', inserts);
        await replace(tx, updates);
        if (drop.length && await tx.remove('queue', { delivery_id: drop }) !== drop.length) throw lostLease();
        if (leases.length) deferred.set(+until, [...(deferred.get(+until) || []), ...leases]);
        for (const [at, keys] of deferred) {
          if (await tx.update('queue', { delivery_id: keys }, { available_at: new Date(at) }) !== keys.length) throw lostLease();
        }
        return { items, conflicts, advanced: drop.length > 0 || deferred.size > 0 };
      });
    } catch (error) {
      if (isError(error, 'AUDIT_WORKER_STREAM_INVALID')) streamFault = true;
      return { unknown: admitted || 1 };
    }
  }

  function success(row, event, timestamp) {
    if (row.delivery_id !== event.eventId) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    return { ...row, status: 'succeeded', lease_token: null, lease_until: null, last_code: null,
      event_id: event.eventId, event_hash: event.integrity.hash, stream_id: streamId,
      sequence_number: event.integrity.sequence, delivered_at: timestamp };
  }

  async function existingEvent(tx, id, content) {
    const [stored] = await tx.find('audit', { event_id: id }, { limit: 1, maxEventBytes: 131072 });
    if (!stored) return null;
    const event = verifyDeliveredJson(stored.event_json, content);
    if (!event || event.eventId !== id || stored.stream_id !== streamId ||
        stored.sequence_number !== event.integrity.sequence) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    return event;
  }

  async function verifiedReceipt(tx, row, source) {
    const unsigned = await validate(source, row, await now(tx));
    const event = await existingEvent(tx, row.delivery_id, unsigned);
    if (!event || row.event_id !== event.eventId || row.stream_id !== streamId ||
        row.event_hash !== event.integrity.hash || row.sequence_number !== event.integrity.sequence) {
      throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    }
    return receipt(row);
  }

  async function deliver(items) {
    return transaction(async tx => {
      await beforeQueue(tx);
      const ids = items.map(item => item.deliveryId);
      const { queue, progress, sources } = await lockedRows(tx, ids);
      const head = await streamHead(tx, true);
      const unsigned = [], timestamp = await now(tx);
      try {
        for (const item of items) {
          const id = item.deliveryId, row = progress.get(id), source = sources.get(id);
          if (!row || row.status !== 'pending' || row.lease_token !== item.token || !row.lease_until ||
              row.lease_until <= timestamp || !queue.has(id) || source?.capture_order !== queue.get(id).capture_order) {
            throw lostLease();
          }
          unsigned.push(await validate(source, row, timestamp, item));
        }
      } catch (error) {
        if (items.length > 1) throw failure('AUDIT_WORKER_ISOLATE');
        throw error;
      }
      const [duplicate] = await tx.find('audit', { event_id: ids }, { limit: 1, maxEventBytes: 131072 });
      let events;
      if (duplicate) {
        if (items.length > 1) throw failure('AUDIT_WORKER_ISOLATE');
        const existing = await existingEvent(tx, ids[0], unsigned[0]);
        if (!existing || existing.integrity.sequence > head.sequence) throw invalidStream();
        events = [existing];
      } else {
        if (!Number.isSafeInteger(head.sequence + ids.length)) throw invalidStream();
        events = signBatch(unsigned, head);
        await tx.insert('audit', events.map(eventColumns));
        const last = events.at(-1);
        const patch = { event_hash: last.integrity.hash, last_event_id: last.eventId, sequence_number: last.integrity.sequence };
        if (head.exists) {
          const changed = await tx.update('stream', { stream_id: streamId, sequence_number: head.sequence, key_id: keyId }, patch);
          if (changed !== 1) throw invalidStream();
        } else await tx.insert('stream', { stream_id: streamId, key_id: keyId, ...patch });
      }
      const rows = events.map((event, index) => success(progress.get(ids[index]), event, timestamp));
      await replace(tx, rows);
      if (await tx.remove('queue', { delivery_id: ids }) !== items.length) throw lostLease();
      return rows.map(receipt);
    });
  }

  async function reconcile(id) {
    uuid(id);
    await refresh();
    return transaction(async tx => {
      await beforeQueue(tx);
      const { source, row } = await single(tx, id);
      if (!row || !source) return Object.freeze({ deliveryId: id, status: 'not_observed' });
      return row.status === 'succeeded' ? verifiedReceipt(tx, row, source) : receipt(row);
    });
  }

  // Re-read under the same row locks used by delivery. If the commit acknowledgement
  // was lost, a succeeded receipt must still match both source and signed evidence.
  async function settle(item, error) {
    return transaction(async tx => {
      await beforeQueue(tx);
      const { row, source, queued } = await single(tx, item.deliveryId);
      if (row?.status === 'succeeded') return verifiedReceipt(tx, row, source);
      if (!queued || !row || row.status !== 'pending' || row.lease_token !== item.token) throw lostLease();
      const timestamp = await now(tx);
      const code = projectCode(failures.has(error) ? error.code : 'AUDIT_WORKER_DELIVERY_FAILED');
      const exhausted = NONRETRYABLE.has(code) || row.attempts >= maxAttempts || timestamp - row.started_at >= maxElapsedMs;
      const next = exhausted ? timestamp : new Date(retryTime(timestamp.toISOString(), row.attempts));
      const saved = { ...row, lease_token: null, lease_until: null, last_code: code, next_attempt_at: next,
        status: exhausted ? 'quarantined' : 'pending' };
      await replace(tx, [saved]);
      const where = { delivery_id: row.delivery_id };
      const changed = exhausted ? await tx.remove('queue', where) : await tx.update('queue', where, { available_at: next });
      if (changed !== 1) throw lostLease();
      return receipt(saved);
    });
  }

  async function complete(items) {
    if (!items.length) return [];
    try { return await deliver(items); }
    catch (error) {
      if (isError(error, 'AUDIT_WORKER_STREAM_INVALID')) { streamFault = true; return []; }
      const outcomes = [];
      for (const item of items) {
        if (isError(error, 'AUDIT_WORKER_ISOLATE') && items.length > 1) {
          outcomes.push(...await complete([item]));
          if (streamFault) break;
        } else {
          try { outcomes.push(await settle(item, error)); }
          catch { outcomes.push(null); }
        }
      }
      return outcomes;
    }
  }

  async function execute() {
    const result = { succeeded: 0, retried: 0, quarantined: 0, unknown: 0, bytes: 0, receipts: [] };
    if (streamFault) return deepFreeze({ ...result, unknown: 1 });
    try { await refresh(); }
    catch { return deepFreeze({ ...result, unknown: 1 }); }
    // A maintenance-only slice should not look like an empty queue. Cap
    // extra claims even if concurrent writers continually add stale entries.
    let slots = maxEvents, maintenance = 4;
    while (slots && result.bytes < maxBytes && !streamFault) {
      const { code, items, unknown, conflicts, advanced } = await claim(maxBytes - result.bytes, slots, slots === maxEvents);
      if (code) { result.code = code; break; }
      if (unknown) { result.unknown += unknown; break; }
      if (conflicts) { queueFault = true; result.unknown += conflicts; }
      if (!items.length) {
        if (advanced && maintenance-- > 0) continue;
        break;
      }
      slots -= items.length;
      const delivered = await complete(items.filter(item => item.token));
      let index = 0;
      for (const item of items) {
        result.bytes += item.bytes;
        const outcome = item.token ? delivered[index++] : item.receipt;
        if (!outcome) { result.unknown++; continue; }
        result[outcome.status === 'pending' ? 'retried' : outcome.status]++;
        result.receipts.push(outcome);
      }
    }
    return deepFreeze(result);
  }

  function registryPage(after, upper, size) {
    return transaction(async tx => {
      upper ??= (await tx.find('queue', {}, { order: ['-capture_order'], limit: 1 }))[0]?.capture_order;
      if (upper === undefined) return { rows: [] };
      const queue = await tx.find('queue', { capture_order: { lte: upper } },
        { order: ['capture_order'], after: after === undefined ? undefined : [after], limit: size });
      if (!queue.length) return { rows: [] };
      const ids = queue.map(row => row.delivery_id);
      const sources = indexed(await tx.find('outbox', { delivery_id: ids }, { limit: ids.length }));
      const terminal = indexed(await tx.find('progress', {
        delivery_id: ids, status: ['succeeded', 'quarantined']
      }, { limit: ids.length }));
      // Only confirmed terminal progress can exempt a hint from the active
      // scan. Never infer terminal status from a missing or malformed source.
      const rows = queue.map(row => ({
        ...sources.get(row.delivery_id), capture_order: row.capture_order, terminalHint: terminal.has(row.delivery_id)
      }));
      return { upper, rows };
    }, { readOnly: true });
  }

  async function health() {
    let reachable = false, workerReady = false;
    try {
      ({ reachable, workerReady } = await store.readiness());
      if (workerReady && !closed && !streamFault && !queueFault) {
        await transaction(tx => streamHead(tx));
        await refresh();
        return registry.health({ reachable, workerReady, ready: true }, registryPage);
      }
    } catch (error) {
      if (isError(error, 'AUDIT_WORKER_STREAM_INVALID')) streamFault = true;
    }
    return registry.health({ reachable, workerReady, ready: false }, registryPage);
  }

  async function recover(id, credentials) {
    await allow('recover', credentials);
    uuid(id);
    await refresh();
    return transaction(async tx => {
      await beforeQueue(tx);
      const { source, row, queued } = await single(tx, id);
      if (!source || !row || row.status !== 'quarantined' || row.lease_token || row.recoveries >= 100 ||
          source.content_hash !== row.content_hash) throw failure('AUDIT_WORKER_RECOVERY_REJECTED');
      const code = registry.conflict(source);
      if (code) throw failure(code);
      const instant = await now(tx);
      const content = await validate(source, row, instant);
      if (Buffer.byteLength(content) + 512 > maxBytes) throw failure('AUDIT_WORKER_CAPACITY_EXCEEDED');
      const head = await streamHead(tx, true);
      const event = await existingEvent(tx, id, content);
      if (queued) await tx.remove('queue', { delivery_id: id });
      if (event) {
        if (event.integrity.sequence > head.sequence) throw invalidStream();
        const saved = success(row, event, instant);
        await replace(tx, [saved]);
        return receipt(saved);
      }
      const saved = { ...row, status: 'pending', prior_attempts: row.prior_attempts + row.attempts,
        attempts: 1, recoveries: row.recoveries + 1, last_recovery_at: instant, started_at: instant,
        next_attempt_at: instant, last_code: 'AUDIT_WORKER_REARMED', prepared_json: content,
        prepared_hash: preparationMac(id, row.content_hash, content) };
      await replace(tx, [saved]);
      await tx.insert('queue', { delivery_id: id, capture_order: source.capture_order, available_at: instant });
      return receipt(saved);
    });
  }

  async function allow(action, credentials) {
    if (closed) throw failure('AUDIT_WORKER_CLOSED');
    try { if (await authorizeRecovery?.(action, credentials) === true) return; }
    catch { /* Deny on authorization failure. */ }
    throw failure('AUDIT_WORKER_FORBIDDEN');
  }

  return registry.sealWorker({
    ...initialization(engine, store, 'worker'), health, recover, reconcile,
    ...operations({ transaction, failure, allow, now, warnPending, unknown: () => unknownOutcomes, projectCode,
      // Only SQL has a separate short lock wait. MongoDB applies the tighter
      // timeout to full commands and commit. Keep explicit settings intact.
      repairLockTimeoutMs: engine === 'mongodb' ? options.lockTimeoutMs ?? options.statementTimeoutMs ?? 5000 : 25,
      beforeQueue, engine, onRepaired: () => { queueFault = false; } }),
    runOnce() {
      if (closed) return Promise.reject(failure('AUDIT_WORKER_CLOSED'));
      if (running) return Promise.reject(failure('AUDIT_WORKER_BACKPRESSURE'));
      running = execute().then(result => { unknownOutcomes += result.unknown; return result; })
        .finally(() => { running = null; });
      return running;
    },
    async close() { closed = true; if (running) await running; await preparer.close(); }
  });
}

module.exports = { createWorker, workerKeys, workerForStore };
