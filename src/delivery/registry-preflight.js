'use strict';

const { canonicalStringify } = require('../integrity');
const { snapshotJson } = require('../validation');
const { code, definitionFor, kinds, results } = require('./event-registry');
const { ENVELOPE_FIELDS, envelopeHash, readStored } = require('./postgres-outbox');
const { uuid } = require('./worker-shared');

const UPGRADE = 'AUDIT_WORKER_UPGRADE_REQUIRED';
const MISMATCH = 'AUDIT_WORKER_REGISTRY_MISMATCH';
const INCOMPLETE = 'AUDIT_WORKER_REGISTRY_INCOMPLETE';
const POLICY = 'AUDIT_WORKER_POLICY_NOT_READY';
// Only our own immutable workers implement the second check under claim locks.
// Health-like fields on a user-supplied worker cannot establish that guarantee.
const strictWorkers = new WeakMap();

function startupDrainGuard(worker) {
  const overflows = strictWorkers.get(worker);
  if (!overflows) throw new TypeError('startupDrainBatches requires a native worker with strict registry checks');
  return status => overflows.has(status);
}

// No untrusted selector, source field, DB error or operator-supplied message
// crosses the supervisor boundary.
function checkConfiguration(value) {
  if (value === UPGRADE || value === MISMATCH || value === INCOMPLETE || value === POLICY) {
    throw Object.assign(new Error('Worker configuration is not ready'), { code: value });
  }
}

// A definition may no longer be installed. Check the stored envelope and
// selector before attributing that absence to configuration. This is NEVER
// authorization to sign: readStored still validates the complete capture
// against its exact definition on every preparation and delivery.
function intactSelector(source, data) {
  const text = source.intent_json;
  if (!data || Object.getPrototypeOf(data) !== Object.prototype ||
      !Object.keys(data).every(field => ENVELOPE_FIELDS.includes(field)) ||
      !code(data.eventType) || !code(data.definitionVersion) ||
      typeof data.definitionHash !== 'string' || !/^[a-f0-9]{64}$/u.test(data.definitionHash) ||
      typeof data.isPrimary !== 'boolean' || data.isPrimary !== source.is_primary ||
      uuid(data.transactionId) !== source.transaction_id || uuid(data.deliveryId) !== source.delivery_id ||
      !kinds.includes(data.kind) || !results.includes(data.result) ||
      typeof data.occurredAt !== 'string' || new Date(data.occurredAt).toISOString() !== data.occurredAt ||
      envelopeHash(3, text) !== source.content_hash) return false;
  uuid(data.correlationId);
  if (data.tenantId !== null) uuid(data.tenantId);
  const { actor } = data;
  if (!actor || Object.getPrototypeOf(actor) !== Object.prototype || !Object.hasOwn(actor, 'type')) return false;
  if (actor.type === 'anonymous') {
    if (Object.keys(actor).length !== 1) return false;
  } else {
    if (!['user', 'service', 'system', 'job'].includes(actor.type) ||
        Object.keys(actor).length !== 2 || !Object.hasOwn(actor, 'id')) return false;
    uuid(actor.id);
  }
  return canonicalStringify(snapshotJson(data, {
    maxBytes: 4096, maxNodes: 128, maxDepth: 6, rejectUnsafeKeys: true
  })) === text;
}

function registryGuard({ registryCompatibility, retentionMode, eventRegistry, policyResolver, registryScanLimit = 10000 }) {
  const registryOnly = retentionMode === 'registry-only';
  const strict = registryOnly || registryCompatibility === 'strict';
  const overflows = strict && new WeakSet();

  // Malformed/corrupt sources retain normal source validation and quarantine.
  // Only an actual configuration conflict suspends the locked claim group.
  function conflict(source) {
    if (typeof source?.intent_json !== 'string' || source.intent_json.length > 4096) return;
    try {
      const data = JSON.parse(source.intent_json);
      // Only the stable framing is known here. Never interpret, prepare or
      // sign an unknown version. A damaged frame still goes to readStored.
      if (Number.isSafeInteger(data?.version) && data.version > 3) {
        const text = source.intent_json;
        if (Buffer.byteLength(text) <= 4096 &&
            typeof data.isPrimary === 'boolean' && data.isPrimary === source.is_primary &&
            uuid(data.transactionId) === source.transaction_id && uuid(data.deliveryId) === source.delivery_id &&
            envelopeHash(data.version, text) === source.content_hash &&
            canonicalStringify(snapshotJson(data, {
              maxBytes: 4096, maxNodes: 128, maxDepth: 6, rejectUnsafeKeys: true
            })) === text) return UPGRADE;
        return;
      }
      if (!strict) return;
      if (data.version === 3) {
        try { definitionFor(eventRegistry, data); }
        catch { return intactSelector(source, data) ? MISMATCH : undefined; }
      } else if (registryOnly) {
        readStored(source, source.transaction_id);
        return MISMATCH;
      }
      if (data.policyBinding && !policyResolver) {
        readStored(source, source.transaction_id, eventRegistry);
        return POLICY;
      }
    } catch { /* Defer to the authoritative source validator. */ }
  }

  // A high-water mark bounds growth. Read at most 128 hints plus one lookahead
  // per transaction, including delayed and leased work. Selection under lock
  // must independently check every claim, including captures after this scan.
  async function health(base, page) {
    if (!strict) return Object.freeze(base);
    // Portable queues may still contain terminal hints. Allow one extra
    // page of cursor advancement and fail closed under sustained drift.
    const maxHints = registryScanLimit + 128;
    let checked = 0, examined = 0, after, upper;
    const status = (registryStatus, reason) => Object.freeze({
      ...base, ready: base.ready && registryStatus === 'compatible',
      registryReady: registryStatus === 'compatible', registryStatus, registryChecked: checked,
      ...(reason ? { code: reason } : {})
    });
    if (!base.ready) return status('unchecked');
    // The public incomplete result also covers exhaustion due to stale
    // terminal hints. Only an observed extra active row permits startup work.
    function overflow() {
      const result = status('incomplete', INCOMPLETE);
      if (base.workerReady && base.reachable) overflows.add(result);
      return result;
    }
    try {
      while (examined < maxHints) {
        // Preserve small scans on clean queues. Once stale hints appear,
        // read full pages even if only one active slot remains.
        const remaining = registryScanLimit - checked;
        const size = Math.min(128, examined === checked && remaining ? remaining : maxHints - examined);
        const result = await page(after, upper, size + 1);
        upper = result.upper;
        for (const row of result.rows.slice(0, size)) {
          examined++;
          after = row.capture_order;
          if (row.terminalHint === true) continue;
          if (checked === registryScanLimit) return overflow();
          checked++;
          const reason = conflict(row);
          if (reason) return status('incompatible', reason);
        }
        if (result.rows.length <= size) return status('compatible');
        if (checked === registryScanLimit && result.rows[size].terminalHint !== true) return overflow();
      }
      return status('incomplete', INCOMPLETE);
    } catch { return status('unchecked'); }
  }

  function sealWorker(worker) {
    if (strict) strictWorkers.set(worker, overflows);
    return Object.freeze(worker);
  }

  return { conflict, health, sealWorker };
}

module.exports = { registryGuard, checkConfiguration, startupDrainGuard };
