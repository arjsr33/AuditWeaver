'use strict';

const { canonicalStringify } = require('../integrity');
const { snapshotJson } = require('../validation');
const { code, definitionFor, kinds, results } = require('./event-registry');
const { envelopeHash, readStored } = require('./postgres-outbox');
const { uuid } = require('./worker-shared');

const MISMATCH = 'AUDIT_WORKER_REGISTRY_MISMATCH';
const INCOMPLETE = 'AUDIT_WORKER_REGISTRY_INCOMPLETE';
const POLICY = 'AUDIT_WORKER_POLICY_NOT_READY';

// No untrusted selector, source field, DB error or operator-supplied message
// crosses the supervisor boundary.
function checkConfiguration(value) {
  if (value === MISMATCH || value === INCOMPLETE || value === POLICY) {
    throw Object.assign(new Error('Worker configuration is not ready'), { code: value });
  }
}

// A definition may no longer be installed. Check the stored envelope and
// selector before attributing that absence to configuration. This is NEVER
// authorization to sign: readStored still validates the complete capture
// against its exact definition on every preparation and delivery.
function intactSelector(source, data) {
  const text = source.intent_json;
  if (!code(data.eventType) || !code(data.definitionVersion) ||
      typeof data.definitionHash !== 'string' || !/^[a-f0-9]{64}$/u.test(data.definitionHash) ||
      typeof data.isPrimary !== 'boolean' || data.isPrimary !== source.is_primary ||
      uuid(data.transactionId) !== source.transaction_id || uuid(data.deliveryId) !== source.delivery_id ||
      !kinds.includes(data.kind) || !results.includes(data.result) ||
      typeof data.occurredAt !== 'string' || new Date(data.occurredAt).toISOString() !== data.occurredAt ||
      envelopeHash(3, text) !== source.content_hash) return false;
  uuid(data.correlationId);
  if (data.tenantId !== null) uuid(data.tenantId);
  if (data.actor.type !== 'anonymous') uuid(data.actor.id);
  return canonicalStringify(snapshotJson(data, {
    maxBytes: 4096, maxNodes: 128, maxDepth: 6, rejectUnsafeKeys: true
  })) === text;
}

function registryGuard({ registryCompatibility, retentionMode, eventRegistry, policyResolver, registryScanLimit = 10000 }) {
  const registryOnly = retentionMode === 'registry-only';
  const strict = registryOnly || registryCompatibility === 'strict';

  // Malformed/corrupt sources retain normal source validation and quarantine.
  // Only an actual configuration conflict suspends the locked claim group.
  function conflict(source) {
    if (!strict || typeof source?.intent_json !== 'string' || source.intent_json.length > 4096) return;
    try {
      const data = JSON.parse(source.intent_json);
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
    let checked = 0, after, upper;
    const status = (registryStatus, reason) => Object.freeze({
      ...base, ready: base.ready && registryStatus === 'compatible',
      registryReady: registryStatus === 'compatible', registryStatus, registryChecked: checked,
      ...(reason ? { code: reason } : {})
    });
    if (!base.ready) return status('unchecked');
    try {
      while (checked < registryScanLimit) {
        const size = Math.min(128, registryScanLimit - checked);
        const result = await page(after, upper, size + 1);
        upper = result.upper;
        for (const row of result.rows.slice(0, size)) {
          checked++;
          const reason = conflict(row);
          if (reason) return status('incompatible', reason);
          after = row.capture_order;
        }
        if (result.rows.length <= size) return status('compatible');
      }
      return status('incomplete', INCOMPLETE);
    } catch { return status('unchecked'); }
  }

  return { conflict, health };
}

module.exports = { registryGuard, checkConfiguration };
