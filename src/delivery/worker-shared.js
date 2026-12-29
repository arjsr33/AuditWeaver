'use strict';

const { randomUUID } = require('node:crypto');
const { createEventPreparer } = require('./prepare-event');
const { calculateHash, canonicalStringify, verifyEvent } = require('../integrity');
const { keyBuffer, snapshotJson, deepFreeze, text } = require('../validation');
const { dateValue } = require('../transports/shared');
const { readStored } = require('./postgres-outbox');
const { assertRegistry } = require('./event-registry');
const { isOutboxPolicyResolver, isOutboxPolicyError } = require('./policy-bound-outbox');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const NONRETRYABLE = new Set(['AUDIT_WORKER_SOURCE_INVALID', 'AUDIT_WORKER_PREPARED_INVALID',
  'AUDIT_WORKER_IDENTITY_MISMATCH', 'AUDIT_WORKER_CAPACITY_EXCEEDED']);

function limit(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new TypeError('Worker limits require bounded positive integers');
  return value;
}

function uuid(value) {
  if (typeof value !== 'string' || !UUID.test(value)) throw new TypeError('Worker identities require lowercase opaque UUIDs');
  return value;
}


const deliveryKeys = ['maxEvents','groupSize','maxBytes','maxAttempts','baseDelayMs','maxDelayMs',
  'leaseMs','maxElapsedMs','statementTimeoutMs','lockTimeoutMs','streamId','integrityKey','keyId',
  'serviceName','environment','retentionDays','retentionPolicyVersion','policyResolver','now',
  'eventRegistry','authorizeRecovery','warnPending','registryCompatibility','registryScanLimit','retentionMode'];

// Both delivery paths use exactly the same preparation, policy replay, limits and signing.
// The caller supplies its private error factory so no storage exception becomes a receipt.
function createWorkerCore(options, failure, failures) {
  const { eventRegistry,authorizeRecovery,warnPending=10000 } = options;
  if (authorizeRecovery!==undefined && typeof authorizeRecovery!=='function') throw new TypeError('authorizeRecovery requires a callback');
  limit(warnPending,1,Number.MAX_SAFE_INTEGER);
  assertRegistry(eventRegistry);
  const { maxEvents = 100, groupSize = 32, maxBytes = 262144, maxAttempts = 5, baseDelayMs = 100, maxDelayMs = 30000,
    leaseMs = 30000, maxElapsedMs = 86400000, statementTimeoutMs, lockTimeoutMs } = options;
  const streamId = uuid(options.streamId);
  const key = keyBuffer(options.integrityKey);
  const keyId = text(options.keyId, 'keyId', 80);
  const serviceName = text(options.serviceName, 'serviceName', 120);
  const environment = text(options.environment === undefined ? 'production' : options.environment, 'environment', 50);
  const { retentionMode = 'fallback', registryCompatibility, registryScanLimit, retentionDays } = options;
  if (registryCompatibility !== undefined && registryCompatibility !== 'strict') {
    throw new TypeError("registryCompatibility must be 'strict' when supplied");
  }
  const registryOnly = retentionMode === 'registry-only';
  if (!registryOnly && retentionMode !== 'fallback') throw new TypeError("retentionMode must be 'fallback' or 'registry-only'");
  if (registryScanLimit !== undefined && ((!registryOnly && !registryCompatibility) ||
    !Number.isSafeInteger(registryScanLimit) || registryScanLimit < 1 || registryScanLimit > 1000000)) {
    throw new TypeError('registryScanLimit requires strict compatibility and an integer from 1 to 1000000');
  }
  let retentionPolicyVersion;
  if (registryOnly) {
    if (!eventRegistry) throw new TypeError('registry-only retention requires eventRegistry');
    if (retentionDays !== undefined || options.retentionPolicyVersion !== undefined) {
      throw new TypeError('Omit retentionDays and retentionPolicyVersion for registry-only retention');
    }
  } else {
    if (!Number.isSafeInteger(retentionDays) || retentionDays < 1 || retentionDays > 36500) {
      throw new TypeError('retentionDays must be an integer from 1 to 36500 for fallback retention');
    }
    retentionPolicyVersion = text(options.retentionPolicyVersion, 'retentionPolicyVersion', 80);
  }
  const policyResolver = options.policyResolver;
  if (policyResolver !== undefined && !isOutboxPolicyResolver(policyResolver)) throw new TypeError('Worker policy resolver must come from the policy binding factory');
  limit(maxEvents, 1, 1000); limit(groupSize, 1, 64); limit(maxBytes, 4096, 16 * 1024 * 1024); limit(maxAttempts, 1, 100);
  limit(baseDelayMs, 1, 86400000); limit(maxDelayMs, baseDelayMs, 86400000);
  limit(leaseMs, 100, 86400000); limit(maxElapsedMs, 100, 365 * 86400000);
  if (statementTimeoutMs !== undefined) limit(statementTimeoutMs, 1, 86400000);
  if (lockTimeoutMs !== undefined) limit(lockTimeoutMs, 1, 86400000);
  const now = options.now === undefined ? (() => new Date()) : options.now;
  if (typeof now !== 'function') throw new TypeError('Worker now must be a function');
  const clock = () => dateValue(now()).toISOString();
  const preparer = createEventPreparer({key,keyId,serviceName,environment,eventRegistry,
    retentionDays,retentionPolicyVersion,committedCapture:true});

  function retryTime(timestamp, attempts) {
    const delay = Math.min(maxDelayMs, baseDelayMs * 2 ** Math.min(30, attempts - 1));
    return new Date(Date.parse(timestamp) + delay).toISOString();
  }

  function validHead(head) {
    if (!head) return true;
    const sequence = Number(head.sequence_number);
    if (head.key_id !== keyId || !Number.isSafeInteger(sequence) || sequence < 0 || sequence >= Number.MAX_SAFE_INTEGER) return false;
    if (sequence === 0) return head.event_hash === null && head.last_event_id === null;
    let event;
    try { event = JSON.parse(head.event_json); } catch { return false; }
    return Boolean(verifyEvent(event, key) && event.integrity.streamId === streamId && event.integrity.sequence === sequence &&
      event.integrity.hash === head.event_hash && event.integrity.keyId === keyId && event.eventId === head.last_event_id);
  }

  async function prepareUnsigned(envelope, createdAt) {
    const unsigned = await preparer.prepare(envelope, createdAt);
    if (envelope.policyBinding) {
      if (!policyResolver) throw failure('AUDIT_WORKER_SOURCE_INVALID');
      // Capture facts contain no metadata/data projection channel. Preserve that
      // deny-by-default policy boundary rather than adding generated fields later.
      unsigned.metadata = null;
      unsigned.data = null;
      try { unsigned.policyDecision = await policyResolver(envelope,eventRegistry); }
      catch (problem) {
        if (isOutboxPolicyError(problem) && ['AUDIT_OUTBOX_POLICY_NOT_READY', 'AUDIT_OUTBOX_POLICY_REVISION_NOT_LOADED'].includes(problem.code)) {
          throw failure('AUDIT_WORKER_POLICY_NOT_READY', 'unknown');
        }
        throw failure('AUDIT_WORKER_SOURCE_INVALID');
      }
    }
    return deepFreeze(snapshotJson(unsigned, { maxBytes: 131072, rejectUnsafeKeys: true }));
  }

  async function preparedContent(source, row, createdAt, claimed) {
    let envelope;
    try { envelope = readStored(source,source.transaction_id,eventRegistry).envelope; }
    catch { throw failure('AUDIT_WORKER_SOURCE_INVALID'); }
    if (claimed) {
      // The claim owns an immutable string validated under this worker's
      // configuration. Revalidate the locked source and compare exact bytes,
      // including createdAt, before reusing it. No cache across attempts.
      if (source.content_hash !== claimed.digest) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
      if (!claimed.expected || row.prepared_json !== claimed.expected) throw failure('AUDIT_WORKER_PREPARED_INVALID');
      if (!envelope.policyBinding) return claimed.expected;
      // Historical policy resolution remains mandatory at both boundaries.
    }
    if (!row?.prepared_json) return canonicalStringify(await prepareUnsigned(envelope, createdAt));
    try {
      if (typeof row.prepared_json !== 'string' || row.prepared_json.length > 131072) throw new Error();
      const stored = snapshotJson(JSON.parse(row.prepared_json), { maxBytes: 131072, rejectUnsafeKeys: true });
      const expected = await prepareUnsigned(envelope, dateValue(stored.createdAt).toISOString());
      if (canonicalStringify(expected) !== row.prepared_json) throw new Error();
      return row.prepared_json;
    } catch (problem) {
      if (failures.has(problem) && problem.code === 'AUDIT_WORKER_POLICY_NOT_READY') throw problem;
      throw failure('AUDIT_WORKER_PREPARED_INVALID');
    }
  }

  function receipt(row) {
    if (!row) return null;
    const result = { deliveryId: row.delivery_id, status: row.status, attempts: row.attempts };
    if (row.status === 'succeeded') Object.assign(result, { eventId: row.event_id, eventHash: row.event_hash,
      streamId: row.stream_id, sequence: Number(row.sequence_number) });
    else Object.assign(result, { nextAttemptAt: dateValue(row.next_attempt_at).toISOString(), code: row.last_code });
    return deepFreeze(result);
  }

  async function prepareClaim(source, existing, timestamp, remainingBytes) {
    let code = null, content = existing?.prepared_json ?? null;
    const startedAt = existing ? dateValue(existing.started_at).toISOString() : timestamp;
    const previousAttempts = existing?.last_code==='AUDIT_WORKER_REARMED' ? 0 : existing?.attempts ?? 0;
    const expired = previousAttempts >= maxAttempts || Date.parse(timestamp) - Date.parse(startedAt) >= maxElapsedMs;
    const attempts = expired ? Math.max(1, previousAttempts) : previousAttempts + 1;
    try {
      if (existing && existing.content_hash !== source.content_hash) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
      content = await preparedContent(source, existing, timestamp);
    } catch (problem) {
      code = failures.has(problem) ? problem.code : 'AUDIT_WORKER_SOURCE_INVALID';
    }
    let bytes = content ? Buffer.byteLength(content) + 512 : 0;
    if (bytes > maxBytes) {
      code ??= 'AUDIT_WORKER_CAPACITY_EXCEEDED';
      // Never admit an oversized new payload. COALESCE preserves a previously
      // prepared event if the operator lowered the budget between attempts.
      content = null;
      bytes = 0;
    }
    if (bytes > remainingBytes) return null;
    if (!code && expired) code = 'AUDIT_WORKER_EXHAUSTED';
    const token = code ? null : randomUUID();
    // A revision activated after the preflight can be missing until the
    // next authorized refresh. Back off just this record, with finite attempts.
    const deferred = code==='AUDIT_WORKER_POLICY_NOT_READY' && !expired && attempts<maxAttempts;
    const retryAt = deferred ? retryTime(timestamp, attempts) : timestamp;
    const status = code && !deferred ? 'quarantined' : 'pending';
    const digest = typeof source.content_hash === 'string' && /^[a-f0-9]{64}$/u.test(source.content_hash) ? source.content_hash : '0'.repeat(64);
    return { deliveryId: source.delivery_id, token, bytes, digest, expected: token ? content : null,
      record: { status, attempts, startedAt, retryAt, code, content } };
  }

  // A failed write costs one attempt for every member. Keep retries and
  // one-attempt configurations independent, including after a batch rollback.
  const groupLimit = maxAttempts === 1 || leaseMs < 1000 ? 1 : groupSize;

  function verifyDeliveredJson(rawJson, unsigned) {
    if (!rawJson) return null;
    let event;
    try { event = snapshotJson(JSON.parse(rawJson), { maxBytes: 131072, rejectUnsafeKeys: true }); } catch { throw failure('AUDIT_WORKER_IDENTITY_MISMATCH'); }
    const plain = { ...event };
    delete plain.integrity;
    if (!verifyEvent(event, key) || event.integrity.streamId !== streamId || event.integrity.keyId !== keyId ||
      canonicalStringify(plain) !== unsigned) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    return event;
  }

  function signBatch(unsigned, head) {
    let prevHash = head.hash;
    const events = unsigned.map((content, index) => {
      const event = { ...JSON.parse(content), integrity: { algorithm: 'hmac-sha256', keyId, streamId,
        sequence: head.sequence + index + 1, prevHash } };
      event.integrity.hash = calculateHash(event, key);
      prevHash = event.integrity.hash;
      return deepFreeze(event);
    });
    return events;
  }

  return { key, keyId, streamId, policyResolver, authorizeRecovery, warnPending, maxEvents, maxBytes,
    maxAttempts, leaseMs, maxElapsedMs, groupLimit, clock, preparer, prepareClaim, preparedContent, receipt,
    verifyDeliveredJson, signBatch, retryTime, validHead };
}

module.exports = { deliveryKeys, createWorkerCore, NONRETRYABLE, uuid, limit };
