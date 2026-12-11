'use strict';

const { randomUUID, createHash } = require('node:crypto');
const { createAuditLogger } = require('../logger');
const { calculateHash, canonicalStringify, verifyEvent } = require('../integrity');
const { keyBuffer, snapshotJson, deepFreeze, text } = require('../validation');
const { assertSafeIdentifier, dateValue } = require('../transports/shared');
const { PostgresAuditTransport } = require('../transports/postgres');
const { prepareOutboxIntent } = require('./postgres-outbox');
const { normalizeOutboxPolicyBinding, isOutboxPolicyResolver, isOutboxPolicyError } = require('./policy-bound-outbox');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const failures = new WeakSet();
const NONRETRYABLE = new Set(['AUDIT_WORKER_SOURCE_INVALID', 'AUDIT_WORKER_PREPARED_INVALID',
  'AUDIT_WORKER_IDENTITY_MISMATCH', 'AUDIT_WORKER_STREAM_INVALID', 'AUDIT_WORKER_CAPACITY_EXCEEDED']);

function failure(code, status = 'failed') {
  const result = new Error('PostgreSQL outbox delivery did not complete as requested');
  result.code = code;
  result.status = status;
  failures.add(result);
  return Object.freeze(result);
}

function limit(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new TypeError('Worker limits require bounded positive integers');
  return value;
}

function uuid(value) {
  if (typeof value !== 'string' || !UUID.test(value)) throw new TypeError('Worker identities require lowercase opaque UUIDs');
  return value;
}

function sourceEnvelope(row) {
  try {
    if (!row || typeof row.intent_json !== 'string' || row.intent_json.length > 4096 ||
      typeof row.content_hash !== 'string' || !/^[a-f0-9]{64}$/u.test(row.content_hash)) throw new Error();
    const envelope = snapshotJson(JSON.parse(row.intent_json), { maxBytes: 4096, maxDepth: 5, maxNodes: 64, rejectUnsafeKeys: true });
    const fields = ['version', 'transactionId', 'tenantId', 'actor', 'correlationId', 'isPrimary', 'policyBinding',
      'deliveryId', 'occurredAt', 'kind', 'result', 'resourceId', 'sensitivity', 'bulk'];
    if (Object.keys(envelope).some((key) => !fields.includes(key)) || ![1, 2].includes(envelope.version) || typeof envelope.isPrimary !== 'boolean' ||
      (envelope.version === 1 && Object.hasOwn(envelope, 'policyBinding')) || (envelope.version === 2 && !Object.hasOwn(envelope, 'policyBinding'))) throw new Error();
    if (envelope.version === 2) normalizeOutboxPolicyBinding(envelope.policyBinding);
    for (const field of ['deliveryId', 'transactionId', 'tenantId', 'correlationId']) uuid(envelope[field]);
    if (!envelope.actor || Object.keys(envelope.actor).length !== 2 || !['user', 'service', 'system', 'job'].includes(envelope.actor.type)) throw new Error();
    uuid(envelope.actor.id);
    const intentFields = ['deliveryId', 'occurredAt', 'kind', 'result', 'resourceId', 'sensitivity', 'bulk'];
    prepareOutboxIntent(Object.fromEntries(intentFields.filter((field) => Object.hasOwn(envelope, field)).map((field) => [field, envelope[field]])));
    const canonical = canonicalStringify(envelope);
    const digest = createHash('sha256').update(`auditweaver:postgres-outbox:v${envelope.version}\0`).update(canonical).digest('hex');
    if (canonical !== row.intent_json || digest !== row.content_hash || envelope.deliveryId !== row.delivery_id) throw new Error();
    return envelope;
  } catch { throw failure('AUDIT_WORKER_SOURCE_INVALID'); }
}

function createPostgresOutboxWorker(options = {}) {
  const { pool, schemaName = 'public', outboxTableName = 'audit_outbox', auditTableName = 'audit_events',
    progressTableName = 'outbox_progress', streamTableName = 'outbox_streams',
    maxEvents = 100, maxBytes = 262144, maxAttempts = 5, baseDelayMs = 100, maxDelayMs = 30000,
    leaseMs = 30000, maxElapsedMs = 86400000, statementTimeoutMs, lockTimeoutMs } = options;
  if (!pool || typeof pool.connect !== 'function') throw new TypeError('Outbox worker requires an authoritative PostgreSQL pool');
  for (const name of [schemaName, outboxTableName, auditTableName, progressTableName, streamTableName]) assertSafeIdentifier(name);
  const streamId = uuid(options.streamId);
  const key = keyBuffer(options.integrityKey);
  const keyId = text(options.keyId, 'keyId', 80);
  const serviceName = text(options.serviceName, 'serviceName', 120);
  const environment = text(options.environment ?? 'production', 'environment', 50);
  const retentionDays = limit(options.retentionDays, 1, 36500);
  const retentionPolicyVersion = text(options.retentionPolicyVersion, 'retentionPolicyVersion', 80);
  const policyResolver = options.policyResolver;
  if (policyResolver !== undefined && !isOutboxPolicyResolver(policyResolver)) throw new TypeError('Worker policy resolver must come from the policy binding factory');
  limit(maxEvents, 1, 1000); limit(maxBytes, 4096, 16 * 1024 * 1024); limit(maxAttempts, 1, 100);
  limit(baseDelayMs, 1, 86400000); limit(maxDelayMs, baseDelayMs, 86400000);
  limit(leaseMs, 100, 86400000); limit(maxElapsedMs, 100, 365 * 86400000);
  if (statementTimeoutMs !== undefined) limit(statementTimeoutMs, 1, 86400000);
  if (lockTimeoutMs !== undefined) limit(lockTimeoutMs, 1, 86400000);
  const timeoutExpressions = [];
  const timeoutValues = [];
  for (const [setting, value] of [['statement_timeout', statementTimeoutMs], ['lock_timeout', lockTimeoutMs]]) {
    if (value !== undefined) {
      timeoutValues.push(`${value}ms`);
      timeoutExpressions.push(`set_config('${setting}', $${timeoutValues.length}, TRUE)`);
    }
  }
  const timeoutStatement = timeoutExpressions.length ? `SELECT ${timeoutExpressions.join(', ')}` : null;
  const now = options.now ?? (() => new Date());
  if (typeof now !== 'function') throw new TypeError('Worker now must be a function');
  const clock = () => dateValue(now()).toISOString();
  const qualify = (name) => `"${schemaName}"."${name}"`;
  const outbox = qualify(outboxTableName), progress = qualify(progressTableName), streams = qualify(streamTableName), audit = qualify(auditTableName);
  const sourceColumns = 'delivery_id, content_hash, LEFT(intent_json, 4097) AS intent_json';
  let running = null;
  let closed = false;

  async function transaction(work) {
    let client;
    try { client = await pool.connect(); } catch { throw failure('AUDIT_WORKER_CONNECTION_FAILED', 'unknown'); }
    let begun = false, commitSent = false, destroyed = false, problem, value;
    try {
      if ((await client.query('BEGIN'))?.command !== 'BEGIN') throw failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown');
      begun = true;
      if (timeoutStatement) await client.query(timeoutStatement, [...timeoutValues]);
      value = await work(client);
      commitSent = true;
      if ((await client.query('COMMIT'))?.command !== 'COMMIT') throw failure('AUDIT_WORKER_COMMIT_UNKNOWN', 'unknown');
      begun = false;
    } catch (caught) {
      if (commitSent) { destroyed = true; problem = failure('AUDIT_WORKER_COMMIT_UNKNOWN', 'unknown'); }
      else if (begun) {
        try {
          if ((await client.query('ROLLBACK'))?.command !== 'ROLLBACK') throw new Error();
          problem = failures.has(caught) ? caught : failure('AUDIT_WORKER_DELIVERY_FAILED');
        } catch { destroyed = true; problem = failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown'); }
      } else { destroyed = true; problem = failures.has(caught) ? caught : failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown'); }
    }
    try { client.release(destroyed); }
    catch { problem ??= failure('AUDIT_WORKER_RELEASE_FAILED', 'unknown'); }
    if (problem) throw problem;
    return value;
  }

  async function prepareUnsigned(envelope, createdAt) {
    const logger = createAuditLogger({ transport: { async append() {} }, integrityKey: key, keyId,
      serviceName, environment, now: () => new Date(createdAt), maxEventBytes: 131072 });
    const event = await logger.log({
      eventType: `audit.outbox.${envelope.kind}`, action: envelope.kind, tenantId: envelope.tenantId,
      actor: envelope.actor, correlationId: envelope.correlationId,
      resource: envelope.resourceId ? { type: 'opaque_reference', id: envelope.resourceId } : null,
      outcome: { result: envelope.result },
      operation: { kind: envelope.kind, phase: 'statement', result: envelope.result, occurredAt: envelope.occurredAt,
        transactionId: envelope.transactionId, id: envelope.deliveryId,
        ...(envelope.sensitivity ? { sensitivity: envelope.sensitivity } : {}), ...(envelope.bulk ? { bulk: envelope.bulk } : {}) },
      metadata: { outboxCapture: 'committed' },
      retention: { duration: { days: retentionDays }, policyVersion: retentionPolicyVersion }
    });
    await logger.close();
    const unsigned = { ...event, eventId: envelope.deliveryId };
    delete unsigned.integrity;
    if (envelope.version === 2) {
      if (!policyResolver) throw failure('AUDIT_WORKER_SOURCE_INVALID');
      // Capture facts contain no metadata/data projection channel. Preserve that
      // deny-by-default policy boundary rather than adding generated fields later.
      unsigned.metadata = null;
      unsigned.data = null;
      try { unsigned.policyDecision = await policyResolver(envelope); }
      catch (problem) {
        if (isOutboxPolicyError(problem) && ['AUDIT_OUTBOX_POLICY_NOT_READY', 'AUDIT_OUTBOX_POLICY_REVISION_NOT_LOADED'].includes(problem.code)) {
          throw failure('AUDIT_WORKER_POLICY_NOT_READY', 'unknown');
        }
        throw failure('AUDIT_WORKER_SOURCE_INVALID');
      }
    }
    return deepFreeze(snapshotJson(unsigned, { maxBytes: 131072, rejectUnsafeKeys: true }));
  }

  async function preparedContent(source, row, createdAt) {
    const envelope = sourceEnvelope(source);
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

  async function lockedRows(client, deliveryId) {
    const source = await client.query(`SELECT ${sourceColumns} FROM ${outbox} WHERE delivery_id = $1 FOR UPDATE`, [deliveryId]);
    const current = await client.query(`SELECT * FROM ${progress} WHERE delivery_id = $1 FOR UPDATE`, [deliveryId]);
    return { source: source.rows?.[0], row: current.rows?.[0] };
  }

  async function claim(remainingBytes) {
    const timestamp = clock();
    return transaction(async (client) => {
      const candidate = await client.query(`SELECT o.delivery_id, o.content_hash, LEFT(o.intent_json, 4097) AS intent_json FROM ${outbox} o LEFT JOIN ${progress} p ON p.delivery_id = o.delivery_id WHERE p.delivery_id IS NULL OR (p.status = 'pending' AND p.next_attempt_at <= $1 AND (p.lease_until IS NULL OR p.lease_until <= $1)) ORDER BY o.delivery_id LIMIT 1 FOR UPDATE OF o SKIP LOCKED`, [timestamp]);
      const source = candidate.rows?.[0];
      if (!source) return null;
      const existing = (await client.query(`SELECT * FROM ${progress} WHERE delivery_id = $1 FOR UPDATE`, [source.delivery_id])).rows?.[0];
      if (existing && (existing.status !== 'pending' || dateValue(existing.next_attempt_at).getTime() > Date.parse(timestamp) ||
        (existing.lease_until && dateValue(existing.lease_until).getTime() > Date.parse(timestamp)))) return { unavailable: true };
      let code = null, content = existing?.prepared_json ?? null;
      const startedAt = existing ? dateValue(existing.started_at).toISOString() : timestamp;
      const previousAttempts = existing?.attempts ?? 0;
      const expired = previousAttempts >= maxAttempts || Date.parse(timestamp) - Date.parse(startedAt) >= maxElapsedMs;
      const attempts = expired ? Math.max(1, previousAttempts) : previousAttempts + 1;
      try {
        if (existing && existing.content_hash !== source.content_hash) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
        content = await preparedContent(source, existing, timestamp);
      } catch (problem) {
        if (failures.has(problem) && problem.code === 'AUDIT_WORKER_POLICY_NOT_READY') throw problem;
        code = failures.has(problem) ? problem.code : 'AUDIT_WORKER_SOURCE_INVALID';
      }
      const bytes = content ? Buffer.byteLength(content) + 512 : 0;
      if (!code && bytes > maxBytes) code = 'AUDIT_WORKER_CAPACITY_EXCEEDED';
      if (!code && bytes > remainingBytes) return { budget: true };
      if (!code && expired) code = 'AUDIT_WORKER_EXHAUSTED';
      const token = code ? null : randomUUID();
      const leaseUntil = code ? null : new Date(Date.parse(timestamp) + leaseMs).toISOString();
      const status = code ? 'quarantined' : 'pending';
      const digest = typeof source.content_hash === 'string' && /^[a-f0-9]{64}$/u.test(source.content_hash) ? source.content_hash : '0'.repeat(64);
      const result = await client.query(`INSERT INTO ${progress} (delivery_id, content_hash, status, attempts, started_at, next_attempt_at, lease_token, lease_until, last_code, prepared_json) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (delivery_id) DO UPDATE SET status = EXCLUDED.status, attempts = EXCLUDED.attempts, next_attempt_at = EXCLUDED.next_attempt_at, lease_token = EXCLUDED.lease_token, lease_until = EXCLUDED.lease_until, last_code = EXCLUDED.last_code RETURNING *`,
        [source.delivery_id, digest, status, attempts, startedAt, timestamp, token, leaseUntil, code, content]);
      return { deliveryId: source.delivery_id, token, bytes, receipt: receipt(result.rows[0]), quarantined: Boolean(code) };
    });
  }

  async function streamHead(client) {
    await client.query(`INSERT INTO ${streams} (stream_id, key_id, sequence_number, event_hash, last_event_id) VALUES ($1,$2,0,NULL,NULL) ON CONFLICT (stream_id) DO NOTHING`, [streamId, keyId]);
    const head = (await client.query(`SELECT * FROM ${streams} WHERE stream_id = $1 FOR UPDATE`, [streamId])).rows?.[0];
    const sequence = Number(head?.sequence_number);
    if (!head || head.key_id !== keyId || !Number.isSafeInteger(sequence) || sequence < 0 || sequence >= Number.MAX_SAFE_INTEGER) throw failure('AUDIT_WORKER_STREAM_INVALID');
    if (sequence === 0) {
      if (head.event_hash !== null || head.last_event_id !== null) throw failure('AUDIT_WORKER_STREAM_INVALID');
    } else {
      const eventRow = (await client.query(`SELECT LEFT(event_json, 131073) AS event_json FROM ${audit} WHERE event_id = $1`, [head.last_event_id])).rows?.[0];
      let event;
      try { event = JSON.parse(eventRow?.event_json); } catch { throw failure('AUDIT_WORKER_STREAM_INVALID'); }
      if (!verifyEvent(event, key) || event.integrity.streamId !== streamId || event.integrity.sequence !== sequence ||
        event.integrity.hash !== head.event_hash || event.integrity.keyId !== keyId || event.eventId !== head.last_event_id) throw failure('AUDIT_WORKER_STREAM_INVALID');
    }
    return { sequence, hash: head.event_hash };
  }

  async function succeed(client, row, event) {
    const result = await client.query(`UPDATE ${progress} SET status = 'succeeded', lease_token = NULL, lease_until = NULL, last_code = NULL, event_id = $2, event_hash = $3, stream_id = $4, sequence_number = $5 WHERE delivery_id = $1 RETURNING *`,
      [row.delivery_id, event.eventId, event.integrity.hash, event.integrity.streamId, event.integrity.sequence]);
    if (result.rowCount !== 1) throw failure('AUDIT_WORKER_DELIVERY_FAILED');
    return receipt(result.rows[0]);
  }

  async function deliveredEvent(client, row, unsigned) {
    const found = (await client.query(`SELECT LEFT(event_json, 131073) AS event_json FROM ${audit} WHERE event_id = $1`, [row.delivery_id])).rows?.[0];
    if (!found) return null;
    let event;
    try { event = snapshotJson(JSON.parse(found.event_json), { maxBytes: 131072, rejectUnsafeKeys: true }); } catch { throw failure('AUDIT_WORKER_IDENTITY_MISMATCH'); }
    const plain = { ...event };
    delete plain.integrity;
    if (!verifyEvent(event, key) || event.integrity.streamId !== streamId || event.integrity.keyId !== keyId ||
      canonicalStringify(plain) !== unsigned) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    return event;
  }

  async function verifiedReceipt(client, source, row) {
    if (!source) throw failure('AUDIT_WORKER_SOURCE_INVALID');
    if (source.content_hash !== row.content_hash) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    const unsigned = await preparedContent(source, row, clock());
    const event = await deliveredEvent(client, row, unsigned);
    if (!event || event.integrity.hash !== row.event_hash || event.integrity.streamId !== row.stream_id ||
      event.integrity.sequence !== Number(row.sequence_number)) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
    return receipt(row);
  }

  async function deliver(item) {
    return transaction(async (client) => {
      const { source, row } = await lockedRows(client, item.deliveryId);
      if (!source || !row) throw failure('AUDIT_WORKER_SOURCE_INVALID');
      if (row.status === 'succeeded') return verifiedReceipt(client, source, row);
      if (row.status !== 'pending' || row.lease_token !== item.token || !row.lease_until || dateValue(row.lease_until).getTime() <= Date.parse(clock())) {
        throw failure('AUDIT_WORKER_LEASE_LOST', 'unknown');
      }
      if (source.content_hash !== row.content_hash) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
      const unsigned = await preparedContent(source, row, clock());
      const head = await streamHead(client);
      const existing = await deliveredEvent(client, row, unsigned);
      if (existing) {
        if (existing.integrity.sequence > head.sequence) throw failure('AUDIT_WORKER_STREAM_INVALID');
        return succeed(client, row, existing);
      }
      const event = { ...JSON.parse(unsigned), integrity: { algorithm: 'hmac-sha256', keyId, streamId,
        sequence: head.sequence + 1, prevHash: head.hash } };
      event.integrity.hash = calculateHash(event, key);
      deepFreeze(event);
      await new PostgresAuditTransport({ client, schemaName, tableName: auditTableName }).append(event);
      const advanced = await client.query(`UPDATE ${streams} SET sequence_number = $2, event_hash = $3, last_event_id = $4 WHERE stream_id = $1 AND sequence_number = $5`,
        [streamId, event.integrity.sequence, event.integrity.hash, event.eventId, head.sequence]);
      if (advanced.rowCount !== 1) throw failure('AUDIT_WORKER_STREAM_INVALID');
      return succeed(client, row, event);
    });
  }

  async function reconcile(deliveryId) {
    uuid(deliveryId);
    if (policyResolver?.ready) {
      try { await policyResolver.ready(); } catch { throw failure('AUDIT_WORKER_POLICY_NOT_READY', 'unknown'); }
    }
    return transaction(async (client) => {
      const { source, row } = await lockedRows(client, deliveryId);
      if (!source || !row) return deepFreeze({ deliveryId, status: 'not_observed' });
      if (row.status !== 'succeeded') return receipt(row);
      return verifiedReceipt(client, source, row);
    });
  }

  async function recordFailure(item, caught) {
    return transaction(async (client) => {
      const { source, row } = await lockedRows(client, item.deliveryId);
      if (!row) throw failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown');
      if (row.status === 'succeeded') return verifiedReceipt(client, source, row);
      if (row.lease_token !== item.token) return receipt(row);
      const timestamp = clock();
      const code = failures.has(caught) ? caught.code : 'AUDIT_WORKER_DELIVERY_FAILED';
      const exhausted = NONRETRYABLE.has(code) || row.attempts >= maxAttempts ||
        Date.parse(timestamp) - dateValue(row.started_at).getTime() >= maxElapsedMs;
      const next = new Date(Date.parse(timestamp) + Math.min(maxDelayMs, baseDelayMs * 2 ** Math.min(30, row.attempts - 1))).toISOString();
      const result = await client.query(`UPDATE ${progress} SET status = $2, lease_token = NULL, lease_until = NULL, last_code = $3, next_attempt_at = $4 WHERE delivery_id = $1 RETURNING *`,
        [item.deliveryId, exhausted ? 'quarantined' : 'pending', code, next]);
      return receipt(result.rows[0]);
    });
  }

  async function execute() {
    const result = { succeeded: 0, retried: 0, quarantined: 0, unknown: 0, bytes: 0, receipts: [] };
    if (policyResolver?.ready) {
      try { await policyResolver.ready(); } catch { result.unknown++; return deepFreeze(result); }
    }
    for (let count = 0; count < maxEvents; count++) {
      let item;
      try { item = await claim(maxBytes - result.bytes); }
      catch { result.unknown++; break; }
      if (!item || item.budget) break;
      if (item.unavailable) continue;
      result.bytes += item.bytes;
      if (item.quarantined) { result.quarantined++; result.receipts.push(item.receipt); continue; }
      let outcome;
      try { outcome = await deliver(item); }
      catch (caught) {
        try {
          const observed = await reconcile(item.deliveryId);
          outcome = observed.status === 'succeeded' ? observed : await recordFailure(item, caught);
        } catch { result.unknown++; continue; }
      }
      if (outcome.status === 'succeeded') result.succeeded++;
      else if (outcome.status === 'quarantined') result.quarantined++;
      else result.retried++;
      result.receipts.push(outcome);
    }
    return deepFreeze(result);
  }

  return Object.freeze({
    runOnce() {
      if (closed) return Promise.reject(failure('AUDIT_WORKER_CLOSED'));
      if (running) return Promise.reject(failure('AUDIT_WORKER_BACKPRESSURE'));
      running = execute().finally(() => { running = null; });
      return running;
    },
    reconcile,
    async close() { closed = true; if (running) await running; }
  });
}

function buildPostgresOutboxWorkerSchema({ schemaName = 'public', progressTableName = 'outbox_progress', streamTableName = 'outbox_streams' } = {}) {
  for (const name of [schemaName, progressTableName, streamTableName]) assertSafeIdentifier(name);
  return `CREATE TABLE IF NOT EXISTS "${schemaName}"."${progressTableName}" (
  delivery_id UUID PRIMARY KEY,
  content_hash CHAR(64) COLLATE "C" NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  status VARCHAR(16) NOT NULL CHECK (status IN ('pending','succeeded','quarantined')),
  attempts INTEGER NOT NULL CHECK (attempts BETWEEN 1 AND 1001),
  started_at TIMESTAMPTZ(3) NOT NULL,
  next_attempt_at TIMESTAMPTZ(3) NOT NULL,
  lease_token UUID NULL,
  lease_until TIMESTAMPTZ(3) NULL,
  last_code VARCHAR(80) NULL CHECK (last_code IS NULL OR last_code ~ '^AUDIT_WORKER_[A-Z_]+$'),
  prepared_json TEXT NULL CHECK (prepared_json IS NULL OR (octet_length(prepared_json) <= 131072 AND json_typeof(prepared_json::json) = 'object')),
  event_id UUID NULL,
  event_hash CHAR(64) NULL CHECK (event_hash IS NULL OR event_hash ~ '^[0-9a-f]{64}$'),
  stream_id UUID NULL,
  sequence_number BIGINT NULL CHECK (sequence_number IS NULL OR sequence_number BETWEEN 1 AND 9007199254740991),
  CHECK ((lease_token IS NULL AND lease_until IS NULL) OR (lease_token IS NOT NULL AND lease_until IS NOT NULL)),
  CHECK (status <> 'succeeded' OR (event_id IS NOT NULL AND event_hash IS NOT NULL AND stream_id IS NOT NULL AND sequence_number IS NOT NULL AND lease_token IS NULL))
);
CREATE INDEX IF NOT EXISTS "${progressTableName}_ready" ON "${schemaName}"."${progressTableName}" (status, next_attempt_at, lease_until);
CREATE TABLE IF NOT EXISTS "${schemaName}"."${streamTableName}" (
  stream_id UUID PRIMARY KEY,
  key_id VARCHAR(80) NOT NULL,
  sequence_number BIGINT NOT NULL CHECK (sequence_number BETWEEN 0 AND 9007199254740991),
  event_hash CHAR(64) NULL CHECK (event_hash IS NULL OR event_hash ~ '^[0-9a-f]{64}$'),
  last_event_id UUID NULL,
  CHECK ((sequence_number = 0 AND event_hash IS NULL AND last_event_id IS NULL) OR (sequence_number > 0 AND event_hash IS NOT NULL AND last_event_id IS NOT NULL))
);`;
}

module.exports = { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema };
