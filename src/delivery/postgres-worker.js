'use strict';

const { progressV2,poolReadiness } = require('./readiness');
const { randomUUID } = require('node:crypto');
const { createEventPreparer } = require('./prepare-event');
const { calculateHash, canonicalStringify, verifyEvent } = require('../integrity');
const { keyBuffer, snapshotJson, deepFreeze, text } = require('../validation');
const { assertSafeIdentifier, dateValue, guardPostgresClient } = require('../transports/shared');
const { bindRows } = require('../transports/postgres-values');
const { appendPostgresEvents } = require('../transports/postgres');
const { readStored } = require('./postgres-outbox');
const { assertRegistry } = require('./event-registry');
const { optionsFor } = require('../options');
const { isOutboxPolicyResolver, isOutboxPolicyError } = require('./policy-bound-outbox');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const failures = new WeakSet();
const NONRETRYABLE = new Set(['AUDIT_WORKER_SOURCE_INVALID', 'AUDIT_WORKER_PREPARED_INVALID',
  'AUDIT_WORKER_IDENTITY_MISMATCH', 'AUDIT_WORKER_CAPACITY_EXCEEDED']);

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

const schemaKeys = ['schemaName','progressTableName','streamTableName'];
const workerKeys = [...schemaKeys,'pool','outboxTableName','auditTableName','maxEvents','groupSize','maxBytes','maxAttempts',
  'baseDelayMs','maxDelayMs','leaseMs','maxElapsedMs','statementTimeoutMs','lockTimeoutMs','streamId',
  'integrityKey','keyId','serviceName','environment','retentionDays','retentionPolicyVersion','policyResolver','now','eventRegistry','authorizeRecovery','warnPending'];
function createPostgresOutboxWorker(input = {}) {
  const options = optionsFor(input,workerKeys,'PostgreSQL worker');
  const { eventRegistry,authorizeRecovery,warnPending=10000 } = options;
  if (authorizeRecovery!==undefined && typeof authorizeRecovery!=='function') throw new TypeError('authorizeRecovery requires a callback');
  limit(warnPending,1,Number.MAX_SAFE_INTEGER);
  assertRegistry(eventRegistry);
  const { pool, schemaName = 'public', outboxTableName = 'audit_outbox', auditTableName = 'audit_events',
    progressTableName = 'outbox_progress', streamTableName = 'outbox_streams',
    maxEvents = 100, groupSize = 32, maxBytes = 262144, maxAttempts = 5, baseDelayMs = 100, maxDelayMs = 30000,
    leaseMs = 30000, maxElapsedMs = 86400000, statementTimeoutMs, lockTimeoutMs } = options;
  if (!pool || typeof pool.connect !== 'function') throw new TypeError('Outbox worker requires an authoritative PostgreSQL pool');
  for (const name of [schemaName, outboxTableName, auditTableName, progressTableName, streamTableName]) assertSafeIdentifier(name);
  const streamId = uuid(options.streamId);
  const key = keyBuffer(options.integrityKey);
  const keyId = text(options.keyId, 'keyId', 80);
  const serviceName = text(options.serviceName, 'serviceName', 120);
  const environment = text(options.environment === undefined ? 'production' : options.environment, 'environment', 50);
  const retentionDays = limit(options.retentionDays, 1, 36500);
  const retentionPolicyVersion = text(options.retentionPolicyVersion, 'retentionPolicyVersion', 80);
  const policyResolver = options.policyResolver;
  if (policyResolver !== undefined && !isOutboxPolicyResolver(policyResolver)) throw new TypeError('Worker policy resolver must come from the policy binding factory');
  limit(maxEvents, 1, 1000); limit(groupSize, 1, 64); limit(maxBytes, 4096, 16 * 1024 * 1024); limit(maxAttempts, 1, 100);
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
  const now = options.now === undefined ? (() => new Date()) : options.now;
  if (typeof now !== 'function') throw new TypeError('Worker now must be a function');
  const clock = () => dateValue(now()).toISOString();
  const qualify = (name) => `"${schemaName}"."${name}"`;
  const outbox = qualify(outboxTableName), outboxQueue = qualify(`${outboxTableName}_queue`),
    progress = qualify(progressTableName), streams = qualify(streamTableName), audit = qualify(auditTableName);
  const sourceColumns = 'delivery_id, capture_order, transaction_id, is_primary, content_hash, LEFT(intent_json, 4097) AS intent_json';
  const preparer = createEventPreparer({key,keyId,serviceName,environment,eventRegistry,
    retentionDays,retentionPolicyVersion,committedCapture:true});
  let running = null;
  let closed = false;
  let streamFault = false;

  async function verifyStreamConfig(client) {
    // Read stream head and matching signed envelope in one consistent statement so concurrent
    // stream advancement plus expiry of a former head cannot trigger a false stream fault.
    const head = (await client.query(`SELECT s.stream_id, s.key_id, s.sequence_number, s.event_hash, s.last_event_id,
      LEFT(e.event_json, 131073) AS event_json
      FROM ${streams} s LEFT JOIN ${audit} e ON e.event_id = s.last_event_id::text
      WHERE s.stream_id = $1`, [streamId])).rows?.[0];
    if (!head) return true;
    const sequence = Number(head.sequence_number);
    if (head.key_id !== keyId || !Number.isSafeInteger(sequence) || sequence < 0 || sequence >= Number.MAX_SAFE_INTEGER) return false;
    if (sequence === 0) return head.event_hash === null && head.last_event_id === null;
    let event;
    try { event = JSON.parse(head.event_json); } catch { return false; }
    return Boolean(verifyEvent(event, key) && event.integrity.streamId === streamId && event.integrity.sequence === sequence &&
      event.integrity.hash === head.event_hash && event.integrity.keyId === keyId && event.eventId === head.last_event_id);
  }

  async function transaction(work) {
    let client;
    try { client = await pool.connect(); } catch { throw failure('AUDIT_WORKER_CONNECTION_FAILED', 'unknown'); }
    let begun = false, commitSent = false, destroyed = false, problem, value;
    const unguard = guardPostgresClient(client, () => { destroyed = true; });
    try {
      if ((await client.query('BEGIN ISOLATION LEVEL READ COMMITTED'))?.command !== 'BEGIN') throw failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown');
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
          // eslint-disable-next-line preserve-caught-error -- Never attach the original driver error to a rollback signal.
          if ((await client.query('ROLLBACK'))?.command !== 'ROLLBACK') throw new Error();
          problem = failures.has(caught) ? caught : failure('AUDIT_WORKER_DELIVERY_FAILED');
        } catch { destroyed = true; problem = failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown'); }
      } else { destroyed = true; problem = failures.has(caught) ? caught : failure('AUDIT_WORKER_TRANSACTION_UNKNOWN', 'unknown'); }
    }
    try { client.release(destroyed); }
    catch { problem ??= failure('AUDIT_WORKER_RELEASE_FAILED', 'unknown'); }
    finally { unguard(); }
    if (problem) throw problem;
    return value;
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

  async function lockedRows(client, deliveryId) {
    const source = await client.query(`SELECT ${sourceColumns} FROM ${outbox} WHERE delivery_id = $1 FOR UPDATE`, [deliveryId]);
    const current = await client.query(`SELECT * FROM ${progress} WHERE delivery_id = $1 FOR UPDATE`, [deliveryId]);
    return { source: source.rows?.[0], row: current.rows?.[0] };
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
    const retryAt = deferred ? new Date(Date.parse(timestamp)+Math.min(maxDelayMs,baseDelayMs*2**Math.min(30,attempts-1))).toISOString() : timestamp;
    const status = code && !deferred ? 'quarantined' : 'pending';
    const digest = typeof source.content_hash === 'string' && /^[a-f0-9]{64}$/u.test(source.content_hash) ? source.content_hash : '0'.repeat(64);
    return { deliveryId: source.delivery_id, token, bytes, digest, expected: token ? content : null,
      record: { status, attempts, startedAt, retryAt, code, content } };
  }

  // A failed write costs one attempt for every member. Keep retries and
  // one-attempt configurations independent, including after a batch rollback.
  const groupLimit = maxAttempts === 1 || leaseMs < 1000 ? 1 : groupSize;

  async function claim(remainingBytes, slots, checkStream = false) {
    let admissions = 0;
    try {
      return await transaction(async client => {
        if (checkStream && !(await verifyStreamConfig(client))) {
          streamFault = true;
          return { streamFault: true };
        }
        const timestamp = clock();
        const { rows } = await client.query(`SELECT o.delivery_id, o.capture_order, o.transaction_id, o.is_primary, o.content_hash,
          LEFT(o.intent_json, 4097) AS intent_json FROM ${outboxQueue} q
          JOIN ${outbox} o ON o.delivery_id = q.delivery_id
          LEFT JOIN ${progress} p ON p.delivery_id = q.delivery_id
          WHERE p.delivery_id IS NULL OR (p.status = 'pending' AND p.next_attempt_at <= $1
            AND (p.lease_until IS NULL OR p.lease_until <= $1))
          ORDER BY q.capture_order LIMIT $2 FOR UPDATE OF o SKIP LOCKED`, [timestamp, Math.min(slots, groupLimit)]);
        if (!rows.length) return { items: [] };

        // Recheck progress in deterministic delivery_id order after taking source locks.
        // A different transaction may have committed a claim since the join snapshot was taken.
        const progressRows = await client.query(`SELECT * FROM ${progress}
          WHERE delivery_id = ANY($1::uuid[]) ORDER BY delivery_id FOR UPDATE`, [rows.map(row => row.delivery_id)]);
        const seen = new Map(progressRows.rows.map(row => [row.delivery_id, row]));
        const items = [], records = [];
        for (const source of rows) {
          let existing;
          if (seen.has(source.delivery_id)) {
            if (items.length) break;
            existing = seen.get(source.delivery_id);
            if (!existing || existing.status !== 'pending' || dateValue(existing.next_attempt_at).getTime() > Date.parse(timestamp) ||
              (existing.lease_until && dateValue(existing.lease_until).getTime() > Date.parse(timestamp))) {
              if (existing && (existing.status === 'succeeded' || existing.status === 'quarantined')) {
                await client.query(`DELETE FROM ${outboxQueue} WHERE delivery_id = $1`, [source.delivery_id]);
              }
              return { unavailable: true };
            }
          }
          const item = await prepareClaim(source, existing, timestamp, remainingBytes);
          if (!item) break;
          const { record, ...claim } = item;
          items.push(claim);
          records.push(record);
          remainingBytes -= claim.bytes;
          if (existing) break;
        }
        if (!items.length) return { items };
        admissions = items.length;
        // Preparation and selection can be expensive. Start the lease at
        // persistence so they do not consume the delivery window.
        const leaseUntil = new Date(Date.parse(clock()) + leaseMs).toISOString();
        const { sql, values } = bindRows(records.map((record, index) => {
          const { deliveryId, digest, token } = items[index];
          return [deliveryId, digest, record.status, record.attempts, record.startedAt, record.retryAt,
            token, token ? leaseUntil : null, record.code, record.content];
        }));
        const saved = await client.query(`INSERT INTO ${progress} AS current
          (delivery_id, content_hash, status, attempts, started_at, next_attempt_at, lease_token, lease_until, last_code, prepared_json)
          VALUES ${sql} ON CONFLICT (delivery_id) DO UPDATE SET status = EXCLUDED.status, attempts = EXCLUDED.attempts,
            next_attempt_at = EXCLUDED.next_attempt_at, lease_token = EXCLUDED.lease_token, lease_until = EXCLUDED.lease_until,
            last_code = EXCLUDED.last_code, prepared_json = COALESCE(current.prepared_json, EXCLUDED.prepared_json)
          RETURNING delivery_id, status, attempts, next_attempt_at, last_code, lease_token`, values);
        if (saved.rowCount !== items.length) throw failure('AUDIT_WORKER_DELIVERY_FAILED');
        const quarantinedIds = [];
        const persisted = new Map(saved.rows.map(row => [row.delivery_id, row]));
        for (const item of items) {
          const row = persisted.get(item.deliveryId);
          if (!row || row.lease_token !== item.token) throw failure('AUDIT_WORKER_DELIVERY_FAILED');
          if (!item.token) {
            item.receipt = receipt(row);
            if (row.status === 'quarantined') quarantinedIds.push(item.deliveryId);
          }
        }
        if (quarantinedIds.length) {
          await client.query(`DELETE FROM ${outboxQueue} WHERE delivery_id = ANY($1::uuid[])`, [quarantinedIds]);
        }
        return { items };
      });
    } catch {
      // Lost claim acknowledgement leaves every admitted token uncertain.
      return { unknown: admissions || 1 };
    }
  }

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

  async function streamHeadAndCheck(client, ids = null) {
    const queryHead = async () => {
      if (!ids) {
        return (await client.query(`SELECT s.stream_id, s.key_id, s.sequence_number, s.event_hash, s.last_event_id,
          (SELECT LEFT(e.event_json, 131073) FROM ${audit} e WHERE e.event_id = s.last_event_id::text) AS head_event_json
          FROM ${streams} s WHERE s.stream_id = $1 FOR UPDATE`, [streamId])).rows?.[0];
      }
      if (ids.length === 1) {
        return (await client.query(`SELECT s.stream_id, s.key_id, s.sequence_number, s.event_hash, s.last_event_id,
          (SELECT LEFT(e.event_json, 131073) FROM ${audit} e WHERE e.event_id = s.last_event_id::text) AS head_event_json,
          (SELECT LEFT(e.event_json, 131073) FROM ${audit} e WHERE e.event_id = $2) AS existing_event_json
          FROM ${streams} s WHERE s.stream_id = $1 FOR UPDATE`, [streamId, ids[0]])).rows?.[0];
      }
      return (await client.query(`SELECT s.stream_id, s.key_id, s.sequence_number, s.event_hash, s.last_event_id,
        (SELECT LEFT(e.event_json, 131073) FROM ${audit} e WHERE e.event_id = s.last_event_id::text) AS head_event_json,
        EXISTS (SELECT 1 FROM ${audit} e WHERE e.event_id = ANY($2::varchar[])) AS has_duplicate
        FROM ${streams} s WHERE s.stream_id = $1 FOR UPDATE`, [streamId, ids])).rows?.[0];
    };
    let head = await queryHead();
    if (!head) {
      await client.query(`INSERT INTO ${streams} (stream_id, key_id, sequence_number, event_hash, last_event_id) VALUES ($1,$2,0,NULL,NULL) ON CONFLICT (stream_id) DO NOTHING`, [streamId, keyId]);
      head = await queryHead();
    }
    const sequence = Number(head?.sequence_number);
    if (!head || head.key_id !== keyId || !Number.isSafeInteger(sequence) || sequence < 0 || sequence >= Number.MAX_SAFE_INTEGER) throw failure('AUDIT_WORKER_STREAM_INVALID');
    if (sequence === 0) {
      if (head.event_hash !== null || head.last_event_id !== null) throw failure('AUDIT_WORKER_STREAM_INVALID');
    } else {
      let rawHead = head.head_event_json;
      // Under READ COMMITTED EvalPlanQual, if another worker advanced outbox_streams while we
      // waited on FOR UPDATE, the subquery snapshot can predate the newly inserted head event.
      // Re-read the head event in a fresh post-lock statement snapshot before failing closed.
      if (!rawHead && head.last_event_id) {
        rawHead = (await client.query(`SELECT LEFT(event_json, 131073) AS event_json FROM ${audit} WHERE event_id = $1`, [head.last_event_id])).rows?.[0]?.event_json;
      }
      let event;
      try { event = JSON.parse(rawHead); } catch { throw failure('AUDIT_WORKER_STREAM_INVALID'); }
      if (!verifyEvent(event, key) || event.integrity.streamId !== streamId || event.integrity.sequence !== sequence ||
        event.integrity.hash !== head.event_hash || event.integrity.keyId !== keyId || event.eventId !== head.last_event_id) throw failure('AUDIT_WORKER_STREAM_INVALID');
    }
    return { sequence, hash: head.event_hash, hasDuplicate: Boolean(head.has_duplicate), existingEventJson: head.existing_event_json ?? null };
  }

  async function streamHead(client) {
    const { sequence, hash } = await streamHeadAndCheck(client, null);
    return { sequence, hash };
  }

  async function succeed(client, row, event) {
    const result = await client.query(`WITH upd AS (
        UPDATE ${progress} SET status = 'succeeded', lease_token = NULL, lease_until = NULL, last_code = NULL,
          event_id = $2, event_hash = $3, stream_id = $4, sequence_number = $5, delivered_at = $6
        WHERE delivery_id = $1 RETURNING *
      ), del AS (
        DELETE FROM ${outboxQueue} WHERE delivery_id = $1
      )
      SELECT * FROM upd`,
      [row.delivery_id, event.eventId, event.integrity.hash, event.integrity.streamId, event.integrity.sequence, clock()]);
    if (result.rowCount !== 1) throw failure('AUDIT_WORKER_DELIVERY_FAILED');
    return receipt(result.rows[0]);
  }

  async function deliveredEvent(client, row, unsigned) {
    const found = (await client.query(`SELECT LEFT(event_json, 131073) AS event_json FROM ${audit} WHERE event_id = $1`, [row.delivery_id])).rows?.[0];
    return verifyDeliveredJson(found?.event_json, unsigned);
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

  async function advanceAndSucceedGroup(client, expectedSequence, items, events) {
    const last = events.at(-1);
    const deliveryIds = items.map(item => item.deliveryId);
    const result = await client.query(`WITH adv AS (
        UPDATE ${streams} SET sequence_number = $2, event_hash = $3, last_event_id = $4
        WHERE stream_id = $1 AND sequence_number = $5
        RETURNING 1 AS ok
      ), upd AS (
        UPDATE ${progress} p SET status = 'succeeded', lease_token = NULL, lease_until = NULL,
          last_code = NULL, event_id = b.id, event_hash = b.hash, stream_id = $1, sequence_number = b.seq, delivered_at = $10
        FROM unnest($6::uuid[], $7::uuid[], $8::text[], $9::bigint[]) AS b(id, token, hash, seq)
        WHERE EXISTS (SELECT 1 FROM adv)
          AND p.delivery_id = b.id AND p.status = 'pending' AND p.lease_token = b.token
        RETURNING p.delivery_id, p.status, p.attempts, p.event_id, p.event_hash, p.stream_id, p.sequence_number
      ), del AS (
        DELETE FROM ${outboxQueue}
        WHERE EXISTS (SELECT 1 FROM adv)
          AND delivery_id = ANY($6::uuid[])
        RETURNING delivery_id
      )
      SELECT adv.ok AS stream_updated,
        u.delivery_id, u.status, u.attempts, u.event_id, u.event_hash, u.stream_id, u.sequence_number
      FROM adv LEFT JOIN upd u ON TRUE`,
    [streamId, last.integrity.sequence, last.integrity.hash, last.eventId, expectedSequence,
      deliveryIds, items.map(item => item.token), events.map(event => event.integrity.hash),
      events.map(event => event.integrity.sequence), clock()]);
    if (!result.rows.length) throw failure('AUDIT_WORKER_STREAM_INVALID');
    const updatedRows = result.rows.filter(row => row.delivery_id !== null);
    if (updatedRows.length !== items.length) throw failure('AUDIT_WORKER_DELIVERY_FAILED');
    const saved = new Map(updatedRows.map(row => [row.delivery_id, row]));
    return events.map(event => {
      const row = saved.get(event.eventId);
      if (!row || row.status !== 'succeeded' || row.event_id !== event.eventId || row.event_hash !== event.integrity.hash ||
          row.stream_id !== streamId || Number(row.sequence_number) !== event.integrity.sequence) {
        throw failure('AUDIT_WORKER_DELIVERY_FAILED');
      }
      return receipt(row);
    });
  }

  async function deliver(items) {
    return transaction(async client => {
      const ids = items.map(item => item.deliveryId);
      const sources = await client.query(`SELECT ${sourceColumns} FROM ${outbox}
        WHERE delivery_id = ANY($1::uuid[]) ORDER BY capture_order FOR UPDATE`, [ids]);
      const current = await client.query(`SELECT * FROM ${progress} WHERE delivery_id = ANY($1::uuid[]) ORDER BY delivery_id FOR UPDATE`, [ids]);
      const byId = new Map(current.rows.map(row => [row.delivery_id, row]));
      const unsigned = [];
      // Failures local to a particular record are isolated before any append.
      // Only a confirmed rollback can return the private isolation signal.
      try {
        for (const [index, item] of items.entries()) {
          const source = sources.rows[index], row = byId.get(item.deliveryId);
          if (!source || source.delivery_id !== item.deliveryId || !row) throw failure('AUDIT_WORKER_SOURCE_INVALID');
          if (row.status === 'succeeded' && items.length === 1) return [await verifiedReceipt(client, source, row)];
          if (row.status !== 'pending' || row.lease_token !== item.token || !row.lease_until ||
            dateValue(row.lease_until).getTime() <= Date.parse(clock())) throw failure('AUDIT_WORKER_LEASE_LOST', 'unknown');
          if (source.content_hash !== row.content_hash) throw failure('AUDIT_WORKER_IDENTITY_MISMATCH');
          unsigned.push(await preparedContent(source, row, clock(), item));
        }
      } catch (problem) {
        if (items.length > 1) throw failure('AUDIT_WORKER_ISOLATE');
        throw problem;
      }
      const head = await streamHeadAndCheck(client, ids);
      if (items.length === 1) {
        const row = byId.get(ids[0]);
        const existing = verifyDeliveredJson(head.existingEventJson, unsigned[0]);
        if (existing) {
          if (existing.integrity.sequence > head.sequence) throw failure('AUDIT_WORKER_STREAM_INVALID');
          return [await succeed(client, row, existing)];
        }
      } else if (head.hasDuplicate || !Number.isSafeInteger(head.sequence + items.length)) {
        throw failure('AUDIT_WORKER_ISOLATE');
      }

      // The verified, locked predecessor anchors the complete sequence. No
      // in-memory sequence or receipt survives a rolled-back transaction.
      let prevHash = head.hash;
      const events = unsigned.map((content, index) => {
        const event = { ...JSON.parse(content), integrity: { algorithm: 'hmac-sha256', keyId, streamId,
          sequence: head.sequence + index + 1, prevHash } };
        event.integrity.hash = calculateHash(event, key);
        prevHash = event.integrity.hash;
        return deepFreeze(event);
      });
      await appendPostgresEvents(client, audit, events);
      return advanceAndSucceedGroup(client, head.sequence, items, events);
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
      const streamMismatch = code === 'AUDIT_WORKER_STREAM_INVALID';
      const exhausted = !streamMismatch && (NONRETRYABLE.has(code) || row.attempts >= maxAttempts ||
        Date.parse(timestamp) - dateValue(row.started_at).getTime() >= maxElapsedMs);
      const next = new Date(Date.parse(timestamp) + Math.min(maxDelayMs, baseDelayMs * 2 ** Math.min(30, row.attempts - 1))).toISOString();
      const result = await client.query(`UPDATE ${progress} SET status = $2, lease_token = NULL, lease_until = NULL, last_code = $3, next_attempt_at = $4 WHERE delivery_id = $1 RETURNING *`,
        [item.deliveryId, exhausted ? 'quarantined' : 'pending', code, exhausted ? timestamp : next]);
      if (exhausted) await client.query(`DELETE FROM ${outboxQueue} WHERE delivery_id = $1`, [item.deliveryId]);
      return receipt(result.rows[0]);
    });
  }

  async function complete(items) {
    if (!items.length) return { outcomes: [], streamInvalid: false };
    try { return { outcomes: await deliver(items), streamInvalid: false }; }
    catch (caught) {
      const streamInvalid = failures.has(caught) && caught.code === 'AUDIT_WORKER_STREAM_INVALID';
      if (streamInvalid) streamFault = true;
      const outcomes = [];
      for (const item of items) {
        if (items.length > 1 && failures.has(caught) && caught.code === 'AUDIT_WORKER_ISOLATE') {
          const single = await complete([item]);
          outcomes.push(...single.outcomes);
          if (single.streamInvalid) return { outcomes, streamInvalid: true };
          continue;
        }
        // Never replay a write on a lost acknowledgement. Lock and reconcile
        // each identity independently before scheduling a bounded retry.
        try {
          const observed = await reconcile(item.deliveryId);
          outcomes.push(observed.status === 'succeeded' ? observed : await recordFailure(item, caught));
        } catch { outcomes.push(null); }
      }
      return { outcomes, streamInvalid };
    }
  }

  async function execute() {
    const result = { succeeded: 0, retried: 0, quarantined: 0, unknown: 0, bytes: 0, receipts: [] };
    if (streamFault) { result.unknown++; return deepFreeze(result); }
    if (policyResolver?.ready) {
      try { await policyResolver.ready(); } catch { result.unknown++; return deepFreeze(result); }
    }
    let slots = maxEvents;
    let checkStream = true;
    while (slots > 0 && result.bytes < maxBytes) {
      const { items, unavailable, unknown, streamFault: faulted } = await claim(maxBytes - result.bytes, slots, checkStream);
      checkStream = false;
      if (faulted) { result.unknown++; break; }
      if (unknown) { result.unknown += unknown; break; }
      if (unavailable) { slots--; continue; }
      if (!items.length) break;
      slots -= items.length;
      const { outcomes: delivered, streamInvalid } = await complete(items.filter(item => item.token));
      let index = 0;
      for (const item of items) {
        result.bytes += item.bytes;
        const outcome = item.token ? delivered[index++] : item.receipt;
        if (!outcome) { result.unknown++; continue; }
        if (outcome.status === 'succeeded') result.succeeded++;
        else if (outcome.status === 'quarantined') result.quarantined++;
        else result.retried++;
        result.receipts.push(outcome);
      }
      // Halt further batches immediately when the configured stream head or key mismatches.
      if (streamInvalid) break;
    }
    return deepFreeze(result);
  }

  let unknownOutcomes=0, previousPending=null;
  async function health() {
    const {reachable,workerReady}=await poolReadiness(pool,{schemaName,outboxTableName,progressTableName,streamTableName,auditTableName});
    let ready=workerReady && !closed && !streamFault;
    if (ready) {
      try {
        const streamOk = await transaction(client => verifyStreamConfig(client));
        if (!streamOk) { streamFault = true; ready = false; }
      } catch { ready = false; }
    }
    if (ready && policyResolver) {
      try { await policyResolver.ready(); } catch { ready=false; }
    }
    return Object.freeze({reachable,workerReady,ready});
  }

  async function backlog() {
    const stats=await transaction(async client=>{
      const q=(await client.query(`SELECT count(*) AS pending,
        extract(epoch from ($1::timestamptz-min(o.captured_at)))*1000 AS oldest
        FROM ${outboxQueue} q JOIN ${outbox} o USING(delivery_id)`,[clock()])).rows[0];
      const quar=(await client.query(`SELECT count(*) AS quarantined FROM ${progress} WHERE status='quarantined'`)).rows[0];
      return {pending:Number(q.pending),quarantined:Number(quar.quarantined),
        oldestPendingMs:q.oldest===null ? null : Math.max(0,Number(q.oldest))};
    });
    return Object.freeze({...stats,unknownOutcomes,capacityWarning:stats.pending>=warnPending});
  }

  async function metrics() {
    const stats=await transaction(async client=>{
      const {rows}=await client.query(`SELECT count(*) AS retained, sum(octet_length(o.intent_json)) AS bytes,
        count(*) FILTER(WHERE p.status IS NULL OR p.status='pending') AS pending,
        count(*) FILTER(WHERE p.status='quarantined') AS quarantined,
        count(*) FILTER(WHERE p.status='succeeded') AS succeeded,
        count(*) FILTER(WHERE p.status='succeeded' AND p.delivered_at IS NULL) AS unaged_succeeded,
        sum(p.attempts+p.prior_attempts-CASE WHEN p.last_code='AUDIT_WORKER_REARMED' THEN 1 ELSE 0 END) AS attempts,
        sum(greatest(p.attempts+p.prior_attempts-1-CASE WHEN p.last_code='AUDIT_WORKER_REARMED' THEN 1 ELSE 0 END,0)) AS retries,
        sum(p.recoveries) AS recoveries,
        extract(epoch from ($1::timestamptz-min(o.captured_at) FILTER(WHERE p.status IS NULL OR p.status='pending')))*1000 AS oldest,
        avg(greatest(0,extract(epoch from (p.delivered_at-o.captured_at))*1000)) FILTER(WHERE p.delivered_at IS NOT NULL) AS latency
        FROM ${outbox} o LEFT JOIN ${progress} p USING(delivery_id)`,[clock()]);
      const r=rows[0];
      return {retained:Number(r.retained),sourceBytes:Number(r.bytes),pending:Number(r.pending),quarantined:Number(r.quarantined),
        succeeded:Number(r.succeeded),unagedSucceeded:Number(r.unaged_succeeded),attempts:Number(r.attempts),retries:Number(r.retries),recoveries:Number(r.recoveries),
        oldestPendingMs:r.oldest===null ? null : Math.max(0,Number(r.oldest)),
        meanDeliveryMs:r.latency===null ? null : Number(r.latency)};
    });
    const delta=previousPending===null ? null : stats.pending-previousPending;
    previousPending=stats.pending;
    return Object.freeze({...stats,pendingDelta:delta,unknownOutcomes,capacityWarning:stats.pending>=warnPending});
  }

  async function allow(action,credentials) {
    if (closed) throw failure('AUDIT_WORKER_CLOSED');
    try { if (await authorizeRecovery?.(action,credentials)===true) return; } catch { /* deny */ }
    throw failure('AUDIT_WORKER_FORBIDDEN');
  }

  async function inspectQuarantine(credentials,count=25) {
    await allow('inspect',credentials);
    limit(count,1,100);
    return transaction(async client=>{
      const {rows}=await client.query(`SELECT delivery_id,attempts,prior_attempts,recoveries,last_code,next_attempt_at
        FROM ${progress} WHERE status='quarantined' ORDER BY next_attempt_at,delivery_id LIMIT $1`,[count]);
      return deepFreeze(rows.map(r=>({deliveryId:uuid(r.delivery_id),attempts:r.prior_attempts+r.attempts,
        recoveries:r.recoveries,code:r.last_code,quarantinedAt:dateValue(r.next_attempt_at).toISOString()})));
    });
  }

  async function recover(deliveryId,credentials) {
    await allow('recover',credentials);
    uuid(deliveryId);
    if (policyResolver) {
      try { await policyResolver.ready(); } catch { throw failure('AUDIT_WORKER_POLICY_NOT_READY','unknown'); }
    }
    return transaction(async client=>{
      const {source,row}=await lockedRows(client,deliveryId);
      if (!source || !row || row.status!=='quarantined' || row.lease_token || row.recoveries>=100 ||
          source.content_hash!==row.content_hash) throw failure('AUDIT_WORKER_RECOVERY_REJECTED');
      const now=clock();
      const content=await preparedContent(source,row,now);
      if (Buffer.byteLength(content)+512>maxBytes) throw failure('AUDIT_WORKER_CAPACITY_EXCEEDED');
      const event=await deliveredEvent(client,row,content);
      if (event) {
        const head=await streamHead(client);
        if (event.integrity.sequence>head.sequence) throw failure('AUDIT_WORKER_STREAM_INVALID');
        return succeed(client,row,event);
      }
      const {rows}=await client.query(`UPDATE ${progress} SET status='pending', prior_attempts=prior_attempts+attempts,
        recoveries=recoveries+1,last_recovery_at=$2,started_at=$2,next_attempt_at=$2,attempts=1,
        last_code='AUDIT_WORKER_REARMED',prepared_json=COALESCE(prepared_json,$3)
        WHERE delivery_id=$1 AND status='quarantined' RETURNING *`,[deliveryId,now,content]);
      // Ensure the exact (delivery_id, capture_order) queue entry exists using only SELECT/INSERT/DELETE.
      // Fail closed if a conflicting queue entry occupies this capture_order rather than silently stranding.
      const existingQueue = (await client.query(
        `SELECT delivery_id, capture_order FROM ${outboxQueue} WHERE delivery_id = $1 OR capture_order = $2`,
        [deliveryId, source.capture_order]
      )).rows;
      const exactQueued = existingQueue.some((q) => q.delivery_id === deliveryId && String(q.capture_order) === String(source.capture_order));
      if (!exactQueued) {
        if (existingQueue.some((q) => q.delivery_id === deliveryId)) {
          await client.query(`DELETE FROM ${outboxQueue} WHERE delivery_id = $1`, [deliveryId]);
        }
        const inserted = await client.query(
          `INSERT INTO ${outboxQueue} (delivery_id, capture_order) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
          [deliveryId, source.capture_order]
        );
        if (inserted.rowCount !== 1) throw failure('AUDIT_WORKER_RECOVERY_REJECTED');
      }
      return receipt(rows[0]);
    });
  }

  async function inspectQueueRowLocks(client, candidateIds) {
    // Detect active single-transaction row locks on audit_outbox_queue using only SELECT
    // privilege (q.xmax + pg_catalog.pg_locks) so least-privilege delivery roles without
    // UPDATE on audit_outbox_queue never need SELECT FOR UPDATE. If a hardened database
    // revokes SELECT on pg_catalog.pg_locks (42501), fall back gracefully to Layer 2's
    // bounded savepoint lock_timeout on DELETE.
    await client.query('SAVEPOINT aw_repair_qlock');
    try {
      const rows = (await client.query(`SELECT q.delivery_id,
          EXISTS (
            SELECT 1 FROM pg_catalog.pg_locks l
            WHERE l.locktype = 'transactionid'
              AND l.transactionid = q.xmax
              AND l.granted
              AND l.pid <> pg_backend_pid()
          ) AS queue_locked
        FROM ${outboxQueue} q
        WHERE q.delivery_id = ANY($1::uuid[])
        ORDER BY q.capture_order, q.delivery_id`, [candidateIds])).rows;
      await client.query('RELEASE SAVEPOINT aw_repair_qlock');
      return rows;
    } catch (err) {
      if (err?.code === '42501') {
        await client.query('ROLLBACK TO SAVEPOINT aw_repair_qlock');
        await client.query('RELEASE SAVEPOINT aw_repair_qlock');
        return (await client.query(
          `SELECT delivery_id, FALSE AS queue_locked FROM ${outboxQueue} WHERE delivery_id = ANY($1::uuid[]) ORDER BY capture_order, delivery_id`,
          [candidateIds]
        )).rows;
      }
      throw err;
    }
  }

  async function boundedPruneQueue(client, deletableIds, staleState, requeueableIds) {
    if (!deletableIds.length) return;
    // Phase 1 and Phase 2 share one combined timeout budget across the entire repairQueue() pass.
    // Once exhausted, defer remaining candidates immediately without starting another protected delete.
    if (staleState.remainingTimeouts <= 0) {
      for (const id of deletableIds) staleState.skippedLocked.add(id);
      return;
    }
    const priorLockTimeout = lockTimeoutMs !== undefined
      ? `${lockTimeoutMs}ms`
      : (await client.query("SELECT current_setting('lock_timeout') AS value")).rows[0].value;
    // Cap per-delete lock wait so rare MultiXact locks or TOCTOU races between lock inspection
    // and DELETE fail fast within a savepoint without blocking or aborting the repair batch.
    const pruneLockMs = lockTimeoutMs !== undefined ? Math.min(lockTimeoutMs, 25) : 25;
    const deleteSql = `DELETE FROM ${outboxQueue} q
      WHERE q.delivery_id = ANY($1::uuid[])
        AND (
          NOT EXISTS (SELECT 1 FROM ${outbox} o WHERE o.delivery_id = q.delivery_id)
          OR EXISTS (SELECT 1 FROM ${outbox} o WHERE o.delivery_id = q.delivery_id AND o.capture_order <> q.capture_order)
          OR EXISTS (SELECT 1 FROM ${progress} p WHERE p.delivery_id = q.delivery_id AND p.status IN ('succeeded', 'quarantined'))
        )
      RETURNING q.delivery_id`;

    async function tryDelete(ids) {
      await client.query('SAVEPOINT aw_repair_prune');
      try {
        await client.query("SELECT set_config('lock_timeout', $1, true)", [`${pruneLockMs}ms`]);
        const del = await client.query(deleteSql, [ids]);
        await client.query('RELEASE SAVEPOINT aw_repair_prune');
        await client.query("SELECT set_config('lock_timeout', $1, true)", [priorLockTimeout]);
        return { ok: true, deletedIds: del.rows.map((row) => row.delivery_id) };
      } catch (err) {
        if (err?.code === '55P03') {
          staleState.remainingTimeouts -= 1;
          await client.query('ROLLBACK TO SAVEPOINT aw_repair_prune');
          await client.query('RELEASE SAVEPOINT aw_repair_prune');
          await client.query("SELECT set_config('lock_timeout', $1, true)", [priorLockTimeout]);
          return { ok: false, lockTimeout: true };
        }
        throw err;
      }
    }

    const recordDeleted = (deletedIds) => {
      for (const id of deletedIds) {
        staleState.pruned.add(id);
        staleState.skippedLocked.delete(id);
        if (requeueableIds.has(id)) staleState.requeueNeeded = true;
      }
    };

    const bulk = await tryDelete(deletableIds);
    if (bulk.ok) {
      recordDeleted(bulk.deletedIds);
      return;
    }
    if (deletableIds.length === 1) {
      staleState.skippedLocked.add(deletableIds[0]);
      return;
    }
    // Each timed-out DELETE (including the bulk attempt) consumes one slot from the shared 16-slot budget.
    for (let i = 0; i < deletableIds.length; i++) {
      const id = deletableIds[i];
      if (staleState.remainingTimeouts <= 0) {
        staleState.skippedLocked.add(id);
        continue;
      }
      const single = await tryDelete([id]);
      if (single.ok) {
        recordDeleted(single.deletedIds);
      } else {
        staleState.skippedLocked.add(id);
      }
    }
  }

  async function pruneValidatedStale(client, candidateIds, dryRun = false, staleState, trackRequeue = false) {
    if (!candidateIds.length) return;
    // Follow the canonical lock order (audit_outbox -> outbox_progress) using SKIP LOCKED
    // so repair coordinates safely with recover(), claim() and deliver() without deadlocking.
    const lockedSources = new Map(
      (await client.query(
        `SELECT delivery_id, capture_order FROM ${outbox} WHERE delivery_id = ANY($1::uuid[]) ORDER BY capture_order FOR UPDATE SKIP LOCKED`,
        [candidateIds]
      )).rows.map((row) => [row.delivery_id, String(row.capture_order)])
    );
    const unlockedIds = candidateIds.filter((id) => !lockedSources.has(id));
    const existingUnlocked = unlockedIds.length
      ? new Set((await client.query(`SELECT delivery_id FROM ${outbox} WHERE delivery_id = ANY($1::uuid[])`, [unlockedIds])).rows.map((row) => row.delivery_id))
      : new Set();
    for (const id of existingUnlocked) {
      staleState.seen.add(id);
      staleState.skippedLocked.add(id);
    }
    const confirmedOrphans = unlockedIds.filter((id) => !existingUnlocked.has(id));
    const activeOrphans = confirmedOrphans.length
      ? (await client.query(`SELECT delivery_id FROM ${outboxQueue} WHERE delivery_id = ANY($1::uuid[])`, [confirmedOrphans])).rows.map((row) => row.delivery_id)
      : [];
    const activeOrphanSet = new Set(activeOrphans);
    for (const id of confirmedOrphans) {
      if (!activeOrphanSet.has(id)) staleState.skippedLocked.delete(id);
    }

    const lockedSourceIds = [...lockedSources.keys()];
    const lockedProgress = new Map();
    const lockedQueueOrders = new Map();
    if (lockedSourceIds.length) {
      for (const row of (await client.query(
        `SELECT delivery_id, status FROM ${progress} WHERE delivery_id = ANY($1::uuid[]) ORDER BY delivery_id FOR UPDATE SKIP LOCKED`,
        [lockedSourceIds]
      )).rows) {
        lockedProgress.set(row.delivery_id, row.status);
      }
      const missingProgIds = lockedSourceIds.filter((id) => !lockedProgress.has(id));
      if (missingProgIds.length) {
        const busyProg = new Set((await client.query(`SELECT delivery_id FROM ${progress} WHERE delivery_id = ANY($1::uuid[])`, [missingProgIds])).rows.map((row) => row.delivery_id));
        for (const id of busyProg) {
          staleState.seen.add(id);
          staleState.skippedLocked.add(id);
          lockedSources.delete(id);
        }
      }
      const safeSourceIds = [...lockedSources.keys()];
      if (safeSourceIds.length) {
        for (const row of (await client.query(
          `SELECT delivery_id, capture_order FROM ${outboxQueue} WHERE delivery_id = ANY($1::uuid[])`,
          [safeSourceIds]
        )).rows) {
          lockedQueueOrders.set(row.delivery_id, String(row.capture_order));
        }
      }
    }

    const pruneIds = [...activeOrphans];
    const requeueableIds = new Set();
    for (const [id, sourceOrder] of lockedSources) {
      const queueOrder = lockedQueueOrders.get(id);
      if (queueOrder === undefined) {
        staleState.skippedLocked.delete(id);
        continue;
      }
      const status = lockedProgress.get(id);
      // Only prune rows that remain terminal (succeeded/quarantined) or carry a corrupted capture_order
      // under both audit_outbox and outbox_progress locks; newly recovered pending rows stay intact.
      if (queueOrder !== sourceOrder || status === 'succeeded' || status === 'quarantined') {
        pruneIds.push(id);
        if (trackRequeue && queueOrder !== sourceOrder && status !== 'succeeded' && status !== 'quarantined') {
          requeueableIds.add(id);
        }
      } else {
        staleState.skippedLocked.delete(id);
      }
    }
    if (!pruneIds.length) return;

    const inspected = await inspectQueueRowLocks(client, pruneIds);
    const presentSet = new Set();
    const deletableIds = [];
    for (const row of inspected) {
      presentSet.add(row.delivery_id);
      staleState.seen.add(row.delivery_id);
      if (row.queue_locked) {
        staleState.skippedLocked.add(row.delivery_id);
      } else {
        deletableIds.push(row.delivery_id);
      }
    }
    for (const id of pruneIds) {
      if (!presentSet.has(id)) staleState.skippedLocked.delete(id);
    }
    if (!dryRun && deletableIds.length) {
      await boundedPruneQueue(client, deletableIds, staleState, requeueableIds);
    }
  }

  async function repairQueue(credentials, rawOptions = {}) {
    await allow('recover', credentials);
    const { limit: batchLimit = 250, dryRun = false } = optionsFor(rawOptions, ['limit', 'dryRun'], 'Worker queue repair');
    limit(batchLimit, 1, 1000);
    if (typeof dryRun !== 'boolean') throw new TypeError('Queue repair dryRun requires a boolean');
    return transaction(async (client) => {
      // Track distinct stale queue identities across Phase 1 and Phase 2 so a locked blocker
      // rediscovered in Phase 2 is still revalidated under lock without double-counting stale.
      const staleState = {
        seen: new Set(),
        pruned: new Set(),
        skippedLocked: new Set(),
        remainingTimeouts: 16,
        requeueNeeded: false
      };

      // Phase 1: discover and lock-reverify stale/orphaned queue rows FIRST so freed capture_order slots
      // become immediately available for Phase 2, concurrent recover() transitions are never pruned,
      // and locked stale candidates remain observable in both dryRun and write passes.
      const staleRows = (await client.query(`SELECT q.delivery_id FROM ${outboxQueue} q
        LEFT JOIN ${outbox} o ON o.delivery_id = q.delivery_id
        LEFT JOIN ${progress} p ON p.delivery_id = q.delivery_id
        WHERE o.delivery_id IS NULL OR o.capture_order <> q.capture_order OR p.status IN ('succeeded', 'quarantined')
        ORDER BY q.capture_order, q.delivery_id LIMIT $1`, [batchLimit])).rows;
      const staleHitLimit = staleRows.length === batchLimit;
      if (staleRows.length) {
        await pruneValidatedStale(client, staleRows.map((row) => row.delivery_id), dryRun, staleState, false);
      }

      // Phase 2: bounded lock-free candidate discovery followed by canonical-order SKIP LOCKED
      // revalidation and non-locking confirmation of skipped eligible rows so locked sources
      // never masquerade as a clean queue in either dryRun or write mode, without mutating
      // prepared_json, retry counts, or active leases.
      const discoveredMissing = (await client.query(`SELECT o.delivery_id, o.capture_order
        FROM ${outbox} o LEFT JOIN ${progress} p ON p.delivery_id = o.delivery_id
        WHERE (p.delivery_id IS NULL OR p.status = 'pending')
          AND NOT EXISTS (SELECT 1 FROM ${outboxQueue} q WHERE q.delivery_id = o.delivery_id)
        ORDER BY o.capture_order LIMIT $1`, [batchLimit])).rows;
      const missingHitLimit = discoveredMissing.length === batchLimit;
      let missing = 0;
      let repaired = 0;
      let skippedMissingLocked = 0;
      let unresolvedMissing = false;
      if (discoveredMissing.length) {
        const discoveredIds = discoveredMissing.map((row) => row.delivery_id);
        const lockedMissing = (await client.query(`SELECT o.delivery_id, o.capture_order
          FROM ${outbox} o
          WHERE o.delivery_id = ANY($1::uuid[])
          ORDER BY o.capture_order FOR UPDATE OF o SKIP LOCKED`, [discoveredIds])).rows;
        const lockedIdSet = new Set(lockedMissing.map((row) => row.delivery_id));
        const skippedSourceIds = discoveredIds.filter((id) => !lockedIdSet.has(id));
        if (skippedSourceIds.length) {
          // Confirm non-lockingly that skipped sources are still eligible missing rows (not concurrently
          // delivered, quarantined, compacted, or already enqueued).
          const confirmedBusy = await client.query(`SELECT o.delivery_id
            FROM ${outbox} o LEFT JOIN ${progress} p ON p.delivery_id = o.delivery_id
            WHERE o.delivery_id = ANY($1::uuid[])
              AND (p.delivery_id IS NULL OR p.status = 'pending')
              AND NOT EXISTS (SELECT 1 FROM ${outboxQueue} q WHERE q.delivery_id = o.delivery_id)`, [skippedSourceIds]);
          skippedMissingLocked += confirmedBusy.rows.length;
        }

        const lockedIds = lockedMissing.map((row) => row.delivery_id);
        const lockedProg = new Map();
        const busyProgSet = new Set();
        if (lockedIds.length) {
          for (const row of (await client.query(
            `SELECT delivery_id, status FROM ${progress} WHERE delivery_id = ANY($1::uuid[]) ORDER BY delivery_id FOR UPDATE SKIP LOCKED`,
            [lockedIds]
          )).rows) {
            lockedProg.set(row.delivery_id, row.status);
          }
          const unlockedProgIds = lockedIds.filter((id) => !lockedProg.has(id));
          if (unlockedProgIds.length) {
            const busyProgRows = (await client.query(
              `SELECT delivery_id, status FROM ${progress} WHERE delivery_id = ANY($1::uuid[])`,
              [unlockedProgIds]
            )).rows;
            for (const row of busyProgRows) {
              busyProgSet.add(row.delivery_id);
              if (row.status === 'pending') skippedMissingLocked += 1;
            }
          }
        }
        const eligible = lockedMissing.filter((row) => {
          if (busyProgSet.has(row.delivery_id)) return false;
          const status = lockedProg.get(row.delivery_id);
          return status === undefined || status === 'pending';
        });
        const existingQueued = eligible.length
          ? new Map((await client.query(`SELECT delivery_id, capture_order FROM ${outboxQueue} WHERE delivery_id = ANY($1::uuid[])`,
            [eligible.map((row) => row.delivery_id)])).rows.map((row) => [row.delivery_id, String(row.capture_order)]))
          : new Map();
        const toInsert = eligible.filter((row) => existingQueued.get(row.delivery_id) !== String(row.capture_order));
        missing = toInsert.length + skippedMissingLocked;
        if (!dryRun && toInsert.length) {
          // If an orphan or stale queue entry beyond Phase 1's batchLimit (or unlocked since Phase 1)
          // still occupies a target capture_order, lock-reverify and prune that specific blocking entry
          // before inserting, tracking distinct stale identities in staleState.
          const blocking = (await client.query(`SELECT q.delivery_id FROM ${outboxQueue} q
            LEFT JOIN ${outbox} o ON o.delivery_id = q.delivery_id
            LEFT JOIN ${progress} p ON p.delivery_id = q.delivery_id
            WHERE q.capture_order = ANY($1::bigint[]) AND q.delivery_id <> ALL($2::uuid[])
              AND (o.delivery_id IS NULL OR o.capture_order <> q.capture_order OR p.status IN ('succeeded', 'quarantined'))`,
          [toInsert.map((row) => row.capture_order), toInsert.map((row) => row.delivery_id)])).rows;
          if (blocking.length) {
            await pruneValidatedStale(client, blocking.map((row) => row.delivery_id), false, staleState, true);
          }
          const ins = await client.query(`INSERT INTO ${outboxQueue} (delivery_id, capture_order)
            SELECT b.id, b.ord FROM unnest($1::uuid[], $2::bigint[]) AS b(id, ord) ON CONFLICT DO NOTHING`,
          [toInsert.map((row) => row.delivery_id), toInsert.map((row) => row.capture_order)]);
          repaired = ins.rowCount ?? 0;
          if (repaired < toInsert.length) unresolvedMissing = true;
        }
      }
      return Object.freeze({
        missing,
        repaired,
        stale: staleState.seen.size,
        pruned: staleState.pruned.size,
        mayHaveMore: missingHitLimit || staleHitLimit || unresolvedMissing || staleState.skippedLocked.size > 0 || staleState.requeueNeeded || skippedMissingLocked > 0,
        dryRun
      });
    });
  }

  return Object.freeze({
    health,backlog,metrics,inspectQuarantine,recover,repairQueue,
    runOnce() {
      if (closed) return Promise.reject(failure('AUDIT_WORKER_CLOSED'));
      if (running) return Promise.reject(failure('AUDIT_WORKER_BACKPRESSURE'));
      running = execute().then(result=>{ unknownOutcomes+=result.unknown; return result; }).finally(() => { running = null; });
      return running;
    },
    reconcile,
    async close() { closed = true; if (running) await running; await preparer.close(); }
  });
}

function buildPostgresOutboxWorkerSchema(options = {}) {
  const { schemaName = 'public', progressTableName = 'outbox_progress', streamTableName = 'outbox_streams' } =
    optionsFor(options,schemaKeys,'Worker schema');
  for (const name of [schemaName, progressTableName, streamTableName]) assertSafeIdentifier(name);
  return `CREATE TABLE IF NOT EXISTS "${schemaName}"."${progressTableName}" (
  delivery_id UUID PRIMARY KEY,
  ${progressV2.join(',\n  ')},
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
) WITH (toast_tuple_target = 128, autovacuum_vacuum_scale_factor = 0.05, autovacuum_vacuum_threshold = 50);
CREATE INDEX IF NOT EXISTS "${progressTableName}_ready" ON "${schemaName}"."${progressTableName}" (status, next_attempt_at, lease_until) WHERE status IN ('pending', 'quarantined');
CREATE INDEX IF NOT EXISTS "${progressTableName}_event_id" ON "${schemaName}"."${progressTableName}" (event_id) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS "${progressTableName}_succeeded_delivered" ON "${schemaName}"."${progressTableName}" (delivered_at, delivery_id) WHERE status = 'succeeded' AND delivered_at IS NOT NULL;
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
