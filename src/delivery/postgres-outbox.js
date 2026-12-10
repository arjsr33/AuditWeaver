'use strict';

const { createHash } = require('node:crypto');
const { types } = require('node:util');
const { snapshotJson, deepFreeze } = require('../validation');
const { canonicalStringify } = require('../integrity');
const { assertSafeIdentifier, dateValue } = require('../transports/shared');
const { normalizeOutboxPolicyBinding, isOutboxPolicyAdmission, isOutboxPolicyError } = require('./policy-bound-outbox');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const KINDS = ['create', 'read', 'update', 'delete', 'bulk', 'authentication', 'authorization', 'permission_change', 'admin', 'export', 'share'];
const RESULTS = ['success', 'failure', 'denied', 'error', 'unknown'];
const INTENT_FIELDS = ['deliveryId', 'occurredAt', 'kind', 'result', 'resourceId', 'sensitivity', 'bulk'];
const TRANSACTION_FIELDS = ['transactionId', 'tenantId', 'actor', 'correlationId', 'intent'];
const ENVELOPE_FIELDS = ['version', 'transactionId', 'tenantId', 'actor', 'correlationId', 'isPrimary', 'policyBinding', ...INTENT_FIELDS];
const failures = new WeakSet();

function error(code, transactionId, status = 'failed', receipts = []) {
  const failure = new Error('PostgreSQL outbox operation did not complete as requested');
  failure.code = code;
  failure.status = status;
  if (transactionId) failure.transactionId = transactionId;
  failure.receipts = deepFreeze(receipts.map((item) => ({ ...item })));
  failures.add(failure);
  return Object.freeze(failure);
}

function rejected(failure) {
  const result = Promise.reject(failure);
  result.catch(() => {});
  return result;
}

function record(input, fields, required = fields) {
  if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(input))) throw new TypeError('Outbox input must be a plain data object');
  for (const field of Reflect.ownKeys(input)) {
    const descriptor = Object.getOwnPropertyDescriptor(input, field);
    if (typeof field !== 'string' || !fields.includes(field) || !descriptor.enumerable ||
      !Object.hasOwn(descriptor, 'value') || descriptor.value === undefined) throw new TypeError('Outbox input contains an unsupported field');
  }
  if (required.some((field) => !Object.hasOwn(input, field))) throw new TypeError('Outbox input is missing required fields');
}

function uuid(input) {
  if (typeof input !== 'string' || !UUID.test(input)) throw new TypeError('Outbox identifiers require lowercase opaque UUIDs');
  return input;
}

function choice(input, values) {
  if (!values.includes(input)) throw new TypeError('Unsupported outbox enumeration');
  return input;
}

function prepareOutboxIntent(input) {
  record(input, INTENT_FIELDS, ['deliveryId', 'occurredAt', 'kind', 'result']);
  if (typeof input.occurredAt !== 'string') throw new TypeError('Outbox occurrence time requires an explicit ISO timestamp');
  const intent = {
    deliveryId: uuid(input.deliveryId), occurredAt: dateValue(input.occurredAt).toISOString(),
    kind: choice(input.kind, KINDS), result: choice(input.result, RESULTS)
  };
  if (Object.hasOwn(input, 'resourceId')) intent.resourceId = uuid(input.resourceId);
  if (Object.hasOwn(input, 'sensitivity')) intent.sensitivity = choice(input.sensitivity, ['public', 'internal', 'confidential', 'restricted']);
  if (intent.kind === 'read' && !['confidential', 'restricted'].includes(intent.sensitivity)) {
    throw new TypeError('Outbox read evidence requires an explicit sensitive classification');
  }
  if (intent.kind === 'bulk') {
    record(input.bulk, ['kind', 'count']);
    const kind = choice(input.bulk.kind, ['create', 'read', 'update', 'delete', 'mixed']);
    if (!Number.isSafeInteger(input.bulk.count) || input.bulk.count < 0 || input.bulk.count > 1000000) throw new TypeError('Outbox bulk count must be bounded');
    if (kind === 'read' && !['confidential', 'restricted'].includes(intent.sensitivity)) throw new TypeError('Outbox read evidence requires an explicit sensitive classification');
    intent.bulk = { kind, count: input.bulk.count };
  } else if (Object.hasOwn(input, 'bulk')) throw new TypeError('Outbox bulk summary requires a bulk operation');
  return deepFreeze(intent);
}

function prepareTransaction(input) {
  record(input, TRANSACTION_FIELDS);
  record(input.actor, ['type', 'id']);
  return deepFreeze({
    transactionId: uuid(input.transactionId), tenantId: uuid(input.tenantId),
    actor: { type: choice(input.actor.type, ['user', 'service', 'system', 'job']), id: uuid(input.actor.id) },
    correlationId: uuid(input.correlationId), intent: prepareOutboxIntent(input.intent)
  });
}

function preparedEnvelope(transaction, intent, isPrimary, binding) {
  const envelope = { version: binding ? 2 : 1, transactionId: transaction.transactionId, tenantId: transaction.tenantId,
    actor: transaction.actor, correlationId: transaction.correlationId, isPrimary, ...intent,
    ...(binding ? { policyBinding: normalizeOutboxPolicyBinding(binding) } : {}) };
  const content = canonicalStringify(envelope);
  const contentHash = createHash('sha256').update(`auditweaver:postgres-outbox:v${envelope.version}\0`).update(content).digest('hex');
  return { envelope, content, contentHash, bytes: Buffer.byteLength(content) };
}

function receipt(item) {
  return { deliveryId: item.envelope.deliveryId, contentHash: item.contentHash, status: 'captured' };
}

function receiptList(items) {
  return items.map(receipt).sort((left, right) => left.deliveryId < right.deliveryId ? -1 : left.deliveryId > right.deliveryId ? 1 : 0);
}

function readStored(row, transactionId) {
  try {
    if (!row || typeof row.intent_json !== 'string' || row.intent_json.length > 4096 ||
      typeof row.content_hash !== 'string' || !/^[a-f0-9]{64}$/u.test(row.content_hash)) throw new Error();
    const data = snapshotJson(JSON.parse(row.intent_json), { maxBytes: 4096, maxNodes: 64, maxDepth: 4, rejectUnsafeKeys: true });
    record(data, ENVELOPE_FIELDS, ['version', 'transactionId', 'tenantId', 'actor', 'correlationId', 'isPrimary', 'deliveryId', 'occurredAt', 'kind', 'result']);
    if (![1, 2].includes(data.version) || typeof data.isPrimary !== 'boolean' ||
      (data.version === 1 && Object.hasOwn(data, 'policyBinding')) || (data.version === 2 && !Object.hasOwn(data, 'policyBinding'))) throw new Error();
    const { isPrimary, transactionId: storedId, tenantId, actor, correlationId } = data;
    const intent = Object.fromEntries(INTENT_FIELDS.filter((field) => Object.hasOwn(data, field)).map((field) => [field, data[field]]));
    const transaction = prepareTransaction({ transactionId: storedId, tenantId, actor, correlationId, intent });
    const prepared = preparedEnvelope(transaction, transaction.intent, isPrimary, data.policyBinding);
    if (prepared.content !== row.intent_json || prepared.contentHash !== row.content_hash ||
      row.delivery_id !== prepared.envelope.deliveryId || row.transaction_id !== transactionId ||
      row.is_primary !== isPrimary || storedId !== transactionId) throw new Error();
    return prepared;
  } catch {
    throw error('AUDIT_OUTBOX_STORED_CONTENT_INVALID', transactionId, 'unknown');
  }
}

function positiveLimit(value, maximum) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new TypeError('Outbox limits require bounded positive integers');
  return value;
}

function businessStatement(statement, values) {
  // A narrow API contract for trusted preauthored application SQL, not a SQL security parser.
  if (typeof statement !== 'string' || statement.length > 16384 || !/^\s*(SELECT|INSERT|UPDATE|DELETE)\b/iu.test(statement) ||
    /;|--|\/\*|\*\/|\0/u.test(statement)) throw new TypeError('Outbox business statements require one permitted preauthored command');
  const safe = snapshotJson(values, { maxBytes: 65536, maxNodes: 2048, maxDepth: 16, rejectUnsafeKeys: true });
  if (!Array.isArray(safe) || safe.length > 1000) throw new TypeError('Outbox business values require a bounded array');
  return { text: statement, values: safe, queryMode: 'extended' };
}

function createPostgresOutbox({ pool, tableName = 'audit_outbox', schemaName = 'public', maxEvents = 100, maxBytes = 262144,
  maxStoredEvents, maxStoredBytes, statementTimeoutMs, lockTimeoutMs, policyAdmission } = {}) {
  if (!pool || typeof pool.connect !== 'function') throw new TypeError('PostgreSQL outbox requires a dedicated pg pool interface');
  assertSafeIdentifier(tableName, 'tableName');
  assertSafeIdentifier(schemaName, 'schemaName');
  positiveLimit(maxEvents, 1000);
  positiveLimit(maxBytes, 4 * 1024 * 1024);
  if (maxStoredEvents !== undefined) positiveLimit(maxStoredEvents, 1000000000);
  if (maxStoredBytes !== undefined) positiveLimit(maxStoredBytes, Number.MAX_SAFE_INTEGER);
  if (statementTimeoutMs !== undefined) positiveLimit(statementTimeoutMs, 86400000);
  if (lockTimeoutMs !== undefined) positiveLimit(lockTimeoutMs, 86400000);
  if (policyAdmission !== undefined && !isOutboxPolicyAdmission(policyAdmission)) throw new TypeError('Outbox policy admission must come from the policy binding factory');
  const capacityLimited = maxStoredEvents !== undefined || maxStoredBytes !== undefined;
  const table = `"${schemaName}"."${tableName}"`;
  const selectRows = `SELECT delivery_id, transaction_id, is_primary, content_hash, intent_json FROM ${table}`;
  const timeoutExpressions = [];
  const timeoutValues = [];
  for (const [setting, value] of [['statement_timeout', statementTimeoutMs], ['lock_timeout', lockTimeoutMs]]) {
    if (value !== undefined) {
      timeoutValues.push(`${value}ms`);
      timeoutExpressions.push(`set_config('${setting}', $${timeoutValues.length}, TRUE)`);
    }
  }
  const timeoutStatement = timeoutExpressions.length ? `SELECT ${timeoutExpressions.join(', ')}` : null;

  async function admissionFor(transaction) {
    if (!policyAdmission) return null;
    try {
      const admission = await policyAdmission.begin(transaction);
      normalizeOutboxPolicyBinding(admission.primaryBinding);
      return admission;
    } catch { throw error('AUDIT_OUTBOX_POLICY_REJECTED', transaction.transactionId); }
  }

  async function enforceCapacity(client, transactionId) {
    if (!capacityLimited) return;
    const result = await client.query(`SELECT COUNT(*) AS stored_events, COALESCE(SUM(OCTET_LENGTH(intent_json)), 0) AS stored_bytes FROM ${table}`);
    const row = result?.rows?.[0];
    try {
      if (!row || !/^[0-9]+$/u.test(row.stored_events) || !/^[0-9]+$/u.test(row.stored_bytes)) throw new Error();
      if ((maxStoredEvents !== undefined && BigInt(row.stored_events) > BigInt(maxStoredEvents)) ||
        (maxStoredBytes !== undefined && BigInt(row.stored_bytes) > BigInt(maxStoredBytes))) {
        throw error('AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED', transactionId);
      }
    } catch (problem) {
      throw failures.has(problem) ? problem : error('AUDIT_OUTBOX_CAPACITY_UNKNOWN', transactionId, 'unknown');
    }
  }

  async function insert(client, prepared) {
    const event = prepared.envelope;
    const result = await client.query(`INSERT INTO ${table} (delivery_id, transaction_id, is_primary, content_hash, intent_json) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING delivery_id`,
      [event.deliveryId, event.transactionId, event.isPrimary, prepared.contentHash, prepared.content]);
    if (result?.rowCount === 1) return true;
    if (result?.rowCount !== 0) throw error('AUDIT_OUTBOX_CAPTURE_UNACKNOWLEDGED', event.transactionId, 'unknown');
    const duplicate = await client.query(`${selectRows} WHERE delivery_id = $1 OR (transaction_id = $2 AND is_primary = TRUE)`,
      [event.deliveryId, event.transactionId]);
    if (!Array.isArray(duplicate?.rows)) throw error('AUDIT_OUTBOX_CAPTURE_UNACKNOWLEDGED', event.transactionId, 'unknown');
    const sameId = duplicate.rows.find((row) => row.delivery_id === event.deliveryId);
    if (!sameId || sameId.transaction_id !== event.transactionId) throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH', event.transactionId);
    const existing = readStored(sameId, event.transactionId);
    if (existing.contentHash !== prepared.contentHash || existing.content !== prepared.content) {
      throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH', event.transactionId);
    }
    return false;
  }

  async function committedRows(client, transaction, expected) {
    const result = await client.query(`${selectRows} WHERE transaction_id = $1 ORDER BY delivery_id LIMIT 1001`, [transaction.transactionId]);
    if (!Array.isArray(result?.rows) || result.rows.length > 1000) throw error('AUDIT_OUTBOX_RECONCILIATION_FAILED', transaction.transactionId, 'unknown');
    if (!result.rows.length) return null;
    const rows = result.rows.map((row) => readStored(row, transaction.transactionId));
    if (rows.some(({ envelope }) => envelope.tenantId !== transaction.tenantId ||
      envelope.actor.type !== transaction.actor.type || envelope.actor.id !== transaction.actor.id ||
      envelope.correlationId !== transaction.correlationId)) {
      throw error('AUDIT_OUTBOX_STORED_CONTENT_INVALID', transaction.transactionId, 'unknown');
    }
    const roots = rows.filter((row) => row.envelope.isPrimary);
    if (roots.length !== 1 || roots[0].contentHash !== expected.contentHash || roots[0].content !== expected.content) {
      throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH', transaction.transactionId);
    }
    return receiptList(rows);
  }

  return Object.freeze({
    async transaction(input, work, {signal}={}) {
      const transaction = prepareTransaction(input);
      if (signal!==undefined && !(signal instanceof AbortSignal)) throw new TypeError('Outbox cancellation requires an AbortSignal');
      const checkCancelled = () => { if (signal?.aborted) throw error('AUDIT_OUTBOX_CANCELLED',transaction.transactionId); };
      checkCancelled();
      if (typeof work !== 'function') throw new TypeError('Outbox transaction work must be a function');
      const admission = await admissionFor(transaction);
      const primary = preparedEnvelope(transaction, transaction.intent, true, admission?.primaryBinding);
      if (primary.bytes > maxBytes) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED', transaction.transactionId);
      let client;
      try { client = await pool.connect(); } catch { throw error('AUDIT_OUTBOX_CONNECTION_FAILED', transaction.transactionId); }
      let begun = false;
      let destroyed = false;
      let commitSent = false;
      let acknowledged = false;
      const prepared = [primary];
      const scope = { active: false, failure: null, tail: Promise.resolve(), bytes: primary.bytes, count: 1, queries: 0 };
      const fail = (failure) => {
        const sanitized = failures.has(failure) ? failure : error(isOutboxPolicyError(failure) ?
          'AUDIT_OUTBOX_POLICY_REJECTED' : 'AUDIT_OUTBOX_STATEMENT_FAILED', transaction.transactionId);
        scope.failure ??= sanitized;
        return sanitized;
      };
      const schedule = (action) => {
        if (!scope.active) return rejected(error('AUDIT_OUTBOX_SCOPE_CLOSED', transaction.transactionId));
        const running = scope.tail.then(async () => {
          if (scope.failure) throw scope.failure;
          checkCancelled();
          return action();
        }).catch((failure) => { throw fail(failure); });
        scope.tail = running.then(() => undefined, () => undefined);
        return running;
      };
      const perform = async () => { try {
        const begin = await client.query('BEGIN');
        if (begin?.command !== 'BEGIN') throw error('AUDIT_OUTBOX_BEGIN_UNKNOWN', transaction.transactionId, 'unknown');
        begun = true;
        checkCancelled();
        if (timeoutStatement) await client.query(timeoutStatement, [...timeoutValues]);
        // This real database lock covers the admission check and all admitted writes.
        // Every writer must use the same configured quota; external bypasses remain host-owned.
        if (capacityLimited) await client.query(`LOCK TABLE ${table} IN SHARE ROW EXCLUSIVE MODE`);
        const inserted = await insert(client, primary);
        if (!inserted) {
          const receipts = await committedRows(client, transaction, primary);
          if (!receipts) throw error('AUDIT_OUTBOX_RECONCILIATION_FAILED', transaction.transactionId, 'unknown');
          const rollback = await client.query('ROLLBACK');
          begun = false;
          if (rollback?.command !== 'ROLLBACK') throw error('AUDIT_OUTBOX_ROLLBACK_UNKNOWN', transaction.transactionId, 'unknown');
          acknowledged = true;
          return deepFreeze({ status: 'already_committed', transactionId: transaction.transactionId, receipts });
        }
        await enforceCapacity(client, transaction.transactionId);
        checkCancelled();
        scope.active = true;
        const handle = Object.freeze({
          query(statement, values = []) {
            if (!scope.active) return rejected(error('AUDIT_OUTBOX_SCOPE_CLOSED', transaction.transactionId));
            let query;
            try {
              query = businessStatement(statement, values);
              if (++scope.queries > 1000) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED', transaction.transactionId);
            } catch (failure) { return rejected(fail(failure)); }
            return schedule(() => client.query(query));
          },
          capture(inputIntent) {
            if (!scope.active) return rejected(error('AUDIT_OUTBOX_SCOPE_CLOSED', transaction.transactionId));
            let item;
            try {
              const intent = prepareOutboxIntent(inputIntent);
              item = preparedEnvelope(transaction, intent, false, admission?.bind(intent));
              if (++scope.count > maxEvents || (scope.bytes += item.bytes) > maxBytes) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED', transaction.transactionId);
            } catch (failure) { return rejected(fail(failure)); }
            return schedule(async () => {
              await insert(client, item);
              await enforceCapacity(client, transaction.transactionId);
              if (!prepared.some((existing) => existing.envelope.deliveryId === item.envelope.deliveryId)) prepared.push(item);
              return deepFreeze({ ...receipt(item), status: 'provisional' });
            });
          }
        });
        let value;
        let abort;
        try {
          const returned = work(handle);
          if (types.isPromise(returned) && signal) {
            const cancelled = new Promise((_,reject)=>{
              abort=()=>{scope.active=false;reject(fail(error('AUDIT_OUTBOX_CANCELLED',transaction.transactionId)));};
              if (signal.aborted) abort();
              else signal.addEventListener('abort',abort,{once:true});
            });
            value=await Promise.race([returned,cancelled]);
          }
          else if (types.isPromise(returned)) value = await returned;
          else { value = returned; scope.active = false; }
        }
        catch { scope.failure ??= error('AUDIT_OUTBOX_WORK_FAILED', transaction.transactionId); }
        finally {if (abort) signal.removeEventListener('abort',abort);}
        scope.active = false;
        await scope.tail;
        if (scope.failure) throw scope.failure;
        checkCancelled();
        commitSent = true;
        const committed = await client.query('COMMIT');
        if (committed?.command !== 'COMMIT') throw error('AUDIT_OUTBOX_COMMIT_UNKNOWN', transaction.transactionId, 'unknown', receiptList(prepared));
        begun = false;
        acknowledged = true;
        return Object.freeze({ status: 'committed', transactionId: transaction.transactionId,
          receipts: deepFreeze(receiptList(prepared)), value });
      } catch (failure) {
        scope.active = false;
        await scope.tail;
        if (commitSent) {
          destroyed = true;
          throw error('AUDIT_OUTBOX_COMMIT_UNKNOWN', transaction.transactionId, 'unknown', receiptList(prepared));
        }
        if (begun) {
          try {
            const rolledBack = await client.query('ROLLBACK');
            if (rolledBack?.command !== 'ROLLBACK') throw new Error();
            begun = false;
          } catch {
            destroyed = true;
            throw error('AUDIT_OUTBOX_ROLLBACK_UNKNOWN', transaction.transactionId, 'unknown');
          }
        } else destroyed = true;
        throw failures.has(failure) ? failure : error('AUDIT_OUTBOX_TRANSACTION_FAILED', transaction.transactionId);
      } };
      let result;
      let failure;
      try { result = await perform(); } catch (problem) { failure = problem; }
      scope.active = false;
      try { client.release(destroyed); }
      catch { failure ??= error('AUDIT_OUTBOX_RELEASE_FAILED', transaction.transactionId, acknowledged ? 'committed' : 'unknown', receiptList(prepared)); }
      if (failure) throw failure;
      return result;
    },
    async reconcile(input) {
      const transaction = prepareTransaction(input);
      const admission = await admissionFor(transaction);
      const primary = preparedEnvelope(transaction, transaction.intent, true, admission?.primaryBinding);
      let client;
      let destroyed = false;
      let result;
      let failure;
      try {
        client = await pool.connect();
        const receipts = await committedRows(client, transaction, primary);
        result = deepFreeze({ status: receipts ? 'committed' : 'not_observed', transactionId: transaction.transactionId, receipts: receipts ?? [] });
      } catch (problem) {
        destroyed = true;
        failure = failures.has(problem) ? problem : error('AUDIT_OUTBOX_RECONCILIATION_FAILED', transaction.transactionId, 'unknown');
      }
      if (client) {
        try { client.release(destroyed); }
        catch { failure ??= error('AUDIT_OUTBOX_RELEASE_FAILED', transaction.transactionId, 'unknown'); }
      }
      if (failure) throw failure;
      return result;
    }
  });
}

function buildPostgresOutboxSchema(tableName = 'audit_outbox', schemaName = 'public') {
  assertSafeIdentifier(tableName, 'tableName');
  assertSafeIdentifier(schemaName, 'schemaName');
  const table = `"${schemaName}"."${tableName}"`;
  return `CREATE TABLE IF NOT EXISTS ${table} (
  delivery_id UUID NOT NULL PRIMARY KEY,
  transaction_id UUID NOT NULL,
  is_primary BOOLEAN NOT NULL,
  content_hash CHAR(64) COLLATE "C" NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  intent_json TEXT NOT NULL CHECK (json_typeof(intent_json::json) = 'object')
);
CREATE UNIQUE INDEX IF NOT EXISTS "${tableName}_primary_tx" ON ${table} (transaction_id) WHERE is_primary = TRUE;
CREATE INDEX IF NOT EXISTS "${tableName}_transaction" ON ${table} (transaction_id, delivery_id);`;
}

module.exports = { prepareOutboxIntent, createPostgresOutbox, buildPostgresOutboxSchema };
