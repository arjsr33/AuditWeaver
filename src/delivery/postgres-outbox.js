'use strict';

const { createHash } = require('node:crypto');
const { sourceV2,poolReadiness } = require('./readiness');
const { types } = require('node:util');
const { snapshotJson, deepFreeze } = require('../validation');
const { canonicalStringify } = require('../integrity');
const { assertSafeIdentifier, dateValue, guardPostgresClient } = require('../transports/shared');
const { normalizeOutboxPolicyBinding, isOutboxPolicyAdmission, isOutboxPolicyError } = require('./policy-bound-outbox');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const { kinds: KINDS, results: RESULTS, selectors, assertOccurrenceRetention, registeredFields, eventFacts, definitionFor, assertRegistry } = require('./event-registry');
const { optionsFor } = require('../options');
const INTENT_FIELDS = ['deliveryId', 'occurredAt', 'kind', 'result', 'resourceId', 'sensitivity', 'bulk', ...selectors];
const TRANSACTION_FIELDS = ['transactionId', 'tenantId', 'actor', 'correlationId', 'intent'];
const ENVELOPE_FIELDS = ['version', 'transactionId', 'tenantId', 'actor', 'correlationId', 'isPrimary', 'policyBinding', 'definitionHash', ...INTENT_FIELDS];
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

function operationIdentity(input) {
  if (typeof input.occurredAt !== 'string') throw new TypeError('Outbox occurrence time requires an explicit ISO timestamp');
  return {
    deliveryId: uuid(input.deliveryId), occurredAt: dateValue(input.occurredAt).toISOString(),
    kind: choice(input.kind, KINDS)
  };
}

function validateOperationDetails(input, intent) {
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
}

function prepareOutboxIntent(input, eventRegistry) {
  assertRegistry(eventRegistry);
  record(input, eventRegistry ? INTENT_FIELDS : INTENT_FIELDS.filter(k=>!selectors.includes(k)), ['deliveryId', 'occurredAt', 'kind', 'result']);
  const intent = { ...operationIdentity(input), result: choice(input.result, RESULTS) };
  if (Object.hasOwn(input, 'resourceId')) intent.resourceId = uuid(input.resourceId);
  validateOperationDetails(input, intent);
  if (eventRegistry) Object.assign(intent,registeredFields(input,eventRegistry,uuid));
  return deepFreeze(intent);
}

function prepareContext(input, eventRegistry) {
  record(input, eventRegistry?.singleTenant ? TRANSACTION_FIELDS.filter(k=>k!=='tenantId') : TRANSACTION_FIELDS);
  if (types.isProxy(input.actor)) throw new TypeError('Invalid outbox actor');
  const anonymous = eventRegistry && Object.getOwnPropertyDescriptor(input.actor ?? {}, 'type')?.value === 'anonymous';
  record(input.actor, anonymous ? ['type'] : ['type','id']);
  return {
    transactionId: uuid(input.transactionId), tenantId: eventRegistry?.singleTenant ? null : uuid(input.tenantId),
    actor: anonymous ? { type:'anonymous' } : { type: choice(input.actor.type, ['user','service','system','job']), id: uuid(input.actor.id) },
    correlationId: uuid(input.correlationId)
  };
}

function prepareTransaction(input, eventRegistry) {
  const context = prepareContext(input,eventRegistry);
  const intent = prepareOutboxIntent(input.intent,eventRegistry);
  eventFacts(context.actor,intent,eventRegistry);
  return deepFreeze({ ...context, intent });
}

function envelopeHash(version,content) {
  return createHash('sha256').update(`auditweaver:postgres-outbox:v${version}\0`).update(content).digest('hex');
}

function preparedEnvelope(transaction, intent, isPrimary, binding, registry) {
  const definition = intent.eventType ? definitionFor(registry,intent) : null;
  if (transaction.actor.type === 'anonymous' && !definition?.allowAnonymous) throw new TypeError('Anonymous actor not permitted');
  const envelope = { version: definition ? 3 : binding ? 2 : 1, transactionId: transaction.transactionId, tenantId: transaction.tenantId,
    actor: transaction.actor, correlationId: transaction.correlationId, isPrimary, ...intent,
    ...(definition ? { definitionHash: definition.hash } : {}),
    ...(binding ? { policyBinding: normalizeOutboxPolicyBinding(binding) } : {}) };
  const content = canonicalStringify(envelope);
  const contentHash = envelopeHash(envelope.version,content);
  const bytes = Buffer.byteLength(content);
  if (bytes > 4096) throw new RangeError('Outbox envelope exceeds 4096 bytes');
  return { envelope, content, contentHash, bytes };
}

function receipt(item) {
  return { deliveryId: item.envelope.deliveryId, contentHash: item.contentHash, status: 'captured' };
}

function receiptList(items) {
  return items.map(receipt).sort((left, right) => left.deliveryId < right.deliveryId ? -1 : left.deliveryId > right.deliveryId ? 1 : 0);
}

function readStored(row, transactionId, registry) {
  try {
    if (!row || typeof row.intent_json !== 'string' || row.intent_json.length > 4096 ||
      typeof row.content_hash !== 'string' || !/^[a-f0-9]{64}$/u.test(row.content_hash)) throw new Error();
    const data = snapshotJson(JSON.parse(row.intent_json), { maxBytes: 4096, maxNodes: 128, maxDepth: 6, rejectUnsafeKeys: true });
    record(data, ENVELOPE_FIELDS, ['version', 'transactionId', 'tenantId', 'actor', 'correlationId', 'isPrimary', 'deliveryId', 'occurredAt', 'kind', 'result']);
    if (![1, 2, 3].includes(data.version) || typeof data.isPrimary !== 'boolean' ||
      (data.version === 1 && Object.hasOwn(data, 'policyBinding')) || (data.version === 2 && !Object.hasOwn(data, 'policyBinding'))) throw new Error();
    const { isPrimary, transactionId: storedId, tenantId, actor, correlationId } = data;
    const intent = Object.fromEntries(INTENT_FIELDS.filter((field) => Object.hasOwn(data, field)).map((field) => [field, data[field]]));
    if (data.version === 3 && !registry) throw new Error();
    const transaction = prepareTransaction({ transactionId: storedId, ...(data.version === 3 && registry?.singleTenant ? {} : {tenantId}), actor, correlationId, intent }, data.version === 3 ? registry : undefined);
    const prepared = preparedEnvelope(transaction, transaction.intent, isPrimary, data.policyBinding, registry);
    if (prepared.content !== row.intent_json || prepared.contentHash !== row.content_hash ||
      row.delivery_id !== prepared.envelope.deliveryId || row.transaction_id !== transactionId ||
      row.is_primary !== isPrimary || storedId !== transactionId) throw new Error();
    return prepared;
  } catch {
    throw error('AUDIT_OUTBOX_STORED_CONTENT_INVALID', transactionId, 'unknown');
  }
}

function additionalIntents(additional,eventRegistry,maxEvents) {
    if (!Array.isArray(additional) || types.isProxy(additional) || additional.length >= maxEvents) {
      throw new TypeError('Additional captures must be a bounded array');
    }
    const intents = [];
    for (let i=0;i<additional.length;i++) {
      const prop = Object.getOwnPropertyDescriptor(additional,String(i));
      if (!prop?.enumerable || !Object.hasOwn(prop,'value')) throw new TypeError('Expected explicit additional intents');
      intents.push(prepareOutboxIntent(prop.value,eventRegistry));
    }
    return intents;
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

function verifiedReceipts(stored,transaction,expected,eventRegistry) {
    const rows = stored.map((row) => readStored(row, transaction.transactionId, eventRegistry));
    if (rows.some(({ envelope }) => envelope.tenantId !== transaction.tenantId ||
      envelope.actor.type !== transaction.actor.type || envelope.actor.id !== transaction.actor.id ||
      envelope.correlationId !== transaction.correlationId)) {
      throw error('AUDIT_OUTBOX_STORED_CONTENT_INVALID', transaction.transactionId, 'unknown');
    }
    const roots = rows.filter((row) => row.envelope.isPrimary);
    if (roots.length === 1 && typeof expected === 'function') expected = expected(roots[0].envelope);
    if (roots.length !== 1 || roots[0].contentHash !== expected.contentHash || roots[0].content !== expected.content) {
      throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH', transaction.transactionId);
    }
    return receiptList(rows);
}

function deferredIntents(eventRegistry) {
  // Only the result and generated references are deferred. The stable request
  // identity and the selected definition are known before the callback runs.
  const lateFields = ['result','resourceId','reasonCode','consumerRequest'];
  function afterContext(input) {
    if (!eventRegistry) throw new TypeError('transactionAfter requires an eventRegistry');
    const context = prepareContext(input,eventRegistry);
    record(input.intent,INTENT_FIELDS.filter(k=>!lateFields.includes(k)),['deliveryId','occurredAt','kind','eventType','definitionVersion']);
    const intent = snapshotJson(input.intent,{maxBytes:4096,maxDepth:4,maxNodes:32,rejectUnsafeKeys:true});
    const d = definitionFor(eventRegistry,intent);
    if (d.kind !== intent.kind || (context.actor.type === 'anonymous' && !d.allowAnonymous) ||
      Boolean(d.subjectType) !== Object.hasOwn(intent,'subjectId')) throw new TypeError('Invalid deferred primary facts');
    const known = operationIdentity(intent);
    assertOccurrenceRetention(d, known.occurredAt);
    validateOperationDetails(intent, known);
    if (Object.hasOwn(intent,'subjectId')) uuid(intent.subjectId);
    if (Object.hasOwn(intent,'requestId')) uuid(intent.requestId);
    return deepFreeze({ ...context,intent });
  }

  function finishAfter(transaction, admission, outcome) {
    record(outcome,lateFields,['result']);
    const intent = prepareOutboxIntent({...transaction.intent,...outcome},eventRegistry);
    return preparedEnvelope(transaction,intent,true,admission?.bind(intent),eventRegistry);
  }

  function replayAfter(transaction, admission) {
    return saved => finishAfter(transaction,admission,
      Object.fromEntries(lateFields.filter(key=>Object.hasOwn(saved,key)).map(key=>[key,saved[key]])));
  }

  return {afterContext,finishAfter,replayAfter};
}

const captureKeys = ['pool','tableName','schemaName','maxEvents','maxBytes','maxStoredEvents','maxStoredBytes',
  'statementTimeoutMs','lockTimeoutMs','eventRegistry','batchAdmission'];
function createPostgresOutbox(options = {}) {
  const { pool, tableName = 'audit_outbox', schemaName = 'public', maxEvents = 100, maxBytes = 262144,
  maxStoredEvents, maxStoredBytes, statementTimeoutMs, lockTimeoutMs, batchAdmission = false, policyAdmission, eventRegistry } =
    optionsFor(options, [...captureKeys,'policyAdmission'],'PostgreSQL outbox');
  assertRegistry(eventRegistry);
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
  if (typeof batchAdmission !== 'boolean' || (batchAdmission && !capacityLimited)) {
    throw new TypeError('batchAdmission requires a boolean and a retained quota when enabled');
  }
  const table = `"${schemaName}"."${tableName}"`;
  const queueTable = `"${schemaName}"."${tableName}_queue"`;
  const selectRows = `SELECT delivery_id, transaction_id, is_primary, content_hash, LEFT(intent_json,4097) AS intent_json FROM ${table}`;
  const timeoutExpressions = [];
  const timeoutValues = [];
  for (const [setting, value] of [['statement_timeout', statementTimeoutMs], ['lock_timeout', lockTimeoutMs]]) {
    if (value !== undefined) {
      timeoutValues.push(`${value}ms`);
      timeoutExpressions.push(`set_config('${setting}', $${timeoutValues.length}, TRUE)`);
    }
  }
  const timeoutStatement = timeoutExpressions.length ? `SELECT ${timeoutExpressions.join(', ')}` : null;

  // Only these fixed control commands are eligible for simple-query batching.
  // Identifiers and integer millisecond settings have already been validated.
  // User data remains bound separately, after LOCK has acquired a fresh snapshot boundary.
  const beginCommand = 'BEGIN ISOLATION LEVEL READ COMMITTED';
  const lockCommand = `LOCK TABLE ${table} IN SHARE ROW EXCLUSIVE MODE`;
  const controls = [beginCommand];
  if (statementTimeoutMs !== undefined) controls.push(`SET LOCAL statement_timeout = ${statementTimeoutMs}`);
  if (lockTimeoutMs !== undefined) controls.push(`SET LOCAL lock_timeout = ${lockTimeoutMs}`);
  controls.push(lockCommand);
  const setup = controls.join('; ');
  const expected = controls.map(command => command.split(' ',1)[0]);

  async function admissionFor(transaction, deferred = false) {
    if (!policyAdmission) return null;
    try {
      const admission = await policyAdmission.begin(transaction, deferred);
      if (!deferred) normalizeOutboxPolicyBinding(admission.primaryBinding);
      return admission;
    } catch { throw error('AUDIT_OUTBOX_POLICY_REJECTED', transaction.transactionId); }
  }

  async function enforceCapacity(client, transactionId) {
    if (!capacityLimited) return;
    const result = await client.query(`SELECT COUNT(*) AS stored_events, COALESCE(SUM(OCTET_LENGTH(intent_json)), 0) AS stored_bytes FROM ${table}`);
    checkTotals(result?.rows?.[0], transactionId);
  }

  function checkTotals(row, transactionId) {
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

  // Acquire the table lock in a PREVIOUS READ COMMITTED statement. The
  // INSERT CTE and the aggregate share a snapshot. Add precisely the row
  // returned by INSERT, which is not visible in the aggregate. On conflict
  // there is no returned row, so replay is allowed even at full capacity.
  const admissionSelect = capacityLimited ? `SELECT inserted.delivery_id,
        totals.events + 1 AS stored_events, totals.bytes + inserted.added AS stored_bytes
      FROM inserted CROSS JOIN (
        SELECT COUNT(*) AS events, COALESCE(SUM(OCTET_LENGTH(intent_json)), 0) AS bytes FROM ${table}
      ) AS totals` : 'SELECT delivery_id FROM inserted';

  async function insert(client, prepared, check=capacityLimited) {
    const event = prepared.envelope;
    // Atomically insert into audit_outbox and audit_outbox_queue in one checked statement
    // without requiring SELECT on audit_outbox_queue (preserving INSERT-only producer grants).
    // Rejects pre-existing queue conflicts and never strands a capture if triggers drift.
    const result = await client.query(`WITH inserted AS (
        INSERT INTO ${table} (delivery_id, transaction_id, is_primary, content_hash, intent_json)
        VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING delivery_id, capture_order${check ? ', OCTET_LENGTH(intent_json) AS added' : ''}
      ), queued AS (
        INSERT INTO ${queueTable} (delivery_id, capture_order)
        SELECT delivery_id, capture_order FROM inserted
      )
      ${check ? admissionSelect : 'SELECT delivery_id FROM inserted'}`,
      [event.deliveryId, event.transactionId, event.isPrimary, prepared.contentHash, prepared.content]);
    if (result?.rowCount === 1) {
      if (check) checkTotals(result.rows?.[0],event.transactionId);
      return true;
    }
    if (result?.rowCount !== 0) throw error('AUDIT_OUTBOX_CAPTURE_UNACKNOWLEDGED', event.transactionId, 'unknown');
    const duplicate = await client.query(`${selectRows} WHERE delivery_id = $1 OR (transaction_id = $2 AND is_primary = TRUE)`,
      [event.deliveryId, event.transactionId]);
    if (!Array.isArray(duplicate?.rows)) throw error('AUDIT_OUTBOX_CAPTURE_UNACKNOWLEDGED', event.transactionId, 'unknown');
    const sameId = duplicate.rows.find((row) => row.delivery_id === event.deliveryId);
    if (!sameId || sameId.transaction_id !== event.transactionId) throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH', event.transactionId);
    const existing = readStored(sameId, event.transactionId, eventRegistry);
    if (existing.contentHash !== prepared.contentHash || existing.content !== prepared.content) {
      throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH', event.transactionId);
    }
    return false;
  }

  async function committedRows(client, transaction, expected) {
    const result = await client.query(`${selectRows} WHERE transaction_id = $1 ORDER BY delivery_id LIMIT 1001`, [transaction.transactionId]);
    if (!Array.isArray(result?.rows) || result.rows.length > 1000) throw error('AUDIT_OUTBOX_RECONCILIATION_FAILED', transaction.transactionId, 'unknown');
    if (!result.rows.length) return null;
    return verifiedReceipts(result.rows,transaction,expected,eventRegistry);
  }

  const {afterContext,finishAfter,replayAfter} = deferredIntents(eventRegistry);

  async function execute(input, work, config, after) {
      const {signal} = optionsFor(config ?? {},['signal'],'Transaction');
      const transaction = after ? afterContext(input) : prepareTransaction(input,eventRegistry);
      if (signal!==undefined && !(signal instanceof AbortSignal)) throw new TypeError('Outbox cancellation requires an AbortSignal');
      const checkCancelled = () => { if (signal?.aborted) throw error('AUDIT_OUTBOX_CANCELLED',transaction.transactionId); };
      checkCancelled();
      if (typeof work !== 'function') throw new TypeError('Outbox transaction work must be a function');
      const admission = await admissionFor(transaction,after);
      const primary = after ? null : preparedEnvelope(transaction, transaction.intent, true, admission?.primaryBinding,eventRegistry);
      if (primary && primary.bytes > maxBytes) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED', transaction.transactionId);
      let client;
      try { client = await pool.connect(); } catch { throw error('AUDIT_OUTBOX_CONNECTION_FAILED', transaction.transactionId); }
      let begun = false;
      let destroyed = false;
      const unguard = guardPostgresClient(client, () => { destroyed = true; });
      let commitSent = false;
      let acknowledged = false;
      const prepared = primary ? [primary] : [];
      const scope = { active: false, failure: null, tail: Promise.resolve(), bytes: primary?.bytes ?? 0, count: 1, queries: 0 };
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
        if (batchAdmission) {
          const results = await client.query(setup);
          // A transport returning only the last command cannot confirm setup.
          // On partial/unknown setup the outer handler discards the checkout.
          if (!Array.isArray(results) || results.length !== expected.length ||
            expected.some((command,i) => results[i]?.command !== command)) {
            throw error('AUDIT_OUTBOX_BEGIN_UNKNOWN', transaction.transactionId, 'unknown');
          }
          begun = true;
        } else {
          const begin = await client.query(beginCommand);
          if (begin?.command !== 'BEGIN') throw error('AUDIT_OUTBOX_BEGIN_UNKNOWN', transaction.transactionId, 'unknown');
          begun = true;
          checkCancelled();
          if (timeoutStatement) await client.query(timeoutStatement, [...timeoutValues]);
          if (capacityLimited) await client.query(lockCommand);
        }
        checkCancelled();
        let receipts;
        if (after) {
          // Serialize competing retries without persisting a fake intent. A
          // concurrent legacy writer is still fenced by the primary index.
          await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',[table + ':' + transaction.transactionId]);
          receipts = await committedRows(client,transaction,replayAfter(transaction,admission));
        } else if (!await insert(client, primary)) {
          receipts = await committedRows(client, transaction, primary);
          if (!receipts) throw error('AUDIT_OUTBOX_RECONCILIATION_FAILED', transaction.transactionId, 'unknown');
        }
        if (receipts) {
          const rollback = await client.query('ROLLBACK');
          begun = false;
          if (rollback?.command !== 'ROLLBACK') throw error('AUDIT_OUTBOX_ROLLBACK_UNKNOWN', transaction.transactionId, 'unknown');
          acknowledged = true;
          return deepFreeze({ status: 'already_committed', transactionId: transaction.transactionId, receipts });
        }
        if (after) await enforceCapacity(client, transaction.transactionId);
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
              const intent = prepareOutboxIntent(inputIntent,eventRegistry);
              item = preparedEnvelope(transaction, intent, false, admission?.bind(intent),eventRegistry);
              if (++scope.count > maxEvents || (scope.bytes += item.bytes) > maxBytes) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED', transaction.transactionId);
            } catch (failure) { return rejected(fail(failure)); }
            return schedule(async () => {
              if (!await insert(client, item)) await enforceCapacity(client, transaction.transactionId);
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
        if (after) {
          record(value,['outcome','value'],['outcome']);
          const item = finishAfter(transaction,admission,value.outcome);
          if (scope.bytes + item.bytes > maxBytes) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED',transaction.transactionId);
          if (!await insert(client,item)) throw error('AUDIT_OUTBOX_IDENTITY_MISMATCH',transaction.transactionId);
          prepared.unshift(item);
          value = value.value;
        }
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
            // eslint-disable-next-line preserve-caught-error -- Never attach the original driver error to a rollback signal.
            if (rolledBack?.command !== 'ROLLBACK') throw new Error();
            begun = false;
          } catch {
            destroyed = true;
            throw error('AUDIT_OUTBOX_ROLLBACK_UNKNOWN', transaction.transactionId, 'unknown');
          }
        } else destroyed = true;
        if (isOutboxPolicyError(failure)) throw error('AUDIT_OUTBOX_POLICY_REJECTED',transaction.transactionId);
        throw failures.has(failure) ? failure : error('AUDIT_OUTBOX_TRANSACTION_FAILED', transaction.transactionId);
      } };
      let result;
      let failure;
      try { result = await perform(); } catch (problem) { failure = problem; }
      scope.active = false;
      try { client.release(destroyed); }
      catch { failure ??= error('AUDIT_OUTBOX_RELEASE_FAILED', transaction.transactionId, acknowledged ? 'committed' : 'unknown', receiptList(prepared)); }
      finally { unguard(); }
      if (failure) throw failure;
      return result;
  }

  async function observe(input,after) {
      const transaction = after ? afterContext(input) : prepareTransaction(input,eventRegistry);
      const admission = await admissionFor(transaction,after);
      const primary = after ? replayAfter(transaction,admission) : preparedEnvelope(transaction, transaction.intent, true, admission?.primaryBinding,eventRegistry);
      let client;
      let destroyed = false;
      let unguard = () => {};
      let result;
      let failure;
      try {
        client = await pool.connect();
        unguard = guardPostgresClient(client, () => { destroyed = true; });
        const receipts = await committedRows(client, transaction, primary);
        result = deepFreeze({ status: receipts ? 'committed' : 'not_observed', transactionId: transaction.transactionId, receipts: receipts ?? [] });
      } catch (problem) {
        destroyed = true;
        failure = failures.has(problem) ? problem : error('AUDIT_OUTBOX_RECONCILIATION_FAILED', transaction.transactionId, 'unknown');
      }
      if (client) {
        try { client.release(destroyed); }
        catch { failure ??= error('AUDIT_OUTBOX_RELEASE_FAILED', transaction.transactionId, 'unknown'); }
        finally { unguard(); }
      }
      if (failure) throw failure;
      return result;
  }

  // A SAVEPOINT can only be established inside a transaction. The caller
  // supplies a pinned PostgreSQL client and retains full transaction ownership.
  async function captureInTransaction(client,input,additional = []) {
    if (!client || client === pool || typeof client.query !== 'function' || 'totalCount' in client) {
      throw new TypeError('A dedicated PostgreSQL transaction client is required');
    }
    if (timeoutStatement) throw new TypeError('Set transaction-local timeouts on the application-owned client');
    const tx = prepareTransaction(input,eventRegistry);
    const intents = [tx.intent,...additionalIntents(additional,eventRegistry,maxEvents)];
    const admission = await admissionFor(tx);
    let active = false;
    try {
      const items = intents.map((intent,i)=>preparedEnvelope(tx,intent,i===0,
        i===0 ? admission?.primaryBinding : admission?.bind(intent),eventRegistry));
      if (items.reduce((sum,e)=>sum+e.bytes,0)>maxBytes) throw error('AUDIT_OUTBOX_CAPACITY_EXCEEDED',tx.transactionId);
      if ((await client.query('SAVEPOINT auditweaver_capture'))?.command !== 'SAVEPOINT') throw new Error();
      active = true;
      if (capacityLimited) {
        if ((await client.query('SHOW transaction_isolation')).rows[0]?.transaction_isolation !== 'read committed') {
          throw error('AUDIT_OUTBOX_CAPACITY_UNKNOWN',tx.transactionId,'unknown');
        }
        await client.query(`LOCK TABLE ${table} IN SHARE ROW EXCLUSIVE MODE`);
      }
      for (const item of items) {
        if (!await insert(client,item,false)) throw error('AUDIT_OUTBOX_DUPLICATE_EXTERNAL',tx.transactionId);
      }
      await enforceCapacity(client,tx.transactionId);
      if ((await client.query('RELEASE SAVEPOINT auditweaver_capture'))?.command !== 'RELEASE') throw new Error();
      active = false;
      return deepFreeze({status:'provisional',transactionId:tx.transactionId,
        receipts:receiptList(items).map(item=>({...item,status:'provisional'}))});
    } catch (caught) {
      if (active) {
        try {
          await client.query('ROLLBACK TO SAVEPOINT auditweaver_capture');
          await client.query('RELEASE SAVEPOINT auditweaver_capture');
        } catch { throw error('AUDIT_OUTBOX_ROLLBACK_UNKNOWN',tx.transactionId,'unknown'); }
      }
      if (isOutboxPolicyError(caught)) throw error('AUDIT_OUTBOX_POLICY_REJECTED',tx.transactionId);
      throw failures.has(caught) ? caught : error('AUDIT_OUTBOX_EXTERNAL_CAPTURE_FAILED',tx.transactionId,'unknown');
    }
  }

  return Object.freeze({
    async health() {
      const {reachable,captureReady}=await poolReadiness(pool,{schemaName,outboxTableName:tableName,capacityLimited});
      return Object.freeze({reachable,captureReady,ready:captureReady});
    },
    transaction: (input,work,options)=>execute(input,work,options,false),
    transactionAfter: (input,work,options)=>execute(input,work,options,true),
    captureInTransaction,
    reconcile: input=>observe(input,false),
    reconcileAfter: input=>observe(input,true)
  });
}

function buildPostgresOutboxSchema(tableName = 'audit_outbox', schemaName = 'public') {
  assertSafeIdentifier(tableName, 'tableName');
  assertSafeIdentifier(schemaName, 'schemaName');
  const table = `"${schemaName}"."${tableName}"`;
  const queue = `"${schemaName}"."${tableName}_queue"`;
  const enqueueFn = `"${schemaName}"."${tableName}_enqueue"`;
  const immutableFn = `"${schemaName}"."${tableName}_deny_mutation"`;
  return `CREATE TABLE IF NOT EXISTS ${table} (
  delivery_id UUID NOT NULL PRIMARY KEY,
  ${sourceV2.join(',\n  ')},
  transaction_id UUID NOT NULL,
  is_primary BOOLEAN NOT NULL,
  content_hash CHAR(64) COLLATE "C" NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  intent_json TEXT NOT NULL CHECK (json_typeof(intent_json::json) = 'object')
);
CREATE UNIQUE INDEX IF NOT EXISTS "${tableName}_primary_tx" ON ${table} (transaction_id) WHERE is_primary = TRUE;
CREATE INDEX IF NOT EXISTS "${tableName}_transaction" ON ${table} (transaction_id, delivery_id);
CREATE TABLE IF NOT EXISTS ${queue} (
  delivery_id UUID NOT NULL PRIMARY KEY,
  capture_order BIGINT NOT NULL UNIQUE
) WITH (autovacuum_vacuum_scale_factor = 0.05, autovacuum_vacuum_threshold = 50);
CREATE OR REPLACE FUNCTION ${enqueueFn}() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN
  INSERT INTO ${queue} (delivery_id, capture_order) VALUES (NEW.delivery_id, NEW.capture_order) ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$body$;
DO $body$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = '${table}'::regclass AND tgname = '${tableName}_enqueue_trg') THEN
    CREATE TRIGGER "${tableName}_enqueue_trg" AFTER INSERT ON ${table}
      FOR EACH ROW EXECUTE FUNCTION ${enqueueFn}();
  END IF;
END $body$;
CREATE OR REPLACE FUNCTION ${immutableFn}() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'Audit outbox records are immutable'; END;
$body$;
DO $body$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = '${table}'::regclass AND tgname = '${tableName}_immutable') THEN
    CREATE TRIGGER "${tableName}_immutable" BEFORE UPDATE ON ${table}
      FOR EACH ROW EXECUTE FUNCTION ${immutableFn}();
  END IF;
END $body$;`;
}

module.exports = { ENVELOPE_FIELDS: Object.freeze(ENVELOPE_FIELDS), envelopeHash, deferredIntents, verifiedReceipts, receiptList, positiveLimit, businessStatement, rejected, isCaptureError:e=>failures.has(e), additionalIntents, prepareTransaction, preparedEnvelope, readStored, captureKeys, INTENT_FIELDS, prepareOutboxIntent, createPostgresOutbox, buildPostgresOutboxSchema };
