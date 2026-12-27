'use strict';
const { optionsFor } = require('../options');

const crypto = require('node:crypto');
const { canonicalStringify } = require('../integrity');
const { assertSafeIdentifier, dateValue, guardPostgresClient } = require('../transports/shared');
const { snapshotJson, deepFreeze, text } = require('../validation');

const RESERVED_LEGACY_TENANTS = new Set(['__single_tenant__', '__outbox__']);
const V1_HOLD_KEYS = ['tenantId', 'reasonCode', 'policyVersion', 'holdId', 'target', 'kind'];
const V1_RUN_START_KEYS = ['tenantId', 'reasonCode', 'policyVersion', 'runId', 'cutoff', 'limit', 'target', 'status'];

function hasExactKeys(object, expected) {
  const keys = Object.keys(object);
  return keys.length === expected.length && expected.every((key) => Object.hasOwn(object, key));
}

function validateAndNormalizeRecord(row, expectedTarget) {
  const evidence = snapshotJson(JSON.parse(row.evidence_json), { maxBytes: 1048576, rejectUnsafeKeys: true });
  if (row.target_table !== expectedTarget || evidence.target !== expectedTarget) {
    throw new Error('Contradictory lifecycle target evidence');
  }
  const isHoldKind = row.kind === 'hold' || row.kind === 'release';
  const expectedStatus = row.kind === 'run_started' ? 'started' : row.kind === 'run_succeeded' ? 'succeeded' : 'failed';
  if (Object.hasOwn(evidence, 'scopeKind')) {
    if (evidence.scopeKind !== row.scope_kind || !['tenant', 'single_tenant', 'outbox'].includes(row.scope_kind)) {
      throw new Error('Contradictory lifecycle scope evidence');
    }
    if (row.scope_kind === 'outbox') {
      if (row.tenant_id !== null || Object.hasOwn(evidence, 'tenantId')) throw new Error('Contradictory outbox scope evidence');
    } else if (row.scope_kind === 'single_tenant') {
      if (row.tenant_id !== null || evidence.tenantId !== null) throw new Error('Contradictory single-tenant scope evidence');
    } else if (typeof row.tenant_id !== 'string' || !row.tenant_id.length || evidence.tenantId !== row.tenant_id) {
      throw new Error('Contradictory tenant scope evidence');
    }
    if (isHoldKind) {
      if (evidence.kind !== row.kind || evidence.holdId !== row.hold_id || (evidence.eventId ?? null) !== row.event_id) {
        throw new Error('Contradictory hold lifecycle evidence');
      }
    } else if (evidence.runId !== row.run_id || evidence.status !== expectedStatus) {
      throw new Error('Contradictory run lifecycle evidence');
    }
    return { kind: row.kind, evidence, comparable: evidence, legacy: false };
  }
  // Recognize only unambiguous legacy v1 (0.0.3) tenant-scoped evidence shapes in memory;
  // stored evidence_json bytes remain untouched and contradictory/sentinel rows fail closed.
  if (row.scope_kind !== 'tenant' || typeof row.tenant_id !== 'string' || !row.tenant_id.length ||
      RESERVED_LEGACY_TENANTS.has(row.tenant_id) || evidence.tenantId !== row.tenant_id) {
    throw new Error('Unrecognized or contradictory legacy lifecycle evidence');
  }
  if (isHoldKind) {
    const allowed = row.event_id !== null ? [...V1_HOLD_KEYS, 'eventId'] : V1_HOLD_KEYS;
    if (!hasExactKeys(evidence, allowed) || evidence.kind !== row.kind || evidence.holdId !== row.hold_id ||
        (evidence.eventId ?? null) !== row.event_id || typeof evidence.reasonCode !== 'string' ||
        typeof evidence.policyVersion !== 'string') {
      throw new Error('Contradictory legacy hold evidence');
    }
    const comparable = {
      scopeKind: 'tenant',
      tenantId: evidence.tenantId,
      reasonCode: evidence.reasonCode,
      policyVersion: evidence.policyVersion,
      holdId: evidence.holdId,
      ...(row.event_id !== null ? { eventId: evidence.eventId } : {}),
      target: evidence.target,
      kind: evidence.kind
    };
    return { kind: row.kind, evidence, comparable, legacy: true };
  }
  if (row.kind === 'run_started') {
    if (!hasExactKeys(evidence, V1_RUN_START_KEYS) || evidence.status !== 'started' || evidence.runId !== row.run_id ||
        typeof evidence.reasonCode !== 'string' || typeof evidence.policyVersion !== 'string' ||
        typeof evidence.cutoff !== 'string' || !Number.isSafeInteger(evidence.limit)) {
      throw new Error('Contradictory legacy run start evidence');
    }
    const comparable = {
      scopeKind: 'tenant',
      tenantId: evidence.tenantId,
      reasonCode: evidence.reasonCode,
      policyVersion: evidence.policyVersion,
      runId: evidence.runId,
      cutoff: evidence.cutoff,
      limit: evidence.limit,
      target: evidence.target,
      status: 'started'
    };
    return { kind: row.kind, evidence, comparable, legacy: true };
  }
  if (evidence.runId !== row.run_id || evidence.status !== expectedStatus) {
    throw new Error('Contradictory legacy terminal run evidence');
  }
  return { kind: row.kind, evidence, comparable: { scopeKind: 'tenant', ...evidence }, legacy: true };
}

const UUID_REGEX = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

function buildPostgresLifecycleSchema(options = {}) {
  const { schemaName = 'public', registryTable = 'audit_lifecycle' } = optionsFor(options,['schemaName', 'registryTable'],'Lifecycle schema');
  assertSafeIdentifier(schemaName); assertSafeIdentifier(registryTable);
  const table = `"${schemaName}"."${registryTable}"`;
  const mutation = `"${schemaName}"."${registryTable}_deny_mutation"`;
  return `CREATE TABLE IF NOT EXISTS ${table} (
  record_id UUID PRIMARY KEY,
  target_table TEXT NOT NULL,
  scope_kind VARCHAR(20) COLLATE "C" NOT NULL CHECK (scope_kind IN ('tenant', 'single_tenant', 'outbox')),
  tenant_id VARCHAR(200) COLLATE "C" NULL,
  kind TEXT NOT NULL CHECK (kind IN ('hold', 'release', 'run_started', 'run_succeeded', 'run_failed')),
  hold_id VARCHAR(100) COLLATE "C",
  run_id VARCHAR(100) COLLATE "C",
  event_id VARCHAR(255) COLLATE "C",
  created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
  evidence_json TEXT NOT NULL CHECK (octet_length(evidence_json) <= 1048576 AND json_typeof(evidence_json::json) = 'object'),
  CHECK ((scope_kind = 'tenant' AND tenant_id IS NOT NULL)
    OR (scope_kind IN ('single_tenant', 'outbox') AND tenant_id IS NULL)),
  CHECK ((kind IN ('hold', 'release') AND hold_id IS NOT NULL AND run_id IS NULL AND scope_kind IN ('tenant', 'single_tenant'))
    OR (kind IN ('run_started', 'run_succeeded', 'run_failed') AND run_id IS NOT NULL AND hold_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_hold" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), hold_id) WHERE kind = 'hold';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_release" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), hold_id) WHERE kind = 'release';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_run_started" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), run_id) WHERE kind = 'run_started';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_run_terminal" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), run_id) WHERE kind IN ('run_succeeded', 'run_failed');
CREATE OR REPLACE FUNCTION ${mutation}() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'Audit lifecycle records are append-only'; END;
$body$;
DO $body$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = '${table}'::regclass AND tgname = '${registryTable}_immutable') THEN
    CREATE TRIGGER "${registryTable}_immutable" BEFORE UPDATE OR DELETE ON ${table}
      FOR EACH ROW EXECUTE FUNCTION ${mutation}();
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = '${table}'::regclass AND tgname = '${registryTable}_no_truncate') THEN
    CREATE TRIGGER "${registryTable}_no_truncate" BEFORE TRUNCATE ON ${table}
      FOR EACH STATEMENT EXECUTE FUNCTION ${mutation}();
  END IF;
END $body$;`;
}

function buildPostgresLifecycleMigration(input) {
  const { schemaName = 'public', registryTable = 'audit_lifecycle', fromVersion, lockTimeoutMs } =
    optionsFor(input, ['schemaName', 'registryTable', 'fromVersion', 'lockTimeoutMs'], 'Lifecycle migration');
  if (fromVersion !== 1) throw new TypeError('Only the lifecycle schema upgrade from version 1 to 2 is supported');
  if (lockTimeoutMs !== undefined && (!Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 100 || lockTimeoutMs > 30000)) {
    throw new TypeError('Lifecycle migration lockTimeoutMs must be an integer from 100 to 30000');
  }
  assertSafeIdentifier(schemaName); assertSafeIdentifier(registryTable);
  const table = `"${schemaName}"."${registryTable}"`;
  const timeoutSql = lockTimeoutMs === undefined ? '' : `SET LOCAL lock_timeout = '${lockTimeoutMs}ms';\n`;
  return `DO $body$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Audit lifecycle migration requires READ COMMITTED transaction isolation';
  END IF;
END $body$;
${timeoutSql}LOCK TABLE ${table} IN ACCESS EXCLUSIVE MODE;
DO $body$
DECLARE ambiguous_count BIGINT;
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_attribute
    WHERE attrelid = '${table}'::regclass AND attname = 'scope_kind' AND NOT attisdropped
  ) THEN
    RAISE EXCEPTION 'Audit lifecycle migration blocked: table is already upgraded to version 2';
  END IF;
  SELECT COUNT(*) INTO ambiguous_count FROM ${table}
  WHERE tenant_id IN ('__single_tenant__', '__outbox__')
     OR (evidence_json::json->>'tenantId') IN ('__single_tenant__', '__outbox__');
  IF ambiguous_count > 0 THEN
    RAISE EXCEPTION 'Audit lifecycle migration blocked: % legacy rows use ambiguous tenant_id sentinels (__single_tenant__ or __outbox__); inventory and resolve before upgrading', ambiguous_count;
  END IF;
END $body$;
ALTER TABLE ${table}
  ADD COLUMN IF NOT EXISTS scope_kind VARCHAR(20) COLLATE "C" NOT NULL DEFAULT 'tenant',
  ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE ${table}
  ALTER COLUMN scope_kind DROP DEFAULT;
ALTER TABLE ${table}
  ADD CONSTRAINT "${registryTable}_scope_kind_check" CHECK (scope_kind IN ('tenant', 'single_tenant', 'outbox')),
  ADD CONSTRAINT "${registryTable}_scope_tenant_check" CHECK ((scope_kind = 'tenant' AND tenant_id IS NOT NULL) OR (scope_kind IN ('single_tenant', 'outbox') AND tenant_id IS NULL)),
  ADD CONSTRAINT "${registryTable}_scope_hold_check" CHECK (NOT (kind IN ('hold', 'release') AND scope_kind = 'outbox'));
DROP INDEX IF EXISTS "${schemaName}"."${registryTable}_hold";
DROP INDEX IF EXISTS "${schemaName}"."${registryTable}_release";
DROP INDEX IF EXISTS "${schemaName}"."${registryTable}_run_started";
DROP INDEX IF EXISTS "${schemaName}"."${registryTable}_run_terminal";
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_hold" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), hold_id) WHERE kind = 'hold';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_release" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), hold_id) WHERE kind = 'release';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_run_started" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), run_id) WHERE kind = 'run_started';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_run_terminal" ON ${table} (target_table, scope_kind, COALESCE(tenant_id, ''), run_id) WHERE kind IN ('run_succeeded', 'run_failed');`;
}

function exact(raw, fields) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || ![Object.prototype, null].includes(Object.getPrototypeOf(raw))) throw new TypeError('Lifecycle input must be a plain object');
  for (const field of Reflect.ownKeys(raw)) {
    if (typeof field !== 'string' || !fields.includes(field)) throw new TypeError('Unknown lifecycle field');
    const descriptor = Object.getOwnPropertyDescriptor(raw, field);
    if (!Object.hasOwn(descriptor, 'value') || !descriptor.enumerable || descriptor.value === undefined) throw new TypeError('Lifecycle input cannot contain accessors or hidden/undefined fields');
  }
}

function label(value) {
  if (typeof value !== 'string' || value.length > 100 || !/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/u.test(value)) throw new TypeError('Lifecycle references must be bounded opaque labels');
  return value;
}

function input(raw, kind, singleTenant = false) {
  const baseFields = kind === 'compact_outbox' ? ['runId', 'cutoff', 'limit', 'reasonCode', 'policyVersion', 'includeLegacyUnaged'] :
    kind === 'read_compaction_run' ? ['runId'] :
    kind === 'purge' ? ['tenantId', 'runId', 'cutoff', 'limit', 'reasonCode', 'policyVersion'] :
    kind === 'read_run' ? ['tenantId', 'runId'] : ['tenantId', 'holdId', 'reasonCode', 'policyVersion', 'eventId'];
  const fields = singleTenant && !['compact_outbox', 'read_compaction_run'].includes(kind)
    ? baseFields.filter(f => f !== 'tenantId') : baseFields;
  exact(raw, fields);
  const safe = kind === 'compact_outbox' || kind === 'read_compaction_run'
    ? { scopeKind: 'outbox', tenantId: null }
    : singleTenant
      ? { scopeKind: 'single_tenant', tenantId: null }
      : { scopeKind: 'tenant', tenantId: text(raw.tenantId, 'lifecycle tenant', 200) };
  if (kind === 'read_run' || kind === 'read_compaction_run') return { ...safe, runId: label(raw.runId) };
  safe.reasonCode = label(raw.reasonCode); safe.policyVersion = label(raw.policyVersion);
  if (kind !== 'purge' && kind !== 'compact_outbox') return { ...safe, holdId: label(raw.holdId),
    ...(Object.hasOwn(raw, 'eventId') ? { eventId: text(raw.eventId, 'lifecycle event reference', 255) } : {}) };
  safe.runId = label(raw.runId);
  safe.cutoff = dateValue(raw.cutoff, 'lifecycle cutoff').toISOString();
  if (!Number.isSafeInteger(raw.limit) || raw.limit < 1 || raw.limit > 1000) throw new TypeError('Lifecycle purge limit must be an integer from 1 to 1000');
  safe.limit = raw.limit;
  if (kind === 'compact_outbox' && Object.hasOwn(raw, 'includeLegacyUnaged')) {
    if (typeof raw.includeLegacyUnaged !== 'boolean') throw new TypeError('Lifecycle includeLegacyUnaged must be a boolean');
    safe.includeLegacyUnaged = raw.includeLegacyUnaged;
  }
  return safe;
}

function failure(code, report) {
  const error = new Error(code === 'AUDIT_LIFECYCLE_UNKNOWN' ? 'Lifecycle outcome requires reconciliation' :
    code === 'AUDIT_LIFECYCLE_UNAUTHORIZED' ? 'Lifecycle authorization denied' : 'Lifecycle operation failed');
  error.code = code;
  if (report) error.report = deepFreeze(report);
  return error;
}

function sqlState(error) {
  return typeof error?.code === 'string' && /^[0-9A-Z]{5}$/u.test(error.code) ? error.code : 'unknown';
}

function createPostgresLifecycle(options = {}) {
  const { pool, authorize, verify, schemaName = 'public', tableName = 'audit_events',
    protectOutbox, singleTenant = false, registryTable = 'audit_lifecycle', timeoutMs = 5000, lockTimeoutMs = 2000, maxEventBytes = 16 * 1024 * 1024 } =
    optionsFor(options,['pool', 'protectOutbox', 'singleTenant', 'authorize', 'verify', 'schemaName', 'tableName', 'registryTable', 'timeoutMs', 'lockTimeoutMs', 'maxEventBytes'],'Lifecycle');
  if (!pool || typeof pool.connect !== 'function') throw new TypeError('Lifecycle requires a pg pool with dedicated connect() clients');
  if (typeof authorize !== 'function' || typeof verify !== 'function') throw new TypeError('Lifecycle requires explicit authorization and synchronous envelope verification');
  if (typeof singleTenant !== 'boolean') throw new TypeError('Lifecycle singleTenant must be a boolean');
  assertSafeIdentifier(schemaName); assertSafeIdentifier(tableName); assertSafeIdentifier(registryTable);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30000 || !Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 100 || lockTimeoutMs > timeoutMs) throw new TypeError('Invalid lifecycle timeout bounds');
  if (!Number.isSafeInteger(maxEventBytes) || maxEventBytes < 1 || maxEventBytes > 16 * 1024 * 1024) throw new TypeError('Invalid lifecycle maxEventBytes bound');
  const target = `${schemaName}.${tableName}`;
  const auditTable = `"${schemaName}"."${tableName}"`;
  const registry = `"${schemaName}"."${registryTable}"`;
  let protection='', guard, outboxTables;
  if (protectOutbox!==undefined) {
    const {outboxTableName='audit_outbox',progressTableName='outbox_progress',streamTableName='outbox_streams'} =
      optionsFor(protectOutbox,['outboxTableName','progressTableName','streamTableName'],'Lifecycle outbox protection');
    for (const name of [outboxTableName,progressTableName,streamTableName]) assertSafeIdentifier(name);
    guard=Object.freeze({outboxTableName,progressTableName,streamTableName});
    outboxTables = {
      outbox: `"${schemaName}"."${outboxTableName}"`,
      queue: `"${schemaName}"."${outboxTableName}_queue"`,
      progress: `"${schemaName}"."${progressTableName}"`,
      streams: `"${schemaName}"."${streamTableName}"`
    };
    // The smaller progress/head probes still use their native UUID indexes.
    const uuidExpr = `CASE WHEN e.event_id ~ '${UUID_REGEX}' THEN e.event_id::uuid END`;
    protection=`AND NOT EXISTS (SELECT 1 FROM ${outboxTables.progress} p WHERE p.delivery_id = ${uuidExpr})
      AND NOT EXISTS (SELECT 1 FROM ${outboxTables.progress} p2 WHERE p2.event_id = ${uuidExpr})
      AND NOT EXISTS (SELECT 1 FROM ${outboxTables.streams} s WHERE s.last_event_id = ${uuidExpr})`;
  }
  const lockScope = `auditweaver:lifecycle:v1:${target}`;

  async function bounded(promise, late) {
    let timer;
    let timedOut = false;
    const work = Promise.resolve(promise);
    if (late) work.then((value) => { if (timedOut) late(value); }, () => {});
    try {
      return await Promise.race([work, new Promise((_, reject) => { timer = setTimeout(() => { timedOut = true; reject(new Error('Lifecycle deadline exceeded')); }, timeoutMs); })]);
    } finally { clearTimeout(timer); }
  }

  async function authorized(action, scope, authorization) {
    let granted;
    const authScope = { action, scopeKind: scope.scopeKind, tenantId: scope.tenantId,
      ...(scope.includeLegacyUnaged ? { includeLegacyUnaged: true } : {}) };
    try { granted = await bounded(authorize(deepFreeze(authScope), authorization)); }
    catch { throw failure('AUDIT_LIFECYCLE_UNAUTHORIZED'); }
    if (granted !== true) throw failure('AUDIT_LIFECYCLE_UNAUTHORIZED');
  }

  async function locked(work) {
    let client;
    let committing = false;
    let broken = false;
    let unguard = () => {};
    try {
      const rawClient = await bounded(pool.connect(), (lateClient) => { try { lateClient.release(true); } catch { /* Host client lifecycle is not evidence. */ } });
      if (!rawClient || typeof rawClient.query !== 'function' || typeof rawClient.release !== 'function') throw new TypeError('Invalid lifecycle database client');
      unguard = guardPostgresClient(rawClient, () => { broken = true; });
      const query = rawClient.query.bind(rawClient);
      const release = rawClient.release.bind(rawClient);
      client = { query: (...args) => bounded(query(...args)), release };
      // Enforce READ COMMITTED explicitly so holds committed before lock acquisition
      // are always visible even when session defaults use REPEATABLE READ or SERIALIZABLE.
      await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await client.query('SELECT set_config(\'lock_timeout\', $1, true), set_config(\'statement_timeout\', $2, true)', [`${lockTimeoutMs}ms`, `${timeoutMs}ms`]);
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [lockScope]);
      const result = await work(client);
      committing = true;
      await client.query('COMMIT');
      return result;
    } catch (cause) {
      broken = true;
      if (client) { try { await client.query('ROLLBACK'); } catch { /* Reconciliation determines an ambiguous commit. */ } }
      throw { state: sqlState(cause), committing };
    } finally {
      if (client) {
        try { client.release(broken); } catch { /* Never expose driver errors. */ }
        finally { unguard(); }
      }
    }
  }

  async function append(client, kind, scope, evidence) {
    await client.query(`INSERT INTO ${registry} (record_id, target_table, tenant_id, kind, hold_id, run_id, evidence_json, event_id, scope_kind) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [crypto.randomUUID(), target, scope.tenantId, kind, scope.holdId ?? null, scope.runId ?? null, JSON.stringify(evidence), scope.eventId ?? null, scope.scopeKind]);
  }

  async function records(client, scope, kinds) {
    const result = await client.query(`SELECT kind, target_table, scope_kind, tenant_id, hold_id, run_id, event_id, evidence_json FROM ${registry} WHERE target_table = $1 AND scope_kind = $2 AND tenant_id IS NOT DISTINCT FROM $3 AND ${scope.runId ? 'run_id' : 'hold_id'} = $4 AND kind = ANY($5::text[]) ORDER BY CASE WHEN kind IN ('run_started', 'hold') THEN 0 ELSE 1 END, created_at, record_id`,
      [target, scope.scopeKind, scope.tenantId, scope.runId ?? scope.holdId, kinds]);
    if (!Array.isArray(result?.rows)) throw new Error('Invalid lifecycle evidence result');
    return result.rows.map((row) => validateAndNormalizeRecord(row, target));
  }

  async function reconcileRun(scope) {
    return locked(async (client) => (await records(client, scope, ['run_succeeded', 'run_failed']))[0]?.evidence ?? null);
  }

  function terminal(report) {
    if (report.status === 'failed') throw failure('AUDIT_LIFECYCLE_FAILED', report);
    return deepFreeze(report);
  }

  async function hold(raw, authorization, release) {
    const scope = input(raw, release ? 'release' : 'hold', singleTenant);
    await authorized(release ? 'release' : 'hold', scope, authorization);
    const kind = release ? 'release' : 'hold';
    const evidence = { ...scope, target, kind };
    try {
      return await locked(async (client) => {
        const prior = await records(client, scope, ['hold', 'release']);
        if (!release && prior.some((record) => record.kind === 'release')) throw new Error('Released hold references cannot reopen');
        const same = prior.find((record) => record.kind === kind);
        if (same) {
          if (canonicalStringify(same.comparable) !== canonicalStringify(evidence)) throw new Error('Lifecycle reference conflict');
          return deepFreeze(same.evidence);
        }
        const original = prior.find((record) => record.kind === 'hold');
        if (release && (!original || original.comparable.eventId !== scope.eventId || original.comparable.scopeKind !== scope.scopeKind || original.comparable.tenantId !== scope.tenantId)) {
          throw new Error('Cannot release an unknown or differently scoped hold');
        }
        if (!release && scope.eventId !== undefined) {
          // Advisory lock already serializes holds and purges; avoid FOR KEY SHARE so
          // maintenance roles never require UPDATE privileges on append-only audit_events.
          const selected = singleTenant
            ? await client.query(`SELECT event_json FROM ${auditTable} WHERE tenant_id IS NULL AND event_id = $1`, [scope.eventId])
            : await client.query(`SELECT event_json FROM ${auditTable} WHERE tenant_id = $1 AND event_id = $2`, [scope.tenantId, scope.eventId]);
          if (selected?.rows?.length !== 1) throw new Error('Unverifiable lifecycle event scope');
          const event = deepFreeze(snapshotJson(JSON.parse(selected.rows[0].event_json), { maxBytes: maxEventBytes, rejectUnsafeKeys: true }));
          const tenantMatches = singleTenant ? event.tenantId === undefined : event.tenantId === scope.tenantId;
          if (verify(event) !== true || !tenantMatches || event.eventId !== scope.eventId) throw new Error('Unverifiable lifecycle event scope');
        }
        await append(client, kind, scope, evidence);
        return deepFreeze(evidence);
      });
    } catch { throw failure('AUDIT_LIFECYCLE_UNKNOWN'); }
  }

  async function purge(raw, authorization) {
    const scope = input(raw, 'purge', singleTenant);
    await authorized('purge', scope, authorization);
    const start = { ...scope, target, status: 'started', ...(guard ? {protectOutbox:guard} : {}) };
    try {
      const existing = await locked(async (client) => {
        const prior = await records(client, scope, ['run_started', 'run_succeeded', 'run_failed']);
        const original = prior.find((record) => record.kind === 'run_started');
        const expectedStart = original?.legacy ? { ...scope, target, status: 'started' } : start;
        if (original && canonicalStringify(original.comparable) !== canonicalStringify(expectedStart)) throw new Error('Lifecycle run identity conflict');
        if (!original) await append(client, 'run_started', scope, start);
        return prior.find((record) => record.kind !== 'run_started')?.evidence ?? null;
      });
      if (existing) return terminal(existing);
    } catch (error) {
      if (error?.code === 'AUDIT_LIFECYCLE_FAILED') throw error;
      throw failure('AUDIT_LIFECYCLE_UNKNOWN');
    }
    try {
      return await locked(async (client) => {
        const previous = (await records(client, scope, ['run_succeeded', 'run_failed']))[0]?.evidence;
        if (previous) return terminal(previous);
        const time = await client.query('SELECT $1::timestamptz <= clock_timestamp() AS valid_cutoff', [scope.cutoff]);
        if (time?.rows?.[0]?.valid_cutoff !== true) throw new Error('Lifecycle cutoff is in the future');
        const held = await client.query(`SELECT EXISTS (SELECT 1 FROM ${registry} h WHERE h.target_table = $1 AND h.scope_kind = $2 AND h.tenant_id IS NOT DISTINCT FROM $3 AND h.kind = 'hold' AND h.event_id IS NULL AND NOT EXISTS (SELECT 1 FROM ${registry} r WHERE r.target_table = h.target_table AND r.scope_kind = h.scope_kind AND r.tenant_id IS NOT DISTINCT FROM h.tenant_id AND r.hold_id = h.hold_id AND r.kind = 'release')) AS held`, [target, scope.scopeKind, scope.tenantId]);
        if (typeof held?.rows?.[0]?.held !== 'boolean') throw new Error('Invalid lifecycle hold result');
        const manifest = [];
        if (held?.rows?.[0]?.held !== true) {
          if (guard) await client.query('SET LOCAL row_security = off');
          const tenantPredicate = singleTenant ? 'e.tenant_id IS NULL' : 'e.tenant_id = $1';
          const eligible = `${tenantPredicate} AND e.legal_hold = FALSE AND e.retention_until <= $2`;
          const unheld = `NOT EXISTS (SELECT 1 FROM ${registry} h WHERE h.target_table = $4 AND h.scope_kind = $5 AND h.tenant_id IS NOT DISTINCT FROM $1 AND h.kind = 'hold' AND h.event_id = e.event_id
              AND NOT EXISTS (SELECT 1 FROM ${registry} r WHERE r.target_table = h.target_table AND r.scope_kind = h.scope_kind AND r.tenant_id IS NOT DISTINCT FROM h.tenant_id AND r.hold_id = h.hold_id AND r.kind = 'release'))`;
          // Canonical UUID output under C collation matches exactly the lower-case UUID
          // spellings accepted by the previous guard. Filter retained sources first.
          // Keep the retained-source anti-join on narrow IDs and times. Test
          // the remaining protections in order until the page is full. Lateral
          // subqueries prevent an extra table scan for a handful of envelopes.
          const candidates = guard ? `SELECT e.event_id, e.event_json FROM (
              SELECT e.event_id, e.created_at FROM (
                SELECT e.event_id, e.created_at FROM ${auditTable} e WHERE ${eligible}
                  AND NOT EXISTS (SELECT 1 FROM ${outboxTables.outbox} o
                    WHERE o.delivery_id::text COLLATE "C" = e.event_id)
                ORDER BY e.created_at, e.event_id OFFSET 0
              ) e CROSS JOIN LATERAL (
                SELECT 1 WHERE ${unheld} ${protection} OFFSET 0
              ) permitted
              ORDER BY e.created_at, e.event_id LIMIT $3
            ) picked CROSS JOIN LATERAL (
              SELECT event_id, event_json FROM ${auditTable} WHERE event_id = picked.event_id OFFSET 0
            ) e ORDER BY picked.created_at, picked.event_id` :
            `SELECT e.event_id, e.event_json FROM ${auditTable} e WHERE ${eligible}
              AND ${unheld} ORDER BY e.created_at, e.event_id LIMIT $3`;
          const selected = await client.query(candidates, [scope.tenantId, scope.cutoff, scope.limit, target, scope.scopeKind]);
          if (!Array.isArray(selected?.rows)) throw new Error('Invalid lifecycle candidate result');
          for (const row of selected.rows) {
            const event = deepFreeze(snapshotJson(JSON.parse(row.event_json), { maxBytes: maxEventBytes, rejectUnsafeKeys: true }));
            const tenantMatches = singleTenant ? event.tenantId === undefined : event.tenantId === scope.tenantId;
            if (verify(event) !== true || event.eventId !== row.event_id || !tenantMatches || event.retention?.legalHold !== false ||
              dateValue(event.retention?.retainUntil).toISOString() > scope.cutoff) throw new Error('Lifecycle envelope validation failed');
            const integrity = event.integrity;
            if (!Number.isSafeInteger(integrity?.sequence) || integrity.sequence < 1 || typeof integrity.streamId !== 'string' || !/^[a-f0-9]{64}$/u.test(integrity.hash) ||
              !(integrity.prevHash === null || /^[a-f0-9]{64}$/u.test(integrity.prevHash))) throw new Error('Lifecycle boundary validation failed');
            manifest.push({ eventId: event.eventId, streamId: integrity.streamId, sequence: integrity.sequence, hash: integrity.hash, prevHash: integrity.prevHash });
          }
          if (manifest.length) {
            const deleted = singleTenant
              ? await client.query(`DELETE FROM ${auditTable} WHERE tenant_id IS NULL AND event_id = ANY($1::text[])`, [manifest.map((record) => record.eventId)])
              : await client.query(`DELETE FROM ${auditTable} WHERE tenant_id = $1 AND event_id = ANY($2::text[])`, [scope.tenantId, manifest.map((record) => record.eventId)]);
            if (deleted?.rowCount !== manifest.length) throw new Error('Lifecycle deletion count mismatch');
          }
        }
        const report = deepFreeze({ ...scope, target, ...(guard ? {protectOutbox:guard} : {}), status: 'succeeded', blockedByHold: held?.rows?.[0]?.held === true,
          deletedCount: manifest.length, mayHaveMore: manifest.length === scope.limit, boundaries: manifest });
        if (Buffer.byteLength(JSON.stringify(report)) > 1048576) throw new Error('Lifecycle boundary manifest capacity exceeded');
        await append(client, 'run_succeeded', scope, report);
        return report;
      });
    } catch (error) {
      // Acquiring the same lock after an uncertain COMMIT distinguishes committed terminal evidence from rollback.
      try {
        const committed = await reconcileRun(scope);
        if (committed) return terminal(committed);
        const report = deepFreeze({ ...scope, target, status: 'failed', errorCategory: 'database_or_verification', errorCode: error.state ?? 'unknown', deletedCount: 0, boundaries: [] });
        const winner = await locked(async (client) => {
          const prior = (await records(client, scope, ['run_succeeded', 'run_failed']))[0]?.evidence;
          if (prior) return prior;
          await append(client, 'run_failed', scope, report);
          return report;
        });
        return terminal(winner);
      } catch (reconciliationError) {
        if (reconciliationError?.code === 'AUDIT_LIFECYCLE_FAILED') throw reconciliationError;
        throw failure('AUDIT_LIFECYCLE_UNKNOWN', { runId: scope.runId, status: 'unknown' });
      }
    }
  }

  async function compactOutbox(raw, authorization) {
    if (!guard) throw new TypeError('compactOutbox requires protectOutbox configuration');
    const scope = input(raw, 'compact_outbox');
    const includeLegacyUnaged = scope.includeLegacyUnaged === true;
    await authorized('compact_outbox', scope, authorization);
    const baseEvidence = { scopeKind: scope.scopeKind, runId: scope.runId, cutoff: scope.cutoff, limit: scope.limit,
      reasonCode: scope.reasonCode, policyVersion: scope.policyVersion, target, protectOutbox: guard,
      ...(includeLegacyUnaged ? { includeLegacyUnaged: true } : {}) };
    const start = { ...baseEvidence, status: 'started' };
    try {
      const existing = await locked(async (client) => {
        const prior = await records(client, scope, ['run_started', 'run_succeeded', 'run_failed']);
        const original = prior.find((record) => record.kind === 'run_started');
        if (original && canonicalStringify(original.comparable) !== canonicalStringify(start)) throw new Error('Lifecycle run identity conflict');
        if (!original) await append(client, 'run_started', scope, start);
        return prior.find((record) => record.kind !== 'run_started')?.evidence ?? null;
      });
      if (existing) return terminal(existing);
    } catch (error) {
      if (error?.code === 'AUDIT_LIFECYCLE_FAILED') throw error;
      throw failure('AUDIT_LIFECYCLE_UNKNOWN');
    }
    try {
      return await locked(async (client) => {
        const previous = (await records(client, scope, ['run_succeeded', 'run_failed']))[0]?.evidence;
        if (previous) return terminal(previous);
        const time = await client.query('SELECT $1::timestamptz <= clock_timestamp() AS valid_cutoff', [scope.cutoff]);
        if (time?.rows?.[0]?.valid_cutoff !== true) throw new Error('Compaction cutoff is in the future');
        await client.query('SET LOCAL row_security = off');
        // Whole-transaction atomic compaction: a transaction is retired ONLY when EVERY
        // sibling capture in audit_outbox is succeeded, aged past cutoff, unqueued, and
        // not referenced by any live stream head.
        const agedOuter = includeLegacyUnaged
          ? '((p.delivered_at IS NOT NULL AND p.delivered_at <= $1) OR (p.delivered_at IS NULL AND o.captured_at <= $1))'
          : '(p.delivered_at IS NOT NULL AND p.delivered_at <= $1)';
        const unagedSibling = includeLegacyUnaged
          ? '((p2.delivered_at IS NOT NULL AND p2.delivered_at > $1) OR (p2.delivered_at IS NULL AND o2.captured_at > $1))'
          : '(p2.delivered_at IS NULL OR p2.delivered_at > $1)';
        const orderClause = includeLegacyUnaged
          ? 'ORDER BY COALESCE(p.delivered_at, o.captured_at), p.delivery_id'
          : 'ORDER BY p.delivered_at, p.delivery_id';
        const selected = await client.query(`SELECT o.transaction_id, p.delivery_id FROM ${outboxTables.progress} p
          JOIN ${outboxTables.outbox} o ON o.delivery_id = p.delivery_id
          WHERE p.status = 'succeeded' AND ${agedOuter}
            AND NOT EXISTS (SELECT 1 FROM ${outboxTables.streams} s WHERE s.last_event_id = p.event_id OR s.last_event_id = p.delivery_id)
            AND NOT EXISTS (SELECT 1 FROM ${outboxTables.queue} q WHERE q.delivery_id = p.delivery_id)
            AND NOT EXISTS (
              SELECT 1 FROM ${outboxTables.outbox} o2
              LEFT JOIN ${outboxTables.progress} p2 ON p2.delivery_id = o2.delivery_id
              WHERE o2.transaction_id = o.transaction_id
                AND (
                  p2.delivery_id IS NULL
                  OR p2.status <> 'succeeded'
                  OR ${unagedSibling}
                  OR EXISTS (SELECT 1 FROM ${outboxTables.streams} s2 WHERE s2.last_event_id = p2.event_id OR s2.last_event_id = p2.delivery_id)
                  OR EXISTS (SELECT 1 FROM ${outboxTables.queue} q2 WHERE q2.delivery_id = o2.delivery_id)
                )
            )
          ${orderClause} LIMIT $2`, [scope.cutoff, scope.limit]);
        const txOrder = [];
        const seenTx = new Set();
        for (const row of selected.rows) {
          if (!seenTx.has(row.transaction_id)) {
            seenTx.add(row.transaction_id);
            txOrder.push(row.transaction_id);
          }
        }
        const ids = [];
        let compactedTransactions = 0;
        let truncatedByWholeTxBound = false;
        if (txOrder.length) {
          const allMembers = await client.query(
            `SELECT transaction_id, delivery_id FROM ${outboxTables.outbox} WHERE transaction_id = ANY($1::uuid[]) ORDER BY transaction_id, delivery_id`,
            [txOrder]
          );
          const byTx = new Map();
          for (const row of allMembers.rows) {
            if (!byTx.has(row.transaction_id)) byTx.set(row.transaction_id, []);
            byTx.get(row.transaction_id).push(row.delivery_id);
          }
          // Pack only complete transactions within scope.limit; never split a transaction.
          for (const txId of txOrder) {
            const members = byTx.get(txId) || [];
            if (!members.length) continue;
            if (ids.length + members.length > scope.limit) {
              truncatedByWholeTxBound = true;
              break;
            }
            ids.push(...members);
            compactedTransactions++;
          }
        }
        if (ids.length) {
          ids.sort();
          const delProg = await client.query(`DELETE FROM ${outboxTables.progress} WHERE delivery_id = ANY($1::uuid[]) AND status = 'succeeded'`, [ids]);
          if (delProg?.rowCount !== ids.length) throw new Error('Outbox progress compaction count mismatch');
          const delOut = await client.query(`DELETE FROM ${outboxTables.outbox} WHERE delivery_id = ANY($1::uuid[])`, [ids]);
          if (delOut?.rowCount !== ids.length) throw new Error('Outbox source compaction count mismatch');
        }
        const report = deepFreeze({ ...baseEvidence, status: 'succeeded',
          compactedCount: ids.length, compactedTransactions,
          mayHaveMore: selected.rows.length === scope.limit || truncatedByWholeTxBound });
        await append(client, 'run_succeeded', scope, report);
        return report;
      });
    } catch (error) {
      try {
        const committed = await reconcileRun(scope);
        if (committed) return terminal(committed);
        const report = deepFreeze({ ...baseEvidence, status: 'failed',
          errorCategory: 'database_or_verification', errorCode: error.state ?? 'unknown', compactedCount: 0, compactedTransactions: 0 });
        const winner = await locked(async (client) => {
          const prior = (await records(client, scope, ['run_succeeded', 'run_failed']))[0]?.evidence;
          if (prior) return prior;
          await append(client, 'run_failed', scope, report);
          return report;
        });
        return terminal(winner);
      } catch (reconciliationError) {
        if (reconciliationError?.code === 'AUDIT_LIFECYCLE_FAILED') throw reconciliationError;
        throw failure('AUDIT_LIFECYCLE_UNKNOWN', { runId: scope.runId, status: 'unknown' });
      }
    }
  }

  async function getCompactionRun(raw, authorization) {
    if (!guard) throw new TypeError('getCompactionRun requires protectOutbox configuration');
    const scope = input(raw, 'read_compaction_run');
    await authorized('read_compaction_run', scope, authorization);
    try {
      return deepFreeze(await locked(async (client) => (await records(client, scope, ['run_started', 'run_succeeded', 'run_failed']))
        .map(({ kind, evidence }) => ({ kind, evidence }))));
    } catch { throw failure('AUDIT_LIFECYCLE_UNKNOWN'); }
  }

  return Object.freeze({
    placeHold: (raw, authorization) => hold(raw, authorization, false),
    releaseHold: (raw, authorization) => hold(raw, authorization, true),
    purge,
    compactOutbox,
    getCompactionRun,
    async getRun(raw, authorization) {
      const scope = input(raw, 'read_run', singleTenant); await authorized('read_run', scope, authorization);
      try {
        return deepFreeze(await locked(async (client) => (await records(client, scope, ['run_started', 'run_succeeded', 'run_failed']))
          .map(({ kind, evidence }) => ({ kind, evidence }))));
      } catch { throw failure('AUDIT_LIFECYCLE_UNKNOWN'); }
    }
  });
}

module.exports = { input, failure, validateAndNormalizeRecord, buildPostgresLifecycleSchema, buildPostgresLifecycleMigration, createPostgresLifecycle };
