'use strict';

const crypto = require('node:crypto');
const { assertSafeIdentifier, dateValue } = require('../transports/shared');
const { snapshotJson, deepFreeze, text } = require('../validation');

function buildPostgresLifecycleSchema({ schemaName = 'public', registryTable = 'audit_lifecycle' } = {}) {
  assertSafeIdentifier(schemaName); assertSafeIdentifier(registryTable);
  const table = `"${schemaName}"."${registryTable}"`;
  const mutation = `"${schemaName}"."${registryTable}_deny_mutation"`;
  return `CREATE TABLE IF NOT EXISTS ${table} (
  record_id UUID PRIMARY KEY,
  target_table TEXT NOT NULL,
  tenant_id VARCHAR(200) COLLATE "C" NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('hold', 'release', 'run_started', 'run_succeeded', 'run_failed')),
  hold_id VARCHAR(100) COLLATE "C",
  run_id VARCHAR(100) COLLATE "C",
  event_id VARCHAR(255) COLLATE "C",
  created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
  evidence_json TEXT NOT NULL CHECK (octet_length(evidence_json) <= 1048576 AND json_typeof(evidence_json::json) = 'object'),
  CHECK ((kind IN ('hold', 'release') AND hold_id IS NOT NULL AND run_id IS NULL)
    OR (kind IN ('run_started', 'run_succeeded', 'run_failed') AND run_id IS NOT NULL AND hold_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_hold" ON ${table} (target_table, tenant_id, hold_id) WHERE kind = 'hold';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_release" ON ${table} (target_table, tenant_id, hold_id) WHERE kind = 'release';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_run_started" ON ${table} (target_table, tenant_id, run_id) WHERE kind = 'run_started';
CREATE UNIQUE INDEX IF NOT EXISTS "${registryTable}_run_terminal" ON ${table} (target_table, tenant_id, run_id) WHERE kind IN ('run_succeeded', 'run_failed');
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

function input(raw, kind) {
  const fields = kind === 'purge' ? ['tenantId', 'runId', 'cutoff', 'limit', 'reasonCode', 'policyVersion'] :
    kind === 'read_run' ? ['tenantId', 'runId'] : ['tenantId', 'holdId', 'reasonCode', 'policyVersion', 'eventId'];
  exact(raw, fields);
  const safe = { tenantId: text(raw.tenantId, 'lifecycle tenant', 200) };
  if (kind === 'read_run') return { ...safe, runId: label(raw.runId) };
  safe.reasonCode = label(raw.reasonCode); safe.policyVersion = label(raw.policyVersion);
  if (kind !== 'purge') return { ...safe, holdId: label(raw.holdId),
    ...(Object.hasOwn(raw, 'eventId') ? { eventId: text(raw.eventId, 'lifecycle event reference', 255) } : {}) };
  safe.runId = label(raw.runId);
  safe.cutoff = dateValue(raw.cutoff, 'lifecycle cutoff').toISOString();
  if (!Number.isSafeInteger(raw.limit) || raw.limit < 1 || raw.limit > 1000) throw new TypeError('Lifecycle purge limit must be an integer from 1 to 1000');
  safe.limit = raw.limit;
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

function createPostgresLifecycle({ pool, authorize, verify, schemaName = 'public', tableName = 'audit_events',
  registryTable = 'audit_lifecycle', timeoutMs = 5000, lockTimeoutMs = 2000, maxEventBytes = 16 * 1024 * 1024 } = {}) {
  if (!pool || typeof pool.connect !== 'function') throw new TypeError('Lifecycle requires a pg pool with dedicated connect() clients');
  if (typeof authorize !== 'function' || typeof verify !== 'function') throw new TypeError('Lifecycle requires explicit authorization and synchronous envelope verification');
  assertSafeIdentifier(schemaName); assertSafeIdentifier(tableName); assertSafeIdentifier(registryTable);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30000 || !Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 100 || lockTimeoutMs > timeoutMs) throw new TypeError('Invalid lifecycle timeout bounds');
  if (!Number.isSafeInteger(maxEventBytes) || maxEventBytes < 1 || maxEventBytes > 16 * 1024 * 1024) throw new TypeError('Invalid lifecycle maxEventBytes bound');
  const target = `${schemaName}.${tableName}`;
  const auditTable = `"${schemaName}"."${tableName}"`;
  const registry = `"${schemaName}"."${registryTable}"`;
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
    try { granted = await bounded(authorize(deepFreeze({ action, tenantId: scope.tenantId }), authorization)); }
    catch { throw failure('AUDIT_LIFECYCLE_UNAUTHORIZED'); }
    if (granted !== true) throw failure('AUDIT_LIFECYCLE_UNAUTHORIZED');
  }

  async function locked(work) {
    let client;
    let committing = false;
    let broken = false;
    try {
      client = await bounded(pool.connect(), (lateClient) => { try { lateClient.release(); } catch { /* Host client lifecycle is not evidence. */ } });
      if (!client || typeof client.query !== 'function' || typeof client.release !== 'function') throw new TypeError('Invalid lifecycle database client');
      const query = client.query.bind(client);
      const release = client.release.bind(client);
      client = { query: (...args) => bounded(query(...args)), release };
      await client.query('BEGIN');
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
    } finally { if (client) { try { client.release(broken); } catch { /* Never expose driver errors. */ } } }
  }

  async function append(client, kind, scope, evidence) {
    await client.query(`INSERT INTO ${registry} (record_id, target_table, tenant_id, kind, hold_id, run_id, evidence_json, event_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [crypto.randomUUID(), target, scope.tenantId, kind, scope.holdId ?? null, scope.runId ?? null, JSON.stringify(evidence), scope.eventId ?? null]);
  }

  async function records(client, scope, kinds) {
    const result = await client.query(`SELECT kind, evidence_json FROM ${registry} WHERE target_table = $1 AND tenant_id = $2 AND ${scope.runId ? 'run_id' : 'hold_id'} = $3 AND kind = ANY($4::text[]) ORDER BY CASE WHEN kind IN ('run_started', 'hold') THEN 0 ELSE 1 END, created_at, record_id`,
      [target, scope.tenantId, scope.runId ?? scope.holdId, kinds]);
    if (!Array.isArray(result?.rows)) throw new Error('Invalid lifecycle evidence result');
    return result.rows.map((row) => ({ kind: row.kind, evidence: snapshotJson(JSON.parse(row.evidence_json), { maxBytes: 1048576, rejectUnsafeKeys: true }) }));
  }

  async function reconcileRun(scope) {
    return locked(async (client) => (await records(client, scope, ['run_succeeded', 'run_failed']))[0]?.evidence ?? null);
  }

  function terminal(report) {
    if (report.status === 'failed') throw failure('AUDIT_LIFECYCLE_FAILED', report);
    return deepFreeze(report);
  }

  async function hold(raw, authorization, release) {
    const scope = input(raw, release ? 'release' : 'hold');
    await authorized(release ? 'release' : 'hold', scope, authorization);
    const kind = release ? 'release' : 'hold';
    const evidence = { ...scope, target, kind };
    try {
      return await locked(async (client) => {
        const prior = await records(client, scope, ['hold', 'release']);
        if (!release && prior.some((record) => record.kind === 'release')) throw new Error('Released hold references cannot reopen');
        const same = prior.find((record) => record.kind === kind);
        if (same) {
          if (JSON.stringify(same.evidence) !== JSON.stringify(evidence)) throw new Error('Lifecycle reference conflict');
          return deepFreeze(same.evidence);
        }
        const original = prior.find((record) => record.kind === 'hold');
        if (release && (!original || original.evidence.eventId !== scope.eventId)) throw new Error('Cannot release an unknown or differently scoped hold');
        if (!release && scope.eventId !== undefined) {
          const selected = await client.query(`SELECT event_json FROM ${auditTable} WHERE tenant_id = $1 AND event_id = $2 FOR KEY SHARE`, [scope.tenantId, scope.eventId]);
          if (selected?.rows?.length !== 1) throw new Error('Unverifiable lifecycle event scope');
          const event = deepFreeze(snapshotJson(JSON.parse(selected.rows[0].event_json), { maxBytes: maxEventBytes, rejectUnsafeKeys: true }));
          if (verify(event) !== true || event.tenantId !== scope.tenantId || event.eventId !== scope.eventId) throw new Error('Unverifiable lifecycle event scope');
        }
        await append(client, kind, scope, evidence);
        return deepFreeze(evidence);
      });
    } catch { throw failure('AUDIT_LIFECYCLE_UNKNOWN'); }
  }

  async function purge(raw, authorization) {
    const scope = input(raw, 'purge');
    await authorized('purge', scope, authorization);
    const start = { ...scope, target, status: 'started' };
    try {
      const existing = await locked(async (client) => {
        const prior = await records(client, scope, ['run_started', 'run_succeeded', 'run_failed']);
        const original = prior.find((record) => record.kind === 'run_started');
        if (original && JSON.stringify(original.evidence) !== JSON.stringify(start)) throw new Error('Lifecycle run identity conflict');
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
        const held = await client.query(`SELECT EXISTS (SELECT 1 FROM ${registry} h WHERE h.target_table = $1 AND h.tenant_id = $2 AND h.kind = 'hold' AND h.event_id IS NULL AND NOT EXISTS (SELECT 1 FROM ${registry} r WHERE r.target_table = h.target_table AND r.tenant_id = h.tenant_id AND r.hold_id = h.hold_id AND r.kind = 'release')) AS held`, [target, scope.tenantId]);
        if (typeof held?.rows?.[0]?.held !== 'boolean') throw new Error('Invalid lifecycle hold result');
        const manifest = [];
        if (held?.rows?.[0]?.held !== true) {
          const selected = await client.query(`SELECT e.event_id, e.event_json FROM ${auditTable} e WHERE e.tenant_id = $1 AND e.legal_hold = FALSE AND e.retention_until <= $2
            AND NOT EXISTS (SELECT 1 FROM ${registry} h WHERE h.target_table = $4 AND h.tenant_id = $1 AND h.kind = 'hold' AND h.event_id = e.event_id
              AND NOT EXISTS (SELECT 1 FROM ${registry} r WHERE r.target_table = h.target_table AND r.tenant_id = h.tenant_id AND r.hold_id = h.hold_id AND r.kind = 'release'))
            ORDER BY e.created_at, e.event_id LIMIT $3 FOR UPDATE OF e`, [scope.tenantId, scope.cutoff, scope.limit, target]);
          if (!Array.isArray(selected?.rows)) throw new Error('Invalid lifecycle candidate result');
          for (const row of selected.rows) {
            const event = deepFreeze(snapshotJson(JSON.parse(row.event_json), { maxBytes: maxEventBytes, rejectUnsafeKeys: true }));
            if (verify(event) !== true || event.eventId !== row.event_id || event.tenantId !== scope.tenantId || event.retention?.legalHold !== false ||
              dateValue(event.retention?.retainUntil).toISOString() > scope.cutoff) throw new Error('Lifecycle envelope validation failed');
            const integrity = event.integrity;
            if (!Number.isSafeInteger(integrity?.sequence) || integrity.sequence < 1 || typeof integrity.streamId !== 'string' || !/^[a-f0-9]{64}$/u.test(integrity.hash) ||
              !(integrity.prevHash === null || /^[a-f0-9]{64}$/u.test(integrity.prevHash))) throw new Error('Lifecycle boundary validation failed');
            manifest.push({ eventId: event.eventId, streamId: integrity.streamId, sequence: integrity.sequence, hash: integrity.hash, prevHash: integrity.prevHash });
          }
          if (manifest.length) {
            const deleted = await client.query(`DELETE FROM ${auditTable} WHERE tenant_id = $1 AND event_id = ANY($2::text[])`, [scope.tenantId, manifest.map((record) => record.eventId)]);
            if (deleted?.rowCount !== manifest.length) throw new Error('Lifecycle deletion count mismatch');
          }
        }
        const report = deepFreeze({ ...scope, target, status: 'succeeded', blockedByHold: held?.rows?.[0]?.held === true,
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

  return Object.freeze({
    placeHold: (raw, authorization) => hold(raw, authorization, false),
    releaseHold: (raw, authorization) => hold(raw, authorization, true),
    purge,
    async getRun(raw, authorization) {
      const scope = input(raw, 'read_run'); await authorized('read_run', scope, authorization);
      try { return deepFreeze(await locked(async (client) => records(client, scope, ['run_started', 'run_succeeded', 'run_failed']))); }
      catch { throw failure('AUDIT_LIFECYCLE_UNKNOWN'); }
    }
  });
}

module.exports = { buildPostgresLifecycleSchema, createPostgresLifecycle };
