'use strict';
const { optionsFor } = require('../options');

const { createPolicyRegistry } = require('../policy');
const { assertSafeIdentifier, guardPostgresClient } = require('../transports/shared');
const { deepFreeze } = require('../validation');

function table(schema, name) {
  assertSafeIdentifier(schema); assertSafeIdentifier(name);
  return '"' + schema + '"."' + name + '"';
}

function buildPostgresPolicySchema(options = {}) {
  const {schemaName='public',tableName='audit_policy_history'} = optionsFor(options,['schemaName', 'tableName'],'Policy schema');
  const name = table(schemaName,tableName);
  return `CREATE TABLE IF NOT EXISTS ${name} (
    revision integer PRIMARY KEY CHECK (revision BETWEEN 1 AND 256),
    revision_id UUID NOT NULL UNIQUE,
    actor_ref VARCHAR(100) NOT NULL,
    reason_code VARCHAR(100) NOT NULL,
    content_hash CHAR(64) NOT NULL,
    policy_json TEXT NOT NULL CHECK (octet_length(policy_json) <= 65536),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
  );
  CREATE OR REPLACE FUNCTION "${schemaName}"."${tableName}_immutable"() RETURNS trigger LANGUAGE plpgsql AS $body$
  BEGIN RAISE EXCEPTION 'Policy history is append-only'; END;
  $body$;
  DROP TRIGGER IF EXISTS "auditweaver_policy_immutable" ON ${name};
  CREATE TRIGGER "auditweaver_policy_immutable" BEFORE UPDATE OR DELETE OR TRUNCATE ON ${name}
    FOR EACH STATEMENT EXECUTE FUNCTION "${schemaName}"."${tableName}_immutable"();`;
}

function ref(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$/u.test(value)) throw new TypeError('Invalid policy administration reference');
  return value;
}
function restore(rows) {
  const registry = createPolicyRegistry();
  for (const [i,row] of rows.entries()) {
    const policy = registry.register(JSON.parse(row.policy_json));
    if (row.revision !== i+1 || policy.contentHash !== row.content_hash) throw new Error('Policy history failed verification');
    registry.activate(policy.id,policy.version);
  }
  return registry;
}

function validatedPolicy({revisionId,expectedRevision,reasonCode,policy}) {
      ref(reasonCode);
      if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || expectedRevision >= 256 ||
        typeof revisionId !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/u.test(revisionId)) throw new TypeError('Invalid policy revision');
      const validated = createPolicyRegistry().register(policy);
      const normalized = JSON.stringify({id:validated.id,version:validated.version,rules:validated.rules});
      return {validated,normalized};
}

function timeoutLimit(value) {
  if (!Number.isSafeInteger(value) || value < 1 || value > 86400000) throw new TypeError('Policy history timeouts require bounded positive integers');
  return value;
}

function createPostgresPolicyHistory(options = {}) {
  const {pool,authorize,schemaName='public',tableName='audit_policy_history',statementTimeoutMs,lockTimeoutMs} = optionsFor(options,['pool', 'authorize', 'schemaName', 'tableName', 'statementTimeoutMs', 'lockTimeoutMs'],'Policy history');
  if (typeof pool?.connect !== 'function' || typeof authorize !== 'function') throw new TypeError('Policy history requires a pool and authorization');
  if (statementTimeoutMs !== undefined) timeoutLimit(statementTimeoutMs);
  if (lockTimeoutMs !== undefined) timeoutLimit(lockTimeoutMs);
  const name = table(schemaName,tableName);
  const select = `SELECT revision, revision_id, actor_ref, reason_code, content_hash, policy_json FROM ${name} ORDER BY revision LIMIT 257`;
  const timeoutExpressions = [];
  const timeoutValues = [];
  for (const [setting, value] of [['statement_timeout', statementTimeoutMs], ['lock_timeout', lockTimeoutMs]]) {
    if (value !== undefined) {
      timeoutValues.push(`${value}ms`);
      timeoutExpressions.push(`set_config('${setting}', $${timeoutValues.length}, TRUE)`);
    }
  }
  const timeoutStatement = timeoutExpressions.length ? `SELECT ${timeoutExpressions.join(', ')}` : null;
  const lockScope = `auditweaver:policy-history:v1:${schemaName}.${tableName}`;
  async function identity(action, credentials) {
    try { return ref(await authorize(action, credentials)); }
    catch { throw new Error('Policy history authorization denied'); }
  }
  async function use(work) {
    let client;
    let failed = false;
    let unguard = () => {};
    try {
      client = await pool.connect();
      unguard = guardPostgresClient(client, () => { failed = true; });
      return await work(client);
    }
    catch { failed = true; throw new Error('Policy history operation failed; reconcile using the revision ID'); }
    finally {
      if (client) {
        try { client.release(failed); } finally { unguard(); }
      }
    }
  }
  return Object.freeze({
    async activate({revisionId,expectedRevision,reasonCode,policy}, credentials) {
      const actor = await identity('activate',credentials);
      const {validated,normalized}=validatedPolicy({revisionId,expectedRevision,reasonCode,policy});
      return use(async client => {
        let begun = false, commitSent = false;
        try {
          await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
          begun = true;
          if (timeoutStatement) await client.query(timeoutStatement, [...timeoutValues]);
          // Transaction advisory lock serializes activations without requiring table-lock privileges.
          await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [lockScope]);
          const {rows} = await client.query(select);
          const restored = restore(rows);
          const prior = rows.find(row=>row.revision_id===revisionId);
          if (prior) {
            if (prior.revision!==expectedRevision+1 || prior.content_hash!==validated.contentHash || prior.actor_ref!==actor || prior.reason_code!==reasonCode) throw new Error('Revision conflict');
          } else {
            if (expectedRevision !== rows.length) throw new Error('Revision conflict');
            restored.register(JSON.parse(normalized));
            restored.activate(validated.id,validated.version);
            await client.query(`INSERT INTO ${name} (revision,revision_id,actor_ref,reason_code,content_hash,policy_json) VALUES ($1,$2,$3,$4,$5,$6)`,
              [rows.length+1,revisionId,actor,reasonCode,validated.contentHash,normalized]);
          }
          commitSent = true;
          await client.query('COMMIT');
          begun = false;
          return deepFreeze({revision:expectedRevision+1,revisionId,contentHash:validated.contentHash});
        } catch (err) {
          if (begun && !commitSent) { try { await client.query('ROLLBACK'); } catch { /* discard on release */ } }
          throw err;
        }
      });
    },
    async latestRevision(credentials) {
      await identity('read',credentials);
      return use(async client => {
        let rows;
        if (timeoutStatement) {
          await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
          try {
            await client.query(timeoutStatement, [...timeoutValues]);
            ({rows} = await client.query(`SELECT COALESCE(MAX(revision), 0) AS latest FROM ${name}`));
            await client.query('COMMIT');
          } catch (err) {
            try { await client.query('ROLLBACK'); } catch { /* discard on release */ }
            throw err;
          }
        } else {
          ({rows} = await client.query(`SELECT COALESCE(MAX(revision), 0) AS latest FROM ${name}`));
        }
        const latest = Number(rows?.[0]?.latest);
        if (!Number.isSafeInteger(latest) || latest < 0 || latest > 256) throw new Error('Invalid revision state');
        return latest;
      });
    },
    async load(credentials) {
      await identity('read',credentials);
      return use(async client => {
        let rows;
        if (timeoutStatement) {
          await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
          try {
            await client.query(timeoutStatement, [...timeoutValues]);
            ({rows} = await client.query(select));
            await client.query('COMMIT');
          } catch (err) {
            try { await client.query('ROLLBACK'); } catch { /* discard on release */ }
            throw err;
          }
        } else {
          ({rows} = await client.query(select));
        }
        const registry = restore(rows);
        const revisions = deepFreeze(rows.map(row=>({revision:row.revision,revisionId:row.revision_id,
          actorRef:row.actor_ref,reasonCode:row.reason_code,contentHash:row.content_hash})));
        return Object.freeze({registry,revisions});
      });
    }
  });
}
module.exports = {restore,ref,validatedPolicy,buildPostgresPolicySchema,createPostgresPolicyHistory};
