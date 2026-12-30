'use strict';

// Host-side PostgreSQL example. This is explicit SQL observation, not automatic ORM capture.
// Run the isolated demonstration only with a disposable database:
// AUDIT_EXAMPLE_DATABASE_URL=... AUDIT_EXAMPLE_ALLOW_TEMP_SCHEMA=1 node examples/transaction-selected-changes.cjs
const { randomUUID, randomBytes } = require('node:crypto');
const { types } = require('node:util');
const process = require('node:process');
const console = require('node:console');
const { prepareSelectedChanges } = require('auditweaver');

function reference(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(value)) throw new TypeError('Source references require opaque UUIDs');
  return value;
}

function identifier(value) {
  if (typeof value !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,39}$/u.test(value)) throw new TypeError('Invalid example source identifier');
  return `"${value}"`;
}

function sourceError(code, businessOutcome, eventId) {
  const error = new Error('Selected source operation requires application handling');
  error.code = code; error.businessOutcome = businessOutcome;
  if (eventId) error.eventId = eventId;
  return Object.freeze(error);
}

function command(result, expected) {
  if (result?.command !== expected) throw new Error('Source transaction acknowledgement is unavailable');
}

/** Application integration, with a trusted context and a policy-configured bound logger. */
async function updateWithSelectedAudit({ pool, context, bound, authorize, schemaName = 'public', tableName = 'accounts' }, input) {
  if (!pool || typeof pool.connect !== 'function' || !context || typeof context.current !== 'function' ||
    !bound || typeof bound.log !== 'function' || typeof authorize !== 'function') throw new TypeError('Source example requires explicit trusted host integrations');
  const table = `${identifier(schemaName)}.${identifier(tableName)}`;
  if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input) || ![Object.prototype, null].includes(Object.getPrototypeOf(input))) throw new TypeError('Source input must be a plain object');
  for (const key of Reflect.ownKeys(input)) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (!['transactionId', 'resourceId', 'label', 'status'].includes(key) || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Unsupported source input field');
  }
  const transactionId = reference(input.transactionId); const resourceId = reference(input.resourceId);
  if (typeof input.label !== 'string' || !input.label || input.label.length > 512 || !['active', 'inactive'].includes(input.status)) throw new TypeError('Invalid bounded source update');
  const authority = context.current();
  let admitted = false;
  try { admitted = await authorize(authority, Object.freeze({ resourceId, operation: 'update' })) === true; } catch { /* Do not expose authorization-system errors. */ }
  context.current();
  if (!admitted) throw sourceError('AUDIT_SOURCE_DENIED', 'not_started');
  const occurredAt = new Date().toISOString();
  let client;
  try { client = await pool.connect(); } catch { throw sourceError('AUDIT_SOURCE_UNAVAILABLE', 'not_started'); }
  let begun = false, commitSent = false, destroy = false, releaseFailed = false;
  let businessOutcome; let prepared;
  try {
    command(await client.query('BEGIN'), 'BEGIN'); begun = true;
    // Fetch only approved fields. Never SELECT * or include credentials in the snapshots.
    const beforeResult = await client.query(`SELECT id, tenant_id, display_label, status, row_version FROM ${table} WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, [authority.tenantId, resourceId]);
    if (beforeResult?.rowCount !== 1 || beforeResult.rows?.length !== 1) throw new Error('Source preimage is unavailable');
    const before = beforeResult.rows[0];
    if (before.id !== resourceId || before.tenant_id !== authority.tenantId || !Number.isSafeInteger(before.row_version) || before.row_version < 1) throw new Error('Source preimage identity is unavailable');
    const afterResult = await client.query(`UPDATE ${table} SET display_label = $1, status = $2, row_version = row_version + 1 WHERE tenant_id = $3 AND id = $4 AND row_version = $5 RETURNING id, tenant_id, display_label, status, row_version`,
      [input.label, input.status, authority.tenantId, resourceId, before.row_version]);
    if (afterResult?.rowCount !== 1 || afterResult.rows?.length !== 1) throw new Error('Source update result is unavailable');
    const after = afterResult.rows[0];
    if (after.id !== resourceId || after.tenant_id !== authority.tenantId || after.row_version !== before.row_version + 1) throw new Error('Source update identity is unavailable');
    prepared = prepareSelectedChanges({ kind: 'update', before, after, fields: [
      { path: 'display_label', key: 'label', capture: 'value' }, { path: 'status', key: 'status', capture: 'value' }
    ] }, { allowValueCapture: true });
    // Validate selected evidence before committing. Failure here rolls back the UPDATE.
    commitSent = true; command(await client.query('COMMIT'), 'COMMIT'); begun = false; businessOutcome = 'committed';
  } catch {
    if (commitSent) { businessOutcome = 'unknown'; destroy = true; }
    else if (begun) {
      try { command(await client.query('ROLLBACK'), 'ROLLBACK'); begun = false; businessOutcome = 'rolled_back'; }
      catch { businessOutcome = 'unknown'; destroy = true; }
    } else { businessOutcome = 'unknown'; destroy = true; }
  } finally {
    try { client.release(destroy); } catch { releaseFailed = true; }
  }
  const committed = businessOutcome === 'committed';
  const phase = committed ? 'commit' : businessOutcome === 'rolled_back' ? 'rollback' : 'unknown';
  const result = committed ? 'success' : businessOutcome === 'rolled_back' ? 'failure' : 'unknown';
  let event;
  try {
    event = await bound.log({ eventType: `account.selected.${committed ? 'updated' : businessOutcome}`,
      action: 'account_update', resource: { type: 'account', id: resourceId }, outcome: { result },
      operation: { kind: 'update', phase, result, transactionId, id: transactionId, sourceId: `${schemaName}.${tableName}`, occurredAt,
        ...(committed ? { changes: prepared.changes } : {}) },
      ...(committed ? { data: prepared.data } : {}),
      metadata: { sourceOutcome: businessOutcome }
    });
  } catch { throw sourceError('AUDIT_SOURCE_AUDIT_FAILED', businessOutcome); }
  if (releaseFailed) throw sourceError('AUDIT_SOURCE_RELEASE_FAILED', businessOutcome, event.eventId);
  if (!committed) throw sourceError(businessOutcome === 'unknown' ?
    commitSent ? 'AUDIT_SOURCE_COMMIT_UNKNOWN' : 'AUDIT_SOURCE_TRANSACTION_UNKNOWN' : 'AUDIT_SOURCE_ROLLED_BACK', businessOutcome, event.eventId);
  return Object.freeze({ businessOutcome, eventId: event.eventId, transactionId, changedFields: prepared.changes.fields });
}

async function demonstration() {
  if (!process.env.AUDIT_EXAMPLE_DATABASE_URL || process.env.AUDIT_EXAMPLE_ALLOW_TEMP_SCHEMA !== '1') throw sourceError('AUDIT_EXAMPLE_REQUIRES_DISPOSABLE_DATABASE', 'not_started');
  const { Pool } = require('pg');
  const { createAuditLogger, createAuditContext, createPolicyRegistry, PostgresAuditTransport, buildPostgresSchema, verifyEvent } = require('auditweaver');
  const pool = new Pool({ connectionString: process.env.AUDIT_EXAMPLE_DATABASE_URL, max: 4, connectionTimeoutMillis: 5000,
    statement_timeout: 10000, query_timeout: 15000 });
  const schemaName = `selected_demo_${randomBytes(8).toString('hex')}`;
  const key = randomBytes(32);
  let logger, failure;
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(`CREATE TABLE "${schemaName}".accounts (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, display_label TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','inactive')), row_version INTEGER NOT NULL DEFAULT 1, api_key TEXT NOT NULL)`);
    await pool.query(buildPostgresSchema('audit_events', schemaName));
    const tenantId = randomUUID(), resourceId = randomUUID();
    await pool.query(`INSERT INTO "${schemaName}".accounts (id,tenant_id,display_label,status,api_key) VALUES ($1,$2,$3,$4,$5)`, [resourceId, tenantId, 'initial demonstration label', 'active', 'synthetic-credential-never-selected']);
    const policies = createPolicyRegistry();
    policies.register({ id: 'selected-source', version: '1', rules: [{ id: 'account-updates', priority: 10, match: {}, capture: 'required', fields: [
      { path: 'data.selectedChanges.label.prior', action: 'hash' }, { path: 'data.selectedChanges.label.next', action: 'hash' },
      { path: 'data.selectedChanges.status.prior', action: 'allow' }, { path: 'data.selectedChanges.status.next', action: 'allow' },
      { path: 'metadata.sourceOutcome', action: 'allow' }
    ] }] }); policies.activate('selected-source', '1');
    const storage = new PostgresAuditTransport({ client: pool, schemaName });
    logger = createAuditLogger({ transport: storage, integrityKey: key, policyRegistry: policies, pseudonymScope: 'tenant', privacyKeyId: 'demo-privacy-1' });
    const context = createAuditContext(), bound = context.bind(logger);
    const result = await context.run({ tenantId, actor: { type: 'user', id: randomUUID() }, correlationId: randomUUID() }, () =>
      updateWithSelectedAudit({ pool, schemaName, context, bound, authorize: () => true }, { transactionId: randomUUID(), resourceId, label: 'updated demonstration label', status: 'inactive' }));
    const events = await storage.query();
    console.log(JSON.stringify({ businessOutcome: result.businessOutcome, changedFields: result.changedFields, auditEvents: events.length,
      signaturesValid: events.every((event) => verifyEvent(event, key)) }));
  } catch (error) {
    failure = { error };
  }
  // Attempt every cleanup in order. Keep the first rejection, even null or undefined.
  for (const cleanup of [
    () => logger?.close(),
    () => pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`),
    () => pool.end()
  ]) {
    try { await cleanup(); } catch (error) { failure ??= { error }; }
  }
  if (failure) throw failure.error;
}

module.exports = { updateWithSelectedAudit };
if (require.main === module) demonstration().catch((error) => {
  console.error(JSON.stringify({ code: typeof error?.code === 'string' && error.code.startsWith('AUDIT_') ? error.code : 'AUDIT_EXAMPLE_FAILED',
    businessOutcome: error?.businessOutcome ?? 'unknown' })); process.exitCode = 1;
});
