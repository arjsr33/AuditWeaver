'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const {
  createOutboxEventRegistry,
  prepareOutboxIntent,
  buildPostgresSchema,
  buildPostgresOutboxSchema,
  buildPostgresOutboxWorkerSchema,
  buildPostgresOutboxMigration,
  buildPostgresLifecycleSchema,
  buildPostgresLifecycleMigration,
  createPostgresOutboxWorker,
  createPostgresLifecycle,
  createPostgresPolicyHistory,
  createPostgresOutboxPolicyResolver,
  createPostgresTransactionSigner,
  createPolicyRegistry,
  verifyPostgresSnapshot
} = require('../src');

test('remediation AW-F01/F08/F14/F15: DDL builders include active queue, immutability trigger, TOAST tuning and partial indexes', () => {
  const auditSql = buildPostgresSchema('audit_events', 'audit');
  assert.match(auditSql, /WHERE actor_id IS NOT NULL/u);
  assert.match(auditSql, /WHERE subject_id IS NOT NULL/u);
  assert.match(auditSql, /WHERE tenant_id IS NOT NULL/u);
  assert.match(auditSql, /\(legal_hold, retention_until, tenant_id, created_at\) WHERE legal_hold = FALSE/u);

  const outboxSql = buildPostgresOutboxSchema('audit_outbox', 'audit');
  assert.match(outboxSql, /CREATE TABLE IF NOT EXISTS "audit"\."audit_outbox_queue"/u);
  assert.match(outboxSql, /AFTER INSERT ON "audit"\."audit_outbox"/u);
  assert.match(outboxSql, /BEFORE UPDATE ON "audit"\."audit_outbox"/u);
  assert.match(outboxSql, /ON CONFLICT DO NOTHING/u);

  const workerSql = buildPostgresOutboxWorkerSchema({ schemaName: 'audit' });
  assert.match(workerSql, /toast_tuple_target = 128/u);
  assert.match(workerSql, /WHERE status IN \('pending', 'quarantined'\)/u);
  assert.match(workerSql, /"outbox_progress_event_id" ON "audit"\."outbox_progress" \(event_id\) WHERE event_id IS NOT NULL/u);
  assert.match(workerSql, /"outbox_progress_succeeded_delivered" ON "audit"\."outbox_progress" \(delivered_at, delivery_id\) WHERE status = 'succeeded' AND delivered_at IS NOT NULL/u);

  const migrationSql = buildPostgresOutboxMigration({ schemaName: 'audit', fromVersion: 1 });
  assert.match(migrationSql, /toast_tuple_target = 128/u);
  assert.match(migrationSql, /audit_outbox_queue/u);
  assert.match(migrationSql, /audit_outbox_immutable/u);
  assert.match(migrationSql, /outbox_progress_event_id/u);
  assert.match(migrationSql, /outbox_progress_succeeded_delivered/u);

  const lifecycleSql = buildPostgresLifecycleSchema({ schemaName: 'audit' });
  assert.match(lifecycleSql, /scope_kind VARCHAR\(20\)/u);
  assert.match(lifecycleSql, /COALESCE\(tenant_id, ''\)/u);
  const lifecycleMig = buildPostgresLifecycleMigration({ schemaName: 'audit', fromVersion: 1 });
  assert.match(lifecycleMig, /__single_tenant__/u);
  assert.match(lifecycleMig, /ADD COLUMN IF NOT EXISTS scope_kind/u);
  assert.throws(() => buildPostgresLifecycleMigration({ fromVersion: 2 }), TypeError);
});

test('remediation AW-F08/F09: worker groupSize and snapshot statementTimeoutMs enforce strict bounds', async () => {
  const pool = { async connect() { assert.fail('Should not connect'); } };
  const base = {
    pool,
    streamId: randomUUID(),
    integrityKey: randomBytes(32),
    keyId: 'k1',
    serviceName: 'svc',
    retentionDays: 30,
    retentionPolicyVersion: 'r1'
  };
  const worker = createPostgresOutboxWorker({ ...base, groupSize: 16 });
  assert.equal(typeof worker.backlog, 'function');
  await worker.close();
  for (const bad of [0, 65, -1, 1.5, '16', Infinity]) {
    assert.throws(() => createPostgresOutboxWorker({ ...base, groupSize: bad }), TypeError);
  }
  for (const bad of [0, -1, 86400001, 1.5, '1000']) {
    await assert.rejects(
      verifyPostgresSnapshot({ pool, keys: randomBytes(32), statementTimeoutMs: bad }),
      TypeError
    );
  }
});

test('remediation AW-F06/F10: policy history uses advisory lock and resolver skips redundant full loads', async () => {
  const calls = [];
  const stored = [];
  const pool = {
    async connect() {
      return {
        async query(sql, values = []) {
          calls.push({ sql, values });
          if (sql === 'BEGIN' || sql === 'BEGIN ISOLATION LEVEL READ COMMITTED' || sql === 'COMMIT' || sql === 'ROLLBACK') return { command: sql.split(' ')[0] };
          if (sql.includes('pg_advisory_xact_lock')) return { rows: [{ pg_advisory_xact_lock: '' }] };
          if (sql.includes('COALESCE(MAX(revision), 0)')) return { rows: [{ latest: stored.length }] };
          if (sql.startsWith('SELECT revision,')) return { rows: [...stored] };
          if (sql.startsWith('INSERT INTO')) {
            stored.push({
              revision: values[0],
              revision_id: values[1],
              actor_ref: values[2],
              reason_code: values[3],
              content_hash: values[4],
              policy_json: values[5]
            });
            return { rowCount: 1 };
          }
          assert.fail(`Unexpected SQL: ${sql}`);
        },
        release() {}
      };
    }
  };
  const credentials = { token: 'ok' };
  const history = createPostgresPolicyHistory({
    pool,
    authorize: (_action, c) => (c === credentials ? 'admin' : false)
  });
  await history.activate({
    revisionId: randomUUID(),
    expectedRevision: 0,
    reasonCode: 'init',
    policy: { id: 'p', version: '1', rules: [{ id: 'r1', priority: 1, match: {}, capture: 'required' }] }
  }, credentials);
  assert.equal(calls.some((c) => c.sql.includes('LOCK TABLE')), false, 'must not use LOCK TABLE');
  assert.equal(calls.some((c) => c.sql.includes('pg_advisory_xact_lock')), true);
  assert.equal(await history.latestRevision(credentials), 1);

  let loads = 0;
  let probes = 0;
  const registry = createPolicyRegistry();
  const reg1 = registry.register({ id: 'p', version: '1', rules: [{ id: 'r1', priority: 1, match: {}, capture: 'required' }] });
  registry.activate('p', '1');
  const revisions = [{ revision: 1, revisionId: randomUUID(), contentHash: reg1.contentHash }];
  const wrappedHistory = {
    async latestRevision(c) {
      probes++;
      if (c !== credentials) throw new Error('denied');
      return revisions.length;
    },
    async load(c) {
      loads++;
      if (c !== credentials) throw new Error('denied');
      return { registry, revisions: [...revisions] };
    }
  };
  const resolver = createPostgresOutboxPolicyResolver({ policyHistory: wrappedHistory, policyCredentials: credentials });
  await resolver.ready();
  await resolver.ready();
  await resolver.ready();
  assert.equal(loads, 1, 'unchanged latestRevision must not reload full policy history');
  assert.equal(probes, 2);

  const reg2 = registry.register({ id: 'p', version: '2', rules: [{ id: 'r2', priority: 1, match: {}, capture: 'required' }] });
  registry.activate('p', '2');
  revisions.push({ revision: 2, revisionId: randomUUID(), contentHash: reg2.contentHash });
  await resolver.ready();
  assert.equal(loads, 2, 'changed latestRevision must reload full policy history');
});

test('remediation AW-F11: singleTenant lifecycle rejects tenantId and compactOutbox requires protectOutbox', async () => {
  const pool = { async connect() { assert.fail('Should not connect'); } };
  const plain = createPostgresLifecycle({ pool, authorize: () => true, verify: () => true });
  await assert.rejects(
    plain.compactOutbox({ runId: 'c1', cutoff: '2026-01-01T00:00:00Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1' }, {}),
    TypeError
  );
  const scopes = [];
  const single = createPostgresLifecycle({
    pool,
    singleTenant: true,
    authorize: (scope) => { scopes.push(scope); return false; },
    verify: () => true
  });
  await assert.rejects(
    single.purge({ tenantId: 't1', runId: 'r1', cutoff: '2026-01-01T00:00:00Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {}),
    TypeError
  );
  await assert.rejects(
    single.purge({ runId: 'r1', cutoff: '2026-01-01T00:00:00Z', limit: 10, reasonCode: 'expiry', policyVersion: 'r1' }, {}),
    { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' }
  );
  assert.deepEqual(scopes, [{ action: 'purge', scopeKind: 'single_tenant', tenantId: null }]);

  // R2/R3/R6 option validation
  const withProtect = createPostgresLifecycle({
    pool,
    protectOutbox: {},
    authorize: (scope) => { scopes.push(scope); return false; },
    verify: () => true
  });
  await assert.rejects(
    withProtect.compactOutbox({ runId: 'c2', cutoff: '2026-01-01T00:00:00Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1', includeLegacyUnaged: 'yes' }, {}),
    TypeError
  );
  await assert.rejects(
    withProtect.compactOutbox({ runId: 'c3', cutoff: '2026-01-01T00:00:00Z', limit: 10, reasonCode: 'compact', policyVersion: 'r1', includeLegacyUnaged: true }, {}),
    { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' }
  );
  await assert.rejects(
    withProtect.getCompactionRun({ runId: 'c3' }, {}),
    { code: 'AUDIT_LIFECYCLE_UNAUTHORIZED' }
  );
  assert.deepEqual(scopes.slice(1), [
    { action: 'compact_outbox', scopeKind: 'outbox', tenantId: null, includeLegacyUnaged: true },
    { action: 'read_compaction_run', scopeKind: 'outbox', tenantId: null }
  ]);

  const repairWorker = createPostgresOutboxWorker({
    pool,
    streamId: randomUUID(),
    integrityKey: randomBytes(32),
    keyId: 'k1',
    serviceName: 'svc',
    retentionDays: 30,
    retentionPolicyVersion: 'r1',
    authorizeRecovery: (_a, c) => c === 'ok'
  });
  await assert.rejects(repairWorker.repairQueue('bad'), { code: 'AUDIT_WORKER_FORBIDDEN' });
  await assert.rejects(repairWorker.repairQueue('ok', { limit: 0 }), TypeError);
  await assert.rejects(repairWorker.repairQueue('ok', { dryRun: 'true' }), TypeError);
  await repairWorker.close();
});

test('remediation AW-F12: resourceOptionalOnFailure permits failure/denied without resourceId and signer exposes error codes', async () => {
  assert.throws(() => createOutboxEventRegistry([{
    eventType: 'bad.def',
    version: 'v1',
    action: 'create',
    kind: 'create',
    results: ['success', 'denied'],
    classification: 'general',
    severity: 'low',
    purposeCode: 'ops',
    jurisdictions: [],
    retention: { days: 7, policyVersion: 'r1' },
    resourceOptionalOnFailure: true
  }]), TypeError);

  const registry = createOutboxEventRegistry([{
    eventType: 'record.create',
    version: 'v1',
    action: 'create',
    kind: 'create',
    results: ['success', 'denied', 'failure'],
    classification: 'general',
    severity: 'low',
    purposeCode: 'ops',
    jurisdictions: [],
    resourceType: 'record',
    resourceOptionalOnFailure: true,
    retention: { days: 7, policyVersion: 'r1' }
  }]);
  const baseIntent = {
    deliveryId: randomUUID(),
    occurredAt: '2026-12-09T12:00:00.000Z',
    eventType: 'record.create',
    definitionVersion: 'v1',
    kind: 'create'
  };
  assert.throws(() => prepareOutboxIntent({ ...baseIntent, result: 'success' }, registry), TypeError);
  assert.equal(prepareOutboxIntent({ ...baseIntent, result: 'success', resourceId: randomUUID() }, registry).result, 'success');
  assert.equal(prepareOutboxIntent({ ...baseIntent, result: 'denied' }, registry).resourceId, undefined);
  assert.equal(prepareOutboxIntent({ ...baseIntent, result: 'failure' }, registry).resourceId, undefined);

  const signer = createPostgresTransactionSigner({
    eventRegistry: registry,
    integrityKey: randomBytes(32),
    keyId: 'k1',
    serviceName: 'svc'
  });
  const failingClient = {
    async query(sql) {
      if (sql === 'SAVEPOINT auditweaver_signed') return { command: 'SAVEPOINT' };
      if (sql === 'ROLLBACK TO SAVEPOINT auditweaver_signed') return { command: 'ROLLBACK' };
      if (sql === 'RELEASE SAVEPOINT auditweaver_signed') return { command: 'RELEASE' };
      throw new Error('synthetic-secret-db-error');
    }
  };
  const tx = {
    transactionId: randomUUID(),
    tenantId: randomUUID(),
    actor: { type: 'user', id: randomUUID() },
    correlationId: randomUUID(),
    intent: { ...baseIntent, result: 'denied' }
  };
  await assert.rejects(signer.append(failingClient, tx), (err) => {
    assert.equal(err.code, 'AUDIT_SIGNER_FAILED');
    assert.equal(err.status, 'failed');
    assert.equal(Object.isFrozen(err), true);
    assert.equal(String(err.message).includes('synthetic-secret'), false);
    return true;
  });

  const unknownClient = {
    async query(sql) {
      if (sql === 'SAVEPOINT auditweaver_signed') return { command: 'SAVEPOINT' };
      throw new Error('synthetic-connection-drop');
    }
  };
  await assert.rejects(signer.append(unknownClient, tx), (err) => {
    assert.equal(err.code, 'AUDIT_SIGNER_TRANSACTION_UNKNOWN');
    assert.equal(err.status, 'unknown');
    return true;
  });
});

test('remediation Round 3 (A1/A4/A5/A6): v2 migration guard, MySQL verifyIdentity docs, full trigger readiness SQL and accurate recovery docs', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = path.resolve(__dirname, '..');

  // A1: lifecycle migration blocks reruns on already-v2 tables and inspects both tenant_id and evidence_json sentinels.
  const lcMig = buildPostgresLifecycleMigration({ schemaName: 'audit', fromVersion: 1 });
  assert.match(lcMig, /already upgraded to version 2/u);
  assert.match(lcMig, /evidence_json::json->>'tenantId'/u);

  // A4: MySQL TLS examples enforce verifyIdentity: true alongside ca and rejectUnauthorized: true.
  for (const doc of ['docs/DATABASE_SETUP.md', 'docs/DATABASES.md']) {
    const text = fs.readFileSync(path.join(root, doc), 'utf8');
    assert.match(text, /rejectUnauthorized:\s*true/u, `${doc} must enforce rejectUnauthorized: true`);
    assert.match(text, /verifyIdentity:\s*true/u, `${doc} must enforce verifyIdentity: true`);
  }

  // A5: readiness catalog query checks full trigger contract (exact tgtype, empty tgattr, null tgqual, non-constraint, non-deferrable).
  const readinessSrc = fs.readFileSync(path.join(root, 'src/delivery/readiness.js'), 'utf8');
  assert.match(readinessSrc, /t\.tgtype=5/u);
  assert.match(readinessSrc, /t\.tgtype=19/u);
  assert.match(readinessSrc, /t\.tgattr=''::int2vector/u);
  assert.match(readinessSrc, /t\.tgqual IS NULL/u);
  assert.match(readinessSrc, /t\.tgconstraint=0 AND NOT t\.tgdeferrable/u);

  // A6: current operational guides document real repairQueue() fields and runOnce(), with zero nonexistent method/field names.
  for (const doc of ['docs/TRANSACTIONAL_OPERATIONS.md', 'docs/OUTBOX_WORKER.md', 'docs/LIFECYCLE.md', 'docs/API_GUIDE.md']) {
    const text = fs.readFileSync(path.join(root, doc), 'utf8');
    assert.equal(/\bmissingEligible\b|\bstaleOrphaned\b|\bworker\.drain\(/u.test(text), false, `${doc} must not cite nonexistent fields or drain()`);
  }
  const opsDoc = fs.readFileSync(path.join(root, 'docs/TRANSACTIONAL_OPERATIONS.md'), 'utf8');
  assert.match(opsDoc, /\{ missing, repaired, stale, pruned, mayHaveMore, dryRun \}/u);
  assert.match(opsDoc, /worker\.runOnce\(\)/u);
  assert.match(opsDoc, /Never rerun the v1 migration on a schema 2 database/u);
});

test('remediation Round 4 (B1/B2/B3): writer-fencing migration SQL, lockTimeoutMs bounds, no snapshot-rewind rollback rule', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = path.resolve(__dirname, '..');

  // B1: lifecycle docs must NOT authorize snapshot rollback based on non-tenant scope counts.
  const lcDoc = fs.readFileSync(path.join(root, 'docs/LIFECYCLE.md'), 'utf8');
  assert.equal(/SELECT count\(\*\) FROM .*WHERE scope_kind <> 'tenant'/u.test(lcDoc), false,
    'docs/LIFECYCLE.md must not authorize snapshot rollback via scope_kind <> tenant count');
  assert.match(lcDoc, /Keep `lifecycle\.purge\(\)` disabled/u);

  // B2: lifecycle migration fences writers with ACCESS EXCLUSIVE before inventory, checks READ COMMITTED, drops scope_kind default, and validates lockTimeoutMs.
  const mig = buildPostgresLifecycleMigration({ schemaName: 'audit', fromVersion: 1 });
  const lockIdx = mig.indexOf('LOCK TABLE "audit"."audit_lifecycle" IN ACCESS EXCLUSIVE MODE;');
  const countIdx = mig.indexOf('SELECT COUNT(*) INTO ambiguous_count');
  assert.ok(lockIdx >= 0 && countIdx > lockIdx, 'LOCK TABLE IN ACCESS EXCLUSIVE MODE must precede collision inventory');
  assert.match(mig, /requires READ COMMITTED/u);
  assert.match(mig, /ALTER COLUMN scope_kind DROP DEFAULT/u);

  const timed = buildPostgresLifecycleMigration({ schemaName: 'audit', fromVersion: 1, lockTimeoutMs: 2500 });
  assert.ok(timed.indexOf("SET LOCAL lock_timeout = '2500ms';") < timed.indexOf('LOCK TABLE'));
  for (const bad of [0, 99, 30001, 1.5, '500']) {
    assert.throws(() => buildPostgresLifecycleMigration({ schemaName: 'audit', fromVersion: 1, lockTimeoutMs: bad }), TypeError);
  }
});

test('remediation Round 5 (C1/C2/B1 continuity): docs state bounded queue-lock contract, distinct stale counts, and full ledger continuity', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = path.resolve(__dirname, '..');

  const opsDoc = fs.readFileSync(path.join(root, 'docs/TRANSACTIONAL_OPERATIONS.md'), 'utf8');
  const workerDoc = fs.readFileSync(path.join(root, 'docs/OUTBOX_WORKER.md'), 'utf8');
  const lcDoc = fs.readFileSync(path.join(root, 'docs/LIFECYCLE.md'), 'utf8');

  // C1: must not unconditionally claim zero blocking waits; must document bounded queue-entry lock handling and rollback/retry distinction.
  assert.equal(/without blocking waits or hidden skips/u.test(opsDoc), false,
    'docs/TRANSACTIONAL_OPERATIONS.md must not overstate nonblocking repair guarantees');
  assert.match(opsDoc, /distinct stale/u);
  assert.match(opsDoc, /savepoint/iu);
  assert.match(workerDoc, /distinct/u);
  assert.match(workerDoc, /savepoint/iu);

  // B1 continuity reinforcement: reinstating active holds alone does not prove full ledger continuity.
  assert.match(lcDoc, /record_id/u);
  assert.match(lcDoc, /missing historical/iu);
});

test('remediation Round 6 (D1): docs specify shared 16-timeout combined repair budget, non-deadline per-lock cap, deferral after exhaustion, and clean dryRun rule', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = path.resolve(__dirname, '..');

  const opsDoc = fs.readFileSync(path.join(root, 'docs/TRANSACTIONAL_OPERATIONS.md'), 'utf8');
  const workerDoc = fs.readFileSync(path.join(root, 'docs/OUTBOX_WORKER.md'), 'utf8');

  assert.match(opsDoc, /shared.*16|16.*shared/iu);
  assert.match(opsDoc, /bulk/iu);
  assert.match(opsDoc, /whole-call/iu);
  assert.match(opsDoc, /missing === 0 && stale === 0 && !mayHaveMore/u);
  assert.match(workerDoc, /shared.*16|16.*shared/iu);
  assert.match(workerDoc, /whole-call/iu);
});

test('remediation Neon Round 2 (N1/N2/N3): docs and assertions helper cover consolidated delivery RTTs, high-RTT groupSize 64 guidance, real TCP interruption, and multi-table restore continuity', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = path.resolve(__dirname, '..');

  const opsDoc = fs.readFileSync(path.join(root, 'docs/TRANSACTIONAL_OPERATIONS.md'), 'utf8');
  const workerDoc = fs.readFileSync(path.join(root, 'docs/OUTBOX_WORKER.md'), 'utf8');
  const lcDoc = fs.readFileSync(path.join(root, 'docs/LIFECYCLE.md'), 'utf8');
  const assertionsSrc = fs.readFileSync(path.join(root, 'examples/postgres-assertions.cjs'), 'utf8');

  assert.match(opsDoc, /groupSize.*64|64.*groupSize/iu);
  assert.match(opsDoc, /same region|colocat/iu);
  assert.match(opsDoc, /capturePostgresContinuityReference/u);
  assert.match(workerDoc, /writable CTE|single statement|consolidated/iu);
  assert.match(lcDoc, /audit_policy_history/u);
  assert.match(lcDoc, /capturePostgresContinuityReference/u);
  assert.match(assertionsSrc, /capturePostgresContinuityReference/u);
  assert.match(assertionsSrc, /comparePostgresContinuityReferences/u);
});
