'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, createHash } = require('node:crypto');
const { mkdtemp, open, rename, readFile, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { createAuditLogger, createAuditContext, createPolicyRegistry, verifyEvent, verifyChain, createCheckpoint,
  verifyExport, PostgresAuditTransport, buildPostgresSchema, createPostgresLifecycle, buildPostgresLifecycleSchema,
  summarizeConsumerRequestMetrics, CONTROL_CATALOG } = require('../../src');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
const options = { skip: process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && !selected.includes('postgres')), timeout: 90000 };
const occurrence = '2026-12-01T00:00:00.000Z';
const expiry = '2026-12-02T00:00:00.000Z';
const retained = '2027-01-01T00:00:00.000Z';
const sourceReference = 'synthetic-private-reference-never-released';

function identity(tenantId = 'tenant-a', actorType = 'reviewer') {
  return { tenantId, actor: { type: actorType, id: 'opaque-reviewer-1' }, correlationId: 'opaque-request-1' };
}

function policy() {
  const registry = createPolicyRegistry();
  const snapshot = registry.register({ id: 'evidence-minimum', version: '1', rules: [{ id: 'selected', priority: 10,
    match: {}, capture: 'required', fields: [
      { path: 'data.reference', action: 'hash' }, { path: 'metadata.reason', action: 'mask' },
      { path: 'metadata.caseType', action: 'allow' }, { path: 'metadata.caseStatus', action: 'allow' }, { path: 'metadata.evidenceRef', action: 'allow' }
    ] }] });
  registry.activate(snapshot.id, snapshot.version);
  return { registry, snapshot };
}

async function fixture(work) {
  const { Pool } = require('pg');
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432), user: 'postgres',
    password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 4, connectionTimeoutMillis: 5000,
    statement_timeout: 10000, query_timeout: 15000 });
  const schemaName = `evidence_${randomBytes(8).toString('hex')}`;
  const directory = await mkdtemp(path.join(tmpdir(), 'auditweaver-evidence-'));
  const loggers = [];
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(buildPostgresSchema('events', schemaName));
    await pool.query(buildPostgresSchema('restored_events', schemaName));
    await pool.query(buildPostgresLifecycleSchema({ schemaName, registryTable: 'lifecycle' }));
    const storage = new PostgresAuditTransport({ client: pool, schemaName, tableName: 'events' });
    const restoredStorage = new PostgresAuditTransport({ client: pool, schemaName, tableName: 'restored_events' });
    const serverVersion = (await pool.query('SHOW server_version')).rows[0].server_version;
    const logger = (configuration) => {
      const instance = createAuditLogger({ transport: storage, now: () => new Date(occurrence), ...configuration });
      loggers.push(instance); return instance;
    };
    await work({ pool, schemaName, directory, storage, restoredStorage, logger, serverVersion });
  } finally {
    for (const logger of loggers) await logger.close();
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); }
    finally { await pool.end(); await rm(directory, { recursive: true, force: true }); }
  }
}

function archiveDestination(directory) {
  const state = { begun: 0, writes: 0, commits: 0, aborted: 0 };
  return { state, destination: { async begin(runId) {
    state.begun++;
    const chunks = [];
    return {
      async write(chunk) { state.writes++; await Promise.resolve(); chunks.push(chunk); },
      async abort() { state.aborted++; },
      async commit(manifest) {
        const content = chunks.join('');
        const staging = path.join(directory, `${runId}.staging`);
        const completed = path.join(directory, `${runId}.json`);
        const file = await open(staging, 'wx', 0o600);
        try { await file.writeFile(JSON.stringify({ content, manifest })); await file.sync(); }
        finally { await file.close(); }
        await rename(staging, completed);
        const stored = JSON.parse(await readFile(completed, 'utf8'));
        state.commits++;
        return { runId, objectVersion: 'local-version-1', sha256: createHash('sha256').update(stored.content).digest('hex') };
      }
    };
  } } };
}

test('PostgreSQL evidence lifecycle: offline archive verification, control states, key rotation and coordinated deletion/restore', options, async (t) => fixture(async (f) => {
  t.diagnostic(`PostgreSQL ${f.serverVersion}; pg ${require('pg/package.json').version}; Node ${process.version}`);
  const signingA = randomBytes(32), signingB = randomBytes(32), privacyA = randomBytes(32), privacyB = randomBytes(32);
  const keys = { 'signing-a': signingA, 'signing-b': signingB };
  const { registry, snapshot } = policy();
  const oldLogger = f.logger({ integrityKey: signingA, keyId: 'signing-a', pseudonymizationKey: privacyA,
    pseudonymScope: 'tenant', privacyKeyId: 'privacy-epoch-a', policyRegistry: registry, jurisdictions: ['gdpr', 'dpdpa'] });
  const context = createAuditContext(); const writer = context.bind(oldLogger);
  const events = [];
  const write = (eventType, retention = { retainUntil: retained }, operation) => writer.log({ eventType, retention,
    data: { reference: sourceReference, unapproved: 'synthetic-private-payload' },
    metadata: { reason: 'synthetic-private-reason', apiKey: { nested: 'synthetic-private-credential' } },
    ...(operation ? { operation } : {}) });
  await context.run(identity(), async () => {
    events.push(await write('profile.updated', { retainUntil: expiry }));
    for (let index = 0; index < 98; index++) events.push(await write('profile.updated'));
    events.push(await write('profile.sensitive_read', undefined, { kind: 'read', phase: 'statement', result: 'success',
      occurredAt: occurrence, sensitivity: 'restricted' }));
    events.push(await write('profile.held', { retainUntil: expiry, legalHold: true }));
  });
  await oldLogger.close();
  const endpoint = oldLogger.getCheckpoint();
  const removedBoundary = createCheckpoint(events[0]);
  assert.equal(endpoint.sequence, 101);
  const authorize = (scope) => scope.tenantId === 'tenant-a' && scope.actor.type === 'reviewer';
  const exported = context.bindExporter(oldLogger, { keys, authorize });
  const report = context.bindControlReporter(oldLogger, { keys, authorize });
  const destination = archiveDestination(f.directory);
  const archive = context.bindArchiver(oldLogger, { keys, authorize, destination: destination.destination });
  const request = { expectedCheckpoint: endpoint, maxEvents: 200, maxBytes: 1048576 };
  let receipt;
  await context.run(identity(), async () => {
    receipt = await archive(request, 'archive-before-expiry');
    assert.equal(receipt.manifest.count, 101);
    assert.equal(destination.state.writes, 2, 'real PostgreSQL export crosses its 100-row page boundary');
    const csv = await exported({ ...request, format: 'csv' });
    assert.equal(verifyExport(csv.content, csv.manifest, { keys, tenantId: 'tenant-a', expectedCheckpoint: endpoint }).valid, true);
    const configured = { 'gdpr.minimisation': snapshot.contentHash, 'india.access_visibility': snapshot.contentHash };
    const configuration = { policies: configured, since: '2026-11-30T00:00:00Z', asOf: '2026-12-08T00:00:00Z' };
    const observed = await report(request, configuration);
    assert.equal(observed.legalReview, CONTROL_CATALOG.legalReview);
    assert.deepEqual(observed.controls.map((control) => [control.id, control.evidence, control.observations]), [
      ['gdpr.minimisation', 'observed', 101], ['india.access_visibility', 'observed', 1]
    ]);
    assert.equal(observed.controls.every((control) => control.enforcementObserved), true);
    const stale = await report(request, { ...configuration, since: expiry });
    assert.equal(stale.controls.every((control) => control.evidence === 'stale' && control.observations === 0), true);
    const missing = await report(request, { ...configuration, policies: { 'gdpr.minimisation': '0'.repeat(64) } });
    assert.equal(missing.controls[0].configured, true); assert.equal(missing.controls[0].enforcementObserved, false);
    assert.equal(missing.controls[0].evidence, 'missing'); assert.equal(missing.controls[1].configured, false);
    assert.equal(Object.hasOwn(observed, 'compliant'), false);
    const before = destination.state.begun;
    await assert.rejects(archive({ ...request, expectedCheckpoint: { ...endpoint, hash: '0'.repeat(64) } }, 'wrong-checkpoint'));
    await assert.rejects(archive({ ...request, maxBytes: 10 }, 'too-small'));
    assert.equal(destination.state.begun, before, 'verification and bounds fail before opening archive staging');
  });
  for (const scoped of [identity('tenant-b'), identity('tenant-a', 'user')]) {
    const before = destination.state.begun;
    await context.run(scoped, async () => {
      await assert.rejects(archive(request, 'denied-archive'));
      await assert.rejects(report(request, { policies: {}, since: occurrence, asOf: retained }));
    });
    assert.equal(destination.state.begun, before);
  }
  const objectPath = path.join(f.directory, 'archive-before-expiry.json');
  const stored = JSON.parse(await readFile(objectPath, 'utf8'));
  // The offline consumer receives bytes, manifest and independent anchors, but no database client or original facts.
  const offline = { keys, tenantId: 'tenant-a', expectedCheckpoint: endpoint };
  assert.deepEqual(verifyExport(stored.content, stored.manifest, offline), { valid: true, checked: 101 });
  assert.equal(createHash('sha256').update(stored.content).digest('hex'), receipt.manifest.sha256);
  assert.equal(verifyExport(stored.content, stored.manifest, { ...offline, tenantId: 'tenant-b' }).valid, false);
  assert.equal(verifyExport(stored.content, stored.manifest, { ...offline, keys: { 'signing-b': signingB } }).valid, false);
  assert.equal(verifyExport(stored.content + ' ', stored.manifest, offline).valid, false);
  for (const raw of [sourceReference, 'synthetic-private-payload', 'synthetic-private-reason', 'synthetic-private-credential']) {
    assert.equal(JSON.stringify(stored).includes(raw), false);
  }
  const later = [];
  for (const [privacy, privacyKeyId] of [[privacyA, 'privacy-epoch-a'], [privacyB, 'privacy-epoch-b']]) {
    const rotated = f.logger({ integrityKey: signingB, keyId: 'signing-b', pseudonymizationKey: privacy,
      pseudonymScope: 'tenant', privacyKeyId, policyRegistry: registry });
    const bound = context.bind(rotated);
    await context.run(identity(), async () => later.push(await bound.log({ eventType: 'profile.updated', data: { reference: sourceReference } })));
    await rotated.close();
  }
  assert.equal(events[0].data.reference, later[0].data.reference, 'a separate stable privacy key preserves purpose pseudonyms across signing rotation');
  assert.notEqual(later[0].data.reference, later[1].data.reference, 'privacy-key rotation changes purpose pseudonyms');
  assert.equal(events[0].privacy.keyId, 'privacy-epoch-a');
  assert.equal(later[1].privacy.keyId, 'privacy-epoch-b');
  assert.equal([...events, ...later].every((event) => verifyEvent(event, keys)), true);
  const approval = Object.freeze({ tenantId: 'tenant-a', archiveRunId: receipt.runId });
  const lifecycle = createPostgresLifecycle({ pool: f.pool, schemaName: f.schemaName, tableName: 'events', registryTable: 'lifecycle',
    authorize: (scope, token) => token === approval && scope.tenantId === token.tenantId, verify: (event) => verifyEvent(event, keys) });
  const hold = { tenantId: 'tenant-a', holdId: 'archive-review', eventId: events[0].eventId, reasonCode: 'archive_review', policyVersion: 'retention-1' };
  await lifecycle.placeHold(hold, approval);
  const maintenance = { tenantId: 'tenant-a', cutoff: expiry, limit: 1, reasonCode: 'verified_archive_expiry', policyVersion: 'retention-1' };
  assert.equal((await lifecycle.purge({ ...maintenance, runId: 'while-reviewing' }, approval)).deletedCount, 0);
  await lifecycle.releaseHold({ ...hold, reasonCode: 'archive_readback_verified' }, approval);
  const deleted = await lifecycle.purge({ ...maintenance, runId: 'after-verified-archive' }, approval);
  assert.deepEqual(deleted.boundaries, [{ eventId: events[0].eventId, streamId: endpoint.streamId, sequence: 1, hash: removedBoundary.hash, prevHash: null }]);
  const historicalSuffix = await f.storage.query({ streamId: endpoint.streamId, limit: 1000 });
  assert.deepEqual(historicalSuffix, events.slice(1), 'coordinated deletion preserves exact signed bytes of retained records');
  assert.equal(verifyChain(historicalSuffix, keys, { expectedCheckpoint: endpoint }).valid, false, 'a removed prefix is not silently accepted');
  assert.equal(verifyChain(historicalSuffix, keys, { previousCheckpoint: removedBoundary, expectedCheckpoint: endpoint }).valid, true);
  await context.run(identity(), async () => { await assert.rejects(exported(request), /integrity|Incomplete/u); });
  const archivedAfterPurge = JSON.parse(await readFile(objectPath, 'utf8'));
  assert.equal(verifyExport(archivedAfterPurge.content, archivedAfterPurge.manifest, offline).valid, true);
  const archivedEvents = JSON.parse(archivedAfterPurge.content);
  for (const event of archivedEvents) await f.restoredStorage.append(event);
  const restored = await f.restoredStorage.query({ streamId: endpoint.streamId, limit: 1000 });
  assert.deepEqual(restored, events);
  assert.equal(verifyChain(restored, keys, { expectedCheckpoint: endpoint }).valid, true);
  const lifecycleEvidence = await lifecycle.getRun({ tenantId: 'tenant-a', runId: 'after-verified-archive' }, approval);
  assert.deepEqual(lifecycleEvidence.map((record) => record.kind), ['run_started', 'run_succeeded']);
  assert.equal(lifecycleEvidence[1].evidence.boundaries[0].hash, removedBoundary.hash);
}));

test('PostgreSQL DSR evidence: tenant/case authorization, status metrics, export scope and expired context', options, async () => fixture(async (f) => {
  const key = randomBytes(32); const { registry, snapshot } = policy();
  const logger = f.logger({ integrityKey: key, keyId: 'dsr-signing', policyRegistry: registry });
  const context = createAuditContext(); const bound = context.bind(logger);
  const write = context.bindDsrWriter(logger, { authorize: (scope, request) => scope.tenantId === 'tenant-a' && scope.actor.type === 'reviewer' && request.caseId === 'case-approved' });
  const record = { caseId: 'case-approved', type: 'access' };
  let endpoint;
  await context.run(identity(), async () => {
    await write({ ...record, phase: 'received' });
    await write({ ...record, phase: 'status', status: 'reviewing', evidenceRef: 'archive-reviewed-1' });
    await write({ ...record, phase: 'responded', decision: 'fulfilled', evidenceRef: 'response-approved-1' });
    for (const bad of [{ ...record, phase: 'received', tenantId: 'tenant-b' }, { ...record, phase: 'received', caseId: 'case-other' },
      { ...record, phase: 'received', body: 'synthetic-private-document' }, { ...record, phase: 'status', status: 'completed' }]) {
      await assert.rejects(write(bad));
    }
    const events = await bound.query({ limit: 100 });
    assert.equal(events.length, 3);
    assert.equal(events.every((event) => event.tenantId === 'tenant-a' && verifyEvent(event, key) && event.policyDecision.policy.contentHash === snapshot.contentHash), true);
    assert.equal(events.find((event) => event.eventType === 'privacy.request.status').metadata.evidenceRef, 'archive-reviewed-1');
    const metrics = summarizeConsumerRequestMetrics(await bound.query({ classification: 'consumer_request', limit: 100 }));
    assert.equal(metrics.access.received, 1); assert.equal(metrics.access.compliedInWholeOrPart, 1);
    assert.equal(metrics.access.meanResponseDays, 0);
    endpoint = logger.getCheckpoint();
    const exported = context.bindExporter(logger, { keys: key, authorize: (scope) => scope.actor.type === 'reviewer' });
    const evidence = await exported({ expectedCheckpoint: endpoint });
    assert.equal(verifyExport(evidence.content, evidence.manifest, { keys: key, tenantId: 'tenant-a', expectedCheckpoint: endpoint }).valid, true);
    assert.equal(evidence.content.includes('synthetic-private-document'), false);
  });
  for (const denied of [identity('tenant-b'), identity('tenant-a', 'user')]) {
    await context.run(denied, async () => {
      await assert.rejects(write({ ...record, phase: 'received' }), /denied/u);
      if (denied.tenantId === 'tenant-b') assert.deepEqual(await bound.query(), []);
    });
  }
  await assert.rejects(write({ ...record, phase: 'received' }), /context/u);
  assert.equal((await f.storage.query({ streamId: endpoint.streamId, limit: 100 })).length, 3);
  await logger.close();
}));
