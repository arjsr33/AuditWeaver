'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const {
  createOutboxEventRegistry, resolveOutboxEventDefinition, createPolicyRegistry, createCoverageRegistry,
  createAuditLogger, MemoryAuditTransport
} = require('auditweaver');
const { inspectAuditCapacity } = require('../src/capacity');
const { definitionFor } = require('../src/delivery/event-registry');

function list(length, item) {
  return Array.from({ length }, (_, i) => item(i));
}

const definition = {
  eventType: 'record.created', version: 'v1', action: 'create', kind: 'create',
  results: ['success'], classification: 'general', severity: 'medium', purposeCode: 'operations',
  jurisdictions: ['gdpr'], retention: { days: 12, policyVersion: 'r1' }
};

test('an expanded registry preserves old selectors and counts versions independently', () => {
  const entries = list(130, i => ({ ...definition, eventType: 'record.created.' + i }));
  const both = entries.concat(entries.map(d => ({ ...d, version: 'v2', retention: { days: 1, policyVersion: 'r2' } })));
  const selector = { eventType: entries[0].eventType, definitionVersion: 'v1' };
  const existing = createOutboxEventRegistry(entries);
  const definitionHash = definitionFor(existing, selector).hash;
  assert.equal(createOutboxEventRegistry(both.slice(0, 256)).size, 256);
  assert.throws(() => createOutboxEventRegistry(both.slice(0, 257)), {
    name: 'TypeError', code: 'AUDIT_REGISTRY_CAPACITY_EXCEEDED', metric: 'definitions', actual: 257, limit: 256, excess: 1
  });
  const options = { maxDefinitions: 260 };
  const registry = createOutboxEventRegistry(both, options);
  options.maxDefinitions = 5;
  const pinned = { ...selector, definitionHash };
  assert.deepEqual(resolveOutboxEventDefinition(registry, pinned), resolveOutboxEventDefinition(existing, pinned));
  assert.throws(() => resolveOutboxEventDefinition(registry, { ...pinned, definitionVersion: 'v2' }), /revision/);
  assert.throws(() => createOutboxEventRegistry([...both, entries[0]], {maxDefinitions: 261}), /duplicate/);
  const result = inspectAuditCapacity(registry);
  assert.equal(result.kind, 'registry');
  assert.deepEqual(result.metrics.definitions, { used: 260, limit: 260, remaining: 0, warning: true });
  assert.equal(result.metrics.eventTypes.used, 130);
  assert.equal(result.metrics.revisions.used, 130);
  assert.equal(result.metrics.bytes.used, Buffer.byteLength(JSON.stringify(both)));
  assert.ok(Object.isFrozen(result.metrics.definitions));
  assert.doesNotMatch(JSON.stringify(result), /record\.created|operations|gdpr/);
});

test('definition count does not bypass byte, node, shape or validation limits', () => {
  const entries = list(1100, i => ({ ...definition, version: 'v' + i }));
  assert.throws(() => createOutboxEventRegistry(entries, { maxDefinitions: 1100 }), {
    code: 'AUDIT_REGISTRY_CAPACITY_EXCEEDED', metric: 'bytes', limit: 262144
  });
  const expanded = createOutboxEventRegistry(entries, { maxDefinitions: 1100, maxRegistryBytes: 524288 });
  assert.equal(expanded.size, 1100);
  assert.ok(inspectAuditCapacity(expanded).metrics.nodes.used > 16000);
  assert.throws(() => createOutboxEventRegistry([{...definition, extra: list(16001, i => i)}]), {
    code: 'AUDIT_REGISTRY_CAPACITY_EXCEEDED', metric: 'nodes', limit: 16000
  });
  let reads = 0;
  const accessors = { get maxDefinitions() { reads++; return 1; } };
  for (const options of [accessors, { maxDefinition: 1 }, { maxDefinitions: 10001 }, { maxRegistryBytes: 16777217 }]) {
    assert.throws(() => createOutboxEventRegistry([definition], options), TypeError);
  }
  assert.throws(() => createOutboxEventRegistry([{ ...definition, get action() { reads++; return 'read'; } }]));
  assert.equal(reads, 0);
});

function policy(rules, version = 'v1') { return { id: 'capture', version, rules }; }
function rule(i) {
  return { id: 'r' + i, priority: 1, capture: 'include', match: { eventType: ['type.' + i] } };
}

test('policy bounds are per immutable compiled snapshot and do not change policy identity or priority', () => {
  const rules = list(130, rule);
  rules.push({ ...rule('a'), match: {}, priority: 2 }, { ...rule('b'), match: {} });
  const defaults = createPolicyRegistry();
  assert.throws(() => defaults.register(policy(rules)), {
    name: 'TypeError', code: 'AUDIT_POLICY_CAPACITY_EXCEEDED', metric: 'rules', limit: 128, actual: 132
  });
  const registry = createPolicyRegistry({ maxRules: 132 });
  registry.register(policy(rules));
  registry.activate('capture', 'v1');
  assert.deepEqual(registry.evaluate({ eventType: 'type.129' }).matchedRuleIds, ['ra', 'r129', 'rb']);
  assert.deepEqual(registry.evaluate({}).matchedRuleIds, ['ra', 'rb']);
  const small = policy([rule(1), rule(2)], 'v2');
  assert.deepEqual(registry.register(small), defaults.register(small));
  assert.equal(registry.register(small), registry.history().policies[1]);
  registry.activate('capture', 'v2');
  assert.deepEqual(registry.evaluate({ eventType: 'type.129' }).matchedRuleIds, []);
  const diagnostic = inspectAuditCapacity(registry);
  assert.equal(diagnostic.metrics.rules.used, 132);
  assert.equal(diagnostic.metrics.snapshots.used, 2);
  assert.equal(diagnostic.metrics.activations.used, 2);
  assert.doesNotMatch(JSON.stringify(diagnostic), /type\.129|capture/);
  assert.throws(() => registry.register(policy([
    { ...rule(1), capture: 'required' }, { ...rule(1), id: 'deny', priority: -1, capture: 'exclude' }
  ], 'v3')), /mandatory/);
  assert.deepEqual(inspectAuditCapacity(registry), diagnostic);
});

test('policy projection, byte and match limits are independent and remain bounded', () => {
  for (const options of [{ maxRules: 1025 }, { maxPolicyBytes: 524289 }, { maxMatchValues: 129 },
    { maxProjections: 1025 }, { maxSnapshots: 2048 }]) assert.throws(() => createPolicyRegistry(options));
  const labels = list(33, i => 'event.' + i);
  const broad = policy([{ ...rule(0), match: { eventType: labels } }]);
  assert.throws(() => createPolicyRegistry().register(broad), { metric: 'matchValues', actual: 33, limit: 32 });
  assert.throws(() => createPolicyRegistry({ maxMatchValues: 33, maxPolicyBytes: 12 }).register(broad), {
    metric: 'bytes', limit: 12
  });
  const projections = policy(list(5, i => ({ ...rule(i),
    fields: list(52, j => ({ path: 'metadata.item' + j, action: 'omit' })) })), 'v2');
  assert.throws(() => createPolicyRegistry().register(projections), { metric: 'projections', actual: 260, limit: 256 });
  const registry = createPolicyRegistry({ maxMatchValues: 33, maxProjections: 260 });
  registry.register(projections);
  registry.register(broad);
  assert.equal(inspectAuditCapacity(registry).metrics.matchValues.used, 33);
  assert.equal(inspectAuditCapacity(registry).metrics.projections.used, 260);
});

test('retention scale keeps wildcard category precedence, conservative conflicts and legal holds', async () => {
  const now = () => new Date('2026-12-09T00:00:00Z');
  const rules = list(129, i => ({ id: 'rule' + i, priority: 1, eventType: 'read.' + i, key: 'long' }));
  rules.push({ id: 'category', priority: 2, dataCategory: 'account', key: 'short' });
  const options = {
    integrityKey: randomBytes(32), transport: new MemoryAuditTransport(), now,
    retentionPolicies: { short: { days: 1 }, long: { days: 10 } },
    retentionSchedule: { version: 'v2', defaultKey: 'short', rules }
  };
  assert.throws(() => createAuditLogger(options), {
    code: 'AUDIT_RETENTION_CAPACITY_EXCEEDED', metric: 'retentionRules', actual: 130, limit: 128
  });
  for (const retentionLimits of [{ maxRules: 10001 }, { maxScheduleBytes: 4194305 }, { maxRule: 999 }]) {
    assert.throws(() => createAuditLogger({ ...options, retentionLimits }));
  }
  const retentionLimits = { maxRules: 130, maxScheduleBytes: 65536 };
  assert.throws(() => createAuditLogger({ ...options, retentionLimits, retentionSchedule: undefined }), /requires/);
  const logger = createAuditLogger({ ...options, retentionLimits });
  const metrics = inspectAuditCapacity(logger).metrics;
  assert.equal(metrics.retentionRules.used, 130);
  assert.equal(metrics.retentionBytes.used, Buffer.byteLength(JSON.stringify(options.retentionSchedule)));
  rules.at(-1).priority = 1;
  assert.throws(() => createAuditLogger({ ...options, retentionLimits }), /conflict/iu);
  rules.at(-1).id = 'zz';
  assert.throws(() => createAuditLogger({ ...options, retentionLimits }), /conflict/iu);
  assert.equal((await logger.log({ eventType: 'read.128' })).retention.retainUntil, '2026-12-19T00:00:00.000Z');
  const event = await logger.log({ eventType: 'read.128', retention: { legalHold: true },
    operation: { kind: 'read', phase: 'statement', result: 'success', occurredAt: now(), sensitivity: 'restricted', dataCategories: ['account'] } });
  assert.equal(event.retention.retainUntil, '2026-12-10T00:00:00.000Z');
  assert.equal(event.retention.legalHold, true);
  await logger.close();
});

test('coverage keeps counters and aggregate capacities stable across invalid and duplicate registrations', async () => {
  const operations = list(33, i => 'action.' + i);
  const routes = list(129, i => ({ method: 'GET', template: '/customer/' + i }));
  const emit = async () => {};
  const registration = { sourceId: 'backend', resourceType: 'order', operations };
  const framework = { sourceId: 'api', routes };
  const defaults = createCoverageRegistry();
  assert.throws(() => defaults.register(registration, emit), { metric: 'operationsPerRegistration', limit: 32 });
  assert.throws(() => defaults.registerRoutes(framework, emit), { metric: 'routesPerSource', limit: 128 });
  for (const options of [{ maxRegistrations: 4097 }, { maxOperations: 129 }, { maxRouteSources: 1025 },
    { maxRoutesPerSource: 4097 }, { maxRoutes: 512 }]) assert.throws(() => createCoverageRegistry(options));
  const expanded = createCoverageRegistry({ maxRegistrations: 4096, maxRouteSources: 1024, maxOperations: 33, maxRoutesPerSource: 129 });
  assert.throws(() => expanded.register({ ...registration, operations: ['duplicate', 'duplicate'] }, emit));
  assert.throws(() => expanded.registerRoutes({ ...framework, routes: [routes[0], routes[0]] }, emit));
  const observe = expanded.register(registration, emit);
  const request = expanded.registerRoutes(framework, emit);
  const result = inspectAuditCapacity(expanded);
  assert.equal(result.metrics.operations.used, 33);
  assert.equal(result.metrics.routes.used, 129);
  assert.equal(result.metrics.operations.limit, 65536);
  assert.equal(result.metrics.routes.limit, 65536);
  assert.doesNotMatch(JSON.stringify(result), /customer|backend|order/);
  assert.throws(() => expanded.register(registration, emit));
  assert.throws(() => expanded.registerRoutes(framework, emit));
  await observe({ operation: { kind: 'action.32', sourceId: 'backend' }, resource: { type: 'order' } });
  await request({}, { request: { method: 'GET', route: '/customer/128' } });
  const report = expanded.report();
  assert.equal(report.frameworks[0].routes[128].acknowledged, 1);
  assert.equal(report.sources[0].operations[32].acknowledged, 1);
  assert.deepEqual(inspectAuditCapacity(expanded), result);
});
