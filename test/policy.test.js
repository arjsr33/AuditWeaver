'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createPolicyRegistry, PolicySuppressionError, applyPolicy } = require('../src/policy');
const { createAuditLogger, MemoryAuditTransport, verifyEvent } = require('../src');

const key = Buffer.alloc(32, 19);
function rule(overrides = {}) { return { id: 'capture', priority: 0, match: {}, capture: 'include', fields: [], ...overrides }; }
function policy(rules = [rule()], overrides = {}) { return { id: 'accounts', version: '1', rules, ...overrides }; }
function registry(config = policy()) {
  const result = createPolicyRegistry(); result.register(config); result.activate(config.id, config.version); return result;
}
function event(overrides = {}) {
  return { eventType: 'account.updated', action: 'update', tenantId: 'tenant-a', resource: { type: 'account' },
    actor: { type: 'user', role: 'admin' }, operation: { sensitivity: 'confidential' }, compliance: { jurisdictions: ['gdpr', 'dpdpa'] },
    metadata: { approved: 'visible', unapproved: 'synthetic-secret' }, data: { subject: 'opaque-user-1' }, ...overrides };
}

test('registry snapshots have immutable content identities and append-only local activation history', () => {
  const raw = policy();
  const policies = createPolicyRegistry();
  const first = policies.register(raw);
  raw.rules[0].capture = 'exclude';
  assert.equal(first.rules[0].capture, 'include');
  assert.match(first.contentHash, /^[a-f0-9]{64}$/u);
  assert.equal(Object.isFrozen(first.rules[0].match), true);
  assert.equal(policies.register(policy()), first);
  assert.throws(() => policies.register(policy([rule({ capture: 'exclude' })])), /different content/);
  const history = policies.history();
  policies.activate('accounts', '1');
  assert.equal(history.activations.length, 0);
  assert.equal(policies.history().activations[0].policy.contentHash, first.contentHash);
  assert.throws(() => policies.activate('accounts', 'unregistered'), TypeError);
  policies.register(policy([], { version: '2' }));
  policies.activate('accounts', '2');
  assert.deepEqual(policies.history().activations.map((item) => item.sequence), [1, 2]);
});

test('rule order is canonical and matching combines explicit event/resource/actor/tenant/sensitivity/jurisdiction labels', () => {
  const capture = rule({ id: 'selected', priority: 10, match: { eventType: ['account.updated'], action: ['update'], resourceType: ['account'],
    actorType: ['user'], actorRole: ['admin'], tenantId: ['tenant-a'], sensitivity: ['confidential'], jurisdiction: ['gdpr'] },
  fields: [{ path: 'metadata.approved', action: 'allow' }] });
  const fallback = rule({ id: 'fallback', priority: -1 });
  const a = registry(policy([fallback, capture]));
  const b = registry(policy([capture, fallback]));
  assert.deepEqual(a.evaluate(event()), b.evaluate(event()));
  assert.deepEqual(a.evaluate(event()).matchedRuleIds, ['selected', 'fallback']);
  assert.deepEqual(a.evaluate(event({ tenantId: 'tenant-b' })).matchedRuleIds, ['fallback']);
  assert.equal(a.evaluate(event()).policy.contentHash, b.evaluate(event()).policy.contentHash);
});

test('mandatory capture cannot potentially overlap exclusions, including multiple simultaneous jurisdictions', () => {
  for (const [left, right] of [[{}, {}], [{ tenantId: ['a'] }, {}], [{ jurisdiction: ['gdpr'] }, { jurisdiction: ['dpdpa'] }]]) {
    assert.throws(() => createPolicyRegistry().register(policy([
      rule({ id: 'required', capture: 'required', match: left, priority: -100 }),
      rule({ id: 'excluded', capture: 'exclude', match: right, priority: 100 })
    ])), /mandatory capture/);
  }
  const allowed = registry(policy([
    rule({ id: 'required', capture: 'required', match: { tenantId: ['a'] } }),
    rule({ id: 'excluded', capture: 'exclude', match: { tenantId: ['b'] } })
  ]));
  assert.equal(allowed.evaluate(event({ tenantId: 'a' })).capture, 'required');
  assert.equal(allowed.evaluate(event({ tenantId: 'b' })).capture, 'exclude');
});

test('priority is explicit and equal-priority capture/transform conflicts reject instead of silently overriding', () => {
  const policies = createPolicyRegistry();
  assert.throws(() => policies.register(policy([rule(), rule({ id: 'exclude', capture: 'exclude' })])), /conflict/);
  assert.throws(() => policies.register(policy([
    rule({ id: 'one', fields: [{ path: 'metadata.approved', action: 'allow' }] }),
    rule({ id: 'two', fields: [{ path: 'metadata.approved', action: 'mask' }] })
  ])), /conflict/);
  assert.throws(() => policies.register(policy([rule({ fields: [
    { path: 'metadata.customer', action: 'allow' }, { path: 'metadata.customer.reference', action: 'hash' }
  ] })])), /ancestor/);
  const selected = registry(policy([
    rule({ id: 'one', priority: 1, fields: [{ path: 'metadata.approved', action: 'allow' }] }),
    rule({ id: 'two', priority: 2, fields: [{ path: 'metadata.approved', action: 'mask' }] })
  ]));
  assert.equal(applyPolicy(selected, event(), key).metadata.approved, '[MASKED]');
});

test('configured projection denies metadata/data by default and supports explicit allow omit mask hash without sensitive explanations', () => {
  const raw = event();
  const minimal = applyPolicy(registry(policy([])), raw, key);
  assert.equal(minimal.metadata, null); assert.equal(minimal.data, null);
  const projected = applyPolicy(registry(policy([rule({ fields: [
    { path: 'metadata.approved', action: 'allow' }, { path: 'metadata.unapproved', action: 'omit' },
    { path: 'data.subject', action: 'hash' }, { path: 'data.private', action: 'mask' }
  ] })])), event({ data: { subject: 'opaque-user-1', private: 'synthetic-private-value' } }), key);
  assert.deepEqual(projected.metadata, { approved: 'visible' });
  assert.equal(projected.data.private, '[MASKED]');
  assert.match(projected.data.subject, /^hmac:[a-f0-9]{64}$/u);
  assert.equal(JSON.stringify(projected).includes('synthetic-private-value'), false);
  assert.equal(JSON.stringify(projected.policyDecision).includes('opaque-user-1'), false);
  assert.equal(JSON.stringify(projected.policyDecision).includes('visible'), false);
  assert.equal(Object.isFrozen(projected.policyDecision.fields), true);
  assert.equal(raw.metadata.unapproved, 'synthetic-secret');
});

test('hashes isolate tenant purpose policy and path while key rotation deliberately changes pseudonyms', () => {
  const policies = registry(policy([rule({ fields: [{ path: 'data.subject', action: 'hash' }, { path: 'metadata.approved', action: 'hash' }] })]));
  const source = event({ metadata: { approved: 'same-value' }, data: { subject: 'same-value' } });
  const first = applyPolicy(policies, source, key);
  assert.equal(first.data.subject, applyPolicy(policies, source, key).data.subject);
  assert.notEqual(first.data.subject, first.metadata.approved);
  assert.notEqual(first.data.subject, applyPolicy(policies, { ...source, tenantId: 'tenant-b' }, key).data.subject);
  assert.notEqual(first.data.subject, applyPolicy(policies, source, Buffer.alloc(32, 20)).data.subject);
  const alternate = registry(policy([rule({ fields: [{ path: 'data.subject', action: 'hash' }] })], { id: 'other-purpose' }));
  assert.notEqual(first.data.subject, applyPolicy(alternate, source, key).data.subject);
});

test('protected containers cannot be copied or hashed through an ancestor; only selected scalar leaves pass', () => {
  const input = event({ metadata: { profile: {
    access_token: { nested: 'synthetic-secret' }, 'client-secret': ['synthetic-secret'], Password: 'synthetic-secret',
    before: { displayName: 'synthetic-before' }, afterValue: ['synthetic-after'],
    approved: 'visible', nested: [{ apiKey: 'synthetic-secret', allowed: 'visible' }]
  } } });
  for (const action of ['allow', 'hash', 'mask']) {
    const policies = registry(policy([rule({ fields: [{ path: 'metadata.profile', action }] })]));
    assert.throws(() => applyPolicy(policies, input, key), /scalar leaf/);
  }
  const selected = registry(policy([rule({ fields: [{ path: 'metadata.profile.approved', action: 'allow' }] })]));
  const projected = applyPolicy(selected, input, key);
  assert.deepEqual(projected.metadata.profile, { approved: 'visible' });
  for (const path of ['metadata.password', 'data.access_token', 'metadata.profile.before']) {
    assert.throws(() => createPolicyRegistry().register(policy([rule({ fields: [{ path, action: 'allow' }] })])), /protected/);
  }
});

test('trusted identity matcher facts preserve mandatory matching before configurable redaction changes identity labels', () => {
  const policies = registry(policy([rule({ capture: 'required', match: { actorRole: ['administrator'], actorType: ['user'], resourceType: ['account'] } })]));
  const truncated = event({ actor: { role: 'a...[truncated]', type: 'u...[truncated]' }, resource: { type: 'a...[truncated]' } });
  assert.equal(applyPolicy(policies, truncated, key, { actorRole: 'administrator', actorType: 'user', resourceType: 'account' }).policyDecision.capture, 'required');
  assert.equal(applyPolicy(policies, truncated, key, { actorRole: undefined, actorType: undefined, resourceType: undefined }).policyDecision.matchedRuleIds.length, 0);
  let invoked = false;
  const unsafe = Object.defineProperty({}, 'actorRole', { enumerable: true, get() { invoked = true; return 'administrator'; } });
  assert.throws(() => applyPolicy(policies, truncated, key, unsafe), TypeError);
  assert.equal(invoked, false);
  assert.throws(() => applyPolicy(policies, truncated, key, { tenantId: 'tenant-forgery' }), TypeError);
});

test('suppression throws explicit classified no-payload evidence and does not recurse into a suppression logger', () => {
  const policies = registry(policy([rule({ capture: 'exclude' })]));
  assert.throws(() => applyPolicy(policies, event(), key), (error) => {
    assert.equal(error instanceof PolicySuppressionError, true);
    assert.equal(error.code, 'AUDIT_POLICY_SUPPRESSED');
    assert.equal(error.decision.capture, 'exclude');
    assert.equal(JSON.stringify(error).includes('synthetic-secret'), false);
    assert.equal(JSON.stringify(error).includes('tenant-a'), false);
    return true;
  });
  assert.throws(() => applyPolicy(createPolicyRegistry(), event(), key), { code: 'AUDIT_POLICY_NOT_ACTIVE' });
  assert.throws(() => applyPolicy({ evaluate() {} }, event(), key), TypeError);
});

test('strict bounded policy validation rejects executable/unknown/unsafe content without executing application hooks', () => {
  let invoked = 0;
  const policies = createPolicyRegistry();
  const getter = policy();
  Object.defineProperty(getter, 'rules', { enumerable: true, get() { invoked++; return []; } });
  assert.throws(() => policies.register(getter), TypeError);
  const hidden = policy(); Object.defineProperty(hidden, 'unknown', { value: 'secret' });
  assert.throws(() => policies.register(hidden), TypeError);
  const unknown = policy(); unknown.rules[0].match.unsupported = ['value'];
  assert.throws(() => policies.register(unknown), TypeError);
  for (const changes of [{ priority: 1001 }, { match: { actorRole: [] } }, { capture: 'drop' }, { match: { tenantId: ['a', 'a'] } },
    { fields: [{ path: 'actor.id', action: 'hash' }] }, { fields: [{ path: 'metadata.__proto__.value', action: 'allow' }] },
    { fields: [{ path: 'data.values.*', action: 'allow' }] }]) {
    assert.throws(() => policies.register(policy([rule(changes)])), TypeError);
  }
  assert.throws(() => policies.register(policy(Array.from({ length: 129 }, (_, index) => rule({ id: `rule-${index}` })))), TypeError);
  assert.throws(() => policies.register({ ...policy(), toJSON() { invoked++; return {}; } }), TypeError);
  const unsafe = JSON.parse('{"id":"accounts","version":"1","rules":[],"__proto__":{}}');
  assert.throws(() => policies.register(unsafe), TypeError);
  const executable = event(); Object.defineProperty(executable.metadata, 'approved', { enumerable: true, get() { invoked++; return 'secret'; } });
  assert.throws(() => registry().evaluate(executable), TypeError);
  assert.equal(invoked, 0);
});

test('registry histories are bounded and capacity failure preserves earlier immutable snapshots', () => {
  const policies = createPolicyRegistry();
  for (let version = 1; version <= 128; version++) policies.register(policy([], { version: String(version) }));
  assert.throws(() => policies.register(policy([], { version: '129' })), RangeError);
  for (let index = 0; index < 256; index++) policies.activate('accounts', '1');
  assert.throws(() => policies.activate('accounts', '2'), RangeError);
  assert.equal(policies.history().policies.length, 128);
  assert.equal(policies.evaluate(event()).policy.version, '1');
});

test('logger adapter boundary receives only policy-minimized signed evidence with no synthetic secrets', async () => {
  const received = [];
  const policies = registry(policy([rule({ fields: [
    { path: 'metadata.profile.approved', action: 'allow' }, { path: 'data.reference', action: 'hash' }
  ] })]));
  const logger = createAuditLogger({ transport: { async append(value) { received.push(value); } }, integrityKey: key, policyRegistry: policies });
  const logged = await logger.log({ eventType: 'account.updated', tenantId: 'tenant-a', data: { reference: 'synthetic-identifier', other: 'synthetic-secret' },
    metadata: { profile: { approved: 'visible', api_key: ['synthetic-secret'], before: { value: 'synthetic-before' } }, private: 'synthetic-secret' } });
  assert.deepEqual(logged.metadata, { profile: { approved: 'visible' } });
  assert.match(logged.data.reference, /^hmac:/u);
  assert.equal(received.length, 1);
  assert.equal(JSON.stringify(received).includes('synthetic-secret'), false);
  assert.equal(JSON.stringify(received).includes('synthetic-before'), false);
  assert.equal(JSON.stringify(received).includes('synthetic-identifier'), false);
  assert.equal(received[0].policyDecision.policy.contentHash, policies.history().policies[0].contentHash);
  assert.equal(verifyEvent(received[0], key), true);
  await logger.close();
});

test('logger suppression remains observable and appends nothing while operation-free legacy behavior stays opt-in', async () => {
  const storage = new MemoryAuditTransport();
  const logger = createAuditLogger({ transport: storage, integrityKey: key, policyRegistry: registry(policy([rule({ capture: 'exclude' })])) });
  await assert.rejects(logger.log({ eventType: 'excluded.event', metadata: { secret: 'synthetic-secret' } }), { code: 'AUDIT_POLICY_SUPPRESSED' });
  assert.equal(storage.records.length, 0);
  assert.equal(logger.getCheckpoint(), null);
  await logger.close();
  const legacy = createAuditLogger({ transport: storage, integrityKey: key });
  const captured = await legacy.log({ eventType: 'legacy.event', metadata: { approved: 'visible' } });
  assert.equal(captured.metadata.approved, 'visible');
  assert.equal(captured.policyDecision, undefined);
  await legacy.close();
});

test('suppression receipts omit subject, tenant and raw input, reject recursion before enqueue and require acknowledgement',async()=>{
  const {createAuditLogger,createPolicyRegistry,MemoryAuditTransport}=require('../src');
  const registry=createPolicyRegistry();
  registry.register({id:'filter',version:'v1',rules:[{id:'omit_debug',priority:1,match:{eventType:['opaque.debug']},capture:'exclude'}]});
  registry.activate('filter','v1');
  const key=require('node:crypto').randomBytes(32),store=new MemoryAuditTransport(),receipts=[];
  let ack=true;
  const logger=createAuditLogger({integrityKey:key,transport:store,policyRegistry:registry,suppressionSink:async receipt=>{
    receipts.push(receipt);
    await assert.rejects(logger.log({eventType:'opaque.debug'}),/recursive/iu);
    return ack;
  }});
  const event={eventType:'opaque.debug',tenantId:'synthetic-tenant',metadata:{personal:'synthetic-secret'}};
  await assert.rejects(logger.log(event),{code:'AUDIT_POLICY_SUPPRESSED'});
  assert.deepEqual(receipts[0].ruleIds,['omit_debug']);
  assert(!JSON.stringify(receipts).includes('synthetic'));
  assert.equal(logger.getCheckpoint(),null);assert.equal(store.records.length,0);
  ack=false;
  await assert.rejects(logger.log(event),{code:'AUDIT_SUPPRESSION_EVIDENCE_FAILED'});
  await logger.close();
});
