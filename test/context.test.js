'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { Worker } = require('node:worker_threads');
const { createAuditContext } = require('../src/context');
const { AuditLogger, createAuditLogger } = require('../src/logger');
const { MemoryAuditTransport } = require('../src/transports');
const { verifyEvent } = require('../src/integrity');
const { createPolicyRegistry } = require('../src/policy');

function identity(tenantId = 'tenant-a', id = 'actor-a', correlationId = 'operation-a') {
  return { tenantId, actor: { type: 'user', id }, correlationId };
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

function loggerWith(transport = new MemoryAuditTransport()) {
  const key = randomBytes(32);
  return { logger: createAuditLogger({ integrityKey: key, transport }), transport, key };
}

test('trusted context snapshots exact immutable identities and fails closed outside the callback', async () => {
  const context = createAuditContext();
  const original = identity();
  assert(Object.isFrozen(context));
  assert.throws(() => context.current(), /No active/);
  const result = context.run(original, () => {
    original.actor.id = 'changed-after-entry';
    assert.deepEqual(context.current(), identity());
    assert(Object.isFrozen(context.current()));
    assert(Object.isFrozen(context.current().actor));
    assert.throws(() => { context.current().tenantId = 'forged'; }, TypeError);
    return 'sync-result';
  });
  assert.equal(result, 'sync-result');
  assert.throws(() => context.current(), /No active/);
  assert.equal(await context.run(identity(), async () => {
    await Promise.resolve();
    assert.deepEqual(context.current(), identity());
    return 'async-result';
  }), 'async-result');
  assert.throws(() => context.current(), /No active/);
});

test('parallel async scopes and independent context instances never exchange authority', async () => {
  const context = createAuditContext();
  const secondContext = createAuditContext();
  const gates = [deferred(), deferred()];
  const scopes = [identity(), identity('tenant-b', 'actor-b', 'operation-b')];
  const runs = scopes.map((scope, index) => context.run(scope, async () => {
    assert.throws(() => secondContext.current(), /No active/);
    await gates[index].promise;
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(context.current(), scope);
    await secondContext.run(identity('isolated', 'actor-c', 'operation-c'), async () => {
      await Promise.resolve();
      assert.deepEqual(context.current(), scope);
      assert.equal(secondContext.current().tenantId, 'isolated');
    });
    assert.throws(() => secondContext.current(), /No active/);
  }));
  gates[1].resolve();
  gates[0].resolve();
  await Promise.all(runs);
  assert.throws(() => context.current(), /No active/);
});

test('nested scopes permit the same identity and reject every authority switch', async () => {
  const context = createAuditContext();
  await context.run(identity(), async () => {
    await context.run(identity(), async () => {
      await Promise.resolve();
      assert.deepEqual(context.current(), identity());
    });
    for (const replacement of [identity('tenant-b'), identity('tenant-a', 'actor-b'),
      identity('tenant-a', 'actor-a', 'operation-b'), { ...identity(), actor: { type: 'service', id: 'actor-a' } }]) {
      assert.throws(() => context.run(replacement, () => assert.fail('Switched callback must not execute')), /cannot switch/);
    }
    assert.deepEqual(context.current(), identity());
  });
});

test('scope lifetime revokes detached callbacks after synchronous completion or async rejection', async () => {
  const context = createAuditContext();
  const checks = [];
  const scheduleCheck = () => {
    const check = deferred();
    checks.push(check.promise);
    setImmediate(() => {
      assert.throws(() => context.current(), /expired/);
      assert.throws(() => context.run(identity(), () => {}), /expired/);
      check.resolve();
    });
  };
  context.run(identity(), () => { scheduleCheck(); });
  const failure = new Error('business callback failed');
  await assert.rejects(context.run(identity(), async () => {
    scheduleCheck();
    await Promise.resolve();
    throw failure;
  }), (error) => error === failure);
  await Promise.all(checks);
  assert.throws(() => context.current(), /No active/);
  assert.throws(() => context.run(identity(), () => { throw failure; }), (error) => error === failure);
  assert.throws(() => context.current(), /No active/);
});

test('an unawaited nested scope cannot outlive its parent authority', async () => {
  const context = createAuditContext();
  const gate = deferred();
  let child;
  context.run(identity(), () => {
    child = context.run(identity(), async () => {
      await gate.promise;
      assert.throws(() => context.current(), /expired/);
    });
  });
  gate.resolve();
  await child;
});

test('trusted identity validation rejects hidden, undefined, executable and forged context fields', () => {
  const context = createAuditContext();
  let invoked = false;
  const invalid = [null, [], new Map(), {}, { ...identity(), extra: true },
    { ...identity(), tenantId: undefined }, { ...identity(), tenantId: ' space' },
    { ...identity(), correlationId: 'x'.repeat(201) }, { ...identity(), actor: { type: 'user', id: 1 } },
    { ...identity(), actor: { ...identity().actor, unknown: 'admin' } },
    { ...identity(), actor: Object.create({ id: 'inherited', type: 'user' }) },
    { ...identity(), actor: { type: 'user', id: 'control\ncharacter' } }];
  for (const field of ['tenantId', 'actor', 'correlationId']) {
    const getter = identity();
    Object.defineProperty(getter, field, { enumerable: true, get() { invoked = true; return 'forged'; } });
    invalid.push(getter);
    const hidden = identity();
    Object.defineProperty(hidden, field, { value: hidden[field], enumerable: false });
    invalid.push(hidden);
  }
  for (const role of [undefined, null, true, [], '', ' admin', 'admin\nops', 'x'.repeat(201)]) {
    invalid.push({ ...identity(), actor: { ...identity().actor, role } });
  }
  for (const descriptor of [{ get() { invoked = true; return 'admin'; }, enumerable: true }, { value: 'admin', enumerable: false }]) {
    const scope = identity();
    Object.defineProperty(scope.actor, 'role', descriptor);
    invalid.push(scope);
  }
  const unsafe = identity();
  Object.defineProperty(unsafe.actor, '__proto__', { value: {}, enumerable: true });
  invalid.push(unsafe);
  const symbol = identity();
  symbol[Symbol('unknown')] = true;
  invalid.push(symbol);
  const hook = identity();
  hook.toJSON = () => { invoked = true; return identity(); };
  invalid.push(hook);
  for (const value of invalid) assert.throws(() => context.run(value, () => assert.fail('Invalid scope callback executed')), TypeError);
  assert.equal(invoked, false);
});

test('context rejects non-native thenables without executing their then accessors', () => {
  const context = createAuditContext();
  let invoked = false;
  const thenable = Object.defineProperty({}, 'then', { get() { invoked = true; return () => {}; } });
  assert.throws(() => context.run(identity(), () => thenable), /native promises/);
  assert.equal(invoked, false);
  assert.throws(() => context.current(), /No active/);
});

test('bound logging uses authenticated context and stores separate concurrent tenant identities', async () => {
  const context = createAuditContext();
  const { logger, transport, key } = loggerWith();
  const bound = context.bind(logger);
  assert(Object.isFrozen(bound));
  assert.deepEqual(Object.keys(bound).sort(), ['log', 'query']);
  assert.equal(bound.transport, undefined);
  assert.equal(bound.purgeExpired, undefined);
  await assert.rejects(bound.log({ eventType: 'outside.scope' }), /No active/);
  await Promise.all([identity(), identity('tenant-b', 'actor-b', 'operation-b')].map((scope) => context.run(scope, async () => {
    await Promise.resolve();
    const event = await bound.log({ eventType: 'document.observed', metadata: { password: 'synthetic-bound-context-secret' } });
    assert.equal(event.tenantId, scope.tenantId);
    assert.deepEqual(event.actor, scope.actor);
    assert.equal(event.correlationId, scope.correlationId);
    assert.equal(verifyEvent(event, key), true);
    const results = await bound.query();
    assert(results.every((record) => record.tenantId === scope.tenantId));
    assert(Object.isFrozen(results));
  })));
  assert.equal(transport.records.length, 2);
  assert.equal(JSON.stringify(transport.records).includes('synthetic-bound-context-secret'), false);
  await logger.close();
});

test('bound capture evaluates the authenticated role and rejects changes to it in an active scope', async () => {
  const policyRegistry = createPolicyRegistry();
  policyRegistry.register({ id: 'access', version: '1', rules: [{ id: 'reviewer-required', priority: 0,
    match: { actorRole: ['reviewer'] }, capture: 'required', fields: [] }] });
  policyRegistry.activate('access', '1');
  const context = createAuditContext();
  const key = randomBytes(32);
  const transport = new MemoryAuditTransport();
  const logger = createAuditLogger({ integrityKey: key, policyRegistry, transport });
  const bound = context.bind(logger);
  const reviewer = () => ({ ...identity(), actor: { ...identity().actor, role: 'reviewer' } });
  const initial = reviewer();
  await context.run(initial, async () => {
    initial.actor.role = 'changed-after-entry';
    assert.equal(context.current().actor.role, 'reviewer');
    for (const different of [identity(), initial]) {
      assert.throws(() => context.run(different, () => assert.fail('Role changed')), /cannot switch/);
    }
    await assert.rejects(bound.log({ eventType: 'document.read', actor: { role: 'manager' } }), /overridden/);
    const event = await context.run(reviewer(), () => bound.log({ eventType: 'document.read' }));
    assert.equal(event.actor.role, 'reviewer');
    assert.equal(event.policyDecision.capture, 'required');
    assert.deepEqual(event.policyDecision.matchedRuleIds, ['reviewer-required']);
    assert.equal(verifyEvent(event, key), true);
  });
  await context.run(identity(), async () => {
    assert.throws(() => context.run(reviewer(), () => assert.fail('Role added')), /cannot switch/);
    const event = await bound.log({ eventType: 'document.read' });
    assert.equal(Object.hasOwn(event.actor, 'role'), false);
    assert.deepEqual(event.policyDecision.matchedRuleIds, []);
  });
  assert.equal(transport.records.length, 2);
  await logger.close();
});

test('bound APIs reject even matching hidden or undefined identity overrides before storage', async () => {
  const context = createAuditContext();
  const { logger, transport } = loggerWith();
  const bound = context.bind(logger);
  let invoked = false;
  await context.run(identity(), async () => {
    for (const field of ['tenantId', 'actor', 'correlationId']) {
      for (const shape of ['matching', 'hidden', 'undefined', 'accessor']) {
        const input = { eventType: 'forged.scope' };
        const descriptor = shape === 'accessor' ? { enumerable: true, get() { invoked = true; return 'forged'; } } :
          { value: shape === 'undefined' ? undefined : identity()[field], enumerable: shape !== 'hidden' };
        Object.defineProperty(input, field, descriptor);
        await assert.rejects(bound.log(input), /cannot be supplied/);
      }
    }
    for (const shape of ['matching', 'hidden', 'undefined', 'accessor']) {
      const operation = { type: 'read' };
      Object.defineProperty(operation, 'correlationId', shape === 'accessor' ?
        { get() { invoked = true; return 'forged'; }, enumerable: true } :
        { value: shape === 'undefined' ? undefined : 'operation-a', enumerable: shape !== 'hidden' });
      await assert.rejects(bound.log({ eventType: 'forged.operation.scope', operation }), /cannot be supplied/);
    }
    for (const value of [undefined, 'tenant-a', 'tenant-b']) {
      await assert.rejects(bound.query({ tenantId: value }), /cannot be supplied/);
    }
    const hidden = Object.defineProperty({}, 'tenantId', { value: 'tenant-a' });
    await assert.rejects(bound.query(hidden), /cannot be supplied/);
  });
  assert.equal(invoked, false);
  assert.equal(transport.records.length, 0);
  await logger.close();
});

test('bound queries enforce tenant filters and reject wrong or omitted tenant results without returning partial data', async () => {
  const context = createAuditContext();
  const filtersSeen = [];
  let records = [{ tenantId: 'tenant-a', eventType: 'allowed' }];
  const { logger } = loggerWith({
    async append() {},
    async query(filters) { filtersSeen.push(filters); return records; }
  });
  const bound = context.bind(logger);
  await context.run(identity(), async () => {
    assert.equal((await bound.query({ limit: 5 }))[0].eventType, 'allowed');
    assert.equal(filtersSeen[0].tenantId, 'tenant-a');
    assert.equal(filtersSeen[0].limit, 5);
    for (const unsafe of [{ tenantId: 'tenant-b' }, {}, null]) {
      records = [{ tenantId: 'tenant-a' }, unsafe];
      await assert.rejects(bound.query(), /outside its tenant/);
    }
    let invoked = false;
    records = [Object.defineProperty({}, 'tenantId', { enumerable: true, get() { invoked = true; return 'tenant-a'; } })];
    await assert.rejects(bound.query(), /getter|setter/);
    assert.equal(invoked, false);
  });
  await logger.close();
});

test('binding rejects duck types, subclasses, proxies and forged AuditLogger prototypes', () => {
  const context = createAuditContext();
  const actual = loggerWith().logger;
  class Derived extends AuditLogger {}
  for (const value of [null, {}, { log() {}, query() {} }, new Proxy(actual, {}), Object.create(AuditLogger.prototype),
    new Derived({ integrityKey: randomBytes(32), transport: new MemoryAuditTransport() })]) {
    assert.throws(() => context.bind(value), TypeError);
  }
});

test('a query started in a scope cannot return data after the callback has settled', async () => {
  const context = createAuditContext();
  const gate = deferred();
  const { logger } = loggerWith({ async append() {}, async query() { await gate.promise; return [{ tenantId: 'tenant-a' }]; } });
  const bound = context.bind(logger);
  let pending;
  context.run(identity(), () => { pending = bound.query(); });
  const rejected = assert.rejects(pending, /expired/);
  gate.resolve();
  await rejected;
  await logger.close();
});

test('worker threads do not inherit the parent trusted context', async () => {
  const context = createAuditContext();
  await context.run(identity(), async () => {
    const result = await new Promise((resolve, reject) => {
      const worker = new Worker(`
        const { parentPort, workerData } = require('node:worker_threads');
        const { createAuditContext } = require(workerData.modulePath);
        try { createAuditContext().current(); parentPort.postMessage('unexpected-context'); }
        catch { parentPort.postMessage('no-context'); }
      `, { eval: true, workerData: { modulePath: require.resolve('../src/context') } });
      worker.once('error', reject);
      worker.once('message', resolve);
    });
    assert.equal(result, 'no-context');
    assert.deepEqual(context.current(), identity());
  });
});

test('tenant pseudonyms bind a purpose and privacy key ID independently of the signing key',async()=>{
  const {createAuditLogger,createAuditContext,MemoryAuditTransport,verifyEvent} = require('../src');
  const {randomBytes} = require('node:crypto');
  const signing = randomBytes(32), privacy = randomBytes(32);
  const ctx=createAuditContext();
  const make=privacyKeyId=>createAuditLogger({transport:new MemoryAuditTransport(),integrityKey:signing,pseudonymizationKey:privacy,pseudonymScope:'tenant',privacyKeyId});
  const logger=make('privacy-v1'),bound=ctx.bind(logger);
  await assert.rejects(logger.log({eventType:'missing.tenant'}));
  const input={eventType:'selected',metadata:{email:'synthetic@example.test'},data:{email:'synthetic@example.test'}};
  const write=(tenant,facade)=>ctx.run({tenantId:tenant,actor:{type:'user',id:'opaque'},correlationId:'trace'},()=>facade.log(input));
  const a=await write('a',bound),b=await write('b',bound),again=await write('a',bound);
  assert.equal(a.metadata.email,again.metadata.email);
  assert.notEqual(a.metadata.email,b.metadata.email);
  assert.notEqual(a.metadata.email,a.data.email);
  const rotated=await write('a',ctx.bind(make('privacy-v2')));
  assert.notEqual(rotated.metadata.email,a.metadata.email);
  assert.equal(a.privacy.keyId,'privacy-v1');
  assert(verifyEvent(a,signing));
  assert(!JSON.stringify(a).includes('synthetic@'));
});
