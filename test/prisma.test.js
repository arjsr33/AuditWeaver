'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { createPrismaAuditExtension, PrismaAuditError } = require('../src/instrumentation/prisma');
const { createAuditLogger } = require('../src/logger');
const { createAuditContext } = require('../src/context');
const { MemoryAuditTransport } = require('../src/transports/memory');
const { verifyEvent } = require('../src/integrity');

const options = (extra = {}) => ({ clientVersion: '6.19.3', models: ['Account', 'Entry'],
  excludedModels: ['AuditEvent', 'AuditOutbox'], onAuditError() {}, ...extra });
const hookOf = (extension) => extension.query.$allModels.$allOperations;

test('Prisma extension requires exact version, explicit bounded model scope and safe configuration', () => {
  const emit = async () => {};
  for (const input of [undefined, {}, options({ clientVersion: '7.0.0' }), options({ models: [] }),
    options({ excludedModels: [] }), options({ models: ['Account', 'Account'] }), options({ models: ['AuditEvent'] }),
    options({ models: ['AccountOutbox'] }), options({ excludedModels: ['Account'] }), options({ captureReads: 'yes' }),
    options({ captureReads: true }), options({ captureReads: true, readSensitivity: 'public' }),
    options({ readSensitivity: 'confidential' }), options({ unknown: true }), options({ onAuditError: null })]) {
    assert.throws(() => createPrismaAuditExtension(emit, input), TypeError);
  }
  const hidden = options();
  Object.defineProperty(hidden, 'sourceId', { get() { throw new Error('Getter must not run'); } });
  assert.throws(() => createPrismaAuditExtension(emit, hidden), /unsupported field/);
  const list = Object.defineProperty([], '0', { enumerable: true, get() { throw new Error('Model getter must not run'); } });
  assert.throws(() => createPrismaAuditExtension(emit, options({ models: list })), /plain data entries/);
  assert.throws(() => createPrismaAuditExtension(emit, options({ models: new Proxy(['Account'], {
    ownKeys() { throw new Error('Proxy trap must not run'); }
  }) })), /model lists/);
  assert.throws(() => createPrismaAuditExtension(null, options()), /trusted event emitter/);
});

test('Prisma statement capture passes args/results untouched and stores no operation values or driver text', async () => {
  const emitted = [];
  const hook = hookOf(createPrismaAuditExtension(async (event) => { emitted.push(event); }, options()));
  const args = Object.defineProperty({}, 'secret', { enumerable: true, get() { throw new Error('Args must not be inspected'); } });
  const result = Object.defineProperty({}, 'secret', { enumerable: true, get() { throw new Error('Results must not be inspected'); } });
  for (const [operation, kind] of [['create', 'create'], ['update', 'update'], ['delete', 'delete']]) {
    assert.equal(await hook({ model: 'Account', operation, args, query: async (value) => { assert.equal(value, args); return result; } }), result);
    const event = emitted.at(-1);
    assert.equal(event.operation.kind, kind);
    assert.equal(event.operation.phase, 'statement');
    assert.equal(event.operation.result, 'success');
    assert.equal(event.operation.transactionId, undefined);
    assert.deepEqual(event.resource, { type: 'Account' });
    assert.equal(Object.isFrozen(event.operation), true);
    assert.equal(event.data, undefined);
    assert.equal(event.actor, undefined);
    assert.equal(event.tenantId, undefined);
  }
  const businessError = new Error('synthetic-secret sql=private parameters=private');
  await assert.rejects(hook({ model: 'Account', operation: 'update', args, query: async () => { throw businessError; } }),
    (error) => error === businessError);
  assert.equal(emitted.at(-1).outcome.reasonCode, 'prisma_query_failed');
  assert.equal(JSON.stringify(emitted).includes('synthetic-secret'), false);
  assert.equal(emitted.at(-1).operation.result, 'error');
});

test('Prisma capture reports explicit gaps and only enables sensitive read statements on request', async () => {
  const emitted = [];
  const extension = createPrismaAuditExtension(async (event) => { emitted.push(event); }, options());
  const hook = hookOf(extension);
  for (const [model, operation] of [['Account', 'findMany'], ['Account', 'createMany'], ['Account', 'upsert'],
    ['Account', 'aggregate'], ['Account', 'findUniqueOrThrow'], ['AuditEvent', 'create'], ['Other', 'create'], [undefined, '$queryRaw']]) {
    let calls = 0;
    assert.equal(await hook({ model, operation, args: {}, query: async () => { calls++; return 'unchanged'; } }), 'unchanged');
    assert.equal(calls, 1);
  }
  assert.equal(emitted.length, 0);
  assert.deepEqual(extension.adapterMetadata.capabilities.operations, ['create', 'update', 'delete']);
  assert.equal(extension.adapterMetadata.capabilities.transactionObservation, 'statement');
  const readHook = hookOf(createPrismaAuditExtension(async (event) => { emitted.push(event); },
    options({ captureReads: true, readSensitivity: 'restricted' })));
  for (const operation of ['findUnique', 'findFirst', 'findMany']) {
    await readHook({ model: 'Account', operation, args: {}, query: async () => null });
    assert.equal(emitted.at(-1).classification, 'data_access');
    assert.equal(emitted.at(-1).operation.kind, 'read');
    assert.equal(emitted.at(-1).operation.sensitivity, 'restricted');
  }
});

test('Prisma audit outages surface after success while original business failures retain identity', async () => {
  const reports = [];
  const secret = 'synthetic-audit-sink-secret';
  const hook = hookOf(createPrismaAuditExtension(async () => { throw new Error(secret); },
    options({ onAuditError: async (report) => { reports.push(report); } })));
  await assert.rejects(hook({ model: 'Account', operation: 'create', args: {}, query: async () => ({ id: 'business-created' }) }),
    (error) => error instanceof PrismaAuditError && error.code === 'AUDIT_PRISMA_WRITE_FAILED' && !error.message.includes(secret) && !error.cause);
  const original = new Error('business failure with synthetic-private-content');
  await assert.rejects(hook({ model: 'Account', operation: 'delete', args: {}, query: async () => { throw original; } }),
    (error) => error === original);
  assert.deepEqual(reports, [
    { code: 'AUDIT_PRISMA_WRITE_FAILED', model: 'Account', operation: 'create', businessResult: 'success' },
    { code: 'AUDIT_PRISMA_WRITE_FAILED', model: 'Account', operation: 'delete', businessResult: 'error' }
  ]);
  assert.equal(JSON.stringify(reports).includes(secret), false);
});

test('Prisma rejects unawaitable emission and keeps failed observer warnings sanitized', async () => {
  const warnings = [];
  const original = process.emitWarning;
  process.emitWarning = (message, options) => { warnings.push({ message, options }); };
  try {
    const hook = hookOf(createPrismaAuditExtension(() => undefined,
      options({ onAuditError() { throw new Error('synthetic-private-callback-failure'); } })));
    await assert.rejects(hook({ model: 'Account', operation: 'create', args: {}, query: async () => 'created' }),
      { code: 'AUDIT_PRISMA_WRITE_FAILED' });
    assert.deepEqual(warnings, [{ message: 'Prisma audit failure callback failed', options: { code: 'AUDIT_PRISMA_ERROR_HANDLER_FAILED' } }]);
    assert.equal(JSON.stringify(warnings).includes('synthetic-private'), false);
  } finally { process.emitWarning = original; }
});

test('Prisma emission rejects recursive business operations while excluded audit models pass', async () => {
  let hook;
  let internalCalls = 0;
  const reports = [];
  const extension = createPrismaAuditExtension(async () => {
    await hook({ model: 'AuditEvent', operation: 'create', args: {}, query: async () => { internalCalls++; } });
    await assert.rejects(hook({ model: 'Account', operation: 'create', args: {}, query: async () => assert.fail('Recursive business query must not execute') }),
      { code: 'AUDIT_PRISMA_RECURSION' });
  }, options({ onAuditError: (report) => { reports.push(report); } }));
  hook = hookOf(extension);
  await hook({ model: 'Account', operation: 'create', args: {}, query: async () => 'created' });
  assert.equal(internalCalls, 1);
  assert.deepEqual(reports, []);
});

test('Prisma trusted emitter preserves concurrent authenticated tenant context and signs sanitized facts', async () => {
  const key = randomBytes(32);
  const transport = new MemoryAuditTransport();
  const logger = createAuditLogger({ transport, integrityKey: key });
  const context = createAuditContext();
  const bound = context.bind(logger);
  const reports = [];
  const hook = hookOf(createPrismaAuditExtension((event) => bound.log(event), options({ onAuditError: (report) => reports.push(report) })));
  await Promise.all(['one', 'two'].map((id) => context.run({ tenantId: `tenant-${id}`, actor: { type: 'user', id: `actor-${id}` },
    correlationId: `correlation-${id}` }, async () => {
    await hook({ model: 'Account', operation: 'create', args: { secret: 'synthetic-private-input' }, query: async () => {
      await new Promise((resolve) => setImmediate(resolve)); return { secret: 'synthetic-private-result' };
    } });
  })));
  assert.equal(transport.records.length, 2);
  for (const event of transport.records) {
    const id = event.tenantId.slice('tenant-'.length);
    assert.equal(event.actor.id, `actor-${id}`);
    assert.equal(event.correlationId, `correlation-${id}`);
    assert.equal(verifyEvent(event, key), true);
  }
  assert.equal(JSON.stringify(transport.records).includes('synthetic-private'), false);
  await assert.rejects(hook({ model: 'Account', operation: 'update', args: {}, query: async () => 'already-ran' }),
    { code: 'AUDIT_PRISMA_WRITE_FAILED' });
  assert.equal(reports.length, 1);
  await logger.close();
});
