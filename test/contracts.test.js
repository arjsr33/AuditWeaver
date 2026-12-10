'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const {
  ADAPTER_CONTRACT_VERSION, validateAdapterMetadata, inspectAdapter, createAuditLogger,
  MemoryAuditTransport, PostgresAuditTransport, MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport, MongoDbAuditTransport
} = require('../src');

function storageMetadata() {
  return {
    contractVersion: 1, kind: 'storage', name: 'custom-store',
    capabilities: {
      acknowledgement: 'backend-dependent', query: false, purgeExpired: false, flush: false,
      tenantIsolation: 'none', idempotency: 'none'
    }
  };
}

function instrumentationMetadata() {
  return {
    contractVersion: 1, kind: 'instrumentation', name: 'custom-observer',
    capabilities: {
      source: 'example-client', versions: ['1.2.3'], operations: ['create', 'read'],
      transactionObservation: 'statement', excludesAuditInternals: true
    }
  };
}

function deliveryMetadata() {
  return {
    contractVersion: 1, kind: 'delivery', name: 'custom-delivery',
    capabilities: { buffering: 'volatile', retry: false, reconciliation: false }
  };
}

const mustNotRun = () => assert.fail('Inspection must not execute adapter or driver methods');

test('contract metadata is versioned, snapshotted and deeply immutable', () => {
  assert.equal(ADAPTER_CONTRACT_VERSION, 1);
  const input = instrumentationMetadata();
  const validated = validateAdapterMetadata(input);
  assert.deepEqual(validated, input);
  assert.notEqual(validated, input);
  assert.notEqual(validated.capabilities, input.capabilities);
  assert(Object.isFrozen(validated));
  assert(Object.isFrozen(validated.capabilities));
  assert(Object.isFrozen(validated.capabilities.operations));
  input.capabilities.operations.push('delete');
  input.capabilities.versions[0] = '9.9.9';
  assert.deepEqual(validated.capabilities.operations, ['create', 'read']);
  assert.deepEqual(validated.capabilities.versions, ['1.2.3']);
  assert.throws(() => validated.capabilities.operations.push('update'), TypeError);
});

test('all six storage adapters expose truthful immutable claims without accessing a driver', () => {
  const sql = { NVarChar: mustNotRun, DateTime2: mustNotRun, BigInt: 'BigInt', Int: 'Int', Bit: 'Bit', MAX: 'MAX' };
  const cases = [
    ['memory', new MemoryAuditTransport(), 'volatile'],
    ['postgres', new PostgresAuditTransport({client:{query:mustNotRun}}), 'backend-dependent'],
    ['mysql', new MySqlAuditTransport({ execute: mustNotRun }), 'backend-dependent'],
    ['mariadb', new MariaDbAuditTransport({ execute: mustNotRun }), 'backend-dependent'],
    ['mssql', new MsSqlAuditTransport({ pool: { request: mustNotRun }, sql }), 'backend-dependent'],
    ['mongodb', new MongoDbAuditTransport({ collection: { insertOne: mustNotRun, find: mustNotRun, deleteMany: mustNotRun } }), 'backend-dependent']
  ];
  for (const [name, adapter, acknowledgement] of cases) {
    const metadata = inspectAdapter(adapter, 'storage');
    assert.deepEqual(metadata, {
      contractVersion: 1, kind: 'storage', name,
      capabilities: { acknowledgement, query: true, purgeExpired: true, flush: false, tenantIsolation: 'none', idempotency: 'none' }
    });
    assert(Object.isFrozen(adapter.adapterMetadata));
    assert(Object.isFrozen(adapter.adapterMetadata.capabilities));
    assert.throws(() => { adapter.adapterMetadata = storageMetadata(); }, TypeError);
    assert.throws(() => inspectAdapter(adapter, 'instrumentation'), TypeError);
  }
});

test('inspection reads inherited data methods and ignores unrelated client properties', () => {
  const prototype = { append: mustNotRun, adapterMetadata: storageMetadata() };
  const adapter = Object.create(prototype);
  adapter.client = { handle: new Map(), callback: mustNotRun };
  adapter.client.circular = adapter.client;
  Object.defineProperty(adapter, 'credentials', { get: mustNotRun });
  Object.defineProperty(adapter, 'toJSON', { get: mustNotRun });
  const metadata = inspectAdapter(adapter);
  assert.equal(metadata.kind, 'storage');
  assert.equal(metadata.name, 'custom-store');
  assert.notEqual(metadata, prototype.adapterMetadata);
  prototype.adapterMetadata.name = 'later-name';
  assert.equal(metadata.name, 'custom-store');
});

test('required methods and optional storage capabilities must match without being called', () => {
  for (const append of [undefined, null, true, 'append']) {
    assert.throws(() => inspectAdapter({ adapterMetadata: storageMetadata(), append }), TypeError);
  }
  for (const method of ['query', 'purgeExpired', 'flush']) {
    const absent = storageMetadata();
    absent.capabilities[method] = true;
    assert.throws(() => inspectAdapter({ adapterMetadata: absent, append: mustNotRun }), TypeError);
    assert.throws(() => inspectAdapter({ adapterMetadata: storageMetadata(), append: mustNotRun, [method]: mustNotRun }), TypeError);
    const present = { adapterMetadata: absent, append: mustNotRun, [method]: mustNotRun };
    assert.equal(inspectAdapter(present).capabilities[method], true);
    for (const value of [null, true, 1]) {
      assert.throws(() => inspectAdapter({ ...present, [method]: value }), TypeError);
    }
  }
  assert.throws(() => inspectAdapter({ adapterMetadata: storageMetadata(), append: mustNotRun }, 'other'), TypeError);
});

test('own and inherited metadata accessors reject without invocation', () => {
  let invoked = false;
  const accessor = { get() { invoked = true; return storageMetadata(); } };
  for (const inherited of [false, true]) {
    const holder = Object.defineProperty({}, 'adapterMetadata', accessor);
    const adapter = inherited ? Object.create(holder) : holder;
    adapter.append = mustNotRun;
    assert.throws(() => inspectAdapter(adapter), TypeError);
  }
  assert.equal(invoked, false);
});

test('own and inherited required and optional method accessors reject without invocation', () => {
  let invoked = false;
  for (const method of ['append', 'query', 'purgeExpired', 'flush']) {
    for (const inherited of [false, true]) {
      const holder = Object.defineProperty({}, method, { get() { invoked = true; return mustNotRun; } });
      const adapter = inherited ? Object.create(holder) : holder;
      adapter.adapterMetadata = storageMetadata();
      if (method !== 'append') adapter.append = mustNotRun;
      assert.throws(() => inspectAdapter(adapter), TypeError);
    }
  }
  assert.equal(invoked, false);
});

test('metadata rejects unknown or missing fields and unsupported boundary or version claims', () => {
  const invalid = [null, [], 1, {}, { ...storageMetadata(), contractVersion: 2 },
    { ...storageMetadata(), contractVersion: '1' }, { ...storageMetadata(), kind: 'database' },
    { ...storageMetadata(), name: '' }, { ...storageMetadata(), name: 'Customer Store' },
    { ...storageMetadata(), name: 'a'.repeat(65) }, { ...storageMetadata(), extra: true }];
  for (const field of ['contractVersion', 'kind', 'name', 'capabilities']) {
    const value = storageMetadata();
    delete value[field];
    invalid.push(value);
  }
  for (const [field, value] of [
    ['acknowledgement', 'durable'], ['query', 'yes'], ['tenantIsolation', 'enforced'],
    ['idempotency', 'unique-ids'], ['extra', false]
  ]) {
    const metadata = storageMetadata();
    metadata.capabilities[field] = value;
    invalid.push(metadata);
  }
  for (const value of invalid) assert.throws(() => validateAdapterMetadata(value), TypeError);
});

test('unsafe, hidden, executable and non-JSON metadata rejects without echoing removed values', () => {
  const secret = 'synthetic-metadata-secret-must-not-be-echoed';
  const values = [];
  const undefinedField = storageMetadata();
  undefinedField[secret] = undefined;
  values.push(undefinedField);
  const hidden = storageMetadata();
  Object.defineProperty(hidden, secret, { value: 'hidden', enumerable: false });
  values.push(hidden);
  const symbol = storageMetadata();
  symbol[Symbol(secret)] = true;
  values.push(symbol);
  const unsafe = storageMetadata();
  Object.defineProperty(unsafe, '__proto__', { value: secret, enumerable: true });
  values.push(unsafe);
  const cycle = storageMetadata();
  cycle.capabilities.cycle = cycle;
  values.push(cycle);
  const date = instrumentationMetadata();
  date.capabilities.versions = [new Date('2026-10-30T00:00:00Z')];
  values.push(date);
  const unsupported = storageMetadata();
  unsupported.capabilities[secret] = () => {};
  values.push(unsupported);
  let invoked = false;
  const getter = storageMetadata();
  Object.defineProperty(getter.capabilities, 'query', { enumerable: true, get() { invoked = true; return true; } });
  values.push(getter);
  const jsonHook = storageMetadata();
  jsonHook.toJSON = () => { invoked = true; return storageMetadata(); };
  values.push(jsonHook);
  for (const value of values) {
    assert.throws(() => validateAdapterMetadata(value), (error) => {
      assert(error instanceof Error);
      assert.equal(error.message.includes(secret), false);
      return true;
    });
  }
  assert.equal(invoked, false);
});

test('instrumentation claims are bounded and reject duplicate, unsupported or missing coverage', () => {
  const invalid = [];
  for (const versions of [[], ['1', '1'], Array.from({ length: 17 }, (_, i) => String(i)), ['v'.repeat(81)]]) {
    const metadata = instrumentationMetadata();
    metadata.capabilities.versions = versions;
    invalid.push(metadata);
  }
  for (const operations of [['create', 'create'], ['universal'], [undefined]]) {
    const metadata = instrumentationMetadata();
    metadata.capabilities.operations = operations;
    invalid.push(metadata);
  }
  for (const [field, value] of [['source', 'source with spaces'], ['transactionObservation', 'commit'], ['excludesAuditInternals', false]]) {
    const metadata = instrumentationMetadata();
    metadata.capabilities[field] = value;
    invalid.push(metadata);
  }
  const missing = instrumentationMetadata();
  delete missing.capabilities.transactionObservation;
  invalid.push(missing);
  const huge = storageMetadata();
  huge.name = 'x'.repeat(100000);
  invalid.push(huge);
  for (const value of invalid) assert.throws(() => validateAdapterMetadata(value));
});

test('experimental instrumentation method conformance does not execute capture hooks', () => {
  const adapter = { adapterMetadata: instrumentationMetadata(), start: mustNotRun, stop: mustNotRun };
  assert.equal(inspectAdapter(adapter, 'instrumentation').capabilities.transactionObservation, 'statement');
  for (const method of ['start', 'stop']) {
    const incomplete = { ...adapter };
    delete incomplete[method];
    assert.throws(() => inspectAdapter(incomplete), TypeError);
  }
  assert.throws(() => inspectAdapter(adapter, 'storage'), TypeError);
});

test('experimental delivery rejects unsupported durability, retry and reconciliation promises', () => {
  const adapter = { adapterMetadata: deliveryMetadata(), deliver: mustNotRun, flush: mustNotRun, close: mustNotRun };
  assert.equal(inspectAdapter(adapter, 'delivery').capabilities.buffering, 'volatile');
  for (const method of ['deliver', 'flush', 'close']) {
    const incomplete = { ...adapter };
    delete incomplete[method];
    assert.throws(() => inspectAdapter(incomplete), TypeError);
  }
  for (const [field, value] of [['buffering', 'durable'], ['retry', true], ['reconciliation', true]]) {
    const metadata = deliveryMetadata();
    metadata.capabilities[field] = value;
    assert.throws(() => validateAdapterMetadata(metadata), TypeError);
  }
});

test('inspection bounds prototype traversal and rejects non-adapter inputs', () => {
  let prototype = { append: mustNotRun };
  for (let index = 0; index < 20; index++) prototype = Object.create(prototype);
  prototype.adapterMetadata = storageMetadata();
  assert.throws(() => inspectAdapter(prototype), RangeError);
  for (const value of [null, undefined, false, 1, [], 'adapter']) assert.throws(() => inspectAdapter(value), TypeError);
});

test('metadata inspection remains optional for legacy append-only logger transports', async () => {
  const records = [];
  const transport = { async append(event) { records.push(event); } };
  assert.throws(() => inspectAdapter(transport), TypeError);
  const logger = createAuditLogger({ integrityKey: randomBytes(32), transport });
  const event = await logger.log({ eventType: 'legacy.contract.observed' });
  assert.equal(records.length, 1);
  assert.equal(records[0], event);
  assert.equal(event.outcome.result, 'unknown');
  await logger.close();
});
