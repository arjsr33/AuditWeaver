'use strict';

const { assertRecord, snapshotJson, deepFreeze, text } = require('./validation');

const ADAPTER_CONTRACT_VERSION = 1;
const KINDS = ['storage', 'instrumentation', 'delivery'];
const OPERATIONS = ['create', 'read', 'update', 'delete', 'bulk', 'raw', 'nested', 'cursor', 'stream',
  'authentication', 'authorization', 'permission_change', 'admin', 'export', 'share'];

function exactFields(record, fields) {
  assertRecord(record, 'Adapter metadata section');
  const keys = Object.keys(record);
  if (keys.length !== fields.length || keys.some((key) => !fields.includes(key))) {
    throw new TypeError('Adapter metadata has missing or unknown fields');
  }
}

function choice(value, choices) {
  if (!choices.includes(value)) throw new TypeError('Invalid adapter capability value');
}

function slug(value) {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/u.test(value)) {
    throw new TypeError('Adapter names must be lowercase identifiers of at most 64 characters');
  }
}

function uniqueList(value, max, validate, allowEmpty = false) {
  if (!Array.isArray(value) || value.length > max || (!allowEmpty && value.length === 0) || new Set(value).size !== value.length) {
    throw new TypeError('Adapter capability lists must be bounded and unique');
  }
  for (const item of value) validate(item);
}

// snapshotJson rejects executable content first. Also reject fields that JSON
// would silently omit/transform, so unknown undefined/hidden fields cannot pass.
function assertStrictJson(value) {
  if (!value || typeof value !== 'object') return;
  if (value instanceof Date) throw new TypeError('Adapter metadata must contain JSON values without Dates');
  const array = Array.isArray(value);
  for (const name of Object.getOwnPropertyNames(value)) {
    if (array && name === 'length') continue;
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor.enumerable || descriptor.value === undefined) throw new TypeError('Adapter metadata cannot contain hidden or undefined fields');
    assertStrictJson(descriptor.value);
  }
  if (array && Object.keys(value).length !== value.length) throw new TypeError('Adapter metadata cannot contain sparse arrays');
}

function validateAdapterMetadata(input) {
  const metadata = snapshotJson(input, { maxBytes: 8192, maxDepth: 6, maxNodes: 512, rejectUnsafeKeys: true });
  assertStrictJson(input);
  exactFields(metadata, ['contractVersion', 'kind', 'name', 'capabilities']);
  if (metadata.contractVersion !== ADAPTER_CONTRACT_VERSION) throw new TypeError('Unsupported adapter contract version');
  choice(metadata.kind, KINDS);
  slug(metadata.name);
  const caps = metadata.capabilities;
  if (metadata.kind === 'storage') {
    exactFields(caps, ['acknowledgement', 'query', 'purgeExpired', 'flush', 'tenantIsolation', 'idempotency']);
    choice(caps.acknowledgement, ['volatile', 'backend-dependent']);
    for (const name of ['query', 'purgeExpired', 'flush']) {
      if (typeof caps[name] !== 'boolean') throw new TypeError('Storage method capabilities must be boolean');
    }
    choice(caps.tenantIsolation, ['none']);
    choice(caps.idempotency, ['none']);
  } else if (metadata.kind === 'instrumentation') {
    exactFields(caps, ['source', 'versions', 'operations', 'transactionObservation', 'excludesAuditInternals']);
    slug(caps.source);
    uniqueList(caps.versions, 16, (version) => text(version, 'Adapter source version', 80));
    uniqueList(caps.operations, OPERATIONS.length, (operation) => choice(operation, OPERATIONS), true);
    choice(caps.transactionObservation, ['none', 'statement']);
    if (caps.excludesAuditInternals !== true) throw new TypeError('Instrumentation must exclude audit internals');
  } else {
    // Contract v1 is a boundary draft, not the Level 4 durable delivery contract.
    exactFields(caps, ['buffering', 'retry', 'reconciliation']);
    choice(caps.buffering, ['none', 'volatile']);
    if (caps.retry !== false || caps.reconciliation !== false) throw new TypeError('Delivery recovery capabilities are not defined in contract v1');
  }
  return deepFreeze(metadata);
}

function dataProperty(adapter, name) {
  let current = adapter;
  for (let depth = 0; current !== null && depth < 16; depth++) {
    const descriptor = Object.getOwnPropertyDescriptor(current, name);
    if (descriptor) {
      if (!Object.hasOwn(descriptor, 'value')) throw new TypeError('Adapter contract properties cannot be accessors');
      return descriptor.value;
    }
    current = Object.getPrototypeOf(current);
  }
  if (current !== null) throw new RangeError('Adapter prototype chain is too deep');
  return undefined;
}

// Deliberately opt-in: the legacy append-only transport remains supported.
// Inspect selected descriptors only; clients/credentials/functions stay untouched.
function inspectAdapter(adapter, expectedKind) {
  assertRecord(adapter, 'Adapter');
  if (expectedKind !== undefined) choice(expectedKind, KINDS);
  const metadata = validateAdapterMetadata(dataProperty(adapter, 'adapterMetadata'));
  if (expectedKind !== undefined && expectedKind !== metadata.kind) throw new TypeError('Adapter contract kind mismatch');
  const required = metadata.kind === 'storage' ? ['append'] : metadata.kind === 'instrumentation' ? ['start', 'stop'] : ['deliver', 'flush', 'close'];
  for (const name of required) {
    if (typeof dataProperty(adapter, name) !== 'function') throw new TypeError('Adapter is missing a required contract method');
  }
  if (metadata.kind === 'storage') {
    for (const name of ['query', 'purgeExpired', 'flush']) {
      const method = dataProperty(adapter, name);
      if (metadata.capabilities[name] ? typeof method !== 'function' : method !== undefined) {
        throw new TypeError('Storage capability does not match its method');
      }
    }
  }
  return metadata;
}

module.exports = { ADAPTER_CONTRACT_VERSION, validateAdapterMetadata, inspectAdapter };
