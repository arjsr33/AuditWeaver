'use strict';

const { snapshotJson, deepFreeze, text } = require('./validation');

const KINDS = ['create', 'read', 'update', 'delete', 'bulk', 'authentication', 'authorization', 'permission_change', 'admin', 'export', 'share'];
const PHASES = ['attempt', 'statement', 'commit', 'rollback', 'unknown'];
const RESULTS = ['success', 'failure', 'denied', 'error', 'unknown'];
const SENSITIVITIES = ['public', 'internal', 'confidential', 'restricted'];
const FIELDS = ['kind', 'phase', 'result', 'occurredAt', 'id', 'sourceId', 'transactionId', 'sensitivity', 'dataCategories', 'changes', 'bulk'];

function record(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new TypeError('Operation fields must be plain objects');
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string' || !fields.includes(key)) throw new TypeError('Unknown operation field');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!Object.hasOwn(descriptor, 'value')) throw new TypeError('Operation fields cannot contain accessors');
    if (!descriptor.enumerable || descriptor.value === undefined) throw new TypeError('Operation fields must have enumerable defined values');
  }
}

function choice(value, values) {
  if (!values.includes(value)) throw new TypeError('Invalid operation enumeration');
  return value;
}

function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/u.test(value)) {
    throw new TypeError('Operation occurrence time requires an explicit timezone');
  }
  const [year, month, day, hour, minute, second] = value.slice(0, 19).split(/[-T:]/u).map(Number);
  const calendar = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  const date = new Date(value);
  if (calendar.getUTCFullYear() !== year || calendar.getUTCMonth() !== month - 1 || calendar.getUTCDate() !== day ||
    calendar.getUTCHours() !== hour || calendar.getUTCMinutes() !== minute || calendar.getUTCSeconds() !== second ||
    !Number.isFinite(date.getTime()) || date.getUTCFullYear() < 1000 || date.getUTCFullYear() > 9999) throw new TypeError('Invalid operation occurrence time');
  return date.toISOString();
}

function slug(value) {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/u.test(value) || value.length > 64 ||
    ['constructor', 'prototype'].includes(value)) throw new TypeError('Invalid operation data category');
  return value;
}

function path(value) {
  if (typeof value !== 'string' || value.length > 200) throw new TypeError('Invalid operation field path');
  const parts = value.split('.');
  if (parts.length > 12 || parts.some((part) => !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/u.test(part) ||
    ['__proto__', 'prototype', 'constructor'].includes(part))) throw new TypeError('Invalid operation field path');
  return value;
}

function list(value, max, validate) {
  if (!Array.isArray(value) || value.length > max) throw new TypeError('Invalid operation list');
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') continue;
    if (typeof key !== 'string' || !/^(0|[1-9][0-9]*)$/u.test(key)) throw new TypeError('Invalid operation list property');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!Object.hasOwn(descriptor, 'value')) throw new TypeError('Operation lists cannot contain accessors');
  }
  const result = [];
  for (let index = 0; index < value.length; index++) {
    if (!Object.hasOwn(value, index)) throw new TypeError('Operation lists cannot be sparse');
    result.push(validate(value[index]));
  }
  if (new Set(result).size !== result.length) throw new TypeError('Operation lists must be unique');
  return result;
}

/** Normalize explicit caller operation facts; never observes or infers a transaction outcome. */
function normalizeOperation(raw, outcomeResult) {
  if (raw === undefined) return undefined;
  record(raw, FIELDS);
  if (Object.hasOwn(raw, 'changes')) {
    record(raw.changes, ['fields']);
    list(raw.changes.fields, 100, path);
  }
  if (Object.hasOwn(raw, 'bulk')) record(raw.bulk, ['kind', 'count']);
  if (Object.hasOwn(raw, 'dataCategories')) list(raw.dataCategories, 32, slug);
  const safe = snapshotJson(raw, { maxBytes: 16384, maxDepth: 8, maxNodes: 1024, rejectUnsafeKeys: true });
  const kind = choice(safe.kind, KINDS);
  const phase = choice(safe.phase, PHASES);
  const result = choice(safe.result, RESULTS);
  if (outcomeResult !== undefined && (choice(outcomeResult, RESULTS) !== result)) throw new TypeError('Operation result contradicts outcome.result');
  if (['attempt', 'unknown'].includes(phase) && result !== 'unknown') throw new TypeError('Unresolved operation phases require an unknown result');
  const normalized = { kind, phase, result, occurredAt: timestamp(safe.occurredAt) };
  for (const field of ['id', 'sourceId', 'transactionId']) {
    if (Object.hasOwn(safe, field)) normalized[field] = text(safe[field], 'operation identifier', 200);
  }
  if (phase === 'commit' || phase === 'rollback') {
    if (!normalized.transactionId) throw new TypeError('Transaction outcomes require a transaction identifier');
    if (result !== (phase === 'commit' ? 'success' : 'failure')) throw new TypeError('Transaction phase contradicts operation result');
  }
  if (Object.hasOwn(safe, 'sensitivity')) normalized.sensitivity = choice(safe.sensitivity, SENSITIVITIES);
  if (kind === 'read' && !['confidential', 'restricted'].includes(normalized.sensitivity)) throw new TypeError('Read evidence requires an explicit sensitive classification');
  if (Object.hasOwn(safe, 'dataCategories')) normalized.dataCategories = list(safe.dataCategories, 32, slug);
  if (Object.hasOwn(safe, 'changes')) normalized.changes = { fields: list(safe.changes.fields, 100, path) };
  if (kind === 'bulk') {
    if (!safe.bulk) throw new TypeError('Bulk evidence requires a bounded summary');
    const bulkKind = choice(safe.bulk.kind, ['create', 'read', 'update', 'delete', 'mixed']);
    if (!Number.isSafeInteger(safe.bulk.count) || safe.bulk.count < 0 || safe.bulk.count > 1000000) throw new TypeError('Invalid operation bulk count');
    normalized.bulk = { kind: bulkKind, count: safe.bulk.count };
    if (bulkKind === 'read' && !['confidential', 'restricted'].includes(normalized.sensitivity)) throw new TypeError('Read evidence requires an explicit sensitive classification');
  } else if (Object.hasOwn(safe, 'bulk')) throw new TypeError('Bulk summary requires the bulk operation kind');
  return deepFreeze(normalized);
}

module.exports = { normalizeOperation };
