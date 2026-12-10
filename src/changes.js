'use strict';

const { types } = require('node:util');
const { deepFreeze } = require('./validation');
const { canonicalStringify } = require('./integrity');
const { isMandatorySecretKey, isPseudonymizedKey } = require('./redaction');

const UNSAFE = new Set(['__proto__', 'prototype', 'constructor']);

function record(value, allowed) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new TypeError('Selected changes require plain data objects');
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string' || UNSAFE.has(key) || (allowed && !allowed.includes(key))) throw new TypeError('Unsupported selected-change field');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || descriptor.value === undefined) throw new TypeError('Selected changes cannot contain accessors or hidden/undefined fields');
  }
}

function path(value) {
  if (typeof value !== 'string' || value.length > 200) throw new TypeError('Invalid selected-change path');
  const parts = value.split('.');
  if (parts.length > 12 || parts.some((part) => !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/u.test(part) || UNSAFE.has(part) || isMandatorySecretKey(part))) throw new TypeError('Invalid or protected selected-change path');
  return value;
}

function projectionKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z][A-Za-z0-9_]{0,63}$/u.test(value) || UNSAFE.has(value) || isMandatorySecretKey(value) ||
    ['before', 'after', 'beforevalue', 'aftervalue'].includes(value.replace(/[^a-z0-9]/giu, '').toLowerCase())) throw new TypeError('Invalid selected-change projection key');
  return value;
}

function directives(value) {
  if (!Array.isArray(value) || types.isProxy(value) || value.length > 100) throw new TypeError('Selected changes require at most 100 fields');
  for (const key of Reflect.ownKeys(value)) {
    if (key === 'length') continue;
    if (typeof key !== 'string' || !/^(0|[1-9][0-9]*)$/u.test(key)) throw new TypeError('Invalid selected-change list property');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Selected-change lists cannot contain accessors');
  }
  const fields = [];
  for (let index = 0; index < value.length; index++) {
    if (!Object.hasOwn(value, index)) throw new TypeError('Selected-change lists cannot be sparse');
    const field = value[index]; record(field, ['path', 'key', 'capture']);
    projectionKey(field.key);
    const capture = field.capture ?? 'names';
    if (!['names', 'value'].includes(capture)) throw new TypeError('Invalid selected-change capture mode');
    fields.push({ path: path(field.path), key: field.key, capture });
  }
  if (new Set(fields.map((field) => field.key)).size !== fields.length || new Set(fields.map((field) => field.path)).size !== fields.length) throw new TypeError('Selected-change paths and keys must be unique');
  return fields;
}

function reader() {
  let nodes = 0;
  let bytes = 0;
  const visiting = new Set();
  function snapshot(value, depth = 0) {
    if (++nodes > 10000 || depth > 12) throw new RangeError('Selected-change input is too complex');
    if (value === null || typeof value === 'boolean') return value;
    if (typeof value === 'number' && Number.isFinite(value)) return Object.is(value, -0) ? 0 : value;
    if (typeof value === 'string') {
      bytes += Buffer.byteLength(value);
      if (bytes > 262144) throw new RangeError('Selected-change input exceeds its byte bound');
      return value;
    }
    if (!value || typeof value !== 'object' || types.isProxy(value)) throw new TypeError('Selected-change input must be JSON-safe');
    if (value instanceof Date) {
      if (Object.getPrototypeOf(value) !== Date.prototype || !Number.isFinite(Date.prototype.getTime.call(value))) throw new TypeError('Invalid selected-change date');
      return Date.prototype.toISOString.call(value);
    }
    if (visiting.has(value)) throw new TypeError('Selected-change input cannot contain cycles');
    const array = Array.isArray(value);
    if (!array && ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new TypeError('Selected-change objects must be plain');
    if (array && value.length > 1000) throw new RangeError('Selected-change arrays exceed their summary bound');
    const keys = Reflect.ownKeys(value);
    if (keys.length > 1001) throw new RangeError('Selected-change object is too broad');
    visiting.add(value);
    const safe = array ? [] : {};
    for (const key of keys) {
      if (array && key === 'length') continue;
      if (typeof key !== 'string' || UNSAFE.has(key)) throw new TypeError('Unsafe selected-change property');
      // A secret container is excluded before its value or descendants are inspected.
      if (isMandatorySecretKey(key)) continue;
      if (array && !/^(0|[1-9][0-9]*)$/u.test(key)) throw new TypeError('Selected-change arrays cannot contain named properties');
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || descriptor.value === undefined) throw new TypeError('Selected-change input cannot contain accessors or hidden/undefined fields');
      bytes += Buffer.byteLength(key);
      if (bytes > 262144) throw new RangeError('Selected-change input exceeds its byte bound');
      safe[key] = snapshot(descriptor.value, depth + 1);
    }
    if (array && safe.length !== value.length) throw new TypeError('Selected-change arrays cannot be sparse');
    if (array) for (let index = 0; index < value.length; index++) if (!Object.hasOwn(safe, index)) throw new TypeError('Selected-change arrays cannot be sparse');
    visiting.delete(value);
    return safe;
  }
  return (source, selected) => {
    if (source === undefined) return { present: false };
    let current = source;
    for (const part of selected.split('.')) {
      if (!current || typeof current !== 'object') return { present: false };
      if (types.isProxy(current) || Array.isArray(current)) throw new TypeError('Selected paths cannot traverse arrays or proxies');
      if (![Object.prototype, null].includes(Object.getPrototypeOf(current))) throw new TypeError('Selected paths require plain objects');
      const descriptor = Object.getOwnPropertyDescriptor(current, part);
      if (!descriptor) return { present: false };
      if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || descriptor.value === undefined) throw new TypeError('Selected paths cannot contain accessors or hidden/undefined values');
      current = descriptor.value;
    }
    return { present: true, value: snapshot(current) };
  };
}

/** Prepare only selected facts; matched logger policy remains the authority for persistence. */
function prepareSelectedChanges(raw, options = {}) {
  record(raw, ['kind', 'before', 'after', 'fields', 'bulk']);
  record(options, ['allowValueCapture']);
  if (options.allowValueCapture !== undefined && typeof options.allowValueCapture !== 'boolean') throw new TypeError('Selected-change value opt-in must be boolean');
  if (!['create', 'update', 'delete', 'bulk'].includes(raw.kind)) throw new TypeError('Invalid selected-change operation kind');
  const fields = directives(raw.fields);
  if (fields.some((field) => field.capture === 'value') && options.allowValueCapture !== true) throw new TypeError('Selected scalar values require explicit preparation opt-in');
  const changes = { fields: [] };
  const selectedChanges = {};
  if (raw.kind === 'bulk') {
    if (Object.hasOwn(raw, 'before') || Object.hasOwn(raw, 'after') || fields.some((field) => field.capture !== 'names')) throw new TypeError('Bulk changes support declared field names and counts only');
    record(raw.bulk, ['kind', 'count']);
    if (!['create', 'update', 'delete', 'mixed'].includes(raw.bulk.kind) || !Number.isSafeInteger(raw.bulk.count) || raw.bulk.count < 0 || raw.bulk.count > 1000000) throw new TypeError('Invalid selected-change bulk summary');
    changes.fields = fields.map((field) => field.path);
    const bulk = { kind: raw.bulk.kind, count: raw.bulk.count };
    return deepFreeze({ changes, data: { selectedChanges: { summary: bulk } }, bulk });
  }
  if (Object.hasOwn(raw, 'bulk')) throw new TypeError('Bulk summaries require the bulk operation kind');
  if (raw.kind === 'create' && (Object.hasOwn(raw, 'before') || !Object.hasOwn(raw, 'after'))) throw new TypeError('Create changes require only an after snapshot');
  if (raw.kind === 'delete' && (Object.hasOwn(raw, 'after') || !Object.hasOwn(raw, 'before'))) throw new TypeError('Delete changes require only a before snapshot');
  if (raw.kind === 'update' && (!Object.hasOwn(raw, 'before') || !Object.hasOwn(raw, 'after'))) throw new TypeError('Update changes require both snapshots; missing preimages cannot be inferred');
  for (const source of ['before', 'after']) if (Object.hasOwn(raw, source)) {
    const value = raw[source];
    if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new TypeError('Selected-change snapshots must be plain objects');
  }
  const read = reader();
  for (const field of fields) {
    const prior = read(raw.before, field.path);
    const next = read(raw.after, field.path);
    const scalar = [prior, next].every((value) => !value.present || value.value === null || typeof value.value !== 'object');
    if (field.capture === 'value' && !scalar) throw new TypeError('Selected value capture requires scalar leaves; arrays/objects are summaries only');
    if (field.capture === 'value' && [prior, next].some((value) => value.present && typeof value.value === 'string' && value.value.length > 512)) throw new RangeError('Selected scalar strings exceed the capture bound');
    if ((!prior.present && !next.present) || (prior.present && next.present && canonicalStringify(prior.value) === canonicalStringify(next.value))) continue;
    changes.fields.push(field.path);
    const detail = { path: field.path, change: !prior.present ? 'added' : !next.present ? 'removed' : 'updated',
      priorPresent: prior.present, nextPresent: next.present };
    if (Array.isArray(prior.value)) detail.priorCount = prior.value.length;
    if (Array.isArray(next.value)) detail.nextCount = next.value.length;
    if (field.capture === 'value') {
      if (prior.present) detail.prior = prior.value;
      if (next.present) detail.next = next.value;
    }
    selectedChanges[field.key] = detail;
  }
  return deepFreeze({ changes, data: { selectedChanges } });
}

/** Validate reserved source facts before renaming can weaken foundation privacy rules. */
function guardSelectedChanges(data, redactionOptions = {}) {
  if (!data || typeof data !== 'object') return;
  if (types.isProxy(data)) throw new TypeError('Selected changes cannot use proxies');
  const descriptor = Object.getOwnPropertyDescriptor(data, 'selectedChanges');
  if (!descriptor) return;
  if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Selected changes cannot use accessors');
  const selected = descriptor.value;
  record(selected);
  const keys = Object.keys(selected);
  if (keys.length > 100) throw new RangeError('Selected-change entry count exceeds its bound');
  if (!redactionOptions || typeof redactionOptions !== 'object' || types.isProxy(redactionOptions)) throw new TypeError('Invalid selected-change privacy options');
  const normalize = (key) => key.replace(/[^a-z0-9]/giu, '').toLowerCase();
  function configured(name) {
    const field = Object.getOwnPropertyDescriptor(redactionOptions, name);
    if (!field) return [];
    if (!Object.hasOwn(field, 'value') || !Array.isArray(field.value) || types.isProxy(field.value) || field.value.length > 1000) throw new TypeError('Invalid selected-change privacy key rules');
    const result = [];
    for (let index = 0; index < field.value.length; index++) {
      const item = Object.getOwnPropertyDescriptor(field.value, index);
      if (!item || !Object.hasOwn(item, 'value') || typeof item.value !== 'string' || !item.value) throw new TypeError('Invalid selected-change privacy key rules');
      result.push(normalize(item.value));
    }
    return result;
  }
  const denied = new Set([...configured('redactKeys'), ...configured('hashKeys')]);
  if (keys.length === 1 && keys[0] === 'summary' && !Object.hasOwn(selected.summary, 'path')) {
    record(selected.summary, ['kind', 'count']);
    if (!['create', 'update', 'delete', 'mixed'].includes(selected.summary.kind) || !Number.isSafeInteger(selected.summary.count) || selected.summary.count < 0 || selected.summary.count > 1000000) throw new TypeError('Invalid selected-change bulk summary');
    return;
  }
  const paths = new Set();
  for (const key of keys) {
    projectionKey(key);
    const entry = selected[key];
    record(entry, ['path', 'change', 'priorPresent', 'nextPresent', 'prior', 'next', 'priorCount', 'nextCount']);
    const selectedPath = path(entry.path);
    if (paths.has(selectedPath)) throw new TypeError('Selected-change paths must be unique');
    paths.add(selectedPath);
    if (typeof entry.priorPresent !== 'boolean' || typeof entry.nextPresent !== 'boolean' ||
      !['added', 'removed', 'updated'].includes(entry.change) ||
      (entry.change === 'added' && (entry.priorPresent || !entry.nextPresent)) ||
      (entry.change === 'removed' && (!entry.priorPresent || entry.nextPresent)) ||
      (entry.change === 'updated' && (!entry.priorPresent || !entry.nextPresent))) throw new TypeError('Invalid selected-change presence facts');
    const values = ['prior', 'next'].filter((side) => Object.hasOwn(entry, side));
    if (values.length && selectedPath.split('.').some((part) => denied.has(normalize(part)) || isPseudonymizedKey(part))) throw new TypeError('Selected source values cannot bypass configured redaction or pseudonymization');
    for (const side of values) {
      const value = entry[side];
      if (!entry[`${side}Present`] || (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) ||
        (typeof value === 'string' && value.length > 512) || (typeof value === 'number' && !Number.isFinite(value))) throw new TypeError('Selected-change values must be bounded present scalars');
    }
    for (const side of ['prior', 'next']) if (Object.hasOwn(entry, `${side}Count`)) {
      const count = entry[`${side}Count`];
      if (values.length || !entry[`${side}Present`] || !Number.isSafeInteger(count) || count < 0 || count > 1000) throw new TypeError('Invalid selected-change array summary');
    }
  }
}

module.exports = { prepareSelectedChanges, guardSelectedChanges };
