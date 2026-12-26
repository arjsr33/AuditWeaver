'use strict';
const { types } = require('node:util');

function assertRecord(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError(`${label} must be an object`);
}

function text(value, label, max = 256, optional = false) {
  if (optional && (value === undefined || value === null)) return undefined;
  // Reject log-control characters instead of allowing terminal/log injection.
  // eslint-disable-next-line no-control-regex
  if (typeof value !== 'string' || !value.trim() || value.trim() !== value || value.length > max || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new TypeError(`${label} must be a nonempty string of at most ${max} characters without control characters`);
  }
  return value;
}

// Inspect descriptors so getters and application-controlled toJSON are never invoked.
function snapshotJson(value, { maxBytes = 262144, maxDepth = 32, maxNodes = 20000, rejectUnsafeKeys = false, rejectUndefined = false } = {}) {
  const seen = new Set();
  let nodes = 0;
  let bytes = 0;
  function visit(item, depth) {
    if (++nodes > maxNodes || depth > maxDepth) throw new RangeError('Audit input is too complex');
    if (item === undefined && rejectUndefined) throw new TypeError('Undefined configuration value');
    if (item === undefined) return undefined;
    if (item === null || typeof item === 'boolean') return item;
    if (typeof item === 'number') {
      if (!Number.isFinite(item)) throw new TypeError('Audit input numbers must be finite');
      return Object.is(item, -0) ? 0 : item;
    }
    if (typeof item === 'string') {
      bytes += Buffer.byteLength(item);
      if (bytes > maxBytes) throw new RangeError('Audit input exceeds maxEventBytes');
      return item;
    }
    if (typeof item !== 'object') throw new TypeError('Audit input must contain only JSON values');
    if (types.isProxy(item)) throw new TypeError('Audit input cannot contain proxies');
    if (seen.has(item)) throw new TypeError('Audit input must not contain cycles');
    if (item instanceof Date) {
      if (Object.getPrototypeOf(item) !== Date.prototype || !Number.isFinite(Date.prototype.getTime.call(item))) throw new TypeError('Audit input contains an invalid Date');
      return Date.prototype.toISOString.call(item);
    }
    const array = Array.isArray(item);
    const proto = Object.getPrototypeOf(item);
    if (array && proto !== Array.prototype) throw new TypeError('Audit input arrays must use the default prototype');
    if (!array && proto !== Object.prototype && proto !== null) throw new TypeError('Audit input objects must be plain objects');
    if (Object.getOwnPropertySymbols(item).length) throw new TypeError('Audit input must not contain symbol keys');
    for (const key of Object.getOwnPropertyNames(item)) {
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (rejectUnsafeKeys && (!descriptor.enumerable && !(array && key === 'length') || ['__proto__', 'prototype', 'constructor'].includes(key))) throw new TypeError('Audit input contains an unsafe property');
      if (!Object.hasOwn(descriptor, 'value')) throw new TypeError('Audit input must not contain getters or setters');
    }
    if (array && item.length > maxNodes) throw new RangeError('Audit input array is too large');
    seen.add(item);
    const output = array ? [] : {};
    for (const key of Object.keys(item)) {
      if (['__proto__', 'prototype', 'constructor'].includes(key)) {
        if (rejectUnsafeKeys) throw new TypeError('Audit input contains an unsafe property');
        continue;
      }
      if (array && !/^(0|[1-9][0-9]*)$/u.test(key)) throw new TypeError('Audit arrays must not contain named properties');
      bytes += Buffer.byteLength(key);
      if (bytes > maxBytes) throw new RangeError('Audit input exceeds maxEventBytes');
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Audit input must not contain getters or setters');
      const normalized = visit(descriptor.value, depth + 1);
      if (normalized !== undefined) output[key] = normalized;
    }
    if (array) {
      for (let index = 0; index < item.length; index++) if (output[index] === undefined) output[index] = null;
    }
    seen.delete(item);
    return output;
  }
  const result = visit(value, 0);
  if (result !== undefined && Buffer.byteLength(JSON.stringify(result)) > maxBytes) throw new RangeError('Audit input exceeds maxEventBytes');
  return result;
}

function deepFreeze(value) {
  if (value && typeof value === 'object') {
    Object.freeze(value);
    for (const item of Object.values(value)) deepFreeze(item);
  }
  return value;
}

function keyBuffer(key, label = 'integrityKey') {
  if (typeof key !== 'string' && !Buffer.isBuffer(key)) throw new TypeError(`${label} must be a string or Buffer`);
  const buffer = Buffer.from(key);
  if (buffer.length < 32) throw new TypeError(`${label} must contain at least 32 bytes; use a cryptographically random secret`);
  return buffer;
}

module.exports = { assertRecord, text, snapshotJson, deepFreeze, keyBuffer };
