'use strict';

const { snapshotJson, deepFreeze } = require('./validation');
const { optionsFor } = require('./options');

// Only the library's own readers run here. Never enumerate a caller's registry,
// invoke user handlers or expose names, policy contents or queue identities.
const readers = new WeakMap();

function trackCapacity(target, kind, read) {
  readers.set(target, { kind, read });
  return target;
}

function inspectAuditCapacity(target, options = {}) {
  const { warnAtPercent = 80 } = optionsFor(options, ['warnAtPercent'], 'Capacity inspection');
  if (!Number.isInteger(warnAtPercent) || warnAtPercent < 1 || warnAtPercent > 100) {
    throw new RangeError('warnAtPercent must be an integer from 1 to 100');
  }
  const source = readers.get(target);
  if (!source) throw new TypeError('Expected an AuditWeaver registry, logger or logger factory');
  const metrics = {};
  let warning = false;
  for (const [name, [used, limit]] of Object.entries(source.read())) {
    const near = used * 100 >= limit * warnAtPercent;
    metrics[name] = { used, limit, remaining: limit - used, warning: near };
    warning ||= near;
  }
  return deepFreeze({ kind: source.kind, warning, metrics });
}

function capacityError(code, metric, actual, limit, message, ErrorType = RangeError) {
  return Object.assign(new ErrorType(message), { code, metric, actual, limit, excess: actual - limit });
}

function snapshotCapacity(input, options, code) {
  const counts = {
    exceeded(metric, actual, limit, message) {
      return capacityError(code, metric, actual, limit, message);
    }
  };
  const value = snapshotJson(input, options, counts);
  return { value, bytes: counts.bytes, nodes: counts.nodes };
}

module.exports = { trackCapacity, inspectAuditCapacity, capacityError, snapshotCapacity };
