'use strict';
const { evidenceAccess } = require('./evidence-access');
const { optionsFor } = require('./options');

const { AsyncLocalStorage } = require('node:async_hooks');
const { types } = require('node:util');
const { bindArchive } = require('./archive');
const { dsrWriter } = require('./dsr');
const { controlReport } = require('./controls/report');
const { exportTenantStream } = require('./export');
const { AuditLogger } = require('./logger');
const { snapshotJson, deepFreeze, text } = require('./validation');
const { validateFilters } = require('./transports/shared');

// Captured methods avoid a subclass or per-instance wrapper changing the trusted binding.
const loggerLog = AuditLogger.prototype.log;
const loggerQuery = AuditLogger.prototype.query;
const loggerCheckpoint = AuditLogger.prototype.getCheckpoint;
const promiseThen = Promise.prototype.then;
const CONTEXT_FIELDS = new Set(['tenantId', 'actor', 'correlationId']);
const ACTOR_FIELDS = new Set(['type', 'id', 'role']);
const OVERRIDE_FIELDS = new Set(['tenantId', 'actor', 'correlationId']);
const UNSAFE_FIELDS = new Set(['__proto__', 'prototype', 'constructor']);
const MAX_QUERY_BYTES = 8 * 1024 * 1024;
const DETACHED = new WeakMap();

function dataRecord(value, allowed, required) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new TypeError('Audit context input must be a plain data object');
  }
  const fields = Reflect.ownKeys(value);
  for (const field of fields) {
    const descriptor = Object.getOwnPropertyDescriptor(value, field);
    if (typeof field !== 'string' || UNSAFE_FIELDS.has(field) || (allowed && !allowed.has(field)) ||
      !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || descriptor.value === undefined) {
      throw new TypeError('Audit context input contains an unsupported field');
    }
  }
  if (required && required.some((field) => !Object.hasOwn(value, field))) {
    throw new TypeError('Audit context is missing required identity fields');
  }
  return value;
}

function normalizeContext(input) {
  dataRecord(input, CONTEXT_FIELDS, [...CONTEXT_FIELDS]);
  dataRecord(input.actor, ACTOR_FIELDS, ['type', 'id']);
  const actor = {
    type: text(input.actor.type, 'actor.type', 100),
    id: text(input.actor.id, 'actor.id', 200)
  };
  if (Object.hasOwn(input.actor, 'role')) actor.role = text(input.actor.role, 'actor.role', 200);
  const context = {
    tenantId: text(input.tenantId, 'tenantId', 200),
    actor,
    correlationId: text(input.correlationId, 'correlationId', 200)
  };
  return deepFreeze(context);
}

function sameIdentity(left, right) {
  return left.tenantId === right.tenantId && left.actor.type === right.actor.type &&
    left.actor.id === right.actor.id && left.actor.role === right.actor.role &&
    left.correlationId === right.correlationId;
}

function requireScope(storage) {
  const scope = storage.getStore();
  if (!scope) throw new Error('No active trusted audit context');
  for (let current = scope; current; current = current.parent) {
    if (!current.active) throw new Error('Trusted audit context has expired');
  }
  return scope;
}

function rejectOverrides(input, fields = OVERRIDE_FIELDS) {
  // Inspect every own key before snapshotting so hidden/undefined overrides cannot disappear.
  if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input)) {
    throw new TypeError('Bound audit input must be a plain data object');
  }
  for (const field of Reflect.ownKeys(input)) {
    if (fields.has(field)) throw new TypeError('Bound audit identity cannot be supplied or overridden');
  }
  return dataRecord(input);
}

function preparedInput(input) {
  rejectOverrides(input);
  const operationDescriptor = Object.getOwnPropertyDescriptor(input, 'operation');
  if (operationDescriptor?.value != null) rejectOverrides(operationDescriptor.value, new Set(['correlationId']));
  return snapshotJson(input, { rejectUnsafeKeys: true });
}

function rejectsThenable(result) {
  if (!result || !['object', 'function'].includes(typeof result)) return false;
  if (types.isProxy(result)) return true;
  let current = result;
  for (let depth = 0; current && depth < 16; depth++) {
    if (Object.getOwnPropertyDescriptor(current, 'then')) return true;
    current = Object.getPrototypeOf(current);
  }
  return current !== null;
}

function createAuditContext() {
  if (arguments.length) throw new TypeError("createAuditContext takes no options");
  const storage = new AsyncLocalStorage();
  function exporter(logger, options, streaming, allowAudit = true) {
    const {authorize,keys,accessAudit}=optionsFor(options,allowAudit ? ['authorize','keys','accessAudit'] : ['authorize','keys'],'Exporter');
    if (typeof authorize !== 'function' || !keys) throw new TypeError('Export requires authorization and verification keys');
    const reader = api.bind(logger);
    const audit = accessAudit === undefined ? null :
      evidenceAccess(logger, accessAudit, authorize, 'audit.evidence.exported', () => requireScope(storage));
    return async (options, write) => {
      const scope = requireScope(storage);
      if (streaming && typeof write !== 'function') throw new TypeError('A streaming export requires a destination callback');
      dataRecord(options, new Set(['expectedCheckpoint', 'format', 'maxEvents', 'maxBytes']), ['expectedCheckpoint']);
      const request = deepFreeze(snapshotJson(options, {maxBytes:2048, rejectUnsafeKeys:true}));
      if (audit) return audit(scope.context, request, check => {
        const guarded = {async query(filters) {
          check();
          const rows = await reader.query(filters);
          check();
          return rows;
        }};
        return exportTenantStream(guarded, {...request, tenantId:scope.context.tenantId, keys},
          streaming ? async chunk => { check(); await write(chunk); check(); } : undefined);
      });
      if (await authorize(scope.context, request) !== true) throw new Error('Tenant export denied');
      requireScope(storage);
      const result = await exportTenantStream(reader, {...request, tenantId:scope.context.tenantId, keys}, streaming ? write : undefined);
      requireScope(storage);
      return result;
    };
  }
  const api = {
    run(input, callback) {
      if (typeof callback !== 'function') throw new TypeError('Audit context callback must be a function');
      const parent = storage.getStore();
      if (parent) requireScope(storage);
      const context = normalizeContext(input);
      if (parent && !sameIdentity(parent.context, context)) {
        throw new Error('Nested audit context cannot switch trusted identity');
      }
      const scope = { context, parent, active: true };
      let result;
      try {
        result = storage.run(scope, callback);
        if (types.isPromise(result)) {
          return promiseThen.call(result,
            (value) => { scope.active = false; return value; },
            (error) => { scope.active = false; throw error; });
        }
        if (rejectsThenable(result)) throw new TypeError('Audit context callbacks must return synchronous values or native promises');
      } catch (error) {
        scope.active = false;
        throw error;
      }
      scope.active = false;
      return result;
    },
    current() { return requireScope(storage).context; },
    bindArchiver(logger,options) {
      const {authorize,keys,destination}=optionsFor(options,['authorize','keys','destination'],'Archiver');
      return bindArchive(exporter(logger,{authorize,keys},true),destination);
    },
    bindDsrWriter(logger,options) {
      const {authorize}=optionsFor(options,['authorize'],'DSR writer');
      return dsrWriter({authorize,current:api.current,write:api.bind(logger).log});
    },
    bindControlReporter(logger, options) {
      const exportRows = exporter(logger, options, false, false);
      return async (request, configuration) => {
        dataRecord(configuration, new Set(['asOf','since','policies']), ['asOf','since','policies']);
        const config = snapshotJson(configuration, {maxBytes:4096, rejectUnsafeKeys:true});
        dataRecord(request, new Set(['expectedCheckpoint','maxEvents','maxBytes']), ['expectedCheckpoint']);
        const result = await exportRows(request);
        requireScope(storage);
        return controlReport(result, config);
      };
    },
    bindExporter(logger, options) { return exporter(logger, options, false); },
    bindStreamExporter(logger, options) { return exporter(logger, options, true); },
    bind(logger, options = undefined) {
      if (!logger || typeof logger !== 'object' || types.isProxy(logger) || Object.getPrototypeOf(logger) !== AuditLogger.prototype) {
        throw new TypeError('Trusted audit binding requires a direct AuditLogger instance');
      }
      // The intrinsic private-field access also rejects objects with a forged prototype.
      loggerCheckpoint.call(logger);
      let audit;
      if (options !== undefined) {
        const {accessAudit, authorize} = optionsFor(options, ['accessAudit', 'authorize'], 'Bound query');
        audit = evidenceAccess(logger, accessAudit, authorize, 'audit.evidence.queried', () => requireScope(storage));
      }
      async function read(safe, tenantId) {
        const records = await loggerQuery.call(logger, { ...safe, tenantId });
        requireScope(storage);
        if (!Array.isArray(records)) throw new TypeError('Bound audit query returned an invalid result');
        const snapshot = snapshotJson(records, { maxBytes: MAX_QUERY_BYTES, maxNodes: 200000, rejectUnsafeKeys: true });
        for (const record of snapshot) {
          if (!record || typeof record !== 'object' || Array.isArray(record) || !Object.hasOwn(record, 'tenantId') ||
            record.tenantId !== tenantId) {
            throw new Error('Bound audit query returned data outside its tenant scope');
          }
        }
        return deepFreeze(snapshot);
      }
      const bound = {
        async log(input) {
          const scope = requireScope(storage);
          const safe = preparedInput(input);
          // Only this module supplies authority-bearing fields to the actual logger.
          const event = await loggerLog.call(logger, { ...safe, tenantId: scope.context.tenantId,
            actor: scope.context.actor, correlationId: scope.context.correlationId });
          requireScope(storage);
          return event;
        },
        async query(filters = {}) {
          const scope = requireScope(storage);
          rejectOverrides(filters, new Set(['tenantId']));
          const safe = validateFilters(filters);
          if (audit) return audit(scope.context, Object.freeze(safe), () => read(safe, scope.context.tenantId));
          return read(safe, scope.context.tenantId);
        }
      };
      return Object.freeze(bound);

    }
  };
  const frozen = Object.freeze(api);
  DETACHED.set(frozen, (input, callback) => storage.exit(() => frozen.run(input, callback)));
  return frozen;
}

function runDetachedContext(context, input, callback) {
  const runner = DETACHED.get(context);
  return runner ? runner(input, callback) : context.run(input, callback);
}

module.exports = { createAuditContext, runDetachedContext, normalizeContext };
