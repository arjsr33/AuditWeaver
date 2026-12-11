'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { types } = require('node:util');
const { deepFreeze, text } = require('../validation');
const { validateAdapterMetadata } = require('../contracts');

const CLIENT_VERSION = '6.19.3';
const WRITES = Object.freeze({ create: 'create', update: 'update', delete: 'delete' });
const READS = new Set(['findUnique', 'findFirst', 'findMany']);
const OPTIONS = new Set(['clientVersion', 'models', 'excludedModels', 'captureReads', 'readSensitivity', 'sourceId', 'onAuditError']);

class PrismaAuditError extends Error {
  constructor(code = 'AUDIT_PRISMA_WRITE_FAILED') {
    super(code === 'AUDIT_PRISMA_RECURSION' ? 'Audit emission cannot execute another monitored Prisma operation' :
      'Prisma statement completed but audit emission failed; reconcile the business result before retrying');
    this.name = 'PrismaAuditError';
    this.code = code;
  }
}

function configuration(options) {
  if (!options || typeof options !== 'object' || types.isProxy(options) || Array.isArray(options) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(options))) throw new TypeError('Prisma audit options must be a plain data object');
  for (const name of Reflect.ownKeys(options)) {
    const field = Object.getOwnPropertyDescriptor(options, name);
    if (!OPTIONS.has(name) || !field.enumerable || !Object.hasOwn(field, 'value') || field.value === undefined) {
      throw new TypeError('Prisma audit options contain an unsupported field');
    }
  }
  if (options.clientVersion !== CLIENT_VERSION) throw new TypeError('Prisma audit extension requires client version 6.19.3');
  if (typeof options.onAuditError !== 'function') throw new TypeError('Prisma audit extension requires onAuditError for sanitized failure reporting');
  const lists = {};
  for (const name of ['models', 'excludedModels']) {
    const list = options[name];
    if (!Array.isArray(list) || types.isProxy(list) || !list.length || list.length > 64) {
      throw new TypeError('Prisma model lists must contain 1–64 unique bounded model names');
    }
    for (const field of Reflect.ownKeys(list)) {
      if (field === 'length') continue;
      const descriptor = Object.getOwnPropertyDescriptor(list, field);
      if (typeof field !== 'string' || !/^(0|[1-9][0-9]*)$/u.test(field) ||
        !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Prisma model lists must contain plain data entries');
    }
    const copy = [];
    for (let index = 0; index < list.length; index++) {
      const descriptor = Object.getOwnPropertyDescriptor(list, String(index));
      const model = descriptor?.value;
      if (typeof model !== 'string' || !/^[A-Za-z][A-Za-z0-9_]{0,63}$/u.test(model)) throw new TypeError('Invalid Prisma model name');
      copy.push(model);
    }
    if (new Set(copy).size !== copy.length) throw new TypeError('Prisma model lists must be unique');
    lists[name] = copy;
  }
  if (lists.models.some((model) => lists.excludedModels.includes(model) || /audit|outbox/iu.test(model))) {
    throw new TypeError('Audit and outbox models cannot be included in Prisma capture');
  }
  if (options.captureReads !== undefined && typeof options.captureReads !== 'boolean') throw new TypeError('captureReads must be boolean');
  if (options.captureReads === true ? !['confidential', 'restricted'].includes(options.readSensitivity) : options.readSensitivity !== undefined) {
    throw new TypeError('Opted-in Prisma reads require explicit confidential or restricted sensitivity');
  }
  return { ...lists, captureReads: options.captureReads === true, readSensitivity: options.readSensitivity,
    sourceId: text(options.sourceId ?? 'prisma', 'Prisma audit sourceId', 200), onAuditError: options.onAuditError };
}

/** Statement observations for Prisma 6.19.3 only; no arguments, results or driver errors are captured. */
function createPrismaAuditExtension(emit, options) {
  if (typeof emit !== 'function') throw new TypeError('Prisma audit extension requires a trusted event emitter');
  const config = configuration(options);
  const models = new Set(config.models);
  const excluded = new Set(config.excludedModels);
  const emission = new AsyncLocalStorage();
  const metadata = validateAdapterMetadata({ contractVersion: 1, kind: 'instrumentation', name: 'prisma', capabilities: {
    source: 'prisma', versions: [CLIENT_VERSION], operations: ['create', 'update', 'delete', ...(config.captureReads ? ['read'] : [])],
    transactionObservation: 'statement', excludesAuditInternals: true
  } });

  async function reportFailure(model, operation, businessResult) {
    try {
      await emission.run(true, () => config.onAuditError(deepFreeze({ code: 'AUDIT_PRISMA_WRITE_FAILED', model, operation, businessResult })));
    } catch {
      process.emitWarning('Prisma audit failure callback failed', { code: 'AUDIT_PRISMA_ERROR_HANDLER_FAILED' });
    }
  }

  const hook = async ({ model, operation, args, query }) => {
    const kind = Object.hasOwn(WRITES, operation) ? WRITES[operation] : config.captureReads && READS.has(operation) ? 'read' : undefined;
    if (!models.has(model) || excluded.has(model) || !kind) return query(args);
    if (emission.getStore()) throw new PrismaAuditError('AUDIT_PRISMA_RECURSION');
    let result;
    let businessError;
    let failed = false;
    try { result = await query(args); } catch (error) { failed = true; businessError = error; }
    const businessResult = failed ? 'error' : 'success';
    const event = deepFreeze({
      eventType: failed ? 'prisma.statement.failed' : 'prisma.statement.succeeded', action: operation,
      classification: kind === 'read' ? 'data_access' : 'general', resource: { type: model },
      operation: { kind, phase: 'statement', result: businessResult, occurredAt: new Date().toISOString(), sourceId: config.sourceId,
        ...(kind === 'read' ? { sensitivity: config.readSensitivity } : {}) },
      outcome: { result: businessResult, ...(failed ? { reasonCode: 'prisma_query_failed' } : {}) },
      metadata: { adapter: 'prisma', clientVersion: CLIENT_VERSION, operation }
    });
    try {
      await emission.run(true, async () => {
        const acknowledgement = emit(event);
        if (!types.isPromise(acknowledgement)) throw new TypeError('Prisma audit emitter must return a native Promise');
        await acknowledgement;
      });
    } catch {
      await reportFailure(model, operation, businessResult);
      if (!failed) throw new PrismaAuditError();
    }
    if (failed) throw businessError;
    return result;
  };

  const extension = { name: `auditweaver-prisma-${CLIENT_VERSION}`, query: { $allModels: { $allOperations: hook } } };
  // Metadata describes the extension's coverage; it does not add lifecycle methods to Prisma.
  Object.defineProperty(extension, 'adapterMetadata', { value: metadata, enumerable: false });
  return extension;
}

module.exports = { createPrismaAuditExtension, PrismaAuditError };
