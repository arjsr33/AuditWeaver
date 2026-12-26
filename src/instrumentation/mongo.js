'use strict';
const { optionsFor } = require('../options');

const { AsyncLocalStorage } = require('node:async_hooks');
const { types } = require('node:util');
const { text } = require('../validation');

// The host passes only authorized business collection handles to this factory.
// The original handle and other clients stay outside its observation boundary.
function observeMongoCollection(collection, options = {}) {
  const {sourceId, allowedNamespaces, excludedNamespaces, emit, onAuditError, readSensitivity} = optionsFor(options,['sourceId', 'allowedNamespaces', 'excludedNamespaces', 'emit', 'onAuditError', 'readSensitivity'],'MongoDB instrumentation');
  const namespace = text(collection?.namespace, 'collection.namespace', 255);
  text(sourceId, 'sourceId', 200);
  if (/(audit|outbox)/iu.test(namespace.slice(namespace.indexOf('.') + 1)) || !Array.isArray(allowedNamespaces) || !Array.isArray(excludedNamespaces) ||
      !allowedNamespaces.includes(namespace) || excludedNamespaces.includes(namespace)) throw new TypeError('Collection outside configured scope');
  if (typeof emit !== 'function' || typeof onAuditError !== 'function') throw new TypeError('Mongo observation requires emit and onAuditError');
  if (readSensitivity !== undefined && !['restricted','confidential'].includes(readSensitivity)) throw new TypeError('Invalid read sensitivity');
  const emission = new AsyncLocalStorage();
  const operations = {insertOne:'create', updateOne:'update', deleteOne:'delete'};
  if (readSensitivity) operations.findOne = 'read';
  const facade = {};
  for (const [method,kind] of Object.entries(operations)) {
    if (typeof collection[method] !== 'function') throw new TypeError('Missing collection operation');
    facade[method] = async (...args) => {
      if (emission.getStore()) throw new Error('Recursive Mongo observation');
      let result, failure, failed = false;
      try { result = await collection[method](...args); }
      catch (error) { failed = true; failure = error; }
      const evidence = {kind, sourceId, phase:'statement', occurredAt:new Date().toISOString(),
        result:failed ? 'error' : (kind !== 'read' && result?.acknowledged !== true) ? 'unknown' : 'success'};
      if (kind === 'read') evidence.sensitivity = readSensitivity;
      try {
        await emission.run(true, () => {
          const recorded = emit({eventType:'mongodb.statement.observed', classification:kind === 'read' ? 'data_access' : 'general',
            operation:evidence, resource:{type:namespace}});
          if (!types.isPromise(recorded)) throw new TypeError('Mongo audit emitter must return a promise');
          return recorded;
        });
      } catch {
        try { await emission.run(true, () => onAuditError('AUDIT_MONGO_WRITE_FAILED')); }
        catch { process.emitWarning('Mongo audit error observer failed', {code:'AUDIT_MONGO_ERROR_HANDLER_FAILED'}); }
        if (!failed) throw Object.assign(new Error('Mongo statement returned but audit recording failed'),{code:'AUDIT_MONGO_WRITE_FAILED'});
      }
      if (failed) throw failure;
      return result;
    };
  }
  return Object.freeze(facade);
}
module.exports = {observeMongoCollection};
