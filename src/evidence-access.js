'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { types } = require('node:util');
const { AuditLogger, appendWitness } = require('./logger');
const { optionsFor } = require('./options');

const writing = new AsyncLocalStorage();
const { normalizeOptions } = require('./redaction');
const checkpoint = AuditLogger.prototype.getCheckpoint;
const opaque = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;

function evidenceAccess(source, config, authorize, eventType, checkScope) {
  const { logger, operatorRef, signal } = optionsFor(config, ['logger', 'operatorRef', 'signal'], 'Evidence access audit');
  if (!logger || types.isProxy(logger) || Object.getPrototypeOf(logger) !== AuditLogger.prototype) {
    throw new TypeError('Evidence access audit requires a direct AuditLogger');
  }
  checkpoint.call(logger);
  const privacy = normalizeOptions(logger.redaction);
  if (privacy.secretKeys.has('id') || privacy.personalKeys.has('id') ||
      privacy.maxStringLength < 36 || privacy.maxObjectKeys < 2) {
    throw new TypeError('Witness redaction must preserve the opaque operator ID');
  }
  if (logger === source || logger.transport === source.transport) throw new TypeError('Use a separate audit sink');
  if (typeof authorize !== 'function' || typeof operatorRef !== 'function') throw new TypeError('Access requires authorization and an operator reference');
  if (signal !== undefined && !(signal instanceof AbortSignal)) throw new TypeError('Expected an AbortSignal');

  return async (identity, request, read) => {
    if (writing.getStore()) throw new Error('Recursive evidence access');
    return writing.run(true, async () => {
      const check = () => {
        checkScope();
        if (signal?.aborted) throw new Error('Evidence access cancelled');
      };
      let id;
      try { id = await operatorRef(identity); }
      catch { throw new Error('Operator reference unavailable'); }
      if (typeof id !== 'string' || !opaque.test(id)) throw new TypeError('Expected an opaque operator UUID');
      const record = async result => {
        try {
          const event = await appendWitness(logger, {
            tenantId: identity.tenantId, eventType, classification: 'data_access',
            actor: { type: 'operator', id }, outcome: { result }
          });
          if (event.actor?.id !== id || event.tenantId !== identity.tenantId || event.outcome?.result !== result) {
            throw new Error();
          }
        } catch { throw new Error('Evidence access audit failed'); }
      };
      let allowed;
      try {
        check();
        allowed = await authorize(identity, request);
        check();
      } catch {
        await record('error');
        throw new Error('Evidence access interrupted');
      }
      if (allowed !== true) {
        await record('denied');
        throw new Error('Evidence access denied');
      }
      // Write before reading, especially before a stream can release bytes.
      // A failed terminal append leaves the attempt unresolved. Never retry.
      await record('unknown');
      let result;
      try {
        check();
        result = await read(check);
        check();
      } catch {
        await record('failure');
        throw new Error('Evidence access failed');
      }
      // The check immediately after the read is the last cooperative cancellation
      // point. Acknowledged success cannot be cancelled while the sink drains.
      await record('success');
      // A detached operation must still never release data outside its scope.
      checkScope();
      return result;
    });
  };
}

module.exports = { evidenceAccess };
