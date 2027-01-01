'use strict';
const {emitter} = require('./frameworks/hooks');
const {capacityReporter} = require('./frameworks/capacity');
const {normalizeContext} = require('./context');
const {optionsFor} = require('./options');

const methods = new Set(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS']);
function createFetchAuditHandler(options) {
  const {route, resolveIdentity, handler, record, onError} = optionsFor(options,
    ['route','resolveIdentity','handler','record','onError'], 'Fetch audit handler');
  if (typeof route !== 'string' || !/^\/[a-zA-Z0-9_./:[\]-]{0,255}$/u.test(route) ||
      ![handler, resolveIdentity, record, onError].every(fn => typeof fn === 'function')) {
    throw new TypeError('Expected a route template, handler, identity resolver, recorder and error observer');
  }
  const sink = emitter({record, onError});
  // One in-flight notice and one count. No request data or recorder slot
  // is retained while a missing-identity observer is slow.
  const missing = capacityReporter(count =>
    sink.report('AUDIT_HOOK_IDENTITY_MISSING', count > 1 ? count : undefined));
  async function handle(request, ...args) {
    // The host authenticates. Snapshot the identity before handler mutations
    // and never retain the request or a response body in the recording queue.
    let identity;
    try { identity = normalizeContext(await resolveIdentity(request, ...args)); }
    catch { /* A failed observer cannot authorize a request or alter its response. */ }
    const method = request?.method;
    const template = {method:methods.has(method) ? method : 'OTHER', route};
    let emitted = false;
    function observe(eventType, outcome) {
      if (emitted) return;
      emitted = true;
      if (!identity) return missing.record();
      void sink.record(identity, {eventType, request:template, outcome});
    }
    const abort = () => observe('http.handler.aborted', {result:'unknown'});
    const signal = request?.signal;
    let listening = false;
    if (signal?.aborted) abort();
    else if (typeof signal?.addEventListener === 'function' && typeof signal.removeEventListener === 'function') {
      signal.addEventListener('abort', abort, {once:true});
      listening = true;
    }
    try {
      const response = await handler.call(this, request, ...args);
      const status = response?.status;
      if (!Number.isInteger(status) || status < 100 || status > 599) {
        observe('http.handler.returned', {result:'unknown'});
      } else {
        const result = status >= 500 ? 'error' : status === 401 || status === 403 ? 'denied' :
          status >= 400 ? 'failure' : 'success';
        observe('http.handler.returned', {httpStatus:status, result});
      }
      return response;
    } catch (error) {
      observe('http.handler.threw', {result:'error'});
      throw error;
    } finally {
      if (listening) signal.removeEventListener('abort', abort);
    }
  }
  async function flush() {
    await Promise.all([sink.flush(), missing.flush()]);
  }
  return Object.freeze({handle, flush});
}

module.exports = {createFetchAuditHandler};
