'use strict';
const { optionsFor } = require('../options');

const { types } = require('node:util');
const { capacityReporter } = require('./capacity');

// The host callback establishes identity from authenticated state and chooses
// policy. No framework request, response, error, headers or body enter the event.
function emitter(options) {
  options = optionsFor(options,['record', 'onError'],'Framework hooks');
  if (typeof options?.record !== 'function' || typeof options?.onError !== 'function') {
    throw new TypeError('Framework hooks require record and onError callbacks');
  }
  const pending = new Set();
  async function report(code, droppedCount) {
    try {
      if (droppedCount === undefined) await options.onError(code);
      else await options.onError(code, droppedCount);
    } catch {
      process.emitWarning('Audit error observer failed', {code:'AUDIT_HOOK_ERROR'});
    }
  }
  const capacity = capacityReporter(count => report('AUDIT_HOOK_CAPACITY', count));
  function record(request, event) {
    if (pending.size >= 256) {
      capacity.record();
      return Promise.resolve();
    }
    const task = Promise.resolve().then(() => {
      const acknowledgement = options.record(request, event);
      if (!types.isPromise(acknowledgement)) throw new TypeError('Framework recorder must return a native promise');
      return acknowledgement;
    }).catch(() => report('AUDIT_HOOK_WRITE_FAILED'));
    pending.add(task);
    task.then(() => pending.delete(task));
    return task;
  }
  return { record, report, async flush() {
    while (pending.size) await Promise.all(pending);
    await capacity.flush();
  } };
}

function registerFastifyAudit(server, options) {
  const sink = emitter(options);
  server.addHook('onResponse', async (request, reply) => {
    const status = reply.statusCode;
    await sink.record(request, {eventType:'http.response.completed', request:{method:request.method,
      route:request.routeOptions?.url ?? '[unmatched]'}, outcome:{httpStatus:status,
      result:status >= 500 ? 'error' : status === 401 || status === 403 ? 'denied' : status >= 400 ? 'failure' : 'success'}});
  });
  return {flush:sink.flush};
}

function createNestAuditInterceptor(options) {
  const sink = emitter(options);
  // RxJS belongs to the Nest installation. Other consumers can import core without it.
  const { defer, tap, finalize } = require('rxjs');
  return { flush:sink.flush, intercept(context, next) {
    if (context.getType() !== 'http') return next.handle();
    const request = context.switchToHttp().getRequest();
    const handler = next.handle();
    return defer(() => {
      let result = 'unknown';
      return handler.pipe(tap({complete() { result = 'success'; }, error() { result = 'error'; }}),
        finalize(() => {
          const template = request.route?.path;
          void sink.record(request, {eventType:'http.handler.finished', outcome:{result},
            ...(typeof template==='string' ? {request:{method:request.method,route:template}} : {})});
        }));
    });
  }};
}
module.exports = {registerFastifyAudit, createNestAuditInterceptor, emitter};
