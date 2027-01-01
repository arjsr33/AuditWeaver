'use strict';
// Pass either callback to the Express middleware's onFailure option. The
// correlation ID is selected by the host, never copied from the request.
function diagnosticReporter(write, approvedId) {
  if (typeof write !== 'function' || !/^[a-zA-Z0-9_-]{1,64}$/u.test(approvedId) || typeof approvedId !== 'string') {
    throw new TypeError('Supply a diagnostic sink and approved correlation ID');
  }
  let busy = false;
  return async function onFailure(notice) {
    if (busy) return false;
    busy = true;
    try {
      const dropped = notice?.code === 'hook_capacity_exceeded';
      const count = dropped && Number.isSafeInteger(notice.droppedCount) ? notice.droppedCount : 1;
      await write({category:'instrumentation', code:dropped ? 'hook_capacity_exceeded' : 'observation_failed',
        correlationId:approvedId, count:Math.min(1000000,Math.max(1,count))});
      return true;
    } catch { return false; }
    finally { busy = false; }
  };
}

const pinoReporter = (logger, id) => diagnosticReporter(fields => logger.warn(fields,'Audit observation failed'), id);
const winstonReporter = (logger, id) => diagnosticReporter(fields => logger.warn('Audit observation failed',fields), id);
module.exports = {pinoReporter, winstonReporter};
