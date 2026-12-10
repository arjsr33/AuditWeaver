'use strict';

// Keep one in-flight notice and one count/sample for drops received while its
// observer is busy. A slow monitoring sink must not create another request queue.
function capacityReporter(report) {
  let pending;
  let dropped = 0;
  let sample;

  function record(...args) {
    if (!dropped) sample = args;
    dropped++;
    if (pending) return;
    pending = Promise.resolve().then(async () => {
      try {
        while (dropped) {
          const count = dropped;
          const first = sample;
          dropped = 0;
          sample = undefined;
          await report(count, ...first);
        }
      } finally {
        pending = undefined;
      }
    });
  }

  return { record, flush: () => pending };
}

module.exports = { capacityReporter };
