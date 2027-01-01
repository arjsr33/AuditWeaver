'use strict';
const { performance } = require('node:perf_hooks');
const { deepFreeze } = require('./validation');

const collectors = new WeakMap();
const clock = performance.now.bind(performance);
const stages = ['connectionWait', 'queueWait', 'prepare', 'sign', 'append'];

// Only numeric aggregates cross the diagnostics boundary. No event labels,
// errors, credentials or driver objects are passed to a user-supplied sink.
function createAuditTimings() {
  if (arguments.length) throw new TypeError('createAuditTimings takes no options');
  const stats = Object.fromEntries(stages.map(name => [name, { count: 0, failed: 0, totalMs: 0, maxMs: 0 }]));
  const collector = Object.freeze({
    async measureConnection(acquire) {
      if (arguments.length !== 1 || typeof acquire !== 'function') throw new TypeError('Expected a connection acquisition function');
      const started = clock();
      try {
        const client = await acquire();
        record(stats, 'connectionWait', started);
        return client;
      } catch (error) {
        record(stats, 'connectionWait', started, true);
        throw error;
      }
    },
    snapshot() {
      return deepFreeze(Object.fromEntries(stages.map(name => [name, { ...stats[name] }])));
    }
  });
  collectors.set(collector, stats);
  return collector;
}

function timingsFor(collector) {
  if (collector === undefined) return undefined;
  const stats = collectors.get(collector);
  if (!stats) throw new TypeError('timings requires createAuditTimings()');
  return stats;
}

function record(stats, name, started, failed = false) {
  const duration = clock() - started;
  const row = stats[name];
  row.count++;
  if (failed) row.failed++;
  row.totalMs += duration;
  row.maxMs = Math.max(row.maxMs, duration);
}

module.exports = { createAuditTimings, timingsFor, clock, record };
