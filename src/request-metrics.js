'use strict';

const { addConsumerRequestPage, finishConsumerRequestMetrics } = require('./compliance');
const { optionsFor } = require('./options');

// Pagination has the same ordering/concurrency contract as the original helper.
// Page size bounds transient envelopes. Exact deduplication and median need a
// separately bounded set of identity summaries across the entire interval.
async function collectConsumerRequestMetrics(logger, filters, limits = {}) {
  if (Object.hasOwn(filters, 'limit') || Object.hasOwn(filters, 'offset')) {
    throw new TypeError('Metrics use automatic pagination; do not pass limit or offset');
  }
  const { maxEvents = 100000, maxRequests = Math.min(100000, maxEvents), pageSize = 1000 } =
    optionsFor(limits, ['maxEvents','maxRequests','pageSize'], 'Consumer request metrics');
  for (const [field, value, bound] of [
    ['maxEvents', maxEvents, 10000000], ['maxRequests', maxRequests, 1000000], ['pageSize', pageSize, 1000]
  ]) {
    if (!Number.isSafeInteger(value) || value < 1 || value > bound) {
      throw new RangeError(field + ' must be an integer from 1 to ' + bound);
    }
  }
  const requests = new Map();
  const query = { ...filters, classification: 'consumer_request' };
  for (let offset = 0; offset <= maxEvents; offset += pageSize) {
    const limit = Math.min(pageSize, maxEvents - offset + 1);
    const page = await logger.query({ ...query, offset, limit });
    if (!Array.isArray(page) || page.length > limit) throw new TypeError('Invalid metrics page');
    if (offset + page.length > maxEvents) {
      throw new RangeError('Metrics exceed ' + maxEvents + ' events; use a narrower reporting window');
    }
    addConsumerRequestPage(requests, page, maxRequests);
    if (page.length < limit) return finishConsumerRequestMetrics(requests);
  }
  throw new RangeError('Incomplete metrics query');
}

module.exports = { collectConsumerRequestMetrics };
