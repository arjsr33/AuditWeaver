'use strict';

const { createHash } = require('node:crypto');
const { verifyChain } = require('./integrity');
const { snapshotJson, deepFreeze, text } = require('./validation');

function encodePage(events, format, first, last) {
  if (format === 'csv') {
    return (first ? 'event_json\r\n' : '') +
      events.map(event => '"' + JSON.stringify(event).replace(/"/gu, '""') + '"\r\n').join('');
  }
  return (first ? '[' : ',') + events.map(event => JSON.stringify(event)).join(',') + (last ? ']' : '');
}

// Verify a complete tenant-exclusive prefix before releasing bytes. Remember only page
// fingerprints and recheck each fetched page before passing it to the authorized sink.
async function exportTenantStream(reader, options, write) {
  const { keys, expectedCheckpoint, format = 'json', maxEvents = 1000, maxBytes = 1048576 } = options;
  const tenantId = text(options.tenantId, 'tenantId', 200);
  if (!['json', 'csv'].includes(format) || !Number.isSafeInteger(maxEvents) || maxEvents < 1 || maxEvents > 10000 ||
    !Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 16 * 1024 * 1024) throw new RangeError('Invalid export limits or format');
  const endpoint = snapshotJson(expectedCheckpoint, { maxBytes: 1024, rejectUnsafeKeys: true });
  if (!endpoint || !Number.isSafeInteger(endpoint.sequence) || endpoint.sequence < 1 || endpoint.sequence > maxEvents ||
    typeof endpoint.hash !== 'string' || !/^[a-f0-9]{64}$/u.test(endpoint.hash)) throw new TypeError('Invalid or oversized checkpoint');
  const streamId = text(endpoint.streamId, 'streamId', 100);
  const fingerprints = [];
  const policies = new Map();
  const chunks = [];
  const digest = createHash('sha256');
  let bytes = 0;
  let count = 0;
  let checkpoint;
  while (count < endpoint.sequence) {
    const limit = Math.min(100, endpoint.sequence - count);
    const page = await reader.query({streamId, offset:count, limit});
    if (!Array.isArray(page) || !page.length || page.length > limit) throw new Error('Incomplete export page');
    if (page.some(event => event.tenantId !== tenantId || event.integrity?.streamId !== streamId)) throw new Error('Export scope mismatch');
    const last = count + page.length === endpoint.sequence;
    const result = verifyChain(page, keys, { previousCheckpoint:checkpoint, expectedCheckpoint:last ? endpoint : undefined });
    if (!result.valid) throw new Error('Export integrity verification failed');
    for (const event of page) {
      const policy = event.policyDecision?.policy;
      if (policy) policies.set(policy.contentHash, policy);
    }
    const chunk = encodePage(page, format, count === 0, last);
    bytes += Buffer.byteLength(chunk);
    if (bytes > maxBytes) throw new RangeError('Export exceeds byte limit');
    digest.update(chunk);
    if (write) fingerprints.push({offset:count, limit:page.length, hash:createHash('sha256').update(chunk).digest('hex')});
    else chunks.push(chunk);
    count += page.length;
    checkpoint = result.checkpoint;
  }
  const manifest = deepFreeze({version:1, tenantId, streamId, count, format, bytes,
    sha256:digest.digest('hex'), checkpoint, policies:[...policies.values()]});
  if (!write) return Object.freeze({content:chunks.join(''), manifest});
  for (const {offset, limit, hash} of fingerprints) {
    const page = await reader.query({streamId, offset, limit});
    const chunk = encodePage(page, format, offset === 0, offset + limit === count);
    if (page.length !== limit || createHash('sha256').update(chunk).digest('hex') !== hash) throw new Error('Export changed during delivery');
    await write(chunk);
  }
  return manifest;
}

module.exports = {exportTenantStream};
