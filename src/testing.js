'use strict';
const {randomBytes} = require('node:crypto');
const {createAuditLogger, MemoryAuditTransport, verifyChain} = require('./core');
const {optionsFor} = require('./options');

function createAuditTestHarness(input = {}) {
  const {now = () => new Date('2000-01-01T00:00:00Z'), ...options} =
    optionsFor(input, ['now', 'redaction', 'tenantId', 'serviceName', 'maxPending'], 'Audit test harness');
  const key = randomBytes(32);
  const transport = new MemoryAuditTransport();
  const append = transport.append.bind(transport);
  let fail = false, closed = false;
  transport.append = async event => {
    if (fail) {
      fail = false;
      throw new Error('Simulated audit append failure');
    }
    await append(event);
  };
  const logger = createAuditLogger({...options, now, transport, integrityKey:key});
  function active() {
    if (closed) throw new Error('Audit test harness closed');
  }
  return Object.freeze({
    logger,
    events() { active(); return structuredClone(transport.records); },
    verify() {
      active();
      const checkpoint = logger.getCheckpoint();
      return verifyChain(transport.records, key, checkpoint ? {expectedCheckpoint:checkpoint} : {});
    },
    failNextAppend() { active(); fail = true; },
    async close() {
      closed = true;
      try { await logger.close(); }
      finally { key.fill(0); transport.records.length = 0; }
    }
  });
}

function assertEventRecorded(events, expected) {
  if (!Array.isArray(events)) throw new TypeError('Expected an array of audit events');
  const {eventType, tenantId, result} = optionsFor(expected, ['eventType','tenantId','result'], 'Audit expectation');
  if (typeof eventType !== 'string' || !eventType) throw new TypeError('Expected an event type');
  const event = events.find(e => e?.eventType === eventType &&
    (tenantId === undefined || tenantId === e.tenantId) && (result === undefined || result === e?.outcome?.result));
  if (!event) throw new Error('Expected audit event was not recorded');
  return event;
}

function assertNoSensitiveLeak(events, marker) {
  if (!Array.isArray(events) || typeof marker !== 'string' || !marker) throw new TypeError('Expected events and a nonempty synthetic marker');
  function contains(value) {
    if (typeof value === 'string') return value.includes(marker);
    return value !== null && typeof value === 'object' &&
      Object.entries(value).some(([key, field]) => key.includes(marker) || contains(field));
  }
  if (contains(events)) throw new Error('Synthetic marker found in recorded audit output');
}

module.exports = {createAuditTestHarness, assertEventRecorded, assertNoSensitiveLeak};
