'use strict';
const { createAuditLogger } = require('../logger');
const { eventFacts, definitionFor, occurrenceRetention } = require('./event-registry');

// Reusable private normalization pass, with no external sink. Serializes access
// to the internal clock closure so concurrent reconcile/runOnce calls never race.
function createEventPreparer({key,keyId,serviceName,environment,eventRegistry,
  retentionDays,retentionPolicyVersion,committedCapture}) {
  let currentCreatedAt = '1970-01-01T00:00:00.000Z';
  const logger = createAuditLogger({ transport: { async append() {} }, integrityKey: key, keyId,
    serviceName, environment, now: () => new Date(currentCreatedAt), maxEventBytes: 131072 });
  let chain = Promise.resolve();
  function prepare(envelope, createdAt) {
    const task = chain.then(async () => {
      currentCreatedAt = createdAt;
      const facts = eventFacts(envelope.actor, envelope, eventRegistry);
      const event = await logger.log({
        ...facts, tenantId: envelope.tenantId, actor: envelope.actor, correlationId: envelope.correlationId,
        outcome: { result: envelope.result, ...(envelope.reasonCode ? { reasonCode:envelope.reasonCode } : {}) },
        operation: { kind: envelope.kind, phase: 'statement', result: envelope.result, occurredAt: envelope.occurredAt,
          transactionId: envelope.transactionId, id: envelope.deliveryId,
          ...(envelope.sensitivity ? { sensitivity: envelope.sensitivity } : {}), ...(envelope.bulk ? { bulk: envelope.bulk } : {}) },
        metadata: committedCapture ? { outboxCapture: 'committed' } : null,
        retention: facts.retention ?? { duration: { days: retentionDays }, policyVersion: retentionPolicyVersion }
      });
      const unsigned = { ...event, eventId: envelope.deliveryId };
      delete unsigned.integrity;
      if (envelope.version === 3) {
        const d = definitionFor(eventRegistry,envelope);
        // Keep createdAt at first preparation. The deadline may already be in
        // the past. Sign it exactly, without dropping or purging the evidence.
        if (d.retention.startsAt === 'occurredAt') unsigned.retention = occurrenceRetention(d,envelope.occurredAt);
        unsigned.eventDefinition = { version:d.version, hash:d.hash, ...(d.consent ? { consent:d.consent } : {}) };
      }
      return unsigned;
    });
    chain = task.then(() => undefined, () => undefined);
    return task;
  }
  async function close() { await chain; await logger.close(); }
  return Object.freeze({ prepare, close });
}

async function prepareEvent(envelope, createdAt, options) {
  const preparer = createEventPreparer(options);
  try { return await preparer.prepare(envelope, createdAt); }
  finally { await preparer.close(); }
}

module.exports = { createEventPreparer, prepareEvent };
