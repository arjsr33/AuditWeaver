'use strict';

const { dateValue, validateFilters, eventColumns, compareEvents } = require('./shared');
const { addStorageMetadata } = require('./metadata');

class MemoryAuditTransport {
  constructor(seed = []) {
    if (!Array.isArray(seed)) throw new TypeError('MemoryAuditTransport seed must be an array');
    this.records = [];
    for (const event of seed) this._append(event);
  }

  _append(event) {
    eventColumns(event);
    if (this.records.some((record) => record.eventId === event.eventId ||
      (record.integrity.streamId === event.integrity.streamId && record.integrity.sequence === event.integrity.sequence))) {
      const error = new Error('Duplicate audit event or stream sequence');
      error.code = 'AUDIT_DUPLICATE_EVENT';
      throw error;
    }
    this.records.push(structuredClone(event));
  }

  async append(event) { this._append(event); }

  async getLastIntegrity() { return this.records.at(-1)?.integrity?.hash || null; }

  async query(filters = {}) {
    const normalized = validateFilters(filters);
    return this.records.filter((event) => {
      const values = { eventType: event.eventType, classification: event.classification, service: event.service,
        actorId: event.actor?.id, subjectId: event.subject?.id, tenantId: event.tenantId, streamId: event.integrity.streamId };
      for (const [field, value] of Object.entries(values)) {
        if (normalized[field] !== undefined && value !== normalized[field]) return false;
      }
      return (!normalized.from || event.createdAt >= normalized.from) && (!normalized.to || event.createdAt <= normalized.to);
    }).sort(normalized.streamId ? (left, right) => left.integrity.sequence - right.integrity.sequence : compareEvents)
      .slice(normalized.offset, normalized.offset + normalized.limit).map((event) => structuredClone(event));
  }

  async purgeExpired(referenceDate = new Date()) {
    const cutoff = dateValue(referenceDate, 'referenceDate').getTime();
    const before = this.records.length;
    this.records = this.records.filter((event) => event.retention.legalHold || dateValue(event.retention.retainUntil).getTime() > cutoff);
    return { deletedCount: before - this.records.length };
  }
}

addStorageMetadata(MemoryAuditTransport, 'memory', 'volatile');
module.exports = { MemoryAuditTransport };
