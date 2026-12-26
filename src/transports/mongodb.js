'use strict';
const { optionsFor } = require('../options');

const { FILTER_FIELDS, dateValue, validateFilters, eventColumns, readEnvelope } = require('./shared');
const { addStorageMetadata } = require('./metadata');

class MongoDbAuditTransport {
  constructor(options = {}) {
  const { collection } = optionsFor(options,['collection'],'MongoDB transport');
    if (!collection || !['insertOne', 'find', 'deleteMany'].every((name) => typeof collection[name] === 'function')) {
      throw new TypeError('MongoDbAuditTransport requires a MongoDB collection');
    }
    this.collection = collection;
  }

  async health() {
    if (typeof this.collection.listIndexes!=='function') return Object.freeze({ready:false,schemaReadable:false});
    try {
      const indexes = await this.collection.listIndexes().toArray();
      const identityKeys = indexes.some(index=>index.name==='_id_') && indexes.some(index=>index.unique===true &&
        !index.sparse && !index.partialFilterExpression && (!index.collation || index.collation.locale==='simple') &&
        JSON.stringify(index.key)===JSON.stringify({stream_id:1,sequence_number:1}));
      return Object.freeze({ready:identityKeys,schemaReadable:true,identityKeys});
    } catch { return Object.freeze({ready:false,schemaReadable:false}); }
  }

  async initialize() {
    if (typeof this.collection.createIndex !== 'function') throw new TypeError('Collection must support createIndex to initialize indexes');
    // A TTL index would delete held documents; deletion is intentionally explicit.
    await this.collection.createIndex({ stream_id: 1, sequence_number: 1 }, { unique: true, name: 'uniq_stream_sequence', collation: { locale: 'simple' } });
    for (const [name, keys] of [
      ['idx_created', { created_at: 1, _id: 1 }],
      ['idx_event_type', { event_type: 1, created_at: 1 }],
      ['idx_classification', { classification: 1, created_at: 1 }],
      ['idx_actor', { actor_id: 1, created_at: 1 }],
      ['idx_subject', { subject_id: 1, created_at: 1 }],
      ['idx_tenant', { tenant_id: 1, created_at: 1 }],
      ['idx_service', { service_name: 1, created_at: 1 }],
      ['idx_retention', { legal_hold: 1, retention_until: 1 }]
    ]) await this.collection.createIndex(keys, { name, collation: { locale: 'simple' } });
  }

  async append(event) {
    const columns = eventColumns(event);
    const result = await this.collection.insertOne({ _id: event.eventId, ...columns }, { writeConcern: { w: 'majority' } });
    if (result?.acknowledged !== true) throw new Error('MongoDB audit append was not acknowledged');
  }

  async query(filters = {}) {
    const normalized = validateFilters(filters);
    const predicate = {};
    for (const [key, column] of Object.entries(FILTER_FIELDS)) {
      if (normalized[key] !== undefined) predicate[column] = normalized[key];
    }
    if (normalized.from || normalized.to) {
      predicate.created_at = {};
      if (normalized.from) predicate.created_at.$gte = dateValue(normalized.from);
      if (normalized.to) predicate.created_at.$lte = dateValue(normalized.to);
    }
    const records = await this.collection.find(predicate, { projection: { event_json: 1 }, collation: { locale: 'simple' } })
      .sort(normalized.streamId ? { sequence_number: 1 } : { created_at: 1, _id: 1 })
      .skip(normalized.offset).limit(normalized.limit).toArray();
    return records.map((record) => readEnvelope(record.event_json));
  }

  async getLastIntegrity() {
    const records = await this.collection.find({}, { projection: { event_json: 1 }, collation: { locale: 'simple' } })
      .sort({ created_at: -1, _id: -1 }).limit(1).toArray();
    return records[0] ? readEnvelope(records[0].event_json).integrity?.hash || null : null;
  }

  async purgeExpired(referenceDate = new Date()) {
    const result = await this.collection.deleteMany({ legal_hold: false, retention_until: { $lte: dateValue(referenceDate, 'referenceDate') } }, { writeConcern: { w: 'majority' } });
    if (result?.acknowledged !== true || !Number.isSafeInteger(result.deletedCount) || result.deletedCount < 0) {
      throw new Error('MongoDB audit purge was not acknowledged');
    }
    return { deletedCount: result.deletedCount };
  }
}

addStorageMetadata(MongoDbAuditTransport, 'mongodb');
module.exports = { MongoDbAuditTransport };
