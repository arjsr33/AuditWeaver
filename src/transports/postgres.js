'use strict';

const { FILTER_FIELDS, assertSafeIdentifier, dateValue, validateFilters, eventColumns, readEnvelope } = require('./shared');
const { addStorageMetadata } = require('./metadata');

const COLUMNS = ['event_id', 'stream_id', 'sequence_number', 'event_type', 'classification', 'service_name',
  'actor_id', 'subject_id', 'tenant_id', 'created_at', 'retention_until', 'legal_hold', 'event_json'];

class PostgresAuditTransport {
  constructor({ client, tableName = 'audit_events', schemaName = 'public' } = {}) {
    if (!client || typeof client.query !== 'function') throw new TypeError('PostgresAuditTransport requires a pg client or pool with query(sql, values)');
    this.client = client;
    this.tableName = assertSafeIdentifier(tableName, 'tableName');
    this.schemaName = assertSafeIdentifier(schemaName, 'schemaName');
    this.qualifiedTable = `"${this.schemaName}"."${this.tableName}"`;
  }

  async health() {
    try {
      const result = await this.client.query(
        "SELECT c.oid, has_table_privilege(c.oid, 'SELECT') AS readable, has_table_privilege(c.oid, 'INSERT') AS writable " +
        'FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace ' +
        "WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='r'", [this.schemaName, this.tableName]);
      const relation = result.rows[0];
      if (!relation) return Object.freeze({reachable:true,tablePresent:false,ready:false});
      const fields = await this.client.query('SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid=$1 AND attnum>0 AND NOT attisdropped', [relation.oid]);
      const columns = new Set(fields.rows.map(row=>row.attname));
      const missingColumns = Object.freeze(COLUMNS.filter(name=>!columns.has(name)));
      // Inspect actual non-partial unique key columns, independent of generated index names.
      const indexes = await this.client.query(
        'SELECT ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY AS k(num,ord) ' +
        'JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.num WHERE k.ord<=i.indnkeyatts ORDER BY k.ord) AS names ' +
        'FROM pg_catalog.pg_index i WHERE i.indrelid=$1 AND i.indisunique AND i.indisvalid AND i.indisready AND i.indpred IS NULL AND i.indexprs IS NULL',
        [relation.oid]);
      const uniqueKeys = indexes.rows.map(row=>row.names.join(','));
      const identityKeys = uniqueKeys.includes('event_id') && uniqueKeys.includes('stream_id,sequence_number');
      const readable = relation.readable===true, writable=relation.writable===true;
      return Object.freeze({reachable:true,tablePresent:true,readable,writable,missingColumns,identityKeys,
        ready:readable && writable && identityKeys && !missingColumns.length});
    } catch { return Object.freeze({reachable:false,ready:false}); }
  }

  async append(event) {
    const columns = eventColumns(event);
    const values = COLUMNS.map((name) => name === 'created_at' || name === 'retention_until' ? columns[name].toISOString() : columns[name]);
    const result = await this.client.query(
      `INSERT INTO ${this.qualifiedTable} (${COLUMNS.map((name) => `"${name}"`).join(', ')}) VALUES (${values.map((_, index) => `$${index + 1}`).join(', ')})`, values);
    if (result?.rowCount !== 1) throw new Error('Audit append was not acknowledged as one inserted row');
  }

  async query(filters = {}) {
    const normalized = validateFilters(filters);
    const predicates = [];
    const values = [];
    const bind = (value) => { values.push(value); return `$${values.length}`; };
    for (const [key, column] of Object.entries(FILTER_FIELDS)) {
      if (normalized[key] !== undefined) predicates.push(`"${column}" = ${bind(normalized[key])}`);
    }
    if (normalized.from) predicates.push(`"created_at" >= ${bind(normalized.from)}`);
    if (normalized.to) predicates.push(`"created_at" <= ${bind(normalized.to)}`);
    const limit = bind(normalized.limit);
    const offset = bind(normalized.offset);
    const orderBy = normalized.streamId ? 'sequence_number ASC' : 'created_at ASC, event_id ASC';
    const result = await this.client.query(`SELECT event_json FROM ${this.qualifiedTable}${predicates.length ? ` WHERE ${predicates.join(' AND ')}` : ''} ORDER BY ${orderBy} LIMIT ${limit} OFFSET ${offset}`, values);
    if (!Array.isArray(result?.rows)) throw new TypeError('Audit query did not return rows');
    return result.rows.map((row) => readEnvelope(row.event_json));
  }

  async getLastIntegrity() {
    const result = await this.client.query(`SELECT event_json FROM ${this.qualifiedTable} ORDER BY created_at DESC, event_id DESC LIMIT 1`, []);
    if (!Array.isArray(result?.rows)) throw new TypeError('Audit query did not return rows');
    return result.rows[0] ? readEnvelope(result.rows[0].event_json).integrity?.hash || null : null;
  }

  async purgeExpired(referenceDate = new Date()) {
    const result = await this.client.query(`DELETE FROM ${this.qualifiedTable} WHERE legal_hold = FALSE AND retention_until <= $1`, [dateValue(referenceDate, 'referenceDate').toISOString()]);
    if (!Number.isSafeInteger(result?.rowCount) || result.rowCount < 0) throw new Error('Audit purge did not return an acknowledged deletion count');
    return { deletedCount: result.rowCount };
  }
}

function buildPostgresSchema(tableName = 'audit_events', schemaName = 'public') {
  assertSafeIdentifier(tableName, 'tableName');
  assertSafeIdentifier(schemaName, 'schemaName');
  const name = `"${schemaName}"."${tableName}"`;
  const indexes = [
    ['created', 'created_at, event_id'], ['event_type', 'event_type, created_at'],
    ['classification', 'classification, created_at'], ['actor', 'actor_id, created_at'],
    ['subject', 'subject_id, created_at'], ['tenant', 'tenant_id, created_at'],
    ['service', 'service_name, created_at'], ['retention', 'legal_hold, retention_until']
  ];
  return `CREATE TABLE IF NOT EXISTS ${name} (
  event_id VARCHAR(255) COLLATE "C" NOT NULL PRIMARY KEY,
  stream_id VARCHAR(100) COLLATE "C" NOT NULL,
  sequence_number BIGINT NOT NULL CHECK (sequence_number BETWEEN 1 AND 9007199254740991),
  event_type VARCHAR(200) COLLATE "C" NOT NULL,
  classification VARCHAR(50) COLLATE "C" NOT NULL,
  service_name VARCHAR(120) COLLATE "C" NOT NULL,
  actor_id VARCHAR(255) COLLATE "C" NULL,
  subject_id VARCHAR(255) COLLATE "C" NULL,
  tenant_id VARCHAR(255) COLLATE "C" NULL,
  created_at TIMESTAMPTZ(3) NOT NULL,
  retention_until TIMESTAMPTZ(3) NOT NULL,
  legal_hold BOOLEAN NOT NULL DEFAULT FALSE,
  event_json TEXT NOT NULL CHECK (json_typeof(event_json::json) = 'object'),
  UNIQUE (stream_id, sequence_number)
);
${indexes.map(([suffix, columns]) => `CREATE INDEX IF NOT EXISTS "${tableName}_idx_${suffix}" ON ${name} (${columns});`).join('\n')}`;
}

addStorageMetadata(PostgresAuditTransport, 'postgres');
module.exports = { PostgresAuditTransport, buildPostgresSchema };
