'use strict';
const { strictMode, schemaStatus, compatible, sqlSchema } = require('./strict-schema');
const { bindRows } = require('./postgres-values');
const { optionsFor } = require('../options');

const { FILTER_FIELDS, assertSafeIdentifier, dateValue, validateFilters, eventColumns, readEnvelope } = require('./shared');
const { addStorageMetadata } = require('./metadata');

const COLUMNS = ['event_id', 'stream_id', 'sequence_number', 'event_type', 'classification', 'service_name',
  'actor_id', 'subject_id', 'tenant_id', 'created_at', 'retention_until', 'legal_hold', 'event_json'];

// Internal to this adapter and the same-database worker. Both use the same
// column checks, date serialization and acknowledgement requirements.
async function appendPostgresEvents(client, qualifiedTable, events) {
  const { sql, values } = bindRows(events.map(event => {
    const columns = eventColumns(event);
    return COLUMNS.map(name => name === 'created_at' || name === 'retention_until' ? columns[name].toISOString() : columns[name]);
  }));
  const result = await client.query(
    `INSERT INTO ${qualifiedTable} (${COLUMNS.map(name => `"${name}"`).join(', ')}) VALUES ${sql}`, values);
  if (result?.rowCount !== events.length) throw new Error('Audit append was not acknowledged for every row');
}

class PostgresAuditTransport {
  constructor(options = {}) {
    const { client, tableName = 'audit_events', schemaName = 'public', strictSchema } =
      optionsFor(options,['client', 'tableName', 'schemaName', 'strictSchema'],'PostgreSQL transport');
    this.strictSchema = strictMode(strictSchema);
    if (!client || typeof client.query !== 'function') throw new TypeError('PostgresAuditTransport requires a pg client or pool with query(sql, values)');
    this.client = client;
    this.tableName = assertSafeIdentifier(tableName, 'tableName');
    this.schemaName = assertSafeIdentifier(schemaName, 'schemaName');
    this.qualifiedTable = `"${this.schemaName}"."${this.tableName}"`;
  }

  async health() {
    const unchecked = this.strictSchema ? schemaStatus() : undefined;
    try {
      const result = await this.client.query(
        "SELECT c.oid, has_schema_privilege(n.oid, 'USAGE') AS usable, has_table_privilege(c.oid, 'SELECT') AS readable, has_table_privilege(c.oid, 'INSERT') AS writable " +
        'FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace ' +
        "WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind IN ('r','p')", [this.schemaName, this.tableName]);
      const relation = result.rows[0];
      if (!relation) return Object.freeze({reachable:true,tablePresent:false,ready:false,readReady:false,writeReady:false,...unchecked});
      const fields = await this.client.query(this.strictSchema ?
        `SELECT a.attname, CASE WHEN n.nspname='pg_catalog' THEN t.typname ELSE 'custom' END AS data_kind,
          (NOT a.attnotnull)::int AS is_nullable_flag, (a.attgenerated<>'' OR a.attidentity<>'')::int AS is_generated_flag,
          CASE WHEN a.atttypmod=-1 THEN -1 ELSE a.atttypmod-4 END AS char_capacity, a.atttypmod AS date_scale
          FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid=a.atttypid
          JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE a.attrelid=$1 AND a.attnum>0 AND NOT a.attisdropped` :
        'SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid=$1 AND attnum>0 AND NOT attisdropped', [relation.oid]);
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
      const status = this.strictSchema ? sqlSchema(fields.rows, 'postgres') : undefined;
      const structural = relation.usable === true && identityKeys && !missingColumns.length && compatible(status);
      return Object.freeze({reachable:true,tablePresent:true,readable,writable,missingColumns,identityKeys,
        ...status,readReady:structural && readable, writeReady:structural && writable,
        ready:structural && readable && writable});
    } catch { return Object.freeze({reachable:false,ready:false,readReady:false,writeReady:false,...unchecked}); }
  }

  async append(event) {
    await appendPostgresEvents(this.client, this.qualifiedTable, [event]);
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
    ['created', '(created_at, event_id)'], ['event_type', '(event_type, created_at)'],
    ['classification', '(classification, created_at)'], ['actor', '(actor_id, created_at) WHERE actor_id IS NOT NULL'],
    ['subject', '(subject_id, created_at) WHERE subject_id IS NOT NULL'], ['tenant', '(tenant_id, created_at) WHERE tenant_id IS NOT NULL'],
    ['service', '(service_name, created_at)'], ['retention', '(legal_hold, retention_until, tenant_id, created_at) WHERE legal_hold = FALSE']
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
${indexes.map(([suffix, clause]) => `CREATE INDEX IF NOT EXISTS "${tableName}_idx_${suffix}" ON ${name} ${clause};`).join('\n')}`;
}

addStorageMetadata(PostgresAuditTransport, 'postgres');
module.exports = { PostgresAuditTransport, buildPostgresSchema, appendPostgresEvents };
