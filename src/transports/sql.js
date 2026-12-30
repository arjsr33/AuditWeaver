'use strict';
const { strictMode } = require('./strict-schema');
const { optionsFor } = require('../options');

const { FILTER_FIELDS, assertSafeIdentifier, dateValue, validateFilters, eventColumns, sqlDate, readEnvelope } = require('./shared');
const { addStorageMetadata } = require('./metadata');

const COLUMNS = ['event_id', 'stream_id', 'sequence_number', 'event_type', 'classification', 'service_name',
  'actor_id', 'subject_id', 'tenant_id', 'created_at', 'retention_until', 'legal_hold', 'event_json'];

const { namespace, qualify, timeouts, deleteLimit, mysqlCheckout, mysqlResult, msInput, msRequest, msQuery, withPoolGuard } = require('../portable/sql-driver');
const { auditHealth } = require('../portable/sql-metadata');
const widths = {event_id:255,stream_id:100,event_type:200,classification:50,service_name:120,actor_id:255,subject_id:255,tenant_id:255};

class MySqlAuditTransport {
  constructor(options = {}) {
    const config = optionsFor(options,['execute','tableName','pool','schemaName','databaseName','statementTimeoutMs','lockTimeoutMs','strictSchema'],'MySQL transport');
    this.strictSchema = strictMode(config.strictSchema);
    const {execute,pool,tableName='audit_events'} = config;
    if ((execute === undefined) === (pool === undefined) || (pool !== undefined && typeof pool?.getConnection !== 'function') ||
      (execute !== undefined && typeof execute !== 'function')) throw new TypeError('Supply execute(sql, params) or a connection pool');
    this.limits = timeouts(config);
    if (!pool && (this.limits.lockTimeoutMs || this.limits.statementTimeoutMs)) throw new TypeError('MySQL timeouts require a checkout-capable pool');
    this.execute = execute;
    this.pool = pool;
    this.schemaName = namespace(config);
    this.tableName = assertSafeIdentifier(tableName, 'tableName');
    this.qualifiedTable = qualify(tableName,this.schemaName,false);
  }

  async _execute(statement, values) {
    const maria = this instanceof MariaDbAuditTransport;
    if (this.pool) return mysqlCheckout(this.pool,maria,this.limits,run=>run(statement,values));
    return mysqlResult(maria,await this.execute(statement,values));
  }

  async health() {
    return auditHealth((sql,params)=>this._execute(sql,params),false,this.schemaName,this.tableName,COLUMNS,this.strictSchema);
  }

  async append(event) {
    const columns = eventColumns(event);
    const values = COLUMNS.map((name) => name === 'created_at' || name === 'retention_until' ? sqlDate(columns[name]) :
      name === 'legal_hold' ? Number(columns[name]) : columns[name]);
    const result = await this._execute(
      `INSERT INTO ${this.qualifiedTable} (${COLUMNS.map((name) => `\`${name}\``).join(', ')}) VALUES (${COLUMNS.map(() => '?').join(', ')})`, values);
    if (result?.affectedRows !== 1) throw new Error('Audit append was not acknowledged as one inserted row');
  }

  async query(filters = {}) {
    const normalized = validateFilters(filters);
    const predicates = [];
    const values = [];
    for (const [key, column] of Object.entries(FILTER_FIELDS)) {
      if (normalized[key] !== undefined) { predicates.push(`\`${column}\` = ?`); values.push(normalized[key]); }
    }
    if (normalized.from) { predicates.push('`created_at` >= ?'); values.push(sqlDate(normalized.from)); }
    if (normalized.to) { predicates.push('`created_at` <= ?'); values.push(sqlDate(normalized.to)); }
    values.push(normalized.limit, normalized.offset);
    const orderBy = normalized.streamId ? 'sequence_number ASC' : 'created_at ASC, event_id ASC';
    const rows = await this._execute(`SELECT event_json FROM ${this.qualifiedTable}${predicates.length ? ` WHERE ${predicates.join(' AND ')}` : ''} ORDER BY ${orderBy} LIMIT ? OFFSET ?`, values);
    if (!Array.isArray(rows)) throw new TypeError('Audit query did not return rows');
    return rows.map((row) => readEnvelope(row.event_json));
  }

  async getLastIntegrity() {
    const rows = await this._execute(`SELECT event_json FROM ${this.qualifiedTable} ORDER BY created_at DESC, event_id DESC LIMIT 1`, []);
    return rows[0] ? readEnvelope(rows[0].event_json).integrity?.hash || null : null;
  }

  async purgeExpired(referenceDate = new Date(), options = {}) {
    const limit = deleteLimit(options);
    const result = await this._execute(`DELETE FROM ${this.qualifiedTable} WHERE legal_hold = 0 AND retention_until <= ?${limit?' ORDER BY retention_until, event_id LIMIT '+limit:''}`, [sqlDate(dateValue(referenceDate, 'referenceDate'))]);
    if (!Number.isSafeInteger(result?.affectedRows) || result.affectedRows < 0) throw new Error('Audit purge did not return an acknowledged deletion count');
    return { deletedCount: result.affectedRows };
  }
}

class MariaDbAuditTransport extends MySqlAuditTransport {}

class MsSqlAuditTransport {
  constructor(options = {}) {
    const config = optionsFor(options,['pool','sql','tableName','schemaName','statementTimeoutMs','lockTimeoutMs','strictSchema'],'MSSQL transport');
    const {pool, sql, tableName='audit_events',schemaName='dbo'} = config;
    this.strictSchema = strictMode(config.strictSchema);
    this.limits = timeouts(config);
    if (!pool || typeof pool.request !== 'function') throw new TypeError('MsSqlAuditTransport requires an open node-mssql pool');
    if (!sql || typeof sql.NVarChar !== 'function' || typeof sql.DateTime2 !== 'function' || !sql.BigInt || !sql.Int || !sql.Bit) {
      throw new TypeError('MsSqlAuditTransport requires the node-mssql sql type namespace');
    }
    this.pool = pool;
    this.sql = sql;
    this.tableName = assertSafeIdentifier(tableName, 'tableName');
    this.schemaName = assertSafeIdentifier(schemaName, 'schemaName');
    this.qualifiedTable = `[${this.schemaName}].[${this.tableName}]`;
  }

  _request(values) {
    const request = msRequest(this.pool,this.limits);
    values.forEach(({ value, type }, index) => msInput(request, this.sql, `p${index}`, type, value));
    return {query:statement=>withPoolGuard(this.pool,()=>msQuery(request,statement,this.limits))};
  }

  async health() {
    return auditHealth(async (statement, args)=>{
      const request = this._request(args.map(value=>({value,type:this.sql.NVarChar(255)})));
      return (await request.query(statement)).recordset;
    },true,this.schemaName,this.tableName,COLUMNS,this.strictSchema);
  }

  async append(event) {
    const columns = eventColumns(event);
    const values = COLUMNS.map((name) => ({ value: columns[name], type:
      name === 'sequence_number' ? this.sql.BigInt : name === 'legal_hold' ? this.sql.Bit :
        name === 'created_at' || name === 'retention_until' ? this.sql.DateTime2(3) : this.sql.NVarChar(widths[name] ?? this.sql.MAX) }));
    const result = await this._request(values).query(`INSERT INTO ${this.qualifiedTable} (${COLUMNS.map((name) => `[${name}]`).join(', ')}) VALUES (${values.map((_, index) => `@p${index}`).join(', ')})`);
    if (result?.rowsAffected?.reduce((sum, count) => sum + count, 0) !== 1) throw new Error('Audit append was not acknowledged as one inserted row');
  }

  async query(filters = {}) {
    const normalized = validateFilters(filters);
    const predicates = [];
    const values = [];
    const bind = (value, type) => { values.push({ value, type }); return `@p${values.length - 1}`; };
    for (const [key, column] of Object.entries(FILTER_FIELDS)) {
      if (normalized[key] !== undefined) predicates.push(`[${column}] = ${bind(normalized[key], this.sql.NVarChar(widths[column]))}`);
    }
    if (normalized.from) predicates.push(`[created_at] >= ${bind(dateValue(normalized.from), this.sql.DateTime2(3))}`);
    if (normalized.to) predicates.push(`[created_at] <= ${bind(dateValue(normalized.to), this.sql.DateTime2(3))}`);
    const offset = bind(normalized.offset, this.sql.Int);
    const limit = bind(normalized.limit, this.sql.Int);
    const orderBy = normalized.streamId ? 'sequence_number ASC' : 'created_at ASC, event_id ASC';
    const result = await this._request(values).query(`SELECT event_json FROM ${this.qualifiedTable}${predicates.length ? ` WHERE ${predicates.join(' AND ')}` : ''} ORDER BY ${orderBy} OFFSET ${offset} ROWS FETCH NEXT ${limit} ROWS ONLY`);
    if (!Array.isArray(result?.recordset)) throw new TypeError('Audit query did not return rows');
    return result.recordset.map((row) => readEnvelope(row.event_json));
  }

  async getLastIntegrity() {
    const result = await this._request([]).query(`SELECT TOP (1) event_json FROM ${this.qualifiedTable} ORDER BY created_at DESC, event_id DESC`);
    return result.recordset[0] ? readEnvelope(result.recordset[0].event_json).integrity?.hash || null : null;
  }

  async purgeExpired(referenceDate = new Date(), options = {}) {
    const limit = deleteLimit(options);
    const result = await this._request([{ value: dateValue(referenceDate, 'referenceDate'), type: this.sql.DateTime2(3) }])
      .query(`DELETE${limit?" TOP ("+limit+")":""} FROM ${this.qualifiedTable} WHERE legal_hold = 0 AND retention_until <= @p0`);
    const deletedCount = result?.rowsAffected?.reduce((sum, count) => sum + count, 0);
    if (!Number.isSafeInteger(deletedCount) || deletedCount < 0) throw new Error('Audit purge did not return an acknowledged deletion count');
    return { deletedCount };
  }
}

function buildMySqlSchema(tableName = 'audit_events', databaseName) {
  if (typeof tableName === 'object' && databaseName === undefined) {
    const o = optionsFor(tableName,['schemaName','databaseName','tableName'],'MySQL schema');
    databaseName = namespace(o);
    tableName = o.tableName === undefined ? 'audit_events' : o.tableName;
  }
  const name = qualify(tableName,databaseName,false);
  return `CREATE TABLE IF NOT EXISTS ${name} (
  event_id VARCHAR(255) NOT NULL,
  stream_id VARCHAR(100) NOT NULL,
  sequence_number BIGINT NOT NULL,
  event_type VARCHAR(200) NOT NULL,
  classification VARCHAR(50) NOT NULL,
  service_name VARCHAR(120) NOT NULL,
  actor_id VARCHAR(255) NULL,
  subject_id VARCHAR(255) NULL,
  tenant_id VARCHAR(255) NULL,
  created_at DATETIME(3) NOT NULL,
  retention_until DATETIME(3) NOT NULL,
  legal_hold TINYINT(1) NOT NULL DEFAULT 0,
  event_json LONGTEXT NOT NULL,
  PRIMARY KEY (event_id),
  UNIQUE KEY uniq_stream_sequence (stream_id, sequence_number),
  KEY idx_created (created_at, event_id),
  KEY idx_event_type (event_type, created_at),
  KEY idx_classification (classification, created_at),
  KEY idx_actor (actor_id, created_at),
  KEY idx_subject (subject_id, created_at),
  KEY idx_tenant (tenant_id, created_at),
  KEY idx_service (service_name, created_at),
  KEY idx_retention (legal_hold, retention_until),
  CONSTRAINT chk_${tableName}_json CHECK (JSON_VALID(event_json))
) ENGINE=InnoDB DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;`;
}

function buildMariaDbSchema(tableName = 'audit_events', databaseName) { return buildMySqlSchema(tableName,databaseName); }

function buildMsSqlSchema(tableName = 'audit_events', schemaName = 'dbo') {
  assertSafeIdentifier(tableName, 'tableName');
  assertSafeIdentifier(schemaName, 'schemaName');
  const name = `[${schemaName}].[${tableName}]`;
  return `IF OBJECT_ID(N'${schemaName}.${tableName}', N'U') IS NULL
BEGIN
  CREATE TABLE ${name} (
    event_id NVARCHAR(255) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    stream_id NVARCHAR(100) COLLATE Latin1_General_100_BIN2 NOT NULL,
    sequence_number BIGINT NOT NULL,
    event_type NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL,
    classification NVARCHAR(50) COLLATE Latin1_General_100_BIN2 NOT NULL,
    service_name NVARCHAR(120) COLLATE Latin1_General_100_BIN2 NOT NULL,
    actor_id NVARCHAR(255) COLLATE Latin1_General_100_BIN2 NULL,
    subject_id NVARCHAR(255) COLLATE Latin1_General_100_BIN2 NULL,
    tenant_id NVARCHAR(255) COLLATE Latin1_General_100_BIN2 NULL,
    created_at DATETIME2(3) NOT NULL,
    retention_until DATETIME2(3) NOT NULL,
    legal_hold BIT NOT NULL DEFAULT 0,
    event_json NVARCHAR(MAX) NOT NULL CHECK (ISJSON(event_json) = 1),
    UNIQUE (stream_id, sequence_number)
  );
  CREATE INDEX idx_created ON ${name} (created_at, event_id);
  CREATE INDEX idx_event_type ON ${name} (event_type, created_at);
  CREATE INDEX idx_classification ON ${name} (classification, created_at);
  CREATE INDEX idx_actor ON ${name} (actor_id, created_at);
  CREATE INDEX idx_subject ON ${name} (subject_id, created_at);
  CREATE INDEX idx_tenant ON ${name} (tenant_id, created_at);
  CREATE INDEX idx_service ON ${name} (service_name, created_at);
  CREATE INDEX idx_retention ON ${name} (legal_hold, retention_until);
END;`;
}

addStorageMetadata(MySqlAuditTransport, 'mysql');
addStorageMetadata(MariaDbAuditTransport, 'mariadb');
addStorageMetadata(MsSqlAuditTransport, 'mssql');
module.exports = { MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport, buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema };
