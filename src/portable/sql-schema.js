'use strict';

const { createHash } = require('node:crypto');
const { tables } = require('./shape');
const { namespace,qualify } = require('./sql-driver');

const sections = {outbox:['outbox','queue'],worker:['progress','stream'],policy:['policy'],lifecycle:['lifecycle']};
const lockTables = {capture:'outbox',stream:'stream',policy:'policy',lifecycle:'lifecycle'};
const indexes = {
  outbox:['transaction_id,delivery_id'],
  queue:['available_at,capture_order'],
  progress:['status,next_attempt_at,delivery_id','status,delivered_at,delivery_id'],
  lifecycle:['scope_kind,tenant_id,kind,recorded_at','hold_id,kind','run_id,kind'],
  stream:[],policy:[]
};
const separator = '\n-- auditweaver:batch\n';
const quote = (key,ms)=>ms ? '['+key+']' : '\x60'+key+'\x60';
function derived(name,suffix) {
  if (name.length+suffix.length<=40) return name+suffix;
  return 'aw_'+createHash('sha256').update(name).digest('hex').slice(0,24)+suffix;
}
function lockName(definitions,name) {
  if (!Object.hasOwn(lockTables,name)) throw new TypeError('Invalid serialization scope');
  return derived(definitions[lockTables[name]].name,'_lock');
}

function typeFor(type, ms) {
  const kind = type.replace(/\?$/u,'');
  switch (kind) {
    case 'int': return 'BIGINT';
    case 'bool': return ms?'BIT':'TINYINT(1)';
    case 'date': return ms?'DATETIME2(3)':'DATETIME(3)';
    case 'text': return ms?'NVARCHAR(MAX)':'LONGTEXT';
    default:
      if (!/^str\d+$/u.test(kind)) throw new TypeError('Unsupported storage type');
      return (ms?'NVARCHAR(':'VARCHAR(')+kind.slice(3)+')'+(ms?' COLLATE Latin1_General_100_BIN2':'');
  }
}

function buildSqlSchema(engine, part, options = {}) {
  if (!Object.hasOwn(sections,part)) throw new TypeError('Invalid SQL schema part');
  const ms = engine==='mssql';
  const defs=tables(options), schema=namespace(options,ms);
  const q=k=>quote(k,ms);
  const table=name=>qualify(name,schema,ms);
  const sql=[];
  const ifAbsent=engine==='mysql'?'/*!80029 IF NOT EXISTS */ ':'IF NOT EXISTS ';
  function create(name, columns, extras=[]) {
    const body=' (\n  '+columns.join(',\n  ')+'\n)';
    if (ms) {
      sql.push("IF OBJECT_ID(N'"+name+"', N'U') IS NULL\nBEGIN\n  CREATE TABLE "+name+body+';\n  '+extras.join('\n  ')+'\nEND;');
    } else sql.push('CREATE TABLE IF NOT EXISTS '+name+body+' ENGINE=InnoDB DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;');
  }
  for (const entity of sections[part]) {
    const {name,key,columns}=defs[entity];
    const target=table(name);
    const fields=Object.entries(columns).map(([column,type])=> q(column)+' '+typeFor(type,ms)+
      (entity==='outbox' && column==='capture_order' ? (ms?' IDENTITY(1,1)':' AUTO_INCREMENT'):'')+
      (type.endsWith('?')?' NULL':' NOT NULL'));
    fields.push('PRIMARY KEY ('+q(key)+')');
    const extras=[];
    if (entity==='outbox') {
      fields.push('UNIQUE (capture_order)');
      if (ms) extras.push('CREATE UNIQUE INDEX aw_primary_tx ON '+target+' (transaction_id) WHERE is_primary=1;');
      else fields.push('primary_tx VARCHAR(36) GENERATED ALWAYS AS (IF(is_primary=1,transaction_id,NULL)) STORED','UNIQUE (primary_tx)');
      fields.push('CHECK (is_primary IN (0,1))','CHECK (intent_bytes>0)');
    }
    if (entity==='queue') fields.push('UNIQUE (capture_order)');
    if (entity==='policy') fields.push('UNIQUE (revision_id)');
    if (entity==='lifecycle') fields.push("CHECK ((scope_kind='tenant' AND tenant_id IS NOT NULL) OR (scope_kind IN ('outbox','single_tenant') AND tenant_id IS NULL))");
    indexes[entity].forEach((spec,i)=>{
      const index='aw_idx_'+i;
      const cols=' ('+spec.split(',').map(q).join(',')+')';
      if (ms) extras.push('CREATE INDEX '+index+' ON '+target+cols+';');
      else fields.push('KEY '+index+cols);
    });
    create(target,fields,extras);
    if (['outbox','policy','lifecycle'].includes(entity)) {
      const verbs=entity==='outbox'?['UPDATE']:['UPDATE','DELETE'];
      const trigger=table(derived(name,'_immutable'));
      if (ms) sql.push('CREATE OR ALTER TRIGGER '+trigger+' ON '+target+' AFTER '+verbs.join(',')+
        " AS BEGIN SET NOCOUNT ON; THROW 50001, 'Audit history is immutable', 1; END;");
      else {
        for (const verb of verbs) {
          const trg=verb==='UPDATE'?trigger:table(derived(name,'_no_delete'));
          sql.push('CREATE TRIGGER '+ifAbsent+trg+' BEFORE '+verb+' ON '+target+
            " FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Audit history is immutable';");
        }
        // INFORMATION_SCHEMA.TRIGGERS normally requires a mutating TRIGGER
        // grant. Expose just the expected trigger count to runtime readers.
        if (entity==='outbox') {
          const schemaExpr = schema===undefined ? 'DATABASE()' : "'"+schema+"'";
          const check=table(derived(name,'_checks'));
          sql.push('CREATE PROCEDURE '+ifAbsent+check+'() READS SQL DATA SQL SECURITY DEFINER'+
            ' SELECT COUNT(*) AS immutable_count FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='+schemaExpr+
            " AND TRIGGER_NAME='"+derived(name,'_immutable')+"' AND EVENT_OBJECT_TABLE='"+name+
            "' AND EVENT_MANIPULATION='UPDATE' AND ACTION_TIMING='BEFORE' AND ACTION_STATEMENT LIKE 'SIGNAL SQLSTATE %45000%';");
        }
      }
    }
    if (!ms && Object.values(lockTables).includes(entity)) {
      const lock=table(derived(name,'_lock'));
      create(lock,['id TINYINT NOT NULL PRIMARY KEY']);
      sql.push('INSERT INTO '+lock+' (id) VALUES (1) ON DUPLICATE KEY UPDATE id=1;');
    }
  }
  return sql.join(separator);
}

module.exports = { buildSqlSchema, quote, derived, lockName };
