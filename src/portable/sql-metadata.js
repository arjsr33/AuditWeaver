'use strict';

const { schemaStatus, compatible, sqlSchema } = require('../transports/strict-schema');
const { qualify } = require('./sql-driver');

function facts(rows, indexes, required, primary, pairs = [], strictEngine) {
  const fields = new Map(rows.map(r=>[r.colname, r]));
  const missingColumns = Object.freeze(required.filter(k=>!fields.has(k)));
  const keys = new Map();
  for (const row of indexes) {
    if (!keys.has(row.name)) keys.set(row.name,[]);
    keys.get(row.name).push(Number(row.nonunique) || row.prefix_length ? '' : row.colname);
  }
  const unique = [...keys.values()].map(cols=>cols.join(','));
  const identityKeys = [primary,...pairs].every(key=>unique.includes(key));
  const readable = rows.length > 0 && rows.every(r=>Number(r.can_read)===1);
  const writable = rows.length > 0 && rows.every(r=>Number(r.can_write)===1);
  const updatable = rows.length > 0 && rows.every(r=>Number(r.can_update)===1);
  const transactional = rows.length > 0 && rows.every(r=>Number(r.txn)===1);
  const tablePresent = rows.length > 0;
  const status = strictEngine ? sqlSchema(rows, strictEngine) : undefined;
  const structural = tablePresent && identityKeys && !missingColumns.length && compatible(status);
  const schemaReadable = readable && !missingColumns.length;
  const ready = structural && readable;
  return {ready,schemaReadable,identityKeys,readable,writable,updatable,transactional,tablePresent,
    missingColumns,...status,reachable:true,readReady:ready,writeReady:structural && writable};
}

async function sqlMetadata(query, ms, schema, table, required, primary, pairs, strictSchema=false) {
  const strictEngine = strictSchema && (ms ? 'mssql' : 'mysql');
  if (ms) {
    const name = qualify(table,schema,true);
    const rows = await query("SELECT c.name AS colname, " +
      (strictSchema ? "TYPE_NAME(c.system_type_id) AS data_kind,c.is_nullable AS is_nullable_flag," +
        "c.max_length AS char_capacity,c.scale AS date_scale," +
        "CASE WHEN c.is_computed=1 OR c.is_identity=1 OR c.generated_always_type<>0 THEN 1 ELSE 0 END AS is_generated_flag," : "") +
      "HAS_PERMS_BY_NAME(@p0,'OBJECT','SELECT',c.name,'COLUMN') AS can_read," +
      "HAS_PERMS_BY_NAME(@p0,'OBJECT','INSERT') AS can_write," +
      "HAS_PERMS_BY_NAME(@p0,'OBJECT','UPDATE',c.name,'COLUMN') AS can_update,1 AS txn " +
      "FROM sys.columns c WHERE c.object_id=OBJECT_ID(@p0,'U')",[name]);
    const indexes = await query("SELECT i.name AS name,c.name AS colname FROM sys.indexes i " +
      "JOIN sys.index_columns k ON i.object_id=k.object_id AND i.index_id=k.index_id " +
      "JOIN sys.columns c ON c.object_id=k.object_id AND c.column_id=k.column_id " +
      "WHERE i.object_id=OBJECT_ID(@p0,'U') AND i.is_unique=1 AND i.is_disabled=0 AND i.is_hypothetical=0 " +
      "AND i.has_filter=0 AND k.key_ordinal>0 ORDER BY i.name,k.key_ordinal",[name]);
    return facts(rows,indexes,required,primary,pairs,strictEngine);
  }
  const args = [schema ?? null,table];
  const rows = await query("SELECT c.COLUMN_NAME AS colname," +
    (strictSchema ? "c.DATA_TYPE AS data_kind,c.IS_NULLABLE='YES' AS is_nullable_flag," +
      "c.CHARACTER_MAXIMUM_LENGTH AS char_capacity,c.DATETIME_PRECISION AS date_scale," +
      "COALESCE(c.GENERATION_EXPRESSION,'')<>'' AS is_generated_flag,c.CHARACTER_SET_NAME AS char_set," : "") +
    "FIND_IN_SET('select',LOWER(c.PRIVILEGES))>0 AS can_read," +
    "FIND_IN_SET('insert',LOWER(c.PRIVILEGES))>0 AS can_write,FIND_IN_SET('update',LOWER(c.PRIVILEGES))>0 AS can_update," +
    "t.ENGINE='InnoDB' AS txn FROM information_schema.COLUMNS c JOIN information_schema.TABLES t " +
    "ON t.TABLE_SCHEMA=c.TABLE_SCHEMA AND t.TABLE_NAME=c.TABLE_NAME WHERE c.TABLE_SCHEMA=COALESCE(?,DATABASE()) AND c.TABLE_NAME=?",args);
  const indexes = await query('SELECT INDEX_NAME AS name,COLUMN_NAME AS colname,NON_UNIQUE AS nonunique,SUB_PART AS prefix_length ' +
    'FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=COALESCE(?,DATABASE()) AND TABLE_NAME=? ORDER BY INDEX_NAME,SEQ_IN_INDEX',args);
  return facts(rows,indexes,required,primary,pairs,strictEngine);
}

async function auditHealth(query, ms, schema, table, required, strictSchema=false) {
  try {
    const info = await sqlMetadata(query,ms,schema,table,required,'event_id',['stream_id,sequence_number'],strictSchema);
    // Keep the historic SELECT probe for service accounts and inherited roles.
    if (info.tablePresent && !info.missingColumns.length && info.readable) {
      await query('SELECT '+required.join(', ')+' FROM '+qualify(table,schema,ms)+' WHERE 1=0',[]);
    }
    return Object.freeze(info);
  } catch {
    return Object.freeze({...facts([],[],required,'event_id'),reachable:false,...(strictSchema && schemaStatus())});
  }
}

const {derived,lockName}=require('./sql-schema');
async function readiness(query,{ms,maria,schema},defs,strictSchema=false) {
  const result={reachable:true,readReady:false,writeReady:false,captureReady:false,workerReady:false};
  const inspect=(k,pairs=[])=>sqlMetadata(query,ms,schema,defs[k].name,Object.keys(defs[k].columns),defs[k].key,pairs,strictSchema && k==='audit');
  async function mutex(name) {
    if(ms)return true;
    const table=lockName(defs,name);
    const info=await sqlMetadata(query,false,schema,table,['id'],'id');
    if(!info.readReady||!info.transactional||(!maria&&!info.updatable))return false;
    return (await query('SELECT id FROM '+qualify(table,schema,false)+' WHERE id=1',[])).length===1;
  }
  async function canDelete(name) {
    if(ms)return (await query("SELECT HAS_PERMS_BY_NAME(@p0,'OBJECT','DELETE') AS ok",[qualify(name,schema,true)]))[0]?.ok===1;
    // EXPLAIN checks the pinned connection's effective DELETE privilege, including
    // active roles and escaped database grants. Never execute even a no-op DELETE.
    const plan=await query('EXPLAIN DELETE FROM '+qualify(name,schema,false)+' WHERE 1=0',[]);
    return plan.length>0;
  }
  const direct=await inspect('audit',['stream_id,sequence_number']);
  if(strictSchema)Object.assign(result,schemaStatus(direct.schemaChecked,direct.incompatibleColumns));
  result.readReady=direct.readReady;
  result.writeReady=direct.writeReady;
  let lockingReads=!ms;
  if(ms) {
    // Snapshot verification and queue claims have distinct database prerequisites.
    // A missing flag must not invalidate unrelated direct or capture privileges.
    result.snapshotReady=false;
    try {
      const [flags]=await query('SELECT is_read_committed_snapshot_on, snapshot_isolation_state '+
        'FROM sys.databases WHERE database_id=DB_ID()',[]);
      lockingReads=flags?.is_read_committed_snapshot_on===false||flags?.is_read_committed_snapshot_on===0;
      result.snapshotReady=direct.readReady&&flags?.snapshot_isolation_state===1;
    } catch { /* Insufficient visibility cannot establish these capabilities. */ }
  }
  const source=await inspect('outbox',ms?['capture_order']:['capture_order','primary_tx']);
  const queue=await inspect('queue',['capture_order']);
  if(!source.transactional||!source.readReady||!queue.transactional||!queue.writeReady)return result;
  const name=defs.outbox.name;
  try {
    if(ms) {
      const qualified=qualify(name,schema,true);
      const triggers=await query("SELECT 1 AS ok FROM sys.triggers t JOIN sys.trigger_events e ON e.object_id=t.object_id "+
        "WHERE t.parent_id=OBJECT_ID(@p0,'U') AND t.name=@p1 AND t.is_disabled=0 AND t.is_instead_of_trigger=0 AND e.type_desc='UPDATE'",
      [qualified,derived(name,'_immutable')]);
      if(!triggers.length)return result;
      const unique=await query("SELECT i.filter_definition AS predicate FROM sys.indexes i WHERE i.object_id=OBJECT_ID(@p0,'U') AND i.name='aw_primary_tx' "+
        "AND i.is_unique=1 AND i.is_disabled=0 AND i.has_filter=1 AND INDEX_COL(@p0,i.index_id,1)='transaction_id' AND INDEX_COL(@p0,i.index_id,2) IS NULL",[qualified]);
      // SQL Server serializes the supplied WHERE is_primary=1 predicate as
      // ([is_primary]=(1)). A differently filtered index cannot enforce replay.
      if(unique[0]?.predicate!=='([is_primary]=(1))')return result;
    } else {
      const checks=qualify(derived(name,'_checks'),schema,false);
      if(Number((await query('CALL '+checks+'()',[]))[0]?.[0]?.immutable_count)!==1)return result;
    }
    result.captureReady=source.writeReady&&await mutex('capture');
    if(!lockingReads||!direct.transactional||!direct.readReady||!direct.writeReady||!queue.readReady||!queue.updatable||!await canDelete(defs.queue.name))return result;
    for(const entity of ['progress','stream']) {
      const info=await inspect(entity);
      if(!info.transactional||!info.readReady||!info.writeReady||!info.updatable)return result;
    }
    result.workerReady=await mutex('stream');
  } catch { /* Missing grants to the immutable-source probe are a failed capability. */ }
  return result;
}
module.exports={sqlMetadata,auditHealth,readiness};
