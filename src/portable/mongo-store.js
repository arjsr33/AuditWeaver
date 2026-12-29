'use strict';

const { snapshotJson, assertRecord } = require('../validation');
const { optionsFor } = require('../options');
const { MongoDbAuditTransport } = require('../transports/mongodb');
const { mongoDeadline, mongoGrants, mongoHealth, hasIndex } = require('../transports/mongo-metadata');
const { assertSafeIdentifier } = require('../transports/shared');
const { tables } = require('./shape');

const parts = {
  outbox: ['outbox', 'queue'],
  worker: ['progress', 'stream'],
  policy: ['policy'],
  lifecycle: ['lifecycle']
};
const mutexes = { capture:'outbox', stream:'stream', policy:'policy', lifecycle:'lifecycle' };
const collation = { locale:'simple' };
const concern = { w:'majority' };
const indexes = {
  outbox: [
    [{delivery_id:1}, true],
    [{transaction_id:1}, true, {is_primary:true}],
    [{transaction_id:1, delivery_id:1}],
    [{capture_order:1}, true]
  ],
  queue: [[{delivery_id:1}, true], [{capture_order:1},true], [{available_at:1, capture_order:1}]],
  progress: [[{delivery_id:1},true], [{status:1, next_attempt_at:1, delivery_id:1}],
    [{status:1, delivered_at:1, delivery_id:1}]],
  stream: [[{stream_id:1}, true]],
  policy: [[{revision:1}, true], [{revision_id:1}, true]],
  lifecycle: [[{entry_id:1},true], [{scope_kind:1, tenant_id:1, target_table:1, kind:1, hold_id:1}],
    [{target_table:1, scope_kind:1, tenant_id:1, run_id:1}]]
};

function storeError(code, status='failed') {
  return Object.assign(new Error(code), {code,status});
}

function requireField(table, field) {
  if (!Object.hasOwn(table.columns,field)) throw new TypeError('Invalid internal column');
  return field;
}

function scalar(value) {
  if (value===null || typeof value==='string' || typeof value==='boolean' ||
      (typeof value==='number' && Number.isFinite(value)) ||
      (value instanceof Date && Number.isFinite(value.getTime()))) return value;
  throw new TypeError('Invalid internal value');
}

// Filter names and operators only originate in package code. Treat application
// data as values, never executable driver predicates or stored expressions.
function predicate(table, where) {
  const filter = {};
  for (const [field, value] of Object.entries(where)) {
    requireField(table, field);
    if (Array.isArray(value)) filter[field]={$in:value.map(scalar)};
    else if (value && typeof value==='object' && !(value instanceof Date)) {
      const entries=Object.entries(value);
      if (!entries.length) throw new TypeError('Empty comparison');
      filter[field]={};
      for (const [op, bound] of entries) {
        if (!['lt','lte','gt','gte','ne'].includes(op)) throw new TypeError('Invalid comparison');
        filter[field]['$'+op]=scalar(bound);
      }
    } else filter[field] = value === null ? {$type:'null'} : scalar(value);
  }
  return filter;
}

function seek(order, after) {
  if (!order.length || order.length!==after.length) throw new TypeError('Cursor order mismatch');
  return { $or:order.map(([field,direction],i)=>({
    ...Object.fromEntries(order.slice(0,i).map(([name],j)=>[name,scalar(after[j])])),
    [field]:{[direction===1?'$gt':'$lt']:scalar(after[i])}
  }))};
}

// Only materialize a bounded serialized envelope, even on a malformed row.
function bounded(field, bytes, invalid=null) {
  const input='$'+field;
  return {$cond:[{$eq:[{$type:input},'string']},
    {$cond:[{$lte:[{$strLenBytes:input},bytes]},input,invalid]},
    {$cond:[{$eq:[{$type:input},'null']},null,invalid]}]};
}

function project(table, row) {
  if (row._id !== row[table.key]) throw storeError('AUDIT_STORE_IDENTITY_MISMATCH');
  const result={};
  for (const field of Object.keys(table.columns)) result[field]=row[field];
  return result;
}

function encode(table, row) {
  const result={};
  for (const [name,type] of Object.entries(table.columns)) {
    const value=row[name]===undefined && type.endsWith('?') ? null : row[name];
    result[name]=scalar(value);
  }
  result._id = result[table.key];
  return result;
}

function businessValues(data, filter=false) {
  assertRecord(data,'Business fields');
  if (!Object.keys(data).length) throw new TypeError('Empty business fields');
  for (const [key,value] of Object.entries(data)) {
    assertSafeIdentifier(key);
    if (filter) scalar(value);
    else if (Array.isArray(value) || (value !== null && typeof value === 'object')) throw new TypeError('Use scalar business fields');
  }
  return data;
}

function businessCommand(input, values, reserved) {
  if (values!==undefined && (!Array.isArray(values) || values.length)) throw new TypeError('MongoDB business statements use named fields');
  const data=snapshotJson(input,{rejectUndefined:true,rejectUnsafeKeys:true,maxBytes:262144});
  const {collection, operation} = optionsFor(data,['collection','operation','document','filter','update'],'MongoDB business operation');
  if (reserved.has(assertSafeIdentifier(collection))) throw new TypeError('Reserved audit collection');
  const keys={ insertOne:['document'], findOne:['filter'], deleteOne:['filter'], updateOne:['filter','update'] };
  if (!Object.hasOwn(keys, operation) || typeof operation!=='string') throw new TypeError('Unsupported business operation');
  const cmd=optionsFor(data,['collection','operation',...keys[operation]],'MongoDB business operation');
  for (const name of keys[operation]) businessValues(cmd[name], name==='filter');
  if (operation==='insertOne' && !['string','number'].includes(typeof cmd.document._id)) throw new TypeError('Supply an opaque document ID');
  if (cmd.update && Object.hasOwn(cmd.update,'_id')) throw new TypeError('Document identity is immutable');
  return cmd;
}

function createMongoStore(engine, options) {
  const {client,databaseName,statementTimeoutMs,lockTimeoutMs} = options;
  if (engine!=='mongodb' || typeof client?.db!=='function' || typeof client.startSession!=='function' ||
      typeof databaseName!=='string' || !/^[A-Za-z0-9_-]{1,63}$/u.test(databaseName) ||
      ['admin','config','local'].includes(databaseName)) throw new TypeError('MongoDB requires a connected MongoClient and an application databaseName');
  const db=client.db(databaseName), entities=tables(options);
  const limit=mongoDeadline(statementTimeoutMs,lockTimeoutMs);
  const collection=entity=>db.collection(entities[entity].name);
  const lockName=entity=>entities[entity].name+'_locks';
  const reserved=new Set(Object.values(entities).map(table=>table.name));
  for (const entity of Object.values(mutexes)) {
    if (reserved.has(lockName(entity))) throw new TypeError('Conflicting MongoDB lock collection');
    reserved.add(lockName(entity));
  }

  // An overlapping local capture would immediately lose the MongoDB write
  // conflict on the same mutex document and restart an entire transaction.
  // Give local producers bounded FIFO admission before the first database
  // write. The database lock remains mandatory across all hosts and clients.
  let capturing=false;
  const waiters=new Set();
  async function admitCapture(ms) {
    if (!capturing) { capturing=true; return; }
    if (waiters.size>=64) throw storeError('AUDIT_STORE_BUSY');
    await new Promise((resolve,reject)=>{
      const admit=()=>{ clearTimeout(timer); resolve(); };
      const timer=setTimeout(()=>{
        waiters.delete(admit);
        reject(storeError('AUDIT_STORE_BUSY'));
      },Math.min(ms??500,500));
      waiters.add(admit);
    });
  }
  function leaveCapture() {
    const [next]=waiters;
    if (!next) { capturing=false; return; }
    waiters.delete(next);
    next();
  }

  async function hello() {
    const server=await db.command({hello:1,...limit},{readPreference:'primary'});
    if (!server.setName || !server.isWritablePrimary || !server.logicalSessionTimeoutMinutes ||
        !(server.localTime instanceof Date) || server.maxWireVersion < 21) {
      throw storeError('AUDIT_STORE_REPLICA_SET_REQUIRED');
    }
    return server.localTime;
  }

  async function indexed(entity,deadline=limit) {
    const keys=await collection(entity).listIndexes(deadline).toArray();
    return keys.every(k=>k.expireAfterSeconds===undefined) && keys.some(i=>i.name==='_id_') &&
      indexes[entity].every(args=>hasIndex(keys,...args));
  }

  async function initialize(part) {
    if (!Object.hasOwn(parts,part)) throw new TypeError('Unknown MongoDB schema component');
    await hello();
    if (part==='worker') {
      await new MongoDbAuditTransport({collection:collection('audit'),statementTimeoutMs,lockTimeoutMs}).initialize();
    }
    for (const entity of parts[part]) {
      for (const [key,unique=false,partial] of indexes[entity]) {
        await collection(entity).createIndex(key,{...limit,collation,unique,
          ...(partial ? {partialFilterExpression:partial} : {}),writeConcern:concern});
      }
      if (!await indexed(entity)) throw storeError('AUDIT_STORE_SCHEMA_INVALID');
      if (Object.values(mutexes).includes(entity)) {
        const locks=db.collection(lockName(entity));
        const latest=entity==='outbox' && await collection(entity).findOne({},
          {...limit,projection:{capture_order:1},sort:{capture_order:-1}});
        if (latest) {
          const mutex=await locks.findOne({_id:'mutex'},limit);
          if (!Number.isSafeInteger(mutex?.revision) || !Number.isSafeInteger(latest.capture_order) ||
            mutex.revision<latest.capture_order) throw storeError('AUDIT_STORE_COUNTER_INVALID');
        }
        const result=await locks.updateOne({_id:'mutex'},{$setOnInsert:{revision:0}},
          {...limit,upsert:true,writeConcern:concern,collation});
        if (!result.acknowledged) throw storeError('AUDIT_STORE_INITIALIZE_FAILED');
      }
    }
  }

  async function readiness(strictSchema=false) {
    const audit=await mongoHealth(collection('audit'),limit,strictSchema);
    const result={...audit,captureReady:false,workerReady:false};
    try {
      await hello();
      const can=await mongoGrants(db,limit);
      const allows=(entity,...actions)=>actions.every(action=>can(entities[entity].name,action,true));
      const lockReady=async entity=>{
        const name=lockName(entity);
        if (!can(name,'find',true) || !can(name,'update',true)) return false;
        const latest=entity==='outbox' && await collection(entity).findOne({},
          {...limit,projection:{capture_order:1},sort:{capture_order:-1}});
        const row=await db.collection(name).findOne({_id:'mutex'},limit);
        if (!Number.isSafeInteger(row?.revision) || row.revision<0) return false;
        return !latest || (Number.isSafeInteger(latest.capture_order) && row.revision>=latest.capture_order);
      };
      if (!await indexed('outbox') || !await indexed('queue') || !allows('outbox','find')) return Object.freeze(result);
      result.captureReady=allows('outbox','insert') && allows('queue','insert') && await lockReady('outbox');
      result.workerReady=audit.writeReady && audit.readReady && allows('queue','find','insert','update','remove') &&
        allows('progress','find','insert','update') && allows('stream','find','insert','update') &&
        await indexed('progress') && await indexed('stream') && await lockReady('stream');
    } catch { /* Failure of one probe cannot assert capability. */ }
    return Object.freeze(result);
  }

  function methods(session,deadline,readOnly,beforeLock) {
    const opts={session,...deadline,collation};
    const writing=()=>{if(readOnly)throw storeError('AUDIT_STORE_READ_ONLY');};
    const loaded=new Set();
    async function checkIndexes(entity) {
      if (loaded.has(entity)) return;
      const valid=entity==='audit' ? (await mongoHealth(collection(entity),deadline)).writeReady : await indexed(entity,deadline);
      if (!valid) throw storeError('AUDIT_STORE_SCHEMA_INVALID');
      loaded.add(entity);
    }

    async function find(entity,where={}, {order=[],limit=100,after,maxEventBytes}={}) {
      if (!Number.isSafeInteger(limit) || limit<=0) throw new TypeError('Invalid MongoDB query bound');
      const table=entities[entity];
      const fields=order.map(k=>k.startsWith('-')?[requireField(table,k.slice(1)),-1]:[requireField(table,k),1]);
      if (entity==='audit') for (const order of fields) if (order[0]==='event_id') order[0]='_id';
      const base=predicate(table,where);
      // Direct storage uses the MongoDB identity index as its event-ID
      // lookup. Keep worker head/duplicate lookups off retained-history scans.
      if (entity==='audit' && Object.hasOwn(base,'event_id')) {
        base._id=base.event_id;
        delete base.event_id;
      }
      const filter=after ? {$and:[base,seek(fields,after)]} : base;
      const projection=Object.fromEntries(Object.keys(table.columns).map(key=>[key,1]));
      if (entity==='audit') projection.event_json=bounded('event_json',maxEventBytes??16777216);
      // Oversized source/preparation strings must stay unparseable: null
      // would incorrectly make a corrupt preparation look like a fresh one.
      if (entity==='outbox') projection.intent_json=bounded('intent_json',4096,'');
      if (entity==='progress') projection.prepared_json=bounded('prepared_json',131072,'');
      const result=await collection(entity).find(filter,{...opts,projection,limit,sort:Object.fromEntries(fields)}).toArray();
      return result.map(row=>project(table,row));
    }

    async function insert(entity,rows) {
      writing();
      if (!Array.isArray(rows)) rows=[rows];
      if (!rows.length) return;
      await checkIndexes(entity);
      const docs=rows.map(row=>encode(entities[entity],row));
      const result=await collection(entity).insertMany(docs,{session,...deadline,ordered:true});
      if (!result.acknowledged || result.insertedCount!==docs.length) throw storeError('AUDIT_STORE_INSERT_FAILED');
    }

    async function update(entity,where,patch) {
      writing();
      const table=entities[entity];
      const fields={};
      for (const [key, value] of Object.entries(patch)) {
        requireField(table,key);
        if (key===table.key) throw new TypeError('Identity is immutable');
        fields[key]=scalar(value);
      }
      const result=await collection(entity).updateMany(predicate(table,where),{$set:fields},opts);
      if (!result.acknowledged) throw storeError('AUDIT_STORE_UPDATE_FAILED');
      return result.matchedCount;
    }

    async function replaceMany(entity,rows) {
      writing();
      if (entity!=='progress') throw new TypeError('Only delivery progress can be replaced');
      if (!rows.length) return 0;
      const batch=rows.map(row=>({replaceOne:{filter:{_id:row.delivery_id},replacement:encode(entities[entity],row),collation}}));
      const result=await collection(entity).bulkWrite(batch,{session,...deadline,ordered:true});
      return result.matchedCount;
    }

    async function remove(entity,where) {
      writing();
      const result=await collection(entity).deleteMany(predicate(entities[entity],where),opts);
      if (!result.acknowledged) throw storeError('AUDIT_STORE_DELETE_FAILED');
      return result.deletedCount;
    }

    // MongoDB rejects competing transactional writes with a transient error,
    // fencing stale snapshots. The package does not replay business callbacks.
    let captureOrder;
    async function lock(name) {
      writing();
      if (!Object.hasOwn(mutexes,name)) throw new TypeError('Unknown database mutex');
      await beforeLock(name);
      const value=await db.collection(lockName(mutexes[name])).findOneAndUpdate(
        {_id:'mutex'},{$inc:{revision:1}},{...opts,returnDocument:'after',includeResultMetadata:false});
      if (!Number.isSafeInteger(value?.revision) || value.revision<1) throw storeError('AUDIT_STORE_LOCK_UNAVAILABLE');
      if (name==='capture') captureOrder=value.revision;
    }

    async function enqueue(row) {
      if (captureOrder===undefined) await lock('capture');
      const capture_order=captureOrder;
      captureOrder=undefined;
      await insert('outbox',{...row,capture_order});
      await insert('queue',{delivery_id:row.delivery_id,capture_order,available_at:new Date(0)});
    }

    async function totals() {
      const [row]=await collection('outbox').aggregate([
        {$group:{_id:null,events:{$sum:1},bytes:{$sum:{$strLenBytes:'$intent_json'}}}}
      ],opts).toArray();
      if (!row) return {events:0,bytes:0};
      if (![row.events,row.bytes].every(Number.isSafeInteger)) throw storeError('AUDIT_STORE_CAPACITY_UNKNOWN');
      return {events:row.events,bytes:row.bytes};
    }

    async function business(statement,values) {
      writing();
      const {collection:name,operation,filter,document,update}=businessCommand(statement,values,reserved);
      const target=db.collection(name);
      if (operation==='findOne') {
        const row=await target.findOne(filter,opts);
        return {rows:row?[row]:[],rowCount:row?1:0};
      }
      const result=operation==='insertOne' ? await target.insertOne(document,{session,...deadline}) :
        operation==='updateOne' ? await target.updateOne(filter,{$set:update},opts) :
          await target.deleteOne(filter,opts);
      if (!result.acknowledged) throw storeError('AUDIT_STORE_BUSINESS_FAILED');
      return {rows:[],rowCount:result.matchedCount??result.deletedCount??1};
    }

    return Object.freeze({find,insert,update,replaceMany,remove,lock,enqueue,totals,business,now:hello});
  }

  async function transaction(work,{external,readOnly=false,snapshot=false,rollback=false,lockTimeoutMs:override}={}) {
    await hello();
    const own=external===undefined;
    const deadline=mongoDeadline(statementTimeoutMs,override??lockTimeoutMs);
    const session=own?client.startSession():external;
    if (!own && (!session?.inTransaction?.() || session.client!==client ||
      session.transaction?.options?.readConcern?.level!=='snapshot' ||
      session.transaction.options.writeConcern?.w!=='majority')) {
      throw storeError('AUDIT_STORE_ACTIVE_SNAPSHOT_REQUIRED');
    }
    let commitSent=false, firstLock=true, admitted=false;
    async function beforeLock(name) {
      if (firstLock && own && name==='capture') {
        await admitCapture(deadline.maxTimeMS);
        admitted=true;
      }
      firstLock=false;
    }
    try {
      if (own) session.startTransaction({readConcern:{level:'snapshot'},writeConcern:concern,readPreference:'primary',
        ...(deadline.maxTimeMS?{maxCommitTimeMS:deadline.maxTimeMS}:{})});
      const value=await work(methods(session,deadline,readOnly||snapshot,beforeLock));
      if (!session.inTransaction()) throw storeError('AUDIT_STORE_TRANSACTION_UNKNOWN','unknown');
      if (rollback) await session.abortTransaction();
      else if (own) {
        commitSent=true;
        await session.commitTransaction();
      }
      return value;
    } catch(error) {
      if (commitSent) throw storeError('AUDIT_STORE_COMMIT_UNKNOWN','unknown');
      if (session.inTransaction()) {
        try { await session.abortTransaction(); }
        catch { throw storeError('AUDIT_STORE_ROLLBACK_UNKNOWN','unknown'); }
      }
      if (error?.code===112 || error?.code===24 || error?.hasErrorLabel?.('TransientTransactionError')) {
        throw storeError('AUDIT_STORE_BUSY');
      }
      throw error;
    } finally {
      if (admitted) leaveCapture();
      if (own) await session.endSession();
    }
  }

  return Object.freeze({transaction,initialize,readiness});
}

module.exports={createMongoStore};
