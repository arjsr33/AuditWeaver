'use strict';

const {randomBytes}=require('node:crypto');
const {tables}=require('./shape');
const {buildSqlSchema}=require('./sql-schema');
const {statements,busy}=require('./sql-statements');
const {namespace,timeouts,mysqlCheckout,msInput,msQuery,msRequest,withPoolGuard}=require('./sql-driver');
const {readiness}=require('./sql-metadata');

function mssqlType(sql,type) {
  if(type==='int')return sql.BigInt;
  if(type==='small')return sql.Int;
  if(type==='date')return sql.DateTime2(3);
  if(type==='bool')return sql.Bit;
  return sql.NVarChar(type==='text'?sql.MAX:Number(type.slice(3)));
}

const deadlockVictims=new WeakSet();
function mssqlExecute(connection,sql,limits) {
  return async (text,values=[],types=[])=>{
    const request=msRequest(connection,limits);
    values.forEach((v,i)=>{
      if(types[i])msInput(request,sql,'p'+i,mssqlType(sql,types[i]),v);
      else request.input('p'+i,v);
    });
    let result;
    try { result=await msQuery(request,text,limits); }
    catch(error) {
      if(error?.number===1205||error?.precedingErrors?.some(e=>e?.number===1205))deadlockVictims.add(error);
      throw error;
    }
    return {rows:result.recordset??[],rowCount:result.rowsAffected.reduce((s,n)=>s+n,0)};
  };
}
function mysqlExecute(raw) {
  return async (text,values=[])=>{
    const result=await raw(text,values);
    return Array.isArray(result)?{rows:result,rowCount:result.length}:{rows:[],rowCount:result.affectedRows};
  };
}
function unknown() {
  return Object.assign(new Error('SQL transaction outcome unknown'),{status:'unknown'});
}

// Acknowledged rollback preserves the original error. A timeout or disconnect
// during commit can mean the commit succeeded; never replay work automatically.
async function scoped(run,commit,rollback,discard,ownedMssql=false) {
  let value;
  try {value=await run();}
  catch(error) {
    try {await rollback();}
    catch {
      discard();
      // SQL Server 1205 explicitly rolls the victim back. Tedious then
      // rejects our redundant rollback, even though that outcome is known.
      if(ownedMssql&&deadlockVictims.has(error))throw busy();
      throw unknown();
    }
    if(ownedMssql&&deadlockVictims.has(error))throw busy();
    throw error;
  }
  try {await commit();}
  catch {discard();throw unknown();}
  return value;
}

function createSqlStore(engine,options) {
  const {pool,sql}=options;
  const ms=engine==='mssql',maria=engine==='mariadb';
  const defs=tables(options),schema=namespace(options,ms),defaults=timeouts(options);
  const setup={ms,maria,schema};
  if(ms&&(!sql?.ISOLATION_LEVEL||typeof pool.transaction!=='function'||typeof sql.NVarChar!=='function'||
      typeof sql.DateTime2!=='function'||!sql.BigInt||!sql.Int||!sql.Bit)) {
    throw new TypeError('Provide the node-mssql namespace and pool');
  }

  async function transaction(work,{external,readOnly=false,snapshot=false,rollback=false,lockTimeoutMs=defaults.lockTimeoutMs}={}) {
    const limits=timeouts({...defaults,lockTimeoutMs});
    const savepoint=external?'aw_'+randomBytes(12).toString('hex'):null;
    const run=execute=>work(statements(execute,defs,{...setup,lockTimeoutMs,external:!!external}));
    try {
      if(ms)return await withPoolGuard(pool,async()=>{
        const tx=external??pool.transaction();
        const execute=mssqlExecute(tx,sql,limits);
        if(external) {
          if(typeof tx.begin!=='function'||typeof tx.request!=='function'||tx.parent!==pool)throw new TypeError('Supply an active MSSQL transaction on this pool');
          await execute('SAVE TRANSACTION '+savepoint);
        } else await tx.begin(snapshot?sql.ISOLATION_LEVEL.SNAPSHOT:sql.ISOLATION_LEVEL.READ_COMMITTED);
        const undo=()=>external?execute('ROLLBACK TRANSACTION '+savepoint):tx.rollback();
        return scoped(()=>run(execute),rollback?undo:()=>external?undefined:tx.commit(),undo,()=>{},!external);
      });
      if(external&&(typeof external.query!=='function'||typeof external.execute!=='function'||
        typeof external.beginTransaction!=='function'||typeof external.getConnection==='function')) {
        throw new TypeError('Supply an active transaction on one pinned SQL client');
      }
      return await mysqlCheckout(pool,maria,limits,async(raw,client,discard)=>{
        const ctl=text=>client.query(text);
        const save=()=>ctl('SAVEPOINT '+savepoint);
        const release=()=>ctl('RELEASE SAVEPOINT '+savepoint);
        if(external) {
          // SAVEPOINT itself can succeed under autocommit. Its immediate
          // RELEASE must also succeed before any application row is inserted.
          await save();
          await release();
          await save();
        } else {
          try {
            await ctl('SET TRANSACTION ISOLATION LEVEL '+(snapshot?'REPEATABLE READ':'READ COMMITTED'));
            await ctl('START TRANSACTION'+(readOnly?' READ ONLY':''));
          } catch(error) {discard();throw error;}
        }
        const undo=async()=>{
          if(!external)return ctl('ROLLBACK');
          await ctl('ROLLBACK TO SAVEPOINT '+savepoint);
          await release();
        };
        return scoped(()=>run(mysqlExecute(raw)),rollback?undo:()=>external?release():ctl('COMMIT'),undo,discard);
      },external);
    } catch(error) {
      if(error?.status!=='unknown'&&(ms?[1205,1222].includes(error?.number):[1205,1213].includes(error?.errno)))throw busy();
      throw error;
    }
  }

  async function check(strictSchema=false) {
    try {
      const inspect=execute=>readiness(async(text,args)=>(await execute(text,args)).rows,setup,defs,strictSchema);
      if(ms)return await withPoolGuard(pool,()=>inspect(mssqlExecute(pool,sql,defaults)));
      return await mysqlCheckout(pool,maria,defaults,raw=>inspect(mysqlExecute(raw)));
    } catch {
      return {reachable:false,readReady:false,writeReady:false,captureReady:false,workerReady:false};
    }
  }
  return {transaction,readiness:check};
}
module.exports={createSqlStore,buildSqlSchema};
