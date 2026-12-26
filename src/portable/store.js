'use strict';
const {setTimeout:delay}=require('node:timers/promises');
const {tables}=require('./shape');
const {assertSafeIdentifier}=require('../transports/shared');

const connectionKeys=['pool','sql','client','databaseName','schemaName','statementTimeoutMs','lockTimeoutMs'];
const storeKeys=[...connectionKeys,'outboxTableName','progressTableName','streamTableName','auditTableName','policyTableName','registryTable'];
const engines={mysql:'MySql',mariadb:'MariaDb',mssql:'MsSql',mongodb:'MongoDb'};

function createStore(engine,options) {
  if(!Object.hasOwn(engines,engine)) throw new TypeError('Unknown database engine');
  const {pool,sql,client,databaseName,schemaName,statementTimeoutMs,lockTimeoutMs}=options;
  if (schemaName!==undefined) assertSafeIdentifier(schemaName);
  if (databaseName!==undefined) assertSafeIdentifier(databaseName);
  if (databaseName!==undefined && schemaName!==undefined) throw new TypeError('Choose one database namespace');
  for (const value of [statementTimeoutMs,lockTimeoutMs]) {
    if (value!==undefined && (!Number.isSafeInteger(value)||value<1||value>86400000)) throw new TypeError('Invalid database timeout');
  }
  tables(options);
  if (engine==='mongodb') {
    if (pool!==undefined||sql!==undefined||schemaName!==undefined||!databaseName||typeof client?.startSession!=='function') {
      throw new TypeError('Provide a MongoClient and databaseName');
    }
    return require('./mongo-store').createMongoStore(engine,options);
  }
  if (client!==undefined || (engine==='mssql' ? !sql || databaseName!==undefined || typeof pool?.request!=='function' :
    sql!==undefined || typeof pool?.getConnection!=='function')) throw new TypeError('Provide a pool and matching SQL driver options');
  return require('./sql-store').createSqlStore(engine,options);
}

// Only repeat a known-aborted lock acquisition before any external work has
// started. Never retry an ambiguous commit or an application callback.
async function locked(store,name,work,options={}) {
  for(let attempt=0;;attempt++) {
    let entered=false;
    try {
      return await store.transaction(async tx=>{
        await tx.lock(name);
        entered=true;
        return work(tx);
      }, options);
    } catch(e) {
      if(entered||options.external||e?.status==='unknown'||e?.code!=='AUDIT_STORE_BUSY'||attempt>=16) throw e;
      await delay(Math.min(100,2**attempt)+attempt);
    }
  }
}
const initialization=(engine,store,part)=>engine==='mongodb'?{initialize:()=>store.initialize(part)}:{};
module.exports={engines,createStore,connectionKeys,storeKeys,locked,initialization};
