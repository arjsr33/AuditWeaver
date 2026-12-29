'use strict';
const { strictMode, schemaStatus } = require('../transports/strict-schema');

const {optionsFor}=require('../options');
const {createStore,engines,storeKeys}=require('./store');
const {createOutbox}=require('./outbox');
const {createHistory}=require('./policy');
const {createSigner}=require('./signer');
const {createLifecycle}=require('./lifecycle');
const {createWorker}=require('./worker');
const {createPostgresOutboxPolicyResolver:resolver}=require('../delivery/policy-bound-outbox');
const {verifySnapshot,compare}=require('./snapshot');
const {buildSqlSchema}=require('./sql-schema');

const parts={Outbox:'outbox',OutboxWorker:'worker',Lifecycle:'lifecycle',Policy:'policy'};
const names={outbox:['outboxTableName'],worker:['progressTableName','streamTableName'],policy:['policyTableName'],lifecycle:['registryTable']};
function build(engine,part,input={}) {
  const allowed=[...names[part],'schemaName'];
  if(engine!=='mssql')allowed.push('databaseName');
  const alias=part==='outbox'||part==='policy';
  if(alias)allowed.push('tableName');
  const config=optionsFor(input,allowed,'Schema');
  if(alias&&config.tableName!==undefined){
    const key=names[part][0];
    if(config[key]!==undefined)throw new TypeError('Choose one table name');
    config[key]=config.tableName;
    delete config.tableName;
  }
  if(config.databaseName!==undefined&&config.schemaName!==undefined)throw new TypeError('Choose one namespace');
  return buildSqlSchema(engine,part,config);
}

async function readiness(engine,input) {
  const config=optionsFor(input,[...storeKeys,'strictSchema'],'Readiness');
  const strictSchema=strictMode(config.strictSchema);
  const store=createStore(engine,config);
  const unavailable={ready:false,reachable:false,readReady:false,writeReady:false,captureReady:false,workerReady:false};
  if(engine==='mssql') unavailable.snapshotReady=false;
  try {
    const result=await store.readiness(strictSchema);
    const flags={};
    for(const flag of Object.keys(unavailable))flags[flag]=result[flag]===true;
    if(strictSchema)Object.assign(flags,schemaStatus(result.schemaChecked,result.incompatibleColumns));
    flags.ready=flags.readReady&&flags.writeReady&&flags.captureReady&&flags.workerReady;
    return Object.freeze(flags);
  } catch{return Object.freeze({...unavailable,...(strictSchema&&schemaStatus())});}
}

function validate(engine,input) {
  const factories={capture:o=>createOutbox(engine,o),policyCapture:o=>createOutbox(engine,o,true),
    worker:o=>createWorker(engine,o),signer:o=>createSigner(engine,o),policyHistory:o=>createHistory(engine,o),
    lifecycle:o=>createLifecycle(engine,o),
    transport:o=>{
      const {[engines[engine]+'AuditTransport']:Transport}=engine==='mongodb'?require('../transports/mongodb'):require('../transports/sql');
      return new Transport(o);
    }};
  const selected=optionsFor(input,Object.keys(factories),'Audit configuration');
  const {capture,policyCapture,worker}=selected;
  if(!Object.values(selected).some(value=>value!==undefined)||(capture!==undefined&&policyCapture!==undefined)) {
    throw new TypeError('Choose at least one component and a single capture mode');
  }
  for(const [name,value] of Object.entries(selected))if(value!==undefined)factories[name](value);
  const source=capture??policyCapture;
  const namespace=o=>o.schemaName??o.databaseName??(engine==='mssql'?'dbo':'');
  if(source&&worker&&(namespace(source)!==namespace(worker)||(source.tableName??'audit_outbox')!==(worker.outboxTableName??'audit_outbox')||
    source.eventRegistry!==worker.eventRegistry||(policyCapture&&!worker.policyResolver))) {
    throw new TypeError('Align source namespace, table, registry and policy resolver');
  }
  return Object.freeze({capture:!!source,policyBound:!!policyCapture,transport:!!selected.transport,
    worker:!!worker,signer:!!selected.signer,policyHistory:!!selected.policyHistory,lifecycle:!!selected.lifecycle});
}

const api={};
for(const [engine,name] of Object.entries(engines)) {
  if(engine!=='mongodb')for(const [suffix,part] of Object.entries(parts))api['build'+name+suffix+'Schema']=input=>build(engine,part,input);
  api['create'+name+'Outbox']=input=>createOutbox(engine,input);
  api['createPolicyBound'+name+'Outbox']=input=>createOutbox(engine,input,true);
  api['create'+name+'PolicyHistory']=input=>createHistory(engine,input);
  api['create'+name+'OutboxPolicyResolver']=resolver;
  api['create'+name+'TransactionSigner']=input=>createSigner(engine,input);
  api['create'+name+'OutboxWorker']=input=>createWorker(engine,input);
  api['create'+name+'Lifecycle']=input=>createLifecycle(engine,input);
  api['check'+name+'Readiness']=input=>readiness(engine,input);
  api['validate'+name+'AuditConfig']=input=>validate(engine,input);
  api['verify'+name+'Snapshot']=input=>verifySnapshot(engine,input);
  api['capture'+name+'ContinuityReference']=input=>verifySnapshot(engine,input,true);
  api['compare'+name+'ContinuityReferences']=(before,after)=>compare(engine,before,after);
}
module.exports=Object.freeze(api);
