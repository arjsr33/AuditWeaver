'use strict';
const {types}=require('node:util');
const {optionsFor}=require('../options');
const {deepFreeze,snapshotJson}=require('../validation');
const {assertRegistry}=require('../delivery/event-registry');
const {createAdmission,isOutboxPolicyError}=require('../delivery/policy-bound-outbox');
const {prepareTransaction,prepareOutboxIntent,additionalIntents,preparedEnvelope,positiveLimit,
  receiptList,verifiedReceipts,deferredIntents,businessStatement,rejected,isCaptureError}=require('../delivery/postgres-outbox');
const {createStore,initialization,locked,connectionKeys}=require('./store');

const captureKeys=[...connectionKeys,'tableName','maxEvents','maxBytes','maxStoredEvents','maxStoredBytes','eventRegistry'];
const policyKeys=['policyHistory','policyCredentials','policyRevision'];
const known=new WeakSet();
function failure(code,transactionId,status='failed',receipts=[]) {
  const error=Object.assign(new Error('Outbox operation failed'),{code,status,transactionId,receipts:deepFreeze(receipts)});
  known.add(error);
  return Object.freeze(error);
}

function createOutbox(engine,input,bound=false,openStore=createStore) {
  const options=optionsFor(input,bound?[...captureKeys,...policyKeys]:captureKeys,'Outbox');
  const {eventRegistry,tableName='audit_outbox',maxEvents=100,maxBytes=262144,maxStoredEvents,maxStoredBytes}=options;
  assertRegistry(eventRegistry);
  positiveLimit(maxEvents,1000);positiveLimit(maxBytes,4194304);
  if(maxStoredEvents!==undefined)positiveLimit(maxStoredEvents,1000000000);
  if(maxStoredBytes!==undefined)positiveLimit(maxStoredBytes,Number.MAX_SAFE_INTEGER);
  const store=openStore(engine,{...options,outboxTableName:tableName});
  const policy=bound?createAdmission(options.policyHistory,options.policyCredentials,options.policyRevision,eventRegistry):null;
  const {afterContext,finishAfter,replayAfter}=deferredIntents(eventRegistry);

  async function describe(raw,after) {
    const context=after?afterContext(raw):prepareTransaction(raw,eventRegistry);
    const admission=await policy?.begin(context,after);
    const expected=after?replayAfter(context,admission):
      preparedEnvelope(context,context.intent,true,admission?.primaryBinding,eventRegistry);
    if (!after && expected.bytes>maxBytes) throw failure('AUDIT_OUTBOX_CAPACITY_EXCEEDED',context.transactionId);
    return {context,admission,expected};
  }
  async function replay(tx,{context,expected}) {
    const rows=await tx.find('outbox',{transaction_id:context.transactionId},{order:['delivery_id'],limit:1001});
    if(rows.length>1000) throw failure('AUDIT_OUTBOX_RECONCILIATION_FAILED',context.transactionId,'unknown');
    return rows.length?verifiedReceipts(rows,context,expected,eventRegistry):null;
  }
  async function observe(raw,after) {
    const desc=await describe(raw,after);
    const {transactionId}=desc.context;
    try {
      const receipts=await store.transaction(tx=>replay(tx,desc),{readOnly:true});
      return deepFreeze({status:receipts?'committed':'not_observed',transactionId,receipts:receipts??[]});
    } catch(e) {
      if(known.has(e)||isCaptureError(e)||isOutboxPolicyError(e)) throw e;
      throw failure('AUDIT_OUTBOX_RECONCILIATION_FAILED',transactionId,'unknown');
    }
  }
  async function admit(tx,transactionId,items) {
    if(maxStoredBytes===undefined && maxStoredEvents===undefined)return;
    const {events,bytes}=await tx.totals();
    if(![bytes,events].every(n=>Number.isSafeInteger(n)&&n>=0))throw failure('AUDIT_OUTBOX_CAPACITY_UNKNOWN',transactionId,'unknown');
    if(events+items.length>(maxStoredEvents??Infinity) || bytes+items.reduce((n,item)=>n+item.bytes,0)>(maxStoredBytes??Infinity)) {
      throw failure('AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED',transactionId);
    }
  }
  async function enqueue(tx,items,transactionId) {
    const ids=items.map(i=>i.envelope.deliveryId);
    if(new Set(ids).size!==ids.length || (await tx.find('outbox',{delivery_id:ids},{limit:1})).length) {
      throw failure('AUDIT_OUTBOX_IDENTITY_MISMATCH',transactionId);
    }
    await admit(tx,transactionId,items);
    const captured_at=await tx.now();
    for(const item of items) {
      await tx.enqueue({delivery_id:item.envelope.deliveryId,transaction_id:transactionId,is_primary:item.envelope.isPrimary,
        content_hash:item.contentHash,intent_json:item.content,intent_bytes:item.bytes,captured_at});
    }
  }
  function project(e,id,items,external) {
    if(known.has(e)||isCaptureError(e)||isOutboxPolicyError(e))return e;
    if(e?.status==='unknown')return failure(external?'AUDIT_OUTBOX_ROLLBACK_UNKNOWN':'AUDIT_OUTBOX_COMMIT_UNKNOWN',id,'unknown',receiptList(items));
    return failure(external?'AUDIT_OUTBOX_EXTERNAL_CAPTURE_FAILED':'AUDIT_OUTBOX_TRANSACTION_FAILED',id);
  }
  async function captureInTransaction(external,raw,additional=[]) {
    if(!external||external===options.pool||external===options.client) throw new TypeError('Supply a pinned transaction');
    const {context,admission,expected}=await describe(raw,false);
    const {transactionId}=context;
    const items=[expected,...additionalIntents(additional,eventRegistry,maxEvents).map(intent=>
      preparedEnvelope(context,intent,false,admission?.bind(intent),eventRegistry))];
    if(items.reduce((n,i)=>n+i.bytes,0)>maxBytes) throw failure('AUDIT_OUTBOX_CAPACITY_EXCEEDED',transactionId);
    try {
      await locked(store,'capture',async tx=>{
        if((await tx.find('outbox',{transaction_id:transactionId},{limit:1})).length) throw failure('AUDIT_OUTBOX_DUPLICATE_EXTERNAL',transactionId);
        await enqueue(tx,items,transactionId);
      },{external});
      return deepFreeze({status:'provisional',transactionId,receipts:receiptList(items).map(r=>({...r,status:'provisional'}))});
    } catch(e){throw project(e,transactionId,items,true);}
  }

  async function execute(raw,work,config,after) {
    const {signal}=optionsFor(config??{},['signal'],'Outbox transaction');
    if(typeof work!=='function'||(signal!==undefined && !(signal instanceof AbortSignal))) throw new TypeError('Invalid work callback or AbortSignal');
    const desc=await describe(raw,after);
    const {expected,context,admission}=desc;
    const {transactionId}=context;
    const items=after?[]:[expected];
    const check=()=>{if(signal?.aborted)throw failure('AUDIT_OUTBOX_CANCELLED',transactionId);};
    check();
    try {
      return await locked(store,'capture',async tx=>{
        check();
        const prior=await replay(tx,desc);
        if(prior)return deepFreeze({status:'already_committed',transactionId,receipts:prior});
        // Only normalized evidence reaches enqueue. A deferred outcome has
        // unknown size until work returns. Reserve its count and recheck bytes.
        if(after)await admit(tx,transactionId,[{bytes:0}]);
        else await enqueue(tx,items,transactionId);
        let active=true,tail=Promise.resolve(),problem,queries=0,count=1,bytes=after?0:expected.bytes;
        const bad=(e,code)=>{
          problem??=known.has(e)||isOutboxPolicyError(e)?e:failure(code,transactionId);
          return problem;
        };
        function schedule(prepare) {
          if(!active)return rejected(failure('AUDIT_OUTBOX_SCOPE_CLOSED',transactionId));
          try {
            check();
            const action=prepare();
            const task=tail.then(()=>{if(problem)throw problem;check();return action();})
              .catch(e=>{throw bad(e,'AUDIT_OUTBOX_STATEMENT_FAILED');});
            tail=task.then(()=>undefined,()=>undefined);
            return task;
          }catch(e){return rejected(bad(e,'AUDIT_OUTBOX_STATEMENT_FAILED'));}
        }
        const handle=Object.freeze({
          query(statement,values=[]){
            return schedule(()=>{
              if(++queries>1000)throw failure('AUDIT_OUTBOX_CAPACITY_EXCEEDED',transactionId);
              if(engine==='mongodb'){
                if(!Array.isArray(values)||values.length)throw new TypeError();
                const command=snapshotJson(statement,{maxBytes:65536,maxNodes:2048,maxDepth:16,rejectUnsafeKeys:true});
                return ()=>tx.business(command,[]);
              }
              const sql=businessStatement(statement,values);
              if(/\b(?:COMMIT|ROLLBACK|SAVE|SAVEPOINT|TRANSACTION|EXEC(?:UTE)?|CALL|USE|SET\s+(?:AUTOCOMMIT|IMPLICIT_TRANSACTIONS)|ALTER|CREATE|DROP|TRUNCATE)\b|#/iu.test(sql.text))throw new TypeError();
              return ()=>tx.business(sql.text,sql.values);
            });
          },
          capture(rawIntent){
            return schedule(()=>{
              const intent=prepareOutboxIntent(rawIntent,eventRegistry);
              const item=preparedEnvelope(context,intent,false,admission?.bind(intent),eventRegistry);
              if(++count>maxEvents||(bytes+=item.bytes)>maxBytes)throw failure('AUDIT_OUTBOX_CAPACITY_EXCEEDED',transactionId);
              return async()=>{
                await enqueue(tx,[item],transactionId);
                items.push(item);
                return Object.freeze({...receiptList([item])[0],status:'provisional'});
              };
            });
          }
        });
        let value,abort;
        try {
          check();
          const result=work(handle);
          if(types.isPromise(result)&&signal) {
            const cancellation=new Promise((_,reject)=>{
              abort=()=>{active=false;reject(failure('AUDIT_OUTBOX_CANCELLED',transactionId));};
              signal.addEventListener('abort',abort,{once:true});
              if(signal.aborted)abort();
            });
            value=await Promise.race([result,cancellation]);
          }else if(types.isPromise(result))value=await result;
          else value=result;
        }catch(e){bad(e,'AUDIT_OUTBOX_WORK_FAILED');}
        finally{active=false;if(abort)signal.removeEventListener('abort',abort);}
        await tail;
        if(problem)throw problem;
        check();
        if(after) {
          const result=optionsFor(value,['value','outcome'],'Deferred outcome');
          const primary=finishAfter(context,admission,result.outcome);
          if(bytes+primary.bytes>maxBytes)throw failure('AUDIT_OUTBOX_CAPACITY_EXCEEDED',transactionId);
          await enqueue(tx,[primary],transactionId);
          items.unshift(primary);
          value=result.value;
        }
        check();
        return {status:'committed',transactionId,value,receipts:deepFreeze(receiptList(items))};
      });
    } catch(e){throw project(e,transactionId,items,false);}
  }
  return Object.freeze({...initialization(engine,store,'outbox'),captureInTransaction,
    async health(){const {reachable,captureReady}=await store.readiness();return Object.freeze({reachable,captureReady,ready:captureReady});},
    transaction:(raw,work,config)=>execute(raw,work,config,false),
    transactionAfter:(raw,work,config)=>execute(raw,work,config,true),
    reconcile:raw=>observe(raw,false),reconcileAfter:raw=>observe(raw,true)});
}
module.exports={createOutbox};
