'use strict';

const {optionsFor}=require('../options');
const {keyBuffer,text}=require('../validation');
const {eventColumns}=require('../transports/shared');
const {signBatch,signerError}=require('../delivery/transaction-signer');
const {assertRegistry}=require('../delivery/event-registry');
const {prepareTransaction,additionalIntents,preparedEnvelope}=require('../delivery/postgres-outbox');
const {createStore,connectionKeys}=require('./store');

function createSigner(engine,input) {
  const options=optionsFor(input,[...connectionKeys,'tableName','integrityKey','keyId','serviceName',
    'environment','eventRegistry','now'],'Transaction signer');
  const {tableName,integrityKey,keyId,serviceName,environment='production',eventRegistry,now=()=>new Date()}=options;
  assertRegistry(eventRegistry);
  if(!eventRegistry||typeof now!=='function')throw new TypeError('Expected eventRegistry and a valid clock');
  const key=keyBuffer(integrityKey);
  text(keyId,'keyId',80);text(serviceName,'serviceName',120);text(environment,'environment',50);
  const store=createStore(engine,{...options,auditTableName:tableName});
  return Object.freeze({
    async append(external,input,additional=[]) {
      if(!external||external===options.pool||external===options.client)throw new TypeError('An active pinned transaction is required');
      const context=prepareTransaction(input,eventRegistry);
      const intents=[context.intent,...additionalIntents(additional,eventRegistry,100)];
      const items=intents.map((intent,i)=>preparedEnvelope(context,intent,i===0,null,eventRegistry));
      try {
        return await store.transaction(async tx=>{
          const rows=[];
          const result=await signBatch(items,{now,key,keyId,serviceName,environment,eventRegistry},
            event=>rows.push(eventColumns(event)));
          await tx.insert('audit',rows);
          return result;
        },{external});
      } catch(e) {
        if(e?.status==='unknown')throw signerError('Discard the transaction and reconcile.', 'AUDIT_SIGNER_TRANSACTION_UNKNOWN','unknown');
        throw signerError('Provisional append failed. Roll back the application transaction.', 'AUDIT_SIGNER_FAILED');
      }
    }
  });
}
module.exports={createSigner};
