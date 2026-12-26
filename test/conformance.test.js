'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const api=require('../src');

test('public fixtures exercise storage, source lifecycle and delivery receipt behavior through their separate interfaces',async()=>{
  const key=randomBytes(32);
  const producer=api.createAuditLogger({transport:new api.MemoryAuditTransport(),integrityKey:key});
  const event=await producer.log({eventType:'fixture.observed'});
  const store=new api.MemoryAuditTransport();
  const storage=await api.checkStorageConformance(store,event,key);
  assert.equal(storage.roundTrip,true);
  const sourceMeta={contractVersion:1,kind:'instrumentation',name:'fixture',capabilities:{source:'fixture',versions:['1.0'],operations:['read'],transactionObservation:'statement',excludesAuditInternals:true}};
  let receiver=null;
  const source={adapterMetadata:sourceMeta,async start(emit){receiver=emit;},async stop(){receiver=null;}};
  const trigger=async()=>{if(receiver)await receiver({kind:'read'});};
  assert.equal((await api.checkInstrumentationConformance(source,trigger,e=>e.kind==='read')).stopped,true);
  await assert.rejects(api.checkInstrumentationConformance({...source,async stop(){}},trigger,e=>e.kind==='read'),/after stop/u);
  let closed=false;
  const delivery={adapterMetadata:{contractVersion:1,kind:'delivery',name:'fixture',capabilities:{buffering:'none',retry:false,reconciliation:false}},
    async deliver(e){return {deliveryId:e.eventId,status:'succeeded'};},async flush(){},async close(){closed=true;}};
  assert.equal((await api.checkDeliveryConformance(delivery,event,event.eventId)).status,'succeeded');
  assert.equal(closed,true);
  closed=false;
  await assert.rejects(api.checkDeliveryConformance(delivery,event,'wrong-id'),/receipt/u);
  assert.equal(closed,true);
});
