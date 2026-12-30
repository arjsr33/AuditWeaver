'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const api=require('auditweaver');
const {definitions,request,valid,rejectOverflow}=require('./integration/retention-boundaries');
const {deferredIntents}=require('../src/delivery/postgres-outbox');

for(const singleTenant of [false,true]) {
  test('overflow never connects or invokes deferred work, singleTenant='+singleTenant,async()=>{
    let connections=0,work=0;
    const eventRegistry=definitions(api,singleTenant);
    const pool={async connect(){connections++;throw new Error();}};
    const box=api.createPostgresOutbox({pool,eventRegistry});
    const failures=await rejectOverflow(box,()=>{work++;},singleTenant);
    assert.deepEqual({connections,work,failures},{connections:0,work:0,failures:[]});
  });
  test('deferred identity accepts valid UTC boundaries without an invented result, singleTenant='+singleTenant,()=>{
    const registry=definitions(api,singleTenant);
    const {afterContext,finishAfter}=deferredIntents(registry);
    for (const [at,revision] of valid) {
      const descriptor=request(at,revision,singleTenant);
      const context=afterContext(descriptor);
      assert.equal(Object.hasOwn(context.intent,'result'),false);
      assert.throws(()=>finishAfter(context,null,{result:'unknown'}),/operation result/);
      assert.throws(()=>afterContext({...descriptor,intent:{...descriptor.intent,occurredAt:'2026-02-29T10:00:00Z'}}),/valid calendar/);
    }
  });
}
