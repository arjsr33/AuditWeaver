'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createAuditContext,createAuditLogger,MemoryAuditTransport}=require('../src');
test('DSR hooks scope case actions and preserve intake/response metrics through status changes',async ()=>{
  const ctx=createAuditContext(),logger=createAuditLogger({integrityKey:randomBytes(32),transport:new MemoryAuditTransport()});
  const submit=ctx.bindDsrWriter(logger,{authorize:(id,caseScope)=>id.tenantId==='a' && caseScope.caseId==='case-ok'});
  const auth={tenantId:'a',actor:{type:'agent',id:'user'},correlationId:'request'};
  const record={caseId:'case-ok',type:'access'};
  await ctx.run(auth,async()=>{
    await submit({...record,phase:'received'});
    await submit({...record,phase:'status',status:'reviewing',evidenceRef:'evidence-8'});
    await submit({...record,phase:'responded',decision:'fulfilled'});
    await assert.rejects(submit({...record,phase:'received',tenantId:'b'}));
    await assert.rejects(submit({...record,phase:'received',caseId:'other'}));
    const events=await ctx.bind(logger).query();
    assert.equal(events.length,3);
    assert.equal(events.filter(e=>e.consumerRequest).length,2);
    assert.equal(events.find(e=>e.eventType==='privacy.request.status').metadata.evidenceRef,'evidence-8');
  });
  await ctx.run({...auth,tenantId:'b'},async()=>{await assert.rejects(submit({...record,phase:'received'}));});
});
