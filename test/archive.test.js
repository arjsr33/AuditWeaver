'use strict';
const test=require('node:test'), assert=require('node:assert/strict'),{randomBytes,createHash}=require('node:crypto');
const {createAuditLogger,MemoryAuditTransport,createAuditContext}=require('../src');
test('archive stage follows tenant authorization, returns verified version receipt and distinguishes an ambiguous commit',async()=>{
  const keys=randomBytes(32),ctx=createAuditContext(),logger=createAuditLogger({integrityKey:keys,transport:new MemoryAuditTransport()});
  let begun=0,abort=0,deny=true,fail='none';
  const destination={async begin(runId){begun++;const chunks=[];return {
    async write(chunk){if(fail==='write')throw new Error();chunks.push(chunk);},
    async abort(){abort++;},async commit(){if(fail==='commit')throw new Error('private');return {runId,objectVersion:'v1',sha256:createHash('sha256').update(chunks.join('')).digest('hex')};}};}};
  const archive=ctx.bindArchiver(logger,{keys,destination,authorize:()=>!deny});
  await ctx.run({tenantId:'a',actor:{type:'user',id:'u'},correlationId:'r'},async()=>{
    await ctx.bind(logger).log({eventType:'unit'});
    const req={expectedCheckpoint:logger.getCheckpoint()};
    await assert.rejects(archive(req,'archive-1'),{code:'AUDIT_ARCHIVE_FAILED'});
    assert.equal(begun,0);
    deny=false;
    const ok=await archive(req,'archive-1');
    assert.equal(ok.manifest.count,1);assert.equal(ok.objectVersion,'v1');
    fail='write';await assert.rejects(archive(req,'archive-2'),{code:'AUDIT_ARCHIVE_FAILED'});assert.equal(abort,1);
    fail='commit';await assert.rejects(archive(req,'archive-3'),{code:'AUDIT_ARCHIVE_UNKNOWN'});assert.equal(abort,1);
  });
});
