'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createAuditLogger,MemoryAuditTransport,verifyEvent}=require('auditweaver');

const key=randomBytes(32);
const make=(redaction,options={})=>createAuditLogger({redaction,integrityKey:key,transport:new MemoryAuditTransport(),...options});
const token='Bearer synthetic-canary';
const patterns=[token,'eyJcanary.canary.example','-----BEGIN OPENSSH PRIVATE KEY-----canary',
  '-----BEGIN PRIVATE KEY-----canary','postgresql://test:canary@invalid','mongodb+srv://test:canary@invalid'];

test('opt-in credential matches are removed before truncation, signing and persistence',async()=>{
  const logger=make({scrubSecretValues:true,maxStringLength:24,requestHeaderAllowlist:['example']},{captureRawRequestIdentifiers:true});
  const event=await logger.log({eventType:'record.saved',metadata:{message:patterns.map(v=>'prefix '+v+' suffix'),
    nested:{value:'a'.repeat(50000)+' '+token},apiKey:{detail:'canary'}},data:{note:token},
    request:{source:token,userAgent:token,headers:{example:token}},outcome:{reasonCode:token}});
  assert.equal(verifyEvent(event,key),true);
  assert.doesNotMatch(JSON.stringify(logger.transport.records),/canary/u);
  for(const result of [...event.metadata.message,event.metadata.nested.value,event.metadata.apiKey,event.data.note,
    event.request.source,event.request.userAgent,event.request.headers.example,event.outcome.reasonCode]) {
    assert.equal(result,'[REDACTED]');
  }
});

test('false positives, mandatory key denial, pseudonym stability and unchanged opt-out defaults',async()=>{
  const input={eventType:'item.read',metadata:{message:token,authToken:'private',email:'opaque',
    safe:['postgres://host/db','Bearer','eyJabc.def','-----BEGIN PUBLIC KEY-----','bearer of news']}};
  const base=await make({}).log(input);
  const disabled=await make({scrubSecretValues:false}).log(input);
  const enabled=await make({scrubSecretValues:true}).log(input);
  assert.deepEqual(disabled.metadata,base.metadata);
  assert.equal(disabled.metadata.message,token);
  assert.equal(disabled.metadata.authToken,'[REDACTED]');
  assert.deepEqual(enabled.metadata.safe,input.metadata.safe);
  assert.equal(enabled.metadata.email,base.metadata.email);
  assert.equal(enabled.metadata.authToken,'[REDACTED]');
});

test('reject invalid settings and residual matches in structural fields with sanitized errors',async()=>{
  for(const scrubSecretValues of ['true',0,null])assert.throws(()=>make({scrubSecretValues}));
  const logger=make({scrubSecretValues:true});
  for(const more of [{tenantId:token},{correlationId:token},{actor:{id:token}},{metadata:{[token]:'value'}}]) {
    await assert.rejects(logger.log({eventType:'item.read',...more}),e=>e.message==='Credential pattern in audit evidence'&&!e.cause);
  }
  assert.equal(logger.transport.records.length,0);
  assert.equal(logger.getCheckpoint(),null);
});
