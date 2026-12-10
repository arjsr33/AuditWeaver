'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createPolicyRegistry}=require('../src/policy'),{checkPolicyObligations}=require('../src/policy/obligations');
test('technical capture obligations identify missing or mismatched controls without leaking example facts',()=>{
  const registry=createPolicyRegistry();
  registry.register({id:'privacy',version:'v1',rules:[{id:'access',priority:1,match:{eventType:['read.done']},capture:'required',fields:[{path:'metadata.ticket',action:'hash'}]}]});
  registry.activate('privacy','v1');
  const required={id:'access',facts:{eventType:'read.done',tenantId:'synthetic-tenant'},fields:[{path:'metadata.ticket',action:'hash'}]};
  assert.equal(checkPolicyObligations(registry,[required]).satisfied,true);
  const missing=checkPolicyObligations(registry,[{...required,id:'other',facts:{eventType:'missing'}}, {...required,fields:[{path:'metadata.ticket',action:'allow'}]}]);
  assert.equal(missing.satisfied,false);
  assert.deepEqual(missing.obligations.map(row=>row.fulfilled),[false,false]);
  assert(!JSON.stringify(missing).includes('synthetic'));
});
