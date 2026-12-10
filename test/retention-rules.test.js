'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createAuditLogger,MemoryAuditTransport}=require('../src');
test('retention uses immutable schedules, explicit fallbacks and rejects conflicting retention overrides',async()=>{
  const now=()=>new Date('2026-12-09T00:00:00Z');
  const options={transport:new MemoryAuditTransport(),integrityKey:randomBytes(32),now,
    retentionPolicies:{short:{days:1},long:{days:10}},retentionSchedule:{version:'v3',defaultKey:'short',rules:[
      {id:'member',priority:4,key:'long',eventType:'read.done',dataCategory:'account'}]}};
  const logger=createAuditLogger(options);
  options.retentionSchedule.rules[0].key='short';
  const fact={eventType:'read.done',operation:{kind:'read',phase:'statement',result:'success',occurredAt:now(),sensitivity:'restricted',dataCategories:['account']}};
  const stored=await logger.log({...fact,retention:{legalHold:true}});
  assert.equal(stored.retention.retainUntil,'2026-12-19T00:00:00.000Z');
  assert.equal(stored.retention.legalHold,true);assert.equal(stored.retention.policyVersion,'v3');
  assert.equal((await logger.log({eventType:'other'})).retention.retainUntil,'2026-12-10T00:00:00.000Z');
  await assert.rejects(logger.log({...fact,retention:{duration:{days:1}}}));
  assert.throws(()=>createAuditLogger({...options,retentionSchedule:{version:'v',defaultKey:'short',rules:[
    {id:'alpha',priority:1,key:'short',dataCategory:'alpha'},{id:'beta',priority:1,key:'long',dataCategory:'beta'}]}}),/conflict/iu);
});
