'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const {randomBytes,randomUUID:id} = require('node:crypto');
const api = require('auditweaver');
const {withAuditLogger} = require('../examples/express-injected.cjs');
const {preparedEnvelope,prepareTransaction} = require('../src/delivery/postgres-outbox');
const {createEventPreparer} = require('../src/delivery/prepare-event');

const definition = {eventType:'item.created', version:'v1', action:'create', kind:'create',
  classification:'general', severity:'medium', results:['success'], jurisdictions:['gdpr'],
  resourceType:'item', retention:{days:2,policyVersion:'r1'}, purposeCode:'operations'};
const registry = startsAt => api.createOutboxEventRegistry([{...definition,retention:{...definition.retention,...(
  startsAt === undefined ? {} : {startsAt})}}]);
function capture(eventRegistry,occurredAt='2025-03-02T01:00:00.000+01:00') {
  const tx = prepareTransaction({transactionId:id(), tenantId:id(), correlationId:id(), actor:{type:'user',id:id()},
    intent:{deliveryId:id(),occurredAt,resourceId:id(),result:'success',kind:'create',
      eventType:definition.eventType,definitionVersion:definition.version}},eventRegistry);
  return preparedEnvelope(tx,tx.intent,true,undefined,eventRegistry).envelope;
}

test('historical v3 hash resolves only to frozen definition metadata with the exact stored selector',async()=>{
  const {resolveOutboxEventDefinition:resolve} = await import('auditweaver');
  assert.equal(resolve,api.resolveOutboxEventDefinition);
  const r = registry();
  const {eventType,definitionVersion,definitionHash} = capture(r);
  assert.equal(definitionHash,'7e03a0861b0e52f838eeff87a278d2be4a64f9716715ae5af8a920ed96b7baad');
  const selector = {eventType,definitionVersion,definitionHash};
  const summary = resolve(r,selector);
  assert.ok(Object.isFrozen(summary));
  assert.deepEqual(summary,{eventType,version:definitionVersion,hash:definitionHash,action:'create',kind:'create',
    resourceType:'item',classification:'general',severity:'medium'});
  for (const other of [{eventType,definitionVersion},{...selector,definitionHash:'a'.repeat(64)},
    {...selector,definitionVersion:'v2'},{...selector,eventType:'missing'},{...selector,raw:'canary'},
    {...selector,get definitionHash(){return assert.fail('getter invoked');}}]) {
    assert.throws(()=>resolve(r,other),e=>e instanceof TypeError && !e.message.includes('canary'));
  }
  assert.throws(()=>resolve(registry('createdAt'),selector));
  assert.throws(()=>resolve(registry('occurredAt'),selector));
});

test('retention defaults to preparation and only a reviewed occurrence basis changes the signed deadline',async()=>{
  const now='2026-01-01T00:00:00.000Z';
  for (const startsAt of [undefined,'createdAt','occurredAt']) {
    const eventRegistry=registry(startsAt);
    const envelope=capture(eventRegistry);
    const prepare=createEventPreparer({key:randomBytes(32),keyId:'v1',serviceName:'demo',eventRegistry,committedCapture:true});
    try {
      const first=await prepare.prepare(envelope,now);
      assert.deepEqual(await prepare.prepare(envelope,now),first);
      assert.equal(first.createdAt,now);
      assert.equal(first.retention.retainUntil,startsAt==='occurredAt'?'2025-03-04T00:00:00.000Z':'2026-01-03T00:00:00.000Z');
      assert.equal(first.retention.legalHold,false);
      if (startsAt==='occurredAt') {
        const later=await prepare.prepare(capture(eventRegistry,'2030-05-15T00:00:00Z'),now);
        assert.equal(later.retention.retainUntil,'2030-05-17T00:00:00.000Z');
      }
    } finally {await prepare.close();}
  }
  for (const invalid of [null,'capturedAt','',true,{}]) assert.throws(()=>registry(invalid));
  assert.throws(()=>capture(registry('occurredAt'),'9999-12-31T23:59:59Z'));
});

test('registry-only workers require definitions, reject conflicting fallback and validate scan bounds',async()=>{
  const make=extra=>api.createPostgresOutboxWorker({pool:{async connect(){assert.fail();}},streamId:id(),
    keyId:'a',serviceName:'demo',integrityKey:randomBytes(32),...extra});
  const base={retentionMode:'registry-only',eventRegistry:registry()};
  assert.throws(()=>make({}),/retentionDays/);
  assert.throws(()=>make({retentionDays:5}),/retentionPolicyVersion/);
  assert.throws(()=>make({retentionMode:'registry-only'}),/eventRegistry/);
  for (const bad of [{retentionMode:'other'},{retentionDays:5},{retentionPolicyVersion:'r1'},
    {registryCompatibility:false},{registryScanLimit:0},{registryScanLimit:1.1},{registryScanLimit:1000001}])
    assert.throws(()=>make({...base,...bad}));
  assert.throws(()=>make({registryScanLimit:1,retentionDays:5,retentionPolicyVersion:'r1'}),/registryScanLimit/);
  await make(base).close();
});

test('example preserves the primary rejection, exposes close-only faults and waits for shutdown',async()=>{
  const primary=Object.assign(new Error('simulated write'),{code:'22001'});
  const make=()=>api.createAuditLogger({integrityKey:randomBytes(32),transport:{async append(){throw primary;}}});
  const write=logger=>logger.log({eventType:'item.created'});
  const original=make();
  await assert.rejects(write(original),e=>e===primary);
  await assert.rejects(original.close(),e=>e.cause===primary && e.cause.code==='22001');
  const protectedLogger=make();
  await assert.rejects(withAuditLogger(protectedLogger,write),e=>e===primary);
  await assert.rejects(write(protectedLogger),/closed/i);
  let count=0;
  const logger={async close(){count++;throw primary;}};
  await assert.rejects(withAuditLogger(logger,async()=>1),e=>e===primary);
  await assert.rejects(withAuditLogger(logger,async()=>{throw null;}),e=>e===null);
  assert.equal(count,2);
});

test('selected-change demo preserves a failed append and rolls through failing cleanup',()=>{
  // Run the real entry point, replacing only its isolated pg pool in the child.
  const result=require('node:child_process').spawnSync(process.execPath,['-e',`
    require('pg').Pool=class {
      async connect(){
        return {async query(command){return {command,rowCount:0};},release(){}};
      }
      async query(text){
        if (text.startsWith('INSERT INTO') && text.includes('audit_events')) {
          console.log('append');
          throw new Error('synthetic append failure');
        }
        if (text.startsWith('DROP SCHEMA')) {
          console.log('drop');
          throw new Error('synthetic cleanup failure');
        }
      }
      async end(){console.log('end');}
    };
    require('node:module').runMain();
  `,require.resolve('../examples/transaction-selected-changes.cjs')],{
    encoding:'utf8',timeout:10000,env:{AUDIT_EXAMPLE_DATABASE_URL:'fixture',AUDIT_EXAMPLE_ALLOW_TEMP_SCHEMA:'1'}
  });
  assert.equal(result.status,1);
  assert.deepEqual(JSON.parse(result.stderr),{code:'AUDIT_SOURCE_AUDIT_FAILED',businessOutcome:'rolled_back'});
  assert.deepEqual(result.stdout.trim().split(/\s+/u),['append','drop','end']);
});
