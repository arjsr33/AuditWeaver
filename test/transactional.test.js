'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const api = require('auditweaver');

const definition = {eventType:'record.viewed',version:'v1',action:'view',kind:'read',results:['success','denied'],
  classification:'data_access',severity:'medium',purposeCode:'accountability',jurisdictions:['gdpr'],
  reasonCodes:['blocked'],resourceType:'record',subjectType:'person',retention:{days:15,policyVersion:'r1'}};
const intent = {deliveryId:randomUUID(),occurredAt:new Date().toISOString(),kind:'read',sensitivity:'restricted',result:'success',
  eventType:definition.eventType,definitionVersion:'v1',subjectId:randomUUID(),resourceId:randomUUID()};
const secret='synthetic-sensitive-value-must-not-escape';
test('registry limits immutable definitions and keeps the unregistered boundary closed',()=>{
  const raw=structuredClone(definition), registry=api.createOutboxEventRegistry([raw]);
  raw.reasonCodes.push(secret);
  assert.equal(api.prepareOutboxIntent(intent,registry).subjectId,intent.subjectId);
  assert.throws(()=>api.prepareOutboxIntent(intent));
  assert.throws(()=>api.createOutboxEventRegistry([definition,definition]));
  for (const change of [{retention:{days:0,policyVersion:'v1'}},{retention:{days:1,policyVersion:'v1',typo:true}},
    {classification:'other'},{results:[]},{reasonCodes:['a','a']},{purposeCode:'arbitrary text'},{jurisdictions:['other']},
    {jurisdictions:['gdpr','gdpr']},{metadata:{secret}},{allowAnonymous:1},{severity:'unknown'},{version:'bad version'}]) {
    assert.throws(()=>api.createOutboxEventRegistry([{...definition,...change}]));
  }
  for (const change of [{reasonCode:secret},{subjectId:secret},{subjectId:undefined},{resourceId:secret},{requestId:secret},
    {action:secret},{result:'unknown'},{kind:'create'},{eventType:'unknown'},{definitionVersion:'v2'},
    {compliance:{}},{metadata:{}},{retention:{}},{consumerRequest:{}},{sensitivity:'public'}]) {
    assert.throws(()=>api.prepareOutboxIntent({...intent,...change},registry),e=>!e.message.includes(secret));
  }
  let reads=0;
  assert.throws(()=>api.prepareOutboxIntent({...intent,get subjectId(){reads++;return secret;}},registry));
  assert.throws(()=>api.createOutboxEventRegistry([{...definition,get reasonCodes(){reads++;return [secret];}}]));
  assert.equal(reads,0);
});

test('configuration rejects typos and accessors across public construction boundaries before side effects',()=>{
  let calls=0;
  const pool={connect(){calls++;}};
  const key=randomBytes(32);
  const config={pool,integrityKey:key,keyId:'k1',serviceName:'testing',retentionDays:30,retentionPolicyVersion:'v1',streamId:randomUUID()};
  for(const bad of [{jurisdictions:['gdpr','ccpa','dpdpa']},{retentionSchedule:{}},{retentionDayz:10},{[secret]:secret},
    {get now(){calls++;return Date.now;}}]) {
    assert.throws(()=>api.createPostgresOutboxWorker(Object.defineProperties({...config},Object.getOwnPropertyDescriptors(bad))),e=>/unsupported option/u.test(e.message)&&!e.message.includes(secret));
  }
  const constructors=[api.createAuditContext,api.createCoverageRegistry,api.createPolicyRegistry,api.createPostgresOutbox,api.createPostgresOutboxWorker,api.createPostgresTransactionSigner,
    api.createPostgresOutboxPolicyResolver,api.createPolicyBoundPostgresOutbox,api.createPostgresLifecycle,
    api.createPostgresPolicyHistory,api.buildPostgresOutboxWorkerSchema,api.buildPostgresLifecycleSchema,
    api.buildPostgresPolicySchema,api.createAuditLogger,api.createNestAuditInterceptor,
    x=>api.registerFastifyAudit({},x),x=>api.createExpressAuditMiddleware({},x),
    x=>api.observeMongoCollection({},x),x=>api.createPrismaAuditExtension(()=>{},x),
    ...[api.PostgresAuditTransport,api.MySqlAuditTransport,api.MariaDbAuditTransport,api.MsSqlAuditTransport,api.MongoDbAuditTransport].map(C=>x=>new C(x))];
  for(const factory of constructors) {
    assert.throws(()=>factory({[secret]:true}),e=>!e.message.includes(secret));
    assert.throws(()=>factory({get pool(){calls++;return pool;}}));
  }
  assert.equal(calls,0);
});

test('unified configuration validation does not check out a client or invoke callbacks',()=>{
  let calls=0;
  const pool={connect(){calls++;}},eventRegistry=api.createOutboxEventRegistry([definition]);
  const capture={pool,eventRegistry};
  const worker={...capture,integrityKey:randomBytes(32),keyId:'k',streamId:randomUUID(),
    serviceName:'svc',retentionDays:1,retentionPolicyVersion:'policy'};
  assert.equal(api.validatePostgresAuditConfig({capture,worker}).capture,true);
  assert.throws(()=>api.validatePostgresAuditConfig({capture,worker:{...worker,eventRegistry:undefined}}));
  assert.throws(()=>api.validatePostgresAuditConfig({capture,worker:{...worker,outboxTableName:'wrong'}}));
  assert.throws(()=>api.validatePostgresAuditConfig({capture,policyCapture:capture}));
  assert.throws(()=>api.validatePostgresAuditConfig({capture,worker:{...worker,retentionDayz:10}}));
  assert.throws(()=>api.validatePostgresAuditConfig({}));
  assert.throws(()=>api.createOutboxEventRegistry([{...definition,retention:{days:1,months:2,policyVersion:'v1'}}]));
  assert.throws(()=>api.createOutboxEventRegistry([{...definition,unknown:undefined}]));
  assert.throws(()=>api.createAuditLogger({transport:new api.MemoryAuditTransport(),integrityKey:worker.integrityKey,
    retentionPolicies:{get general(){calls++;return {days:1};}}}));
  assert.equal(calls,0);
});

test('direct evidence options and Express configuration reject unsupported combinations and nested typos',async()=>{
  const logger=api.createAuditLogger({transport:new api.MemoryAuditTransport(),integrityKey:randomBytes(32)});
  for (const config of [{retention:{dayz:1}},{retention:{duration:{days:1,extra:2}}},
    {retention:{duration:{days:1},retainUntil:'2100-01-01T00:00:00Z'}},{compliance:{jurisdictions:['unknown']}},
    {compliance:{basisHints:{made_up:'invalid'}}},{compliance:{jurisditions:['gdpr']}},{severity:'wrong'}]) {
    assert.throws(()=>api.createExpressAuditMiddleware(logger,config));
    await assert.rejects(logger.log({eventType:'test',...config}));
  }
  assert.equal(logger.transport.records.length,0);
  await logger.close();
});
