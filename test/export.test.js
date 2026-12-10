'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {randomBytes, createHash} = require('node:crypto');
const {createAuditContext, createAuditLogger, MemoryAuditTransport} = require('../src');
test('tenant export requires authorization and verifies the independently held stream endpoint', async () => {
  const key = randomBytes(32), store = new MemoryAuditTransport();
  const logger = createAuditLogger({transport:store, integrityKey:key});
  const context = createAuditContext(), scoped = context.bind(logger);
  const exportRows = context.bindExporter(logger, { keys:key, authorize: c => c.actor.type === 'reviewer' });
  const auth = {tenantId:'tenant-a',actor:{type:'reviewer',id:'user'},correlationId:'request'};
  let expectedCheckpoint;
  await context.run(auth, async () => {
    await scoped.log({eventType:'example.reviewed',metadata:{text:'=formula'}});
    expectedCheckpoint = logger.getCheckpoint();
    const result = await exportRows({expectedCheckpoint});
    assert.equal(JSON.parse(result.content)[0].tenantId, 'tenant-a');
    assert.equal(createHash('sha256').update(result.content).digest('hex'), result.manifest.sha256);
    assert.match((await exportRows({expectedCheckpoint,format:'csv'})).content,/^event_json\r\n"\{/u);
    await assert.rejects(exportRows({expectedCheckpoint,maxBytes:10}));
    await assert.rejects(exportRows({expectedCheckpoint,tenantId:'tenant-b'}));
  });
  await context.run({...auth,actor:{type:'user',id:'user'}}, async () => {
    await assert.rejects(exportRows({expectedCheckpoint}), /denied/);
  });
  await context.run({...auth,tenantId:'tenant-b'}, async () => { await assert.rejects(exportRows({expectedCheckpoint})); });
  store.records[0].metadata.text = 'changed';
  await context.run(auth, async () => { await assert.rejects(exportRows({expectedCheckpoint}),/integrity/); });
});

test('streaming honors backpressure, checkpoint and byte budget and reports observed/stale/missing evidence', async () => {
  const key = randomBytes(32);
  const api = require('../src');
  const policyRegistry = api.createPolicyRegistry();
  const policy = policyRegistry.register({id:'privacy',version:'v1',rules:[{id:'minimal',priority:1,match:{},
    capture:'required',fields:[{path:'metadata.reason',action:'mask'}]}]});
  policyRegistry.activate('privacy','v1');
  const store = new MemoryAuditTransport();
  const logger = createAuditLogger({transport:store,integrityKey:key,policyRegistry,jurisdictions:['gdpr'],now:()=>new Date('2026-12-01T00:00:00Z')});
  const ctx = createAuditContext(), bound = ctx.bind(logger);
  const authority = {authorize:()=>true,keys:key};
  const stream = ctx.bindStreamExporter(logger, authority);
  const report = ctx.bindControlReporter(logger, authority);
  await ctx.run({tenantId:'t',actor:{type:'user',id:'u'},correlationId:'c'}, async () => {
    for (let i=0;i<101;i++) await bound.log({eventType:'test.change',metadata:{reason:'private'}});
    const request = {expectedCheckpoint:logger.getCheckpoint()};
    const chunks = [];
    const manifest = await stream(request,async chunk=>{ await Promise.resolve(); chunks.push(chunk); });
    assert.equal(chunks.length,2);
    assert.equal(JSON.parse(chunks.join('')).length,101);
    assert.equal(createHash('sha256').update(chunks.join('')).digest('hex'),manifest.sha256);
    assert.equal(manifest.policies[0].contentHash,policy.contentHash);
    let sent = false;
    await assert.rejects(stream({...request,maxBytes:100},()=>{sent=true;}));
    assert.equal(sent,false);
    const query = {since:'2026-11-01T00:00:00Z',asOf:'2026-12-05T00:00:00Z',policies:{'gdpr.minimisation':policy.contentHash}};
    const result = await report(request,query);
    assert.equal(result.controls[0].evidence,'observed');
    assert.equal(result.controls[0].observations,101);
    assert.equal(result.controls[1].configured,false);
    assert.equal(result.controls[1].evidence,'missing');
    assert.equal((await report(request,{...query,since:'2026-12-02T00:00:00Z'})).controls[0].evidence,'stale');
    store.records[100].metadata.reason='tampered';
    await assert.rejects(stream(request,()=>{sent=true;}),/integrity/u);
    assert.equal(sent,false);
  });
});

test('a changed second-pass page aborts delivery and never emits a success manifest', async () => {
  const key = randomBytes(32), store = new MemoryAuditTransport();
  const logger = createAuditLogger({integrityKey:key,transport:store});
  const context = createAuditContext(), scoped = context.bind(logger);
  let queries = 0, emitted = 0;
  const query = store.query.bind(store);
  store.query = async params => {
    if (++queries === 2) store.records[0].metadata = {changed:true};
    return query(params);
  };
  await context.run({tenantId:'a',actor:{type:'user',id:'a'},correlationId:'a'},async () => {
    await scoped.log({eventType:'stream.test'});
    const send = context.bindStreamExporter(logger,{keys:key,authorize:()=>true});
    await assert.rejects(send({expectedCheckpoint:logger.getCheckpoint()},()=>{emitted++;}),/changed during delivery/u);
    assert.equal(emitted,0);
  });
});

test('offline verifier binds exported JSON and CSV bytes to an independent checkpoint and tenant',async()=>{
  const {verifyExport}=require('../src');
  const key=randomBytes(32),logger=createAuditLogger({transport:new MemoryAuditTransport(),integrityKey:key});
  const ctx=createAuditContext(),write=ctx.bind(logger),read=ctx.bindExporter(logger,{keys:key,authorize:()=>true});
  await ctx.run({tenantId:'tenant',actor:{type:'user',id:'user'},correlationId:'req'},async()=>{
    await write.log({eventType:'x',metadata:{description:'quotes "hello", comma\r\nrow'}});
    for(const format of ['json','csv']){
      const expectedCheckpoint=logger.getCheckpoint(),opts={keys:key,tenantId:'tenant',expectedCheckpoint};
      const {manifest,content}=await read({expectedCheckpoint,format});
      assert.equal(verifyExport(content,manifest,opts).valid,true);
      assert.equal(verifyExport(content,{...manifest,policies:[{id:'invented'}]},opts).valid,false);
      assert.equal(verifyExport(content+' ',manifest,opts).valid,false);
      assert.equal(verifyExport(content,manifest,{...opts,tenantId:'other'}).valid,false);
    }
  });
});
