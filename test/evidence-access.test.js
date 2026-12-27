'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {randomBytes, randomUUID} = require('node:crypto');
const {createAuditLogger, createAuditContext, MemoryAuditTransport, verifyChain} = require('auditweaver');

async function fixture() {
  const keys = randomBytes(32), sinkKey = randomBytes(32);
  const source = new MemoryAuditTransport(), sink = new MemoryAuditTransport();
  const logger = createAuditLogger({transport:source, integrityKey:keys});
  const witness = createAuditLogger({transport:sink, integrityKey:sinkKey});
  const context = createAuditContext();
  const tenantId = randomUUID(), id = randomUUID();
  const identity = {tenantId, actor:{type:'user', id:'canary-actor',role:'canary-role'},correlationId:'canary-request'};
  const run = fn => context.run(identity, fn);
  const accessAudit = {logger:witness,operatorRef:()=>id};
  const authorize = () => true;
  const options = {authorize, accessAudit};
  await logger.log({tenantId,eventType:'canary-query',metadata:{detail:'canary-content'}});
  const request = {expectedCheckpoint:logger.getCheckpoint()};
  return {logger,source,sink,context,run,keys,sinkKey,tenantId,id,options,accessAudit,request};
}

test('bound access signs only minimal facts and emits one pair per operation, including streaming', async () => {
  const {context,logger,run,sink,sinkKey,keys,options,request,tenantId,id} = await fixture();
  const bound = context.bind(logger,options);
  const download = context.bindExporter(logger,{...options,keys});
  const stream = context.bindStreamExporter(logger,{...options,keys});
  await run(async () => {
    const filters = {eventType:'canary-query'};
    const promise = bound.query(filters);
    filters.eventType = 'changed';
    assert.equal((await promise).length,1);
    assert.match((await download(request)).content,/canary-content/u);
    assert.equal((await stream(request,()=>{})).count,1);
    await assert.rejects(bound.query({tenantId:'override'}));
  });
  assert.equal(verifyChain(sink.records,sinkKey).valid,true);
  assert.deepEqual(sink.records.map(r=>r.outcome.result),['unknown','success','unknown','success','unknown','success']);
  for (const [i,r] of sink.records.entries()) {
    assert.equal(r.actor.id,id);
    assert.equal(r.tenantId,tenantId);
    assert.equal(r.eventType,i<2?'audit.evidence.queried':'audit.evidence.exported');
    assert.equal(r.classification,'data_access');
    assert.doesNotMatch(JSON.stringify(r),/canary/u);
  }
});

test('authorization errors, denials and pre-cancellation release no rows or bytes', async () => {
  const {context,run,logger,keys,request,sink,source,accessAudit} = await fixture();
  let reads=0;
  source.query=async()=>{reads++;return [];};
  await run(async()=>{
    const deny={accessAudit,authorize:()=>false};
    await assert.rejects(context.bind(logger,deny).query(),/denied/u);
    await assert.rejects(context.bindStreamExporter(logger,{...deny,keys})(request,()=>assert.fail()),/denied/u);
    const authorize=async()=>{throw new Error('canary');};
    await assert.rejects(context.bind(logger,{accessAudit,authorize}).query(),/interrupted/u);
    await assert.rejects(context.bind(logger,{authorize:()=>true,accessAudit:{...accessAudit,signal:AbortSignal.abort()}}).query(),/interrupted/u);
  });
  assert.equal(reads,0);
  assert.deepEqual(sink.records.map(r=>r.outcome.result),['denied','denied','error','error']);
});

test('partial writes, cancellation during streaming and tenant mismatch are signed failures', async()=>{
  const {context,logger,run,keys,sink,options,request,source} = await fixture();
  const control=new AbortController();
  const stream=context.bindStreamExporter(logger,{...options,keys,accessAudit:{...options.accessAudit,signal:control.signal}});
  let writes=0;
  await run(async()=>{
    await assert.rejects(stream(request,()=>{writes++;throw new Error('canary');}),/^Error: Evidence access failed$/u);
    await assert.rejects(stream(request,()=>{writes++;control.abort();}),/access failed/u);
    source.query=async()=>[{tenantId:'wrong'}];
    await assert.rejects(context.bind(logger,options).query(),/access failed/u);
  });
  assert.equal(writes,2);
  assert.deepEqual(sink.records.map(r=>r.outcome.result),['unknown','failure','unknown','failure','unknown','failure']);
});

test('sink failure before or after reading is terminal and never retries or releases a result', async()=>{
  for(const failAt of [1,2]){
    const {context,logger,run,sink,options,source} = await fixture();
    let calls=0,reads=0;
    sink.append=async()=>{ if(++calls===failAt) throw new Error('canary'); };
    source.query=async()=>{reads++;return [];};
    await assert.rejects(run(()=>context.bind(logger,options).query()),e=>e.message==='Evidence access audit failed' && !e.cause);
    assert.equal(reads,failAt-1);
    assert.equal(calls,failAt);
  }
});

test('reject unsafe wiring, recursive reads, invalid references and scope expiry during authorization',async()=>{
  const {context,logger,run,options,accessAudit,sink,source}=await fixture();
  assert.throws(()=>context.bind(logger,{accessAudit}));
  assert.throws(()=>context.bind(logger,{...options,accessAudit:{...accessAudit,logger}}),/separate/u);
  const same=createAuditLogger({integrityKey:randomBytes(32),transport:source});
  assert.throws(()=>context.bind(logger,{...options,accessAudit:{...accessAudit,logger:same}}),/separate/u);
  await assert.rejects(run(()=>context.bind(logger,{...options,accessAudit:{...accessAudit,operatorRef:()=> 'canary'}}).query()),/opaque/u);
  const bound=context.bind(logger,options);
  const append=sink.append.bind(sink);
  sink.append=async row=>{
    await assert.rejects(bound.query(),/Recursive/u);
    return append(row);
  };
  await run(()=>bound.query());
  sink.append=append;
  let pending;
  run(()=>{pending=bound.query();});
  await assert.rejects(pending,/interrupted/u);
  assert.deepEqual(sink.records.map(r=>r.outcome.result),['unknown','success','error']);
});

test('witnesses must preserve the exact operator identity before the first append',async()=>{
  const {context,logger,options,accessAudit,sink,keys}=await fixture();
  for(const redaction of [{hashKeys:['id']},{redactKeys:['I-D']},{hashKeys:['i_d']},
    {maxStringLength:35},{maxObjectKeys:1}]){
    const witness=createAuditLogger({transport:sink,integrityKey:randomBytes(32),redaction});
    const config={...options,accessAudit:{...accessAudit,logger:witness}};
    assert.throws(()=>context.bind(logger,config),/preserve/u);
    assert.throws(()=>context.bindExporter(logger,{...config,keys}),/preserve/u);
    assert.throws(()=>context.bindStreamExporter(logger,{...config,keys}),/preserve/u);
    assert.equal(witness.getCheckpoint(),null);
  }
  assert.equal(sink.records.length,0);
});

test('a late cooperative abort during a successful terminal append cannot reverse success',async()=>{
  for(const mode of ['query','export','stream']){
    const {context,logger,run,options,accessAudit,sink,sinkKey,keys,request}=await fixture();
    const control=new AbortController();
    const append=sink.append.bind(sink);
    sink.append=async event=>{
      await append(event);
      if(event.outcome.result==='success')control.abort();
    };
    const cfg={...options,accessAudit:{...accessAudit,signal:control.signal}};
    await run(async()=>{
      if(mode==='query')assert.equal((await context.bind(logger,cfg).query()).length,1);
      if(mode==='export')assert.match((await context.bindExporter(logger,{...cfg,keys})(request)).content,/canary-query/u);
      if(mode==='stream')assert.equal((await context.bindStreamExporter(logger,{...cfg,keys})(request,()=>{})).count,1);
    });
    assert.equal(control.signal.aborted,true);
    assert.deepEqual(sink.records.map(r=>r.outcome.result),['unknown','success']);
    assert.equal(verifyChain(sink.records,sinkKey).valid,true);
  }
});
