'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {setImmediate:next} = require('node:timers/promises');
const {runAuditWorker,summarizeQuarantine} = require('auditweaver');

const idle = {succeeded:0,retried:0,quarantined:0,unknown:0};
function worker(runOnce, health=async()=>({ready:true})) { return {runOnce,health}; }

test('supervision is explicit, validates configuration, checks health once and reports only counts',async()=>{
  let calls=0;
  const w=worker(async()=>{calls++;return {...idle,receipts:[{deliveryId:'private'}]};});
  for(const options of [{},{once:'true'},{once:true,idleMaxMs:1},{signal:{}},{once:true,typo:true},
    {once:true,idleBaseMs:0},{once:true,onBatch:true},{once:true,exitOnQuarantine:1}]) {
    await assert.rejects(runAuditWorker(w,options));
  }
  await runAuditWorker(w,{signal:AbortSignal.abort()});
  assert.equal(calls,0);
  let batch;
  await runAuditWorker(w,{once:true,onBatch:b=>{batch=b;}});
  assert.equal(calls,1);
  assert.deepEqual(batch,idle);
  assert.ok(Object.isFrozen(batch));
});

test('cancellation during health and in-flight work drains without duplicate claims', async()=>{
  const controller=new AbortController();
  const signal=controller.signal;
  let release,calls=0,reported=false;
  const w=worker(async()=>{
    calls++;
    await new Promise(ok=>{release=ok;});
    return {...idle,succeeded:1};
  });
  const pending=runAuditWorker(w,{signal,onBatch:()=>{reported=true;}});
  await next();
  await assert.rejects(runAuditWorker(w,{once:true}),/already active/u);
  controller.abort();
  assert.equal(reported,false);
  release();
  await pending;
  assert.equal(reported,true);
  assert.equal(calls,1);
  const startup=new AbortController();
  await runAuditWorker(worker(()=>{calls++;},async()=>{startup.abort();return {ready:true};}),{signal:startup.signal});
  assert.equal(calls,1);
});

test('idle timer doubles up to its bound, resets after progress and abort interrupts sleep', async t=>{
  const controller=new AbortController();
  t.after(()=>controller.abort());
  let calls=0;
  const delays=[];
  const timers=require('node:timers/promises');
  const sleep=timers.setTimeout;
  t.mock.method(timers,'setTimeout',async (ms,value,options)=>{
    delays.push(ms);
    if(delays.length===5) return sleep(ms,value,options);
  });
  const pending=runAuditWorker(worker(async()=>({...idle,succeeded:++calls===4?1:0})),
    {signal:controller.signal,idleBaseMs:10000,idleMaxMs:15000});
  await next();
  assert.deepEqual(delays,[10000,15000,15000,10000,15000]);
  controller.abort();
  await pending;
  assert.equal(calls,6);
});

test('unready, ambiguous or failed batches stop without an implicit retry or raw messages', async()=>{
  let runs=0;
  const fail=()=>{throw new Error('private');};
  for (const health of [fail,()=>({ready:false})]) {
    await assert.rejects(runAuditWorker(worker(()=>{runs++;},health),{once:true}),/Worker/u);
  }
  assert.equal(runs,0);
  for (const run of [fail,()=>({...idle,unknown:1}),()=>({...idle,quarantined:1}),()=>({...idle,unknown:'private'})]) {
    await assert.rejects(runAuditWorker(worker(()=>{runs++;return run();}),{signal:new AbortController().signal,exitOnQuarantine:true}),
      e=>!e.cause&&!e.message.includes('private'));
  }
  assert.equal(runs,4);
  await assert.rejects(runAuditWorker(worker(()=>idle),{once:true,onBatch:fail}),/reporting failed/u);
});

test('quarantine summary is a bounded, freshly authorized sample without row identifiers', async()=>{
  const auth={};
  const w={inspectQuarantine(credentials,count){
    if(credentials!==auth) throw new Error('denied');
    assert.equal(count,25);
    return [{deliveryId:'private',attempts:4,recoveries:1,code:'private'}];
  }};
  await assert.rejects(summarizeQuarantine(w,auth,101));
  assert.deepEqual(await summarizeQuarantine(w,auth),{sampled:1,attempts:4,recoveries:1,limitReached:false});
  await assert.rejects(summarizeQuarantine(w,{}),/denied/u);
});

test('a quarantine-only batch is work and the next poll need not wait for idle backoff',async()=>{
  const ctrl=new AbortController();
  let calls=0;
  const running=runAuditWorker(worker(async()=>{
    if(++calls===1)return {...idle,quarantined:1};
    ctrl.abort();
    return {...idle,succeeded:1};
  }),{signal:ctrl.signal,idleBaseMs:30000});
  await next();
  ctrl.abort();
  await running;
  assert.equal(calls,2);
});
