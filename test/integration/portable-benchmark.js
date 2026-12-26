'use strict';

// Synthetic, disposable database workloads only. Invoked explicitly, never on
// import and never part of an application worker or its diagnostics.
const assert = require('node:assert/strict');
const {randomBytes, randomUUID} = require('node:crypto');
const {performance} = require('node:perf_hooks');
const {fixture, engines} = require('./portable-fixtures');

const round = n=>Number(n.toFixed(3));
function metrics(samples, elapsedMs) {
  const sorted=[...samples].sort((a,b)=>a-b);
  const percentile=p=>round(sorted[Math.ceil(sorted.length*p)-1]);
  return {events:samples.length, elapsedMs:round(elapsedMs), perSecond:round(1000*samples.length/elapsedMs),
    p50Ms:percentile(.50), p95Ms:percentile(.95), p99Ms:percentile(.99)};
}

async function run(engine, count, concurrency) {
  return fixture(engine,async ({api,options,engineName,store})=>{
    const ids=new Set(), times=[], batches=[];
    const streamId=randomUUID(), key=randomBytes(32), tenantId=randomUUID();
    const capture=api['create'+engineName+'Outbox']({...options,maxStoredEvents:count,maxStoredBytes:count*4096});
    const config={...options,streamId,integrityKey:key,keyId:'v1',serviceName:'capacity',
      retentionDays:30,retentionPolicyVersion:'v1',maxEvents:64,groupSize:32};
    const worker=api['create'+engineName+'OutboxWorker'](config);
    const descriptor=()=>({transactionId:randomUUID(),tenantId,actor:{type:'user',id:randomUUID()},correlationId:randomUUID(),
      intent:{deliveryId:randomUUID(),kind:'update',result:'success',occurredAt:new Date().toISOString()}});
    try {
      assert.equal((await worker.health()).ready,true);
      const initialRss=process.memoryUsage().rss;
      let peakRss=initialRss;
      const sample=()=>{peakRss=Math.max(peakRss,process.memoryUsage().rss);};
      const captureStart=performance.now();
      // Run in waves so one client cannot indefinitely monopolize the capture
      // coordinator. Record wall time as well as individual capture latencies.
      for(let i=0;i<count;i+=concurrency) {
        const results=await Promise.allSettled(Array.from({length:Math.min(count-i,concurrency)},async()=>{
          const input=descriptor(), start=performance.now();
          const result=await capture.transaction(input,()=>undefined);
          times.push(performance.now()-start);
          assert.equal(result.status,'committed');
          ids.add(input.intent.deliveryId);
        }));
        const error=results.find(r=>r.status==='rejected');
        if(error) throw error.reason;
        sample();
      }
      const captureMs=performance.now()-captureStart;
      assert.equal(ids.size,count);
      const totals=await store.transaction(tx=>tx.totals(),{readOnly:true});
      assert.equal(totals.events,count);
      assert.ok(totals.bytes>0 && totals.bytes<=count*4096);
      let invoked=false;
      await assert.rejects(capture.transaction(descriptor(),()=>{invoked=true;}),
        {code:'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED'});
      assert.equal(invoked,false);

      const deliveryStart=performance.now();
      while(ids.size) {
        const start=performance.now();
        const batch=await worker.runOnce();
        const latency=performance.now()-start;
        assert.ok(batch.succeeded>0 && batch.succeeded<=64);
        assert.equal(batch.receipts.length,batch.succeeded);
        assert.equal(batch.retried+batch.quarantined+batch.unknown,0);
        for(const receipt of batch.receipts){
          assert.equal(receipt.status,'succeeded');
          assert.ok(ids.delete(receipt.deliveryId));
          batches.push(latency/batch.succeeded);
        }
        sample();
      }
      const deliveryMs=performance.now()-deliveryStart;
      const state=await worker.metrics();
      assert.equal(state.succeeded,count);
      assert.equal(state.pending+state.retries+state.quarantined,0);
      const verifyStart=performance.now();
      const snapshot=await api['verify'+engineName+'Snapshot']({...options,keys:key});
      const verifyMs=performance.now()-verifyStart;
      assert.equal(snapshot.valid,true);
      assert.equal(snapshot.checked,count);
      assert.equal(snapshot.streams,1);
      sample();
      return {engine,node:process.version,events:count,concurrency,groupSize:32,eventsPerPoll:64,sourceBytes:totals.bytes,
        sampledRssGrowthBytes:peakRss-initialRss,capture:metrics(times,captureMs),
        deliveryAmortized:metrics(batches,deliveryMs),verification:{checked:count,elapsedMs:round(verifyMs),perSecond:round(count*1000/verifyMs)}};
    } finally {await worker.close();}
  });
}

async function main() {
  const {AUDIT_INTEGRATION,AUDIT_INTEGRATION_DATABASES,AUDIT_BENCH_EVENTS,AUDIT_BENCH_CONCURRENCY}=process.env;
  assert.equal(AUDIT_INTEGRATION,'1','Use AUDIT_INTEGRATION=1 only with isolated test services');
  const count=Number(AUDIT_BENCH_EVENTS??256), concurrency=Number(AUDIT_BENCH_CONCURRENCY??4);
  assert.ok(Number.isSafeInteger(count)&&count>=1&&count<=4096);
  assert.ok(Number.isSafeInteger(concurrency)&&concurrency>=1&&concurrency<=16);
  const selected=AUDIT_INTEGRATION_DATABASES?.split(',')||engines;
  assert.ok(selected.some(e=>engines.includes(e)));
  for(const engine of engines.filter(e=>selected.includes(e))) {
    try {console.log(JSON.stringify(await run(engine,count,concurrency)));}
    catch(error) {
      const code=typeof error?.code==='string'&&/^AUDIT_[A-Z_]+$/u.test(error.code)?error.code:'benchmark_failed';
      console.error(JSON.stringify({engine,code}));
      process.exitCode=1;
    }
  }
}

if(require.main===module)main().catch(()=>{console.error('Invalid portable benchmark configuration');process.exitCode=1;});
