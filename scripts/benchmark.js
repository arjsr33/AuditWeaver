'use strict';
const { performance } = require('node:perf_hooks');
const { randomBytes } = require('node:crypto');
const { cpus, platform, arch } = require('node:os');
const { createAuditLogger, createPolicyRegistry } = require('../src');

async function measure(concurrency, usePolicy, scrubSecretValues = false) {
  let maxEnvelope = 0;
  const transport = {async append(event) { maxEnvelope = Math.max(maxEnvelope, Buffer.byteLength(JSON.stringify(event))); }};
  const policyRegistry = createPolicyRegistry();
  policyRegistry.register({id:'bench',version:'v1',rules:[{id:'minimal',priority:1,match:{},capture:'required',fields:[{path:'metadata.code',action:'allow'}]}]});
  policyRegistry.activate('bench','v1');
  const logger = createAuditLogger({transport,integrityKey:randomBytes(32),redaction:{scrubSecretValues},...(usePolicy ? {policyRegistry} : {})});
  const event = {eventType:'sample.updated',actor:{type:'user',id:'opaque'},tenantId:'bench',metadata:{code:'scheduled'}};
  for (let i=0;i<200;i++) await logger.log(event);
  const latencies = [];
  const baseline = process.memoryUsage().rss;
  let maxRss = baseline;
  const start = performance.now();
  for (let n=0;n<2000;n+=concurrency) {
    await Promise.all(Array.from({length:Math.min(concurrency, 2000-n)}, async () => {
      const submitted = performance.now();
      await logger.log(event);
      latencies.push(performance.now()-submitted);
    }));
    maxRss = Math.max(maxRss,process.memoryUsage().rss);
  }
  const eventsPerSecond = Math.round(2000000/(performance.now()-start));
  latencies.sort((a,b)=>a-b);
  const percentile = p => Number(latencies[Math.ceil(p*latencies.length)-1].toFixed(3));
  await logger.close();
  const result = {concurrency,withPolicy:usePolicy,scrubSecretValues,events:latencies.length,p50ms:percentile(.5),p95ms:percentile(.95),
    p99ms:percentile(.99),eventsPerSecond,maxEnvelopeBytes:maxEnvelope,rssGrowthMiB:Number(((maxRss-baseline)/1048576).toFixed(2))};
  return {...result,metBudget:result.p50ms<=10 && result.p95ms<=50 && result.p99ms<=150 &&
    eventsPerSecond>=250 && maxEnvelope<=4096 && result.rssGrowthMiB<=96};
}

async function outage() {
  let release;
  const gate = new Promise(done=>{release=done;});
  let writes = 0;
  const logger = createAuditLogger({transport:{async append(){await gate;writes++;}},integrityKey:randomBytes(32),maxPending:16});
  const admitted = Array.from({length:16},()=>logger.log({eventType:'outage.sample'}));
  let rejected = false;
  try { await logger.log({eventType:'outage.excess'}); } catch { rejected = true; }
  const start = performance.now();
  release();
  await Promise.all(admitted);
  await logger.close();
  return {writes,rejected,drainMs:Number((performance.now()-start).toFixed(3)),metBudget:rejected && writes===16};
}
async function main() {
  const runs = [];
  for (const concurrency of [1,16]) for (const policy of [false,true]) runs.push(await measure(concurrency,policy));
  for (const concurrency of [1,16]) runs.push(await measure(concurrency,false,true));
  const blocked = await outage();
  console.log(JSON.stringify({node:process.version,cpu:cpus()[0].model,os:platform(),arch:arch(),runs,blocked},null,2));
  if (runs.some(row=>!row.metBudget) || !blocked.metBudget) process.exitCode=1;
}
main().catch(()=>{ console.error('Benchmark execution failed'); process.exitCode=1; });
