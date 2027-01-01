'use strict';

// CPU/adapter-call microbenchmark. The sink acknowledges synthetic inserts
// without network or database I/O. Full chain verification is outside timing.
// node scripts/benchmark-signing.js [events per case] [rotations]
const { randomUUID, randomBytes } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const assert = require('node:assert/strict');
const { createAuditLogger, createAuditLoggerFactory, createAuditTimings, createOutboxEventRegistry,
  createPostgresTransactionSigner, verifyChain } = require('auditweaver');

const groupSize = 8;
const count = Number(process.argv[2] ?? 512);
const repeats = Number(process.argv[3] ?? 3);
if (!Number.isSafeInteger(count) || count < groupSize || count > 8192 || count % groupSize ||
    !Number.isSafeInteger(repeats) || repeats < 1 || repeats > 15) {
  throw new RangeError('Expected 8–8192 events (multiple of 8) and 1–15 rotations');
}
const now = () => new Date('2026-12-12T00:00:00Z');
const base = { now, integrityKey:randomBytes(32), keyId:'k1', serviceName:'benchmark' };
const scheduled = {...base, retentionSchedule:{
  version:'v1', defaultKey:'general', rules:Array.from({length:64},(_,index)=>({
    id:'rule'+index,eventType:'record.change'+index,priority:1,key:'general'
  }))
}};
const event = {eventType:'record.change1', actor:{type:'user',id:randomUUID()}};
const eventRegistry = createOutboxEventRegistry([{
  eventType:'record.create',version:'v1',action:'create',kind:'create',results:['success'],classification:'general',
  severity:'low',purposeCode:'ops',jurisdictions:[],resourceType:'record',retention:{days:7,policyVersion:'r1'}
}]);

function fixture() {
  const [intent,...others] = Array.from({length:groupSize},()=>({
    deliveryId:randomUUID(),occurredAt:now().toISOString(),eventType:'record.create',definitionVersion:'v1',
    kind:'create',result:'success',resourceId:randomUUID()
  }));
  return [{transactionId:randomUUID(),correlationId:randomUUID(),actor:event.actor,tenantId:randomUUID(),intent},others];
}
const fixtures = Array.from({length:count/groupSize},fixture);

function direct(config,compiled,instrumented=false) {
  const options = instrumented ? {...config,timings:createAuditTimings()} : config;
  const factory = compiled ? createAuditLoggerFactory(options) : null;
  return async size => {
    const events = [];
    const transport = {async append(row){events.push(row);}};
    const start = performance.now();
    for (let i=0;i<size;i++) {
      const logger = factory ? factory.create(transport) : createAuditLogger({...options,transport});
      await logger.log(event);
      await logger.close();
    }
    const elapsed = performance.now() - start;
    assert.equal(events.length,size);
    assert.equal(new Set(events.map(row=>row.integrity.streamId)).size,size);
    for (const row of events) assert(verifyChain([row],base.integrityKey).valid);
    return {elapsed,appends:events.length};
  };
}

function provisional(batch) {
  const signer = createPostgresTransactionSigner({...base,eventRegistry,batch});
  return async size => {
    let appends = 0;
    const client = {async query(sql,values) {
      if (sql.startsWith('INSERT ')) {
        appends++;
        return {rowCount:values.length/13};
      }
      return {command:sql.split(' ')[0]};
    }};
    const results = [];
    const start = performance.now();
    for (let i=0;i<size/groupSize;i++) results.push(await signer.append(client,...fixtures[i]));
    const elapsed = performance.now() - start;
    assert.equal(appends,batch ? size/groupSize : size);
    assert.equal(new Set(results.map(r=>r.checkpoint.streamId)).size,size/groupSize);
    for (const result of results) {
      assert.equal(result.status,'provisional');
      assert.equal(result.events.length,groupSize);
      assert(verifyChain(result.events,base.integrityKey,{expectedCheckpoint:result.checkpoint}).valid);
    }
    return {elapsed,appends};
  };
}

async function run() {
  const cases = Object.entries({
    direct:direct(base,false),factory:direct(base,true),factoryTimings:direct(base,true,true),
    direct64Rules:direct(scheduled,false),factory64Rules:direct(scheduled,true),
    pgDefault:provisional(false),pgBatch:provisional(true)
  });
  const samples = {};
  for (const [name,measure] of cases) {
    await measure(Math.min(count,64));
    samples[name] = [];
  }
  for (let n=0;n<repeats;n++) {
    for (const [name,measure] of cases) samples[name].push(await measure(count));
    cases.push(cases.shift());
  }
  const results = {};
  for (const [name,rows] of Object.entries(samples)) {
    const rates = rows.map(({elapsed})=>1000*count/elapsed).sort((a,b)=>a-b);
    const mid = Math.floor(rates.length/2);
    const median = rates.length%2 ? rates[mid] : (rates[mid-1]+rates[mid])/2;
    results[name] = {medianEventsPerSecond:Math.round(median),minEventsPerSecond:Math.round(rates[0]),
      maxEventsPerSecond:Math.round(rates.at(-1)),appendCalls:rows[0].appends};
  }
  console.log(JSON.stringify({node:process.version,scope:'Synthetic adapter, no database or network I/O',
    eventsPerCase:count,repeats,provisionalGroupSize:groupSize,verifiedEvents:count*repeats*cases.length,results},null,2));
}

run().catch(error=>{console.error(error);process.exitCode=1;});
