'use strict';

// Synthetic construction and exact-selector lookup. No customer data, drivers,
// persistent writes or timing thresholds. Run with --expose-gc for heap deltas.
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const api = require('auditweaver');
const { definitionFor } = require('../src/delivery/event-registry');

function measure(work) {
  const start=performance.now();
  work();
  return Number((performance.now()-start).toFixed(2));
}
function registryCase(size) {
  const definitions=Array.from({length:size},(_,i)=>({eventType:'record.'+Math.floor(i/2),version:'v'+(1+i%2),
    action:'create',kind:'create',classification:'general',severity:'medium',results:['success'],jurisdictions:[],
    retention:{days:30,policyVersion:'reviewed'},purposeCode:'operations'}));
  global.gc?.();
  const initial=process.memoryUsage().heapUsed;
  let registry;
  const buildMs=measure(()=>{
    registry=api.createOutboxEventRegistry(definitions,size===256?{}:{maxDefinitions:size,maxRegistryBytes:16777216});
  });
  global.gc?.();
  const heapDeltaBytes=global.gc?process.memoryUsage().heapUsed-initial:undefined;
  const {metrics}=api.inspectAuditCapacity(registry);
  assert.equal(metrics.definitions.used,size);
  assert.equal(metrics.revisions.used,size/2);
  const keys=definitions.map(({eventType,version})=>{
    const selector={eventType,definitionVersion:version};
    return {...selector,definitionHash:definitionFor(registry,selector).hash};
  });
  let hits=0;
  const lookupMs=measure(()=>{
    for(let i=0;i<20000;i++) {
      const selector=keys[i%size];
      if(api.resolveOutboxEventDefinition(registry,selector).hash===selector.definitionHash) hits++;
    }
  });
  assert.equal(hits,20000);
  return {size,bytes:metrics.bytes.used,nodes:metrics.nodes.used,buildMs,heapDeltaBytes,lookups:hits,lookupMs};
}
function ruleCase(size) {
  const policy=api.createPolicyRegistry({maxRules:size,maxPolicyBytes:524288});
  const rules=Array.from({length:size},(_,i)=>({id:'r'+i,priority:1,capture:'include',match:{eventType:['item.'+i]}}));
  const buildMs=measure(()=>{
    policy.register({id:'scope',version:'v1',rules});
    policy.activate('scope','v1');
  });
  const evaluateMs=measure(()=>{
    for(let i=0;i<10000;i++) {
      const id=i%size;
      assert.deepEqual(policy.evaluate({eventType:'item.'+id}).matchedRuleIds,['r'+id]);
    }
  });
  return {size,buildMs,evaluations:10000,evaluateMs};
}
async function reportCase() {
  const events=100002;
  let pages=0;
  const reader=api.createAuditLogger({integrityKey:randomBytes(32),transport:{async append(){},
    async query({offset,limit}) {
      pages++;
      return Array.from({length:Math.min(events-offset,limit)},(_,i)=>{
        const index=i+offset,responded=index%2===1;
        return {eventId:'e'+index,classification:'consumer_request',createdAt:responded?'2026-01-02T00:00:00Z':'2026-01-01T00:00:00Z',
          consumerRequest:{type:'delete',correlationId:'r'+Math.floor(index/2),phase:responded?'responded':'received',
            ...(responded?{decision:'fulfilled'}:{})}};
      });
    }}});
  const start=performance.now();
  const {delete:report}=await reader.getConsumerRequestMetrics({},{maxEvents:events,pageSize:500});
  const elapsedMs=Number((performance.now()-start).toFixed(2));
  assert.equal(report.received,events/2);
  assert.equal(report.compliedInWholeOrPart,events/2);
  assert.equal(report.medianResponseDays,1);
  await reader.close();
  return {events,pages,requests:report.received,elapsedMs};
}
async function main() {
  const registry=[256,512,1024,2048,5000,10000].map(registryCase);
  const policy=[128,512,1024].map(ruleCase);
  const metrics=await reportCase();
  console.log(JSON.stringify({node:process.version,registry,policy,metrics},null,2));
}
main().catch(error=>{console.error(error);process.exitCode=1;});
