'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {createCoverageRegistry} = require('../src');
test('coverage reports registered paths including never-observed ones and distinguishes sink failures',async () => {
  const coverage = createCoverageRegistry();
  const reg = {sourceId:'inventory',resourceType:'Order',operations:['update','read']};
  let available = true;
  const write = coverage.register(reg,async () => { if (!available) throw new Error('synthetic-driver-detail'); });
  assert.throws(()=>coverage.register(reg,async()=>{}));
  const fact = {operation:{sourceId:'inventory',kind:'read'},resource:{type:'Order'},metadata:{name:'synthetic-person'}};
  await write(fact);
  await write({...fact,resource:{type:'Other'}});
  available = false;
  await assert.rejects(write(fact));
  const report=coverage.report();
  assert.deepEqual(report.sources[0].operations,[{kind:'update',observations:0,acknowledged:0,rejected:0},{kind:'read',observations:2,acknowledged:1,rejected:1}]);
  assert(!JSON.stringify(report).includes('synthetic'));
  assert(Object.isFrozen(report.sources));
});

test('HTTP coverage uses registered templates and never records actual request paths or free text',async()=>{
  const coverage=createCoverageRegistry();
  const emit=coverage.registerRoutes({sourceId:'fastify',routes:[{method:'GET',template:'/accounts/:id'},{method:'DELETE',template:'/accounts/:id'}]},async()=>{});
  await emit({url:'/accounts/private-id?secret=yes'},{request:{method:'GET',route:'/accounts/:id'}});
  const first=coverage.report();
  await emit({url:'/accounts/id'},{request:{method:'GET',route:'/accounts/:id'}});
  await emit({url:'/unregistered/private-id'},{request:{method:'GET',route:'[unmatched]'}});
  assert.equal(first.frameworks[0].routes[0].observations,1);
  const json=coverage.report();
  assert.equal(json.frameworks[0].routes[0].acknowledged,2);
  assert.equal(json.frameworks[0].routes[1].observations,0);
  assert(!JSON.stringify(json).includes('private-id'));
});

test('instrumented callbacks must return a real persistence promise before coverage counts an acknowledgement', async () => {
  const registry = createCoverageRegistry();
  const source = registry.register({sourceId:'accounts', resourceType:'Profile', operations:['read']}, () => {});
  const http = registry.registerRoutes({sourceId:'web',routes:[{method:'GET',template:'/profile'}]}, () => {});
  await assert.rejects(source({operation:{sourceId:'accounts', kind:'read'}, resource:{type:'Profile'}}), /persistence promise/);
  await assert.rejects(http({}, {request:{method:'GET',route:'/profile'}}), /persistence promise/);
  const report = registry.report();
  for (const row of [report.sources[0].operations[0], report.frameworks[0].routes[0]]) {
    assert.equal(row.observations, 1);
    assert.equal(row.acknowledged, 0);
    assert.equal(row.rejected, 1);
  }
});
