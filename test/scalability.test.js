'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const api = require('auditweaver');

function reader(query) {
  return api.createAuditLogger({integrityKey:randomBytes(32),transport:{async append(){},query}});
}
function event(id,day,decision) {
  return {eventId:id+day,tenantId:id,classification:'consumer_request',service:'app',
    createdAt:new Date(Date.UTC(2026,0,day)).toISOString(),
    consumerRequest:{type:'delete',phase:decision?'responded':'received',correlationId:'shared',
      ...(decision?{decision}:{})}};
}

test('bounded request metrics preserve exact counts and median across pages and tenant scopes',async()=>{
  const list=[event('a',4,'denied'),event('b',2),event('b',9,'fulfilled'),event('a',1),
    event('b',3,'denied'),event('a',1),event('a',4,'denied')];
  const log=reader(async({offset,limit,classification})=>{
    assert.equal(classification,'consumer_request');
    return list.slice(offset,offset+limit);
  });
  const expected=api.summarizeConsumerRequestMetrics(list);
  assert.deepEqual(expected.delete,{received:2,compliedInWholeOrPart:1,denied:1,meanResponseDays:5,medianResponseDays:5});
  for(const pageSize of [1,2,3,7,9]) {
    assert.deepEqual(await log.getConsumerRequestMetrics({},{pageSize,maxEvents:7,maxRequests:2}),expected);
  }
  await assert.rejects(log.getConsumerRequestMetrics({},{pageSize:2,maxRequests:1}),/maxRequests/u);
  await assert.rejects(log.getConsumerRequestMetrics({},{pageSize:2,maxEvents:6}),/6 events/u);
  await log.close();
});

test('rejects partial, invalid and unbounded request reports',async()=>{
  const log=reader(async()=>[event('a',1),event('b',2)]);
  for(const limits of [{pageSize:0},{maxRequests:1000001},{maxEvents:10000001},{typo:1},{pageSize:1}]) {
    await assert.rejects(log.getConsumerRequestMetrics({},limits));
  }
  await assert.rejects(log.getConsumerRequestMetrics({limit:1}),/automatic pagination/u);
  await log.close();
});

test('progress input validated before connections and reveals no partial success',async()=>{
  const keys=randomBytes(32);
  for (const engine of ['Postgres','MySql','MariaDb','MsSql','MongoDb']) {
    await assert.rejects(api['verify'+engine+'Snapshot']({pool:{connect(){assert.fail();}},keys,onProgress:true}),TypeError);
  }
  const empty=await api.verifyPostgresSnapshot({keys,pool:{async connect(){return {
    async query(){return {rows:[]};},release(){}};}},onProgress(){assert.fail();}});
  assert.equal(empty.valid,true);
  assert.equal(empty.checked,0);
});
