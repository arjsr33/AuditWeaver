'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {createAuditTestHarness, assertEventRecorded, assertNoSensitiveLeak} = require('auditweaver/testing');

test('test harness records signed events, checks tenant outcomes and protects synthetic markers', async () => {
  const h = createAuditTestHarness();
  const marker = 'synthetic-"marker';
  try {
    await Promise.all(['success','denied'].map((result, i) => h.logger.log({eventType:'document.approved',
      tenantId:'tenant-' + i, outcome:{result}, data:{password:marker}})));
    const events = h.events();
    assert.equal(assertEventRecorded(events, {eventType:'document.approved', tenantId:'tenant-0',
      result:'success'}).createdAt, '2000-01-01T00:00:00.000Z');
    assertEventRecorded(events, {eventType:'document.approved', tenantId:'tenant-1', result:'denied'});
    assert.throws(() => assertEventRecorded(events, {eventType:'document.approved', tenantId:'tenant-1',result:'success'}));
    assertNoSensitiveLeak(events, marker);
    events[0].data = {nested:[marker]};
    assert.throws(() => assertNoSensitiveLeak(events, marker), error => !String(error).includes(marker));
    assertNoSensitiveLeak(h.events(), marker);
    assert.equal(h.verify().valid, true);
    assert.equal(h.verify().checked, 2);
  } finally { await h.close(); }
  assert.throws(() => h.events(), /closed/);
  await assert.rejects(h.logger.log({eventType:'late'}), /closed/);
});

test('failure injection faults the real stream and still cleans up', async () => {
  const h = createAuditTestHarness({now:() => new Date(0)});
  assert.equal((await h.logger.log({eventType:'start'})).createdAt, new Date(0).toISOString());
  h.failNextAppend();
  await assert.rejects(h.logger.log({eventType:'fail'}), /Simulated/);
  await assert.rejects(h.logger.log({eventType:'retry'}), /stopped/);
  assert.equal(h.verify().checked, 1);
  await assert.rejects(h.close(), /persistence/);
  assert.equal(h.logger.transport.records.length, 0);
});

test('assertEventRecorded validates the collection and skips incomplete candidates', () => {
  const expected = {eventType:'document.approved',result:'success'};
  for (const invalid of [null, undefined, {}, {find() { assert.fail('not an array'); }}]) {
    assert.throws(() => assertEventRecorded(invalid, expected),
      {name:'TypeError',message:'Expected an array of audit events'});
  }
  const partial = [null, undefined, {}, {eventType:expected.eventType}, {eventType:expected.eventType,outcome:null}];
  assert.throws(() => assertEventRecorded(partial, expected),
    {name:'Error',message:'Expected audit event was not recorded'});
  const match = {eventType:expected.eventType, outcome:{result:'success'}};
  assert.equal(assertEventRecorded([...partial, match], expected), match);
});
