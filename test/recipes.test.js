'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {pinoReporter,winstonReporter} = require('../examples/diagnostics');
const {createApprovalJob} = require('../examples/approval-job');

test('diagnostic sinks receive bounded metadata only and never run a second write while blocked',async () => {
  for (const create of [pinoReporter,winstonReporter]) {
    const gate = Promise.withResolvers();
    const notices = [];
    const report = create({warn(...args) { notices.push(args); return gate.promise; }},'approved');
    const task = report({code:'hook_capacity_exceeded', droppedCount:2000000, correlationId:'synthetic-secret'});
    assert.equal(await report({}),false);
    gate.resolve();
    assert.equal(await task,true);
    assert.equal(notices.length,1);
    assert.doesNotMatch(JSON.stringify(notices),/synthetic-secret/);
    assert.match(JSON.stringify(notices),/1000000/);
    assert.equal(await create({warn(){ throw new Error('synthetic-secret'); }},'approved')({}),false);
  }
});

test('jobs isolate identity across concurrent deliveries, preserve uncertainty and drain on stop',async () => {
  const started = Promise.withResolvers(), finish = Promise.withResolvers();
  const unknown = Object.assign(new Error('uncertain'),{status:'unknown'});
  let writes = 0;
  const job = createApprovalJob({
    async loadAuthorizedCommand(id) {
      if (!id) return;
      return {tenantId:id,actor:{id},intent:{resourceId:id+'-doc'}};
    },
    outbox:{async transaction(command,work) {
      writes++;
      if (command.tenantId === 'retry') throw unknown;
      await work({async query(_,params) {
        assert.deepEqual(params,[command.tenantId,command.tenantId+'-doc']);
        if (writes === 3) started.resolve();
        await finish.promise;
        return {rowCount:1};
      }});
    }}
  });
  await assert.rejects(job.run(), /identity/);
  await assert.rejects(job.run('retry'), e => e === unknown);
  const jobs = Promise.all([job.run('a'),job.run('b')]);
  await started.promise;
  assert.equal(await job.stop(1),false);
  await assert.rejects(job.run('c'),/paused/);
  finish.resolve();
  await jobs;
  assert.equal(await job.stop(),true);
  assert.equal(writes,3);
});

test('diagnostic reporters reject non-string IDs without coercion', () => {
  for (const create of [pinoReporter, winstonReporter]) {
    for (const id of [Symbol('invalid'), {toString() { assert.fail('unexpected conversion'); }}]) {
      assert.throws(() => create({}, id), {name:'TypeError',message:'Supply a diagnostic sink and approved correlation ID'});
    }
  }
});
