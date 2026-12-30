'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');

function schemaProbe(body, expectedStatus) {
  const cwd = mkdtempSync(join(tmpdir(), 'aw-schema-'));
  try {
    writeFileSync(join(cwd, 'probe.cjs'), 'module.exports = async () => ' + body);
    const cmd = spawnSync(process.execPath, [resolve('bin/auditweaver.js'), 'schema', 'check', 'probe.cjs'],
      { cwd, encoding: 'utf8', timeout: 15000 });
    assert.equal(cmd.status, expectedStatus);
    assert.ok(!cmd.stdout.includes('fixture-private') && !cmd.stderr.includes('fixture-private'), 'probe data leaked');
    if (!cmd.stdout) {
      assert.equal(cmd.status, 1);
      return null;
    }
    assert.equal(cmd.stderr, '');
    return JSON.parse(cmd.stdout);
  } finally { rmSync(cwd, { recursive: true, force: true }); }
}

test('schema check reports SQL snapshot and strict storage diagnostics without exposing columns', () => {
  for (const snapshotReady of [true, false]) {
    const health = { ready: true, readReady: true, snapshotReady, schemaChecked: true };
    assert.deepEqual(schemaProbe('(' + JSON.stringify({ ...health, incompatibleColumns: [] }) + ')', 0),
      { ...health, incompatibleColumnCount: 0 });
  }
  assert.deepEqual(schemaProbe(`({ready:false, writeReady:false, schemaChecked:true,
    missingColumns:['fixture-private'], incompatibleColumns:['fixture-private','fixture-private'],
    message:'fixture-private', hostname:'fixture-private', get secret(){throw new Error('fixture-private')}})`, 1),
  { ready:false, writeReady:false, schemaChecked:true, missingColumnCount:1, incompatibleColumnCount:2 });
});

test('schema check permits only known registry statuses, bounded counts and actionable configuration codes', () => {
  for (const [registryStatus, registryChecked, code] of [
    ['incompatible', 1, 'AUDIT_WORKER_REGISTRY_MISMATCH'],
    ['incomplete', 1000000, 'AUDIT_WORKER_REGISTRY_INCOMPLETE'],
    ['incompatible', 3, 'AUDIT_WORKER_POLICY_NOT_READY'],
    ['compatible', 0], ['unchecked', 0]
  ]) {
    const ready = registryStatus === 'compatible';
    const expected = { ready, workerReady: true, registryReady: ready, registryStatus, registryChecked, ...(code && {code}) };
    assert.deepEqual(schemaProbe('(' + JSON.stringify({ ...expected, selector: 'fixture-private' }) + ')', ready ? 0 : 1), expected);
  }
  for (const registryChecked of [-1, 1.5, 1000001, '1', Number.MAX_SAFE_INTEGER + 1]) {
    const invalid = { ready:false, registryChecked, registryStatus:'fixture-private', registryReady:'true', snapshotReady:1,
      schemaChecked:null, code:'fixture-private', incompatibleColumns:'fixture-private', incompatibleColumnCount:50 };
    assert.deepEqual(schemaProbe('(' + JSON.stringify(invalid) + ')', 1), {ready:false});
  }
});

test('schema check ignores optional accessors and rejects malformed or failed probes without projecting raw errors', () => {
  assert.deepEqual(schemaProbe(`({ready:true, get readable(){ throw new Error('fixture-private'); },
    get registryChecked(){ throw new Error('fixture-private'); }})`, 0), {ready:true});
  assert.equal(schemaProbe("({ready:'fixture-private'})", 1), null);
  assert.equal(schemaProbe("{throw new Error('fixture-private')}", 1), null);
  assert.equal(schemaProbe("{throw {get code(){throw new Error('fixture-private')}}}", 1), null);
  assert.deepEqual(schemaProbe(`({ready:true, incompatibleColumns:
    new Proxy([], { get(){ return 'fixture-private' } })})`, 0), {ready:true});
});

test('example uses strict storage and each role’s own privileges, including SQL Server snapshots', async () => {
  const { probeRole } = require('../examples/readiness.cjs');
  const storage = { strictSchema: false };
  for (const role of ['writer', 'reader', 'producer', 'snapshot']) {
    for (const flag of ['writeReady', 'readReady', 'captureReady']) {
      const check = async options => {
        assert.equal(options.strictSchema, true);
        return { reachable: true, schemaChecked: flag !== 'captureReady', [flag]: true };
      };
      const report = await probeRole(role, check, storage);
      assert.equal(report.ready, { writer: 'writeReady', reader: 'readReady', producer: 'captureReady' }[role] === flag);
    }
  }
  for (const readReady of [true, false]) {
    for (const snapshotReady of [true, false]) {
      const check = async () => ({ reachable: true, ready: true, schemaChecked: true, readReady, snapshotReady });
      assert.equal((await probeRole('snapshot', check, storage)).ready, readReady && snapshotReady);
    }
  }
  assert.equal(storage.strictSchema, false);
  await assert.rejects(probeRole('invalid', async () => ({ ready: true }), storage), TypeError);
});

test('example blocks polling on incomplete strict or local checks and resumes after repair', async () => {
  const { probeRole, startDelivery } = require('../examples/readiness.cjs');
  const flags = { reachable: true, ready: false, workerReady: true, captureReady: false, schemaChecked: true };
  const local = { ready: true, registryReady: true, registryStatus: 'compatible', registryChecked: 1 };
  let polls = 0;
  const worker = {
    health: async () => local,
    runOnce: async () => { polls++; return { succeeded: 0, quarantined: 0, retried: 0, unknown: 0 }; }
  };
  const check = async () => flags;
  for (const [state, field, value] of [
    [flags, 'workerReady', false], [flags, 'schemaChecked', false],
    [local, 'ready', false], [local, 'registryReady', undefined], [local, 'registryReady', false]
  ]) {
    const original = state[field];
    state[field] = value;
    await assert.rejects(startDelivery(check, {}, worker, { once: true }), /not ready/);
    assert.equal(polls, 0);
    state[field] = original;
  }
  const report = await probeRole('delivery', check, {}, worker);
  assert.equal(report.ready, true);
  assert.equal(report.registryChecked, 1);
  assert.equal(report.captureReady, false);
  await startDelivery(check, {}, worker, { once: true });
  assert.equal(polls, 1);
});
