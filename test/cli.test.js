'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, rmSync, readFileSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { spawnSync } = require('node:child_process');

test('CLI generates config exclusively, prints schema offline and labels unmeasured coverage', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'audit-cli-'));
  const call = (...args) => spawnSync(process.execPath, [resolve('bin/auditweaver.js'), ...args], {cwd, encoding:'utf8'});
  try {
    assert.equal(call('init').status, 0);
    assert.equal(JSON.parse(call('config','check','auditweaver.config.cjs').stdout).valid,true);
    writeFileSync(join(cwd,'wrong.cjs'),"module.exports=(transport,integrityKey)=>({transport,integrityKey,typo:true})");
    assert.equal(call('config','check','wrong.cjs').status,1);
    writeFileSync(join(cwd,'bad-redaction.cjs'),"module.exports=(transport,integrityKey)=>({transport,integrityKey,redaction:{maxDepth:-1}})");
    assert.equal(call('config','check','bad-redaction.cjs').status,1);
    writeFileSync(join(cwd,'bad-retention.cjs'),"module.exports=(transport,integrityKey)=>({transport,integrityKey,retentionPolicies:{broken:{days:-5}}})");
    assert.equal(call('config','check','bad-retention.cjs').status,1);
    writeFileSync(join(cwd,'bad-policy-reg.cjs'),"module.exports=(transport,integrityKey)=>({transport,integrityKey,policyRegistry:{}})");
    assert.equal(call('config','check','bad-policy-reg.cjs').status,1);
    const config = readFileSync(join(cwd, 'auditweaver.config.cjs'));
    assert.equal(call('init').status, 1);
    assert.deepEqual(readFileSync(join(cwd, 'auditweaver.config.cjs')), config);
    assert.equal(JSON.parse(call('doctor').stdout).storageConnection, 'unchecked');
    assert.equal(JSON.parse(call('coverage').stdout).applicationObservation, 'unmeasured');
    writeFileSync(join(cwd,'probe.cjs'), "module.exports=async()=>true");
    assert.equal(JSON.parse(call('health','probe.cjs').stdout).ready,true);
    writeFileSync(join(cwd,'probe.cjs'), "module.exports=async()=>{throw new Error('synthetic-secret')}");
    const failed = call('health','probe.cjs');
    assert.equal(failed.status,1);
    assert(!failed.stderr.includes('synthetic-secret'));
    writeFileSync(join(cwd,'policy.json'),JSON.stringify({id:'operations',version:'v1',rules:[]}));
    assert.equal(JSON.parse(call('policy','check','policy.json').stdout).valid,true);
    assert.match(call('schema', 'postgres').stdout, /CREATE TABLE/);
    const operations = JSON.parse(call('coverage').stdout).sourceOperations;
    assert.deepEqual(operations.mongodb.writes, ['insertOne','updateOne','deleteOne']);
    assert.equal(operations.prisma.clientVersion, '6.19.3');
    assert.equal(operations.prisma.bulk, 'unobserved');
    writeFileSync(join(cwd,'schema.cjs'), "module.exports=async()=>({ready:false,identityKeys:false,raw:'synthetic-secret',missingColumns:['synthetic-secret']})");
    const report = call('schema','check','schema.cjs');
    assert.equal(report.status, 1);
    assert.deepEqual(JSON.parse(report.stdout), {ready:false,identityKeys:false,missingColumnCount:1});
    writeFileSync(join(cwd,'schema.cjs'), "module.exports=async()=>({ready:true,identityKeys:true})");
    assert.equal(call('schema','check','schema.cjs').status, 0);
    writeFileSync(join(cwd,'schema.cjs'), "module.exports=async()=>({ready:true,writeReady:true,readReady:false,captureReady:false,workerReady:false,extra:'private'})");
    assert.deepEqual(JSON.parse(call('schema','check','schema.cjs').stdout),
      {ready:true,writeReady:true,readReady:false,captureReady:false,workerReady:false});
    writeFileSync(join(cwd,'bad-schema.cjs'), "module.exports={notAFunction:true}");
    assert.equal(call('schema','check','bad-schema.cjs').status, 1);
    const invalid = call('schema', 'synthetic-secret');
    assert.equal(invalid.status, 1);
    assert(!invalid.stderr.includes('synthetic-secret'));
  } finally { rmSync(cwd, {recursive:true, force:true}); }
});

test('migration CLI prints only reviewed v1 to v2 SQL in a single transaction', () => {
  const api = require('auditweaver');
  const call = (...args) => spawnSync(process.execPath, [resolve('bin/auditweaver.js'), 'schema', ...args], { encoding: 'utf8' });
  for (const [target, build, flags, options] of [
    ['migrate-outbox', api.buildPostgresOutboxMigration,
      ['--outbox-table', 'source', '--progress-table', 'progress'], { outboxTableName: 'source', progressTableName: 'progress' }],
    ['migrate-lifecycle', api.buildPostgresLifecycleMigration,
      ['--registry-table', 'holds', '--lock-timeout-ms', '5000'], { registryTable: 'holds', lockTimeoutMs: 5000 }]
  ]) {
    for (const custom of [true, false]) {
      const result = call(target, ...(custom ? ['--schema', 'audit', '--from-version', '1', ...flags] : []));
      assert.equal(result.status, 0);
      assert.equal(result.stderr, '');
      const sql = build({ fromVersion: 1, ...(custom ? { schemaName: 'audit', ...options } : {}) });
      assert.equal(result.stdout, 'BEGIN ISOLATION LEVEL READ COMMITTED;\n' + sql + '\nCOMMIT;\n');
    }
  }
  for (const args of [
    ['migrate-outbox', '--schema', 'synthetic-private;'], ['migrate-lifecycle', '--schema'],
    ['migrate-lifecycle', '--schema', 'a', '--schema', 'b'], ['migrate-outbox', '--from-version', '2'],
    ['migrate-lifecycle', '--from-version', '01'], ['migrate-lifecycle', '--lock-timeout-ms', '1e3'],
    ['migrate-lifecycle', '--lock-timeout-ms', '30001'], ['migrate-outbox', '--registry-table', 'holds'],
    ['migrate-lifecycle', '--outbox-table', 'source'], ['migrate-outbox', '--execute', 'yes']
  ]) {
    const result = call(...args);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert(!result.stderr.includes('synthetic-private'));
  }
});

test('config check follows logger validation for timings and retention limits and requires its own transport', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'audit-config-'));
  function check(fields) {
    writeFileSync(join(cwd, 'test.cjs'), `
      const {createAuditTimings} = require(${JSON.stringify(resolve('src'))});
      module.exports = (transport, integrityKey) => ({transport, integrityKey, ${fields}});
    `);
    return spawnSync(process.execPath, [resolve('bin/auditweaver.js'), 'config', 'check', 'test.cjs'], {cwd, encoding:'utf8'});
  }
  try {
    const valid = check(`timings:createAuditTimings(), retentionLimits:{maxRules:260},
      retentionSchedule:{version:'v1',defaultKey:'general',rules:[]}`);
    assert.equal(valid.status, 0, valid.stderr);
    assert.equal(JSON.parse(valid.stdout).valid, true);
    for (const fields of ['timings:{}', 'retentionLimits:{maxRules:260}', 'transport:{append(){}}', 'timing:true']) {
      assert.equal(check(fields).status, 1, fields);
    }
  } finally { rmSync(cwd, {recursive:true, force:true}); }
});
