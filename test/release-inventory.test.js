'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { checkInventory } = require('./compatibility/inventory');

test('published rehearsal tolerates exactly its own entirely absent fixture', t => {
  const root = mkdtempSync(join(tmpdir(), 'aw-inventory-'));
  t.after(() => rmSync(root, { recursive:true, force:true }));
  const dir = join(root, 'test', 'compatibility');
  mkdirSync(dir, { recursive:true });
  const put = (name, value) => writeFileSync(join(dir, name), JSON.stringify(value));
  const dependencies = { 'aw-1-0-0': 'npm:auditweaver@1.0.0' };
  const packages = { '': { dependencies: { ...dependencies } },
    'node_modules/aw-1-0-0': { version:'1.0.0', resolved:'https://registry.npmjs.org/auditweaver/-/auditweaver-1.0.0.tgz',
      integrity:'sha512-' + 'a'.repeat(86) + '==' } };
  put('../../package.json', {version:'1.0.1'});
  put('package.json', {dependencies});
  put('package-lock.json', {packages});
  const env = {GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/main',
    REQUESTED_PUBLISH:'false',REGISTRY_PUBLISH:'false',VERSION:'1.0.1'};
  const versions = ['1.0.0','1.0.1'];
  assert.equal(checkInventory(versions, dir, env), '1.0.1');
  assert.throws(() => checkInventory(versions, dir), /Missing pinned/u);
  for (const change of [{GITHUB_EVENT_NAME:'release'}, {GITHUB_REF:'refs/heads/other'},
    {REQUESTED_PUBLISH:'true'}, {REGISTRY_PUBLISH:'true'}, {REQUESTED_PUBLISH:''}, {REGISTRY_PUBLISH:undefined},
    {VERSION:'1.0.0'}]) assert.throws(() => checkInventory(versions, dir, {...env, ...change}));
  assert.throws(() => checkInventory([...versions, '1.0.2'], dir, env), /Missing pinned/u);
  assert.throws(() => checkInventory(['1.0.0'], dir, env), /missing from registry/u);
  packages[''].dependencies['aw-1-0-1'] = 'npm:auditweaver@1.0.1';
  put('package-lock.json', {packages});
  assert.throws(() => checkInventory(versions, dir, env));
  put('package.json', {dependencies:packages[''].dependencies});
  packages['node_modules/aw-1-0-1'] = {version:'1.0.1',resolved:'https://registry.npmjs.org/auditweaver/-/auditweaver-1.0.1.tgz',integrity:'bad'};
  put('package-lock.json', {packages});
  assert.throws(() => checkInventory(versions, dir, env));
});

test('release evidence requires every qualification job, including physical recovery',()=>{
  const workflow=require('node:fs').readFileSync(join(__dirname,'../.github/workflows/ci.yml'),'utf8');
  const needs=/^ {2}release-evidence:\s*\n {4}needs: \[([^\]]+)\]/mu.exec(workflow);
  assert.ok(needs);
  const jobs=needs[1].split(',').map(job=>job.trim());
  for(const job of ['package','databases','database-permissions','alternate-sql','physical-recovery','supply-chain']){
    assert.ok(jobs.includes(job),job);
  }
});
