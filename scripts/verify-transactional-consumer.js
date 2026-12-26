'use strict';

// Re-run the integration contracts outside either checkout. The installed
// dependency and its public examples are the only sources of implementation.
const {copyFileSync,mkdirSync,mkdtempSync,rmSync,writeFileSync,realpathSync}=require('node:fs');
const {execFileSync}=require('node:child_process');
const {join,resolve}=require('node:path');
const {tmpdir}=require('node:os');
const {createRequire}=require('node:module');
const assert=require('node:assert/strict');

if (!process.argv[2] || process.env.AUDIT_INTEGRATION!=='1'||!process.env.AUDIT_TEST_DB_PASSWORD||
    process.env.AUDIT_INTEGRATION_DATABASES!=='postgres') throw new Error('Provide a local tarball and isolated PostgreSQL test environment');
const archive=realpathSync(process.argv[2]);
const cwd=mkdtempSync(join(tmpdir(),'aw-consumer-'));
const root=resolve(__dirname,'..');
const tests=['test/transactional.test.js','test/transaction-recipes.test.js','test/integration/transactional-roles.test.js','test/integration/transactional.test.js'];
const run=(name,args)=>execFileSync(name,args,{cwd,stdio:['ignore','inherit','inherit'],timeout:240000});
try {
  const manifest=join(cwd,'package.json');
  writeFileSync(manifest,'{"name":"aw-consumer","private":true}\n');
  run(process.platform==='win32'?'npm.cmd':'npm',['install','--ignore-scripts','--no-fund','--no-audit','--prefer-offline',archive,'pg@8.23.1','express@5.3.0']);
  const installed=join(cwd,'node_modules','auditweaver');
  assert.equal(realpathSync(createRequire(manifest).resolve('auditweaver')),realpathSync(join(installed,'src','index.js')));
  mkdirSync(join(cwd,'examples'));
  mkdirSync(join(cwd,'test','integration'),{recursive:true});
  for(const name of ['express-injected.cjs','postgres-assertions.cjs']) copyFileSync(join(installed,'examples',name),join(cwd,'examples',name));
  for(const name of tests)copyFileSync(join(root,name),join(cwd,name));
  run(process.execPath,['--test',...tests]);
} finally {rmSync(cwd,{recursive:true,force:true});}
