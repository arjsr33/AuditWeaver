'use strict';
const {cpSync,mkdtempSync,rmSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join,resolve} = require('node:path');
const {execFileSync} = require('node:child_process');
const cwd = mkdtempSync(join(tmpdir(),'auditweaver-hosts-'));
const env = {...process.env,NEXT_TELEMETRY_DISABLED:'1',AUDIT_FIXTURE_FILE:join(cwd,'results.jsonl')};
const run = (bin,args) => execFileSync(bin,args,{cwd,env,stdio:'inherit',timeout:240000});
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
try {
  for (const file of ['package.json','package-lock.json','app','observer.mjs','hosts.mjs','next.config.mjs']) {
    cpSync(join(__dirname,file),join(cwd,file),{recursive:true});
  }
  const archive = process.argv[2] ? resolve(process.argv[2]) : join(cwd,require('../../../scripts/pack').packPackage(cwd).filename);
  const flags = ['--ignore-scripts','--no-audit','--no-fund'];
  run(npm,['ci','--prefer-offline',...flags]);
  run(npm,['install','--offline','--no-save',...flags,archive]);
  run(process.execPath,['node_modules/next/dist/bin/next','build','--webpack']);
  run(process.execPath,['hosts.mjs']);
} finally { rmSync(cwd,{recursive:true,force:true}); }
