'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');

function checkInventory(versions, directory = __dirname, env = {}) {
  const read = name => JSON.parse(readFileSync(resolve(directory, name), 'utf8'));
  const { dependencies } = read('package.json');
  const { packages } = read('package-lock.json');
  const stable = versions.filter(v => /^\d+\.\d+\.\d+$/u.test(v));
  assert(stable.length, 'Missing stable npm releases');

  // Only verify-release.js can supply the matching registry verdict in the
  // workflow. Normal CI and real publication always require every fixture.
  const replay = env.GITHUB_EVENT_NAME === 'workflow_dispatch' && env.GITHUB_REF === 'refs/heads/main' &&
    env.REQUESTED_PUBLISH === 'false' && env.REGISTRY_PUBLISH === 'false';
  if (replay) {
    assert.equal(read('../../package.json').version, env.VERSION, 'Release version mismatch');
    assert(stable.includes(env.VERSION), 'Published version missing from registry inventory');
  }
  let omitted;
  for (const version of stable) {
    const alias = 'aw-' + version.replaceAll('.', '-');
    const path = 'node_modules/' + alias;
    const spec = 'npm:auditweaver@' + version;
    const locked = packages[''].dependencies;
    if (replay && version === env.VERSION && !Object.hasOwn(dependencies, alias) &&
        !Object.hasOwn(locked, alias) && !Object.hasOwn(packages, path)) {
      omitted = version;
      continue;
    }
    assert.equal(dependencies[alias], spec, 'Missing pinned release ' + version + '. Follow .github/RELEASING.md');
    assert.equal(locked[alias], spec);
    const pin = packages[path];
    assert.equal(pin?.version, version);
    assert.equal(pin.resolved, 'https://registry.npmjs.org/auditweaver/-/auditweaver-' + version + '.tgz');
    assert.match(pin.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/u);
  }
  return omitted;
}

if (require.main === module) {
  const tagged = process.argv[2] === '--tag-checkout';
  assert(process.argv.length === (tagged ? 3 : 2), 'Unexpected inventory arguments');
  // Registry metadata may require a new fixture. Only reviewed lock entries are installed.
  const versions = JSON.parse(execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm',
    ['view', 'auditweaver', 'versions', '--json', '--prefer-online', '--registry=https://registry.npmjs.org/'],
    { encoding: 'utf8', timeout: 90000 }));
  const omitted = tagged ? checkInventory(versions, resolve('test/compatibility'), process.env) : checkInventory(versions);
  console.log(omitted ? 'Verified published dry run. Only the tag’s own unpinned fixture was omitted: ' + omitted :
    'All stable npm releases have locked compatibility fixtures.');
}

module.exports = { checkInventory };
