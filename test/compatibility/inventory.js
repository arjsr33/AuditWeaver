'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { dependencies } = require('./package.json');
const { packages } = require('./package-lock.json');

function checkInventory(versions) {
  const stable = versions.filter(v => /^\d+\.\d+\.\d+$/u.test(v));
  assert(stable.length, 'Missing stable npm releases');
  for (const version of stable) {
    const alias = 'aw-' + version.replaceAll('.', '-');
    assert.equal(dependencies[alias], 'npm:auditweaver@' + version,
      'Missing pinned release ' + version + '. Follow .github/RELEASING.md');
    const pin = packages['node_modules/' + alias];
    assert.equal(pin.version, version);
    assert.equal(pin.resolved, 'https://registry.npmjs.org/auditweaver/-/auditweaver-' + version + '.tgz');
    assert.match(pin.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/u);
  }
}

if (require.main === module) {
  // Registry metadata may require a new fixture. Only reviewed lock entries are installed.
  const versions = JSON.parse(execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm',
    ['view', 'auditweaver', 'versions', '--json', '--prefer-online', '--registry=https://registry.npmjs.org/'],
    { encoding: 'utf8', timeout: 90000 }));
  checkInventory(versions);
  console.log('All stable npm releases have locked compatibility fixtures.');
}

module.exports = { checkInventory };
