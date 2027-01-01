'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { resolve } = require('node:path');
const { matrix, suites, verifyTap } = require('./integration/portable-versions');

test('alternate SQL qualification accepts only its assigned server family and version', () => {
  assert.match('10.11.14-MariaDB-ubu2204', matrix.mariadb.version);
  assert.doesNotMatch('11.4.13-MariaDB-ubu2404', matrix.mariadb.version);
  assert.doesNotMatch('10.11.14', matrix.mariadb.version);
  assert.match('15.0.4312.2', matrix.mssql.version);
  assert.doesNotMatch('16.0.4305.5', matrix.mssql.version);
});

test('alternate SQL expectations match the registered tests in each file for both engines', () => {
  // Discover names with live fixtures disabled, independently of the CI test runner.
  for (const [file, count] of Object.entries(suites)) {
    const report = execFileSync(process.execPath, ['--test-reporter=tap', resolve(__dirname, 'integration', file)], {
      encoding: 'utf8', timeout: 30000, env: { AUDIT_INTEGRATION: '0', AUDIT_PERMISSIONS: '0' }
    });
    const names = [...report.matchAll(/^ok \d+ - (.+) # SKIP$/gmu)].map(match => match[1]);
    for (const [engine, { pattern }] of Object.entries(matrix)) {
      const selected = new RegExp(pattern, 'u');
      assert.equal(names.filter(name => selected.test(name)).length, count, engine + ' in ' + file);
    }
  }
});

test('alternate SQL qualification rejects partial, skipped and failed test runs', () => {
  const tap = [...Array.from({ length: 11 }, (_, i) => 'ok ' + (i + 1) + ' - suite'),
    '# pass 19', '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
  verifyTap(tap);
  for (const bad of ['# fail', '# cancelled', '# skipped', '# todo']) {
    assert.throws(() => verifyTap(tap.replace(bad + ' 0', bad + ' 1')));
  }
  assert.throws(() => verifyTap(tap.replace('ok 6', 'not ok 6')));
  assert.throws(() => verifyTap(tap.replace('# pass 19', '# pass 18')));
  assert.throws(() => verifyTap(tap.replace('ok 11 - suite\n', '').replace('# pass 19', '# pass 18')));
  assert.throws(() => verifyTap(''));
});
