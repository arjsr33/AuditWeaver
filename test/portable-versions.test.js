'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { matrix, verifyTap } = require('./integration/portable-versions');

test('alternate SQL qualification accepts only its assigned server family and version', () => {
  assert.match('10.11.14-MariaDB-ubu2204', matrix.mariadb.version);
  assert.doesNotMatch('11.4.13-MariaDB-ubu2404', matrix.mariadb.version);
  assert.doesNotMatch('10.11.14', matrix.mariadb.version);
  assert.match('15.0.4312.2', matrix.mssql.version);
  assert.doesNotMatch('16.0.4305.5', matrix.mssql.version);
});

test('alternate SQL qualification rejects partial, skipped and failed test runs', () => {
  const tap = [...Array.from({ length: 10 }, (_, i) => 'ok ' + (i + 1) + ' - suite'),
    '# pass 18', '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
  verifyTap(tap);
  for (const bad of ['# fail', '# cancelled', '# skipped', '# todo']) {
    assert.throws(() => verifyTap(tap.replace(bad + ' 0', bad + ' 1')));
  }
  assert.throws(() => verifyTap(tap.replace('ok 6', 'not ok 6')));
  assert.throws(() => verifyTap(tap.replace('# pass 18', '# pass 17')));
  assert.throws(() => verifyTap(''));
});
