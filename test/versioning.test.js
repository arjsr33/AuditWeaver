'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const test = require('node:test');
const { checkInventory } = require('./compatibility/inventory');
const { dependencies } = require('./compatibility/package.json');
const { version } = require('../package.json');

const read = path => readFileSync(resolve(__dirname, '..', path), 'utf8');
const releases = Object.values(dependencies).map(spec => spec.split('@').at(-1));

test('keep stable baselines pinned, ignore prereleases and reject missing fixtures', () => {
  checkInventory([...releases, '0.0.0-stage', '1.0.0-rc.1']);
  assert.throws(() => checkInventory([...releases, '999.0.0']), /Missing pinned release/u);
  assert.throws(() => checkInventory([]), /Missing stable npm releases/u);
});

test('document every baseline and the stable package in the upgrade guide and dated changelog', () => {
  const readme = read('README.md');
  const changes = read('CHANGELOG.md');
  const stable = /^\d+\.\d+\.\d+$/u.test(version);
  for (const v of new Set(stable ? [...releases, version] : releases)) {
    const row = read('docs/UPGRADING.md').split('\n').find(line => line.startsWith('| [' + v + '](https://www.npmjs.com/package/auditweaver/v/' + v + ') | '));
    assert(row, 'Missing upgrade guide release row for ' + v);
    const date = row.split('|')[2].trim();
    assert.match(date, /^\d{4}-\d{2}-\d{2}$/u);
    assert(changes.split('\n').includes('## ' + v + ' - ' + date), 'Changelog version/date mismatch for ' + v);
  }
  assert(readme.includes('(docs/VERSIONING.md)'));
  assert(readme.includes('## Versions and upgrades') && readme.includes('(docs/UPGRADING.md)'));
  assert(read('docs/VERSIONING.md').includes('0.1.x'));
});

test('installation examples select the same release as the README', () => {
  const install = /npm install auditweaver@(\d+\.\d+\.\d+)/gu;
  const selected = read('README.md').matchAll(install).next().value[1];
  if (/^\d+\.\d+\.\d+$/u.test(version)) assert.equal(selected, version);
  for (const path of ['README.md', 'docs/GUIDE.md', 'docs/CAPTURE_GUIDE.md',
    'docs/DATABASE_SETUP.md', 'docs/APPLICATION_INTEGRATION.md']) {
    const examples = [...read(path).matchAll(install)];
    assert(examples.length > 0, 'Missing install command in ' + path);
    for (const [, v] of examples) assert.equal(v, selected, 'Stale install version in ' + path);
  }
  assert(read('docs/GUIDE.md').includes('"version": "' + selected + '"'));
});
