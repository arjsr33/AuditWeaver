'use strict';

const assert = require('node:assert/strict');
const { readFileSync, writeFileSync } = require('node:fs');
const { resolve } = require('node:path');

const root = resolve(__dirname, '..');
const read = file => readFileSync(resolve(root, file), 'utf8');
const guides = ['README.md', 'docs/GUIDE.md', 'docs/CAPTURE_GUIDE.md', 'docs/DATABASE_SETUP.md',
  'docs/APPLICATION_INTEGRATION.md', 'docs/API_GUIDE.md'];
const stable = /^\d+\.\d+\.\d+$/u;

function releaseNotes(text, version) {
  const heading = /^## (\d+\.\d+\.\d+) - (\d{4}-\d{2}-\d{2})$/mu.exec(text);
  assert(heading && heading[1] === version, 'Add dated changelog notes for ' + version + ' before packaging');
  const date = heading[2];
  assert.equal(new Date(date).toISOString().slice(0, 10), date);
  const section = text.slice(heading.index + heading[0].length).split(/^## /mu)[0];
  const summary = /^\*\*Highlights\.\*\* ([^|\n]+)$/mu.exec(section)?.[1];
  const upgrade = /^\*\*Upgrade\.\*\* ([^|\n]+)$/mu.exec(section)?.[1];
  assert(summary && upgrade && !/\b(?:TBD|TODO|FIXME)\b/iu.test(section), 'Complete the highlights and upgrade notes');
  return { version, date, summary, upgrade };
}

function synchronize(file, source, { version, date, summary, upgrade }) {
  let text = source.replace(/auditweaver@\d+\.\d+\.\d+(?:-[\w.-]+)?/gu, 'auditweaver@' + version)
    .replace(/("version"\s*:\s*")\d+\.\d+\.\d+(?:-[\w.-]+)?"/gu, '$1' + version + '"');
  if (file === 'README.md') {
    const start = '| --- | --- | --- | --- |\n';
    const marker = '## Versions and upgrades\n';
    const index = text.indexOf(start, text.indexOf(marker));
    assert(text.includes(marker) && index > 0, 'Missing README version table');
    const row = '| [' + version + '](https://www.npmjs.com/package/auditweaver/v/' + version + ') | ' +
      date + ' | ' + summary + ' | ' + upgrade + ' |';
    const offset = index + start.length;
    const rest = text.slice(offset).split('\n').filter(line => !line.startsWith('| [' + version + ']('));
    text = text.slice(0, offset) + row + '\n' + rest.join('\n');
  }
  return text;
}

function checkDocs(write = false) {
  const manifest = require('../package.json');
  const changes = read('CHANGELOG.md');
  // The separate development workspace has an internal RC version. Its guides
  // describe the public build. Never rewrite them to point to the private RC.
  const version = stable.test(manifest.version) ? manifest.version : /^## (\d+\.\d+\.\d+) - /mu.exec(changes)?.[1];
  const lock = require('../package-lock.json');
  assert.equal(lock.version, manifest.version);
  assert.equal(lock.packages[''].version, manifest.version);
  const release = releaseNotes(changes, version);
  for (const file of guides) {
    const source = read(file);
    const expected = synchronize(file, source, release);
    if (source !== expected) {
      if (!write) throw new Error('Stale release documentation in ' + file + '. Run npm run docs:sync');
      writeFileSync(resolve(root, file), expected);
      console.log('Updated ' + file);
    }
  }
  return version;
}

if (require.main === module) {
  const version = checkDocs(process.argv[2] === '--write');
  console.log('Release documentation matches auditweaver@' + version);
}
module.exports = { checkDocs, releaseNotes, synchronize };
