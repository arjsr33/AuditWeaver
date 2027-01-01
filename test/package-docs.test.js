'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { posix, resolve } = require('node:path');
const test = require('node:test');
const { checkDocs, releaseNotes, synchronize } = require('../scripts/release-docs');

test('current installation, doctor output and release summary match the lock and changelog', () => {
  assert(checkDocs());
  const notes = { version: '1.2.3' };
  assert.equal(synchronize('guide', 'npm install auditweaver@0.0.3\n"version": "1.2.2"', notes),
    'npm install auditweaver@1.2.3\n"version": "1.2.3"');
  assert.throws(() => releaseNotes('## 1.2.3 - 2026-12-26\n\n**Highlights.** TODO', notes.version));
});

test('reader documentation links resolve inside the npm file list', async () => {
  const { marked } = await import('marked');
  const root = resolve(__dirname, '..');
  const [pack] = JSON.parse(execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm',
    ['pack', '--ignore-scripts', '--dry-run', '--json'], { cwd: root, encoding: 'utf8' }));
  const files = new Set(pack.files.map(file => file.path));
  const docs = ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'docs/VERSIONING.md',
    'docs/RELEASE_CHECKS.md', ...[...files].filter(file => /^docs\/[^/]+\.md$/u.test(file))];
  const broken = [];
  for (const file of new Set(docs)) {
    assert(files.has(file), 'Missing packaged guide ' + file);
    const text = readFileSync(resolve(root, file), 'utf8');
    assert.doesNotMatch(text, /Development contract|Choosing a mode in the development build/iu);
    marked.walkTokens(marked.lexer(text), token => {
      if (!['link', 'image'].includes(token.type) || /^(?:https?:|mailto:|#)/iu.test(token.href)) return;
      const path = decodeURIComponent(token.href.split(/[?#]/u)[0]);
      const target = posix.normalize(posix.join(posix.dirname(file), path));
      if (posix.isAbsolute(path) || !files.has(target)) broken.push(file + ' -> ' + token.href);
    });
  }
  assert.deepEqual(broken, []);
});

test('upgrade sync preserves historical rows and README leads with the real transaction', () => {
  const read = name => readFileSync(resolve(__dirname,'..',name),'utf8');
  const notes = {version:'1.2.3',date:'2026-01-01',summary:'Example',upgrade:'Retain keys.'};
  const path = 'docs/UPGRADING.md';
  const result = synchronize(path,read(path),notes);
  assert.equal(synchronize(path,result,notes),result);
  assert.match(result,/\| \[0\.0\.1\]/u);
  assert.match(result,/\| \[1\.2\.3\]/u);
  const readme = read('README.md');
  assert(readme.includes('(examples/approval-rollback.js)'));
  assert(readme.indexOf('outbox.transaction(') < readme.indexOf('MemoryAuditTransport'));
  for (const name of ['GUARANTEES','UPGRADING','RECIPES']) assert(readme.includes('(docs/'+name+'.md)'));
});
