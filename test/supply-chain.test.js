'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { checkManifest, checkLock, checkActions, checkPublicFiles } = require('../scripts/check-supply-chain');

test('the core install stays dependency-free and has no automatic lifecycle scripts', () => {
  checkManifest(require('../package.json'));
  for (const pkg of [{ dependencies: { example: '1' } }, { peerDependencies: { example: '1' } },
    { bundledDependencies: ['example'] }, { scripts: { prepack: 'example' } }, { scripts: { postinstall: 'example' } }]) {
    assert.throws(() => checkManifest(pkg));
  }
});

test('the public archive excludes unreviewed data, secret files, source maps and private receipts', () => {
  const files = ['package.json', 'LICENSE', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'CONTRIBUTING.md',
    'bin/auditweaver.js', 'src/index.js', 'src/index.mjs', 'types/index.d.ts', 'types/index.d.mts'];
  checkPublicFiles(files);
  for (const extra of ['src/.env.local', 'examples/key.pem', 'src/private.json', 'src/index.js.map',
    'docs/audit/run.jsonl', 'examples/.npmrc', 'docs/../private.md', 'README.md']) {
    assert.throws(() => checkPublicFiles([...files, extra]));
  }
  assert.throws(() => checkPublicFiles(files.slice(1)));
});

test('only pinned action commits and reviewed locked archives qualify', () => {
  checkActions('  - uses: actions/checkout@' + 'a'.repeat(40) + ' # pinned');
  assert.throws(() => checkActions('  - uses: actions/checkout@v4'));
  const lock = require('../package-lock.json');
  checkLock(lock, '.');
  checkLock(require('./integration/prisma/package-lock.json'), 'test/integration/prisma');
  checkLock(require('./integration/http/package-lock.json'), 'test/integration/http');
  checkLock(require('./compatibility/package-lock.json'), 'test/compatibility');
  const entry = lock.packages['node_modules/marked'];
  for (const change of [{ link: true }, { integrity: 'missing' }, { hasInstallScript: true },
    { resolved: 'https://example.invalid/archive.tgz' }]) {
    assert.throws(() => checkLock({ lockfileVersion: 3, packages: { fixture: { ...entry, ...change } } }, '.'));
  }
});
