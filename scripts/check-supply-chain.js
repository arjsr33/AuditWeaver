'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');

const root = resolve(__dirname, '..');
const registry = 'https://registry.npmjs.org/';
const trees = ['.', 'test/integration/prisma', 'test/integration/http', 'test/compatibility'];

function checkManifest(pkg) {
  for (const group of ['dependencies', 'optionalDependencies', 'bundleDependencies', 'bundledDependencies']) {
    assert(!pkg[group] || Object.keys(pkg[group]).length === 0, 'Unexpected runtime or bundled dependency');
  }
  for (const name of Object.keys(pkg.peerDependencies ?? {})) {
    assert.equal(pkg.peerDependenciesMeta?.[name]?.optional, true, 'Mandatory peer dependency');
  }
  for (const name of ['preinstall', 'install', 'postinstall', 'preprepare', 'prepare', 'postprepare', 'prepack', 'postpack', 'prepublish', 'prepublishOnly', 'publish', 'postpublish']) {
    assert(!Object.hasOwn(pkg.scripts ?? {}, name), 'Unexpected package lifecycle script: ' + name);
  }
}

function checkPublicFiles(paths) {
  const required = ['package.json', 'LICENSE', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'CONTRIBUTING.md',
    'bin/auditweaver.js', 'src/index.js', 'src/index.mjs', 'types/index.d.ts', 'types/index.d.mts'];
  const reviewed = new Set([...required, 'examples/worker/compose.yaml', 'examples/worker/definitions.json',
    'examples/worker/Dockerfile', 'examples/worker/Dockerfile.dockerignore',
    'src/controls/catalog-v1.json', 'src/instrumentation/coverage.json']);
  for (const name of ['core','postgres','mysql','mariadb','mssql','mongodb','express','fastify','nest','prisma','testing','http']) {
    reviewed.add('types/' + name + '.d.ts');
    reviewed.add('types/' + name + '.d.mts');
  }
  const files = new Set(paths);
  assert.equal(files.size, paths.length, 'Duplicate package file');
  for (const name of required) assert(files.has(name), 'Missing package file: ' + name);
  for (const name of files) {
    assert(reviewed.has(name) || /^docs\/[\w-]+\.md$/u.test(name) ||
      /^(?:examples|src)\/(?:[\w-]+\/)*[\w-]+\.[cm]?js$/u.test(name),
    'Unexpected public package file. Review before allowing: ' + name);
  }
}

function checkLock(lock, tree) {
  assert.equal(lock.lockfileVersion, 3);
  const entries = Object.entries(lock.packages).filter(([path]) => path !== '');
  assert(entries.length, 'Empty dependency lock');
  for (const [path, entry] of entries) {
    assert(!entry.link && entry.resolved?.startsWith(registry) && entry.resolved.endsWith('.tgz'),
      'Expected an exact public npm archive for ' + path);
    assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/u, 'Missing SHA-512 lock for ' + path);
    if (entry.hasInstallScript) {
      assert(tree === 'test/integration/prisma' &&
        ['node_modules/@prisma/client', 'node_modules/@prisma/engines', 'node_modules/prisma'].includes(path),
      'Review the new dependency install hook for ' + path);
    }
  }
  return entries.length;
}

function checkActions(source) {
  for (const line of source.split('\n')) {
    if (!/^\s*(?:-\s*)?uses\s*:/u.test(line)) continue;
    assert(/^\s*(?:-\s*)?uses:\s+[\w./-]+@[a-f0-9]{40}\s*(?:#.*)?$/u.test(line),
      'Pin external GitHub Actions to full commit hashes');
  }
}

function main() {
  checkManifest(require('../package.json'));
  const workflows = join(root, '.github/workflows');
  for (const name of readdirSync(workflows).filter(file => /\.ya?ml$/u.test(file))) {
    checkActions(readFileSync(join(workflows, name), 'utf8'));
  }
  for (const tree of trees) {
    const dir = join(root, tree);
    const count = checkLock(JSON.parse(readFileSync(join(dir, 'package-lock.json'), 'utf8')), tree);
    console.log(tree + ': ' + count + ' pinned dependency archives');
    const cwd = mkdtempSync(join(tmpdir(), 'auditweaver-dependencies-'));
    try {
      for (const file of ['package.json', 'package-lock.json']) copyFileSync(join(dir, file), join(cwd, file));
      const npm = args => execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm',
        [...args, '--registry=' + registry], { cwd, stdio: 'inherit', timeout: 300000 });
      npm(['ci', '--ignore-scripts', '--no-fund', '--no-audit', '--prefer-offline']);
      npm(['audit', '--audit-level=high']);
      npm(['audit', 'signatures']);
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  }
}

if (require.main === module) main();
module.exports = { checkActions, checkLock, checkManifest, checkPublicFiles };
