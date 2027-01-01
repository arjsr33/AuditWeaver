'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {tmpdir} = require('node:os');
const {packPackage} = require('../scripts/pack');

test('packing an executable checkout and a Git checkout produces identical bytes without changing source modes',
  {timeout: 120000}, () => {
    const base = fs.mkdtempSync(path.join(tmpdir(), 'auditweaver-permissions-'));
    try {
      const root = path.join(base, 'source');
      const cli = 'bin/auditweaver.js';
      const names = [cli, 'package.json', 'LICENSE', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'CONTRIBUTING.md',
        'src/index.js', 'src/index.mjs', 'types/index.d.ts', 'types/index.d.mts', 'docs/SCALABILITY.md'];
      for (const name of names) {
        const file = path.join(root, name);
        fs.mkdirSync(path.dirname(file), {recursive: true});
        fs.copyFileSync(path.join(__dirname, '..', name), file);
      }
      const build = (label, all) => {
        const dir = path.join(base, label);
        fs.mkdirSync(dir);
        const inputs = names.map(name => all || name === cli ? 0o755 : 0o644);
        names.forEach((name, index) => fs.chmodSync(path.join(root, name), inputs[index]));
        const packed = packPackage(dir, root);
        assert.equal(packed.files.length, names.length);
        for (const file of packed.files) assert.equal(file.mode, file.path === cli ? 0o755 : 0o644);
        assert.deepEqual(names.map(name => fs.statSync(path.join(root, name)).mode & 0o777), inputs);
        return fs.readFileSync(path.join(dir, packed.filename));
      };
      assert.deepEqual(build('git', false), build('mounted', true));
    } finally {
      fs.rmSync(base, {recursive:true, force:true});
    }
  });
