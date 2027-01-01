'use strict';

// The npm tar mode depends on the host filesystem. Build from an isolated
// copy of npm's reviewed file list, never chmod the checkout or a hard link.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { tmpdir } = require('node:os');
const { checkManifest, checkPublicFiles } = require('./check-supply-chain');

const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const cli = 'bin/auditweaver.js';
const mode = name => name === cli ? 0o755 : 0o644;

function pack(cwd, dry) {
  const args = ['pack', '--json', '--ignore-scripts', '--workspaces=false'];
  if (dry) args.push('--dry-run');
  const results = JSON.parse(execFileSync(npm, args, {cwd, encoding:'utf8', timeout:120000}));
  assert.equal(results.length, 1);
  return results[0];
}

function packPackage(destination, source = path.resolve(__dirname, '..')) {
  const root = fs.realpathSync(source);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  checkManifest(manifest);
  assert.equal(manifest.name, 'auditweaver');
  assert.deepEqual(manifest.bin, {auditweaver: './' + cli});
  const input = pack(root, true);
  checkPublicFiles(input.files.map(f => f.path));
  const expected = input.files.map(({path: name, size}) => ({path: name, size, mode: mode(name)}));
  const stage = fs.mkdtempSync(path.join(tmpdir(), 'auditweaver-source-'));
  try {
    for (const entry of expected) {
      const from = path.join(root, entry.path);
      assert.equal(fs.realpathSync(from), from, 'Package sources must not traverse links');
      assert(fs.lstatSync(from).isFile(), 'Expected regular package file');
      const to = path.join(stage, entry.path);
      fs.mkdirSync(path.dirname(to), {recursive: true});
      fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL);
      fs.chmodSync(to, entry.mode);
    }
    const dry = pack(stage, true);
    assert.deepEqual(dry.files, expected, 'Unexpected package content or mode. Use a POSIX temporary directory.');
    const packed = pack(stage, false);
    assert.deepEqual(packed.files, expected, 'Packed file permissions or contents differ from the dry run');
    assert.equal(packed.integrity, dry.integrity);
    assert.equal(packed.filename, 'auditweaver-' + manifest.version + '.tgz');
    assert.equal(path.basename(packed.filename), packed.filename);
    const archive = path.join(stage, packed.filename);
    const digest = createHash('sha512').update(fs.readFileSync(archive)).digest('base64');
    assert.equal('sha512-' + digest, packed.integrity);
    fs.copyFileSync(archive, path.join(destination, packed.filename), fs.constants.COPYFILE_EXCL);
    return packed;
  } finally {
    fs.rmSync(stage, {recursive: true, force: true});
  }
}

if (require.main === module) {
  assert.equal(process.argv.length, 3, 'Usage: node scripts/pack.js <existing-output-directory>');
  console.log(packPackage(path.resolve(process.argv[2])).filename);
}
module.exports = { packPackage };
