'use strict';

const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const root = path.resolve(__dirname, '..');
const destination = path.resolve(root, process.argv[2] || 'artifacts/release');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const run = (command, args) => execFileSync(command, args, { cwd: root, encoding: 'utf8' }).trim();
const sha = (algorithm, value, encoding = 'hex') => createHash(algorithm).update(value).digest(encoding);

function prepare() {
  require('./release-docs').checkDocs();
  require('./check-supply-chain').checkManifest(require('../package.json'));
  if (existsSync(destination)) throw new Error('Output directory exists. Select a new directory to preserve earlier evidence.');
  mkdirSync(path.dirname(destination), { recursive: true });
  const work = mkdtempSync(path.join(path.dirname(destination), '.auditweaver-pack-'));
  try {
    const [dry] = JSON.parse(run(npm, ['pack', '--dry-run', '--json', '--ignore-scripts']));
    const [packed] = JSON.parse(run(npm, ['pack', '--json', '--ignore-scripts', '--pack-destination', work]));
    assert.deepEqual(packed.files, dry.files, 'The dry run and packed file lists differ');
    assert.equal(packed.integrity, dry.integrity);
    const archive = path.join(work, packed.filename);
    const bytes = readFileSync(archive);
    assert.equal('sha512-' + sha('sha512', bytes, 'base64'), packed.integrity);
    console.log(run(process.execPath, ['scripts/package-smoke.js', archive]));
    const result = { package: packed.id, filename: packed.filename, sha256: sha('sha256', bytes),
      integrity: packed.integrity, bytes: bytes.length, files: packed.entryCount,
      node: process.version, npm: run(npm, ['--version']), packedConsumer: 'passed' };
    // GitHub supplies these values on hosted runs. A PR run identifies its tested merge commit.
    if (process.env.GITHUB_ACTIONS === 'true') {
      result.github = { repository: process.env.GITHUB_REPOSITORY, sha: process.env.GITHUB_SHA,
        runId: process.env.GITHUB_RUN_ID, attempt: process.env.GITHUB_RUN_ATTEMPT,
        runUrl: process.env.GITHUB_SERVER_URL + '/' + process.env.GITHUB_REPOSITORY + '/actions/runs/' + process.env.GITHUB_RUN_ID };
    }
    writeFileSync(path.join(work, 'evidence.json'), JSON.stringify(result, null, 2) + '\n');
    writeFileSync(path.join(work, 'SHA256SUMS'), result.sha256 + '  ' + packed.filename + '\n');
    writeFileSync(path.join(work, 'pack.json'), JSON.stringify(packed, null, 2) + '\n');
    renameSync(work, destination);
    console.log(result.package, result.sha256, destination);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

try { prepare(); } catch (error) { console.error(error.message); process.exitCode = 1; }
