'use strict';

// This job only reads GitHub and npm. The separate OIDC job receives a digest
// and an immutable artifact ID, never a shell command or an arbitrary URL.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { appendFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const repository = 'arjsr33/AuditWeaver';
const stable = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/u;
const hash = (algorithm, bytes, encoding = 'hex') => createHash(algorithm).update(bytes).digest(encoding);
const gh = path => execFileSync('gh', ['api', 'repos/' + repository + path], { timeout: 30000, maxBuffer: 32 * 1024 * 1024 });
const api = path => JSON.parse(gh(path));

function versionFor(tag) {
  assert(typeof tag === 'string' && tag.startsWith('v') && tag.length <= 64 && stable.test(tag.slice(1)),
    'Expected a stable vMAJOR.MINOR.PATCH release');
  return tag.slice(1);
}

function shouldPublish(registry, version, integrity) {
  assert.equal(registry.name, 'auditweaver');
  const latest = registry['dist-tags'].latest;
  assert(stable.test(latest) && stable.test(version), 'Expected stable npm versions');
  if (Object.hasOwn(registry.versions, version)) {
    assert.equal(registry.versions[version].dist.integrity, integrity, 'Published version has different bytes');
    console.log('Identical version already published. Leaving dist-tags unchanged.');
    return false;
  }
  const previous = latest.split('.').map(BigInt);
  const difference = version.split('.').map((n, i) => BigInt(n) - previous[i]).find(n => n !== 0n);
  assert(difference > 0n, 'Refusing to move latest backwards or replace an unresolved version');
  return true;
}

function verifyBuild(run, sha) {
  assert.equal(run.head_repository.full_name, repository);
  assert.equal(run.head_branch, 'main');
  assert.equal(run.head_sha, sha);
  assert.equal(run.event, 'push');
  assert.equal(run.path, '.github/workflows/ci.yml');
  assert.equal(run.status, 'completed');
  assert.equal(run.conclusion, 'success', 'Release commit did not pass CI');
  assert(Number.isSafeInteger(run.id) && Number.isSafeInteger(run.run_attempt));
}

function verifyArchive(run, version, evidence, manifest, bytes) {
  assert.equal(evidence.github.repository, repository);
  assert.equal(evidence.github.sha, run.head_sha);
  assert.equal(evidence.github.runId, String(run.id));
  assert.equal(evidence.github.attempt, String(run.run_attempt));
  assert.equal(evidence.packedConsumer, 'passed');
  assert.equal(evidence.package, 'auditweaver@' + version);
  assert.equal(evidence.filename, 'auditweaver-' + version + '.tgz');
  assert.equal(evidence.bytes, bytes.length);
  assert.equal(evidence.sha256, hash('sha256', bytes));
  assert.equal(evidence.integrity, 'sha512-' + hash('sha512', bytes, 'base64'));
  assert.equal(manifest.name, 'auditweaver');
  assert.equal(manifest.version, version);
  assert.equal(manifest.repository.url, 'git+https://github.com/' + repository + '.git');
  require('./check-supply-chain').checkManifest(manifest);
  assert(!manifest.private && !manifest.publishConfig, 'Unexpected publish configuration');
}

async function main() {
  const { RELEASE_TAG: tag, RELEASE_SHA: eventSha, RUNNER_TEMP: directory, GITHUB_OUTPUT: output } = process.env;
  const version = versionFor(tag);
  const release = api('/releases/tags/' + tag);
  assert(release.tag_name === tag && release.published_at && !release.draft && !release.prerelease,
    'A published stable GitHub release is required');
  const sha = api('/commits/refs/tags/' + tag).sha;
  assert(/^[a-f0-9]{40}$/u.test(sha));
  if (eventSha) assert.equal(sha, eventSha, 'Release tag moved after publication');
  const query = '/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha=' + sha;
  let run;
  for (let attempt = 0; attempt < 60; attempt++) {
    [run] = api(query).workflow_runs;
    if (run?.status === 'completed') break;
    if (!run && attempt >= 2) throw new Error('No main push CI run for this tag');
    await delay(20000);
  }
  verifyBuild(run, sha);
  const name = 'auditweaver-' + sha + '-' + run.run_attempt;
  const matches = api('/actions/runs/' + run.id + '/artifacts').artifacts.filter(a => a.name === name && !a.expired);
  assert.equal(matches.length, 1, 'Expected one unexpired CI artifact for the successful attempt');
  const [artifact] = matches;
  assert(Number.isSafeInteger(artifact.id));
  assert.equal(artifact.workflow_run.id, run.id);
  assert.equal(artifact.workflow_run.head_sha, sha);
  const zip = gh('/actions/artifacts/' + artifact.id + '/zip');
  assert.equal('sha256:' + hash('sha256', zip), artifact.digest, 'Artifact digest mismatch');
  const archive = join(directory, 'auditweaver.zip');
  writeFileSync(archive, zip, { flag: 'wx' });
  const read = member => execFileSync('unzip', ['-p', archive, member], { maxBuffer: 16 * 1024 * 1024 });
  const evidence = JSON.parse(read('evidence.json'));
  const bytes = read('auditweaver-' + version + '.tgz');
  const manifest = JSON.parse(execFileSync('tar', ['-xzOf', '-', 'package/package.json'], { input: bytes }));
  verifyArchive(run, version, evidence, manifest, bytes);
  const response = await fetch('https://registry.npmjs.org/auditweaver', { signal: AbortSignal.timeout(20000) });
  assert(response.ok, 'Could not verify npm registry state');
  const publish = shouldPublish(await response.json(), version, evidence.integrity);
  writeFileSync(join(directory, 'auditweaver.tgz'), bytes, { flag: 'wx' });
  appendFileSync(output, 'commit=' + sha + '\nversion=' + version + '\nartifact=' + artifact.id + '\ndigest=' + evidence.sha256 +
    '\npublish=' + publish + '\n');
  console.log('Verified', evidence.package, 'from main commit', sha, 'CI run', run.id, 'SHA-256', evidence.sha256);
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { versionFor, shouldPublish, verifyBuild, verifyArchive };
