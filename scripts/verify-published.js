'use strict';

// Read-only check. Do not execute the registry package or its lifecycle scripts.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { versionFor } = require('./verify-release');
const registry = 'https://registry.npmjs.org';
const repository = 'https://github.com/arjsr33/AuditWeaver';
const hash = (name, bytes, encoding = 'hex') => createHash(name).update(bytes).digest(encoding);

function checkProvenance(statement, { version, bytes, ref, commit, invocation }) {
  assert(ref === 'refs/tags/v' + version || ref === 'refs/heads/main');
  assert.match(commit, /^[a-f0-9]{40}$/u);
  assert.match(invocation, /^https:\/\/github\.com\/arjsr33\/AuditWeaver\/actions\/runs\/\d+\/attempts\/\d+$/u);
  assert.deepEqual(statement.subject, [{ name: 'pkg:npm/auditweaver@' + version, digest: { sha512: hash('sha512', bytes) } }]);
  const { buildDefinition, runDetails } = statement.predicate;
  assert.deepEqual(buildDefinition.externalParameters.workflow, { repository, ref, path: '.github/workflows/publish.yml' });
  assert.equal(buildDefinition.resolvedDependencies[0].digest.gitCommit, commit);
  assert.equal(runDetails.metadata.invocationId, invocation);
}

async function get(url) {
  const result = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  assert(result.ok, 'Registry URL unavailable: ' + result.status);
  return result;
}

async function main() {
  const { VERSION, DIGEST, GITHUB_REF: ref, GITHUB_SHA: commit, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT } = process.env;
  const version = versionFor('v' + VERSION);
  const invocation = repository + '/actions/runs/' + GITHUB_RUN_ID + '/attempts/' + GITHUB_RUN_ATTEMPT;
  const pkg = await (await get(registry + '/auditweaver')).json();
  assert.equal(pkg['dist-tags'].latest, version);
  const { dist } = pkg.versions[version];
  assert.equal(dist.tarball, registry + '/auditweaver/-/auditweaver-' + version + '.tgz');
  const bytes = Buffer.from(await (await get(dist.tarball)).arrayBuffer());
  assert.equal(hash('sha256', bytes), DIGEST);
  assert.equal('sha512-' + hash('sha512', bytes, 'base64'), dist.integrity);
  const url = registry + '/-/npm/v1/attestations/auditweaver@' + version;
  assert.equal(dist.attestations.url, url);
  const { attestations } = await (await get(url)).json();
  const provenance = attestations.filter(item => item.predicateType === 'https://slsa.dev/provenance/v1');
  assert.equal(provenance.length, 1);
  const statement = JSON.parse(Buffer.from(provenance[0].bundle.dsseEnvelope.payload, 'base64'));
  checkProvenance(statement, { version, bytes, ref, commit, invocation });

  const cwd = mkdtempSync(join(tmpdir(), 'auditweaver-public-'));
  try {
    writeFileSync(join(cwd, 'package.json'), '{"name":"auditweaver-registry-check","private":true}\n');
    const npm = args => execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm',
      [...args, '--registry=' + registry, '--cache=' + join(cwd, 'cache')], { cwd, encoding: 'utf8', timeout: 120000 });
    npm(['install', '--save-exact', '--ignore-scripts', '--no-audit', '--no-fund', 'auditweaver@' + version]);
    const installed = require(join(cwd, 'package-lock.json')).packages;
    assert.deepEqual(Object.keys(installed).sort(), ['', 'node_modules/auditweaver']);
    assert.equal(installed['node_modules/auditweaver'].integrity, dist.integrity);
    const verified = npm(['audit', 'signatures']);
    assert.match(verified, /1 package has a verified registry signature/u);
    assert.match(verified, /1 package has a verified attestation/u);
    console.log(verified.trim());
    console.log(JSON.stringify({ version, sha256: DIGEST, ref, commit, invocation }));
  } finally { rmSync(cwd, { recursive: true, force: true }); }
}

if (require.main === module) main().catch(error => {
  console.error('Public package verification incomplete (' + error.name + '). Check the registry before retrying. Do not republish.');
  process.exitCode = 1;
});
module.exports = { checkProvenance };
