'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { versionFor, shouldPublish, verifyBuild, verifyArchive } = require('../scripts/verify-release');

const repo = 'arjsr33/AuditWeaver';
const sha = 'a'.repeat(40);
const run = { id: 42, run_attempt: 2, head_sha: sha, head_branch: 'main', head_repository: { full_name: repo },
  path: '.github/workflows/ci.yml', event: 'push', status: 'completed', conclusion: 'success' };

test('release tags require an exact stable version', () => {
  assert.equal(versionFor('v0.0.3'), '0.0.3');
  for (const tag of ['0.0.3', 'v0.0.3-rc.1', 'v1.2.3+build', 'v01.2.3', 'v1.2.3\n', 'v../main', 'latest', null]) {
    assert.throws(() => versionFor(tag));
  }
});

test('only completed successful main push qualification for the release commit counts', () => {
  verifyBuild(run, sha);
  for (const changes of [{ head_repository: { full_name: 'fork/AuditWeaver' } }, { head_branch: 'dev' },
    { head_sha: 'b'.repeat(40) }, { event: 'pull_request' }, { path: '.github/workflows/other.yml' },
    { status: 'queued' }, { conclusion: 'skipped' }, { conclusion: 'failure' }]) {
    assert.throws(() => verifyBuild({ ...run, ...changes }, sha));
  }
});

test('the evidence must identify the exact tested tarball and the matching CI attempt', () => {
  const bytes = Buffer.from('sample archive');
  const version = '0.0.3';
  const manifest = { name: 'auditweaver', version, repository: { url: 'git+https://github.com/' + repo + '.git' } };
  const receipt = { github: { repository: repo, sha, runId: '42', attempt: '2' }, packedConsumer: 'passed',
    package: 'auditweaver@0.0.3', filename: 'auditweaver-0.0.3.tgz', bytes: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    integrity: 'sha512-' + createHash('sha512').update(bytes).digest('base64') };
  verifyArchive(run, version, receipt, manifest, bytes);
  for (const changes of [{ github: { ...receipt.github, attempt: '1' } }, { github: { ...receipt.github, sha: '' } },
    { packedConsumer: 'failed' }, { filename: 'other.tgz' }, { sha256: '' }, { integrity: '' }]) {
    assert.throws(() => verifyArchive(run, version, { ...receipt, ...changes }, manifest, bytes));
  }
  for (const changes of [{ name: 'other' }, { version: '0.0.4' }, { private: true }, { publishConfig: {} }]) {
    assert.throws(() => verifyArchive(run, version, receipt, { ...manifest, ...changes }, bytes));
  }
  assert.throws(() => verifyArchive(run, version, receipt, manifest, Buffer.from('sample archiVe')));
});

test('publication is monotonic and an identical retry is a no-op', () => {
  const registry = { name: 'auditweaver', 'dist-tags': { latest: '1.2.9' }, versions: {} };
  assert.equal(shouldPublish(registry, '1.2.10', 'expected'), true);
  assert.equal(shouldPublish(registry, '2.0.0', 'expected'), true);
  assert.throws(() => shouldPublish(registry, '1.2.9', 'expected'));
  assert.throws(() => shouldPublish(registry, '0.9.10', 'expected'));
  registry.versions['1.2.9'] = { dist: { integrity: 'expected' } };
  assert.equal(shouldPublish(registry, '1.2.9', 'expected'), false);
  assert.throws(() => shouldPublish(registry, '1.2.9', 'different'));
});

test('registry confirmation binds the package bytes to this workflow, ref, commit and run attempt', () => {
  const { checkProvenance } = require('../scripts/verify-published');
  const bytes = Buffer.from('synthetic');
  const repository = 'https://github.com/' + repo;
  const context = { version: '1.2.3', bytes, ref: 'refs/tags/v1.2.3', commit: sha,
    invocation: repository + '/actions/runs/42/attempts/1' };
  const statement = {
    subject: [{ name: 'pkg:npm/auditweaver@1.2.3', digest: { sha512: createHash('sha512').update(bytes).digest('hex') } }],
    predicate: { buildDefinition: {
      externalParameters: { workflow: { repository, ref: context.ref, path: '.github/workflows/publish.yml' } },
      resolvedDependencies: [{ digest: { gitCommit: sha } }]
    }, runDetails: { metadata: { invocationId: context.invocation } } }
  };
  checkProvenance(statement, context);
  for (const change of [{ version: '1.2.4' }, { bytes: Buffer.from('other') }, { ref: 'refs/heads/main' },
    { commit: 'b'.repeat(40) }, { invocation: repository + '/actions/runs/42/attempts/2' }]) {
    assert.throws(() => checkProvenance(statement, { ...context, ...change }));
  }
});
