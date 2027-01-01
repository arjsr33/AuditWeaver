# Release checks for every version

Use this checklist for **every release**, including documentation and maintenance patches. Keep a dated record with the reviewer, version, commit, commands, runtimes, results, unresolved items, artifact hashes and links to the CI and publishing runs. Keep credentials, customer data and private logs out of that record.

## Prepare the release commit

- [ ] Confirm the full checkout and setup-node commit pins against upstream tags, runner compatibility, support for all workflow inputs and Node matrices, and exact-SHA release dependencies. Verify the installed role checks on the same tarball as the database consumer. Record any initial supply-chain failures alongside reruns. Unresolved failures block publication.

- [ ] Verify [storage shape, registry and retention behavior](DELIVERY_CHECKS.md) on all five engines. Confirm default health shapes and historical definition hashes, check both logger failure paths, and exercise the bounded scan on a disposable backlog before approving a release.

- [ ] Confirm the target and upgrade path against [versioning](VERSIONING.md). Review public exports, declarations, defaults, grants, schema and historical evidence. Record any breaking changes and rollback limits. Check package owners, repository, license, private reporting channel and trusted publisher settings.
- [ ] Update the package and lockfile together. In [CHANGELOG.md](../CHANGELOG.md) add a top release heading `## X.Y.Z - YYYY-MM-DD` with the intended UTC release date. Include single-line `**Highlights.**` and `**Upgrade.**` paragraphs, followed by detailed changes. Preserve historical entries.
- [ ] Run `npm run docs:sync` from the source checkout. Review its diff. It updates the upgrade guide row, exact install examples and doctor version. Update affected API, CLI, integration, configuration, security and migration instructions manually. Check the published examples against the actual supported behavior. Confirm the date before tagging.
- [ ] Run the commands below. Resolve failures, missing checks and stale documentation before approval. Repeat after any change to the release commit. Review findings at every severity, including deprecations, dependency ownership changes, new hooks, peer dependencies and workflow permissions. Record decisions and follow-up dates for accepted findings.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run docs:check
npm run check:supply-chain
npm run check
node test/compatibility/inventory.js
npm run test:compat
npm pack --dry-run --ignore-scripts
```

- [ ] Use `node scripts/prepare-release.js <new-output-directory>` to create the reviewed artifact. For standalone comparisons run `node scripts/pack.js <existing-empty-directory>`. Both use a private POSIX staging directory. Point `TMPDIR` at a filesystem that preserves Unix modes. Verify a second build from the same commit, including the SHA-256 and file list. Only `bin/auditweaver.js` may be 0755. Other members must be 0644. The scripts never change checkout permissions. Raw `npm pack` inherits source modes and remains an inventory check only on mounts that report all files executable.
- [ ] Check MongoDB queue repair with default and configured command and commit limits. Reconcile uncertain outcomes and verify no cursor advance on failure.

The documentation tests compare the release notes, install and doctor examples, upgrade guide dates and relative file links with the npm file list. The packed smoke test installs offline and runs the README quick start, CLI, CommonJS, ESM and strict TypeScript consumers.

The supply-chain job checks the root, Prisma and published-consumer lockfiles for public registry archives, SHA-512 integrity and reviewed install hooks. It checks core dependencies, packaging hooks and GitHub Action commit pins. Each isolated install disables scripts and runs [npm audit and signature verification](https://docs.npmjs.com/cli/v11/commands/npm-audit/). High and critical advisories block automatically. Review lower severities and any missing signature or attestation coverage. A successful check alone cannot establish that a dependency is safe.

## Qualify the exact release

- [ ] Require all CI jobs on the exact push to main. Include supported Node versions, five database engines, permissions, Prisma, recovery, failover and compatibility with every stable baseline. Investigate unexpected skips. Inspect the packed file list, examples, license, dependency tree and absence of private material. Check the installed application and the upgrade and restore results for the exact CI archive.
- [ ] For transactional storage changes, check verified MySQL TLS, both MariaDB series, both SQL Server images and a writable MongoDB replica set. Record role checks, interrupted delivery, logical restore comparisons and per-engine capacity measurements. Check PostgreSQL admission under quiet and controlled contention with the original limits. Compare the protected purge plan at 100,000 rows. Require the [physical restore and promotion matrix](TRANSACTIONAL_DATABASES.md#physical-recovery-and-promotion). Record image identities, workload, synchronization point, coverage limits and any skipped checks.
- [ ] Exercise new features and existing contracts against every prior stable baseline. Include pseudonym lookup with historical keys and migration previews on applicable restores. For patches, verify that supported installations in the same minor line retain their schemas, grants, keys and configuration. Record the reviewed version, UTC date, archive SHA-256 and SHA-512 integrity alongside the test results.
- [ ] Obtain explicit owner approval. Confirm release notes describe the same changes as the reviewed archive. A published stable GitHub release starts automatic npm publication. Never upload a local candidate. If the target changes, repeat the checks on the new commit.

Before accepting release evidence, check the physical recovery matrix for every configured engine. Repeat crossed-page repair until convergence and verify signed delivery after stale hints, lock contention and supervisor restart. Confirm replay of a live stream head cannot rerun business work after compaction. Check inherited grants, database isolation, scoped witness behavior and the three protected-purge distributions. Record the actual plan and timings alongside the eligible data mix.

## At publication

1. The verification job checks release identity, successful main CI, artifact ID and digest, tarball receipt, manifest and registry state. It checks out the resolved commit, repeats the supply-chain, documentation and stable-version inventory checks, and compares a fresh pack against the CI archive through the installed-package tests. A dry run must pass. A manual rehearsal on main with Publish unchecked may omit only the tagged version’s own absent fixture after the registry confirms identical archive integrity. Every other stable pin remains mandatory. Ordinary CI and publication keep the full check.
2. Only the publishing job receives the OIDC permission for [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/). It rechecks the SHA-256 digest and submits those same bytes with scripts disabled and provenance enabled.
3. Require the read-only confirmation job. It checks the public `latest` tag, downloaded SHA-256 and SHA-512, a clean install with scripts disabled, npm registry signature and [provenance](https://docs.npmjs.com/generating-provenance-statements/). Match the package, repository, workflow, ref, commit and run attempt. For a manual dispatch, distinguish the publishing workflow commit on main from the build commit in the CI receipt.

## Close the release

- [ ] Check the npm and GitHub pages, links, install command, doctor version and quick start against the released package. Save the public verification result and final release receipt. Refresh the project plan and validation record. Mark unexecuted steps pending.
- [ ] Add the confirmed release as a pinned compatibility fixture with the verified registry integrity. Retain previous fixtures. Rerun the inventory and compatibility tests. This is a source-only CI update.
- [ ] If publication or confirmation fails, inspect the original run, public version, tags, hashes and attestations before acting. Pause further releases on discrepancies and follow [security reporting](../SECURITY.md). An existing identical version is skipped. Never blindly retry publication, move a tag or overwrite historical evidence.

## Scalability regression checks

- [ ] Verify unchanged default budgets and hashes, expanded count and byte ceilings, overflow errors, historical selectors and all previously released fixtures.
- [ ] Test strict startup recovery, deadlines, grouped signing and progress callback failure on supported live engines. Confirm empty and incomplete checks never grant readiness.
- [ ] Run the [scaling benchmarks](SCALABILITY.md#reproduce-measurements), record machine conditions and compare against an equivalent workload. Investigate slower results before claiming a gain.

- [ ] Run `node test/integration/http/verify.js /path/to/archive.tgz` on Node 22, 24 and 26. Confirm Next.js build/start, Hono requests and both application diagnostic sinks. Run the installed approval rollback demo against disposable PostgreSQL.
- [ ] Confirm strict publint on the archive, all twelve entry points, the package metadata export and isolated NodeNext consumers in `scripts/package-smoke.js`.
