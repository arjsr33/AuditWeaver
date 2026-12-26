# Publishing AuditWeaver from a stable GitHub release

The release workflow uses [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/). Only the publishing job requests a short-lived OIDC credential. No npm token belongs in repository secrets.

## One-time connection

1. Land `.github/workflows/publish.yml` and its verification script on `main`. Protect the workflow files, release tags and who can publish GitHub releases. A person who can change the trusted workflow can change what it publishes.
2. Run **Actions → Publish AuditWeaver to npm → Run workflow** on `main` with an existing stable tag. Leave **Publish** unchecked. Verify that the dry run selected the correct release commit, CI run and digest.
3. In [package settings](https://www.npmjs.com/package/auditweaver/access), add a **GitHub Actions** trusted publisher with owner `arjsr33`, repository `AuditWeaver` and workflow filename `publish.yml`. Leave the environment blank. Allow direct `npm publish`. Leave separate dist-tag management disabled. Stage-only access requires a human review for each publication.
4. Complete the first successful publish within npm's two-day setup window. For a release that already exists, run the same workflow on `main` with the exact tag and **Publish** checked. Existing releases do not generate a new publication event when the workflow is installed.

## Subsequent releases

Use the [mandatory release checklist](../docs/RELEASE_CHECKS.md) for **every release**. Run `npm run docs:sync`, review the diff, then run `npm run docs:check` and `npm run check:supply-chain`. Repeat the qualification if the date, docs, lockfiles or candidate change. The tag job repeats these checks in read-only mode and verifies the exact packed consumer before any publishing permission is used.

Select the version using the [compatibility policy](../docs/VERSIONING.md). Review deprecated contracts, supported Node versions, type changes, grants and storage formats. Update the package version, lockfile, README release table, changelog and install examples together. Move the relevant Unreleased notes under a dated heading. Describe breaking changes, affected users, migration order and rollback limits. Run `npm run check` and `npm run test:compat`. The CI package matrix checks installed consumers. The release evidence job checks the published version inventory and exercises upgrades and restores against the exact packed candidate before artifact upload.

With owner approval, follow these publication steps. Push to `main` and wait for **AuditWeaver CI** to pass. Create a stable GitHub release using the matching version tag at that exact commit. Publishing the release triggers the workflow. A push, a tag alone, a draft or a prerelease does not.

The workflow requires an unexpired CI artifact for the tag's successful push to `main`. It checks the run, ZIP, package manifest and tarball, then publishes those same bytes to the public npm registry with provenance. A manually started run records the workflow's branch commit as its publishing context. The CI receipt identifies the archive's original build commit.

If publication fails or registry propagation is delayed, check the npm version, `dist.integrity` and `dist-tags.latest` before retrying. The workflow skips an identical existing version, refuses conflicting bytes and rejects a new version below `latest`. It does not repair dist-tags. Verify a clean install of the registry version and record the result. Never move a release tag or replace an existing published version.

## After publication

Require the read-only confirmation job and save the registry integrity, signature and provenance results with the original run. Check the live README and doctor output. Add the new stable version as a locked baseline in the next change. Run these commands from the verified release checkout after confirming the live version.

```sh
version=$(node -p "require('./package.json').version")
alias_name="aw-$(printf '%s' "$version" | tr . -)"
npm install --prefix test/compatibility --package-lock-only --ignore-scripts --no-audit --no-fund --save-exact "$alias_name@npm:auditweaver@$version"
npm view "auditweaver@$version" dist.integrity
npm run test:compat
```

Compare the lock entry to the verified release receipt and registry integrity. Keep earlier aliases, review the PostgreSQL schema path for the new baseline and extend consumer scenarios for new public calls. The CI inventory check requires every numbered stable release. During a manual dry run on main for an already published tag, the current checker reads the tagged fixtures. Only an absent pin for that same version is permitted after the registry integrity matches. An unchecked Publish input alone cannot relax the check. It never executes an unpinned registry version. For an intentional incompatible release, review and document any version-specific test changes alongside the migration.
