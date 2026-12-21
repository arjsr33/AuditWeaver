# Publishing AuditWeaver from a stable GitHub release

The release workflow uses [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/). Only the publishing job requests a short-lived OIDC credential. No npm token belongs in repository secrets.

## One-time connection

1. Land `.github/workflows/publish.yml` and its verification script on `main`. Protect the workflow files, release tags and who can publish GitHub releases. A person who can change the trusted workflow can change what it publishes.
2. Run **Actions → Publish AuditWeaver to npm → Run workflow** on `main` with an existing stable tag. Leave **Publish** unchecked. Verify that the dry run selected the correct release commit, CI run and digest.
3. In [package settings](https://www.npmjs.com/package/auditweaver/access), add a **GitHub Actions** trusted publisher with owner `arjsr33`, repository `AuditWeaver` and workflow filename `publish.yml`. Leave the environment blank. Allow direct `npm publish`. Leave separate dist-tag management disabled. Stage-only access requires a human review for each publication.
4. Complete the first successful publish within npm's two-day setup window. For a release that already exists, run the same workflow on `main` with the exact tag and **Publish** checked. Existing releases do not generate a new publication event when the workflow is installed.

## Subsequent releases

Update the package version, lockfile, changelog and guide examples together. Push to `main` and wait for **AuditWeaver CI** to pass. Create a stable GitHub release using a tag such as `v0.0.4` at that exact commit. Publishing the release triggers the workflow. A push, a tag alone, a draft or a prerelease does not.

The workflow requires an unexpired CI artifact for the tag's successful push to `main`. It checks the run, ZIP, package manifest and tarball, then publishes those same bytes to the public npm registry with provenance. A manually started run records the workflow's branch commit as its publishing context. The CI receipt identifies the archive's original build commit.

If publication fails or registry propagation is delayed, check the npm version, `dist.integrity` and `dist-tags.latest` before retrying. The workflow skips an identical existing version, refuses conflicting bytes and rejects a new version below `latest`. It does not repair dist-tags. Verify a clean install of the registry version and record the result. Never move a release tag or replace an existing published version.
