# Versioning and compatibility

AuditWeaver uses [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) with an additional compatibility commitment during initial development. See [published versions and migration steps](../README.md#versions-and-upgrades) and the [changelog](../CHANGELOG.md).

## Choosing a version

| Release | Commitment |
| --- | --- |
| `0.1.x` and later pre-1.0 patch lines | Preserve supported use within the same minor line. Fixes, documentation and compatible improvements can ship in a patch. A patch must work with that line’s existing database schemas and grants. |
| New pre-1.0 minor, for example `0.2.0` | Required for a breaking change. The release notes identify affected users and link the migration, rollout and recovery instructions. A new minor may also introduce compatible features. |
| `1.0.0` | Marks the first stable public API commitment under SemVer. Review the documented contract, upgrade paths and supported runtimes before declaring it. |
| After 1.0 | Patch for backward-compatible fixes, minor for compatible functionality or deprecations, major for incompatible changes. |
| Prerelease, for example `0.2.0-rc.1` | Opt-in evaluation. Interfaces can change before the final release. Keep prereleases off the stable publishing path. |

An npm package version, a PostgreSQL schema version and an event format version are separate identifiers. Check each installed component before migrating. A patch can offer optional indexes or optimizations only if supported uses continue to work without them.

## What counts as a breaking change?

Treat a change as breaking when a supported application must change code, configuration, permissions, stored data or deployment order to keep its existing behavior. Examples include removing an export, narrowing a documented TypeScript input, changing a default outcome or an acknowledged receipt, raising the minimum Node.js version, and requiring a new database grant. Newly rejecting previously accepted settings also needs a compatibility review, even when the old implementation ignored them.

The public contract covers documented CommonJS and ESM entry points, declarations, CLI commands and machine-readable output, configuration, adapter contracts, authorization boundaries, signed records, checkpoints, export verification, replay and transaction guarantees. Internal file paths, exact SQL strings, localized error messages and undocumented implementation details may change. Consumers should use documented error codes.

Keep historical evidence verifiable with its original keys, definitions and policy revisions. Never rewrite signed history to make a migration pass. Document any verification boundary, provide a supported reader or migration path and keep regression fixtures for historical formats. A version bump alone cannot justify weakening privacy or integrity guarantees.

## Upgrading an application

Use [npm version ranges](https://github.com/npm/node-semver#ranges) intentionally. `^0.0.3` excludes `0.1.0`. Both `^0.1.0` and `~0.1.0` accept compatible patches below `0.2.0`. Broad ranges such as `0.x` can cross a breaking minor. Use `--save-exact` to pin a version, commit the application lockfile and use `npm ci` for reproducible deployments.

Review the [outbox and worker upgrade](TRANSACTIONAL_OPERATIONS.md) and the [lifecycle upgrade](LIFECYCLE.md) separately. Test a restore with synthetic or authorized data, preserve independent checkpoints, check application roles and verify pending work before switching producers. Once newer-format work exists, older workers may be unable to consume it.

## Deprecation and release review

1. Announce a planned removal in the changelog and affected API guide. Mark declarations with `@deprecated` where practical. Include a replacement, example, first deprecated version and earliest removal version.
2. Keep the old path usable for at least one published release before removal. Remove it only at a breaking version boundary. If continued exposure would be unsafe, document the exception and remediation in the release advisory. The version boundary still applies.
3. Add a failing consumer example for each regression. Keep old cases when introducing new ones. A deliberate breaking release must explain each changed expectation and test the supported migration path.
4. Verify the packed candidate against published packages before retaining a release artifact. See [contributor checks](../CONTRIBUTING.md). Include database prerequisites, downtime, rollback limits and validation steps in any required migration guide.

The newest stable npm release is the recommended starting point. Historical versions are compatibility fixtures. Their inclusion does not promise ongoing maintenance or backports. Report problems through the [security reporting channel](../SECURITY.md#reporting-a-security-issue) when appropriate.

## Every release, including patches

Follow the [release checklist](RELEASE_CHECKS.md) before approving the release commit and repeat the release checks on the tag. Ship the matching guides, examples, dated changelog and migration advice in the same archive as the change. A documentation correction after publication cannot change the bytes users already received.
