# Contributing

Use a current Node.js 22 (22.13 or later), 24 or 26 for development with [ESLint 10](https://eslint.org/docs/latest/use/migrate-to-10.0.0). The library runtime still supports Node.js 22 and later. Install the locked development dependencies and run the local checks before opening a pull request.

```sh
npm ci --ignore-scripts
npm run check
```

The checks exercise the API, privacy rules, strict TypeScript consumers, CLI and packaged examples. For changes to storage, ORM observation or delivery, run the corresponding real-engine fixtures using disposable services. [Database setup](docs/DATABASES.md)

Keep changes to the public API consistent across CommonJS, ESM, declarations and examples. Use synthetic records in tests. Describe the affected operation, the observed result and the checks you ran.

## Backward compatibility

Read the [versioning policy](docs/VERSIONING.md) before changing a public contract. Run the following after the normal checks.

```sh
npm run test:compat
```

This packs the current tree and creates a temporary consumer. npm installs exact historical releases from the separate, integrity-locked fixture in `test/compatibility/` with scripts disabled. The first run needs registry access or a populated npm cache. The fixture runs prior quickstarts, compares runtime exports and methods, compiles strict CommonJS and ESM TypeScript consumers and verifies older signed records, checkpoints and exports. The fixture is excluded from the published package.

CI also runs `npm run test:compat -- --postgres /absolute/path/to/candidate.tgz` against the archive created by `scripts/prepare-release.js`. Use only a disposable PostgreSQL container with Docker, `AUDIT_INTEGRATION=1`, `AUDIT_INTEGRATION_DATABASES=postgres`, its `AUDIT_TEST_CONTAINER` ID, `AUDIT_TEST_DB_PASSWORD` and local `AUDIT_POSTGRES_PORT` (default 15432). This drill creates and drops temporary schemas and restore databases. It tests migration, replay, hold evidence, rotation and restore. The [workflow](https://github.com/arjsr33/AuditWeaver/blob/main/.github/workflows/ci.yml) shows the environment and cleanup.

Preserve published fixtures and their hashes. Add representative consumer calls as contracts evolve. Automated checks cover the exercised paths. Review documented behavior and integration-specific changes separately.

For each change, update affected guides, examples and declarations with the implementation. Follow the [release checklist](docs/RELEASE_CHECKS.md) for the documentation, compatibility and supply-chain gates.
