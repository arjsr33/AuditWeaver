# Local tooling and tenant evidence exports

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

Run `node bin/auditweaver.js --help` from the source checkout. An installed package exposes the same CLI as `auditweaver` through the project's npm scripts or `npm exec -- auditweaver`.

| Command | Output |
| --- | --- |
| `init` | Creates a reviewable CommonJS config factory in the current directory. Fails if the file exists. Supply a transport and secret from your application. |
| `doctor` | Reports package and Node versions and checks the Node baseline. Storage connections and privileges require separate checks. |
| `schema postgres` | Prints PostgreSQL DDL for migration review. The other SQL targets are `mysql`, `mariadb` and `mssql`. MongoDB uses its transport's explicit initialization method. |
| `schema mysql-outbox` | For `mysql`, `mariadb` and `mssql`, append `-outbox`, `-worker`, `-policy` or `-lifecycle` to print the corresponding DDL. Review and apply [batches](SQL_OPERATIONS.md) separately. No connection is opened. For MongoDB use explicit [initialization](MONGODB_OPERATIONS.md). |
| `coverage` | Lists the exact Prisma and MongoDB operations, read options, transaction behavior, bypasses and known blind spots. Inspect a running application’s coverage registry for observed route/model counts. |
| `schema check ./probe.cjs` | Runs a trusted async CommonJS probe. Return an explicit role-specific `ready` boolean. Only `true` succeeds. See [tested examples](DELIVERY_CHECKS.md). |

A role probe can include `snapshotReady`, `schemaChecked`, `registryReady` and the other storage flags. The CLI emits `missingColumnCount` and `incompatibleColumnCount` from arrays, omitting the names. Registry diagnostics include an optional `registryStatus` (compatible, incompatible, incomplete or unchecked), `registryChecked` (0–1,000,000) and only the mismatch, incomplete or policy-not-ready code listed in [delivery checks](DELIVERY_CHECKS.md). Missing fields mean no assertion. Never print credentials, errors or selectors in a probe. The CLI filters the return value and cannot control side effects of a trusted module.

A host with an authenticated session can provide one authorized export function. Configure the verification key resolver privately. Keep the privileged logger out of request handlers. Obtain each expected checkpoint from independently protected storage.

```js
const exportStream = context.bindExporter(logger, {
  keys: privateKeyResolver,
  authorize: (identity, request) =>
    permissions.mayExport(identity.tenantId, identity.actor.id, request.expectedCheckpoint.streamId)
});

const result = await context.run(authenticatedIdentity, () =>
  exportStream({ expectedCheckpoint: trustedEndpoint, format: 'csv' }));
// result.content contains the complete verified stream prefix.
// result.manifest contains tenant, stream, checkpoint, row count, byte count and SHA-256.
```

The host supplies the identity, permission lookup, and trusted endpoint. The exporter checks authorization before reading the first row and reads only the active tenant. It verifies every signature, sequence and link from the beginning of one stream to the chosen endpoint. Use a tenant-exclusive stream for this export. Interleaved tenant records, retention gaps, missing pages, or changed records fail the export. Later appends past the endpoint are outside the requested prefix.

The default limits are 1,000 events and 1 MiB, with ceilings of 10,000 and 16 MiB. The exporter buffers the verified prefix before releasing its content. JSON yields an array of signed envelopes. CSV stores one quoted JSON envelope per row, beginning with a literal opening brace, including when a user value begins with a spreadsheet formula character. Treat a manifest as trustworthy only through an independently protected handoff. The streaming and reporting grants are described below. General point-in-time searches and deeper database diagnostics remain open.

## Verified streaming and control evidence

`context.bindStreamExporter(logger, {authorize,keys})` returns a function taking an export request and an async destination callback. It verifies a complete prefix, retains a digest per page, then reads the pages again and compares each digest before writing it. It awaits each callback. For file exports write to a private temporary file and atomically rename it only after receiving the final manifest. A changed second pass, lost authority or sink failure can leave a partial file. The byte/event budgets also apply to streaming. The manifest includes policy references from the signed records.

`context.bindControlReporter(logger, {authorize,keys})` uses the same tenant and checkpoint checks. Pass an export request without a format, then `{since,asOf,policies}` where `policies` maps approved control IDs to exact policy content hashes. Reports distinguish the configured hash, observed policy enforcement and fresh/stale/missing evidence. Counts are confined to the verified prefix and chosen date window. Data comes from the separately versioned `CONTROL_CATALOG`. The host must select the relevant policy hashes and verify applicability. Qualified legal review has not been performed. The evidence reflects project-run technical checks.

`auditweaver policy check policy.json` checks the same rules and conflict constraints as the logger and returns a content hash. `auditweaver schema outbox` and `auditweaver schema lifecycle` print creation DDL for new installations. `auditweaver health ./probe.cjs` explicitly executes a trusted host module exporting an async function returning true on readiness. Use your least-privilege client and close it in a finally block. The CLI prints only readiness for a well-behaved probe. The host module controls any output it writes directly.

Use `auditweaver verify <content-file> <manifest.json> <trusted-config.cjs>` to verify a received JSON or CSV export. The trusted local module exports a function returning `{keys,expectedCheckpoint,tenantId}` from independent sources. Verification checks exact bytes, digest, tenant, every signature/link and policy list, then returns a machine-readable result with a nonzero exit for rejection. Choose the trust module yourself; do not execute a module provided in an incoming export. The root API exposes the same check through `verifyExport`.

`auditweaver config check ./auditweaver.config.cjs` runs the chosen trusted factory with a temporary key and memory transport, checks recognized root options and constructs a logger. It prints no configuration values. Use this on reviewable local setup code; executable configuration owns any external behavior it implements. Connection readiness and policy obligation tests are separate checks.

A schema probe should construct the chosen transport with deployment credentials, call `await transport.health()`, and close its connection in a `finally` block. The probe is trusted application code. Check read, write and maintenance privileges with the roles that will actually run each operation. A missing identity index needs a reviewed migration before writes resume.

## Preview PostgreSQL migrations

Only installations still using the v1 outbox or lifecycle schema need these upgrades. An existing 0.1.0 schema needs neither command for a patch update. For new installations follow [database setup](DATABASE_SETUP.md).

```sh
npx --no-install auditweaver schema migrate-outbox --schema public --from-version 1 > outbox.sql
npx --no-install auditweaver schema migrate-lifecycle --schema public --from-version 1 > lifecycle.sql
```

The commands write SQL to stdout without opening a database connection. Both select schema version 1 as the source by default. Each output wraps its builder's schema 2 migration in a separate READ COMMITTED transaction. For custom names use `--outbox-table` and `--progress-table` for outbox, or `--registry-table` for lifecycle. The latter also accepts `--lock-timeout-ms` from 100 to 30000.

Review identifiers, grants, hold scope and the [lifecycle collision inventory](LIFECYCLE.md). Back up and rehearse on an isolated restore. Pause writers, workers and maintenance before applying approved SQL under a migration role with stop-on-error. Stop on any rejected inventory or lock timeout. Verify holds, queued deliveries, historical evidence and [role readiness](TRANSACTIONAL_OPERATIONS.md) before resuming. The two files commit independently. Use the original builders with one reviewed transaction if both must succeed together.
