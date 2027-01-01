# AuditWeaver

Privacy-aware, verifiable audit events for Node.js services. Add audit logging to an existing backend, keep your database connections, and record structured evidence for GDPR, CCPA/CPRA and India DPDPA workflows.

Node.js 22+ · CommonJS and ESM · TypeScript declarations · MIT

[Install](#install) · [Quick start](#quick-start) · [Versions and upgrades](#versions-and-upgrades) · [Changelog](CHANGELOG.md) · [Versioning policy](docs/VERSIONING.md)

**Upgrading from 0.0.x?** Review configuration before deployment. PostgreSQL outbox and lifecycle users need a database migration. [Check the steps for your installation](#versions-and-upgrades).

- Framework-independent logger, Express/Fastify/NestJS hooks, version-specific Prisma and native MongoDB observation. [Integration matrix](docs/INTEGRATIONS.md)
- PostgreSQL, MySQL, MariaDB, Microsoft SQL Server, MongoDB and in-memory transports; custom adapters need only `append(event)`.
- Authenticated tenant scope, policy-based field projection, keyed pseudonyms and signed policy references. [Policy configuration](docs/POLICY.md)
- HMAC-SHA-256 event integrity, sequential streams, verification and external checkpoints.
- [Same-database transaction capture](docs/TRANSACTIONAL_DATABASES.md) on PostgreSQL, MySQL, MariaDB, SQL Server and MongoDB replica sets, a same-database delivery worker, coordinated holds and bounded verified exports. [Delivery](docs/OUTBOX_WORKER.md) · [Lifecycle](docs/LIFECYCLE.md) · [Exports](docs/CLI_AND_EXPORT.md)
- Node.js 22+, JavaScript/CommonJS/ESM, TypeScript declarations, zero mandatory runtime dependencies and no installation scripts.

## Documentation

Start with the [developer guide](https://github.com/arjsr33/AuditWeaver/blob/main/docs/GUIDE.md) to install the package, record your first signed event and verify it. For a specific integration, use the guides below.

| Task | Guide |
| --- | --- |
| Select a store, migrate it, verify a write and close connections | [PostgreSQL, MySQL, MariaDB, SQL Server, MongoDB and memory](docs/DATABASE_SETUP.md) |
| Instrument a service, HTTP framework, Prisma client or native MongoDB collection | [Capture recipes and coverage limits](docs/CAPTURE_GUIDE.md) |
| Apply a policy, query a tenant, export evidence or diagnose failures | [API and operations reference](docs/API_GUIDE.md) |
| Follow a real business change through durable capture and an authorized history endpoint | [Express and PostgreSQL walkthrough](docs/APPLICATION_INTEGRATION.md) |

For same-database capture, review the [tested recovery paths](docs/TRANSACTIONAL_DATABASES.md#physical-recovery-and-promotion) and [optional PostgreSQL quota batching](docs/OUTBOX.md#postgresql-quota-admission-under-load) before rollout.

## Versions and upgrades

| npm version | Notes dated (UTC) | What changed | Upgrade guidance |
| --- | --- | --- | --- |
| [0.1.3](https://www.npmjs.com/package/auditweaver/v/0.1.3) | 2026-12-31 | Configurable registry budgets, capacity diagnostics, supervised backlog recovery, reusable logger configuration and paged reporting. | Keep existing 0.1.x settings, keys, schemas, grants and signed history. Opt in to larger budgets on every producer and worker before deploying more definitions. |
| [0.1.2](https://www.npmjs.com/package/auditweaver/v/0.1.2) | 2026-12-30 | Optional value scrubbing, supervised delivery, signed evidence access, strict readiness, registry retention and four more transactional backends. | Existing 0.1.x defaults, keys, schemas and grants carry forward. Enable each new control explicitly. |
| [0.1.1](https://www.npmjs.com/package/auditweaver/v/0.1.1) | 2026-12-26 | Pseudonym lookup, offline PostgreSQL migration commands and automated release checks. | No schema, grant or key changes from 0.1.0. Keep existing worker settings and historical keys. |
| [0.1.0](https://www.npmjs.com/package/auditweaver/v/0.1.0) | 2026-12-26 | Registered events, role-aware readiness, worker recovery and stricter validation. | Review the steps below before moving from 0.0.x. |
| [0.0.3](https://www.npmjs.com/package/auditweaver/v/0.0.3) | 2026-12-21 | Development dependency updates. | Same runtime API as 0.0.2. |
| [0.0.2](https://www.npmjs.com/package/auditweaver/v/0.0.2) | 2026-12-11 | Developer guide and integration recipes. | Same runtime API as 0.0.1. |
| [0.0.1](https://www.npmjs.com/package/auditweaver/v/0.0.1) | 2026-12-11 | First public release. | Follow the 0.0.x upgrade steps below. |

The registry also lists `0.0.0-stage`, a temporary staging version from the first publication. Use a numbered release for applications. See the [release history](CHANGELOG.md) for details.

### Moving from 0.0.x to 0.1.0

- **Everyone** should remove unknown options, misspellings and unused null defaults. Express users should choose either trusted context or a static tenant ID. Run your application tests with the new package before deploying.
- **Direct logging** keeps the signed event format. A direct PostgreSQL transport alone needs no outbox or lifecycle migration. Keep historical verification keys and checkpoints.
- **PostgreSQL outbox** users should verify a backup, drain prepared work, upgrade schema 1 and grants, then start upgraded workers before enabling registered events. Follow the [outbox rollout guide](docs/TRANSACTIONAL_OPERATIONS.md).
- **Lifecycle** users should pause maintenance and review existing holds before the separate [lifecycle upgrade](docs/LIFECYCLE.md). Run each migration only on its corresponding v1 schema.

Within `0.1.x`, updates preserve supported behavior. A breaking change before 1.0 requires a new minor line and migration notes. [Versioning and compatibility](docs/VERSIONING.md) explains version ranges, deprecations and the policy from 1.0 onward.

### Upgrading within 0.1.x

For 0.1.3, start with the [scaling and capacity guide](docs/SCALABILITY.md). The 256-definition default remains. Set explicit count and byte budgets for larger versioned registries and use `inspectAuditCapacity` before rollout. The new reporting, logger reuse, timing and startup recovery options work across all five database engines.

For 0.1.2, review [storage and registry preflight, retention and error handling](docs/DELIVERY_CHECKS.md). Enable `strictSchema` on transports and readiness checks. Use `registryCompatibility: 'strict'` on mixed queues or `retentionMode: 'registry-only'` on registered-only queues. Roll out compatible workers before new definitions.

Existing 0.1.x installations keep their database schemas, roles, keys and configuration. [Compute an actor or subject lookup](docs/API_GUIDE.md#look-up-a-pseudonym) using the original privacy settings. The [migration preview commands](docs/CLI_AND_EXPORT.md#preview-postgresql-migrations) are for older v1 schemas only.

Existing installations need no additional objects or privileges. [New transactional backends](docs/TRANSACTIONAL_DATABASES.md) require explicit setup. See [value scrubbing](docs/API_GUIDE.md#optional-value-scrubbing), [supervised polling and quarantine summaries](docs/OUTBOX_WORKER.md#supervised-polling) and [signed evidence access](docs/API_GUIDE.md#evidence-access-auditing). Existing deployments can upgrade first and enable each feature separately.

## Install

These commands target the version described by this guide. Before it appears on npm, test the reviewed local tarball in a clean project. For a published release, run the following in your application directory.

```sh
npm install auditweaver@0.1.3
npx --no-install auditweaver doctor
```

Install the driver for your chosen database separately. Generate a random key once and store it in your secret manager.

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
```

Use the current patched release of a supported Node version in production.

## Quick start

```js
const { createAuditLogger, MemoryAuditTransport, verifyEvent } = require('auditweaver');

// Memory is for development; choose a durable transport for deployment.
const audit = createAuditLogger({
  serviceName: 'accounts-api',
  environment: 'development',
  integrityKey: Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64'),
  keyId: 'audit-2026-01',
  jurisdictions: ['gdpr'], // Explicit applicability selection; defaults to [].
  transport: new MemoryAuditTransport()
});

async function recordChange() {
  const event = await audit.logAdminAction({
    eventType: 'user.role.changed',
    actor: { type: 'user', id: 'opaque-admin-17' },
    subject: { type: 'user', id: 'opaque-user-42' },
    resource: { type: 'role_assignment', id: 'assignment-2' },
    outcome: { result: 'success' },
    metadata: { changedFields: ['role'], accessToken: 'this-will-be-redacted' },
    compliance: { purposeCode: 'access_governance', policyVersion: '2026-10' },
    retention: { duration: { days: 180 }, policyVersion: 'retention-v3' }
  });
  console.log(event.eventId, verifyEvent(event, Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64')));
  await audit.close();
}
recordChange().catch(() => { process.exitCode = 1; });
```

ESM: `import { createAuditLogger, MySqlAuditTransport } from 'auditweaver'`. Signing keys are strings or Buffers with at least 32 bytes; length validation cannot establish randomness. `log()` resolves only after the adapter acknowledges persistence. Returned events are immutable.

## Integrate with an application

For a working backend example, start with the [Express and PostgreSQL integration guide](docs/APPLICATION_INTEGRATION.md). It follows a document approval from a verified session through a tenant-scoped update, durable audit capture and an authorized history endpoint.

Use framework hooks for HTTP outcomes. Use the [outbox for the business database](docs/TRANSACTIONAL_DATABASES.md) when a change must commit together with its audit intent. For a separate destination, explicitly choose how to handle partial failure. The [integration matrix](docs/INTEGRATIONS.md) lists the supported framework and source-observation paths.

## Database support

| Database | Adapter | Consumer driver | Setup |
|---|---|---|---|
| PostgreSQL | `PostgresAuditTransport` | `pg` | `buildPostgresSchema()` |
| MySQL | `MySqlAuditTransport` | `mysql2/promise` | `buildMySqlSchema()` |
| MariaDB | `MariaDbAuditTransport` | `mariadb` | `buildMariaDbSchema()` |
| SQL Server | `MsSqlAuditTransport` | `mssql` | `buildMsSqlSchema()` |
| MongoDB | `MongoDbAuditTransport` | `mongodb` | `await transport.initialize()` |
| Development | `MemoryAuditTransport` | none | no setup |

Connections belong to your application. `close()` drains logging without closing those connections. MongoDB uses majority acknowledgement and explicit deletion, with no TTL index that could bypass holds. Each adapter stores the complete signed JSON envelope alongside indexed selection fields.

Custom transports implement `async append(event)`. Optional `query(filters)`, `purgeExpired(referenceDate)` and `flush()` methods enable those logger features. Acknowledgement must mean the write succeeded; throw on failure. No automatic retry is performed after an ambiguous commit.

## Event API

`log`, `logSecurityEvent`, `logAdminAction`, `logDataAccess`, `logConsentEvent`, `logDataSubjectRequest`, and `logBreachEvent` all return a Promise for the persisted event. The helpers select a classification. The security helper defaults to failure/medium severity; explicitly set success when logging a successful security action.

Generic events and the other classification helpers default to `outcome.result: 'unknown'` when no result is supplied. Set a result explicitly only when the application has established the fact it describes. The security helper's failure default applies when `outcome` is omitted; supplying an outcome object without `result` uses `unknown`. Express still derives an HTTP response result from status/completion. Neither an explicit result, an HTTP result nor successful audit persistence proves a business transaction committed. Use the [operation schema](docs/OPERATIONS_SCHEMA.md) to distinguish attempts, statements and transaction outcomes.

Required: `eventType` (bounded constant label). Optional fields: `action`, `classification`, `severity`, `tenantId`, `actor`, `subject`, `resource`, `request`, `outcome`, `data`, `metadata`, `consumerRequest`, `compliance`, `retention`. Unknown top-level fields are rejected; put application details in `metadata` or `data`. Entity IDs must be opaque strings. `Date` inputs become ISO strings; functions, BigInts, accessors, cyclic values and nonfinite numbers are rejected.

Classifications: `general`, `security`, `admin_change`, `data_access`, `consent`, `consumer_request`, `breach`. Severity: `low`, `medium`, `high`, `critical`. Outcomes: `success`, `failure`, `denied`, `error`, `unknown`.

Each event includes a random `eventId`, `schemaVersion: 2`, service/environment, UTC creation time, retention metadata and signed stream identity/sequence. All timestamps, IDs and controls are covered by the signature.

## Privacy controls

Defaults remove passwords, tokens, authorization/cookie fields, API keys and similar named secrets, including nested containers. Known personal fields such as email and phone use full keyed SHA-256 pseudonyms. Request IP and user agent are hashed; raw identifiers and IP prefixes are absent by default. Headers/query fields require explicit allowlists.

```js
const options = {
  redaction: {
    redactKeys: ['internalCredential'],
    hashKeys: ['customerReference'],
    requestHeaderAllowlist: ['x-client-version'],
    maxDepth: 6, maxArrayLength: 25, maxObjectKeys: 100, maxStringLength: 512
  },
  maxEventBytes: 262144,
  maxPending: 1000
};
```

These options are passed to `createAuditLogger`. Custom key rules are additive, matched across camel/snake/kebab spellings; secret removal takes precedence. Opaque entity IDs are retained unless you add `id` to `hashKeys`. Use [`computeAuditPseudonym`](docs/API_GUIDE.md#look-up-a-pseudonym) to query a hashed ID with its **stored pseudonym**. Fields such as event labels, tenant IDs, policy notes and purpose codes are application-controlled metadata: never put secrets or direct personal identifiers there.

Key-name rules cannot find every secret embedded in arbitrary text. Prefer allowlisted business metadata and review sample events. Truncation can reduce forensic detail; very small custom limits can collapse correlation IDs and harm metrics. Reserved request type/phase/decision/date and outcome status fields retain their normalized semantics. Pseudonymization is not anonymization. Storage encryption, authorization, data residency and access logging remain deployment responsibilities.

`pseudonymizationKey` can supply a separate stable secret. Otherwise a purpose-separated key is derived from the signing key. Setting `captureRawRequestIdentifiers: true` records raw IP/user-agent values and requires a justified policy.

## Queries, integrity and retention

```js
const events = await audit.query({ streamId: audit.streamId, limit: 1000 });
const { verifyChain } = require('auditweaver');
const result = verifyChain(events, keyRing, { expectedCheckpoint: trustedCheckpoint });
```

Filters: `eventType`, `classification`, `actorId`, `subjectId`, `tenantId`, `service`, `streamId`, `from`, `to`, `limit`, `offset`. Default limit 100; maximum 1000. Stream-filtered queries use sequence order; others use creation time/event ID. Apply your own authorization and tenant scope before every query. Pagination is not a transactional snapshot.

`verifyEvent(event, keys)` checks a single signature. `verifyChain(events, keys, { previousCheckpoint, expectedCheckpoint })` checks one contiguous stream in sequence order. Keys may be a secret, a key-ID map or a synchronous resolver. Supply the previous page's trusted checkpoint for suffix verification. `createCheckpoint(event)` and `audit.getCheckpoint()` return `{streamId, sequence, hash}`; store checkpoints in a separate trusted system. A checkpoint extracted from untrusted storage is not a trust anchor.

Every logger instance creates a new stream. Writes within it are serialized; processes and restarts have independent streams. There is no global distributed chain. Without a separately trusted final checkpoint, suffix deletion cannot be detected. Retention deletion creates gaps; record authorized deletion and preserve suitable boundary checkpoints before purging. A signer/key holder can forge events. See the [threat model](SECURITY.md).

```js
// Run only in an authorized maintenance job with its own restricted DB identity.
const { deletedCount } = await audit.purgeExpired(new Date());
```

Purging deletes expired records (`retainUntil <= cutoff`) except those with `legalHold: true`. It is never scheduled automatically. Use the [authorized lifecycle API for your engine](docs/TRANSACTIONAL_DATABASES.md#later-holds-and-archival) for later holds and coordinated purge. Restrict the raw purge shown above to deployments using creation-time holds only. Built-in durations are operational examples, not universal legal rules. See [compliance mappings and official sources](docs/COMPLIANCE.md).

## Privacy requests and reports

Use a stable opaque correlation ID for intake and response events:

```js
await audit.logDataSubjectRequest({
  eventType: 'privacy.request.received',
  consumerRequest: { type: 'delete', phase: 'received', correlationId: 'case-123', channel: 'web_form' },
  retention: { duration: { months: 24 }, policyVersion: 'requests-v1' }
});
await audit.logDataSubjectRequest({
  eventType: 'privacy.request.responded',
  consumerRequest: { type: 'delete', phase: 'responded', correlationId: 'case-123', decision: 'fulfilled' }
});
const report = await audit.getConsumerRequestMetrics({
  from: '2026-01-01T00:00:00.000Z', to: '2026-12-31T23:59:59.999Z'
});
```

Metrics group by tenant/service/type/correlation ID, deduplicate and pair independently of input order. Response-only records do not inflate intake counts. Reports cover only the supplied window and are not an automatic statutory filing. Keep intake/response retention aligned so pairs remain available. The helper paginates up to 100,000 events and fails instead of silently truncating; do not mutate/purge the reporting dataset mid-query.

## Contributing

See the [contributing guide](CONTRIBUTING.md) for local tests and [release verification](docs/RELEASE_CHECKS.md) for dependency, package and provenance checks.
