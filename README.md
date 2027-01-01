# AuditWeaver

**AuditWeaver records verifiable business history in the database your application already uses.** When an approval rolls back, its audit intent rolls back with it.

Node.js 22+ · PostgreSQL · MySQL · MariaDB · SQL Server · MongoDB · TypeScript · MIT

[Upgrading an existing service?](docs/UPGRADING.md) · [Offline quick start](#quick-start) · [Guarantees](docs/GUARANTEES.md)

## Install

This guide targets the 0.1.3 candidate. Until it is published, install the reviewed local tarball for testing. For a published version, use its exact version and install your database driver separately.

```sh
npm install auditweaver@0.1.3 pg
```

```text
Application ──┬── one transaction ──► business update + audit intent
              │                                       │
              │                                committed outbox
              │                                       ▼
              └── diagnostics ──► Pino or Winston   worker ──► signed history
```

## Try a rollback on PostgreSQL

Approve a pending document for an authenticated tenant. The transaction stages the intent and updates the document. A throw after the update undoes both. The worker can deliver only committed intents.

```js
const { createPostgresOutbox } = require('auditweaver/postgres');
const outbox = createPostgresOutbox({ pool });

async function approve(command, forceRollback) {
  return outbox.transaction(command, async tx => {
    const result = await tx.query(
      "UPDATE documents SET status='approved' WHERE tenant_id=$1 AND id=$2 AND status='pending'",
      [command.tenantId, command.intent.resourceId]
    );
    if (result.rowCount !== 1) throw new Error('Document unavailable');
    if (forceRollback) throw new Error('Simulated failure after update');
  });
}
```

Run the [complete demo](examples/approval-rollback.js) from your application directory. Point the standard `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` and `PGPASSWORD` settings at a disposable database with schema creation privileges. The script creates and removes its own random schema.

```sh
AUDIT_DISPOSABLE=YES node node_modules/auditweaver/examples/approval-rollback.js
```

| After running the worker | Document | Committed intents | Verified events |
| --- | --- | ---: | ---: |
| Forced rollback | Pending | 0 | 0 |
| Successful approval | Approved | 1 | 1 |

Delivery can lag behind commit. Keep separate evidence of failed attempts if required. See the [authenticated application walkthrough](docs/APPLICATION_INTEGRATION.md) and [operational guarantees](docs/GUARANTEES.md).

| Approach | What commits together | How you verify and operate it |
| --- | --- | --- |
| AuditWeaver outbox | Business change and intent in one database | Run a worker, protect keys and compare signed history with trusted checkpoints |
| Pino or Winston | Diagnostic writes have their own lifecycle | Choose log destinations, filtering and retention |
| Application audit table | Whatever the application includes in its transaction | Design and operate verification, access rules and migrations |
| Hosted audit service | Depends on the integration and delivery protocol | Review provider controls, data handling and independent export options |

Keep your existing application logger. The [diagnostic and job recipes](docs/RECIPES.md) show how to alert on recording failures and process a redelivered command.

## Versions and upgrades

See the [release table and migration steps](docs/UPGRADING.md), [versioning policy](docs/VERSIONING.md) and [changelog](CHANGELOG.md). Users of the 0.0.x PostgreSQL outbox or lifecycle features should review migrations before deploying.

## Focused imports

Use `auditweaver/core` for logging, context, policy and verification. Import a database from `auditweaver/postgres`, `auditweaver/mysql`, `auditweaver/mariadb`, `auditweaver/mssql` or `auditweaver/mongodb`. The original root entry point still works. There are zero mandatory runtime dependencies.

Use `auditweaver/express`, `auditweaver/fastify`, `auditweaver/nest`, `auditweaver/prisma` or [`auditweaver/http` for Node Fetch](docs/INTEGRATIONS.md#node-fetch-handlers). Try the [test harness](docs/RECIPES.md#test-an-audited-route) through `auditweaver/testing`.

## Documentation

Start with the [developer guide](https://github.com/arjsr33/AuditWeaver/blob/main/docs/GUIDE.md) to install the package, record your first signed event and verify it. For a specific integration, use the guides below.

| Task | Guide |
| --- | --- |
| Select a store, migrate it, verify a write and close connections | [PostgreSQL, MySQL, MariaDB, SQL Server, MongoDB and memory](docs/DATABASE_SETUP.md) |
| Instrument a service, HTTP framework, Prisma client or native MongoDB collection | [Capture recipes and coverage limits](docs/CAPTURE_GUIDE.md) |
| Apply a policy, query a tenant, export evidence or diagnose failures | [API and operations reference](docs/API_GUIDE.md) |
| Follow a real business change through durable capture and an authorized history endpoint | [Express and PostgreSQL walkthrough](docs/APPLICATION_INTEGRATION.md) |

For same-database capture, review the [tested recovery paths](docs/TRANSACTIONAL_DATABASES.md#physical-recovery-and-promotion) and [optional PostgreSQL quota batching](docs/OUTBOX.md#postgresql-quota-admission-under-load) before rollout.

## Quick start

This offline example uses memory. Generate a random 32-byte key once, store it securely and set `AUDIT_INTEGRITY_KEY` to its base64 encoding.

```js
const { createAuditLogger, MemoryAuditTransport, verifyEvent } = require('auditweaver/core');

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
