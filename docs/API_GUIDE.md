# API and operations reference

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

See [scaling controls](SCALABILITY.md) for the supported ranges and examples.

| API | Contract |
| --- | --- |
| `inspectAuditCapacity(target, options?)` | Frozen utilization and warnings for native registries, loggers and factories |
| `createAuditLoggerFactory(settings).create(transport)` | Reuse validated settings with a fresh direct stream per logger |
| `createAuditTimings()` | Aggregate acquisition, queue, preparation, signing and persistence durations |
| `getConsumerRequestMetrics(filters?, limits?)` | Exact bounded request summaries with configurable page, event and distinct request limits |
| `verify*Snapshot({ onProgress, ...options })` | Report cumulative verified page counts inside a consistent read |
| [`resolveOutboxEventDefinition(registry, selector)`](DELIVERY_CHECKS.md) | Resolve frozen display metadata from an exact type, version and hash |
| [Strict readiness and retention options](DELIVERY_CHECKS.md) | Check storage shape and queued definitions, select the retention basis and handle shutdown failures |
| `createOutboxEventRegistry`, `prepareOutboxIntent` | Freeze approved revisions and validate selectors |
| `transactionAfter`, `reconcileAfter`, `captureInTransaction` | Methods of both outbox factories for deferred and externally owned work |
| `createPostgresTransactionSigner` | Provisional signed batches on a dedicated transaction client |
| `validatePostgresAuditConfig`, `checkPostgresReadiness` | Configuration-only validation and role-specific catalogue checks |
| `buildPostgresOutboxMigration`, `buildPostgresLifecycleMigration` | Operator-run upgrades from v1 outbox/worker and v1 lifecycle ledgers to schema 2 |
| `runAuditWorker`, `summarizeQuarantine` | [Explicit supervision, shutdown and authorized counts](OUTBOX_WORKER.md#supervised-polling). |
| Worker `health`, `backlog`, `metrics`, `inspectQuarantine`, `recover`, `repairQueue` | Stream-verified readiness, fast queue backlog probe, full metrics (including `unagedSucceeded`), authorized recovery and bounded queue repair |
| Lifecycle `placeHold`, `releaseHold`, `purge`, `compactOutbox`, `getCompactionRun`, `getRun` | Scope-isolated multi-tenant or `singleTenant` holds, `READ COMMITTED` index-backed purge, and whole-transaction atomic outbox compaction |
| `verifyPostgresSnapshot` | Whole-table keyset-paginated, multi-key, indexed-column and digest verification |

Use the package root for CommonJS, ESM and TypeScript imports. This reference follows the lifetime of an event from capture to retrieval and export. [First event](GUIDE.md) · [Database setup](DATABASE_SETUP.md) · [Framework and source integrations](CAPTURE_GUIDE.md) · [Full TypeScript declarations](../types/index.d.ts)

## Configure the logger

`createAuditLogger(options)` returns an `AuditLogger`. Reuse it for a service instance. All direct writes on the instance share one ordered stream. Process restarts and separate instances have independent streams. Keep a handle to the underlying connection so the host can close it after `logger.close()`.

| Option | Default or requirement | How to use it |
| --- | --- | --- |
| `transport` | Required | A built-in transport or an object with `async append(event)`. Querying requires a transport with `query`. |
| `integrityKey`, `keyId` | Key required, at least 32 bytes; ID defaults to `default` | Load a high-entropy secret and give each key version a stable public ID. Readers use that ID to resolve the historic verification key. |
| `serviceName`, `environment` | `unknown-service`; `NODE_ENV` or `development` | Set stable deployment labels such as `documents-api` and `production`. |
| `maxPending`, `maxEventBytes` | 1,000 pending writes; 262,144 bytes; size ceiling 16 MiB | Bound backpressure and signed event size. Check these limits against storage/backend limits and expected workload. |
| `redaction`, `pseudonymizationKey` | Built-in secret removal and keyed pseudonyms | Add secret keys, hash keys, field allowlists and size limits. An explicit privacy key lets you manage pseudonyms independently of signing-key rotation. |
| `pseudonymScope`, `privacyKeyId` | `logger` scope; `tenant` requires a privacy key ID | Choose tenant-scoped pseudonyms to limit cross-tenant linkage. Establish trusted tenant identity on the write path. |
| `policyRegistry`, `suppressionSink` | Optional | Compile, register and activate a policy before logging. A suppression sink can acknowledge an exclusion receipt using only rule/decision metadata. |
| `retentionPolicies`, `retentionSchedule`, `jurisdictions` | Starter durations; jurisdictions default to `[]` | Select the retention policy and applicable jurisdictions in the host. Occupying storage and being eligible for deletion are separate states. |

## Choose an event and outcome

Use stable, bounded labels, for example `document.access.granted`. Supply an opaque `resource.id` and put approved application fields in `data` or `metadata`. Pass JSON-compatible plain data; dates are supported, BigInt, cycles, accessors and unsupported executable objects are rejected. Avoid serializing raw framework requests, Prisma records, driver exceptions, headers or form bodies.

| Method on the direct logger | Typical fact |
| --- | --- |
| `log(input)` | Any event with an explicit `eventType`, such as a workflow decision |
| `logSecurityEvent(input)` | Authentication failure, refused access or a security action |
| `logAdminAction(input)` | Permission change, administrative setting or role grant |
| `logDataAccess(input)` | Sensitive read or disclosure |
| `logConsentEvent(input)` | Grant or withdrawal with an approved policy reference |
| `logDataSubjectRequest(input)` | Request intake, response or decision with a valid `consumerRequest` |
| `logBreachEvent(input)` | A reviewed incident milestone |

All these methods return a promise for the stored signed event on acknowledgement. The tenant-bound writer exposes `log` and `query`. To record an administrative event there, use `audit.log({ eventType, classification: 'admin_change', … })`. The bound writer supplies tenant, actor and correlation ID; providing even an equal override rejects the call. Set `outcome.result` to `success`, `failure`, `denied`, `error` or `unknown` based on the fact you observed. Generic events default to `unknown`. The security helper defaults an omitted outcome to failure.

For operation evidence, provide `operation.kind`, `phase`, `result` and `occurredAt`. The phase can be `attempt`, `statement`, `commit`, `rollback` or `unknown`. Commit and rollback require an explicit transaction ID. For an opted-in sensitive read, include its sensitivity. Set any top-level outcome consistently with the operation. `createdAt` marks when the audit envelope was created; `occurredAt` marks the observed business fact. [Phase/result combinations and bulk summaries](OPERATIONS_SCHEMA.md)

## Limit captured fields with a policy

This standalone `.mjs` example keeps one reviewed business field. Change `eventType` and its projection together when defining a new event. Never put secret or personal values into labels, reason codes or rule IDs.

```js
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createAuditLogger, createPolicyRegistry, MemoryAuditTransport } from 'auditweaver';

const policies = createPolicyRegistry();
policies.register({
  id: 'document-policy', version: '1',
  rules: [{
    id: 'keep-review-reason', priority: 1,
    match: { eventType: ['document.reviewed'] }, capture: 'required',
    fields: [{ path: 'metadata.reasonCode', action: 'allow' }]
  }]
});
policies.activate('document-policy', '1');
const logger = createAuditLogger({
  policyRegistry: policies, integrityKey: randomBytes(32), transport: new MemoryAuditTransport()
});
try {
  const event = await logger.log({
    eventType: 'document.reviewed',
    metadata: { reasonCode: 'scheduled', draftNote: 'synthetic note' }
  });
  assert.equal(event.metadata.reasonCode, 'scheduled');
  assert.equal(event.metadata.draftNote, undefined);
  console.log(event.policyDecision.policy.contentHash);
} catch (error) {
  try { await logger.close(); } catch { /* retain the original error */ }
  throw error;
}
await logger.close();
```

A registry records which rule/version was evaluated. A string such as `compliance.policyVersion` on an event is descriptive metadata. To preserve activation history across restarts, use the PostgreSQL policy history store. For the PostgreSQL outbox, select the policy-bound capture wrapper to evaluate a pinned revision **before** the intent is stored. Handle `AUDIT_POLICY_SUPPRESSED` as an explicit exclusion decision. Keep its rule IDs and reasons separate from the discarded data. [Rule matching, obligations and exclusion receipts](POLICY.md) · [Policy-bound durable capture](OUTBOX_POLICY.md)

## Choose direct logging or durable capture

**Direct logging.** Await the write, handle rejection, and decide whether your application may finish the operation when auditing is unavailable. Logging before a business transaction commits can leave an audit observation after rollback. Logging after a commit leaves a window in which the application can crash before append. Retrying a new `log()` call generates a new event ID.

**PostgreSQL same-database outbox.** Use this when the business write and audit intent must survive or roll back together. The complete [document-approval walkthrough](APPLICATION_INTEGRATION.md) and its [runnable service](../examples/express-postgres.js) cover these steps:

1. Migrate the audit, outbox and worker tables in the same authoritative PostgreSQL database with `schema postgres`, `schema outbox` and `schema worker`. Configure the worker with a persisted stream ID and signing key.
2. Authenticate the actor and tenant. Prepare the allowed intent fields and allocate stable transaction/delivery IDs for the logical operation. Keep the descriptor so an ambiguous commit can be reconciled with the same IDs and contents.
3. Use `outbox.transaction(descriptor, async tx => { … })`. Run the business update using **that `tx` handle** and enforce the tenant predicate and expected row count. A throw aborts the owned transaction. Return the business result only after commit is acknowledged.
4. Schedule and await finite `worker.runOnce()` batches. Monitor succeeded, retried, quarantined and unknown results. The worker commits the signed event, delivery receipt and stream advancement together. Capture and delivery can finish at different times.
5. For an uncertain capture response, call `outbox.reconcile(descriptor)` against the authoritative database. For uncertain delivery, use `worker.reconcile(deliveryId)`. A `not_observed` result must be interpreted with DB recovery and transaction state before replaying the business operation.

The outbox's prepared intent deliberately accepts a small fixed schema, including opaque UUID references. It does not accept arbitrary request metadata or before/after payloads. Failed attempts that must survive a business rollback need a separate authorized write. The same-database worker has no built-in delivery to another database, message broker or multiple destinations. [Capture and reconciliation](OUTBOX.md) · [Worker bounds and recovery](OUTBOX_WORKER.md)

## Query, verify and export

A bound `audit.query(filters)` returns records for the current authorized tenant. Check purpose and resource permission before calling it. Supported filters include `eventType`, `classification`, `actorId`, `subjectId`, `service`, `streamId`, and inclusive `from`/`to`. Raw adapters also accept `tenantId`; a bound caller's tenant is already supplied. Page with `limit` (default 100, maximum 1,000) and `offset`. Stream queries sort by sequence; other queries sort by creation time and event ID. Offset paging over a changing dataset can skip or repeat rows.

Use `verifyEvent(event, keys)` for a single signature. For a contiguous ordered stream use `verifyChain(events, keys, { previousCheckpoint, expectedCheckpoint })`. A first page can omit the previous checkpoint. Key material can be a secret, a key-ID map or a synchronous resolver. Keep an independently protected final checkpoint to detect a missing suffix. Holding the HMAC key grants signing capability, so a verification service needs an appropriate trust boundary.

For a tenant export, authorize `context.bindExporter(logger, { keys, authorize })`, start a trusted scope, and pass an independently obtained `expectedCheckpoint` and `format: 'json'` or `'csv'`. The default buffered maximum is 1,000 events and 1 MiB. Export a tenant-exclusive stream with the contiguous prefix leading to the checkpoint. A single logger that interleaves tenants can still verify individual events, but a tenant-filtered slice may have sequence gaps. Plan tenant-specific streams if complete tenant exports are required. The streaming exporter can verify in bounded pages with an authorized sink. [Export examples, manifests and verification](CLI_AND_EXPORT.md)

### Export a verified stream from an application

The following ESM helper accepts your logger, trusted context manager and host authorization function. It returns an exporter that the application calls only with a verified identity. Supply the endpoint from your independently protected checkpoints and a verification-key resolver for the relevant historical keys. The caller chooses where the returned data may be sent.

```js
import { verifyExport } from 'auditweaver';

export function makeTenantExport(context, logger, verificationKeys, mayExport) {
  const exportRows = context.bindExporter(logger, {
    keys: verificationKeys,
    authorize: (identity, request) =>
      mayExport(identity, request.expectedCheckpoint.streamId)
  });

  return async function exportFor(verifiedIdentity, trustedEndpoint) {
    const { content, manifest } = await context.run(verifiedIdentity, () =>
      exportRows({ format: 'json', expectedCheckpoint: trustedEndpoint })
    );
    const verified = verifyExport(content, manifest, {
      keys: verificationKeys, expectedCheckpoint: trustedEndpoint,
      tenantId: verifiedIdentity.tenantId
    });
    if (!verified.valid) throw new Error('Verified export required');
    return { content, manifest };
  };
}
```

The exported JSON contains signed events. Deliver the manifest with it and protect the independent checkpoint separately. If the caller lacks permission, the bound exporter rejects before querying storage. If the endpoint or signatures do not verify, withhold the export and reconcile the stream. [CSV and streaming examples](CLI_AND_EXPORT.md)

## Retention, holds and privacy requests

The event records the retention decision made at capture. Deletion requires a separately authorized maintenance operation. The raw `purgeExpired(cutoff)` acts on the entire configured store and respects holds present at creation. In a PostgreSQL deployment that accepts **later** holds, use the lifecycle registry and its coordinated purge path. Restrict raw deletion rights so a second job cannot bypass that registry. Preserve verification boundaries and independent checkpoints when records expire. [Holds, archival and restoration](LIFECYCLE.md)

For privacy workflows use `context.bindDsrWriter` with the application's authorization decision or record explicit intake/response events with the approved case correlation. Metrics depend on complete pairs within the reporting window. A control report can describe the configured policy, observed evidence and gaps. The host determines applicability, lawful basis and retention requirements for its deployment. [Privacy request and control mapping reference](COMPLIANCE.md)

## CLI in an installed application

Run the local executable with `npx --no-install auditweaver`. The CLI can run trusted host configuration and probe modules. Choose those files from your own reviewed application code.

| Command after `auditweaver` | Use it for |
| --- | --- |
| `doctor`, `coverage` | Check Node/package versions; list the integration coverage shipped in the package. |
| `init`, then `config check ./auditweaver.config.cjs` | Create and validate a CommonJS options factory in the current directory. An existing config is preserved. |
| `policy check ./policy.json` | Validate the policy and inspect its content hash. |
| `schema postgres\|mysql\|mariadb\|mssql` | Print SQL for the chosen storage engine. Supply one name per invocation. |
| `schema outbox\|worker\|policy\|lifecycle` | Print PostgreSQL migrations for the chosen optional component. |
| `schema check ./schema-probe.cjs` | Call a host-provided function returning the database transport's `health()` report. |
| `health ./ready.cjs` | Call a trusted function that returns a boolean readiness result. |
| `verify ./events.json ./manifest.json ./trust.cjs` | Verify exact export bytes, tenant, signatures and the independent checkpoint supplied by the trust module. |

For example, after creating `audit-store.mjs`, save this as `schema-probe.cjs`. Use `npx --no-install auditweaver schema check ./schema-probe.cjs` with the credentials and database you intend to check.

```js
module.exports = async function probe() {
  const { transport, closeStore } = await import('./audit-store.mjs');
  try { return await transport.health(); }
  finally { await closeStore(); }
};
```

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `doctor` passes but the first write fails | Run the schema probe using the application's database/role. Check DDL, table/schema name, MongoDB indexes, TLS and append permission. Test a write and verified read in a disposable environment. |
| Tenant or actor validation fails | Check verified session values, plain data properties and the lifetime of the promise returned to `context.run`. Remove caller-supplied identity fields from bound events. |
| HTTP request succeeded but its event is missing | Check where auth, guards or plugins stopped the request, the hook failure callback, capacity, and whether shutdown drained the recorder. Decide whether the required fact belongs in the business transaction. |
| ORM observation reports success for a rolled-back change | Inspect `operation.phase`. Check the transaction owner's result or its outbox receipt before reporting a committed change. |
| Repeated events or an unknown write outcome | Identify the emitter and correlation/delivery ID. Direct logs use fresh IDs. Reconcile possible commits before retrying and eliminate duplicate business emitters. |
| A query by email or other personal identifier returns nothing | Check the projected field, field allowlist and keyed pseudonym scope. Only the supported indexed fields are queryable. Avoid copying raw personal values into search indexes or logs. |
| Backpressure or stopped audit stream | Inspect `maxPending`, adapter latency and acknowledged writes. Temporary overload and a failed persistence stream require different responses. Reconcile the stored tail after a persistence failure and create a new logger/stream before resuming. |
| Verification or export fails | Check the correct key ID and historical key, tenant, complete ordered sequence, byte-preserved envelope, and trusted checkpoint. Check authorized retention or archival boundaries before treating a gap as tampering. |

For application rollout, exercise an allowed write, a denied request, a database outage and an authorized history read in a test environment. The included [Express/PostgreSQL walkthrough](APPLICATION_INTEGRATION.md) shows expected domain, HTTP and delivery outcomes for that exercise.

## Look up a pseudonym

Use `computeAuditPseudonym` in an authorized server-side investigation. It reproduces a direct logger digest for an exact string. For example, when the original logger used tenant scope, a separate privacy key and `redaction.hashKeys: ['id']`, run this inside the authenticated context that owns the tenant.

```js
const { computeAuditPseudonym } = require('auditweaver');

async function findSubject(bound, trustedTenantId, opaqueId, historicalPrivacyKey) {
  const subjectId = computeAuditPseudonym(opaqueId, {
    purpose: 'subject',
    pseudonymScope: 'tenant',
    tenantId: trustedTenantId,
    privacyKeyId: 'privacy-v1',
    pseudonymizationKey: historicalPrivacyKey
  });
  return bound.query({ subjectId });
}
```

- Match the original key bytes and `hashPrefix` (default `hmac`). Supply exactly one key, a string or a Buffer of at least 32 bytes. Use `integrityKey` only when the original logger derived its privacy key from that signing key. Keep signing keys away from read-only tools.
- In the default `logger` scope omit both tenant and privacy key ID. This scope does not separate tenants or purposes. Tenant scope requires both identifiers and derives a different digest for each purpose.
- Use the exact captured string, 1 to 262,144 UTF-8 bytes. Select `actor`, `subject`, `resource`, `request`, `outcome`, `metadata`, `data` or `consumer_request`. For an actor lookup use `purpose: 'actor'` and query `actorId`. Available query filters are unchanged.
- Only hashed values can match. The helper cannot restore omitted or masked fields, reproduce separate policy transforms or authorize a query. Restrict lookup access, avoid logging search terms and never expose a public digest endpoint. Treat the result as pseudonymous data.

## Optional value scrubbing

Set `redaction: { scrubSecretValues: true }` on `createAuditLogger`. The default is off. Built-in secret field removal and configured pseudonymization still apply. Matching text in ordinary captured values, request text and outcome reasons becomes `[REDACTED]` in full before truncation. The matcher looks for compact three-part JWTs starting with `eyJ`, Bearer credentials of at least eight token characters, common PEM private-key headers and credentials in common database URI schemes. It scans bounded input without parsing tokens or making network requests.

Matching actor, subject and resource identities or types and matches that remain in signed facts or field names cause the call to reject before append. Use opaque references and handle rejection. A placeholder that looks like a credential can also match. Split, encoded or unfamiliar formats can pass. Keep explicit field selection and mandatory denial in place. This setting does not broaden transactional input or change stored evidence.

## Evidence access auditing

Protect a tenant-facing read API with a separate, append-only audit destination. Give the application a narrow, authorized facade. Keep raw loggers, unaudited bindings and database credentials outside the caller's reach.

```js
// source and witness are separate direct AuditLogger instances.
const accessAudit = {
  logger: witness,
  operatorRef: identity => approvedOperatorUuid(identity.actor)
};
const reader = context.bind(source, {
  accessAudit,
  authorize: (identity, filters) => mayRead(identity, filters)
});
const download = context.bindExporter(source, {
  accessAudit, keys, authorize: (identity, request) => mayExport(identity, request)
});
const stream = context.bindStreamExporter(source, {
  accessAudit, keys, authorize: (identity, request) => mayExport(identity, request)
});

await context.run(trustedIdentity, async () => {
  const rows = await reader.query({ limit: 10 });
  return rows;
});
```

Use your authenticated identity mapping to return an approved lower-case opaque UUID, synchronously or via a promise. Set `accessAudit.signal` to cancel the binding cooperatively. Configure the witness with independent keys, appropriate retention and permission to write operator IDs unchanged. Keep its storage and access controls separate. The API rejects reuse of the same logger or transport object. Operators must also prevent two clients from targeting the same underlying destination.

Only these explicitly configured bindings are covered. Direct database reads, raw logger calls, other bindings, archives and reports are outside this hook. Malformed requests, missing context, recursive calls and unusable operator references fail before an attributable operation can start. A query authorizer receives normalized frozen filters. Authorization must return exactly `true`. Existing export verification, tenant binding and checkpoint requirements still apply.

| Stage | Signed outcome and caller behavior |
| --- | --- |
| Authorization rejected or interrupted | `denied` or `error`. No source read. |
| Admitted | Append `unknown` before reading. A failed append blocks the operation. |
| Read or verified export finished | Append `success` before returning the result or manifest. Streaming success means the destination callback resolved. |
| Failed or cancelled during work | Append `failure` and reject. Cancellation is checked between operations and pages and cannot interrupt a running driver call. |
| Terminal append fails | Reject with a generic error. Treat the attempt as unresolved and reconcile independently. No automatic retries. |

The witness must preserve the approved operator UUID. A binding rejects normalized `id` entries in `hashKeys` or `redactKeys`, `maxStringLength` below 36 or `maxObjectKeys` below two. Configure a separate witness with an independently approved privacy policy. The logger validates the normalized operator, tenant, event type and result before persistence. Do not weaken a primary logger's privacy configuration to enable this option.

The last cooperative cancellation check runs after the read or final export callback, immediately before starting the terminal success append. A signal arriving during that append cannot revoke an acknowledged success. Always await the operation inside its trusted context. An expired context still prevents the caller from receiving data. Success records completed access and cannot establish that the caller received the result.

Each operation records `audit.evidence.queried` or `audit.evidence.exported` as `data_access`, tenant, operator and outcome alongside the normal signed envelope. No filters, row content, caller correlation IDs, request details, checkpoint, counts or error strings are copied. Internal export pages generate no extra operations. Concurrent pairs have no shared request ID. These records cannot identify exactly which rows were delivered. A destination may already have received bytes when a later operation fails. Stage output privately and release it only after the promise resolves and the manifest verifies. Do not retry a partial destination blindly.
