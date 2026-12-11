# PostgreSQL lifecycle maintenance primitive

The lifecycle API provides separately authorized, bounded PostgreSQL purge jobs and later-imposed tenant-wide or event-scoped holds. It preserves signed historical events and adds append-only hold, release and run records in a separate ledger. The host application supplies its approved retention rules and archive storage.

## Authorization and deployment

Use a dedicated maintenance pool and application authorization callback. Create the audit table with the existing PostgreSQL schema builder, and apply `buildPostgresLifecycleSchema({ schemaName, registryTable })` through a migration principal. Runtime construction performs no DDL. The callback must explicitly return true for the action and tenant; truthy objects and failed callbacks deny access. Every call requires a nonempty tenant ID; there is no global tenant override or omitted-scope maintenance path.

```js
import { createPostgresLifecycle, buildPostgresLifecycleSchema, verifyEvent } from 'auditweaver';

// Apply this DDL using your separate migration identity, then construct the runtime interface.
const ddl = buildPostgresLifecycleSchema({ schemaName: 'public', registryTable: 'audit_lifecycle' });
const lifecycle = createPostgresLifecycle({
  pool: maintenancePool,
  tableName: 'audit_events',
  registryTable: 'audit_lifecycle',
  authorize: ({ action, tenantId }, authorization) =>
    applicationAuthorizesMaintenance(authorization, action, tenantId),
  verify: event => verifyEvent(event, protectedVerificationKeys)
});
```

The host owns the pool and authorization service. Allowed actions are `hold`, `release`, `purge` and `read_run`. The authorization context is never persisted. The synchronous `verify` callback must return exactly true for a trusted complete signed envelope. A Promise or thrown verifier error fails the batch. Existing HMAC verification grants its key holder signing capability; constrain verification access accordingly.

**All deletion for a managed audit table must use this lifecycle interface and the same registry. Disable direct `transport.purgeExpired()`, logger purge methods, ad hoc SQL deletion and other retention workers while the later-hold registry is in use.** Those routes do not consult this ledger or take its advisory lock. A library advisory lock cannot prevent another database principal from bypassing it. Separate database roles and reviewed job wiring must enforce that restriction. Writers should have append privileges; maintenance requires scoped read/delete on the audit table and read/insert on the ledger; migrations own DDL.

Ledger UPDATE, DELETE and TRUNCATE reject through triggers. Runtime APIs append records rather than editing old evidence. Database owners/superusers can disable triggers, alter tables or insert forged ledger records; deployment privileges, external checkpoints and independent evidence copies remain necessary. This ledger is append-only under its stated controls, rather than cryptographically immutable storage.

## Tenant-wide and event-scoped holds and releases

```js
await lifecycle.placeHold({
  tenantId: 'opaque-tenant-1', holdId: 'review-2026-1',
  reasonCode: 'review', policyVersion: 'retention-v1'
}, authorization);

await lifecycle.releaseHold({
  tenantId: 'opaque-tenant-1', holdId: 'review-2026-1',
  reasonCode: 'review_complete', policyVersion: 'retention-v1'
}, authorization);
```

By default an active hold protects every event for that tenant in the configured target table, across event categories and retention cutoffs. Multiple holds can coexist; all tenant-wide holds must be released before lifecycle purge can delete for that tenant. Supply an optional opaque `eventId` to protect only that existing event. Its complete signed envelope and tenant are verified under the lock before accepting the scoped hold; another tenant's event cannot be selected. A scoped release must repeat the original `eventId` exactly. Active event holds are excluded from candidate deletion while eligible unheld events can still expire. This can represent an authorized temporary per-event exemption, but policy-driven exemption workflows and review obligations are not implemented.

Original signed `retention.legalHold` fields remain effective after registry holds are released. These historical fields are never updated to imply a later hold existed at creation. `blockedByHold` in a run report refers to a tenant-wide hold blocking the entire job; event-scoped holds can instead leave a successful partial eligible batch.

Hold and release IDs/policy/reason labels are bounded opaque references, not free-form evidence text. Repeating the same hold/release with identical content returns its existing evidence; different content under the same reference rejects. A released hold ID cannot be reopened; create a new ID for a new hold. Releasing an unknown hold rejects. Failed or conflicting hold/release transactions return `AUDIT_LIFECYCLE_UNKNOWN` uniformly so the error surface does not leak driver details or whether another tenant's event ID exists.

Hold placement, release and purge acquire the same table-scoped PostgreSQL transaction advisory lock derived from the schema/table. The hold's successful return means its ledger record committed. A hold racing with a purge waits for the lock; when the hold commits first, the later purge observes it and deletes nothing. When purge acquires the lock first, the hold cannot recover already deleted records. Trigger the hold before approving deletion and reconcile ambiguous hold results by repeating the same content/ID; do not interpret an unknown outcome as permission to purge.

## Bounded purge and durable run evidence

```js
const report = await lifecycle.purge({
  tenantId: 'opaque-tenant-1', runId: 'expiry-2026-12-09-1',
  cutoff: '2026-12-09T00:00:00Z', limit: 100,
  reasonCode: 'expiry', policyVersion: 'retention-v1'
}, authorization);
```

Purge requires an explicit timezone/calendar-valid cutoff, positive integer limit of 1–1,000, run ID, policy version and reason code. Omitted/unbounded limits, unknown fields and accessors reject before database access. A cutoff later than the database clock rejects in the locked job transaction and produces failed-run evidence; it cannot prematurely select future expiries. Timeout configuration is bounded: `timeoutMs` defaults to 5,000 and permits 100–30,000; `lockTimeoutMs` defaults to 2,000 and must be within that deadline. Optional `maxEventBytes` defaults to 16 MiB (1–16,777,216) to match `verifyEvent` and `AuditLogger` bounds. Authorization, pool acquisition and individual database waits are bounded; server lock/statement timeouts are also set transaction-locally. The fixed query count and bounded batch constrain each invocation; callers schedule subsequent jobs explicitly. Host pool/network timeouts should also be configured.

A `run_started` record commits before deletion. The batch then reacquires the shared lock, checks all active tenant holds, locks candidate rows and verifies their complete envelopes. Signed tenant, event ID, legal-hold and expiry values must agree with the intended deletion scope even if unsigned selection indexes have been tampered with. A validation failure rolls back the batch. Creation-time holds are always skipped.

Deletion and `run_succeeded` evidence commit in the same transaction. The report records the tenant/target/cutoff, limit, policy/reason, run ID, hold blocking status, deletion count and bounded boundary manifest. Each removed record contributes event ID, stream ID, sequence, hash and predecessor hash; no event payload, actor or subject is copied into the lifecycle evidence. A count equal to the limit sets `mayHaveMore`, which is a possible-continuation signal rather than proof another eligible row exists. The job does not claim a complete dataset snapshot while new writers append concurrently.

Repeat an identical run ID/input to retrieve its terminal result without deleting a second batch. A changed cutoff/limit/policy under the same run ID rejects. If a process stops after `run_started` but before a terminal transaction, repeating the same job can continue: deletion cannot have committed without its terminal record. After an uncertain commit response, the interface reacquires the shared lock and reconciles terminal evidence before reporting failure. If reconciliation itself is unavailable, `AUDIT_LIFECYCLE_UNKNOWN` requires operator review/retry with the same run identity; no success or definite rollback is fabricated.

A failed batch rolls back deletion and writes `run_failed` in a separate transaction with a generic category and bounded SQLSTATE code. Raw driver messages, SQL parameters, stacks and original event payloads are omitted. The caller receives `AUDIT_LIFECYCLE_FAILED` with its sanitized report. Failure to record/reconcile a terminal result produces `AUDIT_LIFECYCLE_UNKNOWN`; alert through a sanitized host channel. This does not promise evidence when the entire database is unavailable or process death prevents a failure record.

Use authorized `getRun({ tenantId, runId }, authorization)` to read the at-most-start-plus-terminal evidence records for a run. The append-only ledger and unique indexes reject multiple start/terminal identities. Run evidence is local to the backend; export/checkpoint it independently as required.

## Verification boundaries

Deletion necessarily breaks continuity across removed stream positions. The manifest records removed boundaries for review; it does not turn a gapped stream into a valid contiguous chain or become a separately trusted checkpoint merely because it shares the audit database. Preserve independently trusted checkpoints and approved retained-segment/backup/export procedures before deleting. Reports do not erase backup/export copies or application source data.



The logger validates event/category retention rules and conflicting priorities before capture. An authorized tenant or per-event hold can defer deletion until a recorded release. Organizations own their exemption decisions, scheduled reviews and downstream backup expiry. The lifecycle fixture exercises a hold, local archive readback, purge, suffix verification across key rotation and isolated historical restore.

## Approval, archival and restoration

For a tenant adopting archival before expiry, an authorized operator obtains the case or retention decision, checks active tenant and event holds, and captures the independent terminal checkpoint and signing key IDs. Use a tenant-bound stream export into a restricted staging destination. Persist the complete signed envelopes, verified export manifest, immutable object/version reference, retention schedule, deletion approval and independent checkpoint together under the archive's own access and expiry rules. Compare the stored digest after reading the object back. Keep backup copies, replicas and restored data under the same approved lifecycle.

Only after the archive has a durable receipt, record it with the approval and invoke the coordinated PostgreSQL purge using a new run ID and a bounded limit. Reconcile the run ID after a timeout. Preserve the deletion boundaries with the protected checkpoint. Test a restore into isolated storage and verify the original bytes and chain from the previous checkpoint to the trusted final checkpoint before permitting evidence access. The host owns the archive sink, restore authorization and link from its receipt to the maintenance run. Automated cloud archival is outside this module.

Use `context.bindArchiver(logger,{keys,authorize,destination})` to connect an archive destination. Supply a stable run ID with each stream export request. The host destination implements `begin(runId)`, then async `write(chunk)`, `commit(manifest)` and `abort()`. A valid commit returns the run ID, matching SHA-256 and opaque object version. Opening the destination follows tenant authorization and prefix verification. A staging failure aborts the temporary object. An ambiguous commit requires lookup by run ID before retrying. The archive writer does not invoke purge.
