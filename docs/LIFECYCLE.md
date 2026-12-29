# PostgreSQL lifecycle maintenance primitive

A registered event can use occurrence-based expiry and arrive past its signed deadline. Keep holds and explicit deletion authorization in force. See [delivery checks](DELIVERY_CHECKS.md).

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md). Use `protectOutbox: {}` to exclude retained delivery identities and active worker heads from managed purge, `compactOutbox(...)` to retire delivered outbox/progress rows past their replay window, and `singleTenant: true` for single-tenant deployments without `tenant_id`.

The lifecycle API provides separately authorized, bounded PostgreSQL purge jobs and later-imposed tenant-wide or event-scoped holds. It preserves signed historical events and adds append-only hold, release and run records in a separate ledger. The host application supplies its approved retention rules and archive storage.

## Authorization and deployment

Use a dedicated maintenance pool and application authorization callback. Create the audit table with the existing PostgreSQL schema builder, and apply `buildPostgresLifecycleSchema({ schemaName, registryTable })` through a migration principal (or `buildPostgresLifecycleMigration({ schemaName, registryTable, fromVersion: 1, lockTimeoutMs })` **once** to upgrade an existing v1 ledger—the migration enforces `READ COMMITTED` isolation, fences concurrent writers with `ACCESS EXCLUSIVE` before taking its fresh collision inventory, fails closed if the table is already v2 or if any existing row uses legacy sentinel tenant IDs `'__single_tenant__'` or `'__outbox__'` in either `tenant_id` or `evidence_json`, and drops the `scope_kind` column default after backfill so resumed `0.0.3` clients fail closed instead of inserting unscoped rows). Runtime construction performs no DDL. Every lifecycle transaction enforces `BEGIN ISOLATION LEVEL READ COMMITTED` before acquiring its advisory lock so committed holds are always visible even when session defaults use `REPEATABLE READ` or `SERIALIZABLE`. The callback receives `{ action, scopeKind, tenantId }` (with `scopeKind` strictly `'tenant'`, `'single_tenant'`, or `'outbox'`, and optional `includeLegacyUnaged: true` on legacy compaction) and must explicitly return true; truthy objects and failed callbacks deny access. Multi-tenant deployments require a nonempty `tenantId` (`scopeKind: 'tenant'`) on every hold/release/purge/read call; set `singleTenant: true` (`scopeKind: 'single_tenant'`, `tenantId: null`) when managing an isolated single-tenant audit table whose events store `tenant_id IS NULL`. Global outbox compaction and `getCompactionRun` operate exclusively under `scopeKind: 'outbox'`, `tenantId: null` and never overlap with named tenants.

### Upgrading a v1 (0.0.3) lifecycle ledger and safe recovery

1. **Quiesce v1 maintenance, back up first, and inventory collisions (read-only).** Stop or drain scheduled `0.0.3` lifecycle jobs and prevent old `0.0.3` clients from resuming against the upgraded table. Take a verified database snapshot (alongside independent hold/run inventory and external stream checkpoints) before DDL and run:
   ```sql
   SELECT record_id, target_table, tenant_id, kind, hold_id, run_id, event_id, created_at
   FROM "public"."audit_lifecycle"
   WHERE tenant_id IN ('__single_tenant__', '__outbox__')
      OR (evidence_json::json->>'tenantId') IN ('__single_tenant__', '__outbox__')
   ORDER BY created_at ASC;
   ```
   If any rows return, do not run the in-place migration: classify each row under operator review, migrate verified records to a fresh v2 `registryTable`, and retain the original append-only table intact.
2. **Apply `buildPostgresLifecycleMigration({ schemaName, registryTable, fromVersion: 1, lockTimeoutMs: 5000 })` once on a direct endpoint in `READ COMMITTED` isolation.**
   - Run the generated SQL inside an explicit `BEGIN ISOLATION LEVEL READ COMMITTED` transaction (unsafe `REPEATABLE READ` or `SERIALIZABLE` session or role defaults are rejected before locking or altering the table).
   - Set a bounded `lockTimeoutMs` (`100–30000` ms, or `SET LOCAL lock_timeout`) so the migration cannot wait indefinitely behind an open transaction. The migration acquires `LOCK TABLE ... IN ACCESS EXCLUSIVE MODE` **before** taking a fresh `READ COMMITTED` collision inventory snapshot and holds that lock through cutover, so any already-open v1 transaction must commit or roll back first and cannot insert `'__single_tenant__'` or `'__outbox__'` past the check. If `lock_timeout` expires (`SQLSTATE 55P03`), `ROLLBACK`, resolve the blocking transaction, and retry.
   - After backfilling `scope_kind = 'tenant'` on existing rows, the migration immediately runs `ALTER TABLE ... ALTER COLUMN scope_kind DROP DEFAULT`. Any stale `0.0.3` v1 client that later attempts `placeHold`, `releaseHold`, or `purge` (which omits `scope_kind`) fails closed with `NOT NULL` violation (`SQLSTATE 23502`) rather than writing unscoped v1 rows into a v2 ledger.
   - Historical `evidence_json` bytes are never edited. After upgrade, v2 normalizes only recognized, unambiguous legacy v1 (`0.0.3`) tenant-scoped evidence shapes in memory against validated ledger columns (`scope_kind = 'tenant'`, non-null non-sentinel `tenant_id`), while rejecting contradictory or malformed history. Migrated tenant-wide and event-specific holds can be replayed idempotently, released cleanly, and followed by eligible purges; `getRun()` continues to return the untouched historical `evidence` bytes.
3. **Uncommitted DDL rollback vs. post-commit forward recovery and backup restores.**
   - **Uncommitted DDL rollback:** If the migration transaction fails (for example `55P03` lock timeout, unsafe isolation, already-v2 check, or sentinel collision) or is aborted before `COMMIT`, execute `ROLLBACK`. The v1 ledger, indexes, and all committed v1 rows remain completely unchanged.
   - **Post-commit recovery (forward recovery only):** Once the v1→v2 migration commits, **never** roll back by restoring a pre-migration snapshot — even if every row in `audit_lifecycle` still has `scope_kind = 'tenant'`. Any tenant-wide hold, event-scoped hold, release, or lifecycle run committed after the snapshot also carries `scope_kind = 'tenant'`, so rewinding to a pre-migration backup silently discards subsequently registered holds and allows an authorized purge on the restored copy to delete protected evidence. Use **forward recovery** on the live database, keep historical append-only ledger rows untouched, and deploy corrected v2 maintenance binaries rather than downgrading schema.
   - **Mandatory post-restore purge gate:** After **any** backup restoration or point-in-time recovery (whether logical `pg_dump`/`pg_restore`, managed cloud point-in-time branch restore, or migration incident response), **Keep `lifecycle.purge()` disabled** (and keep `lifecycle.compactOutbox()` disabled, for example by denying `action === 'purge'` and `action === 'compact_outbox'` in the host authorization gate until continuity passes). Before re-enabling deletion, reconcile the restored ledger, `audit_policy_history`, outbox/progress/stream tables, and signed events against independent off-host evidence (for example via `capturePostgresContinuityReference` and `comparePostgresContinuityReferences` in `examples/postgres-assertions.cjs`) to confirm that no intervening holds, releases, runs, policy revisions, or audited writes were lost. Do **not** equate matching `verifyPostgresSnapshot()` signatures or reinstated active holds alone with a complete ledger: an older backup can verify every signed event identically while omitting a subsequent hold or policy revision, and re-registering missing active holds assigns new `record_id` values without reconstructing missing historical release or run records. Verify full ledger continuity (`record_id`, `kind`, and `evidence_json` digest) alongside `audit_policy_history`, signed-event checkpoints, queue-repair convergence (`missing === 0 && stale === 0 && !mayHaveMore` when using `protectOutbox`), and business state, never edit or delete historical ledger rows, and re-enable `lifecycle.purge()` only after full continuity verification succeeds.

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

The host owns the pool and authorization service. Allowed actions are `hold`, `release`, `purge`, `read_run` and (when `protectOutbox` is configured) `compact_outbox` and `read_compaction_run`. The authorization context is never persisted. The synchronous `verify` callback must return exactly true for a trusted complete signed envelope. A Promise or thrown verifier error fails the batch. Existing HMAC verification grants its key holder signing capability; constrain verification access accordingly.

**All deletion for a managed audit table must use this lifecycle interface and the same registry. Disable direct `transport.purgeExpired()`, logger purge methods, ad hoc SQL deletion and other retention workers while the later-hold registry is in use.** Those routes do not consult this ledger or take its advisory lock. A library advisory lock cannot prevent another database principal from bypassing it. Separate database roles and reviewed job wiring must enforce that restriction. Writers should have append privileges; maintenance requires only `SELECT, DELETE` on `audit_events` (no `UPDATE` is needed because holds and purges are serialized by the table-scoped advisory lock) and `SELECT, INSERT` on the ledger (plus `SELECT, DELETE` on `audit_outbox` and `outbox_progress`, and `SELECT` on `audit_outbox_queue` and `outbox_streams`, when using `protectOutbox` and `compactOutbox`); migrations own DDL.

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

A `run_started` record commits before deletion. The batch then reacquires the shared lock, checks all active tenant holds, selects candidate rows (using index-backed `NOT EXISTS` checks when `protectOutbox` is configured) and verifies their complete envelopes. Signed tenant, event ID, legal-hold and expiry values must agree with the intended deletion scope even if unsigned selection indexes have been tampered with. A validation failure rolls back the batch. Creation-time holds are always skipped.

When `protectOutbox` is configured, call `lifecycle.compactOutbox({ runId, cutoff, limit, reasonCode, policyVersion }, authorization)` to retire old `succeeded` transactions from `outbox_progress` and `audit_outbox`. Compaction is **whole-transaction atomic**: a `transaction_id` is retired only when every sibling capture in that transaction is `succeeded`, aged past `cutoff`, absent from `audit_outbox_queue`, and not referenced by any live stream head in `outbox_streams`. Multi-event transactions are never split across `limit` boundaries: if the next eligible transaction exceeds the remaining `limit`, compaction stops with `mayHaveMore: true`. If a pass returns `compactedCount === 0 && mayHaveMore === true`, stop looping with the same `limit` and raise `limit` within the approved bound (`1–1000`) so the multi-event transaction can retire atomically without stalling later work. For pre-upgrade `0.0.3` historical successes whose `delivered_at` is `NULL` (counted in `worker.metrics().unagedSucceeded`), default compaction leaves them untouched without fabricating delivery timestamps; operators may opt in explicitly via `includeLegacyUnaged: true` (separately surfaced to `authorize` and recorded in ledger evidence), which evaluates `o.captured_at <= cutoff` while preserving all whole-transaction, queue, and stream-head protections. Read compaction run history via authorized `lifecycle.getCompactionRun({ runId }, authorization)` (`action: 'read_compaction_run'`, `scopeKind: 'outbox'`, `tenantId: null`). Once compacted, eligible expired `audit_events` can be archived and purged via `lifecycle.purge(...)`. Removing delivered outbox/progress rows ends replay/reconciliation protection for those retired transactions.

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

## PostgreSQL protected purge performance

With `protectOutbox`, selection compares canonical UUID text to event IDs under bytewise collation and excludes retained source identities before checking delivery progress, stream heads and holds. The limit follows all exclusions. Only candidate envelopes are fetched for signature, tenant and expiry verification. This uses the existing schema and permissions. Large retained tables can still require a full scan or temporary storage for a join. Check query plans, transaction deadlines and disk capacity before increasing maintenance batch sizes.
