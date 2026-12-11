# PostgreSQL outbox delivery worker

`createPostgresOutboxWorker` delivers the [restrictive prepared intents](OUTBOX.md) to an audit table **in the same authoritative PostgreSQL database**. Its delivery transaction commits the signed audit event, succeeded receipt and stream-head advancement together. A database row lock serializes one stream across worker instances; this is actual transactional ownership, not a separate read-last/insert pattern.

This is one deliberately narrow delivery contract. It does not cover remote sinks, another PostgreSQL database, fan-out, external queues, object archives, distributed business transactions or transactions started by application code. It starts no background thread, timer or telemetry. The host schedules finite `runOnce()` calls and manages driver/database timeouts.

## Setup and public API

Apply the capture outbox schema, the existing PostgreSQL audit schema, and `buildPostgresOutboxWorkerSchema({schemaName, progressTableName, streamTableName})` using a migration role. Names use the restricted SQL-identifier validator. The worker schema contains durable per-delivery claims/progress and per-stream heads. Schema creation is explicit and does not migrate incompatible existing tables.

```js
const worker = createPostgresOutboxWorker({
  pool, schemaName: 'application_audit',
  outboxTableName: 'audit_outbox', auditTableName: 'audit_events',
  progressTableName: 'outbox_progress', streamTableName: 'outbox_streams',
  streamId: persistedWorkerStreamId,
  integrityKey: Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64'),
  keyId: 'audit-2026-01', serviceName: 'accounts-api', environment: 'production',
  retentionDays: 180, retentionPolicyVersion: 'retention-v3',
  maxEvents: 100, maxBytes: 262144, maxAttempts: 5,
  baseDelayMs: 100, maxDelayMs: 30000,
  leaseMs: 30000, maxElapsedMs: 86400000,
  statementTimeoutMs: 10000, lockTimeoutMs: 5000
});
const result = await worker.runOnce();
await worker.close();
```

`streamId` is an application-persisted lowercase UUID. Retention is explicitly configured; the example is an operational choice, not a legal rule. The signing key is copied to private closure state and requires at least 32 bytes. Use a strong random key, privately held, and keep key IDs free of secrets. The pool must connect to the authoritative writer database; reading from replicas or routing transactions across different primaries invalidates this contract.

`runOnce()` returns a frozen `{succeeded, retried, quarantined, unknown, bytes, receipts}` report. A succeeded receipt is `{deliveryId, status: 'succeeded', attempts, eventId, eventHash, streamId, sequence}`. Pending/quarantined receipts contain `{deliveryId, status, attempts, nextAttemptAt, code}`; codes are fixed non-sensitive categories. `retried` counts pending receipts, including a pending claim now owned by another worker. `unknown` means no reliable final receipt could be established. Unknown results are observable, not silently treated as delivered.

`reconcile(deliveryId)` obtains source/progress row locks using a fresh transaction and verifies succeeded progress against the exact signed event and minimized prepared content. It returns the receipt or `not_observed`; it never fabricates a delivered event when source/progress is missing. This is an infrastructure recovery API. Restrict worker and raw pool access to separately authorized code; it is not the tenant-facing query/export interface.

Only one run is admitted per worker instance. Another concurrent call rejects with backpressure rather than queuing in memory. `close()` refuses new runs and drains the active one; it does not close the host pool. Database/process work may remain uncertain when a connection or driver fails, and must be reconciled. Optional `statementTimeoutMs` and `lockTimeoutMs` (1 ms–one day) apply transaction-local PostgreSQL deadlines via bound `set_config` calls after `BEGIN`. Configure host pool, connection and idle-transaction timeouts as well; no JavaScript timeout can make a committed database transaction uncommit.

## Claims, retry and crash boundaries

A claim transaction locks the source row, validates its canonical envelope/content hash, and persists a finite lease token, attempt count, first-attempt time and immutable prepared unsigned event. The claim commits before delivery starts. A crashed worker therefore leaves a durable attempt and expiring claim. After expiry another worker may claim it; a changed token prevents stale workers from starting delivery. A worker already holding the source/progress locks serializes competing claims until that transaction completes.

Delivery locks the source/progress rows, checks the current token, locks the configured stream head and verifies its last signed event. It then inserts the signed event, advances the head and writes succeeded progress on that same client/transaction. A rolled-back delivery does not advance the persistent head or leave a signed event/progress success. Duplicate event IDs compare the complete minimized prepared content and verify signatures; different content is an error. Existing matching events can reconcile succeeded progress only when they agree with the owned stream and its persisted state.

After a lost `COMMIT` acknowledgement, the client is discarded. A fresh source/progress row lock waits for the earlier conflicting transaction to resolve. Succeeded progress is accepted only after the exact signed event verifies. Otherwise, a confirmed pending claim can be scheduled again under the same database's authoritative transaction rules. If reconciliation cannot complete, the run reports unknown and leaves the durable claim for recovery. No cross-database commit or network-delivery guarantee is inferred from this mechanism.

The worker persists the unsigned event before delivery, including its creation time, occurrence time, event ID, retention and minimized identity. Restarts/retries reuse that content. A temporary logger with an append callback that performs no persistence applies the existing normalization/privacy/retention rules; its private scratch stream is discarded. Only the worker's final envelope is signed for its durable stream, and only the PostgreSQL delivery transaction advances that stream's persisted head. Assignment of sequence/previous hash occurs under the stream lock. A rolled-back signature is never exposed as an acknowledged event or sent to an external sink.

The signed event ID equals the stable delivery ID. The event preserves approved actor/tenant/correlation and source occurrence time. The operation remains a statement observation with the original explicit result; version-1 events use fixed metadata to record that its capture transaction committed. This avoids turning a committed capture transaction into a claim that an authorization denial, failed attempt or unknown original operation became a successful business change. No request bodies, values, driver messages or new free-text metadata are introduced.

For version-2 policy-bound intents, configure a branded `policyResolver` from `createPostgresOutboxPolicyResolver`. Before leasing any transaction client the worker calls its `ready()` method to preload authorized immutable history; resolver calls while processing do not acquire another connection. It resolves the captured revision and checks the exact decision hash, then includes that historical decision in the signed event. It never substitutes the current active policy. Version-2 metadata/data stay null because capture facts offer no projected-value channel; the worker does not add generated metadata after that policy decision. A newly captured revision absent from the preloaded view produces an unknown/retriable boundary and refresh on the next run, rather than a false invalid-source quarantine. Invalid references or conflicting decisions fail closed. Prepared/signed snapshots are bounded to 128 KiB so allowed policy explanations retain their complete rule IDs/paths; sensitive removed values are never part of those explanations.

Retries use exponential delay capped by `maxDelayMs`; there is no automatic background retry loop. Attempts are persisted before delivery and bounded by `maxAttempts`; elapsed time is bounded from the first claim. Exhausted, invalid, conflicting or corrupted jobs become quarantined with fixed codes. A caught driver error or a foreign error using a project-looking code cannot insert arbitrary text into progress. If the database cannot record a retry/quarantine, the result is unknown and the lease remains the recovery boundary.

## Bounds and limits

Default run bounds are 100 admissions and 256 KiB, with maxima of 1,000 and 16 MiB. The byte budget conservatively includes the prepared event plus signing-envelope allowance. Retry attempts are 1–100. Delay values are positive and at most one day; leases are 100 ms–one day. Maximum elapsed time is 100 ms–365 days. Lower deployments should set limits based on measured workloads and driver timeout behavior.

These worker bounds limit work admitted per transaction/run and per delivery attempt. They do **not** themselves impose a global maximum count/bytes on the PostgreSQL backlog or delete captured records. Configure the capture manager's optional retained-source quotas to bound canonical source count/bytes, and require all producers to use that configured path. Delivered replay identities remain part of retained capacity. Monitor physical storage growth and set an authorized retention policy for capture and progress records. Do not delete primary capture identities while continuing to claim lifetime replay suppression. A worker has no in-memory fallback during storage outages.

Prepared events are restricted to the capture format, snapshotted before persistence and checked against the exact normalization/configuration on recovery. Changing service/environment/retention configuration for existing pending jobs can invalidate their prepared content and quarantine them; do not silently regenerate historical prepared events under a new policy. Use reviewed migration/version decisions. Change streams for key rotation, keep keys required for retained event verification and preserve independent checkpoints. A key holder can forge HMAC evidence; a privileged database writer can rewrite unsigned source/progress/head state.

Automatic audit retention, later holds, quarantine reset, archival and deletion of source/progress rows are not implemented here. Keep source, progress, audit envelopes and stream heads consistent under backup/restore. Deleting a head event while retaining its head causes subsequent work to fail closed. Independent checkpoints and an inventory of streams remain necessary to detect truncation, especially when administrators can alter all database tables.
