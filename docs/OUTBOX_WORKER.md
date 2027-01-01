# PostgreSQL outbox delivery worker

Check pending revisions with `registryCompatibility: 'strict'` or enable registry-only retention. Both pause valid configuration mismatches before leasing. See [delivery checks](DELIVERY_CHECKS.md).

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md). Upgrade existing tables before starting this worker.

`createPostgresOutboxWorker` delivers the [restrictive prepared intents](OUTBOX.md) to an audit table **in the same authoritative PostgreSQL database**. Its delivery transaction commits the signed audit event, succeeded receipt and stream-head advancement together. A database row lock serializes one stream across worker instances; this is actual transactional ownership, not a separate read-last/insert pattern.

This is one deliberately narrow delivery contract. It does not cover remote sinks, another PostgreSQL database, fan-out, external queues, object archives, distributed business transactions or managing a caller’s transaction. It starts no background thread, timer or telemetry. The host schedules finite `runOnce()` calls and manages driver/database timeouts.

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
  maxEvents: 100, groupSize: 32, maxBytes: 262144, maxAttempts: 5,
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

A run can claim up to `groupSize` (default 32, configurable 1–64) new events per transaction from the active queue table (`audit_outbox_queue`), within the remaining `maxEvents` and `maxBytes` budgets. The worker selects the lowest eligible unlocked capture positions and checks progress again under source locks (in deterministic `delivery_id` order). Completed and quarantined IDs are removed from `audit_outbox_queue` atomically so candidate selection remains $O(\log \text{pending})$ regardless of retained outbox history. It persists a separate token, expiry, attempt count, first-attempt time and minimized unsigned event for each eligible delivery. That transaction commits before signing begins. A crash leaves durable attempts and expiring claims. Set `groupSize: 1` or `maxEvents: 1` for one event per transaction. Existing attempts, configurations with `maxAttempts: 1` and leases shorter than one second use individual delivery.

Delivery locks each source and progress row, checks its token and lease, revalidates the source against the registry and compares its digest and exact prepared bytes with the current claim. Unchanged ordinary events reuse the validated string for this attempt only. Policy-bound events also repeat the historical decision check. On restart, retry or reconciliation the worker regenerates and checks the expected content from the source. No cross-run payload cache is kept.

The worker locks and verifies the signed predecessor and duplicate-ID precheck once per group in a consolidated query (issuing the genesis `outbox_streams` insert only once per stream and falling back to a fresh post-lock read if PostgreSQL `READ COMMITTED` EvalPlanQual observes a concurrent head update). Each event receives its own sequence, previous hash and HMAC. One bound insert appends the events, and one atomic writable CTE advances the stream head, records all individual succeeded receipts, and removes the delivered IDs from `audit_outbox_queue` in the same transaction. A short insert, stream-head mismatch, or short receipt count rolls back the entire group atomically. Checked-out pool clients attach a temporary `'error'` listener for the duration of the checkout so a real mid-transaction TCP interruption surfaces as a reconciled or `unknown` worker error rather than an uncaught client error event. When duplicate IDs or a record-specific validation problem require isolation, the worker rolls back before any append and checks each claim separately. An existing event must verify and match the complete prepared content and the owned stream before it can count as delivered.

A failed database write affects the whole group. Each pending member consumes one attempt and follows its own backoff and retry budget. Retries run separately so one bad row cannot repeatedly block its peers. Stream-head and key validity are verified in a single snapshot-consistent join (`outbox_streams` + `audit_events`) both in `worker.health()` (returning `{ reachable, workerReady, ready }`, with `ready: false` on genuine mismatch) and before claiming work in `runOnce()`, so legitimate concurrent stream advancement plus expiry of a former head never suspends a healthy worker. If a genuine stream-head or key mismatch (`AUDIT_WORKER_STREAM_INVALID`, such as rotating `keyId` without allocating a fresh `streamId` or tampering with the current stream head) is detected, the worker latches a stream fault, suspends further claims without burning per-row retry budgets or quarantining innocent rows across repeated `runOnce()` polls, and reports `unknown: 1` so supervision halts for operator reconciliation. During a lost claim reply, `unknown` counts uncertain admissions when their number is known. Check leases before intervening. A single run may span several transactions and is never one atomic unit. Applications using custom database triggers should test multi-row statements, lock duration and PostgreSQL deadlines under load.

For post-restore or trigger-drift recovery, use authorized `worker.repairQueue(credentials, { limit = 250, dryRun = false })` on a worker with finite `lockTimeoutMs` and `statementTimeoutMs`, which returns `{ missing, repaired, stale, pruned, mayHaveMore, dryRun }`. It runs bounded candidate discovery followed by canonical `audit_outbox` → `outbox_progress` `FOR UPDATE SKIP LOCKED` revalidation, non-locking confirmation of skipped eligible rows, and least-privilege queue-row contention handling (`q.xmax` + `pg_catalog.pg_locks` pre-check in both `dryRun` and write modes without requiring `UPDATE` on `audit_outbox_queue`, plus a bounded savepoint `lock_timeout` fallback capped at `<= 25 ms` per delete attempt under one shared budget of at most 16 timed-out queue `DELETE` attempts — bulk and individual combined — across both phases of one call, with a fresh budget on each subsequent call). Once the shared 16-timeout budget is exhausted, remaining candidates (including unlocked entries behind locked rows) defer to a later pass with `mayHaveMore: true`; per-lock timeouts do not impose a whole-call wall-clock deadline. It tracks distinct stale queue identities across both phases so rechecked blockers are never double-counted, rechecks stale entries under lock before pruning (so concurrently recovered `pending` items are never removed), prunes stale/orphan `capture_order` blockers before inserting missing eligible queue entries, and preserves `prepared_json`, retry counters, and active leases. `missing` counts discovered eligible unqueued rows (unlocked plus confirmed locked), `repaired` counts inserted rows (`0` on `dryRun`), `stale` counts distinct discovered stale/orphan/mismatched queue identities (unlocked plus skipped/deferred), `pruned` counts distinct deleted stale rows (`0` on `dryRun`), and `mayHaveMore` is `true` whenever a phase hit `limit`, skipped or deferred a locked/budget-exhausted candidate, pruned a Phase-2 wrong-order active blocker needing re-enqueue, or left an insertion unresolved. Serialize repair passes, distinguish skipped/deferred work (`mayHaveMore: true`) from confirmed rollback (`AUDIT_WORKER_DELIVERY_FAILED`) and uncertain commit (`AUDIT_WORKER_COMMIT_UNKNOWN`), stop looping and escalate if `repaired === 0 && pruned === 0 && mayHaveMore === true`, and require a clean final `dryRun` (`missing === 0 && stale === 0 && !mayHaveMore`) plus `verifyPostgresSnapshot()` rather than relying on `!mayHaveMore` or aggregate counts alone. See the [post-restore recovery runbook](TRANSACTIONAL_OPERATIONS.md#post-restore-trigger-repair-and-queue-recovery-runbook).

After a lost `COMMIT` acknowledgement, the client is discarded. A fresh source/progress row lock waits for the earlier conflicting transaction to resolve. Succeeded progress is accepted only after the exact signed event verifies. Otherwise, a confirmed pending claim can be scheduled again under the same database's authoritative transaction rules. If reconciliation cannot complete, the run reports unknown and leaves the durable claim for recovery. No cross-database commit or network-delivery guarantee is inferred from this mechanism.

The worker persists the unsigned event before delivery, including its creation time, occurrence time, event ID, retention and minimized identity. Restarts/retries reuse that content. A temporary logger with an append callback that performs no persistence applies the existing normalization/privacy/retention rules; its private scratch stream is discarded. Only the worker's final envelope is signed for its durable stream, and only the PostgreSQL delivery transaction advances that stream's persisted head. Assignment of sequence/previous hash occurs under the stream lock. A rolled-back signature is never exposed as an acknowledged event or sent to an external sink.

The signed event ID equals the stable delivery ID. The event preserves approved actor/tenant/correlation and source occurrence time. The operation remains a statement observation with the original explicit result; version-1 events use fixed metadata to record that its capture transaction committed. This avoids turning a committed capture transaction into a claim that an authorization denial, failed attempt or unknown original operation became a successful business change. No request bodies, values, driver messages or new free-text metadata are introduced.

For version-2 and version-3 policy-bound intents, configure a branded `policyResolver` from `createPostgresOutboxPolicyResolver`. Before leasing any transaction client the worker calls its `ready()` method to preload authorized immutable history; resolver calls while processing do not acquire another connection. It resolves the captured revision and checks the exact decision hash, then includes that historical decision in the signed event. It never substitutes the current active policy. Policy-bound metadata/data stay null because capture facts offer no projected-value channel; the worker does not add generated metadata after that policy decision. A newly captured revision absent from the preloaded view backs off within the attempt budget and refreshes on the next run. Invalid references or conflicting decisions fail closed. Prepared/signed snapshots are bounded to 128 KiB so allowed policy explanations retain their complete rule IDs/paths; sensitive removed values are never part of those explanations.

Retries use exponential delay capped by `maxDelayMs`; there is no automatic background retry loop. Attempts are persisted before delivery and bounded by `maxAttempts`; elapsed time is bounded from the first claim. Exhausted, invalid, conflicting or corrupted jobs become quarantined with fixed codes. A caught driver error or a foreign error using a project-looking code cannot insert arbitrary text into progress. If the database cannot record a retry/quarantine, the result is unknown and the lease remains the recovery boundary.

## Bounds and limits

Default run bounds are 100 admissions and 256 KiB, with maxima of 1,000 and 16 MiB. The byte budget conservatively includes the prepared event plus signing-envelope allowance. Retry attempts are 1–100. Delay values are positive and at most one day; leases are 100 ms–one day. Maximum elapsed time is 100 ms–365 days. Lower deployments should set limits based on measured workloads and driver timeout behavior.

These worker bounds limit work admitted per transaction/run and per delivery attempt. They do **not** themselves impose a global maximum count/bytes on the PostgreSQL backlog or delete captured records. Configure the capture manager's optional retained-source quotas to bound canonical source count/bytes, and require all producers to use that configured path. Delivered replay identities remain part of retained capacity. Monitor physical storage growth and set an authorized retention policy for capture and progress records. Do not delete primary capture identities while continuing to claim lifetime replay suppression. A worker has no in-memory fallback during storage outages.

Prepared events are restricted to the capture format, snapshotted before persistence and checked against the exact normalization/configuration on recovery. Changing service/environment/retention configuration for existing pending jobs can invalidate their prepared content and quarantine them; do not silently regenerate historical prepared events under a new policy. Use reviewed migration/version decisions. Change streams for key rotation, keep keys required for retained event verification and preserve independent checkpoints. A key holder can forge HMAC evidence; a privileged database writer can rewrite unsigned source/progress/head state.

Recovery is explicit and authorized. Automatic deletion and archival of source/progress rows are outside the worker. Keep source, progress, audit envelopes and stream heads consistent under backup/restore. Deleting a head event while retaining its head causes subsequent work to fail closed. Independent checkpoints and an inventory of streams remain necessary to detect truncation, especially when administrators can alter all database tables.

## Supervised polling

`runAuditWorker(worker, options)` starts only when called. Import it and `summarizeQuarantine` from `auditweaver`. Keep the worker and its pool under one owner. For a complete executable see [the reference worker](../examples/worker/run.cjs).

```js
const controller = new AbortController();
const stop = () => controller.abort();
process.once('SIGTERM', stop);
try {
  await runAuditWorker(worker, {
    signal: controller.signal,
    idleBaseMs: 1000, idleMaxMs: 30000,
    exitOnQuarantine: true,
    onBatch: counts => recordCounts(counts)
  });
} finally {
  process.removeListener('SIGTERM', stop);
  try { await worker.close(); } finally { await pool.end(); }
}
```

Use `{ once: true }` for one batch. Continuous mode requires an AbortSignal. By default startup checks readiness once. [Bounded startup recovery](SCALABILITY.md#recover-an-oversized-startup-queue) can drain ordinary batches after confirmed active overflow, then recheck readiness. Only one loop may supervise the same worker instance. Do not call `runOnce` independently while it runs. The observer receives frozen `succeeded`, `retried`, `quarantined` and `unknown` counts. Keep it bounded. Delays double on idle batches up to the maximum and reset on success. The defaults above are in milliseconds, with integer bounds 1 to 3,600,000. Aborting stops new polls, wakes sleeping loops and drains work already started, including the observer. The caller closes resources.

Failed readiness, batch or observer errors and unknown delivery reject the loop. Investigate before restarting. Quarantine stops the loop only with `exitOnQuarantine: true`. The helper adds no retries to durable worker policy. It does not reconcile or recover rows automatically.

`await summarizeQuarantine(worker, credentials, 25)` uses the existing inspection authorization on each call. It returns `sampled`, summed `attempts` and `recoveries`, and `limitReached`. Choose 1–100 rows, default 25. A full sample alone cannot establish the total or prove another row exists. Use worker metrics for totals and authorized inspection for individual decisions.
