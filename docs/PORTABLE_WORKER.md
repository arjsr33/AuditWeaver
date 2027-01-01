# MySQL, MariaDB, SQL Server and MongoDB delivery workers

Check pending revisions with `registryCompatibility: 'strict'` or enable registry-only retention. Both pause valid configuration mismatches before leasing. See [delivery checks](DELIVERY_CHECKS.md).

Use a worker only with an outbox in the **same database** and the same table or collection generation. Start it explicitly. Installing a direct transport does not create queues or start delivery. Existing PostgreSQL workers retain their original implementation and [operating procedures](TRANSACTIONAL_OPERATIONS.md).

## Setup

Apply the direct audit schema, outbox schema and worker schema using a migration identity. For SQL, call the corresponding builders in the table. Split multi-statement schema output on `\n-- auditweaver:batch\n` and execute each nonempty statement separately, using `request().batch()` on SQL Server. Do not enable general multi-statement execution for runtime connections. Create the policy and lifecycle schemas separately if those features are selected.

| Worker | Connection options | Setup and deployment requirements |
| --- | --- | --- |
| `createMySqlOutboxWorker` | `{ pool }` from `mysql2/promise` | `buildMySqlSchema()`, `buildMySqlOutboxSchema()`, `buildMySqlOutboxWorkerSchema()`. Require InnoDB and support for `SKIP LOCKED`. Use verified TLS and UTC. |
| `createMariaDbOutboxWorker` | `{ pool }` from `mariadb` | `buildMariaDbSchema()`, `buildMariaDbOutboxSchema()`, `buildMariaDbOutboxWorkerSchema()`. Require InnoDB, `SKIP LOCKED`, verified transport and UTC. |
| `createMsSqlOutboxWorker` | `{ pool, sql }` with a connected `mssql` pool and its driver namespace | `buildMsSqlSchema()`, `buildMsSqlOutboxSchema()`, `buildMsSqlOutboxWorkerSchema()`. Configure UTC, encrypted connections and trusted certificates. Use locking READ COMMITTED. Separate snapshot verification requires `ALLOW_SNAPSHOT_ISOLATION ON`. |
| `createMongoDbOutboxWorker` | `{ client, databaseName }` with an already connected MongoClient | Use a writable replica set with transaction support. Call `await outbox.initialize()` and then `await worker.initialize()` with migration privileges. Worker initialization includes audit indexes. Run the service with a separate restricted client. Standalone servers are unsupported. |

With non-default names, set the worker's `outboxTableName` to the producer's `tableName`. Match `progressTableName`, `streamTableName`, `auditTableName` and the SQL namespace across migrations and runtime. Use a single configured namespace. Set a finite pool acquisition timeout, connection timeout and driver operation deadlines. `statementTimeoutMs` and `lockTimeoutMs` are optional. Engine limits differ and these settings do not bound an entire worker run.

### Queue continuity

The worker treats the queue as a schedule. Under the transaction locks or snapshot it can discard a terminal hint or an orphan with neither source nor progress. It can move through up to four extra empty maintenance batches per poll. A disputed live identity is deferred and reported as unknown. The affected worker remains unready until an authorized repair finishes a clean sweep. Investigate source and progress inconsistencies before resuming. Never infer completeness from a zero backlog. A quarantine-only batch triggers an immediate next poll when `exitOnQuarantine` is false.

Repair tracks the source and queue pages independently. A blocker in a later page forces another sweep. SQL repair skips locked rows where supported, then checks whether omitted keys exist before treating them as absent. A skipped or uncertain key needs another pass. SQL Server uses the stream lock before queue operations, including settlement and repair, and bounds failed nonwaiting confirmation probes to 16 per pass. Page and application locks can still defer the pass. MongoDB retries require a fresh transaction snapshot after a write conflict. A dry run never clears a fault.

### Runtime grants

* Allow reads on `audit_outbox`, reads and inserts on `audit_events`, and reads, inserts and updates on `outbox_progress` and `outbox_streams`. Allow reads, inserts, updates and deletes on `audit_outbox_queue` only within this generation. The worker updates queue availability for retries and leases. Keep ordinary producer and delivery roles unable to update source records, alter schemas or delete signed events.
* MySQL and MariaDB require access to the stream mutex row, the immutable-source check routine and the metadata used by readiness. With default names, grant SELECT on `outbox_streams_lock` and EXECUTE on the procedure `audit_outbox_checks`. For MySQL grant UPDATE on the dedicated lock table for locking reads. Apply the [database setup guidance](DATABASE_SETUP.md) for the exact grants and driver settings. On SQL Server, allow transaction-scoped `sp_getapplock` and visibility of required triggers and indexes.
* For MongoDB use the corresponding collection-scoped `find`, `insert`, `update` and `remove` actions, `listIndexes` for inspected collections and `find` plus `update` on `outbox_streams_locks`. Enforce immutability through role separation. Use the migration identity for initialization and keep it out of the service.
* `authorizeRecovery(action, credentials)` is an additional application check. It must explicitly return true for `inspect` or `recover`. Queue repair uses `recover`. Do not expose raw database access, general-purpose credentials or maintenance calls to ordinary users.

## Start and supervise

The connection, key, stable stream ID and authorization callback below are supplied by the host. Keep the same signing configuration across replicas of the same worker and all restarts. Choose a UUID once per stream. Never generate a fresh stream identity on every poll.

```js
const { createMySqlOutboxWorker, runAuditWorker } = require('auditweaver');

async function deliver({ pool, streamId, key, signal, authorizeRecovery, monitor }) {
  const worker = createMySqlOutboxWorker({
    pool, streamId, integrityKey: key, keyId: 'delivery-v1',
    serviceName: 'application', retentionDays: 90,
    retentionPolicyVersion: 'approved-v1',
    maxEvents: 96, groupSize: 32, authorizeRecovery
  });
  try {
    await runAuditWorker(worker, {
      signal, idleBaseMs: 250, idleMaxMs: 15000,
      exitOnQuarantine: true,
      onBatch: counts => monitor(counts)
    });
  } finally {
    await worker.close();
  }
}
```

The duration is illustrative. Use an approved retention policy. Pass the producer's immutable `eventRegistry` for registered events. Configure the corresponding engine's `create…OutboxPolicyResolver` when using [policy-bound capture](OUTBOX_POLICY.md). Keep every referenced policy revision and event definition available through retries, recovery and the intended reconciliation window.

Use an AbortController owned by the host. Abort its signal on shutdown and await completion before ending the pool or MongoClient. The supervisor checks readiness at startup, backs off while idle and stops on unknown results. A single worker admits only one `runOnce()` at a time. `close()` rejects future runs and drains the admitted run. It does not close the application pool. Size the shutdown grace period for the slowest measured batch. Use multiple worker instances for concurrency.

## Scheduling, integrity and failure boundaries

1. Each poll selects eligible queue entries by `capture_order`. MySQL and MariaDB lock rows with `FOR UPDATE SKIP LOCKED`. SQL Server uses update row locks and `READPAST`. To avoid lock conversion deadlocks between scheduling and queue mutation, it also takes the generation's transaction-scoped application lock before claim, delivery and recovery. Contention on that lock and page locks can still block. MongoDB arbitrates concurrent claims by transactional writes to queue and progress records. Its transactions use snapshot reads and majority writes. SQL uses READ COMMITTED.
2. Claiming persists one prepared unsigned event, attempt counter, lease token and deadline per admitted event. A keyed digest binds each persisted preparation to its delivery identity and source hash across restarts. Preparation uses the same validated event registry, retention selection and historical policy replay as PostgreSQL. No arbitrary application payload channel is added.
3. Delivery rechecks each lease, immutable source and preparation, locks the stream and verifies its signed predecessor. A bounded group of individually signed events, the stream head, successful receipts and queue removal commit in one transaction. Duplicate identities must agree with verified stored content. A rollback cannot advance the durable sequence.
4. The configured defaults are 100 events and 262,144 estimated bytes per run, groups of 32 (maximum 64), five attempts, a 30-second lease and a 24-hour elapsed limit. Retry delay starts at 100 ms and doubles up to 30 seconds. One-attempt configurations and leases below one second force single-event groups. Budget estimates do not include all driver buffers, indexes or storage overhead.
5. A failed group can consume one attempt for each member. Known-aborted lock conflicts receive bounded internal retries. MongoDB can transparently rerun an aborted delivery transaction on a known transient error before commit. A lost delivery acknowledgement triggers a fresh locked read of progress and verification of any committed receipt. If the state cannot be established, stop and reconcile. Do not resubmit business operations with new IDs. Abandoned claims are available again after their lease, subject to attempt and elapsed limits.

Eligible selection does not imply transaction commit order or event occurrence order. Deferred work, locks, competing workers and grouped appends can reorder delivery. Stream sequence describes signed append order. Serialization limits throughput on a hot stream. Selection works on the active queue, independent of retained successes. Actual index use, pending-queue scans, lock waits and throughput vary by engine and workload.

## Operations

* `health()` returns `reachable`, `workerReady` and `ready`. The last also requires an open, healthy worker with a valid stream and available policy resolver. A detected stream mismatch latches a halt before subsequent claims. `runOnce()` reports an unknown count. Stop every worker for that generation and verify the stream identity, key, predecessor, retained history and independent checkpoint before constructing a replacement. Never reset the chain to bypass a mismatch.
* `runOnce()` returns per-event receipts and aggregate `succeeded`, `retried`, `quarantined`, `unknown` and estimated `bytes`. Keep receipt identifiers out of ordinary metrics and logs. `reconcile(deliveryId)` verifies successful receipts against the source, preparation and signed event. A `not_observed` result does not prove rollback or rule out prior compaction.
* `backlog()` counts queued sources and quarantines and reports oldest pending age. `metrics()` scans retained source and progress records in bounded pages and reports attempts, retries, recoveries, pending, successes, quarantine, unaged successes, source bytes and mean observed delivery latency. `unknownOutcomes` and `pendingDelta` are local to this instance. `warnPending` defaults to 10,000 and does not enforce capacity. Use retained-source quotas for admission control. Samples during concurrent SQL updates can drift. Sample sparingly on large stores.
* Inspect sanitized quarantine summaries with `summarizeQuarantine(worker, credentials, limit)` or authorized receipts with `worker.inspectQuarantine(credentials, limit)`. Correct the underlying problem before `worker.recover(deliveryId, credentials)`. Recovery verifies the immutable source and preparation, reconciles matching evidence or explicitly rearms the same identity. It preserves prior attempts and permits at most 100 recoveries per identity. Damaged preparation or identity conflicts require investigation.
* After a restore or suspected queue drift, quiesce writes and use `worker.repairQueue(credentials, { limit: 250, dryRun: true })`. A pass examines at most the requested number of queue rows and source rows separately, up to 1,000 each. Repeat on the same instance while `mayHaveMore` is true. Dry runs and mutations have separate cursors. Sum all reports across a complete sweep. Review anomalies, then explicitly run with `dryRun: false` and repeat a fresh dry sweep. Check missing, repaired, stale and pruned totals, then drain and verify signed history. A failed pass leaves its cursor unchanged. An acknowledged rollback permits a later retry. If commit acknowledgement is lost, reconcile the queue before resuming. SQL repair requests a 25 ms lock wait with one shared lock-failure budget. InnoDB rounds to seconds. MongoDB has no separate lock-wait setting. Repair uses the smaller configured `statementTimeoutMs` and `lockTimeoutMs`, the sole configured value, or 5,000 ms when both are omitted. This bounds server commands and commit individually. This is not a wall-clock deadline. Stop after a bounded number of unsuccessful passes and investigate contention or an occupied capture order.
* Drain the queue before incompatible key, service or retention changes. Keep old verification keys, replay identities and external checkpoints for as long as required. Use [coordinated lifecycle operations](LIFECYCLE.md) for retention. A clean queue cannot prove pre-restore completeness.

## Rehearsal

On isolated test services only, run `AUDIT_INTEGRATION=1 node --test test/integration/portable-delivery.test.js` with the integration credentials, ports and MySQL CA configured. The fixture creates and drops uniquely named databases. It exercises rollback after an actual insert, an injected lost commit acknowledgement, quarantine, queue repair, restart, concurrent delivery, a supervised drain and a real loopback connection interruption during delivery. These scenarios do not cover process-level crashes, multi-node elections, storage failure or disaster recovery. Repeat deployment-specific failure and load tests before relying on any engine in production.
