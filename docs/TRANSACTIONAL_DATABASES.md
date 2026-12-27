# Same-database transactions

Use the engine holding the business data. Each producer works inside one local transaction. A signed delivery worker uses the **same database** and runs only when explicitly started. Direct logging to a second database remains a separate operation with its own outcome.

Existing 0.1.x direct installations can retain their tables, grants and configuration. No schema changes are required for the PostgreSQL optimization. These four opt-in backends install **new** objects only when selected. Treat enabling one as an infrastructure change. Inventory table names, grants and existing data first. Stop writers and verify a restore before adopting new objects. To roll back, stop admission, drain with a matching worker and retain the ledger and all signed, pending and replay records. Do not drop tables or revert an in-use database snapshot to downgrade application code.

| Factory name segment | Setup and grants | Local verification boundary |
| --- | --- | --- |
| `Postgres` | [PostgreSQL deployment and upgrades](TRANSACTIONAL_OPERATIONS.md) | PostgreSQL 17.12. Use its existing API and schema version. |
| `MySql` | [InnoDB, mysql2 and verified TLS](SQL_OPERATIONS.md) | 8.0.42 |
| `MariaDb` | [InnoDB, MariaDB connector](SQL_OPERATIONS.md) | 10.11.20 and 11.4.13. Separate CI jobs guard both series. |
| `MsSql` | [SQL Server driver, locking and snapshot settings](SQL_OPERATIONS.md) | 2022 build 16.0.4305.5 and 2019 build 15.0.4520.7. The 2019 run used the complete Microsoft Linux image filesystem in a private network namespace. |
| `MongoDb` | [Replica set, sessions and collection permissions](MONGODB_OPERATIONS.md) | 7.0.50. Single-member transaction tests and a separate three-voter election drill. Transactional capture requires a replica set. Sharding is unqualified. |

## Public API for the four additional engines

Replace `X` below with the exact name segment above. Use `{pool}` for MySQL or MariaDB, `{pool, sql}` for SQL Server, and `{client, databaseName}` for MongoDB. The caller retains ownership of clients and pools. Pass only options supported by that component. Use `schemaName` for a SQL namespace or `databaseName` on MySQL/MariaDB. Configure UTC and verified connections before use.

| Call | Result and responsibility |
| --- | --- |
| `validateXAuditConfig({transport,capture,policyCapture,worker,signer,policyHistory,lifecycle})` | Choose at least one component. Choose one capture mode. Checks constructor options, source names, common registry and resolver configuration offline. Connection identity and privileges need live checks. |
| `checkXReadiness(connection)` | Inspection only. Check the role's `readReady`, `writeReady`, `captureReady` or `workerReady`. Combined `ready` requires all four. Direct transport `health().ready` retains its previous meaning. Probe the worker separately with `worker.health()` for stream/key and history availability. |
| `buildXOutboxSchema`, `buildXOutboxWorkerSchema`, `buildXPolicySchema`, `buildXLifecycleSchema` | SQL strings for offline review. [Batch execution and grants](SQL_OPERATIONS.md). MongoDB uses `initialize()` on each selected component instead. |
| `createXOutbox` | [Registered, restricted intents](TRANSACTIONAL.md). Stable transaction and delivery IDs. Choose `transaction`, `transactionAfter` or `captureInTransaction`. |
| `createXPolicyHistory`, `createPolicyBoundXOutbox`, `createXOutboxPolicyResolver` | [Policy revision workflow](OUTBOX_POLICY.md). Supply an authorizer and immutable policy revision. Bind capture and worker to the same historical registry. |
| `createXTransactionSigner` | Pass connection options, event registry, key, key ID and service name. `append(transaction, descriptor, additional)` returns provisional events in an independent new stream. |
| `createXOutboxWorker` | [Delivery, supervision, gauges, repair and reconciliation](PORTABLE_WORKER.md). Only a verified signed receipt establishes signed delivery. |
| `createXLifecycle` | Authorized holds, purge, compaction and run evidence in the configured database. |
| `verifyXSnapshot`, `captureXContinuityReference`, `compareXContinuityReferences` | Administrative whole-store verification and logical restore comparison. Keep reference material separately. |

### Atomic capture example

```js
const { createMySqlOutbox, createOutboxEventRegistry } = require('auditweaver')
const eventRegistry = createOutboxEventRegistry([{
  version: 'v1', eventType: 'record.created', action: 'create',
  kind: 'create', classification: 'general', severity: 'medium',
  purposeCode: 'operations', jurisdictions: [], resourceType: 'record',
  results: ['success'], retention: { days: 30, policyVersion: 'r1' }
}])

async function createRecord(pool, trusted, recordId) {
  const capture = createMySqlOutbox({ pool, eventRegistry, maxStoredEvents: 100000 })
  const descriptor = {
    transactionId: trusted.transactionId, actor: trusted.actor,
    tenantId: trusted.tenantId, correlationId: trusted.correlationId,
    intent: { deliveryId: trusted.deliveryId, occurredAt: trusted.occurredAt,
      kind: 'create', eventType: 'record.created', definitionVersion: 'v1' }
  }
  return capture.transactionAfter(descriptor, async handle => {
    await handle.query('INSERT INTO records (id) VALUES (?)', [recordId])
    return { outcome: { result: 'success', resourceId: recordId } }
  })
}
```

Use trusted UUID references and retain the original descriptor for reconciliation. An application must bind business parameters and use reviewed single-statement DML. The SQL interface is for trusted application code. It is unsuitable for user-supplied commands. Use `?` with MySQL/MariaDB, `@p0`, `@p1` with SQL Server, or the [MongoDB operation objects](MONGODB_OPERATIONS.md). The business statement result remains with the application. Call `await handle.capture(intent)` for each additional fact, respecting bounded event and byte limits. No raw SQL values enter an intent. Reuse the same approved registry and definition versions at delivery. Explicit `singleTenant` and anonymous settings follow [the registration rules](TRANSACTIONAL.md).

Capture locks serialize competing producers in one generation, including callbacks. Do not nest transactions or call another producer from inside work. Keep work short and avoid external side effects. The default per-transaction limits are 100 events and 262144 bytes. `maxStoredEvents` and `maxStoredBytes` bound retained source rows and canonical intent bytes, including successfully delivered identities. Exact retained totals require scanning retained rows. All producers must share these limits. Capacity rejection rolls back the transaction. A deferred primary can exceed its byte budget after work.

For policy-bound capture, call `history.activate({revisionId,expectedRevision,reasonCode,policy}, credentials)`. Pass its receipt as `policyRevision` alongside `policyHistory` and `policyCredentials` to the bound factory. Pass `createXOutboxPolicyResolver({policyHistory,policyCredentials})` as the worker's `policyResolver`. Use a separate history connection with capacity for nested reads. History stores at most 256 activations. Keep old policies, keys, approvals and definitions available. An exclusion rejects the capture with `AUDIT_POLICY_SUPPRESSED`. Never substitute a direct append to work around a policy rejection.

### Ownership and recovery

For a caller-owned operation, begin on one checked-out connection, active SQL Server transaction or MongoDB session. Use READ COMMITTED for SQL, snapshot reads and majority writes for MongoDB. Perform the business write, then await `capture.captureInTransaction(tx, descriptor, extras)` **or** `signer.append(tx, descriptor, extras)` before the host commits. Provisional status never authorizes acknowledging a commit. On failure roll back the outer transaction. SQL uses savepoints. MongoDB has no savepoints and failure can abort the entire transaction. A synchronous batch does not prove continuous cross-transaction ordering. Use the worker for that guarantee.

After an unknown outcome, discard the uncertain connection. Reconcile the original descriptor using `reconcile` or `reconcileAfter` against the primary, or inspect the signed event by its stable ID for a synchronous batch. Absence alone cannot prove rollback. Resolve business state before retrying. A recognized committed capture skips the callback and returns the stored receipts. Treat any content mismatch as a conflict. After a confirmed rollback record required failed attempts separately using a fresh identity and connection.

### Later holds and archival

The four portable lifecycle factories accept `timeoutMs` as an alias of `statementTimeoutMs`. Do not supply both. The timeout applies per operation according to the driver. It does not bound the duration of a whole maintenance job. The compaction methods require `protectOutbox` at runtime, including when invoked from TypeScript.

Compaction retains all siblings whenever any delivery is still the last event of any active stream. Advance the stream through ordinary signed work before considering that group again. Keep the last transaction of an idle stream. A later hold or a sibling outside the age boundary continues to exclude the group. Never use an artificial event to force a maintenance pass.


Pass `authorize(scope, credentials)` and a synchronous `verify(event)` that checks all historical signing keys. Use the same registry for all maintenance. Scope may be `tenant`, `single_tenant` or `outbox`. Use `placeHold`, `releaseHold`, `purge` and `getRun` with the [lifecycle inputs](LIFECYCLE.md). Keep application roles append-only. Direct purge has no access to later holds. Disable direct expiry when relying on this registry.

Set `protectOutbox: {}` or supply the exact outbox, progress and stream table names for managed delivery. This excludes active references and current heads from purge. Pass bounded `limit` (1–1000), past `cutoff`, `policyVersion`, `reasonCode` and a fresh `runId`. Purge verifies candidate signatures and indexed values, then commits boundaries with the deletion. Use `getRun` to resolve a missing acknowledgement. Review failures and start a new ID only after reconciliation.

`compactOutbox` requires that protection option and explicit outbox-wide authorization. It removes whole successful sibling groups only after checking age, source hash, receipt, signed evidence, queue absence and holds. It may scan many retained groups to find eligible rows. Jobs sharing the capture lock can delay writers. Schedule small batches during quiet periods and check `getCompactionRun`. Authorize `includeLegacyUnaged: true` separately if needed. First archive and independently verify the affected evidence. Removing a source and progress receipt ends replay and reconciliation coverage for that operation. Retain historical keys, policy records, ledger, checkpoints and protected archives. No deletion is scheduled automatically.

### Verify a restore

Quiesce writers and workers. Capture the [reference](../examples/database-continuity.cjs) under one snapshot. Store it independently with the backup identity. Compare a fresh isolated restore before resuming. Include identities, mutex counters, permissions, triggers, keys, registry definitions and policy history in the restore drill. Verify a fresh enqueue advances beyond restored capture order. Stop and investigate mismatches before permitting deletion.

`verifyXSnapshot({ ...connection, keys, batchSize, expectedDigest })` checks every event signature, genesis and subsequent chain link and all twelve indexed values in stream/sequence keyset order. Default pages have 64 rows, 256 KiB per envelope, 16 MiB maximum page budget and one million events. Missing history, including a purged chain prefix, fails full-chain verification. Verify retained archives and boundary evidence separately. Snapshot support depends on engine settings and server transaction lifetime.

The continuity reference additionally compares ordered counts and hashes for the seven logical tables. It excludes physical storage, indexes, grants, identity generators and lock metadata. `maxEvents` limits rows per table. Use complete schemas with all seven tables. `compareXContinuityReferences` returns `{match,changed}`. A trusted prior comparison detects changes since that checkpoint. It cannot prove pre-checkpoint completeness, restore missing keys or demonstrate provider failover. HMAC key holders can forge evidence.

## Physical recovery and promotion

Use the source checkout and disposable services only. The linked setup guides specify the supported driver and permissions. On restore, keep writers and workers fenced until the database state, policy revisions, keys, outstanding claims and hold records agree with an independent reference. Reconcile uncertain work with the original stable identifiers. Never create new delivery IDs to retry an uncertain operation.

| Local drill | What was verified | Operational limit |
| --- | --- | --- |
| PostgreSQL 17.12 | Physical base backup and promotion after synchronous remote apply | The former writer was stopped before promotion |
| MySQL 8.0.42 and MariaDB 11.4.13 | Verified TLS, cold file copies after clean or abrupt shutdown, log-coordinate catch-up and manual promotion | Quiesced application traffic. Asynchronous lag can lose acknowledged work |
| SQL Server 2022 | Native checksummed backup, restore to another database, CHECKDB, synchronized role change and reverse replication | Manual read-scale availability group. No automatic failover or cluster manager tested |
| MongoDB 7.0.50 | Physical restore and election after killing the primary in a three-voter set | One machine, no cross-site outage |

The four new recovery fixtures compare seven logical tables or collections, reconcile interrupted claims, verify historical keys and replay, check holds and resume signing. These drills used synthetic data and temporary storage. They do not establish a production recovery-point or recovery-time guarantee. Rehearse an off-host restore with the intended storage, topology and workload. The full commands are in the source checkout under `test/integration/resilience/`.
