# MongoDB transactional operations

Use the [direct MongoDB transport](DATABASES.md#mongodb) for independent appends. Use the transactional APIs when business data and evidence must share a MongoDB transaction. Source observation and database persistence have different guarantees. See [native observation](CAPTURE_GUIDE.md#native-mongodb) for the observed operations.

## Prepare the database

Use MongoDB 7 or later on a writable replica set, the official `mongodb` driver and a connected application-owned `MongoClient`. The transactional path checks for a primary, replica set membership and logical session support. A standalone server or a router cannot satisfy that check. Direct append retains its existing deployment options. Configure authentication, verified TLS, server selection, connect and socket timeouts on the client. The disposable single-node replica used for tests exercises transactions. It cannot demonstrate availability during a member failure.

Initialize once with the deployment identity. Keep signing keys with the trusted application. The code below takes configured worker options, a policy authorization callback and lifecycle callbacks from the deployment. No package constructor installs indexes or starts a worker.

```js
const {
  createMongoDbOutbox, createMongoDbOutboxWorker, createMongoDbPolicyHistory,
  createMongoDbLifecycle, checkMongoDbReadiness
} = require('auditweaver')

async function initialize(client, databaseName, workerOptions, authorizePolicy, authorizeMaintenance, verify) {
  const db = { client, databaseName }
  await createMongoDbOutbox(db).initialize()
  const worker = createMongoDbOutboxWorker({ ...workerOptions, ...db })
  try {
    await worker.initialize()
  } finally {
    await worker.close()
  }
  await createMongoDbPolicyHistory({ ...db, authorize: authorizePolicy }).initialize()
  await createMongoDbLifecycle({ ...db, authorize: authorizeMaintenance, verify, protectOutbox: {} }).initialize()
  return checkMongoDbReadiness(db)
}
```

Outbox initialization prepares `audit_outbox` and `audit_outbox_queue`. Worker initialization prepares `audit_events`, `outbox_progress` and `outbox_streams`. Initialize policy history and lifecycle when using those components. Each serialization scope has a separate collection ending in `_locks`. Retain the mutex document with its revision counter. Use simple binary collation and keep TTL indexes off every audit collection. A TTL monitor cannot honor later holds. Use the same names and registry definitions on all participating clients.

## Scope privileges by collection

The table uses default names and MongoDB action names. Test the checks with each actual deployment identity. Give runtime principals only the indicated actions and any independent grants needed by the business operation. Reserve collection and index creation, schema changes and user administration for the deployer.

| Principal | Collections | Actions |
| --- | --- | --- |
| Direct writer or synchronous signer | `audit_events` | `insert`, `listIndexes` |
| Auditor | `audit_events` | `find`, `listIndexes` |
| Producer | `audit_outbox` | `find`, `insert`, `listIndexes` |
| Producer | `audit_outbox_queue` | `insert`, `listIndexes` |
| Producer | `audit_outbox_locks` | `find`, `update` |
| Delivery | `audit_events` | `find`, `insert`, `listIndexes` |
| Delivery | `audit_outbox` | `find`, `listIndexes` |
| Delivery | `audit_outbox_queue` | `find`, `insert`, `update`, `remove`, `listIndexes` |
| Delivery | `outbox_progress`, `outbox_streams` | `find`, `insert`, `update`, `listIndexes` |
| Delivery | `outbox_streams_locks` | `find`, `update` |
| Policy administrator | `audit_policy_history` | `find`, `insert`, `listIndexes` |
| Policy administrator | `audit_policy_history_locks` | `find`, `update` |
| Policy reader for producer or worker | `audit_policy_history` | `find` |
| Lifecycle | `audit_lifecycle` | `find`, `insert`, `listIndexes` |
| Lifecycle | `audit_lifecycle_locks` | `find`, `update` |
| Lifecycle with event holds and purge | `audit_events` | `find` and, only for purge, `remove` |
| Lifecycle with outbox protection and compaction | `audit_outbox`, `outbox_progress` | `find` and, only for compaction, `remove` |
| Lifecycle with outbox protection and compaction | `audit_outbox_queue`, `outbox_streams` | `find` |
| Lifecycle with outbox protection and compaction | `audit_outbox_locks` | `find`, `update` |

Append-only protection depends on collection-scoped roles. Exclude update, remove, drop, TTL and administrative grants on protected records. An operator able to rewrite documents or lock counters is outside that boundary. Apply separate controls to lifecycle credentials. An ordinary collection grant also provides no tenant isolation within that collection.

`MongoDbAuditTransport.health()` retains its index-based `ready` flag. `readReady` and `writeReady` require visibility of the identity indexes, effective permissions from `connectionStatus` and absence of TTL indexes. An insert-only writer can still append without `listIndexes`, but cannot prove its write readiness. With `listIndexes`, a writer can verify readiness without `find`. A document store has no SQL column inventory, so `missingColumns` is empty. Use `checkMongoDbReadiness` for separate `captureReady` and `workerReady` signals, and the configured worker's `health()` for its stream and signing configuration. A successful capability check does not establish least privilege. Review all inherited roles separately.

## Transactions and limits

For package-owned transactions pass the producer's `client` and `databaseName` to `createMongoDbOutbox`. Use a stable descriptor and opaque IDs as described in [transactional capture](TRANSACTIONAL.md). `transactionAfter` can resolve approved facts after the business operation. Use `createPolicyBoundMongoDbOutbox` and `createMongoDbOutboxPolicyResolver` with the same immutable historical policy source for policy-bound capture.

```js
const outbox = createMongoDbOutbox({ client, databaseName })
await outbox.transaction(descriptor, async tx => {
  const result = await tx.query({
    collection: 'jobs',
    operation: 'insertOne',
    document: { _id: jobId, state: 'accepted' }
  })
  if (result.rowCount !== 1) throw new Error('Business insert failed')
})
```

The callback accepts a single MongoDB command object. Use scalar fields with simple identifiers. Supply a string or numeric `_id` for `insertOne`. Use a nonempty exact `filter` for `findOne`, `updateOne` and `deleteOne`. For `updateOne` supply the fields to set in `update`. Raw operators, audit collection names and nested business payloads are rejected. Business values do not become audit metadata.

For richer native operations, open a session on the **same client** and explicitly start a transaction with `readConcern: { level: 'snapshot' }`, `writeConcern: { w: 'majority' }` and primary read preference. Pass that session to every business command and to `outbox.captureInTransaction(session, descriptor, extras)` or `createMongoDbTransactionSigner(options).append(session, descriptor, extras)`. The caller owns commit. The receipt stays provisional until commit is confirmed. MongoDB has no savepoint isolation for these operations. On any error, abort the entire transaction if it is still active, then end the session. A synchronous batch uses an independent stream. A timeout or missing commit acknowledgement requires reconciliation using the stable identifiers before retrying.

The package serializes captures with a database mutex document and coordinates competing worker claims through transactional writes to the queue and progress records. A bounded local admission queue reduces avoidable contention on one producer. Cross-client conflicts can abort a transaction. The package does not replay business callbacks. Capture order schedules eligible work, while the signed stream follows successful delivery order. Set explicit retained-event and byte quotas when needed. Quota checks aggregate retained sources and can increase capture latency. Keep work within the deployment's BSON, transaction duration, memory and timeout limits. Both optional `statementTimeoutMs` and `lockTimeoutMs` use MongoDB's server-side `maxTimeMS`, taking the smaller configured value for the operation. There is no independent per-command lock-wait setting here.

`purgeExpired(date, { limit })` or `{ batchSize }` accepts 1–1,000 documents. Batching requires `find` and `remove`. The delete rechecks the stored retention date and original hold flag. Use the authorized lifecycle path for later holds, signed verification, outbox protection and compaction. Never run a parallel direct purge when relying on the lifecycle registry.

## Recovery and verification

Restore all seven evidence and state collections plus the four mutex collections, their indexes and the required application data to a consistent point. Verify the capture mutex revision is at least the largest retained capture order before resuming writes. Keep policy versions, registry definitions and historical verification keys available. Use `verifyMongoDbSnapshot` to check signed events and indexed fields. Compare `captureMongoDbContinuityReference` results with `compareMongoDbContinuityReferences` against an independent, trusted pre-restore reference. These references cover the seven application collections. Check mutex documents and permissions separately. A matching reference establishes agreement with the checkpoint, without establishing earlier archive completeness.

The project tests include a single-node replica, separate authenticated roles and a logical copy. A separate MongoDB 7.0.50 drill used three data-bearing processes, a stopped WiredTiger backup and a primary process kill. The restored deployment elected another primary and resumed signed delivery. All processes shared one host. Verify routing, backup retention, disk durability and timeout budgets in the deployment. See [recovery boundaries](TRANSACTIONAL_DATABASES.md#physical-recovery-and-promotion).

### Queue repair timeouts

For authorized `repairQueue` passes MongoDB uses the tighter configured timeout for individual commands and commit. With neither setting supplied the repair default is 5,000 ms. This also applies to dry runs. It replaces the earlier implicit 25 ms SQL lock budget. Other operations keep their existing defaults. A caller setting a smaller deadline still opts into it. Measure the workload and bound the number of passes. On failure retain the last confirmed cursor and investigate the operator-visible server metrics. An uncertain commit requires reconciliation. See [portable worker recovery](PORTABLE_WORKER.md).
