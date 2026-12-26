# PostgreSQL transactional outbox capture

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md). This page describes the restrictive legacy input and owner API.

This module implements a narrow **capture** boundary: an admitted minimal intent and supported business SQL run on the same owned PostgreSQL transaction. A separate [same-database delivery worker](OUTBOX_WORKER.md) handles its supported delivery path. The capture module itself does not sign, advance a stream, retry delivery, archive records or route to multiple destinations. A capture receipt describes the committed outbox transaction; it is not an audit-store delivery receipt or a business-result certification.

The source module exports `prepareOutboxIntent`, `buildPostgresOutboxSchema` and `createPostgresOutbox`. Installation must use the public exports selected by the coordinator; undocumented deep imports are not a compatibility promise. The application supplies its own `pg` pool. The runtime module adds no driver dependency, starts no background work and sends no telemetry.

## Minimal prepared intent and authority

Without a registry only these intent fields are accepted before any outbox write:

```js
{
  deliveryId: 'f3b12885-b0f2-4baf-982b-f1104c4cb52f',
  occurredAt: '2026-12-09T12:34:56.789Z',
  kind: 'update',
  result: 'success',
  resourceId: '05c397d8-71b6-40a9-b7ea-bd4befc799b4', // Optional opaque reference.
  sensitivity: 'confidential' // Optional except for read evidence.
}
```

`deliveryId` and optional `resourceId` require lowercase opaque UUIDs. Time must be an explicit ISO calendar timestamp with a timezone and is normalized to UTC milliseconds. `kind` is one of `create`, `read`, `update`, `delete`, `bulk`, `authentication`, `authorization`, `permission_change`, `admin`, `export`, `share`. `result` is `success`, `failure`, `denied`, `error` or `unknown`, explicitly supplied by the application. Sensitivity is `public`, `internal`, `confidential` or `restricted`; reads require `confidential` or `restricted`.

Bulk intents additionally require `{bulk: {kind, count}}`, where kind is `create`, `read`, `update`, `delete` or `mixed` and count is an integer from zero to one million. Bulk reads also require confidential/restricted sensitivity. This is a bounded count summary; no item values or before/after snapshots are accepted.

The default transaction descriptor requires exactly `{transactionId, tenantId, actor: {type, id}, correlationId, intent}`. All IDs require lowercase opaque UUIDs; actor type is `user`, `service`, `system` or `job`. Trusted application authentication and authorization must establish these values. This narrow capture format does not automatically accept every existing logger/context identifier or policy output. Map application references to opaque UUIDs deliberately; do not put direct identifiers, credentials or encoded business data in UUID fields.

Unknown fields, accessors, hidden/undefined properties, symbols, prototype keys and unsupported values reject. There is no `metadata`, body, header, query, error message, stack, SQL parameter, before/after snapshot or selected-value channel. A frozen snapshot is prepared before persistence. Secret-deny rules cannot be disabled through capture options because this format offers no such channel. Validation cannot establish that an application-approved opaque UUID was legitimately assigned; the application remains responsible for that authority and purpose.

The stored canonical envelope adds only format version, transaction identity, authenticated tenant/actor/correlation and a primary-capture flag. It stores a domain-separated SHA-256 content hash next to the exact canonical JSON. This hash detects content mismatches and ordinary corruption; it is not a signature, an independent checkpoint or protection from a privileged database writer who can rewrite both fields.

The policy-bound wrapper creates version-2 envelopes carrying a bounded immutable policy-revision/decision reference. Public intent input still rejects caller-supplied bindings; only the branded wrapper can add them after authorized historical policy evaluation. Its explicit pinned revision keeps retries stable when another policy activates. Version-1 envelopes retain their original canonical bytes/hash domain. Full snapshots remain in immutable authorized policy history rather than being copied into this narrow intent. Excluded primary/extra intent rejects before its persistence; an extra exclusion poisons and rolls back the whole transaction. See the separate policy-binding documentation for authority and worker resolution requirements.

## Transaction owner API

Run `buildPostgresOutboxSchema(tableName = 'audit_outbox', schemaName = 'public')` under a migration role. Identifiers accept the project's restricted 1–40 character SQL-identifier format; table/schema names are quoted and values are bound. Constructors do not run migrations. Reapplying this creation helper does not repair incompatible existing structures.

```js
const outbox = createPostgresOutbox({
  pool, schemaName: 'application_audit', tableName: 'audit_outbox',
  maxEvents: 100, maxBytes: 262144,
  maxStoredEvents: 100000, maxStoredBytes: 67108864,
  statementTimeoutMs: 10000, lockTimeoutMs: 5000
});

const descriptor = {
  transactionId, tenantId,
  actor: { type: 'user', id: authenticatedActorId },
  correlationId,
  intent: prepareOutboxIntent({ deliveryId, occurredAt, kind: 'update', result: 'success', resourceId })
};

const result = await outbox.transaction(descriptor, async (tx) => {
  await tx.query('UPDATE accounts SET enabled = $1 WHERE id = $2', [true, accountId]);
  const provisional = await tx.capture({
    deliveryId: secondaryDeliveryId, occurredAt, kind: 'admin', result: 'success'
  });
  // provisional.status === 'provisional'; COMMIT has not happened here.
  return applicationResult;
});
```

The example assumes application-authorized SQL, identifiers and previously allocated opaque UUIDs. The result is `{status: 'committed', transactionId, receipts, value}` after the owned `COMMIT` is acknowledged. Receipts contain only stable `deliveryId`, canonical `contentHash` and `status: 'captured'`. A primary intent is mandatory, so a transaction always has at least one capture. The application's declared result remains an application assertion; committing this transaction does not prove that external systems or another database committed.

The manager leases one dedicated pool client, owns `BEGIN`/`COMMIT`/`ROLLBACK`, and exposes only a frozen `{query, capture}` handle. It serializes admitted statements/captures and drains them before commit, including operations admitted before the callback returned. A synchronous return revokes the handle immediately, before queued microtasks can admit more work. An asynchronous callback must return a native promise; the manager revokes the handle as it observes that promise settling. Other return values are preserved as ordinary application values without invoking `then` accessors. Retained handles cannot query or capture on a released client. This owner handle exposes no raw client or release method. Use the separate provisional API for an externally owned client.

`query` is limited to one preauthored `SELECT`, `INSERT`, `UPDATE` or `DELETE`, with bound JSON-safe parameter values. It uses the driver's extended query mode and rejects transaction-control commands, `CALL`, DDL, semicolons, comments and NULs. These checks define a deliberately narrow API; they are **not a SQL security parser or sandbox**. Only host-trusted SQL belongs here. Never accept SQL from an HTTP request, issue control through functions, modify the outbox directly, use effectful functions to escape the intended work, or use session commands to disable operational protections. Other clients, stored procedures, network requests and filesystem effects are outside its transaction. Apply database roles and reviewed application SQL accordingly.

A Prisma transaction or another ORM's client is not accepted as an external transaction here. Only statements executed through the scoped `tx.query` share this owned client. Instrumentation observing an ORM operation does not automatically couple its transaction to this capture table.

Defaults bound capture admissions to 100 calls and canonical content to 256 KiB per transaction, including its primary intent. Limits can be reduced; maximums are 1,000 captures and 4 MiB. Duplicate capture calls still consume the admission budget, but successful receipts refer to unique delivery IDs. Business statements are limited to 1,000 calls, 16 KiB text and 64 KiB / 2,048-node JSON-safe parameter snapshots with at most 1,000 values. Oversized input rejects. A caught statement/capture failure still poisons the transaction and forces rollback; catching it in application work cannot produce a success receipt.

Optional `maxStoredEvents` and `maxStoredBytes` impose a shared retained-source capacity gate. They are positive finite integers (events at most one billion; bytes at most the JavaScript safe-integer ceiling). Bytes count exact canonical intent payloads, excluding physical row/index/WAL overhead. When either quota is configured, an actual PostgreSQL `SHARE ROW EXCLUSIVE` table lock covers admission and remains held through the business transaction. After inserting a new primary, the manager checks the table's count/bytes before invoking work, and checks again after extra captures. Excess capture rolls back the entire transaction. An exact primary replay at full capacity still returns its existing receipts without running business work.

All producers must use the same configured quota path and bounds. Raw writers, older unbounded callers or different limits can bypass this application admission policy after a transaction releases its lock. Configure database access accordingly. The lock serializes quota-enabled captures for the whole business transaction, including across tenants; review latency/throughput and set lock deadlines for that tradeoff. It is a retained-source quota, so delivered primary/extra identities still consume space. Deleting them to free quota weakens replay history and requires a separate authorized archival/lifecycle design. Omitting both options leaves total retained source capacity unbounded; per-transaction limits still apply.

Optional `statementTimeoutMs` and `lockTimeoutMs` configure positive 1 ms–one day PostgreSQL-local deadlines using bound `set_config` calls after `BEGIN`. They revert at transaction end and cover the library's and callback's supported statements, including capacity-lock admission. A statement/lock timeout is projected to a sanitized failure and forces rollback. These server deadlines do not cancel arbitrary JavaScript work, bound a callback that never settles or establish whether an interrupted commit succeeded. Configure host connection/read deadlines and callback duration as well.

By default, when both local deadlines are configured, one parameterized `SELECT` applies both settings before admission, reducing that setup from two database round trips to one. Either setting can still be used alone; omitting both adds no settings query. The quota table lock, exact post-insert count/byte check, replay comparison, callback and commit/rollback path retain their existing behavior and schema. Owned quota-enabled inserts also compute the retained totals and enqueue in one statement. The separate preceding lock statement is essential for READ COMMITTED visibility. The aggregate sees the pre-insert snapshot, so admission adds the returned row and its exact byte length. Conflicts take the existing replay path. External batches check totals once after all inserts. This saves one round trip on a normal owned capture. Long callbacks, a large retained table or host contention can still raise wait times.

The host must configure connection, statement, lock and idle-transaction timeouts and bound callback duration. Pass `{signal}` as the third argument to `transaction` when the host imposes a deadline or cancels a request. A callback that never settles can retain its lease until the host cancels. Bound outstanding database statements under server timeouts. The deployment supplies failover. Await the transaction method and resolve all intended business work within its callback. Do not use the handle for background work or send untracked external side effects.

## Replay identity and duplicate content

For `transaction`, the primary row is inserted **before business work is invoked**. Its delivery ID is the primary key; a partial unique index permits only one primary row for a transaction ID. Concurrent callers with the same identity wait on PostgreSQL's uniqueness/transaction rules. After an earlier transaction commits, an exact primary replay returns `{status: 'already_committed', transactionId, receipts}` and does not invoke business work. The previous callback's arbitrary return value is not persisted or recreated.

Reusing a delivery ID with different canonical content, or a transaction ID with a different primary identity, rejects and rolls back before invoking work. Additional captures compare both exact canonical content and hashes when IDs collide. A uniqueness constraint alone does not provide the replay protection: the insert gates callback execution, and conflicts are compared explicitly.

Allocate the transaction ID and primary intent once for one application operation. Reusing exactly the same primary intent for different proposed SQL or different business parameters cannot be detected: the outbox deliberately does not store those payloads. The application must bind the stable identity to its authorized business operation and preserve that mapping. External effects before/inside the callback can still execute more than once after application/process failures and are not protected by PostgreSQL rollback.

## Rollback, unknown commit and reconciliation

Work failures, malformed capture, limits or statement failures force rollback. The rejected error contains a fixed code, status and approved transaction ID; raw driver messages, SQL, values, stack contents, callback messages and error causes are never copied into it. Fixed codes distinguish work/statement failure, identity mismatch, capacity exhaustion, unavailable connection, unknown commit/rollback, corrupted stored content and closed handles. No failed-attempt event is written automatically: an audit event inside a rolled-back transaction would also disappear. Record approved failure evidence through a separately designed authorized path.

If `COMMIT` rejects or its response cannot confirm `COMMIT`, the library cannot tell whether the server committed. It rejects with `AUDIT_OUTBOX_COMMIT_UNKNOWN`, `status: 'unknown'`, stable transaction ID and sanitized capture receipts, discards the leased client and does not send a speculative rollback. No audit chain is advanced. Preserve the original descriptor and reconcile using a fresh manager/client:

```js
const reconciliation = await outbox.reconcile(descriptor);
// committed: exact primary and every returned capture passed canonical/hash checks.
// not_observed: no row was visible to this query; final absence is not established.
```

`reconcile` is global infrastructure access, not a tenant-facing query API. Restrict the manager to authorized transaction/recovery code. A committed primary proves this PostgreSQL capture transaction became visible, with its additional captures under the same transaction. The query verifies primary content, tenant/context identity and every returned row's complete canonical/hash representation. A missing primary, conflicting identity or corrupt row never becomes a successful committed receipt.

`not_observed` can mean the transaction is still unresolved, the query read a stale replica, storage was lost, or an administrator removed evidence. It is not permission to blindly run arbitrary business work again. The same transaction-owner replay path safely gates supported SQL through the primary row, but any external effects still need application idempotency/reconciliation. Use the authoritative primary service and an approved recovery process. `reconcile` reads at most 1,001 rows and rejects results exceeding the supported 1,000-capture ceiling.

The schema contains no worker claim state, retry schedule, acknowledgement to an audit destination or retention job. Preserve outbox records until the delivery and lifecycle owners can reconcile them. Do not delete primary rows and continue claiming lifetime business replay protection. Database durability, WAL/fsync/synchronous-replication configuration, backups, restored identity ledgers and privileges determine deployment persistence guarantees.

## Failed-attempt evidence

The attempt occurs before commit and has its own identity. A deployment requiring a durable attempt record writes a minimal authorized event through a separately owned transaction before invoking the business callback. Capture the approved occurrence time, actor, tenant, correlation and operation ID. Link the business transaction through its stable transaction ID. A rolled-back transaction's own outbox intents disappear. Once rollback is confirmed, a separately authorized writer can append a linked rollback fact. If rollback/commit remains ambiguous, record an unknown fact and reconcile the original transaction before appending a terminal conclusion. Retain all three evidence types under their own purpose-specific retention. Avoid copying application exceptions or SQL into a fallback sink. A deployment that requires an attempt record before proceeding must await its durable acknowledgement.

The optional third argument to `transaction(input, work, {signal})` accepts an AbortSignal. Aborting during asynchronous business work revokes its handle, drains statements already admitted, and rolls the transaction back. Configure PostgreSQL statement and lock timeouts to bound an already running query. Before COMMIT is sent, cancellation prevents a new commit; after COMMIT is sent, the authoritative receipt/reconciliation rules still apply. The caller must cancel any independent work outside the supplied database handle.

## PostgreSQL quota admission under load

For AuditWeaver-owned captures with at least one retained quota, `batchAdmission: true` groups BEGIN, any local timeout settings and the table lock into one simple-query message. This reduces the usual setup with deadlines from three round trips to one. The default remains separate calls. Use the option only with a PostgreSQL driver and proxy that accept multiple fixed control statements and return all command acknowledgements in order. A missing acknowledgement discards the checkout before the business callback. All names and integer timeouts are validated. Every event and business value stays in a separately bound statement.

```js
const outbox = createPostgresOutbox({
  pool, maxStoredEvents: 50000, maxStoredBytes: 67108864,
  statementTimeoutMs: 5000, lockTimeoutMs: 1000, batchAdmission: true
})
```

The quota calculation uses a new READ COMMITTED statement snapshot after the lock. Competing writers must share the quota configuration. The lock still covers business work until commit or rollback. Keep callbacks short, avoid remote calls inside them and limit retention growth with authorized maintenance. Application-owned transactions continue to control their own setup. Disable batching on proxies that reject simple-query batches. Use the original capacity benchmark both ways, adding `--batch-admission` for the new path. The repository's `scripts/benchmark-contention.js` repeats the same budgets with two CPU workers by default.
