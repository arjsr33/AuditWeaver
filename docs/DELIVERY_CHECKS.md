# Checking the database and queued definitions

These options work on PostgreSQL, MySQL, MariaDB, SQL Server and transactional MongoDB. Existing callers keep their current defaults, schema, grants, response fields and signed history. Upgrade every worker before producers emit a new definition. Keep consumers on the same registry revisions and tenant mode.

## Check the storage shape

Supply `strictSchema: true` to the direct transport constructor and to the engine's `check*Readiness` helper. Call them as the actual role. Neither operation writes a probe row.

```js
const writer = new PostgresAuditTransport({ client, schemaName, strictSchema: true })
const storage = await writer.health()
if (!storage.writeReady) throw new Error('Audit writer is unavailable')
const roles = await checkPostgresReadiness({ client: workerClient, schemaName, strictSchema: true })
if (!roles.workerReady) throw new Error('Check delivery grants and schema')
```

Inspect `schemaChecked`, `incompatibleColumns` and the direct transport's `missingColumns` where available. An empty list with `schemaChecked: false` means the schema could not be confirmed. A narrowed `event_type` such as VARCHAR(2) fails the check. A compatible wider column is accepted. Read and write flags still require their own grants and identity indexes. The combined helper also gates delivery on audit storage. Capture readiness depends on the source and queue. Check the worker instance separately for its signing key, stream, policy and registry.

SQL compares the standard signed-event columns with the engine DDL, including width, type, timestamp precision, nullability and generated columns. MySQL and MariaDB require utf8mb4 for string columns. SQL Server reports Unicode column lengths in bytes. This check cannot prove that arbitrary constraints, additional required columns, row policies, collations or triggers accept a specific write. It does not validate the types of every auxiliary table.

On MongoDB allow collection metadata inspection (`listCollections`) in addition to index inspection (`listIndexes`). A standard collection without an enforcing validator passes the shape check. A simple object `$jsonSchema` can constrain field types and maximum lengths. Unsupported enforcing validators and unavailable metadata fail closed. Existing documents are not scanned. Where a writer cannot inspect metadata, use a separate deployment check and keep its privileges narrow.

## Select a role and gate startup

Copy the [tested CommonJS helper](../examples/readiness.cjs) into trusted application code. Provide the engine's readiness function and the same connection, namespace and table options as the process being checked. The helper opts into strict schema inspection and maps `ready` for the chosen role.

| Role | Required evidence on reachable storage |
| --- | --- |
| `writer` / `reader` | Successful shape check and `writeReady` / `readReady` respectively |
| `producer` | `captureReady` for source and queue, independent of the destination audit table |
| `snapshot` (SQL Server) | Successful shape check, `readReady` and `snapshotReady` |
| `delivery` | Successful shape check and storage `workerReady`, plus local worker `ready` and `registryReady` |

```js
const { probeRole, startDelivery } = require('./readiness.cjs')
// Inside an async host function. Use separate pools with the appropriate grants.
const writer = await probeRole('writer', checkPostgresReadiness, { client: writerPool, schemaName })
if (!writer.ready) throw new Error('Writer unavailable')
// The worker uses registryCompatibility: 'strict' or registry-only retention.
await startDelivery(checkPostgresReadiness, { client: deliveryPool, schemaName }, worker, { signal })
```

The host supplies an AbortSignal and owns worker and pool cleanup. The helper starts zero polls when either check fails. Fix storage or configuration, then run the checks again. The loop checks worker health again at startup. Use a cheap process heartbeat for liveness. Keep backlog scans off frequent liveness probes. See [CLI output](CLI_AND_EXPORT.md) for the bounded diagnostic fields.

## Avoid quarantining valid work during deployment

```js
const worker = createPostgresOutboxWorker({
  ...connectionAndSigning, eventRegistry,
  retentionDays: 365, retentionPolicyVersion: 'r1',
  registryCompatibility: 'strict', registryScanLimit: 20000
})
try {
  const state = await worker.health()
  if (!state.ready) throw new Error(state.code ?? 'Audit worker unavailable')
  const batch = await worker.runOnce()
  if (batch.unknown) throw new Error('Reconcile delivery before retry')
  if (batch.code) throw new Error(batch.code)
  if (batch.quarantined) throw new Error('Inspect quarantine')
} finally {
  await worker.close()
}
```

Use the matching worker factory on each engine. In strict mode `workerReady` describes the database prerequisites. Gate startup on **ready**. Health also returns `registryChecked` (active entries examined), `registryReady`, `registryStatus` and an optional `code`.

| Status | Operator action |
| --- | --- |
| compatible | Continue. The observed queue passed configuration checks. |
| incompatible | For `AUDIT_WORKER_REGISTRY_MISMATCH`, load historical definitions with the exact name, revision, hash and tenant mode, or restore fallback settings for older formats. For `AUDIT_WORKER_POLICY_NOT_READY`, supply the required policy resolver. |
| incomplete | `AUDIT_WORKER_REGISTRY_INCOMPLETE` means more work remains than the scan limit. Increase the reviewed limit or use [bounded startup draining](SCALABILITY.md#recover-an-oversized-startup-queue) with compatible workers, then recheck. |
| unchecked | Check storage, stream, policy readiness and connectivity. Treat this as unavailable. |

The scan uses the active queue, including delayed and leased work, in pages of 128 with one lookahead. It stops at a high-water mark, the first conflict or the configured bound (default 10,000, range 1–1,000,000). Use it at startup and on registry changes. Cost increases with backlog. Concurrent commits and completed work can change the result. A scan cannot prove source integrity, queue completeness or policy history availability.

On portable engines a stale queue hint for an already succeeded or quarantined delivery advances the cursor without consuming an active slot. Each scan examines at most `registryScanLimit + 128` raw entries, with one lookahead per page. If hints exhaust that allowance with more rows ahead, expect `incomplete`. PostgreSQL filters terminal entries in SQL. Unexpected envelope fields or malformed actor shapes go to full source validation and can be quarantined as `AUDIT_WORKER_SOURCE_INVALID`. The preflight alone never approves signing.

Each locked claim independently checks configuration. A conflicting group stays pending without a new attempt, lease or quarantine. A direct `runOnce()` checks the claims it reaches and can finish earlier groups. Inspect its counts and receipts even when a code is present. The supervisor `runAuditWorker` checks readiness at startup and stops on a configuration code. Correct the configuration and restart. Malformed sources still go through ordinary validation. Already quarantined work still requires authorized inspection and recovery. Omitting strict mode retains the existing handling of unresolvable source definitions, including possible quarantine.

## Choose retention and resolve pending resource types

For mixed or legacy queues, keep both fallback options. The worker reports a missing `retentionDays` or `retentionPolicyVersion` by name. If every producer uses registered v3 events, supply `eventRegistry` and `retentionMode: 'registry-only'`, **omit** both fallback options and optionally set `registryScanLimit`. This automatically enables strict checking. v1 and v2 events pause this mode. Check pending, delayed and quarantined work before switching.

After access control and tenant checks, project only the selector from a stored v3 intent. Use the helper before signing to decide how to display a pending resource.

```js
const { eventType, definitionVersion, definitionHash } = storedIntent
const summary = resolveOutboxEventDefinition(eventRegistry, {
  eventType, definitionVersion, definitionHash
})
const type = summary.resourceType
```

The frozen result contains `eventType`, `version`, `hash`, `action`, `kind`, `classification`, `severity` and declared resource and subject types. Missing, extra or mismatched selector fields throw. This helper does no I/O, authorizes no reads and cannot authenticate a source row. Keep raw identifiers and intent data out of diagnostics.

The default retention basis is the first preparation time for delivery or signing time for a provisional batch. Approve a **new** definition revision to use event time, for example `retention: { months: 1, policyVersion: 'r2', startsAt: 'occurredAt' }`. An explicit `'createdAt'` also changes the definition hash. Leave the field absent on existing revisions. Supply a trusted occurrence timestamp, with application clock and skew checks. Future times extend the deadline. Calendar months clamp to the last valid UTC day. A delayed event may already be expired when signed. It is still delivered, with its real creation time and signed deadline. Retries reuse preparation. No new deletion runs automatically. Continue to honor holds and use [authorized lifecycle operations](LIFECYCLE.md).

For `startsAt: 'occurredAt'`, ordinary and deferred capture and reconciliation reject an out-of-range deadline before database access. External effects inside callbacks cannot be rolled back. Keep messages and HTTP requests outside the transaction and reconcile uncertain outcomes before dispatch.

## Preserve the first failure during shutdown

An append rejection stops the logger. `close()` waits for pending writes and can reject again with the persistence error in `error.cause`. An unconditional throwing `finally` can hide the original error. The [injected-client example](../examples/express-injected.cjs) uses this pattern on all logger operations.

```js
async function withAuditLogger(logger, work) {
  let result
  try { result = await work(logger) }
  catch (error) {
    try { await logger.close() } catch { /* primary error takes precedence */ }
    throw error
  }
  await logger.close()
  return result
}
```

A close-only failure propagates. For internal classification inspect an allowlisted `error.code` or `error.cause?.code` such as PostgreSQL SQLSTATE `22001`. Never export the raw error, SQL, arguments or connection details. Close before committing a caller-owned transaction. After an ambiguous write reconcile persistent evidence before retrying.
