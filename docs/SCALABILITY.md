# Scaling AuditWeaver

These controls are optional across PostgreSQL, MySQL, MariaDB, SQL Server and MongoDB. All existing 0.1.x schemas, grants, keys, definition hashes and signed envelopes carry forward. Keep the current settings on first upgrade. Measure a representative workload before changing a budget.

## Size a registry

Every distinct event type and version pair occupies one definition, regardless of how many events refer to it. For example, 130 types with two revisions each require 260 slots. The default remains 256. A definition snapshot also has independent byte, depth and complexity limits to bound startup work and resident memory. Raising a count alone may leave another limit binding.

```js
const { createOutboxEventRegistry, inspectAuditCapacity } = require('auditweaver')
const eventRegistry = createOutboxEventRegistry(approvedDefinitions, {
  maxDefinitions: 512,
  maxRegistryBytes: 1024 * 1024
})
const { warning, metrics } = inspectAuditCapacity(eventRegistry, { warnAtPercent: 75 })
if (warning) console.info(metrics.definitions, metrics.bytes, metrics.nodes)
```

Use the same approved revisions on each worker, signer and producer. Install readers first, then deploy writers. Preserve selectors required by pending, prepared, quarantined and replayable sources, including backups you might restore. Never edit a historical definition in place. Changing budgets leaves the definition hash unchanged. A rollback to an older process requires its original limits and complete selector coverage. Plan this before producing an event an older process cannot read.

| Configuration | Default | Allowed opt-in maximum |
| --- | ---: | ---: |
| Event registry `maxDefinitions` | 256 | 10,000 |
| Event registry `maxRegistryBytes` | 262,144 | 16,777,216 |
| In-memory policy `maxRules` | 128 | 1,024 |
| In-memory policy `maxPolicyBytes` | 65,536 | 524,288 |
| In-memory policy `maxProjections` per policy | 256 | 1,024 |
| In-memory policy `maxMatchValues` per list | 32 | 128 |
| Direct logger `retentionLimits.maxRules` | 128 | 10,000 |
| Direct logger `retentionLimits.maxScheduleBytes` | 32,768 | 4,194,304 |
| Coverage `maxRegistrations` | 256 | 4,096 |
| Coverage `maxOperations` per registration | 32 | 128 |
| Coverage `maxRouteSources` | 64 | 1,024 |
| Coverage `maxRoutesPerSource` | 128 | 4,096 |

All limits in this table are positive integers. Event snapshots allow 16,000 visited nodes through 256 definitions, then 64 times the configured count, with depth 5. Policy snapshots allow the greater of 4,096 and 32 times the rule budget, with depth 10. Retention allows the greater of 20,000 and six times the rule budget plus four. Byte counts are UTF-8 JSON sizes. Early validation can stop at the first observed overrun.

Pass policy options to `createPolicyRegistry(options)`. Policy evaluation and retention selection index exact event types while retaining wildcard rules, priority and conflict checks. The policy limits above apply to the direct in-memory registry. Each registry still holds at most 128 snapshots and 256 activations. Durable policy history and transactional policy replay keep their existing formats and budgets. A rule still has at most 64 projection directives. Supply `retentionLimits` only alongside a direct `retentionSchedule`.

Pass coverage options to `createCoverageRegistry(options)`. Registration and route payloads retain default 4 KiB and 16 KiB limits. Explicit per-source settings raise them to at least 1,024 plus 136 bytes per operation or 240 bytes per route. Each aggregate category also stops at 65,536 entries. Existing operation vocabularies and route validation still apply.

### Diagnostics

`inspectAuditCapacity(target, { warnAtPercent: 80 })` returns frozen `{ kind, warning, metrics }` with `{ used, limit, remaining, warning }` for each metric. Thresholds are whole percentages from 1 to 100 inclusive. Warning starts at the threshold. Inspect each process independently. No selectors, identifiers or event payloads are returned.

- Event registries report definitions, distinct event types, revisions beyond the first per type, bytes and nodes. Types and revisions share the definition budget. Use `definitions.remaining` for free slots.
- Policy registries report snapshots and activations plus peak per-snapshot rules, match list size, projections, bytes and nodes.
- Coverage reports source and total counts plus peak operations per registration and routes per source.
- Loggers report pending writes against `maxPending` (default 1,000). A configured schedule adds retention rules, bytes and nodes to logger and factory snapshots. A factory has no shared queue.

Capacity errors have `code`, `metric`, `actual`, `limit` and `excess`. The codes are `AUDIT_REGISTRY_CAPACITY_EXCEEDED`, `AUDIT_POLICY_CAPACITY_EXCEEDED`, `AUDIT_RETENTION_CAPACITY_EXCEEDED` and `AUDIT_COVERAGE_CAPACITY_EXCEEDED`. Invalid labels, duplicate selectors, conflicting rules and invalid options still fail validation. Capacity diagnostics never grant permission to drop evidence or bypass queue backpressure.

## Reuse configuration and measure waits

```js
const { createAuditLoggerFactory, createAuditTimings, PostgresAuditTransport } = require('auditweaver')
const timings = createAuditTimings()
const factory = createAuditLoggerFactory({ integrityKey, keyId, serviceName, timings })
const client = await timings.measureConnection(() => pool.connect())
try {
  const logger = factory.create(new PostgresAuditTransport({ client }))
  // Use the normal append, close and transaction error-handling sequence.
  await useAndCloseLogger(logger)
} finally {
  client.release()
}
console.info(timings.snapshot())
```

The host owns connection acquisition, transaction boundaries, failure handling and cleanup. See [application integration](APPLICATION_INTEGRATION.md). A factory takes direct logger options except transport. It validates configuration once. Each `create(transport)` returns a fresh independent stream, checkpoint, fault state and queue. Keep one logger for a continuous direct stream. Supply fresh configuration for key rotation. A supplied mutable policy registry remains live and shared. A per-logger pending limit cannot bound every logger in a fleet. Bound concurrent connections and work at the application boundary.

The opt-in collector reports only count, failed count (`failed`), total milliseconds and maximum milliseconds for `connectionWait`, `queueWait`, `prepare`, `sign` and `append`. Use it on a direct logger, factory or transaction signer. Wrap acquisition explicitly. Times are local elapsed durations, including scheduling delays. Append counts represent persistence calls and can cover multiple events. No operation labels, raw errors or payloads are retained. A successful append inside an external transaction remains provisional.

PostgreSQL transaction signers accept `batch: true` for a single multi-row insert per signed batch under the existing savepoint. The default preserves individual statements. Review statement-level triggers and benchmark actual database latency first. The other transactional signers already use grouped persistence. Each event keeps its own signature and chain position.

## Recover an oversized startup queue

```js
await runAuditWorker(worker, { signal, startupDrainBatches: 8, exitOnQuarantine: true })
```

Use a native worker with `registryCompatibility: 'strict'` or `retentionMode: 'registry-only'`. Continuous mode requires an AbortSignal. The default fails startup on an incomplete scan. `registryScanLimit` defaults to 10,000 active candidates and permits 1 to 1,000,000. It is separate from definition count.

Only a confirmed excess active candidate enables the opt-in drain. Health remains incomplete. A bounded 1–10,000 ordinary batches can commit valid deliveries before the next full health check. A later mismatch can still stop startup. Each claim retains locked validation, leases, retry and reconciliation rules. Empty or retry-only batches end draining early. Unknown outcomes require reconciliation. An abort stops new work after in-flight work settles. A mismatch, inaccessible scan or stale-hint budget exhaustion cannot authorize this mode. Resume steady polling only after a successful recheck. Inspect the backlog and fix missing historical definitions before restarting. See [delivery checks](DELIVERY_CHECKS.md).

Worker `maxEvents` defaults to 100 (maximum 1,000), `groupSize` to 32 (maximum 64) and `maxBytes` to 262,144 (maximum 16 MiB). A shared stream still serializes head advancement. Larger registries do not accelerate a saturated database.

## Report and verify with bounded pages

`logger.getConsumerRequestMetrics(filters, { pageSize, maxEvents, maxRequests })` aggregates pages incrementally. Default page size is 1,000 (maximum 1,000), default event budget 100,000 (maximum 10,000,000), and default request budget the smaller of 100,000 and the event budget (maximum 1,000,000). Use positive integers. Narrow the reporting window or raise the applicable budget on overflow. No partial report is returned. Exact deduplication and medians retain state proportional to distinct requests. This reader uses offset paging. Use a stable reporting interval and snapshot-capable reader for consistent results during concurrent writes.

All five `verify*Snapshot` functions accept optional `onProgress({ checked, streams, pages })`. The callback receives frozen cumulative counts after each verified nonempty page. It runs inside the consistent read and is awaited. Keep it short and avoid database calls on the same connection. Callback failure yields `valid: false` with reason `progress_failed`. Only the final successful result confirms the digest. Progress supplies neither a checkpoint nor a resume token. Snapshot defaults remain 64 rows per page and one million events. Pages are bounded to 512 rows and 16 MiB of configured event capacity. Verified stream exports keep their existing 10,000-event and 16 MiB bounds.

## Reproduce measurements

From a development checkout run `node --expose-gc scripts/benchmark-scalability.js` and `node scripts/benchmark-signing.js`. The first checks 256–10,000 definitions, indexed policy matches and exact request aggregation. Heap deltas vary with garbage collection. The second checks synthetic signatures and persistence call counts without database I/O. For database results use [transactional operations](TRANSACTIONAL_OPERATIONS.md) and the [multi-engine guide](TRANSACTIONAL_DATABASES.md). Measure queue age, pool saturation, retained bytes, slow tenants and restore time alongside throughput.
