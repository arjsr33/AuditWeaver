# Policy-bound PostgreSQL outbox capture

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

The policy-bound wrapper admits minimal outbox facts against an explicitly selected immutable PostgreSQL policy revision before persisting each intent. With `transaction` the primary is checked before application SQL. With `transactionAfter` final admission follows SQL and failure rolls back the owner transaction. For external capture the application must roll back on failure. It binds that revision and its deterministic capture decision to every intent. The worker later resolves the captured historical revision, even if another policy has since become active. This closes a narrow capture-policy gap; it does not add arbitrary business payload capture.

## Explicit revision selection

```js
const policyHistory = createPostgresPolicyHistory({
  pool: policyPool,
  schemaName: 'public',
  authorize: authorizePolicyAdministration
});
// An authorized activation returns { revision, revisionId, contentHash }.
const policyRevision = await policyHistory.activate(approvedActivation, administratorCredentials);

const outbox = createPolicyBoundPostgresOutbox({
  pool: businessPool,
  policyHistory,
  policyCredentials: policyReadCredentials,
  policyRevision,
  schemaName: 'public', tableName: 'audit_outbox',
  maxEvents: 100, maxBytes: 262144
});

await outbox.transaction({
  transactionId, tenantId,
  actor: { type: 'user', id: actorId }, correlationId,
  intent: { deliveryId, occurredAt, kind: 'update', result: 'success', resourceId }
}, async transaction => {
  await transaction.query(preauthoredUpdateSql, boundValues);
});
```

The public `createPolicyBoundPostgresOutbox` options are existing native outbox options plus `policyHistory`, `policyCredentials` and mandatory `policyRevision`. Credentials stay in the trusted configuration closure; they are not included in intents, receipts, policy bindings or errors. Use an authorized read identity and configure the history pool's connection/query timeouts.

The explicit revision prevents a retry from accidentally adopting whichever policy is now active. The first transaction or reconciliation on a pinned outbox instance loads and verifies authorized immutable history, selects that exact revision ID/hash, compiles its snapshot, and caches that verified immutable selection for subsequent calls on the same instance. Additional `transaction.capture()` calls use the same pinned revision within the same business transaction. A new active policy does not change in-flight capture or an identical restart/reconcile request. Deploy a deliberately selected newer revision for new operations; retain the original revision descriptor for unresolved/repeated operation identities.

The history loader is the existing append-only PostgreSQL history interface (bounded to 256 activations per table). Its authorization, record immutability, revision ceiling and database-owner limitations continue to apply. A valid content hash identifies normalized policy content; it is not evidence that a policy was legally reviewed or that a compromised database administrator cannot forge source records.

## Facts and minimization at admission

Registered v3 intents use the approved event name, action, entity types, classification, severity, purpose, result and jurisdictions at capture and delivery. The following table describes legacy v2 facts.

| Policy dimension | Captured value |
| --- | --- |
| `eventType` | `audit.outbox.<kind>`. |
| `action` | The intent kind. |
| `tenantId` | Trusted transaction tenant UUID. |
| `actorType` | Trusted transaction actor type. Actor roles are not accepted by this intent format. |
| `resourceType` | `opaque_reference` when an opaque resource UUID exists; otherwise absent. This is not an inferred application model type. |
| `sensitivity` | The explicit supported intent sensitivity, when supplied. |
| `jurisdiction` | Empty for v2; no jurisdiction or legal applicability is inferred. |

Metadata and data are null at admission. Existing intent validation still rejects bodies, headers, errors, arbitrary strings, before/after values and selected-change payloads. IDs remain bounded opaque UUIDs, and occurrence time/kind/result/bulk summaries retain their exact native validation. Business SQL parameters are used for the source operation but are not copied into audit capture. No new raw persistence channel is introduced.

Policies determine capture of these minimized facts. A matched required rule cannot overlap an exclusion: the policy compiler rejects that configuration. Predeclared primary exclusion rejects with `AUDIT_OUTBOX_POLICY_REJECTED` before the business pool connects or work runs. Additional exclusion poisons the existing transaction and rolls back business changes and captured intents. There is no successful transaction return that silently drops a required audit intent. This wrapper intentionally aborts an excluded primary operation rather than interpreting exclusion as authorization to commit without audit.

Field directives for metadata/data do not create payloads where none exist. Version 2 worker evidence keeps metadata/data null; it does not add the legacy generated `outboxCapture` metadata under a captured policy that never evaluated that value. General event projection and approved scalar changes remain available through the explicit logger API, rather than being silently enabled in this restricted outbox format.

## Persisted binding and historical worker resolution

Legacy bound source envelopes use version 2 and a separate version-2 content-hash domain. Their additional `policyBinding` contains exactly:

```js
{
  version: 1,
  revision, revisionId,
  policyId, policyVersion, contentHash,
  decisionHash,
  capture: 'required' // or 'include'
}
```

The binding is bounded to 1,024 bytes. It stores no source values, credentials, arbitrary rule match labels or complete policy snapshot. The content hash identifies the normalized immutable configuration stored in the policy-history table. The decision hash uses a separate versioned domain over the full deterministic decision, including rule IDs, paths, reasons and captured activation sequence. Source-envelope content hashing also covers the binding.

The worker requires a resolver for bound version-2 and version-3 sources:

```js
const policyResolver = createPostgresOutboxPolicyResolver({
  policyHistory,
  policyCredentials: policyReadCredentials
});
const worker = createPostgresOutboxWorker({
  ...approvedWorkerOptions,
  policyResolver
});
await worker.runOnce();
```

`createPostgresOutboxPolicyResolver` returns a branded async function with `ready(): Promise<void>`. The native worker checks authorized history freshness through `ready()` before acquiring any worker transaction client, including reconciliation — probing `policyHistory.latestRevision(credentials)` when available and reloading the full history only when a newer revision exists (eliminating redundant full reloads on idle polls). Resolution itself makes no database call: it selects the exact captured revision from that verified snapshot, reconstructs the same facts and checks policy ID/version/hash, capture and decision hash. The signed delivered event receives the reconstructed full `policyDecision`. It does not adopt the latest activation.

A valid revision captured after a preload can be absent from the cached view. The worker backs off that row within the retry budget and refreshes history before the next batch. Exhaustion quarantines the row. Missing or unavailable history never triggers policy bypass. Invalid reference/hash/decision content is rejected as a source-integrity failure. Native admission/resolver hooks are branded internal interfaces; caller-forged hook objects and caller-supplied intent bindings reject.

The worker's stable prepared event and progress receipt bind the same historical decision across retries/restarts. Source intents and immutable policy revisions must remain available under a reviewed lifecycle; do not delete their provenance merely because a delivery succeeded. The outbox source remains trusted database evidence, and its unkeyed content hash is not a signature against a privileged database attacker.

## Compatibility and deployment boundaries

Legacy version-1 intents remain byte-compatible and retain their original meaning. A configured resolver does not retroactively add policy claims to them. Reusing an old version-1 delivery/transaction identity through the bound version-2 path fails content identity checks before repeating work. Do not rewrite, backfill or re-sign historical intents to fabricate an evaluated policy. New capture semantics require new approved operation identity and deliberate deployment configuration.

The wrapper and resolver do not reserve a globally mandatory policy mode for every independent database writer. Deployments requiring policy-bound capture must route all relevant operations through this wrapper, restrict direct native/uninstrumented writes and verify source coverage. Exact operation identity, audit stream ownership, retries, bounds, reconciliation and worker authority retain the [outbox](OUTBOX.md) and worker contracts. No distributed cross-database atomicity or universal exactly-once guarantee is added.
