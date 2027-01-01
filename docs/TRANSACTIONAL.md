# Transactional audit capabilities

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

## Baseline and compatibility

The 0.0.2 and 0.0.3 registry archives have identical runtime source. The development copy also matched before this change. In each copy an independent input probe rejected eventType, classification, resourceType, subjectId, compliance, consumerRequest and retention. The worker accepted jurisdictions, retentionSchedule and retentionDayz. Fixed fields are intentional data minimization. Accepting unused settings is a configuration defect.

| Component | 0.0.2 / 0.0.3 contract | Gap or boundary |
| --- | --- | --- |
| Direct logger | Normalizes, minimizes, applies optional policy and signs events in process | A transport ACK cannot confirm a business commit |
| PostgreSQL transport | Stores complete signed envelopes and indexes actor, subject, classification, tenant and event type | Filtering indexes need separate protection. No operation instrumentation |
| Transactional capture | Owns BEGIN through COMMIT, reserves a mandatory primary and supports multiple provisional captures | Secondary results may already follow queries. The primary cannot depend on returned values |
| Policy-bound capture | Pins a revision and replays an admission decision | Synthetic event names, empty jurisdictions and opaque resource types constrain matching |
| Worker | Leases, retries, verifies prepared content, locks stream state, appends and advances atomically | UUID selection, global retention, duplicated envelope validation and no aggregate backlog inspection |
| Lifecycle | Separate authorized holds and expiry for signed rows | Purging source or progress can invalidate replay and reconciliation |
| Consumer and compliance | Direct classification, request phases and technical hints | No transactional request facts. Hints cannot decide applicability |
| Query and export | Tenant-bound queries, bounded export and signature checks with external checkpoints | A filtered subset cannot establish a complete chain. CSV encodes each complete envelope as JSON |
| Frameworks and sources | Express, Fastify, NestJS, Prisma and MongoDB integrations observe documented paths | HTTP completion and ORM success do not establish commit. Database sinks are separate |

The old worker declarations omitted the three ignored settings, while JavaScript accepted them. The old intent declarations correctly excluded arbitrary fields. Historical v1 and policy-bound v2 rows must remain readable.

## Choosing a mode

| Path | Persistence boundary | Evidence and ordering |
| --- | --- | --- |
| `createAuditLogger` | The configured adapter acknowledges an append | Per-event HMAC and a process-local stream per logger. No observation of other clients |
| `PostgresAuditTransport` | One insert on the supplied connection | Preserves a signed envelope. A pool usually autocommits. A checked-out transaction can roll back |
| `createPostgresOutbox` | Application writes and the mandatory intent share one transaction | Committed capture receipt after acknowledged owner commit. No signature until delivery |
| `createPolicyBoundPostgresOutbox` | Same boundary with a pinned historical admission decision | Exclusions reject capture. An excluded deferred primary rolls back owner SQL. Policy history must be authorized and available |
| `createPostgresOutboxWorker` | Audit row, delivery success and stream head commit together | Continuous sequence in one configured stream, serialized across workers. A backlog delays evidence |
| `createPostgresTransactionSigner` | Signed inserts on one pinned client, inside the caller's transaction | One fresh stream per append batch. Atomic rollback and sequence within that batch. No continuity across calls |

Per-event verification establishes consistency with the verification key. A complete stream check also requires ordered predecessors and a trusted endpoint. Whole-archive comparison requires an independently retained inventory or digest. None can establish that every application operation was instrumented. A key holder can create valid HMACs.

### Declaring event semantics

```js
const aw = require('auditweaver')
const { randomUUID: id } = require('node:crypto')
const { definitions } = require('./definitions.json')
const eventRegistry = aw.createOutboxEventRegistry(definitions)
const capture = { pool: applicationPool, schemaName: 'audit', eventRegistry }
const outbox = aw.createPostgresOutbox(capture)
const descriptor = {
  transactionId: id(), tenantId: session.tenantId,
  actor: { type: 'user', id: session.actorRef }, correlationId: id(),
  intent: {
    deliveryId: id(), occurredAt: new Date().toISOString(),
    eventType: 'record.added', definitionVersion: 'v1', kind: 'create'
  }
}
// Allocate and retain this descriptor once per authorized command.
const result = await outbox.transactionAfter(descriptor, async tx => {
  const added = await tx.query(
    'INSERT INTO records (tenant_id) VALUES ($1) RETURNING public_id',
    [descriptor.tenantId])
  if (added.rowCount !== 1) throw new Error('Write failed')
  const resourceId = added.rows[0].public_id // purpose-specific opaque UUID
  return { outcome: { result: 'success', resourceId }, value: resourceId }
})
```

Use the [definition file](../examples/worker/definitions.json) as a starting point. Give the worker the same approved registry. Only use trusted code and reviewed configuration to populate definitions. Never create event types, reason codes or UUIDs by encoding application content. An identifier can still be personal data. Keep the mapping separately protected.

* Approve 1–256 definitions by default, or [set larger count and byte budgets](SCALABILITY.md) for up to 10,000. Use unique `eventType` and `version` pairs. Labels are 1–64 ASCII letters, digits, dots, underscores or dashes, starting with an alphanumeric. Review `action`, `kind`, `results`, `classification`, `severity`, `purposeCode`, `jurisdictions`, optional `reasonCodes` and optional entity types. Select exactly one retention duration in whole days (1–36500) or calendar months (1–1200), plus `policyVersion`. By default the clock starts at preparation or signing. For a new revision, choose [occurrence-based retention](DELIVERY_CHECKS.md) with `retention.startsAt: 'occurredAt'`. Backlog delay can leave an event eligible for expiry on arrival.
* The intent selects `eventType` and `definitionVersion`. Supply the approved `kind`, an allowed `result`, `deliveryId` and `occurredAt`. Include `resourceId` and `subjectId` exactly when their types are declared (definitions with `resourceType` may set `resourceOptionalOnFailure: true` to omit `resourceId` when `result !== 'success'`, such as denied or failed creations). Optional `requestId` is a UUID. `reasonCode` must be listed. Existing sensitive-read and bulk restrictions still apply. `prepareOutboxIntent(intent, eventRegistry)` validates without persistence. Raw classification, jurisdiction, retention, free text and metadata overrides remain rejected.
* `actor` identifies the performer. Use a trusted user, job, service or system with its own UUID. Use `{type:'anonymous'}` without an ID only for definitions that enable `allowAnonymous`. For a failed public login select `auth.failed`, `kind:'authentication'` and `result:'failure'`. Never record credentials or attempted usernames. For one isolated deployment pass `{singleTenant:true}` as registry options on both ends (and on `createPostgresLifecycle({ singleTenant: true, ... })` when managing single-tenant retention/holds) and omit `tenantId`. Tenant-bound `createAuditContext` exports remain multi-tenant only; keep single-tenant databases separately authorized.
* The application supplies correlation, tenant and actor. Bound queries and exports need an authenticated `createAuditContext`. Unbound transport queries are administrative. A mixed-tenant sequence will have gaps when filtered by tenant. Use separate same-tenant outbox tables and streams if tenant-specific whole-stream exports are required. A shared worker never filters its source by tenant.

### Privacy and policy

Set `classification:'consent'` with a `subjectType` and `consent:'given'` or `'withdrawn'` on distinct approved definitions. Each change creates a new event. A policy version and purpose identify reviewed terms externally. Choose `data_access` for access, `admin_change` for administrative operations or `security` where appropriate. Use the central `COMPLIANCE_PROFILES` vocabulary. An empty list selects no jurisdictions. Extending the vocabulary requires reviewed profiles, mappings and declarations. See [compliance](COMPLIANCE.md).

For the sample `privacy.request` definition, keep the same opaque subject and case reference across the following intents. The host authorizes each transition and establishes its timestamps. AuditWeaver validates each record independently and does not run the request workflow.

```js
const requestedAt = new Date().toISOString()
const received = { type: 'access', phase: 'received', correlationId: id(), requestedAt }
const requestIntent = (consumerRequest, result) => ({
  eventType: 'privacy.request', definitionVersion: 'v1', kind: 'admin',
  deliveryId: id(), occurredAt: new Date().toISOString(),
  subjectId: caseSubjectRef, result, consumerRequest
})
const intake = requestIntent(received, 'success')
const decision = requestIntent({
  ...received, phase: 'responded', respondedAt: new Date().toISOString(),
  decision: 'denied', denialReason: 'unverified'
}, 'denied')
```

Use separate transactions for separate operations. For several changes that must commit together use `await tx.capture(anotherIntent)` or supply the additional intents as one batch in the external API. Each has its own delivery identity. A response requires `fulfilled`, `partial` or `denied`. A denial needs an approved reason. A fulfilled response cannot carry a denial reason. Response time cannot precede intake. The operation result describes what the application did. The request decision separately describes the disposition of the request.

Use `createPolicyBoundPostgresOutbox({...capture, policyHistory, policyCredentials, policyRevision})` and configure `policyResolver: createPostgresOutboxPolicyResolver({policyHistory, policyCredentials})` on delivery. In a deployment, give each process its own minimum credentials. Matching includes the approved type, action, classification, severity, subject and resource types, purpose code, jurisdiction and operation result. Define mandatory capture explicitly and test it with `checkPolicyObligations`. Policy binding supplies evidence of the exact decision. A descriptive version alone has no enforcement effect.

Source format 3 commits to an immutable definition hash covering the definition and single-tenant mode. Rehydration validates the selector, hash, canonical bytes and indexed identity before reconstructing facts. The signed schema-2 envelope carries `eventDefinition.version`, `hash` and the consent change when applicable. `compliance.policyVersion` identifies the definition, `retention.policyVersion` identifies the retention rule and `policyDecision` identifies the evaluated historical policy. Source content hashes are unkeyed. Restrict database writes. Keep all historical definition files in a versioned external store with backups. Never modify an existing revision in place.

Use [`resolveOutboxEventDefinition`](DELIVERY_CHECKS.md) to resolve the resource type from an authorized pending v3 selector. Verify queued revisions with strict worker health before starting delivery.

### Ownership and failure handling

On all five engines, `transaction`, `transactionAfter`, `reconcile` and `reconcileAfter` validate occurrence-based retention before acquiring a connection. Both the UTC occurrence and the resulting deadline must be representable within years 1000–9999. An invalid deadline throws a `TypeError` before business work. Only the outcome-dependent fields can wait for the result.

Keep irreversible effects outside the callback. Database rollback cannot retract an email, HTTP call or published message. Persist a separate transactional dispatch intent if the application must send one, and reconcile an uncertain commit before retrying.

`transaction` still reserves its mandatory intent before application SQL. `transactionAfter` validates the selector and identity first, serializes competing attempts by transaction ID and finalizes the primary before commit. Defer only `result`, `resourceId`, `reasonCode` and `consumerRequest`. Replaying the same descriptor returns already-committed receipts without rerunning the callback or reconstructing the previous application return value. Reconcile using `reconcileAfter(descriptor)`. The host binds the descriptor to the same business operation. Neither SQL parameters nor alternate intended business changes are fingerprinted. Keep external effects outside the callback.

For an existing PostgreSQL transaction manager, get its pinned client after `BEGIN`. Execute business SQL and then one of these calls before letting the manager commit.

```js
const provisional = await outbox.captureInTransaction(client, completeDescriptor, extras)
// Or, for synchronous evidence in place of the outbox
const signer = aw.createPostgresTransactionSigner({
  eventRegistry, schemaName:'audit', serviceName:'api', integrityKey, keyId
})
const signed = await signer.append(client, completeDescriptor, extras)
```

Choose **one** call per operation. Both require savepoints and exclusive use of the checked-out connection. A pool, multiplexing wrapper or ORM transaction that cannot expose that connection is unsuitable. Set transaction deadlines on that client. `createPostgresTransactionSigner.append()` rejects with sanitized errors exposing structured `.code` (`AUDIT_SIGNER_FAILED` or `AUDIT_SIGNER_TRANSACTION_UNKNOWN`) and `.status` (`failed` or `unknown`). For external policy-bound calls, use an independent policy reader pool with spare capacity. Roll back the entire transaction on every error, including duplicate capture. Never catch and commit. Receipts, events and checkpoints are provisional. Publish checkpoints only after the manager confirms commit. On a lost ACK discard the connection, reconcile through authoritative storage and keep the status unknown until resolved. Do not rely on absence from a replica. No committed stream cursor survives a synchronous batch rollback.

The [Express recipe](../examples/express-injected.cjs) awaits a direct append, closes the per-transaction logger and then commits. A confirmed rollback after a denial uses a separate autocommit pool once. A failed denial write needs explicit application handling. Unknown outcomes never trigger that denial path. For attempts that must survive rollback use an independent authorized writer before starting work, linked by correlation. Use `operation.phase` values `attempt` or `unknown` with an unknown result, or `rollback` with failure after a confirmed rollback.

### Framework recipes

Run `express.json({limit: ...})` before the routes. Install `installHttpFailures(app, record)` after all routes. Its callback receives only a normalized status and outcome. For this application policy, malformed JSON and size failures map to 400/413 and failure, unmatched paths to 404 and denied. Keep that choice in the host. Avoid a second terminal audit hook for the same event. Use trusted middleware context to resolve identity independently of request inputs.

In Fastify use `registerFastifyAudit(server,{record,onError})` for HTTP evidence. In NestJS use `app.useGlobalInterceptors(createNestAuditInterceptor({record,onError}))` with the application's RxJS dependency. A recorder returns the persistence promise and derives identity from trusted state. Run `outbox.transaction` or `transactionAfter` in the application service, then return the HTTP result. Drain hook `flush()` on shutdown. Fastify response completion and Nest handler completion have different meanings. Neither establishes client receipt or database commit. See [framework coverage](INTEGRATIONS.md).

See [migration, grants, deployment and recovery](TRANSACTIONAL_OPERATIONS.md) for rollout.
