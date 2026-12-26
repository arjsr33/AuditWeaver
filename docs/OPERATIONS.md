# Operating AuditWeaver

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

## Trust boundary and responsibilities

Run AuditWeaver in a trusted Node.js backend or worker. Never bundle signing keys or database clients into browser code. Authenticate requests first; derive actor and tenant identity from your server session. Validate business metadata before logging. Treat all stored payloads as untrusted when viewing/exporting them: verify signatures, escape output, authorize access and enforce tenant filters.

AuditWeaver does not provide an HTTP ingestion endpoint, dashboard, authentication, permissions, encryption at rest, regional hosting, backup management, breach notification delivery, consent collection or statutory filing. Its jurisdiction labels document intended policy scope; they do not enforce legal applicability.

## Delivery, outages and transactions

An awaited `log()` returns after acknowledged append. The queue is in process memory and is not durable. `maxPending` (default 1000) bounds queued writes; exceeding it rejects immediately. `maxEventBytes` (default 256 KiB) bounds the input and final envelope. A request that exceeds limits is rejected, not silently discarded. A host may alert, reject the business operation or enqueue an authorized retry, depending on its requirements.

An event with no supplied result records `outcome.result: 'unknown'`. An explicit result is an application assertion about the described operation; append acknowledgement cannot establish that result or a business commit. The security helper still defaults to failure when outcome is omitted, and Express derives an HTTP result. Use the [operation contract](OPERATIONS_SCHEMA.md) to distinguish attempt, statement, commit and rollback evidence. Preserve historical outcomes unchanged when upgrading.

When append rejects, it may already have committed remotely. The logger stops that stream and rejects queued and future writes. Reconcile storage before creating a replacement logger. A new instance always uses a new stream; it does not resume the old chain. Do not retry an operation blindly: event IDs and (stream, sequence) are unique, but a new `log()` creates a new event ID and can duplicate a business fact. Keep your business operation/correlation ID in reviewed metadata for reconciliation.

A successful business transaction followed by a failed audit write is a dual-write problem. A separate pool or middleware cannot make those writes atomic. Use an application-owned outbox:

1. In the business transaction, commit both the state change and a minimal outbox record with a stable business ID.
2. A worker reads the outbox and calls AuditWeaver, awaiting durable acknowledgement.
3. Record the delivered event ID and clear/mark the outbox record with your application's idempotency rules.
4. Resolve crash windows between delivery and acknowledgement by checking delivery records; do not assume exactly-once behavior.

The outbox must itself protect sensitive data, have retention/access controls, and preserve the original business event time in approved metadata. AuditWeaver `createdAt` is the audit envelope creation time. For same-database PostgreSQL use the dedicated [transaction capture](OUTBOX.md) and [delivery worker](OUTBOX_WORKER.md). Other architectures require their own receipt and recovery protocol.

## Express lifecycle

Register middleware before routes. It emits one HTTP envelope on `finish` or aborted `close`. It obtains route templates, skips body/query capture, and hashes IP/user agent. Configure Express proxy trust yourself: middleware uses `req.ip` or socket address and does not parse arbitrary forwarded headers.

`res.locals.audit` can provide event type, classification, actor/subject/resource, tenant, outcome, metadata, compliance and retention fields. These values should come from trusted application code. A 2xx response is only evidence of the HTTP outcome, not a database transaction or business success.

Use the tenant-bound middleware option for authenticated routes. Configure a sanitized `onFailure(info)` to count each write failure and accumulate `info.droppedCount` for `hook_capacity_exceeded`. The hook admits at most `options.maxPending` completion tasks concurrently, counting filters, identity lookup, writes and their failure handlers. The default uses `logger.maxPending` (1000 unless configured). A full hook refuses the completion before evaluating the filter. While the capacity reporter is busy, further refusals accumulate in a count for the next notice. Each refused completion has no HTTP audit event to replay. A legacy `onError(error, req, res)` receives a representative request on grouped overflow. Without either callback, fixed-code process warnings surface failures. A failing observer emits `AUDIT_ERROR_HANDLER_FAILED`.

Stop accepting traffic, wait for active handlers/responses, await `middleware.flush()`, then await `logger.close()` and close host-owned pools. The hook waits for accepted work and asynchronous monitoring. It cannot undo an HTTP response. An observer or persistence call that never settles delays drain, so configure bounded timeouts on host dependencies. Fastify/Nest use `hook.flush()` with the corresponding shutdown order. [Framework details](INTEGRATIONS.md)

## Keys and checkpoints

Use at least 32 random bytes for signing. Decode a stored base64 secret into a Buffer instead of treating base64 encoding as extra entropy. Restrict keys to the audit writer/verifier; never expose them to client applications. Verification with HMAC also gives the verifier signing capability.

Set a meaningful `keyId`. Rotate by draining the old logger and creating a new instance with the next key ID/key. Store keys required to verify retained events in a protected keyring. When correlation continuity is needed, supply a separate stable `pseudonymizationKey`; rotating the derived privacy key changes pseudonyms. Plan privacy key rotation and eventual deletion separately from signature verification.

For every active stream, periodically copy `{streamId,sequence,hash}` to a separately trusted append-only store or signed checkpoint service. `getCheckpoint()` reports only acknowledged writes. Maintain an inventory of expected stream IDs: deleting an entire unregistered stream is otherwise invisible. Verification checks events against independently obtained checkpoints; retrieving both events and the expected endpoint from the same compromised database defeats truncation detection.

HMAC does not protect against a compromised writer, stolen keys, an attacker rewriting both the log and its trusted checkpoints, or facts the application never recorded. Use restricted identities, monitored infrastructure, external checkpoints and backups as required by your threat model.

## Retention, holds and storage roles

Approve purposes and retention rules before deployment. Assign policy versions and keep policy decision records. Scheduling purge is the host's responsibility. It runs across the adapter's configured table/collection, not just a logger tenant; it must use an authorized maintenance identity and account for every tenant sharing storage.

Use separate database roles for append, authorized read/export and retention deletion. Schema/index management belongs to migrations. Avoid giving application writers `UPDATE`, `DELETE` or DDL privileges. SQL row-level security or separate tenant storage may be appropriate where application-level filters are insufficient. Configure database TLS and storage encryption; examples' local insecure settings are only for isolated tests.

The signed creation-time hold remains immutable. On PostgreSQL, use the separately authorized lifecycle interface for later tenant-wide or event-scoped holds and releases. Route every deletion for its managed table through that interface and registry. A direct adapter purge bypasses the registry. Other storage engines need a host-owned workflow to coordinate later holds with deletion. [Lifecycle and roles](LIFECYCLE.md)

Authorized deletion changes stream continuity. Before deleting, record the authorized scope, reasons, policy version, counts and boundary checkpoints in your maintenance system. Retained contiguous segments can use previous checkpoints; arbitrary internal deletion creates gaps requiring independently anchored segments. Successful HMAC checks on remaining events do not prove that erased evidence never existed. Coordinate backups, exports and archives with your approved retention and erasure policy.

## Queries and reports

Database indexes support filtering, but are outside the signed envelope; a privileged attacker can modify indexes/selection fields and hide records from a query. Verify complete stream exports against external checkpoints, not only isolated filtered search hits. Enforce tenant and purpose authorization in the host; `tenantId` is metadata and is not an authorization boundary.

Offset pagination is bounded per page and stable only for an unchanged dataset. For consistent compliance reports, use a fixed cutoff with a database snapshot/export and avoid concurrent purges. Correlation IDs must be opaque, stable and scoped consistently. Date-window filters can exclude an intake or response, so review reporting cohorts before using the aggregate for statutory reporting.

## Production qualification

The included unit and real-engine tests verify mechanics. Before release into a particular application, benchmark realistic event sizes and sustained/concurrent throughput; inject connection resets, timeouts, ambiguous writes and process crashes; verify alerts, backpressure, shutdown and recovery. Test storage capacity, index growth, backup restore, external checkpoint recovery and permissions. Have the integration and legal retention decisions reviewed. Record exact runtime/driver/server versions and review them as dependencies and laws change.
