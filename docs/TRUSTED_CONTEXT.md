# Trusted async context and tenant-bound access

`createAuditContext()` creates an independent context manager for a trusted Node.js backend. Use `run(context, callback)` to establish an identity, `current()` to read it and `bind(logger)` for tenant-scoped writes and queries. An identity can include one authenticated role.

```js
{
  tenantId: 'opaque-tenant-17',
  actor: { type: 'user', id: 'opaque-actor-42', role: 'reviewer' },
  correlationId: 'opaque-operation-93'
}
```

Tenant, actor ID, optional actor role and correlation strings accept up to 200 characters. Actor type accepts up to 100. Each value must be nonempty and free of control characters and surrounding whitespace. Only plain objects with own, enumerable data properties are accepted. Unknown keys, accessors, symbols, hidden/undefined fields and prototype keys reject before entering the callback. Validation does not execute getters or `toJSON`. The manager keeps a separate frozen snapshot, so mutating the supplied object cannot change an active identity.

## Application authority

Create context from authenticated server sessions or an authorized worker identity. The application must establish authorization, tenant membership and the meaning of the correlation ID before calling `run`. Request bodies, arbitrary headers, query parameters and database rows are not authorities merely because their values fit this schema. Anyone able to run arbitrary code with access to this manager can create an authorized scope; this API does not sandbox application code or authenticate a user.

```js
const { createAuditContext, createAuditLogger, MemoryAuditTransport } = require('auditweaver');

const context = createAuditContext();
const logger = createAuditLogger({
  integrityKey: Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64'),
  transport: new MemoryAuditTransport() // Development only; select qualified durable storage for deployment.
});
const audit = context.bind(logger);

await context.run({
  tenantId: session.tenantId, // Verified server session and application authorization.
  actor: { type: 'user', id: session.actorId },
  correlationId: serverOperationId
}, async () => {
  await audit.log({ eventType: 'document.read', resource: { type: 'document', id: documentId } });
  const page = await audit.query({ eventType: 'document.read', limit: 50 });
  // Every returned record has the authenticated tenant. Apply purpose/resource permissions as well.
  return page;
});
```

When a direct event policy matches `actorRole`, pass the effective role from the host’s authorization decision as `actor.role` in `run`. Omit it for identities without a role. The signed actor can retain the role under the logger’s privacy settings. PostgreSQL outbox v1 and policy-bound v2 accept only actor type and ID, so outbox capture rules must use the facts available in that path. [Policy matching](POLICY.md)

The example assumes authenticated `session` and authorized `documentId` values established by the host. A tenant match does not establish permission to read every audit record in that tenant. Apply purpose, resource and actor-level authorization in the application before querying. A data-access event observes only the explicitly logged fact; the library does not infer that every database read was captured.

## Async propagation and lifetime

`run` returns the callback's synchronous result or a native promise for its asynchronous result. `current()` propagates through supported Node.js asynchronous work, including awaits, while that scope is active. Different concurrent runs and different manager instances keep independent scopes. Outside a scope, after expiration or after context loss, `current()` and the bound methods fail closed.

Nesting requires the same tenant, actor type, actor ID, actor role (including its absence) and correlation ID. A nested identity switch rejects before its callback executes. Separate authorized entry points must begin outside the previous scope. An expired detached callback cannot start another run using its stale authority. These rules prevent accidental impersonation through a nested convenience wrapper; they do not prevent trusted host code from using a separate manager or the original logger.

The scope expires when the callback synchronously returns/throws or its native promise settles. Await all intended audit operations inside that callback. Timers, unawaited promises and other detached work that later call `current`, `log` or `query` encounter an expired scope. A nested child is also invalid when its parent expires, even if the child promise has not completed. Non-native thenables are rejected without invoking their `then` accessor; return an ordinary value or native promise.

Revocation prevents subsequent use of authority. It cannot undo an append already admitted while the callback was active, cancel an underlying database request or erase persisted evidence. Bound writes and reads recheck liveness before returning results. If the callback returns before an admitted operation completes, its promise rejects after completion and the application must reconcile any admitted write as usual. No successful business commit, atomic transaction or durable delivery guarantee follows from an active context.

Worker threads, child processes, queues, network messages and scheduled jobs do not inherit this manager. At those boundaries, authenticate/authorize the new worker independently and establish a new context from a minimal, verified message. Never serialize the manager or treat an incoming tenant/actor/correlation object as authenticated authority. For queue retries, preserve approved occurrence and correlation facts under the delivery contract without copying raw requests or secrets.

## Bound facade and storage assumptions

`bind(logger)` accepts a direct `AuditLogger` instance and returns a frozen facade exposing only `log(input)` and `query(filters = {})`. It uses captured logger methods and rejects duck types, subclasses, proxies and forged instance prototypes. It exposes no transport, global query, purge, maintenance, export, checkpoint or key administration handle. Keep the original logger and storage credentials in separately authorized infrastructure code.

Bound writes inject tenant, actor and correlation from the active snapshot. Callers may not supply `tenantId`, `actor` or `correlationId`, including an equal value, `undefined`, a hidden property or an accessor. `operation.correlationId` is rejected as another source of correlation authority. The same opaque trusted correlation belongs at the top level; other nested application facts must not be represented as an authenticated identity. Subject/resource IDs remain explicit application facts requiring their own authorization and minimization.

The direct logger remains responsible for privacy, event normalization, append acknowledgement and signing. Configured actor redaction may minimize actor fields; this binding does not bypass privacy controls to keep raw identity values. No signing key, raw request or authenticated session is included in the context snapshot.

Bound queries reject any caller `tenantId`, inject the active tenant and validate normal filters before calling storage. They snapshot the returned page and reject the entire result if a record has no matching own tenant field, rather than returning a partial page. Returned pages are deeply frozen. Pages are bounded by normal query limits (1–1000 records) and an additional 8 MiB / 200,000-node snapshot budget; narrow the query when a page exceeds it. The facade does not verify signatures, establish a consistent database snapshot or detect records hidden by corrupted unsigned selection indexes. Use complete stream verification and independently held checkpoints for integrity evidence.

This enforces the facade's tenant scope for trusted direct-logger calls and checks returned data before releasing it. It does not isolate database credentials, apply row-level security, authorize all other code in the process or prevent use of a separately obtained raw storage handle. A storage adapter that ignores filters causes rejection if it returns other-tenant records; it may still omit records. Use separate principals, row-level security, schemas/collections or separate databases as required by the deployment's isolation requirements. Database permissions, TLS, encryption, backups and privileged administration remain deployment controls.

## Export, maintenance and pseudonym design

The separate `bindExporter`, `bindStreamExporter` and `bindControlReporter` grants use the active scope, a host authorization check, verification keys and a protected checkpoint. The plain read/write facade does not grant export or administration. [Export API](CLI_AND_EXPORT.md)

The policy engine derives selected-field HMAC pseudonyms from the tenant, policy ID and path. Legacy redaction has its own logger-level key and can produce linkable values across tenants. Hold the master key privately, use separate authorized verifier credentials and document the expected impact of rotating the relevant privacy key. Set `pseudonymScope:'tenant'` and a non-secret `privacyKeyId` to enable versioned purpose-separated tenant keys for direct event redaction too. Use this with a bound logger. The implementation derives keys using HMAC-SHA-256 over a JSON array of namespace, key ID, tenant and purpose. A new privacy key or key ID changes derived values. The signed envelope records the derivation version and key ID. Keep retired privacy keys privately only where authorized linkability is required. Signature verification needs the appropriate signing key, independent of the privacy key. The master holder can correlate candidate values. Existing events remain verifiable without rewriting; enabling the feature changes newly produced pseudonyms and can break cross-version joins. [Policy projection](POLICY.md)
