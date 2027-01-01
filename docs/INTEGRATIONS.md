# Adding audit logging to an application

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

For install commands, framework registration, client wiring and test expectations, use the [application capture recipes](CAPTURE_GUIDE.md).

| Tested integration | What the application can record | Where coverage ends |
| --- | --- | --- |
| Express 5.3.0 | One response finish or premature close, route template, HTTP result and authenticated identity. | Install before the routes in scope. An earlier middleware can terminate a request before capture. |
| Node Fetch, Next.js App Router 16.5.3 and Hono 5.0.7 on Node | One handler return, throw or observed abort with a trusted identity and fixed route. | No Edge, socket, streaming completion or commit guarantee. |
| Fastify 5.12.8 | The `onResponse` hook emits the HTTP method, route template, status and result. | An abort before the hook can be absent. A recorded response does not confirm delivery to the client. |
| NestJS 12.6.3, Express platform, RxJS 7.8.2 | The interceptor records handler completion, error or early unsubscribe. | A guard can reject before interception. Exception filters and the HTTP adapter can still change the status. Non-HTTP contexts pass through. |
| Prisma Client 6.19.3 | Explicitly selected models and methods, including opted-in sensitive reads. | The extended client observes statements. Nested writes, raw SQL, bulk operations, alternate clients and the final transaction outcome require separate coverage. [Prisma matrix](PRISMA.md) |
| Native MongoDB driver 7.10.0, MongoDB 7.0.50 | Wrapped collection calls to `insertOne`, `updateOne`, `deleteOne` and optionally `findOne`. | No additional reads for preimages. Raw commands, cursors, change streams, bulk calls, other clients and transaction outcomes lie outside the wrapper. |

## Express and an authenticated application service

Install the HTTP recorder before the protected routes you want to observe. Have your authentication layer verify session identity and tenant membership and assign an opaque, server-generated correlation ID. The following example assumes that layer writes `req.auth` and `req.auditRequestId`. The application supplies the configured `logger`, `readPermittedReport` (which checks authorization before reading) and a monitoring sink called `metrics`.

```js
const { createAuditContext, createExpressAuditMiddleware } = require('auditweaver');

const context = createAuditContext();
const scoped = context.bind(logger);
const identity = req => ({
  tenantId: req.auth.tenantId,
  actor: { type: 'user', id: req.auth.actorId },
  correlationId: req.auditRequestId
});

app.use(authenticateAndAuthorizeTenant);
const httpAudit = createExpressAuditMiddleware(logger, {
  trustedContext: { context, identity },
  onFailure: info => metrics.increment(info.code, info.droppedCount ?? 1)
});
app.use(httpAudit);

app.get('/reports/:id', async (req, res) => {
  const report = await context.run(identity(req), async () => {
    const result = await readPermittedReport(req.auth, req.params.id);
    await scoped.log({
      eventType: 'report.read',
      classification: 'data_access',
      resource: { type: 'report' },
      outcome: { result: 'success' }
    });
    return result;
  });
  res.json(report);
});
```

This route withholds its response if the awaited business audit write fails. The separate HTTP completion runs after the response and reports failures to monitoring. AuditWeaver uses the selected policy before append. Choose one primary emitter for each business fact if the same service also uses ORM observation. Make sure report contents, raw identifiers from the URL and request bodies stay out of monitoring and event metadata.

Return or await the service promise inside `context.run`. Express `next()` normally returns before the downstream async handler settles, so passing `next` directly as the scope callback can expire the identity during a database operation. The HTTP completion obtains its own identity from the configured resolver. For API paths that reject before authentication succeeds, arrange a separate capture point with authority from the host’s authentication service. [Trusted context and lifetime](TRUSTED_CONTEXT.md)

`res.locals.audit` accepts plain JSON-compatible data for reviewed route annotations. The trusted-context path supplies actor and tenant. On mounted routers Express can provide a child template such as `/:id`. Set a static full template such as `res.locals.audit = {route:'/reports/:id'}` when the prefix matters. A matched `req.baseUrl`, `originalUrl` or `req.path` can contain real identifiers. If middleware sets `req.id`, it must contain a server-approved identifier because the HTTP recorder can persist it.

## Fastify and NestJS

Use the same host identity resolver and bound logger inside the framework recorder. Supply a callback that returns the native promise for persistence. Fastify registration must cover the intended routes in its plugin scope. Nest installs the interceptor through `app.useGlobalInterceptors(hook)` or the application’s selected controller scope. The Nest application supplies RxJS.

```js
const { registerFastifyAudit } = require('auditweaver');

const hook = registerFastifyAudit(fastify, {
  record: (request, event) => context.run(identity(request), () => scoped.log(event)),
  onError: (code, droppedCount) => metrics.increment(code, droppedCount ?? 1)
});
```

Each Fastify/Nest hook accepts up to 256 observations in flight. `AUDIT_HOOK_WRITE_FAILED` indicates persistence/recorder failure. `AUDIT_HOOK_CAPACITY` supplies the number of completions refused in that notice. An async monitoring sink is awaited. Stop traffic, wait for active requests, await `hook.flush()`, then close the logger and host-owned connections. Include authorization failures captured by guards in your inventory if those are required evidence. [Delivery and shutdown](OPERATIONS.md)

## Native MongoDB and Prisma

Pass the business collection, a stable `sourceId`, exact `allowedNamespaces`, audit and outbox `excludedNamespaces`, an async `emit` and `onAuditError` to `observeMongoCollection`. Inject the returned facade into the repository or service. Writes with an unacknowledged driver result produce an unknown statement outcome. Opted-in `findOne` observations use `data_access` classification and the configured `confidential` or `restricted` sensitivity. A successful read can return no matching document. Arguments, documents, results and driver messages stay out of these observations.

For Prisma, call `client.$extends(createPrismaAuditExtension(emit, options))` and use that returned client in the service. Both integrations can use `emit: event => scoped.log(event)` while the service is inside an active trusted scope. A business error propagates to the caller. If the business statement returns and audit persistence then fails, reconcile the business result before retry. Use the PostgreSQL same-transaction outbox for operations that need atomic change and capture. [Mixed source example and Prisma limits](PRISMA.md) · [PostgreSQL outbox](OUTBOX.md)

## Registered and observed coverage

Create a process-local `createCoverageRegistry()`. Call `register({sourceId,resourceType,operations}, emit)` per approved resource and pass the returned recorder to the source instrumentation. Use the source ID, model/namespace and operation kinds the adapter emits. The report counts observed, acknowledged and rejected callbacks, including registered operations with zero observations.

For Fastify/Nest, pass `coverage.registerRoutes({sourceId,routes:[{method:'GET',template:'/accounts/:id'}]}, record)` as the framework recorder. Express uses its own tenant-bound persistence path. Keep a host-owned inventory of its installed middleware and routes. Coverage reports contain only registered labels and counts, reset on restart, and cannot observe an alternate client or process. Compare them with the application’s route inventory, service boundaries and required events before rollout.

## Node Fetch handlers

Use `auditweaver/http` on Node 22, 24 or 26. The application authenticates each request and owns the logger. The resolver supplies the exact trusted context, including tenant, actor and correlation ID. Resolve it from authenticated state. Keep authorization in the handler. A missing identity reports `AUDIT_HOOK_IDENTITY_MISSING` and skips observation. Observation alone cannot protect an endpoint.

```js
import { createFetchAuditHandler } from 'auditweaver/http';

const observer = createFetchAuditHandler({
  route: '/documents/:id',
  resolveIdentity: request => sessions.verifiedIdentity(request),
  handler: readAuthorizedDocument,
  record: (identity, event) => context.run(identity, () => bound.log(event)),
  onError: (code, droppedCount) => metrics.count(code, droppedCount ?? 1)
});

// Next.js App Router route on Node
export const runtime = 'nodejs';
export const GET = observer.handle;
// For Hono on Node, register the same handler once in the Hono app
// app.get('/documents/:id', c => observer.handle(c.req.raw));
```

Here `context` comes from `createAuditContext()` and `bound` is `context.bind(logger)`. Register once per route. Use a fixed template without query strings. The adapter forwards handler arguments and the original response or error. A signal already aborted or observed before settlement wins once. A later abort or stream error cannot change a returned observation. It never reads headers, URLs or bodies for evidence. Supply a recorder that returns a native promise.

Missing identities use a separate bounded reporter. While one notice is in flight, subsequent misses accumulate in a single count. A combined notice passes that count as the second argument to `onError`. A single notice omits the count. A thrown or rejected observer produces a sanitized `AUDIT_HOOK_ERROR` warning. These notices use no recording slots. `flush()` waits for both recording and reporting.

At most 256 authenticated observations are in flight per adapter. Handle `AUDIT_HOOK_CAPACITY` with the coalesced drop count and `AUDIT_HOOK_WRITE_FAILED` separately. Stop accepting requests, await active handlers, then `await observer.flush()` before closing the logger. For short-lived invocations, await the flush before returning or use a host lifecycle that guarantees time for pending writes. Keep the recorder and error observer bounded. These hooks cannot substitute for transactional capture. Other runtimes and Fetch hosts remain unqualified.
