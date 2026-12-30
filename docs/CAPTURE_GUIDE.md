# Capture events in a Node.js application

Choose a framework hook to observe an HTTP lifecycle, an instrumentation adapter to observe supported database calls, or an explicit log call for a business decision. They can share one logger and storage transport. Install only the packages used by your application. [Database configuration](DATABASE_SETUP.md) · [Integration coverage matrix](INTEGRATIONS.md)

| Integration | Capture point | Look for |
| --- | --- | --- |
| [Express](#express) | Response finish or premature close | `http.request.completed` or `http.request.aborted` |
| [Fastify](#fastify) | `onResponse` | `http.response.completed` |
| [NestJS](#nestjs) | HTTP handler Observable | `http.handler.finished` |
| [Plain Node.js](#plain-nodejs-services-jobs-and-sql-clients) | Domain decision or explicit statement | Your chosen event type |
| [Prisma Client](#prisma-client) | Extended client, selected model/method | `prisma.statement.succeeded` or `prisma.statement.failed` |
| [Native MongoDB](#native-mongodb) | Wrapped collection method | `mongodb.statement.observed` |

## Share identity and logging across integrations

Save the following as `audit-runtime.mjs`. Use the `audit-store.mjs` for your chosen database and set `AUDIT_INTEGRITY_KEY` as described in the database guide. For a local exercise you can export a `MemoryAuditTransport` and a no-op `closeStore` from that file.

```js
import { createAuditContext, createAuditLogger } from 'auditweaver';
import { transport, closeStore } from './audit-store.mjs';

export const logger = createAuditLogger({
  transport, serviceName: 'documents-api', keyId: 'documents-v1',
  integrityKey: Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64')
});
export const context = createAuditContext();
export const audit = context.bind(logger);

// The app's authentication layer sets these fields after verifying membership.
// auditRequestId is an opaque correlation ID assigned or approved by the server.
export function identity(req) {
  return {
    tenantId: req.auth.tenantId,
    actor: { type: 'user', id: req.auth.userId },
    correlationId: req.auditRequestId
  };
}

export function recordHttp(req, event) {
  return context.run(identity(req), () => audit.log(event));
}

export function observeFailure(code, count = 1) {
  console.error('audit recording failure', { code, count });
}

export async function closeAudit() {
  try { await logger.close(); }
  catch (error) {
    try { await closeStore(); } catch { /* Preserve the logger failure. */ }
    throw error;
  }
  await closeStore();
}
```

The framework examples use the shared logger to install their hooks. Keep the raw `logger` in infrastructure code. Give application services the bound `audit` facade. Check resource-specific permissions as well as tenant membership. Call `context.run(identity, async () => { … })` around the work and await the returned promise; detached callbacks lose authority when the scope ends. Two different requests can run concurrently with different identities. [Context lifetime and worker boundaries](TRUSTED_CONTEXT.md)

## Express

```sh
npm install auditweaver@0.1.2 express@5.3.0
```

Add the following to the module that configures your Express app. Mount your authentication middleware first. It must set the verified `req.auth` and server-approved `req.auditRequestId` used above. The example's `findPermittedDocument` is your service method; it must check access and return a permitted document or a null result.

```js
import { createExpressAuditMiddleware } from 'auditweaver';
import { logger, context, audit, identity, observeFailure } from './audit-runtime.mjs';

export function registerDocumentRoutes(app, findPermittedDocument) {
  const recorder = createExpressAuditMiddleware(logger, {
    trustedContext: { context, identity },
    onFailure: notice => observeFailure(notice.code, notice.droppedCount)
  });
  app.use(recorder);
  app.get('/documents/:id', async (req, res) => {
    const document = await context.run(identity(req), async () => {
      const found = await findPermittedDocument(req.auth, req.params.id);
      if (found) {
        await audit.log({
          eventType: 'document.read', classification: 'data_access',
          resource: { type: 'document', id: found.id }, outcome: { result: 'success' }
        });
      }
      return found;
    });
    if (!document) return res.sendStatus(404);
    res.json(document);
  });
  return recorder;
}
```

For a permitted request, expect a `document.read` event and a separate `http.request.completed` event. The business read here waits for audit persistence before the route sends a document. The HTTP recorder runs on response finish or premature close. An aborted request produces `http.request.aborted`; failure to persist that completion is reported asynchronously. Requests terminated before the middleware need a capture point in the layer that rejected them. For mounted routers, set a constant full template in `res.locals.audit.route` if the child route lacks a prefix. Keep actual URLs and bodies out of annotations. [Express + PostgreSQL application](APPLICATION_INTEGRATION.md) · [Express + MySQL factory](../examples/express-mysql.js)

After the HTTP server stops accepting requests and active responses finish, call `await recorder.flush()`, then `await closeAudit()`. Calling `context.run(identity(req), next)` at middleware entry can release the context before an async route finishes.

## Fastify

```sh
npm install auditweaver@0.1.2 fastify@5.12.8
```

Register the hook on the Fastify instance or plugin that owns the routes, before registering those routes. Your auth hook must populate the trusted identity read by `recordHttp`. For an entirely public route or an early auth rejection, choose an explicitly authorized capture strategy for that path.

```js
import { registerFastifyAudit } from 'auditweaver';
import { recordHttp, observeFailure } from './audit-runtime.mjs';

export function registerDocumentHttpAudit(server) {
  return registerFastifyAudit(server, { record: recordHttp, onError: observeFailure });
}
```

Send a request to an instrumented route, await `hook.flush()` after the response, and query for `http.response.completed`. Inspect `request.method`, `request.route` (the template), `outcome.httpStatus` and `outcome.result`. A 401/403 maps to `denied`; a 5xx maps to `error`. An abort before `onResponse` can produce no event. The recorder returns a native persistence promise. If you wrap it in a callback, return that promise so failures are observable. During shutdown, await `server.close()`, `hook.flush()` and `closeAudit()` in that order.

## NestJS

The qualified integration uses NestJS 12.6.3 on its Express platform with RxJS 7.8.2. For an existing Nest application with those dependencies, add AuditWeaver alone. To reproduce the package versions in a compatible Nest project:

```sh
npm install auditweaver@0.1.2 @nestjs/common@12.6.3 @nestjs/core@12.6.3 @nestjs/platform-express@12.6.3 rxjs@7.8.2 reflect-metadata@0.2.2
```

Register the interceptor in bootstrap after creating the app, before listening. In this example the host attaches verified identity to the HTTP request through its authentication layer. Pass the Nest application returned by `NestFactory.create(AppModule)` to the function.

```js
import { createNestAuditInterceptor } from 'auditweaver';
import { recordHttp, observeFailure } from './audit-runtime.mjs';

export function attachNestAudit(app) {
  const interceptor = createNestAuditInterceptor({
    record: recordHttp, onError: observeFailure
  });
  app.useGlobalInterceptors(interceptor);
  return interceptor;
}
```

Exercise a controller once successfully and once with a thrown exception. After `await interceptor.flush()`, query for `http.handler.finished`. Expect `success` for normal completion, `error` for a handler error and `unknown` for early unsubscribe. Non-HTTP contexts pass through. Guards can reject before interception, and exception filters can change the final HTTP response. Record security-critical guard decisions at the guard's decision point. Drain active requests and flush the interceptor before closing the logger and its database connections. Both Nest and Fastify bound in-flight hook observations to 256 and report overflow through `onError`. [Hook failure behavior](INTEGRATIONS.md#fastify-and-nestjs)

## Capture business operations

### Plain Node.js services, jobs and SQL clients

Use an explicit `audit.log` where your code establishes a domain fact. This works with every transport and with business operations performed through a driver or framework without an AuditWeaver observer. For example, a host-authorized service can record a sensitive read after it has retrieved a permitted object.

```js
import { audit, context } from './audit-runtime.mjs';

export function recordRestrictedRead(verifiedIdentity, authorizedResourceId) {
  return context.run(verifiedIdentity, () => audit.log({
    eventType: 'document.read', classification: 'data_access',
    resource: { type: 'document', id: authorizedResourceId },
    operation: {
      kind: 'read', phase: 'statement', result: 'success',
      sensitivity: 'restricted', occurredAt: new Date(), sourceId: 'documents-service'
    }
  }));
}
```

Supply a fresh verified identity for a background task; a queue payload alone grants no tenant authority. For bulk writes, record an explicit bulk fact and only counts you can substantiate. For before/after evidence, start with changed field names and use opt-in selected values under an explicit policy. [Operation schema](OPERATIONS_SCHEMA.md) · [Selected changes](SELECTED_CHANGES.md)

### Prisma Client

| PostgreSQL client | Observation boundary | Support |
| --- | --- | --- |
| 6.19.3 | Top-level create, update and delete plus explicitly enabled supported reads. Raw, bulk and upsert bypass capture. Nested writes can surface only as the parent operation. Rollback does not retract observed statement evidence. | Supported at this exact version |
| 7.10.1 | An isolated experiment with the PostgreSQL driver adapter reproduced these statement and rollback boundaries on Node 22, 24 and 26. It used a test-only version change and separate dependency overrides. | Evaluation only. The shipped extension rejects this version. |
| Other client versions | No tested contract in this release | Unsupported |

The extension accepts exactly Prisma Client 6.19.3; the qualified provider is PostgreSQL. Use the application's existing schema, connection and generated client. For a project with a standard `prisma-client-js` generator:

```sh
npm install auditweaver@0.1.2 @prisma/client@6.19.3
npm install --save-dev prisma@6.19.3
npx --no-install prisma generate
```

```js
import { PrismaClient, Prisma } from '@prisma/client';
import { createPrismaAuditExtension } from 'auditweaver';
import { audit, observeFailure } from './audit-runtime.mjs';

export const base = new PrismaClient();
export const db = base.$extends(createPrismaAuditExtension(event => audit.log(event), {
  clientVersion: Prisma.prismaVersion.client,
  models: ['Account'], excludedModels: ['AuditEvent', 'AuditOutbox'],
  sourceId: 'accounts-primary',
  captureReads: true, readSensitivity: 'restricted',
  onAuditError: notice => observeFailure(notice.code)
}));
```

Replace the model names with your application's exact Prisma model names. Declare eligible models and an explicit nonempty list of excluded internal models. Inject **the returned `db`** into business services. Run operations inside `context.run(verifiedIdentity, async () => { … })`; enforce the tenant predicate in the business query itself. For a safe smoke test on an authorized fixture, call `db.account.findUnique({ where: { id: authorizedAccountId } })`. Expect `prisma.statement.succeeded` with `action: 'findUnique'`, `operation.phase: 'statement'`, and the configured `sourceId`. A read may successfully return null. Shut down the host client with `await base.$disconnect()` after requests drain.

The extension observes top-level `create`, `update` and `delete`. Opting into sensitive reads adds `findUnique`, `findFirst` and `findMany`. To omit reads, remove **both** `captureReads` and `readSensitivity`. Nested writes generate at most the supported outer statement event; bulk methods, upsert, raw SQL and alternate clients need explicit coverage. A statement observed in a transaction may later roll back. The adapter captures no argument values, result rows or preimages. On business failure it attempts a sanitized failed observation and rethrows the business exception. If audit persistence fails after business success, the caller gets `AUDIT_PRISMA_WRITE_FAILED`; check the business result before retry. [Exact Prisma coverage](PRISMA.md)

### Native MongoDB

Install `mongodb@7.10.0` and `auditweaver@0.1.2`. The business collection may be in a different database from your audit store. Wrap the collection at repository construction and use the returned methods inside an active authorized scope. The code below expects a connected native `MongoClient`.

```js
import { observeMongoCollection } from 'auditweaver';
import { audit, observeFailure } from './audit-runtime.mjs';

export function createDocumentRepository(client) {
  const collection = client.db('documents').collection('files');
  return observeMongoCollection(collection, {
    sourceId: 'documents-mongo', allowedNamespaces: ['documents.files'],
    excludedNamespaces: ['audit.audit_events', 'documents.audit_outbox'],
    readSensitivity: 'confidential',
    emit: event => audit.log(event),
    onAuditError: code => observeFailure(code)
  });
}
```

For example, inside the authorized callback call `files.findOne({ tenantId: verifiedIdentity.tenantId, documentId: authorizedId })` on the returned facade. Query the audit store for `mongodb.statement.observed`; check `resource.type === 'documents.files'` and `operation.kind === 'read'`. The adapter wraps `insertOne`, `updateOne`, `deleteOne` and, when `readSensitivity` is supplied, `findOne`. Omitting that option produces a writes-only facade. An acknowledged update can match zero documents. Inspect the business result before claiming a change.

The wrapper makes no extra preimage reads. Raw commands, cursors, streams, bulk methods, direct use of the original collection, and session commit/rollback lie outside its coverage. On a successful business call followed by an audit failure, the wrapper raises `AUDIT_MONGO_WRITE_FAILED`. When the business call itself fails, the wrapper attempts to record an error observation and rethrows the original error. A Mongoose model does not become instrumented by configuring a MongoDB audit store; use explicit service logging or a deliberately wrapped native collection on supported paths.

### Multiple sources, transactions and coverage

Give each configured source a stable `sourceId` and keep audit collections, policy tables and outbox models out of instrumented business paths. One logger can accept observations from Prisma, a native MongoDB repository and explicit service events. A verified common correlation ID relates the events; each database still has its own commit outcome. Use the [PostgreSQL outbox walkthrough](APPLICATION_INTEGRATION.md) when a PostgreSQL business write must atomically capture its audit intent.

Run `npx --no-install auditweaver coverage` for the package's declared operation matrix. For an application measurement, wrap the source's emitter with `createCoverageRegistry().register(...)`, keep the registry for the life of the process, and compare observed paths against your route/model inventory. Test a rejected operation, an allowed read and a rollback. Inspect the resulting **phase**, **source** and **tenant** as well as the event count. [Runtime coverage](INTEGRATIONS.md#registered-and-observed-coverage)
