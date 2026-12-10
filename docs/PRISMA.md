# Experimental Prisma statement observation

Use `createPrismaAuditExtension` with Prisma Client 6.19.3 and PostgreSQL. It records the explicitly selected statement operations below. A later transaction rollback can undo a successful statement.

The extension has no Prisma runtime dependency. The application installs and generates its own client.

```js
const { PrismaClient, Prisma } = require('@prisma/client');
const { createAuditContext, createPrismaAuditExtension } = require('auditweaver');
const context = createAuditContext();
const bound = context.bind(audit); // An application-owned AuditLogger.
const original = new PrismaClient();
const prisma = original.$extends(createPrismaAuditExtension(
  event => bound.log(event),
  {
    clientVersion: Prisma.prismaVersion.client, // Must be exactly 6.19.3.
    models: ['Account'],
    excludedModels: ['AuditEvent', 'AuditOutbox'], // Include every audit/delivery model.
    sourceId: 'accounts-primary',
    onAuditError: notice => metrics.increment(notice.code)
  }
));

// Identity comes from authenticated server state, before the business call.
await context.run({ tenantId: session.tenantId, actor: { type: 'user', id: session.userId },
  correlationId: serverCorrelationId }, async () => {
  await prisma.account.update({ where: { id: authorizedAccountId }, data: approvedChange });
});
```

`audit`, `metrics`, `session` and the authorized business values belong to the host application. The emitter must use trusted bound context; an arbitrary emitter cannot authenticate an actor or tenant. Context must already be active before the operation. Missing context may only be discovered when emission runs after the statement; a rejected audit result cannot undo a completed business operation. The extension does not add business-query tenant filters or authorize access to application records.

## Configuration and captured facts

`createPrismaAuditExtension(emit, options)` returns the object passed to `client.$extends`. `emit` and `onAuditError` must be functions. Required options are `clientVersion`, `models`, `excludedModels` and `onAuditError`. Both model lists contain 1–64 unique exact schema model names. Capture allowlists cannot overlap exclusions; model names containing `audit` or `outbox` are also rejected from capture. These protections complement the host's complete explicit exclusion list; they cannot discover an audit model with an unrelated name or a separate client.

`sourceId` is a bounded static label, default `prisma`. Optional `captureReads: true` requires an explicit `readSensitivity: 'confidential' | 'restricted'`. Reads are otherwise omitted. Unknown option fields, accessors, invalid lists and other client versions reject at construction.

Events contain fixed success/failure labels, the known operation name, schema model name, source label, completion occurrence time, statement phase/result, and fixed adapter/version metadata. They contain no query arguments, filters, SQL, selected values, result contents, record IDs, before/after snapshots, stacks or driver messages/codes. There are no extra preimage reads. Changed field names are also omitted because this initial observer deliberately does not inspect query arguments. Caller-controlled static labels must not contain secrets or personal values.

`extension.adapterMetadata` is immutable coverage metadata for contract version 1 with `transactionObservation: 'statement'`. This object is a Prisma extension descriptor, not a standalone `start`/`stop` adapter; the descriptor does not close the application's client or provide a separate lifecycle. Registration metadata describes this configured observer, not every path that can write the database.

## Exact operation coverage

| Path | Observation in this version | Limits |
| --- | --- | --- |
| Top-level `create`, `update`, `delete` on allowlisted models | One success/error statement fact after awaiting the client operation. | No inference of affected row count, business transaction commit or preimages. |
| `findUnique`, `findFirst`, `findMany` | Captured only with explicit sensitive-read configuration. | A successful null/empty result remains a statement observation; returned records/identities and consumption are not captured. |
| `upsert` | Unobserved passthrough. | This observer does not infer whether create or update occurred. |
| `createMany`, `createManyAndReturn`, `updateMany`, `updateManyAndReturn`, `deleteMany` | Unobserved passthrough. | No bulk summary or affected-object coverage is claimed. |
| `count`, `aggregate`, `groupBy`, `findUniqueOrThrow`, `findFirstOrThrow` | Unobserved passthrough. | Outside this declared operation set. |
| Nested relation writes | Only the outer supported call is observed. | Nested child writes can occur without individual child events, even when that child model is allowlisted. No nested detection is claimed. |
| `$queryRaw`, `$queryRawUnsafe`, `$executeRaw`, `$executeRawUnsafe`, TypedSQL | Unobserved. | The extension uses `$allModels`; raw/top-level client methods are outside that hook. |
| Interactive `$transaction` and array `$transaction` | Supported model calls can produce statement facts. | No transaction ID or commit/rollback event is inferred. A later rollback can leave a successful statement observation in the audit store. Real tests demonstrate both rollback forms. |
| Cursor-paginated `findMany` | The enabled read statement is observed. | No cursor lifecycle, streaming, per-row consumption or socket delivery observation. |
| Business/client errors | A fixed error statement fact is attempted; original thrown value is rethrown. | No driver error text, code, stack, SQL or arguments enter the evidence. |
| Excluded/unlisted models and original/unextended clients | Unobserved. | Other extensions, alternate clients, scripts and other processes remain bypass routes. |

The extension uses the supported [Prisma v6 query-extension hook](https://www.prisma.io/docs/orm/v6/prisma-client/client-extensions/query). Its supported operation set is deliberately smaller than Prisma's API. No automatic coverage of authentication, authorization, permissions, exports or sharing follows from observing database statements.

## Failure and recursion behavior

The emitter must return a native Promise; a synchronous/unawaitable return is treated as an audit failure. The extension awaits that promise. If the business statement returned but audit emission fails, it calls `onAuditError` with only `{ code: 'AUDIT_PRISMA_WRITE_FAILED', model, operation, businessResult }`, then rejects with `PrismaAuditError` carrying that fixed code and a generic reconciliation message. The business statement may already have changed data. Do not blindly retry the business call: this is a dual-write failure, with no outbox/idempotency guarantee.

If the business call itself throws, the extension attempts fixed error evidence and rethrows the original value by identity. An additional audit failure reaches the sanitized callback without replacing the original business error. A failing callback emits only warning code `AUDIT_PRISMA_ERROR_HANDLER_FAILED` with fixed text. Sanitize business error handling separately; preserving the caller's original error does not approve persisting its message.

An async emission guard rejects an emitter-triggered monitored business operation before executing it, with code `AUDIT_PRISMA_RECURSION`. Excluded audit models can pass through. This prevents accidental recursive capture within this observer; it does not discover every incorrectly configured audit path. There is no background queue, retry, durable capture, shutdown drain or transaction-safe stream advancement in this extension.
