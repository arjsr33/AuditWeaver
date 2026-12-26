# Add audit logging to a document service

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

A developer usually needs to answer two different questions after a request. “What response did the server send?” belongs in the HTTP hook. “Did this tenant's document actually change?” belongs alongside the business update. This example uses Express 5.3.0, pg 8.23.1 and PostgreSQL 17.12. The package also supports direct event logging and selected ORM operations. [Integration matrix](INTEGRATIONS.md)

Existing schema v1 installations must follow the [upgrade procedure](TRANSACTIONAL_OPERATIONS.md) instead of rerunning creation scripts.

## Install in the application

From the application's directory, install AuditWeaver and the example's dependencies, then copy the example into your project.

```sh
npm install auditweaver@0.1.0 express@5.3.0 pg@8.23.1
cp node_modules/auditweaver/examples/express-postgres.js ./audit-documents.cjs
npx --no-install auditweaver doctor
```

For a new database, generate and review the creation scripts below, then apply them through the application's normal database migration process. Use the same PostgreSQL database for the business table, audit events, outbox and worker state.

```sh
npx --no-install auditweaver schema postgres > 001-audit-events.sql
npx --no-install auditweaver schema outbox > 002-audit-outbox.sql
npx --no-install auditweaver schema worker > 003-audit-worker.sql
```

The example expects the following business table on the application's search path. An existing service should adapt the parameterized update and row-count check to its own schema. Use separate grants for the migration role, app and worker. [Database setup](DATABASES.md)

```sql
CREATE TABLE app_documents (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  status text NOT NULL CHECK (status IN ('pending', 'approved')),
  PRIMARY KEY (tenant_id, id)
);
```

## Wire it into the server

Load the signing key and its ID from deployment secrets. Generate the key once with a cryptographic random source and keep past verification keys for the evidence retention period. The worker needs a persistent stream UUID across restarts. Your authentication system supplies the verified session and the two permission decisions below. The example uses UUIDs for tenant, actor, document, correlation, transaction and delivery identity. [PostgreSQL intent contract](OUTBOX.md)

```js
const { Pool } = require('pg');
const { createPostgresOutboxWorker } = require('auditweaver');
const { createDocumentApp } = require('./audit-documents.cjs');

function startDocuments({ resolveSession, onAuditFailure }) {
  const pool = new Pool({ connectionString: process.env.APP_DATABASE_URL });
  const workerPool = new Pool({ connectionString: process.env.AUDIT_WORKER_DATABASE_URL });
  const integrityKey = Buffer.from(process.env.AUDIT_KEY_BASE64, 'base64');
  const keyId = process.env.AUDIT_KEY_ID;
  const service = createDocumentApp({ pool, integrityKey, keyId, resolveSession, onAuditFailure });
  const worker = createPostgresOutboxWorker({
    pool: workerPool, streamId: process.env.AUDIT_STREAM_UUID, integrityKey, keyId,
    serviceName: 'documents-api', retentionDays: 180, retentionPolicyVersion: 'documents-v1'
  });
  const server = service.app.listen(3000);
  return { server, service, worker, pool, workerPool };
}
```

Implement `resolveSession(req)` using your existing verified session store or token verifier. It returns `{ tenantId, actorId, canApprove, canReview }` or no session. Compute permissions on the server. The example authenticates before the tenant hook. Record anonymous authentication failures in your application's security logging path if needed. Pass a monitor to `onAuditFailure` that accepts the hook's sanitized notice. Configure database TLS, pool limits, queue limits and alert thresholds for your deployment. Choose retention from your approved policy.

## Follow one approval

1. Seed a pending document in the test tenant. A principal with approval permission sends `POST /documents/:id/approve`. The server creates a correlation ID and checks the tenant in the SQL predicate.
2. The outbox runs the business callback and inserts one durable intent in the same transaction. A missing, already approved or different tenant's document returns 409. An outbox outage returns 503 and a transaction ID. If commit acknowledgement is lost, preserve the original descriptor in the host's command workflow and reconcile it before retrying. A fresh HTTP request creates fresh identifiers. Workflows needing cross-request idempotency must persist their command identity and original descriptor.
3. The host scheduler calls `await worker.runOnce()` at intervals, awaits each call and inspects its counts for retries, quarantines and unknown outcomes. Alert on undelivered work. Until the worker succeeds, an approval can be committed while the history endpoint still returns an empty list. [Worker operations and recovery](OUTBOX_WORKER.md)
4. A principal with review permission sends `GET /audit/changes`. The bound reader uses the session tenant and returns up to 50 change summaries. A request query parameter cannot select a different tenant. The endpoint verifies each event signature and type before returning the page. An altered envelope returns 503. Pass the optional `verificationKeys` resolver to retain read access across signing-key rotations. The signed HTTP completion and business change share the server-generated correlation ID. [Runnable service](../examples/express-postgres.js)
5. On shutdown, stop accepting requests, await server closure, stop scheduling work, await any in-flight worker run, then call `service.close()`, `worker.close()` and end both pools. Monitor drain failures before deciding whether shutdown was clean.

The shared worker produces a mixed-tenant stream. Tenant-scoped operational history works with it. Whole-stream tenant evidence exports require dedicated capture/stream ownership and independently retained checkpoints. Provision that topology before promising a verified export to customers. [Evidence exports](CLI_AND_EXPORT.md)

## Choose the capture point for another app

| Requirement | Integration point | What a developer can rely on |
| --- | --- | --- |
| Record an application decision or a read | Await a tenant-bound logger call after authorization. | Persistence acknowledgement from the chosen adapter. The host decides how failure affects the request. |
| Record HTTP completion | Register a framework hook at the documented lifecycle point. | Sanitized request outcome. Monitor bounded pending writes and failures. Guard failures and disconnect behavior vary by framework. |
| Record a committed PostgreSQL mutation | Execute business SQL inside the outbox-owned transaction. | An atomic business change and audit intent, followed by asynchronous, deduplicated same-database delivery. |
| Observe supported ORM or native MongoDB calls | Wrap the declared client paths and await the recorder. | Statement observations with explicit bypasses. A later rollback can still occur. |
| Use an existing MySQL, MariaDB, SQL Server or MongoDB audit store | Inject the application's driver into its matching transport. | A durable destination within that adapter's documented behavior. Application capture and cross-database delivery need their own design. |

For a repeatable acceptance check, `test/integration/application-consumer.test.js` in the source repository installs the tarball in an empty project, exercises the real HTTP endpoints against a disposable database and checks the stored events after shutdown.
