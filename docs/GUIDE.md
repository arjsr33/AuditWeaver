# AuditWeaver developer guide

AuditWeaver records signed audit events in a Node.js backend. Start with one action your users care about, such as granting access to a document. Decide who can perform it, which fact you need to preserve and where the evidence should live. The application supplies identity, database connections and signing keys.

| I want to… | Start here |
| --- | --- |
| Install the module and write, read and verify my first event | [First event](#write-and-verify-your-first-event) |
| Save events to PostgreSQL, MySQL, MariaDB, SQL Server or MongoDB | [Database recipes](DATABASE_SETUP.md) |
| Record HTTP requests in Express, Fastify or NestJS | [Framework and source recipes](CAPTURE_GUIDE.md) |
| Audit Prisma or native MongoDB operations, or instrument plain Node.js code | [Capture business operations](CAPTURE_GUIDE.md#capture-business-operations) |
| Commit an audit intent with a business update and deliver it later | [Working Express + PostgreSQL service](APPLICATION_INTEGRATION.md) |
| Select event fields, enforce tenant permissions, set retention or export evidence | [API and operations reference](API_GUIDE.md) |
| Check what happened to a missing, duplicated or unverifiable event | [Troubleshooting](API_GUIDE.md#troubleshooting) |

## Install

Upgrading an existing service? Check the [versioning policy](VERSIONING.md) and [0.0.x migration steps](../README.md#moving-from-00x-to-010) first.

Use Node.js 22 or newer. In your backend's package directory, run:

```sh
npm install auditweaver@0.1.3
npx --no-install auditweaver doctor
```

The doctor output should include `"package": "auditweaver"`, `"version": "0.1.3"` and `"nodeBaselineMet": true`. The initial `"storageConnection": "unchecked"` is expected. The database guide includes a separate connection check. The core installs without a mandatory database driver, web framework or ORM. Install the packages for the integrations you select.

## Write and verify your first event

Save the following as `first-event.mjs` and run `node first-event.mjs`. It uses an in-memory store and a disposable signing key. Both last for this process only.

```js
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import {
  createAuditContext, createAuditLogger, MemoryAuditTransport, verifyEvent
} from 'auditweaver';

const key = randomBytes(32);
const logger = createAuditLogger({
  transport: new MemoryAuditTransport(),
  serviceName: 'documents-api',
  environment: 'development',
  keyId: 'demo-key',
  integrityKey: key
});
const context = createAuditContext();
const audit = context.bind(logger);

// Synthetic identity for this example. In an app, verify the session and tenant membership first.
const identity = {
  tenantId: 'org-example', actor: { type: 'user', id: 'operator-example' },
  correlationId: randomUUID()
};

try {
  await context.run(identity, async () => {
    const event = await audit.log({
      eventType: 'document.access.granted', classification: 'admin_change',
      resource: { type: 'document', id: 'doc-example' },
      outcome: { result: 'success' }
    });
    const [stored] = await audit.query({ eventType: 'document.access.granted', limit: 1 });
    assert.equal(stored.eventId, event.eventId);
    assert.equal(stored.tenantId, identity.tenantId);
    assert.equal(verifyEvent(stored, key), true);
    console.log('Verified', stored.eventType, 'for', stored.tenantId);
  });
} catch (error) {
  try { await logger.close(); } catch { /* Preserve the operation error. */ }
  throw error;
}
await logger.close();
```

Expected output: `Verified document.access.granted for org-example`. The example supplies a successful business fact. In your application, emit it at the point where you can establish that access was granted. A successful call to `audit.log()` tells you that the configured transport acknowledged the event.

## Use the same API in CommonJS or TypeScript

Applications using CommonJS can load the same named exports from the package root.

```js
const { createAuditLogger, createAuditContext, verifyEvent } = require('auditweaver');
```

TypeScript declarations ship with both entry points. In a Node project using NodeNext module resolution, put this in an `.mts` file. Install your project's usual TypeScript compiler and Node declarations for type checking.

```ts
import { type AuditEventInput, type AuditTransport, createAuditLogger } from 'auditweaver';

export function createServiceLogger(transport: AuditTransport, integrityKey: Buffer) {
  return createAuditLogger({ transport, integrityKey, serviceName: 'documents-api' });
}

export const deniedRead = {
  eventType: 'document.read.denied',
  classification: 'data_access',
  resource: { type: 'document' },
  outcome: { result: 'denied' }
} satisfies AuditEventInput;
```

For an authenticated request, pass `deniedRead` to the tenant-bound facade inside `context.run`. The facade adds the actor, tenant and correlation ID from your verified identity.

## Choose a capture point

| Fact needed | Where to integrate | What a successful observation means |
| --- | --- | --- |
| Which HTTP requests ended with a denial? | Framework hook installed on the relevant routes | Express observed finish/close, Fastify ran its response hook, or Nest observed the handler lifecycle. Their events have different meanings. |
| Who was authorized to read a specific report? | Service method after authorization, inside a trusted scope | Your code reached the audited read or decision. Log opaque identifiers and the outcome. |
| Which instrumented model or collection statements returned? | Extended Prisma client or wrapped native MongoDB collection | A supported statement returned or failed. A later transaction rollback is possible. |
| Did a PostgreSQL business update and its audit intent commit together? | PostgreSQL outbox transaction around the business write | Both changes commit or roll back in the same transaction. The worker delivers the signed event separately. |
| Where do those events get stored? | One configured transport per direct logger | The transport writes the evidence sent to it. Your service, framework or instrumentation determines which facts are sent. |

A service can use MySQL for business data and PostgreSQL for audit storage, for example. A direct append to the PostgreSQL pool is then a second database operation. Decide how the application handles partial success. For multiple sources, use stable source labels and one primary emitter per business fact. HTTP completion and a committed document change can legitimately generate two events; give each a distinct event type.

## Move the example into your service

1. Create a long-lived logger at service startup. Replace the memory store with the transport for your database and run its migration before accepting traffic. [Database setup](DATABASE_SETUP.md)
2. Load a persistent signing key of at least 32 random bytes from your secret manager. For a base64 secret use `Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64')`. Keep old verification keys indexed by `keyId`. Use ephemeral keys only for disposable tests.
3. Authenticate and authorize at the application boundary. Derive tenant, actor and correlation ID there. Pass a bound facade to services that handle user requests. A queue consumer must establish a new authorized scope. [Trusted context](TRUSTED_CONTEXT.md)
4. Capture one representative success and one denial or failure. Query the tenant's events, verify a stored signature, and confirm the fields you retain fit your policy. Add an assertion that a second tenant cannot see the first tenant's records through your endpoint.
5. Install the appropriate framework or database observer. Exercise routes that bypass it, including early auth failures or alternate clients. Decide where those facts need explicit logging. [Integration recipes](CAPTURE_GUIDE.md)
6. On shutdown, stop taking work, let in-flight requests finish, flush any framework recorder, close the logger, then close application-owned connections. For the outbox worker, stop scheduling batches and await the running batch. [Operations](OPERATIONS.md)
