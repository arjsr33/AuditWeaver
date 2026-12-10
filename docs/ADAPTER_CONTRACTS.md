# Adapter contracts (version 1)


A **storage adapter** accepts normalized signed audit events. An **instrumentation adapter** observes application operations. A **delivery adapter** controls submission of prepared evidence and its receipts. These are distinct boundaries: an audit database destination does not automatically observe operations against an application's databases.

Version 1 provides metadata validation, structural inspection and separate public TypeScript interfaces. Built-in storage adapters declare their existing behavior. The Prisma extension and PostgreSQL capture/worker APIs use dedicated entry points and narrower version-specific contracts. [Prisma](PRISMA.md) · [PostgreSQL delivery](OUTBOX_WORKER.md)

## Public API

The root `auditweaver` entry point exports:

| Export | Contract |
| --- | --- |
| `ADAPTER_CONTRACT_VERSION` | The numeric literal `1`. Independent of the package version and signed event schema version. |
| `validateAdapterMetadata(value)` | Validate a metadata object and return a bounded, deeply frozen snapshot. Does not inspect or execute an adapter. |
| `inspectAdapter(adapter, expectedKind?)` | Read `adapterMetadata` and the relevant methods through property descriptors; validate the metadata and required method shape; return the validated metadata snapshot. Optional expected kind is `storage`, `instrumentation` or `delivery`. |
| `StorageAdapter` | TypeScript interface extending the legacy `AuditTransport` interface and requiring storage metadata. |
| `InstrumentationAdapter<TObservation = never>` | Draft TypeScript observation boundary with metadata and `start(emit)` / `stop` methods. The generic observation payload is not yet a fixed operation-facts contract. |
| `DeliveryAdapter<TPrepared = never>` | Draft TypeScript prepared-input boundary with metadata and `deliver` / `flush` / `close` methods. The generic input is not yet a fixed signed-event/outbox contract. |

Metadata and interface names describe declarations and structure. A successful inspection does not run a database health check, verify a backend configuration or qualify an adapter's claimed behavior. Conformance tests of this inspection API are separate from real-engine and source-operation qualification.

## Common metadata

Every version 1 metadata object contains exactly these fields:

```js
{
  contractVersion: 1,
  kind: 'storage', // or 'instrumentation' / 'delivery'
  name: 'memory',  // lowercase slug, maximum 64 characters
  capabilities: { /* exact fields for the selected kind */ }
}
```

Metadata is configuration authored by trusted adapter code. Keep credentials, connection strings, event values and personal identifiers out of it. Validation is structural; it cannot identify every secret embedded in an allowed string.

Validation bounds are 8,192 bytes, depth 6 and 512 nodes. Unknown fields reject, including unknown fields with `undefined` values or non-enumerable definitions. Symbols, accessors, prototype keys, cycles and unsupported versions reject. Capabilities use the exact fields below; a misspelled or speculative capability does not silently become supported.

`validateAdapterMetadata` snapshots before returning, so later changes to its input cannot change the returned metadata. `inspectAdapter` traverses at most 16 prototypes when locating metadata and methods, including class methods inherited from prototypes. It rejects getters rather than invoking them and does not enumerate or snapshot the complete adapter, its database clients or their options.

Arbitrary JavaScript adapters remain trusted executable code. Reflection on a Proxy can execute its traps, and custom methods can perform arbitrary work when called. Inspection is not a sandbox and does not freeze an adapter's clients or methods. Its result describes the inspected shape at that time, rather than guaranteeing future behavior after mutation.

## Storage contract

Storage metadata has exactly this capabilities shape:

```js
{
  acknowledgement: 'volatile', // or 'backend-dependent'
  query: true,
  purgeExpired: true,
  flush: false,
  tenantIsolation: 'none',
  idempotency: 'none'
}
```

`append(event)` is required. `query`, `purgeExpired` and `flush` are booleans whose declarations must match the presence or absence of callable methods with those names. A non-callable method or a contradictory declaration rejects inspection. Inspection calls none of these methods.

`volatile` means the adapter acknowledgement does not survive process loss. `backend-dependent` means the injected client and backend configuration determine persistence behavior; the declaration does not establish disk flush, failover durability or business-transaction commit. All current declarations use `tenantIsolation: 'none'` and `idempotency: 'none'`. Version 1 does not admit stronger storage claims through these fields.

| Existing adapter | Metadata name | Acknowledgement | Query | Purge expired | Flush | Tenant isolation / business idempotency |
| --- | --- | --- | --- | --- | --- | --- |
| `MemoryAuditTransport` | `memory` | `volatile` | Yes | Yes | No | None / none |
| `PostgresAuditTransport` | `postgres` | `backend-dependent` | Yes | Yes | No | None / none |
| `MySqlAuditTransport` | `mysql` | `backend-dependent` | Yes | Yes | No | None / none |
| `MariaDbAuditTransport` | `mariadb` | `backend-dependent` | Yes | Yes | No | None / none |
| `MsSqlAuditTransport` | `mssql` | `backend-dependent` | Yes | Yes | No | None / none |
| `MongoDbAuditTransport` | `mongodb` | `backend-dependent` | Yes | Yes | No | None / none |

Each exposes a readonly `adapterMetadata` property with frozen metadata. Adding these declarations changes neither their SQL/Mongo operations nor their schema. The [database guide](DATABASES.md) retains initialization, query, expiry and driver limitations. Existing uniqueness constraints reject duplicate IDs or stream positions; that is not content-aware deduplication or idempotent business logging. Tenant filters remain caller-controlled selection, rather than enforced authorization. Global purge still needs a separately authorized maintenance workflow.

Inspect an existing store without connecting to a database:

```js
import {
  ADAPTER_CONTRACT_VERSION,
  MemoryAuditTransport,
  inspectAdapter,
  validateAdapterMetadata
} from 'auditweaver';

const storage = new MemoryAuditTransport();
const metadata = inspectAdapter(storage, 'storage');
console.log(metadata.contractVersion === ADAPTER_CONTRACT_VERSION); // true
console.log(metadata.capabilities.acknowledgement); // volatile
console.log(Object.isFrozen(validateAdapterMetadata(metadata))); // true
```

The complete runnable root-import example is [examples/contracts.mjs](../examples/contracts.mjs).

## Instrumentation draft

Instrumentation metadata has exactly these capabilities:

```js
{
  source: 'example-source',
  versions: ['example-version'],
  operations: ['create', 'read', 'update', 'delete'],
  transactionObservation: 'none', // or 'statement'
  excludesAuditInternals: true
}
```

`source` is a slug with a maximum of 64 characters. `versions` is a nonempty, unique array of at most 16 strings, each at most 80 characters. These are declared version labels; validation does not parse compatibility ranges or prove those versions were tested.

`operations` is a unique array drawn from `create`, `read`, `update`, `delete`, `bulk`, `raw`, `nested`, `cursor`, `stream`, `authentication`, `authorization`, `permission_change`, `admin`, `export` and `share`. Listing an operation declares intended observation coverage, rather than certifying every path or process is instrumented. A real adapter must publish supported operations, exceptions, bypasses and executed version tests separately.

Inspection requires callable `start(emit)` and `stop` methods. It does not call them, install hooks or validate emitted payloads. `InstrumentationAdapter<TObservation>` leaves the observation type explicit; its `never` default does not establish a universal event shape. Full operation facts, error evidence, selected changes and source/context association remain future contracts.

`transactionObservation` permits only `none` or `statement`. A completed statement may later be rolled back; neither value promises commit observation. `excludesAuditInternals: true` is a required declaration to make recursion prevention an explicit obligation. Inspection cannot prove that the implementation excludes audit/outbox operations correctly.

## Delivery draft

Delivery metadata has exactly these capabilities:

```js
{
  buffering: 'none', // or 'volatile'
  retry: false,
  reconciliation: false
}
```

Inspection requires callable `deliver`, `flush` and `close` methods. Version 1 admits no durable-buffer, retry or reconciliation claim. These declarations do not add a delivery engine to the existing logger, change its volatile queue or alter its fail-stop behavior after an ambiguous append.

The draft receipt shape contains `deliveryId`, `status` and optional `eventId`. Status is one of `pending`, `succeeded`, `failed` or `unknown`. A status label is not evidence that a business transaction committed. Stable delivery identity, duplicate-content comparison, receipt transitions, acknowledgement boundaries and restart reconciliation still need the full delivery contract and executed failure tests.

`DeliveryAdapter<TPrepared>` deliberately leaves the prepared payload explicit; the `never` default supplies no ready-made signing or outbox format. A future integrated pipeline must minimize data before any persistence, reuse stable prepared content for retries and define signing/stream advancement relative to acknowledged durable append. The draft interface alone enforces none of those behaviors. Do not use a generic parameter or custom adapter to infer transaction safety or bypass privacy obligations.

## Legacy compatibility and migration

Existing custom `AuditTransport` implementations remain valid without metadata. The logger still accepts `append(event)` and its existing optional methods; it does not require callers to opt into `inspectAdapter`. For example, this development-only custom destination continues to work:

```js
import { randomBytes } from 'node:crypto';
import { createAuditLogger } from 'auditweaver';

const records = [];
const transport = {
  async append(event) { records.push(event); }
};
const audit = createAuditLogger({
  transport,
  integrityKey: randomBytes(32) // Demonstration only; persist deployment keys securely.
});
await audit.log({ eventType: 'example.observed' });
await audit.close();
console.log(records[0].outcome.result); // unknown
```

This array is volatile. Calling `inspectAdapter(transport)` would reject because it has no metadata; that does not change the legacy logger's acceptance of it. A custom implementation opting into `StorageAdapter` must provide valid metadata and matching methods. Metadata registration is not a certification process.


## Executable conformance fixtures

The public `checkStorageConformance`, `checkInstrumentationConformance` and `checkDeliveryConformance` functions exercise each v1 interface independently on a disposable instance. The storage fixture appends a real signed first event, checks its receipt boundary and verifies a scoped read when supported. The instrumentation fixture starts observation, triggers one matching operation, stops, and checks a second trigger produces no match. The delivery fixture checks identity and receipt status, flushes, and closes even on a receipt mismatch. The caller owns setup, harmless synthetic business triggers, credentials and teardown. These operations intentionally write data or cause business operations. Use only isolated fixtures. Database restart and operational guarantees require the separate live suites.
