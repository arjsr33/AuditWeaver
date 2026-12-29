# PostgreSQL audit storage

Check column widths with `strictSchema` and preserve the original persistence error when closing a logger. See [delivery checks](DELIVERY_CHECKS.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md). Use `writeReady` for an INSERT-only writer and `readReady` for an auditor. Combined `ready` requires both.

`PostgresAuditTransport` is an audit **storage destination**. It does not observe business database operations. Inject an application-owned official `pg` client or pool; no driver becomes a runtime dependency of AuditWeaver.

```js
const { Pool } = require('pg');
const { createAuditLogger, PostgresAuditTransport, buildPostgresSchema } = require('auditweaver');
const pool = new Pool({ connectionString: process.env.AUDIT_DATABASE_URL });

// Run through a separately authorized migration principal before enabling writes.
await pool.query(buildPostgresSchema('audit_events_v2', 'audit'));
const transport = new PostgresAuditTransport({ client: pool, tableName: 'audit_events_v2', schemaName: 'audit' });
const logger = createAuditLogger({ transport, serviceName: 'accounts-api',
  integrityKey: Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64') });
await logger.log({ eventType: 'account.operation.observed', tenantId: 'opaque-tenant-1' });
await logger.close();
await pool.end(); // Connection lifecycle belongs to the application.
```

The schema defaults to `public` and table to `audit_events`. A custom schema must already exist. Identifiers are restricted to 1–40 ASCII letters/digits/underscores beginning with a letter or underscore, and quoted. All event/query values use `$1` parameters. This adapter uses the official [node-postgres parameterized-query interface](https://node-postgres.com/features/queries) and checks DML acknowledgement through the [query result row count](https://node-postgres.com/apis/result).

## Envelope, indexes and migration

The full signed envelope is stored in `event_json TEXT` with a JSON-object check, preserving the JSON string supplied by the logger. It is not reconstructed from indexed columns or normalized through `jsonb`. Selection fields use `COLLATE "C"` for exact case-sensitive comparisons; timestamps use `TIMESTAMPTZ(3)` and explicit UTC ISO parameters so connection timezone does not change millisecond cutoff semantics. Unique event IDs and `(stream_id, sequence_number)` prevent duplicate storage keys. They do not make repeated business logging idempotent or reconcile timeouts after a possible commit.

Indexes cover creation/ID ordering, event type, classification, actor, subject, tenant, service and retention. Queries use the same bounded validated filters as the other stores: default limit 100, maximum 1000, nonnegative bounded offset, inclusive `from`/`to`. Stream queries use sequence order, including records with identical timestamps and reversed lexical IDs. Other queries order by creation time then event ID. Offset pages require an unchanged dataset or an application-managed snapshot for consistent evidence.

`buildPostgresSchema` emits explicit table/index creation, not schema introspection or an upgrade engine. Reapplying it to the same compatible table is harmless; `IF NOT EXISTS` cannot validate or repair an incompatible pre-existing table/index. Review migrations and grants in deployment, and preserve old signed envelopes and verification procedures when switching stores. Selection fields/indexes are unsigned and a privileged attacker can alter selection behavior; verify complete streams against independent checkpoints.

## Acknowledgement, tenant and lifecycle boundaries

The adapter declares storage contract version 1, query/purge support, backend-dependent acknowledgement, no idempotency and no tenant isolation. `append()` resolves only after `pg` reports one inserted row. Inside an externally opened transaction this is a **statement result**, and a later rollback can remove it. Do not pass a client in an uncommitted business transaction to the current logger and interpret its checkpoint as committed durable evidence. Transaction-aware outbox delivery and chain ownership require the separate delivery contract. The official [transaction documentation](https://node-postgres.com/features/transactions) requires one client for the entire transaction; a pool query is not a shared business transaction.

`tenantId` remains a selection label. The storage adapter itself accepts unscoped queries and does not authenticate callers. Use the library's separately documented tenant-bound APIs where available, and configure application authorization plus PostgreSQL roles/RLS or separate databases as needed. A label or filter alone is not tenant isolation.

Purge deletes unheld records with `retention_until <= cutoff` and reports the acknowledged count. It is global to the configured table and never scheduled automatically. Use a separately authorized deletion principal and coordinate later holds through a reviewed registry/workflow before invoking purge. Creation-time holds cannot represent later amendments. Keep durable deletion/run evidence and verification boundaries outside this primitive.

Configure database TLS, trusted certificates, encryption, backups, least-privilege roles, connection/query timeouts and monitoring in the host. Driver errors propagate to the caller; sanitize error evidence and operational sinks instead of persisting raw messages or SQL parameters. There is no hidden retry, memory fallback, pool shutdown, automatic DDL, dynamic hold registry, retention job or global administration service.

## Validation and coverage

The isolated integration suite is enabled by `AUDIT_INTEGRATION=1` and selected with `AUDIT_INTEGRATION_DATABASES=postgres`. It connects to loopback port 15432 by default (`AUDIT_POSTGRES_PORT` overrides), database `auditweaver_test`, user `postgres`, and `AUDIT_TEST_DB_PASSWORD`. It creates a random schema and removes only that schema on completion.

```sh
AUDIT_INTEGRATION=1 AUDIT_INTEGRATION_DATABASES=postgres npm run test:integration
```



## Read-only health probe

`await transport.health()` inspects PostgreSQL catalogs with the configured role (including partitioned tables with `relkind = 'p'`). It reports table visibility, table-level SELECT/INSERT grants, missing expected column names and the two full unique identity keys. It executes no data changes and reads no audit envelopes. A positive result does not validate column types, every performance index, row-level policies or actual writes. A failed catalog call returns a negative result without copying the driver error. Set driver connection and statement timeouts. The live fixture also checks a reader that can query while a purge is rejected.
