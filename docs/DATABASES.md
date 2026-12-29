# Database adapters

Review optional `strictSchema` metadata and permission requirements for each engine. See [delivery checks](DELIVERY_CHECKS.md).

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

For installation commands, database connection modules and an end-to-end health/write/read check, use the [database setup recipes](DATABASE_SETUP.md).

Auditweaver uses the connection pools that your application already owns. Install only the driver you need. The package has no database-driver runtime dependency. Schema creation and MongoDB index initialization are explicit deployment steps; constructors do not connect, create databases, or alter schemas. Pool shutdown remains your application's responsibility.

| Storage | Constructor | Driver input | Intended server baseline |
| --- | --- | --- | --- |
| Memory | `new MemoryAuditTransport()` | None; development/testing only | Node 22+ |
| PostgreSQL | `new PostgresAuditTransport({ client, tableName, schemaName })` | Official `pg` client or pool | PostgreSQL 17+; [PostgreSQL guide](POSTGRESQL.md) |
| MySQL | `new MySqlAuditTransport({ execute, tableName })` | `mysql2/promise`, `[rowsOrResult, fields]` tuple | MySQL 8.0+ |
| MariaDB | `new MariaDbAuditTransport({ execute, tableName })` | `mariadb` promise API, native rows/result | MariaDB 10.11+; local fixture 11.4 |
| Microsoft SQL Server | `new MsSqlAuditTransport({ pool, sql, tableName, schemaName })` | Connected `mssql` pool and type namespace | SQL Server 2019+; local fixture 2022 |
| MongoDB | `new MongoDbAuditTransport({ collection })` | Official `mongodb` collection | MongoDB 7+ |

These baselines describe the schema/API target, not a certification of every driver/server combination. The tested server and driver versions table below records the exact combinations exercised. Use supported patched releases in production.

## MySQL

```js
const { readFileSync } = require('node:fs');
const mysql = require('mysql2/promise');
const { MySqlAuditTransport, buildMySqlSchema, createAuditLogger } = require('auditweaver');

const pool = mysql.createPool({
  host: process.env.AUDIT_DB_HOST, // DNS hostname matching the server certificate SAN
  port: Number(process.env.AUDIT_DB_PORT || 3306),
  user: process.env.AUDIT_DB_USER,
  password: process.env.AUDIT_DB_PASSWORD,
  database: process.env.AUDIT_DB_NAME,
  timezone: 'Z',
  connectTimeout: 5000,
  ssl: {
    ca: readFileSync(process.env.AUDIT_DB_CA_FILE, 'utf8'),
    rejectUnauthorized: true,
    verifyIdentity: true
  }
});
// Migration/deployment principal only:
await pool.query(buildMySqlSchema('audit_events_v2'));

const transport = new MySqlAuditTransport({
  execute: (statement, values) => pool.execute(statement, values),
  tableName: 'audit_events_v2'
});
const audit = createAuditLogger({
  transport,
  serviceName: 'accounts-api',
  integrityKey: Buffer.from(process.env.AUDIT_INTEGRITY_KEY_HEX, 'hex')
});
```

Values are bound using placeholders. ISO timestamps are converted to UTC SQL text with millisecond precision; timezone conversion by the driver is avoided for those parameters. Configure the rest of your application pool consistently with UTC. MySQL storage uses InnoDB, binary text collation and a JSON-validated `LONGTEXT` envelope to preserve all signed fields.

## MariaDB

```js
const mariadb = require('mariadb');
const { MariaDbAuditTransport, buildMariaDbSchema } = require('auditweaver');
const pool = mariadb.createPool({
  host: process.env.AUDIT_DB_HOST,
  user: process.env.AUDIT_DB_USER,
  password: process.env.AUDIT_DB_PASSWORD,
  database: process.env.AUDIT_DB_NAME,
  timezone: 'Z'
});
await pool.query(buildMariaDbSchema('audit_events_v2'));
const transport = new MariaDbAuditTransport({
  execute: (statement, values) => pool.query(statement, values),
  tableName: 'audit_events_v2'
});
```

The [native MariaDB promise API](https://mariadb.com/docs/connectors/mariadb-connector-nodejs/connector-nodejs-promise-api) returns rows directly and a result object for writes. Keep `metaAsArray: false` (the driver default). If you use a mysql2-compatible callback returning tuples, use `MySqlAuditTransport` instead.

## Microsoft SQL Server

```js
const sql = require('mssql');
const { MsSqlAuditTransport, buildMsSqlSchema } = require('auditweaver');
const pool = await new sql.ConnectionPool({
  server: process.env.AUDIT_DB_HOST,
  user: process.env.AUDIT_DB_USER,
  password: process.env.AUDIT_DB_PASSWORD,
  database: process.env.AUDIT_DB_NAME,
  options: { encrypt: true, trustServerCertificate: false, useUTC: true }
}).connect();
await pool.request().query(buildMsSqlSchema('audit_events_v2', 'dbo'));
const transport = new MsSqlAuditTransport({ pool, sql, tableName: 'audit_events_v2', schemaName: 'dbo' });
```

The adapter uses the [node-mssql typed input API](https://tediousjs.github.io/node-mssql/) for every value, `DATETIME2(3)` for timestamps and `NVARCHAR(MAX)` for the envelope. Keep `useUTC: true`. The schema must already exist; the helper creates only the table and indexes. Use a certificate your client trusts in production.

## MongoDB

```js
const { MongoClient } = require('mongodb');
const { MongoDbAuditTransport } = require('auditweaver');
const client = await new MongoClient(process.env.AUDIT_DATABASE_URL).connect();
const collection = client.db('audit').collection('events_v2');
const transport = new MongoDbAuditTransport({ collection });
// Deployment principal only; creates indexes, including unique stream positions:
await transport.initialize();
```

The adapter stores the full signed envelope as an `event_json` string, with separate BSON date/index fields and `_id = eventId`. This avoids altering signed values during BSON encoding. It requests majority acknowledgement for inserts and deletions and throws on unacknowledged results. Queries use simple binary collation. Configure timeouts, TLS, authentication and read concern on your client for the deployment's durability/read requirements. See the [official driver's insert documentation](https://www.mongodb.com/docs/drivers/node/current/crud/insert/).

There is deliberately no TTL index: automatic expiry could delete held evidence. Always run `initialize()` before accepting traffic so the stream-position uniqueness constraint exists. Create a fresh collection or perform a reviewed migration if an existing collection contains incompatible indexes or records.

## Shared contract and query semantics

All adapters support:

```js
await transport.append(normalizedSignedEvent); // rejects unless storage acknowledges insertion
const records = await transport.query({
  tenantId: 'tenant-42',
  service: 'accounts-api',
  eventType: 'account.updated',
  from: '2026-10-01T00:00:00.000Z',
  to: '2026-10-31T23:59:59.999Z',
  limit: 100,
  offset: 0
});
```

Supported exact-match filters: `eventType`, `classification`, `actorId`, `subjectId`, `tenantId`, `service`, `streamId`. `from` and `to` are inclusive timestamps with explicit timezones (or Date values). Omitted filters do not restrict access. Unknown filters and invalid types are rejected before storage access. `limit` defaults to 100 and must be 1–1000; `offset` defaults to zero and must be an integer up to 2147483647.

Queries with `streamId` sort by `integrity.sequence` ascending, so complete stream results can be passed directly to `verifyChain()`, including events created in the same millisecond. Other queries sort by `createdAt`, then `eventId`, ascending. Filtering a stream by additional criteria can omit chain positions; verification then needs the relevant complete contiguous range and checkpoints. Pagination is offset based, not a transactional snapshot. Concurrent writes/deletes can change subsequent pages; use a database snapshot or a stable export window for evidentiary exports and metrics.

The logger generates normalized signed events; directly calling `append` assumes the caller supplies that same contract. Indexed strings cannot contain surrounding whitespace/control characters; maximums are event type 200, classification 50, service 120, stream ID 100 and other identifiers 255 characters. Database timestamps support years 1000–9999. Keys/field values are never interpreted as SQL/Mongo query syntax.

Direct transport and logger failures can carry driver error messages and nested causes. At the application boundary, use `projectAuditError(error, { category, correlationId })` with an approved category and opaque correlation ID before recording error evidence. Send a fixed client-facing response. [Error projection](POLICY.md)

Queries do **not** authorize users or enforce tenant isolation automatically. Enforce application permissions and mandatory tenant filters at the service boundary. A logger that writes tenant A may still query tenant B if its database principal can read those records. For stronger isolation use separate principals, schemas/collections or databases. Protect exports and purge operations with privileged application workflows.

## Retention and integrity

The low-level `purgeExpired(cutoff)` deletes every eligible row in the configured table or collection across tenants. It checks indexed expiry and the hold recorded at event creation. Grant this operation only to a separate maintenance identity for a deployment that uses those creation-time fields as its entire hold model.

For holds imposed after an event was written, use the separately authorized `createPostgresLifecycle` interface. It coordinates hold changes and bounded tenant purges with a shared database lock, verifies each selected signed event and records the outcome. An application-side hold lookup before calling a global purge leaves a race and the purge itself ignores the lookup. For the four other database engines, use [their lifecycle factories](TRANSACTIONAL_DATABASES.md#later-holds-and-archival). [Lifecycle operations](LIFECYCLE.md)

Every SQL schema has unique event IDs and unique `(stream_id, sequence_number)` values. MongoDB's `_id` and initialized unique index enforce these constraints. A fresh logger instance writes a distinct stream; the adapter never implements a global read-last-then-append chain. `getLastIntegrity()` exists only for old consumers and is not used for chaining.

Database acknowledgement is not exactly-once delivery. A timeout may occur after a commit. Do not blindly retry a fresh `logger.log()` call: use an application outbox, stable operation identity and reconciliation. Configure a synchronous write path for actions that must fail if audit persistence fails. The package does not open a transaction shared with your business data automatically.

Deletion breaks continuity across removed positions; save and protect checkpoints before expiry and keep a documented evidence lifecycle. Database access controls, encryption, backups, external checkpoint storage and recovery tests remain deployment responsibilities.

## Migrating an older MySQL table

Version 0.1 reconstructed events from many columns and omitted some signed content. The v2 adapter requires `event_json`, stream and sequence columns and must not be pointed at that old table. Create a new `audit_events_v2` table, switch writers, and retain the old table read-only under its original policy. Do not manufacture missing v1 fields and present those reconstructed records as verified v2 evidence. Any backfill needs a separately documented transformation and provenance record.

## Real-engine integration tests

These tests create/drop randomly named tables/collections in disposable local engines. They do not use production configuration. With Docker Compose available:

```bash
# Generate a disposable credential; never reuse a production password.
export AUDIT_TEST_DB_PASSWORD="Aw_$(node -e "process.stdout.write(require('node:crypto').randomBytes(24).toString('hex'))")!"
docker compose up -d --wait
AUDIT_INTEGRATION=1 npm run test:integration
docker compose down -v
unset AUDIT_TEST_DB_PASSWORD
```

The PostgreSQL port defaults to 15432 (override with `AUDIT_POSTGRES_PORT`). Other default ports are MySQL 13306, MariaDB 13307, SQL Server 11433 and MongoDB 12717, bound to localhost. Adjust both compose ports and `AUDIT_MYSQL_PORT`, `AUDIT_MARIADB_PORT`, `AUDIT_MSSQL_PORT`, `AUDIT_MONGODB_PORT` if needed. The SQL Server image requires acceptance of Microsoft's developer edition terms, as shown in the compose file. Select a subset with `AUDIT_INTEGRATION_DATABASES=mysql,mongodb`.

Without `AUDIT_INTEGRATION=1`, the suite reports skips; that is not successful database qualification. The integration suite checks full signed JSON round trips, millisecond cutoffs, exact filtering, pagination, duplicate IDs/stream positions and hold-aware deletion. It does not yet establish production throughput, failover durability or backup restoration behavior.

## Tested server and driver versions

| Destination | Server | Driver |
| --- | --- | --- |
| PostgreSQL | 17.12 | pg 8.23.1 |
| MySQL | 8.0.42 | mysql2 3.27.0 |
| MariaDB | 11.4.13 | mariadb 3.5.4 |
| SQL Server | 16.0.4305.5 | mssql 12.7.13 |
| MongoDB | 7.0.50 | mongodb 7.10.0 |

Raw adapter queries use caller-selected predicates. Use the tenant-bound facade for request handlers. Raw expiry honors creation-time holds only. For later PostgreSQL holds use the coordinated maintenance API and restrict raw deletion privileges. [Tenant facade](TRUSTED_CONTEXT.md) · [PostgreSQL health and migration](POSTGRESQL.md) · [Lifecycle](LIFECYCLE.md)

Each database transport exposes `health()`. Use `readReady` or `writeReady` for role-specific checks, keeping the historical `ready` result for existing callers. For the four additional database engines, `purgeExpired(cutoff, {limit})` or `{batchSize}` explicitly bounds a direct expiry batch. Omission preserves unbounded direct expiry. SQL accepts 1–10000 and MongoDB 1–1000. Direct expiry bypasses later-imposed holds.

Database readiness checks use metadata. MySQL/MariaDB and SQL Server check column privileges and, when readable, run a zero-row read of the expected columns and inspect unique index columns. MongoDB inspects its identity and unique stream index through the driver. PostgreSQL also reports table-level grants. A successful result applies to the inspected schema and connection. Disk durability, failover, read isolation, full type/constraint migrations and deployment ACLs need their own checks. Inject a bounded least-privilege client and use its driver timeouts. Pass an explicit trusted probe to the CLI when exposing a readiness check.
