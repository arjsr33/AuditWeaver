# Configure an audit database

For MySQL, MariaDB, SQL Server and MongoDB, see the [transaction and recovery guide](TRANSACTIONAL_DATABASES.md), [SQL grants and isolation](SQL_OPERATIONS.md), [MongoDB setup](MONGODB_OPERATIONS.md) and [worker operations](PORTABLE_WORKER.md).

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

Choose one connection module below, save it as `audit-store.mjs`, then run the [round-trip check](#verify-a-write-and-read) from the same directory. Each module exports `transport` and `closeStore()`. An existing service can use its own connected pool or collection in the same constructor. Instantiate the transport once per application instance.

| Jump to recipe | Tested server / client | Initialization |
| --- | --- | --- |
| [PostgreSQL](#postgresql) | 17.12 / pg 8.23.1 | SQL migration |
| [MySQL](#mysql) | 8.0 / mysql2 3.27.0 | SQL migration |
| [MariaDB](#mariadb) | 10.11.20 and 11.4.13 / mariadb 3.5.4 | SQL migration |
| [Microsoft SQL Server](#microsoft-sql-server) | [15.0.4520.7 and 16.0.4305.5](SQL_OPERATIONS.md#transaction-boundaries-and-tested-coverage) / mssql 12.7.13 | SQL migration |
| [MongoDB](#mongodb) | 7.0.50 / mongodb 7.10.0 | Initialize collection indexes |
| [Memory or custom storage](#memory-and-custom-storage) | Node.js 22+ | Application code |

### Prepare the database and credentials

Create the database through your normal deployment process. Set connection parameters in your process environment or adapt the example to your existing secret manager. Where a snippet reads `AUDIT_DB_HOST`, `AUDIT_DB_NAME`, `AUDIT_DB_USER` and `AUDIT_DB_PASSWORD`, they identify the server, existing database and application identity. Optional `AUDIT_DB_PORT` overrides the engine default. URI-based recipes use `AUDIT_DATABASE_URL`; MongoDB also uses `AUDIT_DB_NAME`. Set TLS and CA trust to match your server's requirements. Use verified TLS for remote connections.

Generate SQL in the **application's** directory with its installed CLI. Each command below writes to a named file; choose a new migration filename if one already exists. Read the SQL and apply it with your migration tool and deployment identity. The examples assume the default table `audit_events`. If you change its name or schema, generate matching DDL with the corresponding builder and pass the same names to the transport. An existing incompatible table needs an explicit migration. Preserve old envelopes and checkpoints during migration. [Schema details and MySQL migration](DATABASES.md)

Give writers permission to append, readers permission to query only what the service may expose, and a separate maintenance identity permission to delete expired records. A readiness probe can need additional metadata visibility. Keep migration and deletion rights out of request handlers. Use the read/write role for the round-trip below, in a development database where a synthetic event is appropriate.

## PostgreSQL

```sh
npm install auditweaver@0.1.2 pg@8.23.1
npx --no-install auditweaver schema postgres > 001-audit-events.sql
```

```js
import pg from 'pg';
import { PostgresAuditTransport } from 'auditweaver';

const pool = new pg.Pool({
  connectionString: process.env.AUDIT_DATABASE_URL,
  connectionTimeoutMillis: 10000
});
export const transport = new PostgresAuditTransport({
  client: pool, schemaName: 'public', tableName: 'audit_events'
});
export const closeStore = () => pool.end();
```

`buildPostgresSchema(tableName, schemaName)` generates DDL for a custom table. Create the target schema first. A pool is appropriate for independent direct appends. For atomic capture use a pool with the outbox API, which checks out a client and owns the transaction. When connecting through PgBouncer transaction pooling, avoid passing startup `statement_timeout` or `idle_in_transaction_session_timeout` in `new pg.Pool(...)`; instead pass `statementTimeoutMs` and `lockTimeoutMs` to AuditWeaver's PostgreSQL factories so deadlines are applied transaction-locally via `set_config(..., TRUE)`. Use a direct (non-pooled) connection for schema migrations, `pg_dump`/`pg_restore`, and long-running `verifyPostgresSnapshot` jobs. [PostgreSQL schema and health](POSTGRESQL.md) · [Outbox and transaction ownership](OUTBOX.md) · [Operations and pooling guidance](TRANSACTIONAL_OPERATIONS.md)

## MySQL

```sh
npm install auditweaver@0.1.2 mysql2@3.27.0
npx --no-install auditweaver schema mysql > 001-audit-events.sql
```

```js
import { readFileSync } from 'node:fs';
import mysql from 'mysql2/promise';
import { MySqlAuditTransport } from 'auditweaver';

const pool = mysql.createPool({
  // Use a DNS hostname covered by the server certificate SAN (not an IP literal)
  // so mysql2's verifyIdentity check enforces TLS hostname verification via SNI.
  host: process.env.AUDIT_DB_HOST, port: Number(process.env.AUDIT_DB_PORT || 3306),
  database: process.env.AUDIT_DB_NAME, user: process.env.AUDIT_DB_USER,
  password: process.env.AUDIT_DB_PASSWORD, timezone: 'Z',
  connectionLimit: 8, connectTimeout: 5000,
  ssl: {
    ca: readFileSync(process.env.AUDIT_DB_CA_FILE, 'utf8'),
    rejectUnauthorized: true,
    verifyIdentity: true
  }
});
export const transport = new MySqlAuditTransport({
  tableName: 'audit_events',
  execute: (statement, values) => pool.execute(statement, values)
});
export const closeStore = () => pool.end();
```

Use verified TLS (`ssl.ca`, `rejectUnauthorized: true`, and `verifyIdentity: true`) against a DNS hostname matching the server certificate's Subject Alternative Name (SAN). In `mysql2`, certificate-chain trust (`rejectUnauthorized: true`) and hostname verification (`verifyIdentity: true`) are separate options, and `verifyIdentity` requires a non-IP DNS hostname. MySQL 8.0's default `caching_sha2_password` plugin requires TLS on a fresh server or newly created user accounts; `mysql2` safely rejects unencrypted public-key retrieval (`PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED`) by default—keep those protections enabled rather than bypassing TLS. Keep the full mysql2 promise result (`[rowsOrResult, fields]`). The transport reads this tuple for both queries and write acknowledgements. The schema uses InnoDB and stores the full signed JSON in a text column alongside indexed fields. Use `buildMySqlSchema(tableName)` for a different table. An existing Express service can also use the supplied middleware factory. [Express + MySQL example](../examples/express-mysql.js)

## MariaDB

```sh
npm install auditweaver@0.1.2 mariadb@3.5.4
npx --no-install auditweaver schema mariadb > 001-audit-events.sql
```

```js
import mariadb from 'mariadb';
import { MariaDbAuditTransport } from 'auditweaver';

const pool = mariadb.createPool({
  host: process.env.AUDIT_DB_HOST, port: Number(process.env.AUDIT_DB_PORT || 3306),
  database: process.env.AUDIT_DB_NAME, user: process.env.AUDIT_DB_USER,
  password: process.env.AUDIT_DB_PASSWORD, timezone: 'Z',
  connectionLimit: 8, acquireTimeout: 5000, metaAsArray: false
});
export const transport = new MariaDbAuditTransport({
  tableName: 'audit_events',
  execute: (statement, values) => pool.query(statement, values)
});
export const closeStore = () => pool.end();
```

The MariaDB connector returns a row array for reads and a result object with `affectedRows` for writes. Pass those through directly. Keep parameter values separate from the SQL text. Use `buildMariaDbSchema(tableName)` for a custom table.

## Microsoft SQL Server

```sh
npm install auditweaver@0.1.2 mssql@12.7.13
npx --no-install auditweaver schema mssql > 001-audit-events.sql
```

```js
import sql from 'mssql';
import { MsSqlAuditTransport } from 'auditweaver';

const pool = await new sql.ConnectionPool({
  server: process.env.AUDIT_DB_HOST, port: Number(process.env.AUDIT_DB_PORT || 1433),
  database: process.env.AUDIT_DB_NAME, user: process.env.AUDIT_DB_USER,
  password: process.env.AUDIT_DB_PASSWORD, connectionTimeout: 5000, requestTimeout: 10000,
  options: { encrypt: true, trustServerCertificate: false, useUTC: true }
}).connect();
export const transport = new MsSqlAuditTransport({
  pool, sql, schemaName: 'dbo', tableName: 'audit_events'
});
export const closeStore = () => pool.close();
```

Use a connected pool and the driver's `sql` namespace. AuditWeaver uses its parameter types and checks the affected row count. Configure a trusted server certificate and use its matching hostname. For a schema other than `dbo`, create the schema first, then use `buildMsSqlSchema(tableName, schemaName)`. The table stores the signed envelope as `NVARCHAR(MAX)` and timestamps at millisecond precision.

## MongoDB

```sh
npm install auditweaver@0.1.2 mongodb@7.10.0
```

```js
import { MongoClient } from 'mongodb';
import { MongoDbAuditTransport } from 'auditweaver';

const client = await new MongoClient(process.env.AUDIT_DATABASE_URL, {
  serverSelectionTimeoutMS: 5000
}).connect();
const collection = client.db(process.env.AUDIT_DB_NAME).collection('audit_events');
export const transport = new MongoDbAuditTransport({ collection });
export const closeStore = () => client.close();
```

Save the following as `migrate-audit.mjs`. Run it once per deployment target with the migration identity and the intended collection selected: `node migrate-audit.mjs`. Run the application with its separate runtime identity.

```js
import { transport, closeStore } from './audit-store.mjs';
try {
  await transport.initialize();
} finally {
  await closeStore();
}
```

Initialization creates the indexes, including the unique stream-position index. Documents use the event ID as `_id`; the signed envelope is stored as a JSON string to preserve its representation. The adapter requests majority acknowledgement. Leave expiration to the authorized purge path so held records survive. Pass **business** collection handles to the separate observer if you also want MongoDB operation capture. [Native MongoDB observation](CAPTURE_GUIDE.md#native-mongodb)

## Verify a write and read

After migration, set `AUDIT_INTEGRITY_KEY` to a base64-encoded random key of at least 32 decoded bytes. Save this as `check-store.mjs` next to your selected `audit-store.mjs` and run `node check-store.mjs`. The script intentionally adds one synthetic record. Run it as a deployment acceptance check in a test database. For routine readiness use `transport.health()` without adding rows.

```js
import assert from 'node:assert/strict';
import { createAuditLogger, verifyEvent } from 'auditweaver';
import { transport, closeStore } from './audit-store.mjs';

const key = Buffer.from(process.env.AUDIT_INTEGRITY_KEY, 'base64');
const logger = createAuditLogger({ transport, integrityKey: key, serviceName: 'store-check' });
let failure;
try {
  const health = await transport.health();
  assert.equal(health.ready, true, 'Check migrations, indexes, connection and role permissions');
  const written = await logger.log({ eventType: 'audit.storage.test', outcome: { result: 'success' } });
  const [read] = await logger.query({ streamId: logger.streamId, limit: 1 });
  assert.equal(read.eventId, written.eventId);
  assert.equal(verifyEvent(read, key), true);
} catch (error) {
  failure = { error };
}
// Close both resources and preserve the first failure, including an append error.
for (const close of [() => logger.close(), closeStore]) {
  try { await close(); } catch (error) { failure ??= { error }; }
}
if (failure) throw failure.error;
console.log('Storage round trip passed');
```

If you need a disposable test key, this POSIX shell command sets it for the current terminal without printing it. Run the command before `node check-store.mjs`. Use your deployment's provisioned key for retained data.

```sh
export AUDIT_INTEGRITY_KEY="$(node -p "require('node:crypto').randomBytes(32).toString('base64')")"
```

For a web endpoint, authorize the caller and query through the tenant-bound facade shown in the [first event](GUIDE.md#write-and-verify-your-first-event). A raw logger can query across tenants. `health()` checks the configured target and expected schema features. A verified write and read also exercise real permissions and the recorded envelope; neither test measures backup recovery. [Health probes and migration limits](DATABASES.md)

## Memory and custom storage

Use `new MemoryAuditTransport()` for a local example or disposable test. Data lives in one process and is lost on restart. It supports append, bounded queries and expiry operations. The database readiness example above targets the five database transports. [Runnable memory example](GUIDE.md#write-and-verify-your-first-event)

To connect another destination, supply an object with `async append(event)`. Persist the complete event, resolve only after the acknowledgement you promise, and reject on failure. The logger uses optional `query(filters)`, `flush()` and `purgeExpired(cutoff)` when available. Support query ordering, limits and tenant predicates before exposing reads. If a downstream service times out after accepting a write, reconcile the existing event ID and content before retrying. The built-in direct logger stops its stream on a persistence failure. [Adapter contracts and conformance checks](ADAPTER_CONTRACTS.md)
