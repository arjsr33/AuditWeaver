# MySQL, MariaDB and SQL Server operations

Existing direct transports keep their original defaults, grants and tables. Transactional delivery, durable policies, synchronous signing and lifecycle administration are separate choices. Use the [database setup recipes](DATABASE_SETUP.md) for verified TLS and pool ownership. Keep every table in a transaction on the same server, database and pinned connection. A remote destination requires separate delivery and reconciliation.

## Choose a driver and namespace

| Engine | Pool supplied by the application | Namespace | Bound business values |
| --- | --- | --- | --- |
| MySQL | `mysql2/promise` pool with `getConnection()`, `timezone: 'Z'` | `databaseName` or `schemaName`, defaults to the active database | `?` |
| MariaDB | `mariadb` promise pool with `getConnection()`, `timezone: 'Z'` | `databaseName` or `schemaName`, defaults to the active database | `?` |
| SQL Server | Connected `mssql` pool plus its `sql` type namespace, `useUTC: true` | `schemaName`, defaults to `dbo` in the connected database | `@p0`, `@p1`, … |

For direct MySQL and MariaDB transports, choose either the existing `execute(statement, values)` callback or `pool`. The former must return a mysql2 result tuple or MariaDB native result respectively. Timeouts and the transactional APIs require the pool. Direct schema builders accept `buildMySqlSchema('audit_events', 'evidence')` or `buildMySqlSchema({ tableName: 'audit_events', databaseName: 'evidence' })`. The same forms apply to MariaDB. SQL Server retains `buildMsSqlSchema('audit_events', 'dbo')`.

Use one namespace spelling consistently across producers, workers, verification and maintenance. Only unqualified identifiers of 1–40 ASCII letters, digits and underscores beginning with a letter or underscore are accepted. Leave six characters for the outbox's `_queue` suffix. Keep auxiliary table, trigger, procedure and lock names distinct from application objects. Use an isolated migration identity and review generated SQL for name collisions before execution.

## Install the selected components

A fresh installation with all components can use the following migration pattern. Run this only from an approved deployment tool. The CLI emits SQL for review and does not execute it.

```js
const aw = require('auditweaver');

async function installReviewedSchema(pool, family) {
  if (!['MySql', 'MariaDb', 'MsSql'].includes(family)) throw new Error('Unknown family');
  const execute = sql => family === 'MsSql' ? pool.request().batch(sql) : pool.query(sql);
  await execute(aw['build' + family + 'Schema']());
  for (const part of ['Outbox', 'OutboxWorker', 'Policy', 'Lifecycle']) {
    const ddl = aw['build' + family + part + 'Schema']();
    for (const statement of ddl.split('\n-- auditweaver:batch\n')) {
      await execute(statement);
    }
  }
}
```

The batch delimiter keeps trigger definitions intact. Do not enable unrestricted multiple statements in runtime drivers. Review existing definitions and privileges separately. Creation helpers cannot upgrade or validate every previously created object. For a direct-only installation the first schema is sufficient. For a consumer adopting asynchronous delivery, install both outbox and worker schema sections in addition to the audit table. Only add history and lifecycle sections for the respective APIs.

- MySQL and MariaDB require InnoDB on all participating application and audit tables, strict SQL mode, row-based replication where applicable and transaction-capable connections. Keep `multipleStatements` disabled. Automatic order allocation can leave gaps on rollback. MySQL versions before 8.0.29 should run trigger and procedure creation once against an empty namespace. Test earlier MySQL 8.0 patch levels separately, especially locking-read permissions.
- MySQL and MariaDB create an insert-only policy history and lifecycle ledger, a source update guard and per-component mutex tables seeded with one row. Keep the definer of `audit_outbox_checks()` available and narrowly privileged to inspect the source trigger. The routine takes no arguments and returns only a count. Its definer needs source trigger visibility. Migration requires table, index, trigger and routine creation privileges. Check the server's binary logging policy before installing triggers.
- SQL Server requires a writable application database with `READ_COMMITTED_SNAPSHOT OFF` for the tested `UPDLOCK, ROWLOCK, READPAST` worker path. Enable `ALLOW_SNAPSHOT_ISOLATION ON` on a user database before whole-snapshot verification. This is separate from changing the default read-committed mode. Use local transactions, since distributed transactions do not support the required savepoints. Keep the required SQL Server session settings for filtered indexes and the driver's normal row-count acknowledgements. Trigger creation runs in dedicated batches.
- In all engines ordinary roles must lack `DROP`, `ALTER`, trigger management and equivalent owner privileges. Update/delete triggers cannot prevent a privileged administrator from truncating a table or disabling a trigger. Prevent `TRUNCATE` through privileges. Re-check trigger definitions, owners, grants, uniqueness and expected indexes after restores.

## Readiness by capability

MySQL and MariaDB use `EXPLAIN DELETE` with a false predicate on the queue to verify effective deletion permission without executing the delete. Active SQL roles and escaped schema grants are supported. Set the intended roles on every pool connection. Missing access or an unavailable plan keeps the worker unready. No test rows are inserted or removed.

On SQL Server the worker requires `READ_COMMITTED_SNAPSHOT OFF` and the generated unique primary-transaction filter. Capture also requires that filter. `checkMsSqlReadiness().snapshotReady` on the awaited result requires a readable audit table and fully enabled `ALLOW_SNAPSHOT_ISOLATION`. This flag is independent of aggregate `ready`. Inspect both when verifying snapshots and running a worker. Missing visibility of database settings leaves affected flags false. Apply isolation changes only under a reviewed deployment plan.

SQL outbox and policy DDL builders also accept `tableName` in place of `outboxTableName` or `policyTableName` respectively. Use exactly one spelling if overriding defaults. Worker schemas have multiple names and retain their distinct options.

Use the [role checks](DELIVERY_CHECKS.md) with `strictSchema: true`. A producer can still capture while a narrowed audit column blocks delivery. Check SQL Server snapshot access with `readReady && snapshotReady` under the verifier login. For delivery, require storage `workerReady` and check the configured worker separately for the stream and pending definitions. Keep that scan off liveness endpoints.

For SQL Server configure UTC driver dates. Some driver versions validate DateTime2 parameters using the host's local year. On 31 December 9999 UTC, AuditWeaver binds the UTC ISO timestamp to millisecond precision as a parameter for conversion to DATETIME2(3), avoiding a local rollover into year 10000. Other days retain native date parameters.

## Runtime privileges

The following grants use default names. Each identity also needs permission to connect to its database and resolve the selected namespace. Grant application DML separately. Avoid inherited administrator roles. `S`, `I`, `U` and `D` mean `SELECT`, `INSERT`, `UPDATE` and `DELETE`.

| Identity | Common table privileges | Additional MySQL and MariaDB objects | SQL Server metadata |
| --- | --- | --- | --- |
| Writer or synchronous signer | `audit_events` I | None | None |
| Auditor | `audit_events` S | None | None |
| Producer | `audit_outbox` S,I and `audit_outbox_queue` I | `audit_outbox_lock` and execute `audit_outbox_checks` | `VIEW DEFINITION` on `dbo.audit_outbox` |
| Delivery | `audit_events` S,I, `audit_outbox` S, `audit_outbox_queue` S,I,U,D, `outbox_progress` and `outbox_streams` S,I,U | `outbox_streams_lock` and execute `audit_outbox_checks` | `VIEW DEFINITION` on `dbo.audit_outbox` |
| Policy administrator | `audit_policy_history` S,I | `audit_policy_history_lock` | None |
| Lifecycle with protected purge and compaction | `audit_lifecycle` S,I, `audit_events`, `audit_outbox` and `outbox_progress` S,D, `audit_outbox_queue` and `outbox_streams` S | `audit_lifecycle_lock` and `audit_outbox_lock` | None |

Each listed mutex table needs S on MariaDB and S,U on MySQL for the tested locking reads. Never change or delete its seed. SQL Server uses transaction-owned `sys.sp_getapplock` and requires access to that procedure. Example grants for a pre-existing producer account in a database named `evidence` follow.

```sql
GRANT SELECT, INSERT ON evidence.audit_outbox TO 'producer'@'%';
GRANT INSERT ON evidence.audit_outbox_queue TO 'producer'@'%';
GRANT SELECT, UPDATE ON evidence.audit_outbox_lock TO 'producer'@'%';
GRANT EXECUTE ON PROCEDURE evidence.audit_outbox_checks TO 'producer'@'%';
```

Replace the example host with a restricted application host. On MariaDB use only `SELECT` on that lock table. The SQL Server equivalent is below.

```sql
GRANT SELECT, INSERT, VIEW DEFINITION ON OBJECT::dbo.audit_outbox TO [producer];
GRANT INSERT ON OBJECT::dbo.audit_outbox_queue TO [producer];
```

Policy readers need S on `audit_policy_history`, which can be a separate resolver pool. Continuity verification needs S on all seven data tables. Keep the verification keys and comparison checkpoints outside the database. The snapshot APIs compare indexed fields with signed envelopes and verify per-stream continuity. An independent, trusted earlier digest is needed to detect a missing stream or suffix.

## Health and limits

Direct `health()` retains the historical reader-oriented `ready` flag. Use `writeReady` for an insert-only writer, `readReady` for an auditor and the appropriate `captureReady` or `workerReady` result from `checkMySqlReadiness`, `checkMariaDbReadiness` or `checkMsSqlReadiness`. Combined readiness expects all capabilities. Checks use metadata and zero-row reads. They cannot prove future commits, validate arbitrary trigger bodies or predict storage exhaustion. Grant direct object privileges where effective inherited rights are hidden from catalog views. An unavailable metadata check must be investigated before relying on that capability.

Both `statementTimeoutMs` and `lockTimeoutMs` are optional positive integer milliseconds through 86,400,000. MySQL uses session `max_execution_time` for eligible reads plus driver timeouts. MariaDB uses `max_statement_time` in seconds plus driver timeouts. Both round InnoDB row-lock waits up to whole seconds and restore session values before returning a healthy checkout. SQL Server uses per-request timeout overrides and RPC-scoped `SET LOCK_TIMEOUT`. Use an `mssql` version implementing request overrides for statement timeouts. Configure pool acquisition, connection and networking limits separately. A driver timeout alone cannot establish rollback. Keep application-owned error listeners on the pool and on external connections throughout their lifetimes.

Direct `purgeExpired(date, { limit: 100 })` accepts `limit` or `batchSize` through 10,000. Omission preserves unbounded direct expiry. The legacy method checks embedded expiry and hold columns only. Where later holds or delivery retention apply, restrict deletion to the authorized lifecycle API. Do not mix direct purge with coordinated lifecycle maintenance.

## Transaction boundaries and tested coverage

Owned transactions use explicit read committed. External capture and synchronous signing require a checked-out connection with an active transaction or an active `mssql.Transaction` from the configured pool. The host owns final commit, rollback and release. Stop using the transaction and reconcile after uncertain outcomes. Use trusted, single-statement business DML with bound values and transactional tables. Avoid DDL, implicit commits, transaction control, nested operation managers and side effects outside the database.

The capture mutex serializes admission, including retained count and byte checks. External capture requests current locking reads for source rows and totals even if the host has already established a snapshot. Use short transactions. Long application callbacks serialize other producers waiting on the same outbox. Worker claims use ordered, skip-locked queue reads. The stream mutex serializes signing. Capture order, commit visibility and signed sequence are distinct. Lifecycle holds and deletion use the same lifecycle mutex. All processes must share its configuration.

The disposable role suite covered MySQL 8.0, MariaDB 10.11 and 11.4, and SQL Server 2019 and 2022, including denied operations and source trigger loss. The local 2019 rerun used all three verified layers, entrypoint and command of Microsoft’s 2019 Linux image in a private network namespace. CI also defines a separate Docker 2019 job. Local fixture certificates and authentication settings are for isolated tests only. Qualify other patch levels, replicated deployments, failover and production throughput in the target environment.
