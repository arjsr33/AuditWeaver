# Disposable SQL Server recovery qualification

Use Node.js 22 or later, Docker on Linux with enough free memory for **two** SQL Server 2022 Developer instances, and the development dependencies from the package lockfile. Use only an isolated test host. Running this test accepts Microsoft's SQL Server Developer container license for these disposable test instances. There is no connection to an existing operator database.

```sh
npm ci --ignore-scripts
docker pull mcr.microsoft.com/mssql/server:2022-latest
AUDIT_INTEGRATION=1 node test/integration/resilience/mssql.js
```

The launcher creates a dedicated bridge network, two loopback-only client ports, two transient data volumes in memory and a unique password. The client connection trusts each test server's ephemeral certificate. Replicas use encrypted mirroring endpoints with independent certificates and exchange only public certificate bytes. Keys used by AuditWeaver are generated in memory for each run. Never reuse the test credentials, owner role, trust settings or temporary filesystems for deployment.

## What the test checks

- Run a full-recovery database on a Linux read-scale availability group. Require both replicas to be synchronized and one synchronized secondary per commit before writing evidence.
- Seed two historical keys, synchronous signed evidence, two policy revisions, a tenant hold and same-transaction business writes. Roll back a business transaction. Kill a separate Node worker with SIGKILL inside delivery after its prepared claim commits. Preserve a second unclaimed source entry.
- Back up the test database with a native SQL Server full COPY_ONLY backup and checksums. Run RESTORE VERIFYONLY. Restore to separate files under a different database name. Run DBCC CHECKDB. Validate and continue the restored copy without changing the source.
- With writers quiesced and both replicas synchronized, take the original primary offline at the availability-group level. Check it cannot act as primary before promotion. Follow Microsoft's [planned manual read-scale role transition](https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-availability-group-configure-rs?view=sql-server-ver17#manual-failover-without-data-loss). SQL Server calls the promotion command FORCE_FAILOVER_ALLOW_DATA_LOSS even in this procedure. Never issue that command against a live service based on this fixture. Reconnect the former primary as a secondary and require reverse synchronization.
- On each target compare all seven logical objects with an independent in-process reference, verify multi-key history and reject a missing key. Reconcile original business writes, exact and conflicting replays, a held purge and policy exclusion. Drain old and new work, confirm the authenticated preparation stayed unchanged and verify the resumed chain and all indexed values. Ensure both replicas synchronize after new writes.
- Record timing and aggregate checks in JSON. The test exits unsuccessfully after any missed assertion, timeout or cleanup failure. Avoid concurrent database-heavy jobs on constrained hosts.

## Scope

The fixture measures recovery of the application database. A physical backup within the same instance does not prove that an operator has captured instance-level logins, credentials or server configuration. Keep production reference data independently off host. This is a planned manual transition with CLUSTER_TYPE=NONE and a known synchronized secondary. It does not test automatic failover, network partitions, unsynchronized promotion, a cluster manager, fencing after a machine crash or guarantees about persistent disks. Test real deployment topology, off-host backups, database principals and recovery objectives separately. The qualification applies to the version and image ID in the result.
