# InnoDB physical recovery and promotion drill

These commands exercise AuditWeaver on disposable MySQL 8.0 and MariaDB 11.4 servers. Use an isolated Linux Docker test runner with Node 22+, the package's locked development dependencies, the two official images already present, and sufficient memory for two servers and three small data directories. Run one command at a time.

```sh
AUDIT_INTEGRATION=1 node test/integration/resilience/innodb.js mysql
AUDIT_INTEGRATION=1 node test/integration/resilience/innodb.js mysql --crash
AUDIT_INTEGRATION=1 node test/integration/resilience/innodb.js mariadb
AUDIT_INTEGRATION=1 node test/integration/resilience/innodb.js mariadb --crash
```

Each successful command emits one JSON record. Retain the server and image versions with the results. The harness creates a separate Docker bridge with random names and loopback-only host ports. Passwords, fixture CAs, keys and data are disposable. Do not log the Docker environment. The application and replication connections use TLS and certificate verification. Each datadir is a 512 MiB tmpfs. The script removes its containers and network on exit. A forced termination of the controlling process can interrupt cleanup.

## What runs

1. Start a fresh writable server and a read-only replica using row-based binary logging. Configure a TLS-only replication user. Verify I/O and SQL replication health and wait for the applied log position at a quiescent boundary.
2. Exercise a business rollback and two signed deliveries on independently keyed streams. Place a tenant hold. Terminate a dedicated worker process with `SIGKILL` after its claim commits and before delivery completes. Check that the pending preparation and lease survived.
3. Commit another business operation while discarding the client acknowledgement through a test wrapper. Activate a second policy revision. Store a continuity reference in the controller outside the database. Wait for the replica to apply through the final recorded coordinate.
4. Stop the writer cleanly or, in `--crash` mode, kill its database process. Confirm that it stopped before detaching the replica, resetting replication and enabling writes. Validate and resume on the promoted server.
5. Stop the promoted server. Stream the entire stopped original datadir into an independent, empty datadir. Start a fresh server on that physical copy. The crash case exercises InnoDB recovery from the unclean image. Repeat the same continuity, replay and delivery checks there.

After confirming the restored queue order, the drill waits up to ten seconds for the database UTC clock to reach both the original lease deadline and the queue availability time. The claim must still have the original lease token. The reconciliation timing includes this wait. The drill never rewrites a lease or advances the worker clock.

On both targets the script compares all seven evidence table manifests, checks the business rows, rejects a missing historical key and wrong external digest, confirms a held tenant blocks purge, reconciles the lost acknowledgement and rejects conflicting replay. It appends a fresh operation, verifies capture order, reuses the original prepared content after lease expiry, checks signed sequence and receipts, and verifies five unique events with an empty queue. The restart clock is advanced to at least the lease deadline plus one millisecond. Receipt reconciliation is checked against the active stream. Both streams are included in whole-table verification.

## Scope of the evidence

The script measures a **manual promotion after confirmed catch-up**. Replication is asynchronous. Client writes have stopped before the measured failure. A primary loss before a replica catches up may lose acknowledged changes. No automatic election, split-brain prevention service or production recovery point is established.

The physical test copies a complete, stopped local data directory to another server of the same version. It does not exercise a hot backup, off-host storage, a point-in-time binlog replay, power loss or disk durability. Preserve historical policies, keys and a separately trusted reference outside production backups. The fixture uses owner connections for setup and recovery. The separate permissions suite checks runtime grants.

`promotionMs` spans stopping the source through confirming the replica has detached. `restoreMs` includes creating the replacement container, copying its data and waiting for SQL readiness. Each target's `reconciliationMs` spans the resumed worker's readiness, delivery and backlog checks. These local timings exclude routing changes, full post-recovery review and production storage latency.
