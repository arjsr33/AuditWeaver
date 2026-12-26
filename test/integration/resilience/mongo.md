# MongoDB physical restore and primary election qualification

Run this explicit test from the package root on a Linux Docker host with a locally installed official `mongo:7` image, Node 22 or later, and the locked development dependencies. Use a local Docker daemon on the same CPU architecture. The host's Node executable must run in the database image, as with the official Linux Node binary. Allow at least 3 GiB of free memory for the three processes and their temporary files. Schedule this separately from the throughput measurements.

```sh
npm ci --ignore-scripts
node test/integration/resilience/mongo.js
```

The test requires no application connection string or credentials. The launcher records the local image ID. It creates one non-root container with networking disabled, private loopback, temporary storage, and read-only mounts for Node, installed packages, package source, manifest and the fixture. Administration is unauthenticated exclusively inside that private namespace. No database port is published. The launcher removes containers bearing this run's random label and verifies cleanup. A failure returns a nonzero status and a short diagnostic. The test does not emit application records, driver errors, environment variables or key material.

## What it checks

1. Start three data-bearing MongoDB 7 voters in distinct directories. Wait for a writable primary and two secondaries. Use a replica-set driver connection with snapshot transactions and majority writes.
2. Persist a provisional historical-key signature in a committed caller-owned transaction. Confirm a rolled-back business mutation leaves no evidence. Sign a current-key delivery, place a tenant hold and simulate loss of the response after a real subsequent capture commit. Reconcile by the original identity. Kill a separate worker process immediately after it receives the successful commit response for its durable claim.
3. Save an independent in-memory reference to seven logical collections and inspect all four lock counters. Wait for a journaled barrier on all voters, quiesce writes and require clean exits from all members. Archive all three data directories, including their WiredTiger files, journals and replication metadata. Remove the original temporary directories and extract the physical archive into fresh paths. Reopen the restored replica set without reinitializing it.
4. Compare all reference counts and digests, lock revisions, readiness, policy revision, prepared content, signed evidence and business rows. Check replay, conflicting identity rejection, historical-key failure and continued enforcement of the restored hold.
5. Commit another queued operation, activate an exclusion revision and check suppression. Establish a fresh reference and all-voter journal barrier. Send `SIGKILL` to the actual primary. Require automatic election of a different voter in a higher term. Continue with the same replica-set client, without manual promotion or address changes.
6. Repeat the reference and hold checks on the elected primary. Let the abandoned lease expire and use the historical approved revisions to drain both pending operations, preserving the preparation exactly. Reactivate required capture, append again, check every receipt and sequence and verify the final signatures, seven-collection reference, empty queue and exactly four business commits.

## Scope

The output includes the archive size and digest, clean backup duration, restore-to-writable duration, restore-through-checks duration, time from primary kill through observed writable promotion, time to resume and verify delivery, and a final digest. Only synthetic data is used. The physical archive is ephemeral. The timing values depend on contention, temporary memory-backed storage, a four-second election timeout and local loopback. They are observations for this fixture and do not establish a recovery-time or recovery-point commitment.

This measures cold physical restoration and failure of one database process in a single Linux fault domain. It does not simulate loss of the host, persistent media failure, a wide-area partition, a second simultaneous failure, sharding, managed backups or continuous point-in-time recovery. The separate authenticated MongoDB role suite exercises service identities. Real deployments need independently retained backups, verification keys, checkpoint storage and restore tests appropriate to their topology.
