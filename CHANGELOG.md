# Changelog

See the [versioning policy](docs/VERSIONING.md) and [upgrade guide](docs/UPGRADING.md). Dates are UTC.

## 0.1.3 - 2027-01-01

**Highlights.** Focused imports, Node Fetch observation, testing helpers, capacity diagnostics and supervised delivery.

**Upgrade.** Keep existing 0.1.x settings, keys, schemas, grants and signed history. Opt in to larger budgets on every producer and worker before deploying more definitions.

- Add twelve focused entry points, package metadata access, typed testing helpers and Node Fetch examples for Next.js and Hono.
- Isolate missing-identity diagnostics from Fetch recording capacity. Tolerate missing signal or method metadata and handle partial entries in test assertions.
- Use logger validation in CLI configuration checks, including `timings` and `retentionLimits`. Pause on intact newer envelopes before delivery attempts.
- Inspect registry, policy, coverage, retention and logger queue usage without exposing application data.
- Reuse validated direct logger settings across independent streams. Collect optional timing totals and opt into grouped PostgreSQL signer inserts.
- Observe snapshot page progress on all five databases. Aggregate consumer request metrics incrementally with explicit event and request budgets.
- See [scaling guidance](docs/SCALABILITY.md) for limits, compatibility and workload measurements.

- Preserve configured MongoDB command and commit timeouts during queue repair. Use 5,000 ms when neither timeout is configured. SQL repair lock waits are unchanged.
- Normalize release archive permissions in a private staging directory and verify the same package in consumer checks.

## 0.1.2 - 2026-12-30

**Highlights.** Optional value scrubbing, supervised delivery, signed evidence access, strict readiness, registry retention and four more transactional backends.

**Upgrade.** Existing 0.1.x defaults, keys, schemas and grants carry forward. Enable each new control explicitly.

### Added

- Offer [strict storage and registry checks](docs/DELIVERY_CHECKS.md) on five engines. Detect incompatible audit columns and pause incompatible pending events without consuming retries when enabled.
- Add registry-only retention, field-specific fallback diagnostics, pinned pending definition lookup and opt-in occurrence-based deadlines for registered events. Keep the original definition and retain its hash when migrating.
- Preserve the first write error in the injected-client example and document close-only failures. The logger still reports a failed stream on shutdown.

- Add opt-in same-database capture, policy history, provisional signing, workers, authorized lifecycle operations and snapshot comparison for MySQL, MariaDB, SQL Server and MongoDB replica sets. Review [setup, permissions and tested boundaries](docs/TRANSACTIONAL_DATABASES.md) before installing any new objects.
- Add opt-in PostgreSQL quota setup batching and narrow protected purge selection before fetching signed envelopes. No changes to existing DDL or grants.
- Add physical restore and replicated recovery tests for all four new transactional backends. See the [qualification boundaries](docs/TRANSACTIONAL_DATABASES.md#physical-recovery-and-promotion).
- Report role-specific direct storage readiness and offer bounded expiry batches and driver-specific operation timeouts.

- Enable `redaction.scrubSecretValues` on a direct logger to detect selected credential formats before signing.
- Use `runAuditWorker` with an explicit abort signal or a single batch. Use `summarizeQuarantine` with existing inspection authority.
- Supply a separate logger and an approved operator reference for authorized tenant queries and exports. Read the [failure and delivery guarantees](docs/API_GUIDE.md#evidence-access-auditing) first.

### Candidate corrections

- Reject unrepresentable occurrence-based deadlines before any callback or lookup, including deferred capture and reconciliation on all five engines.
- Route malformed envelope keys and actor shapes through normal source validation. Exclude stale terminal hints from the active registry budget and bound the extra queue work.
- Report strict schema counts, snapshot capability and sanitized registry status in the CLI. Add [role probes and startup checks](docs/DELIVERY_CHECKS.md) and preserve primary errors in shutdown examples.

- Keep a live stream head's entire transaction available for reconciliation. Retry incomplete queue sweeps and clean confirmed orphan and terminal queue entries without discarding live evidence.
- Check effective queue permissions, SQL Server isolation settings and the primary transaction index. Expose `snapshotReady` separately on SQL Server.
- Validate witness identities before persistence. Stop cooperative cancellation at the final signed success decision. Poll again after a quarantine-only batch when configured to continue.
- Require the physical recovery matrix before producing release evidence. Measure protected, mixed and direct-only purge plans before changing deployment limits.

### Maintenance

- Combine PostgreSQL quota aggregation and enqueue in one statement after taking the existing admission lock. Keep the same exact count and byte limits, schemas and replay identities.

- Dry runs of an already published release can verify its original tag before the tag's own compatibility fixture was added.
- Updated development lint tooling. Prisma support remains pinned to 6.19.3.

## 0.1.1 - 2026-12-26

**Highlights.** Pseudonym lookup, offline PostgreSQL migration commands and automated release checks.

**Upgrade.** No schema, grant or key changes from 0.1.0. Keep existing worker settings and historical keys.

### Added

- [`computeAuditPseudonym`](docs/API_GUIDE.md#look-up-a-pseudonym) reproduces existing direct logger digests for authorized lookups.
- [Offline migration commands](docs/CLI_AND_EXPORT.md#preview-postgresql-migrations) print the existing v1 to v2 SQL for review.
- Document synchronization, packaged link validation and supply-chain checks before and after publication.
- Compatibility checks for prior npm releases, including signed evidence, TypeScript consumers and PostgreSQL migration and restore.
- A public versioning policy and a release history in the README.

### Fixed

- Updated installation examples that still selected 0.0.3.

## 0.1.0 - 2026-12-26

### Breaking changes

- **Migration required.** Outbox capture and delivery require [schema 2](docs/TRANSACTIONAL_OPERATIONS.md), including the ephemeral active work queue table (`audit_outbox_queue`), checked atomic capture enqueueing, immutability trigger on `audit_outbox`, partial indexes (`outbox_progress_ready`, `outbox_progress_event_id`, `outbox_progress_succeeded_delivered`), and `toast_tuple_target = 128` on `outbox_progress`. Lifecycle tables require `scope_kind` with no column default (`buildPostgresLifecycleMigration({ fromVersion: 1, lockTimeoutMs })` enforces `READ COMMITTED` isolation, fences concurrent writers with `ACCESS EXCLUSIVE` before taking its collision inventory snapshot, blocks if already v2 or if legacy sentinel collisions exist, drops the `scope_kind` default after backfill so resumed `0.0.3` clients fail closed, and preserves untouched historical `evidence_json` bytes while normalizing recognized unambiguous v1 tenant records in memory so migrated tenant-wide and event-scoped holds replay and release cleanly). Post-restore lifecycle guidance forbids snapshot-rewind rollback based on non-tenant row counts and requires keeping `lifecycle.purge()` disabled until continuity is reconciled against independent evidence. Unknown configuration now fails at construction. Historical v1/v2 source formats and signed envelopes are retained.

### Changed

- Decoupled worker candidate selection from retained outbox history via `audit_outbox_queue` so `claim()` scales with active backlog rather than total historical rows, added `worker.backlog()` for fast active-queue monitoring, and added bounded authorized `worker.repairQueue(credentials, { limit, dryRun })` (`{ missing, repaired, stale, pruned, mayHaveMore, dryRun }`) using bounded lock-free candidate discovery, canonical `audit_outbox` → `outbox_progress` `FOR UPDATE SKIP LOCKED` revalidation, least-privilege queue-entry contention checks (`q.xmax` + `pg_catalog.pg_locks` in both `dryRun` and write modes plus a bounded savepoint `lock_timeout` fallback on `DELETE` sharing one combined 16-timeout budget across bulk and individual attempts across both phases without requiring `UPDATE` on `audit_outbox_queue`), distinct stale-identity accounting across Phase 1 and Phase 2, and non-locking confirmation of skipped eligible rows while preserving leases, retry counts, and `prepared_json`.
- Improved PostgreSQL worker throughput with configurable bounded grouping (`groupSize`, default 32, max 64), scratch-preparer reuse, genesis-only stream-head initialization, single-query locked stream-head and duplicate verification (with `READ COMMITTED` EvalPlanQual fallback), and single writable-CTE completion (`outbox_streams` + `outbox_progress` + `audit_outbox_queue`, cutting 5 SQL round trips per delivery group) while preserving individual signatures, leases, identities and receipts, and added a versioned 100,000-row query-plan recorder (`scripts/benchmark-plans-100k.js`).
- Guarded checked-out `pg.Client` connections with temporary `'error'` listeners across all PostgreSQL pool consumers (`postgres-outbox`, `postgres-worker`, `readiness`, `lifecycle`, `policy`, `snapshot`) so real mid-transaction TCP drops surface sanitized `AUDIT_*_COMMIT_UNKNOWN` / `AUDIT_*_UNKNOWN` reconciliation errors instead of crashing Node.js with an uncaught client error event, and added `capturePostgresContinuityReference` / `comparePostgresContinuityReferences` helpers in `examples/postgres-assertions.cjs` for multi-table post-restore verification.
- Hardened stream-head/key mismatch (`AUDIT_WORKER_STREAM_INVALID`) handling with a single snapshot-consistent join preflight in both `worker.health()` and `runOnce()`, preventing false faults during legitimate stream advancement and former-head expiry while suspending further claims on genuine mismatches so misconfigured workers never burn retries or quarantine innocent rows across repeated `runOnce()` polls.
- Enforced explicit `BEGIN ISOLATION LEVEL READ COMMITTED` across PostgreSQL outbox, worker, lifecycle, and policy-history transactions so `REPEATABLE READ` and `SERIALIZABLE` session defaults cannot defeat `transactionAfter` deduplication, `FOR UPDATE SKIP LOCKED`, or hold-before-purge visibility.
- Separated lifecycle authorization and storage scopes via explicit `scope_kind` (`'tenant'`, `'single_tenant'`, `'outbox'`) and nullable `tenant_id` (eliminating sentinel-string collisions), added dedicated `lifecycle.getCompactionRun(...)`, rewrote `protectOutbox` purge predicates as index-backed `NOT EXISTS` clauses, eliminated `FOR KEY SHARE`/`FOR UPDATE` on `audit_events` (`SELECT, DELETE` only), made `lifecycle.compactOutbox(...)` strictly whole-transaction atomic (never splitting multi-event transactions), exposed `unagedSucceeded` in `worker.metrics()`, and added opt-in authorized `includeLegacyUnaged: true` compaction for pre-upgrade null-`delivered_at` successes.
- Replaced `LOCK TABLE` in `createPostgresPolicyHistory.activate()` with transaction-scoped advisory locking (`SELECT, INSERT` only) and added `latestRevision()` so `createPostgresOutboxPolicyResolver.ready()` avoids unnecessary full history reloads.
- Replaced server-side cursors in `verifyPostgresSnapshot` with keyset pagination over `UNIQUE (stream_id, sequence_number)` and added optional transaction-local `statementTimeoutMs`.
- Tightened `checkPostgresReadiness()` to verify the full trigger contract for `audit_outbox_enqueue_trg` (unconditional `AFTER INSERT FOR EACH ROW`, non-constraint, non-deferrable, enabled) and `audit_outbox_immutable` (unconditional full-row `BEFORE UPDATE FOR EACH ROW` with no `tgattr` column restriction, non-constraint, non-deferrable, enabled), verify `lock_guard`-only `UPDATE` privileges for non-owner worker roles, verify `audit_outbox_queue` privileges, and recognize partitioned tables (`relkind IN ('r', 'p')`).
- Added `resourceOptionalOnFailure` on `OutboxEventDefinition` and structured `.code`/`.status` properties on `createPostgresTransactionSigner` errors.
- Added opt-in revisioned event definitions, historical policy facts, consent and consumer evidence, per-event retention, deferred owner transactions, provisional external capture, independent synchronous signing, role-aware health, aggregate metrics, authorized recovery and hardened Neon/PgBouncer worker deployment guidance.
- Updated development dependency `mysql2` from `3.24.6` to `3.27.0`, updated MySQL setup docs and integration/permission harnesses to enforce verified TLS with explicit hostname identity verification (`ssl.ca`, `rejectUnauthorized: true`, `verifyIdentity: true` against a matching DNS hostname) for cold `caching_sha2_password` authentication, and re-qualified live PostgreSQL, MySQL, MariaDB, and MongoDB integration suites.

## 0.0.3 - 2026-12-21

Updated the development lockfile to `tedious` 20.6.0 and `semver` 7.8.6 to address [GHSA-2mw9-3rwf-qwcg](https://github.com/advisories/GHSA-2mw9-3rwf-qwcg) and [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6). The runtime and public API are unchanged. Applications that install their own database drivers or frameworks should check their own lockfiles.

## 0.0.2 - 2026-12-11

The npm README now links directly to the [developer guide](https://github.com/arjsr33/AuditWeaver/blob/main/docs/GUIDE.md). The package includes installation, database and framework recipes, and the API and operations reference.

## 0.0.1 - 2026-12-11

First release of the server-side audit logging library. Includes tenant-bound event capture, configurable privacy policies, signed events, five database transports, PostgreSQL transactional delivery, HTTP framework hooks and verified exports. The [integration matrix](docs/INTEGRATIONS.md) lists the supported source operations and their limits.
