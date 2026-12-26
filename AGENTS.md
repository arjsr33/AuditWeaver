# Contributing to AuditWeaver

Use Node.js 22 or newer. Install dependencies with `npm ci --ignore-scripts` and run `npm run check` before opening a pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks this runs.

## Where changes belong

- `src/transports/` stores audit events. `src/instrumentation/` observes application operations. `src/delivery/` manages outbox capture and delivery.
- When changing the public API, update both entry points (`src/index.js` and `src/index.mjs`), the declarations in `types/`, and the affected examples.

## What to verify

- Derive tenant and actor identity from authenticated application state. For changes to tenant-bound APIs, test that one tenant cannot read another tenant’s events or override its identity.
- Apply privacy rules before writing to storage or the outbox. Use synthetic secrets in tests and check that they stay out of stored events, retry records and error reports.
- For transport or delivery changes, run the affected integration tests against a disposable database. For transaction changes, test commit and rollback separately. A successful statement can still be rolled back. [Database setup](docs/DATABASES.md)

## Transactional changes

Retain v1/v2 replay and test v3 definition hashes and historical policy decisions. Verify the least-privilege matrix and schema migration against disposable PostgreSQL. Test provisional rollback, late outcomes, workers and independent snapshot comparison. Keep configuration allowlists, declaration tests and [operations guidance](docs/TRANSACTIONAL_OPERATIONS.md) together. Never publish a local qualification tarball.
