# Upgrading AuditWeaver

## Versions and upgrades

| npm version | Notes dated (UTC) | What changed | Upgrade guidance |
| --- | --- | --- | --- |
| [0.1.3](https://www.npmjs.com/package/auditweaver/v/0.1.3) | 2027-01-01 | Focused imports, Node Fetch observation, testing helpers, capacity diagnostics and supervised delivery. | Keep existing 0.1.x settings, keys, schemas, grants and signed history. Opt in to larger budgets on every producer and worker before deploying more definitions. |
| [0.1.2](https://www.npmjs.com/package/auditweaver/v/0.1.2) | 2026-12-30 | Optional value scrubbing, supervised delivery, signed evidence access, strict readiness, registry retention and four more transactional backends. | Existing 0.1.x defaults, keys, schemas and grants carry forward. Enable each new control explicitly. |
| [0.1.1](https://www.npmjs.com/package/auditweaver/v/0.1.1) | 2026-12-26 | Pseudonym lookup, offline PostgreSQL migration commands and automated release checks. | No schema, grant or key changes from 0.1.0. Keep existing worker settings and historical keys. |
| [0.1.0](https://www.npmjs.com/package/auditweaver/v/0.1.0) | 2026-12-26 | Registered events, role-aware readiness, worker recovery and stricter validation. | Review the steps below before moving from 0.0.x. |
| [0.0.3](https://www.npmjs.com/package/auditweaver/v/0.0.3) | 2026-12-21 | Development dependency updates. | Same runtime API as 0.0.2. |
| [0.0.2](https://www.npmjs.com/package/auditweaver/v/0.0.2) | 2026-12-11 | Developer guide and integration recipes. | Same runtime API as 0.0.1. |
| [0.0.1](https://www.npmjs.com/package/auditweaver/v/0.0.1) | 2026-12-11 | First public release. | Follow the 0.0.x upgrade steps below. |

The registry also lists `0.0.0-stage`, a temporary staging version from the first publication. Use a numbered release for applications. See the [release history](../CHANGELOG.md) for details.

### Moving from 0.0.x to 0.1.0

- **Everyone** should remove unknown options, misspellings and unused null defaults. Express users should choose either trusted context or a static tenant ID. Run your application tests with the new package before deploying.
- **Direct logging** keeps the signed event format. A direct PostgreSQL transport alone needs no outbox or lifecycle migration. Keep historical verification keys and checkpoints.
- **PostgreSQL outbox** users should verify a backup, drain prepared work, upgrade schema 1 and grants, then start upgraded workers before enabling registered events. Follow the [outbox rollout guide](TRANSACTIONAL_OPERATIONS.md).
- **Lifecycle** users should pause maintenance and review existing holds before the separate [lifecycle upgrade](LIFECYCLE.md). Run each migration only on its corresponding v1 schema.

Within `0.1.x`, updates preserve supported behavior. A breaking change before 1.0 requires a new minor line and migration notes. [Versioning and compatibility](VERSIONING.md) explains version ranges, deprecations and the policy from 1.0 onward.

### Upgrading within 0.1.x

Before enabling new envelope versions, [upgrade every worker](TRANSACTIONAL_OPERATIONS.md#rolling-upgrades-and-newer-envelopes). The new imports and helpers are opt-in.

For 0.1.3, start with the [scaling and capacity guide](SCALABILITY.md). The 256-definition default remains. Set explicit count and byte budgets for larger versioned registries and use `inspectAuditCapacity` before rollout. The new reporting, logger reuse, timing and startup recovery options work across all five database engines.

For 0.1.2, review [storage and registry preflight, retention and error handling](DELIVERY_CHECKS.md). Enable `strictSchema` on transports and readiness checks. Use `registryCompatibility: 'strict'` on mixed queues or `retentionMode: 'registry-only'` on registered-only queues. Roll out compatible workers before new definitions.

Existing 0.1.x installations keep their database schemas, roles, keys and configuration. [Compute an actor or subject lookup](API_GUIDE.md#look-up-a-pseudonym) using the original privacy settings. The [migration preview commands](CLI_AND_EXPORT.md#preview-postgresql-migrations) are for older v1 schemas only.

Existing installations need no additional objects or privileges. [New transactional backends](TRANSACTIONAL_DATABASES.md) require explicit setup. See [value scrubbing](API_GUIDE.md#optional-value-scrubbing), [supervised polling and quarantine summaries](OUTBOX_WORKER.md#supervised-polling) and [signed evidence access](API_GUIDE.md#evidence-access-auditing). Existing deployments can upgrade first and enable each feature separately.
