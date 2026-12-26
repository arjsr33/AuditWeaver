# Security model

AuditWeaver is a compliance-evidence library, not an authorization service or immutable ledger. It accepts trusted application event definitions that may contain untrusted values. Redaction is based on field names and configured limits; it cannot guarantee removal of every personal datum or secret.

Security properties: JSON snapshots reject executable/unsupported values; strong-length keys are copied into private state; secret containers are redacted before traversal; personal values use full keyed pseudonyms; normalized envelopes are signed; one stream serializes writes; adapters bind values, validate filters/identifiers and preserve complete signed events; purge excludes creation-time legal holds.

HMAC key holders can forge records. Verification relies on independently protected checkpoints to detect truncation. Selection indexes are unsigned. The direct logger has a volatile queue and one stream per instance. PostgreSQL provides a separate outbox/worker protocol and coordinated hold registry. Its transaction, recovery and access boundaries are documented separately. Bound tenant APIs require host authentication and deployments must restrict raw database handles. Encryption, backup policies and database permissions belong to the operator. [Operations](docs/OPERATIONS.md) · [Outbox worker](docs/OUTBOX_WORKER.md) · [Lifecycle](docs/LIFECYCLE.md)

## Reporting a security issue

For the public release, send a private report to the AuditWeaver maintainers through [GitHub Security Advisories](https://github.com/arjsr33/AuditWeaver/security/advisories/new). While the repository is private, invited collaborators can use their existing private channel with the maintainer who invited them.

Include the affected AuditWeaver version, the impact and a minimal example using synthetic data. Keep credentials, personal information and real audit events out of reports. Use the private channel for vulnerability details.

## Transactional deployment

Follow the [least-privilege and recovery guide](docs/TRANSACTIONAL_OPERATIONS.md). Protect source rows and reviewed definition files independently. The unkeyed source hash cannot authenticate a privileged rewrite. Only release signed checkpoints after acknowledged commit. Restrict worker reconciliation and snapshot access to infrastructure operators. Do not expose operational IDs through public diagnostics. Keep old verification keys and independent protected stream inventories.

See [release verification](docs/RELEASE_CHECKS.md) for dependency checks, artifact identity, provenance and the response to an unexpected registry result.

### Optional controls

[Value scrubbing](docs/API_GUIDE.md#optional-value-scrubbing) is a second check for specific credential shapes. Continue to minimize before capture. Use [signed evidence access](docs/API_GUIDE.md#evidence-access-auditing) with separate operator authority, storage and signing keys. Restrict direct access to storage and avoid releasing streamed bytes from staging until the signed access operation and export verification finish.
