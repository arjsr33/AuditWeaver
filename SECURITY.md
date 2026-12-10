# Security model

AuditWeaver is a compliance-evidence library, not an authorization service or immutable ledger. It accepts trusted application event definitions that may contain untrusted values. Redaction is based on field names and configured limits; it cannot guarantee removal of every personal datum or secret.

Security properties: JSON snapshots reject executable/unsupported values; strong-length keys are copied into private state; secret containers are redacted before traversal; personal values use full keyed pseudonyms; normalized envelopes are signed; one stream serializes writes; adapters bind values, validate filters/identifiers and preserve complete signed events; purge excludes creation-time legal holds.

HMAC key holders can forge records. Verification relies on independently protected checkpoints to detect truncation. Selection indexes are unsigned. The direct logger has a volatile queue and one stream per instance. PostgreSQL provides a separate outbox/worker protocol and coordinated hold registry. Its transaction, recovery and access boundaries are documented separately. Bound tenant APIs require host authentication and deployments must restrict raw database handles. Encryption, backup policies and database permissions belong to the operator. [Operations](docs/OPERATIONS.md) · [Outbox worker](docs/OUTBOX_WORKER.md) · [Lifecycle](docs/LIFECYCLE.md)

## Reporting a security issue

While this repository is private, contact the maintainer who granted your access through your existing private channel. For a public repository with private vulnerability reporting enabled, use **Security → Report a vulnerability**. Include the affected version and a minimal synthetic reproduction. Keep credentials, personal information and real audit events out of reports and public issues.
