# What the evidence establishes

| Evidence | What a verifier can conclude | What to check separately |
| --- | --- | --- |
| A resolved direct log write | The selected transport acknowledged the event | Durability settings and the outcome of any business transaction |
| A committed same-database outbox command | Its transaction committed the mutation and the intent together | Pending work, quarantine, worker health and delivery delay |
| A valid event signature | The signed event matches a key held by the verifier | Authority of the emitter and protection of every copy of the shared key |
| A verified stream | The supplied consecutive records link to the supplied boundaries | Missing tails, missing streams and omitted operations require trusted external evidence |
| A framework observation | A registered hook saw the documented stage | Socket delivery, streaming completion and database commit |

## Operational boundaries

Keep tenant identity in authenticated state. Authorize every evidence read and protect backups and keys separately. HMAC verification uses a shared signing secret. Store checkpoints outside the write boundary before relying on them to detect truncation. Monitor pending age, errors and quarantine. Reconcile uncertain transactions against their original descriptors before taking further action. Never manufacture a fresh ID to resolve uncertainty.

An outbox rollback also removes its intent. If the application needs evidence of denied or failed attempts, use an independent observation with an explicit outcome. Policy and redaction depend on application configuration. No event or preset establishes legal compliance by itself.

See [worker operations](TRANSACTIONAL_OPERATIONS.md), [privacy policy](POLICY.md), [integration boundaries](INTEGRATIONS.md) and [security reporting](../SECURITY.md).
