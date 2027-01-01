# Application recipes

## Test an audited route

```js
const {createAuditTestHarness, assertEventRecorded, assertNoSensitiveLeak} = require('auditweaver/testing');

async function checkApproval() {
  const h = createAuditTestHarness({now: () => new Date('2026-01-01T00:00:00Z')});
  try {
    await h.logger.log({tenantId:'team-a', eventType:'document.approved',
      data:{password:'synthetic-marker'}, outcome:{result:'success'}});
    assertEventRecorded(h.events(), {tenantId:'team-a', eventType:'document.approved', result:'success'});
    assertNoSensitiveLeak(h.events(), 'synthetic-marker');
    if (!h.verify().valid) throw new Error('History check failed');
  } finally { await h.close(); }
}
```

Inject `h.logger` into your route and await the route recorder's flush before reading snapshots. Each harness owns a new random key, an independent memory store and a fixed clock by default. IDs and signatures vary. `h.failNextAppend()` rejects the next append. The real logger then stops and closing reports the persistence failure. Create a fresh harness for the next test.

A marker check finds literal strings in recorded keys and values. It cannot establish complete redaction or test transformed secrets, storage durability, or transaction rollback. Use the [PostgreSQL demo](../examples/approval-rollback.js) to test the database boundary.

## Keep diagnostic logging separate

Copy [diagnostics.js](../examples/diagnostics.js) into the application. Choose your existing logger. Both adapters project Express `onFailure` into a fixed category, a bounded count and a host-approved correlation ID. Use independent warning sinks, with no call back into the audit logger.

```js
const {pinoReporter} = require('./diagnostics');
const onFailure = pinoReporter(require('pino')(), 'approvals-api');
```

Or use Winston.

```js
const {winstonReporter} = require('./diagnostics');
const winston = require('winston');
const diagnostics = winston.createLogger({transports:[new winston.transports.Console()]});
const onFailure = winstonReporter(diagnostics, 'approvals-api');
```

Pass `onFailure` to `createExpressAuditMiddleware` with your trusted context configuration. Do not pass raw `onError` arguments or attach a request serializer. The example drops concurrent diagnostics while an asynchronous sink is busy and returns false on a thrown or rejected write. Bound sink timeouts, monitor disabled or failing destinations separately and flush them at shutdown. A diagnostic result cannot change a database transaction or authorize a retry.

## Process a background job

The [framework-free job](../examples/approval-job.js) calls a PostgreSQL outbox with the same pending-document table as the [Express guide](APPLICATION_INTEGRATION.md). Persist a command per job with stable transaction ID, delivery ID, occurrence time, tenant, actor, correlation ID and resource ID. Authenticate and authorize the lookup on every delivery.

```js
const {createApprovalJob} = require('./approval-job');
const jobs = createApprovalJob({outbox, loadAuthorizedCommand});
const result = await jobs.run(jobId);
if (['committed', 'already_committed'].includes(result.status)) await acknowledge(jobId);
```

A committed redelivery reuses the original command. Retain the business idempotency record across outbox compaction. Reconcile an unknown outcome with `outbox.reconcile(originalCommand)` before deciding whether to retry. A timeout cannot prove rollback. Only the delivery worker emits the authoritative business event. Monitor attempts and exceptions separately.

At shutdown stop intake and await `jobs.stop(5000)`. A false result means work remains in flight. Keep the pool available until completion or reconcile after restart. The example bounds active work to 16 jobs per instance.
