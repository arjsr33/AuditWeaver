# Selected field changes and explicit scalar capture

`prepareSelectedChanges(input, options?)` is a host-side preparation helper for known source snapshots. It returns field-name evidence compatible with `operation.changes` and a separate `data.selectedChanges` projection. It never observes the database, fetches a preimage, establishes a commit or authorizes storage. Use it only after the application's source-specific authorization and consistent snapshot strategy are defined.

## Field names first

```js
const prepared = prepareSelectedChanges({
  kind: 'update',
  before: { profile: { displayName: oldDisplayName } },
  after: { profile: { displayName: newDisplayName } },
  fields: [{ path: 'profile.displayName', key: 'display' }]
});
// prepared.changes -> { fields: ['profile.displayName'] } when changed.
// No old/new values are returned under the default capture mode.
```

The input contains `kind`, `fields`, and the snapshots required by the kind. `create` requires only `after`; `delete` requires only `before`; `update` requires both. An unavailable update preimage rejects rather than fabricating an added or removed value. Inside a supplied snapshot a missing property is distinct from explicit null. Missing-to-present is `added`; present-to-missing is `removed`; two unequal present values are `updated`. Equal selected values emit no change. Dates normalize to ISO strings, finite negative zero normalizes to zero, and object key ordering does not create a false difference.

Each directive contains `path`, a unique stable `key` and optional `capture: 'names' | 'value'` (default `names`). Paths follow the operation field-name syntax: 1–12 dot-separated identifier segments, at most 200 characters, each segment at most 64 characters. Keys are 1–64 ASCII letters/digits/underscores beginning with a letter. Prototype names and mandatory secret-name variants cannot be selected or used as keys. Choose stable keys that do not collide with configured initial redaction rules; those protections run before policy and may remove/transform a matching container.

The helper returns a deeply frozen structure:

```js
{
  changes: { fields: ['profile.displayName'] },
  data: {
    selectedChanges: {
      display: {
        path: 'profile.displayName', change: 'updated',
        priorPresent: true, nextPresent: true
      }
    }
  }
}
```

Only selected paths are visited. Unselected source data is not copied or traversed. Selected accessors, proxies, serialization functions, cycles, unsupported values and unsafe properties reject without executing getters or application `toJSON`. Mandatory secret containers are removed before their descendants are inspected. A secret-only change inside a selected object does not recreate a change record or removed value.

## Dual opt-in for scalar values

Scalar preparation requires both a field's `capture: 'value'` and `options.allowValueCapture: true`. This returns `prior`/`next` only when present and never returns the original document. Scalar strings are limited to 512 characters; numbers must be finite, and booleans/null are supported. This preparation permission alone is insufficient to store values.

The logger reserves `data.selectedChanges` for configured policy projection and rejects that namespace if no policy registry is configured. Under a policy, data starts denied: the actual matched rule must independently select each scalar leaf such as `data.selectedChanges.display.next`. Unmatched and unselected prior/next values disappear. An explicit matched `mask` or `hash` directive transforms the original prepared scalar before persistence. No helper brand or caller-supplied boolean bypasses policy matching.

Before any renaming can obscure source privacy, the logger validates the reserved entry structure and original selected path. Value-bearing entries reject if a source path segment is already covered by default personal-field pseudonymization, configured `hashKeys`, or configured `redactKeys`. This conservative rule preserves the initial redaction rules even if a permissive matched policy selects the alias. Use names-only evidence for those source fields; this slice does not provide a bypass or proof that a host-prehashed replacement came from the original source. Mandatory secret paths reject at preparation as well.

```js
const policies = createPolicyRegistry();
policies.register({ id: 'profile-changes', version: '1', rules: [{
  id: 'profile-update', priority: 10, match: { eventType: ['profile.updated'] },
  capture: 'required', fields: [
    { path: 'data.selectedChanges.display.next', action: 'mask' },
    { path: 'data.selectedChanges.reference.next', action: 'hash' }
  ]
}] });
policies.activate('profile-changes', '1');
// Construct your logger with policyRegistry: policies, then bind authenticated context.
const prepared = prepareSelectedChanges({
  kind: 'update', before: previousApprovedFields, after: nextApprovedFields,
  fields: [
    { path: 'displayName', key: 'display', capture: 'value' },
    { path: 'reference', key: 'reference', capture: 'value' }
  ]
}, { allowValueCapture: true });

await bound.log({
  eventType: 'profile.updated',
  operation: { kind: 'update', phase: 'statement', result: 'success',
    occurredAt: operationTime, changes: prepared.changes },
  data: prepared.data
});
```

Here `bound` comes from the trusted audit-context API and inherits authenticated tenant/actor/correlation; do not supply those fields in its input. The final policy hashes using the bound tenant and protected logger privacy key. The helper has no prehash API and cannot assert a tenant or choose a pseudonym key. An explicit value projection is not a claim that a field's retention or processing is legally appropriate. Keep prepared values transient: do not log, persist or place the helper result in an outbox before final policy minimization.

## Arrays, objects and bulk operations

Objects and arrays can only use names mode. They compare atomically after protected-container removal; no nested values are returned. Arrays additionally expose bounded `priorCount`/`nextCount` when present. Reordering counts as a change; sparse arrays reject, and paths cannot traverse array indices or wildcards. Select a named array container and rely on summary evidence. Value capture of an object or array rejects even when it would otherwise be unchanged.

For a bulk operation supply `kind: 'bulk'`, only names directives, and `bulk: { kind: 'create' | 'update' | 'delete' | 'mixed', count }` with a safe integer count from 0–1,000,000. Before/after snapshots and value capture reject. The result contains compatible `changes`, `bulk`, and `data.selectedChanges.summary` scalar kind/count fields that still require explicit policy selection if passed to the logger. Bulk field names/counts are caller-declared aggregate facts, not observed per-item diffs or proof every item succeeded. Split mixed outcomes using the source integration's explicit coverage/outcome contract.

## Bounds and limitations

At most 100 unique paths/keys are accepted. Across selected snapshots, preparation bounds work to 10,000 visited nodes, depth 12, 256 KiB of strings/keys, 1,000 array items and approximately 1,000 keys per object. Exceeding bounds rejects rather than truncating. No raw source documents appear in returned evidence; all errors use generic descriptions without source values.

The helper does not make extra reads safe or prove a preimage is consistent with a write. Source integrations must document snapshot availability, transaction/version compatibility, concurrency cost and bypasses. Captured field names and opaque keys are trusted configuration and must not contain sensitive values themselves. Mandatory secret-key rules cannot identify every secret embedded in explicitly approved arbitrary scalar text. Approval, actor/tenant trust, minimization, retention and delivery remain separate controls.

Admit the reserved namespace only from trusted backend code that obtains approved source snapshots and invokes this helper. A structural guard can reject invented keys, unsupported values and protected declared paths; it cannot prove that a caller's declared path corresponds to a supplied scalar. Do not accept client-supplied `data.selectedChanges`, field directives or caller assertions of safe source provenance. A forged innocuous path carrying a secret is arbitrary text and requires the same trusted source/admission boundary as every explicit event field.

## Qualified PostgreSQL source example

[transaction-selected-changes.cjs](../examples/transaction-selected-changes.cjs) demonstrates one explicit, version-tested host integration. It exports `updateWithSelectedAudit(configuration, input)` for the fixture and supplies a runnable disposable-database demonstration. It uses the public package API and the separately installed official `pg` driver. It is application code, not automatic PostgreSQL/Prisma instrumentation.

To run the demonstration against a disposable PostgreSQL instance:

```sh
AUDIT_EXAMPLE_DATABASE_URL='postgresql://.../disposable_database' \
AUDIT_EXAMPLE_ALLOW_TEMP_SCHEMA=1 \
  node examples/transaction-selected-changes.cjs
```

The script requires both explicit environment settings, creates a randomly named temporary schema and removes that schema when finished. Never use a production/shared database. It prints only outcome, changed field names, event count and signature verification; credentials and selected scalar values are not printed. The demonstration's random signing/privacy material is transient and must be replaced with protected deployment keys in a real application.

The source flow derives tenant/actor/correlation from an active trusted context, validates a narrow `{ transactionId, resourceId, label, status }` request and authorizes the resource before acquiring a source client. Tenant and resource IDs are bound SQL parameters. It starts one owned PostgreSQL transaction, selects exactly `id`, `tenant_id`, `display_label`, `status` and `row_version` using `SELECT ... FOR UPDATE`, then issues a version-checked `UPDATE ... RETURNING` of the same approved columns on that same client. The credential column is neither selected nor returned.

`prepareSelectedChanges` runs before COMMIT, including its scalar bounds. An absent preimage, unexpected identity/version or oversized selected scalar causes rollback rather than truncation or a fabricated diff. The row lock serializes competing writers: the second successful writer's preimage reflects the first committed update, rather than a stale independent read. This costs one explicit approved preimage read per attempted supported update. Triggers, driver type-parser customization and alternate source statements need their own review; an unexpected returned identity/version fails closed.

The example declares business commit only after the same client acknowledges `COMMIT`. It then logs selected evidence through the tenant-bound logger and actual matched policy. Labels require scalar preparation opt-in and are hashed by matched policy; status values come from a bounded application enum and have their own explicit leaf allowlist. Raw snapshots are not passed to the logger. On acknowledged rollback it emits separate rollback evidence outside the rolled-back transaction with no scalar snapshots. An ambiguous commit/rollback response emits only unknown, no-value evidence, even when an operator later discovers that the source change committed. `operation.occurredAt` records the application's admitted operation-start time; it is not a database commit timestamp.

| Supported boundary | Tested behavior and limit |
| --- | --- |
| Single-row UPDATE | Explicit approved SQL template, tenant/resource predicates, version check and selected RETURNING fields on one owned transaction/client. |
| Concurrent writers | Real PostgreSQL row-lock waiting and sequential preimages; no universal capture/locking guarantee for external writers or other clients. |
| Before/after values | Only configured scalar `display_label`/`status` leaves; missing or oversized preimages reject. Arrays/objects remain helper names/count summaries and are not source-value coverage in this example. |
| Commit/rollback/unknown | Source acknowledgement is handled explicitly; rollback/unknown evidence has no prepared before/after values. Driver messages, query parameters and stacks are not copied into evidence/errors. |
| Other operations | CREATE/DELETE/READ, raw/nested/bulk/cursor/streaming paths and externally started transactions are outside this source example. Generic helper support does not qualify those source paths. |
| Source internals and bypasses | Only an explicit application function call is observed. Audit/outbox operations, external scripts, alternate SQL and other processes are not automatically intercepted. |

Business commit and audit append are separate writes in this example. A process can stop after COMMIT and before logging; an audit append can fail after the source change committed. The function returns a fixed error with `businessOutcome: 'committed'` in the latter case, preserves `unknown` for an ambiguous source response, and performs no automatic business retry. It cannot provide durable audit capture or business idempotency by itself. The transaction ID is an application evidence reference, not a source deduplication ledger. Application workflows must handle these limits according to their requirements; the restrictive generic outbox format is unchanged and does not accept these scalar snapshots.

Authorization denial occurs before the transaction and is returned without an audit write by this narrow function. The host's authorization/security boundary must record any separately required denial evidence. The supplied bound logger, policy and authorization integration are trusted backend configuration, not client-controlled admission objects.
