# Explicit operation evidence

Operation facts are optional structured evidence supplied by trusted server-side code. Normalization validates a caller assertion; it does not observe a database, authenticate an actor or determine that a transaction committed. An audit append, successful ORM statement or HTTP response cannot supply missing transaction evidence.

The signed schema-v2 envelope may include an optional `operation` object. Its fields are signed with the rest of the envelope. Existing schema-v2 envelopes remain unchanged and verifiable; do not backfill stronger phase claims or rewrite historical outcomes. The root logger owns a separate top-level `correlationId`; `operation.correlationId` is rejected to avoid competing scope.

## Operation shape

```js
{
  kind: 'update',
  phase: 'statement',
  result: 'success',
  occurredAt: '2026-12-09T07:00:00.123Z',
  id: 'opaque-operation-1',
  sourceId: 'accounts-database',
  transactionId: 'opaque-transaction-1',
  sensitivity: 'confidential',
  dataCategories: ['account', 'contact'],
  changes: { fields: ['profile.name', 'roles'] }
}
```

Required fields are `kind`, `phase`, `result` and `occurredAt`. No phase, result, ID or occurrence time is generated or inferred. Optional IDs are opaque application references, bounded to 200 characters with no surrounding whitespace or control characters. Do not put personal identifiers or secrets in IDs or category/path labels. `occurredAt` is a valid Date or calendar-valid ISO timestamp with an explicit timezone, normalized to UTC. It describes business occurrence separately from audit envelope `createdAt`.

| Field | Accepted values / limits |
| --- | --- |
| `kind` | `create`, `read`, `update`, `delete`, `bulk`, `authentication`, `authorization`, `permission_change`, `admin`, `export`, `share`. |
| `phase` | `attempt`, `statement`, `commit`, `rollback`, `unknown`. |
| `result` | `success`, `failure`, `denied`, `error`, `unknown`; required explicitly. |
| `id`, `sourceId`, `transactionId` | Optional opaque strings of at most 200 characters. Commit/rollback requires `transactionId`. |
| `sensitivity` | Optional `public`, `internal`, `confidential`, `restricted`. A `read` or read-only bulk summary requires `confidential` or `restricted`, because this convention records approved sensitive reads. |
| `dataCategories` | Optional unique array of at most 32 category labels. Labels use lowercase letters/digits with underscore-separated components, start with a letter and contain at most 64 characters. Applicability remains application-owned. |
| `changes` | Optional exact object `{ fields: string[] }`; at most 100 unique selected field paths. No before/after values. |
| `bulk` | Required only for `kind: 'bulk'`; exact object `{ kind, count }`, where kind is `create`, `read`, `update`, `delete` or `mixed`, and count is a safe integer from 0 to 1,000,000. |

Field paths use dot-separated identifier segments, at most 12 segments and 200 characters total. Each segment starts with a letter or underscore, contains only letters/digits/underscores and is at most 64 characters. `__proto__`, `prototype` and `constructor` segments reject. Array indices, wildcards, arbitrary query syntax and values are excluded. For an array change, name the containing field. This is selected-field evidence, not an automatic diff or a complete source snapshot. Missing versus deleted values and selected before/after transformations require an explicit [privacy policy](POLICY.md).

Bulk evidence is an aggregate only. Count has the meaning of the operation phase: intended count at attempt, observed statement count at statement, or explicitly established committed/reverted count at commit/rollback. It does not establish per-item success or partial-failure reconciliation. Do not use an all-success summary for mixed outcomes; emit separately scoped summaries/failure evidence as appropriate. Per-item payloads and source query fragments are rejected.

## Phase and result semantics

| Phase | Meaning and validation |
| --- | --- |
| `attempt` | The operation is about to be attempted; its result is unresolved and must be `unknown`. A later failure/denial gets a separate completed operation observation. |
| `statement` | An application operation has returned a statement-level result, including non-database security/admin decisions. Any accepted result is allowed. `success` here never implies a surrounding transaction committed. |
| `commit` | The producer explicitly asserts an established committed business change. Requires transaction ID and `result: 'success'`. A transaction ID alone never promotes statement evidence to commit evidence. |
| `rollback` | The producer explicitly asserts that the business change was reverted. Requires transaction ID and `result: 'failure'`, which describes the change's outcome, not success/failure of executing a rollback command. |
| `unknown` | The producer lacks a resolved outcome; result must be `unknown`. Includes ambiguous transaction completion. Do not guess commit or rollback after a timeout. |

The internal `normalizeOperation(raw, outcomeResult?)` returns a deeply frozen snapshot, or `undefined` when no operation is supplied. If `outcomeResult` is supplied it must match `operation.result` exactly; the logger can seed an omitted top-level result from the explicit operation fact and reject an explicit contradiction. An operation-level result is not independently proven by this consistency check.

Failed-attempt evidence must survive according to a separately defined delivery contract; placing its intended audit record in a transaction that rolls back can erase it. This schema does not couple writes, provide an outbox or advance any durable transaction stream. Instrumentation must use actual transaction/session evidence before emitting commit/rollback and must document observation gaps.

## Validation and privacy boundary

Unknown fields, undefined or non-enumerable supplied fields, symbols, accessors and unsafe property names reject without echoing untrusted payload values in errors. Normalization snapshots JSON-safe input without invoking getters or application `toJSON`; unsupported values and cycles reject. The operation object is bounded to 16 KiB, depth 8 and 1,024 visited nodes in addition to field-specific limits. Arbitrary JavaScript Proxies remain trusted executable code because reflection may execute traps.

Changed fields record names only. Full source documents, query parameters, arbitrary error text and before/after values have no field in this contract. IDs, category labels and paths remain trusted metadata and cannot safely carry arbitrary text. No key-name rule can detect every secret embedded in an opaque string. Configure field allowlists and transformations through the [policy registry](POLICY.md).

## Compatibility and qualification

This convention does not alter signed historical data or the existing operation-free event API. Schema-v2 verifiers cover the optional object because they sign the full envelope; consumers that require an exact local schema must add the new optional field before opting in. Database adapters retain the complete signed envelope; new selection columns or operation queries need their own migration and qualification.
