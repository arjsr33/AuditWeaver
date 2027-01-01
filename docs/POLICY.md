# Declarative policy and privacy projection

See the [registered event and ownership guide](TRANSACTIONAL.md) and [schema 2 upgrade and operations guide](TRANSACTIONAL_OPERATIONS.md).

The policy registry provides deterministic policy matching, conflict checks, immutable local configuration history and projection of configured `metadata`/`data` fields. Separate modules supply PostgreSQL revision history and explicitly approved selected changes. Organization-specific applicability and complete control qualification remain open.

Policies are opt-in. A logger configured with `policyRegistry` evaluates its normalized event after mandatory redaction and before signing or appending. Without a registry, existing redaction and event behavior continue. Future outbox/retry/dead-letter integrations must consume the resulting minimized event rather than persisting the original input.

## Configuration and use

```js
import { createPolicyRegistry, createAuditLogger, MemoryAuditTransport } from 'auditweaver';
import { randomBytes } from 'node:crypto';

const policies = createPolicyRegistry();
policies.register({
  id: 'accounts',
  version: '1',
  rules: [{
    id: 'account-updates',
    priority: 10,
    match: { eventType: ['account.updated'], resourceType: ['account'] },
    capture: 'required',
    fields: [
      { path: 'metadata.changeCode', action: 'allow' },
      { path: 'data.reference', action: 'hash' }
    ]
  }]
});
policies.activate('accounts', '1');
const audit = createAuditLogger({
  integrityKey: randomBytes(32), // Demo; keep deployment keys in secure persistent storage.
  transport: new MemoryAuditTransport(),
  policyRegistry: policies
});
await audit.log({
  eventType: 'account.updated',
  resource: { type: 'account' },
  tenantId: 'opaque-tenant-1',
  metadata: { changeCode: 'display_name_changed', excludedDetail: 'not-selected' },
  data: { reference: 'opaque-account-1' }
});
await audit.close();
```

The in-memory destination is a development utility. Policy matching does not authenticate tenant/actor fields; trusted context and bound APIs must establish their provenance. Supplying a jurisdiction matcher does not determine legal applicability or lawful basis.

## Strict bounded rule language

A policy contains exactly `id`, `version` and `rules`. IDs, versions and rule IDs are 1–100 characters using ASCII letters/digits, dots, underscores, colons and hyphens, beginning with a letter/digit. Never include secrets, personal values or free-form notes in these labels.

Each rule contains `id`, `priority`, `match`, `capture` and optional `fields`. Priority is an integer from -1,000 to 1,000. Capture is `required`, `include` or `exclude`. Rules are normalized in descending priority, then ASCII rule-ID order. Rule input ordering does not change evaluation or the normalized configuration hash.

`match` contains only these exact-match dimensions; omitted dimensions match any value. Each configured dimension is a nonempty array of up to 32 unique nonempty labels, each at most 200 characters without surrounding whitespace or controls. Dimensions combine with AND; labels within a dimension combine with OR. There are no regular expressions, scripts, arbitrary object queries, negation or unbounded recursion.

| Matcher | Normalized event source |
| --- | --- |
| `eventType`, `action`, `tenantId` | The corresponding event label. |
| `resourceType` | `resource.type`. |
| `actorType`, `actorRole` | `actor.type`, `actor.role`. Direct tenant-bound capture takes the optional role from the authenticated context. Both PostgreSQL outbox formats accept only actor type and ID. |
| `sensitivity` | `operation.sensitivity`. |
| `jurisdiction` | Any matching member of `compliance.jurisdictions`. Multiple jurisdictions can match different rules simultaneously. |

For larger direct in-memory policies see [configurable policy limits](SCALABILITY.md). Durable history keeps the original contract.

Default policies permit at most 128 rules, 64 field directives per rule and 256 directives in total, within a 64 KiB snapshot bound, depth 10 and 4,096 visited nodes. Unknown/undefined/hidden fields, accessors, symbols, unsafe paths and unsupported actions reject. No application getters or `toJSON` hooks are executed; arbitrary JavaScript Proxy reflection remains trusted executable code.

## Capture precedence and conflicts

A matching required rule makes capture mandatory. Registration rejects every required/exclude pair that could match together, regardless of priority. Scalar match dimensions can prove two rules disjoint. Disjoint jurisdiction lists cannot prove disjointness because an event can have several jurisdictions. This conservative check can reject configurations an application believes are disjoint; express a provably disjoint scalar condition rather than relying on a silent exclusion.

Without a matching required rule, the highest-priority matching rule determines capture. Equal-priority overlapping rules with different capture actions reject. If no rule matches, capture defaults to include with both payload containers minimized to null. This default preserves an envelope without approving arbitrary data capture.

For fields, the highest-priority matching directive at each exact path wins. Equal-priority conflicting actions reject. Potentially overlapping ancestor/descendant paths also reject, avoiding ambiguous subtree overrides. Same-priority same-action duplicates across distinct rules resolve by rule ID. Exclusion rules cannot project fields.

## Projection and mandatory protection

When a policy is configured, `metadata` and `data` start as null. Only selected paths are added. Other normalized event fields retain their existing normalization and redaction; this slice does not minimize every actor, request or resource attribute through policy rules.

Paths begin with `metadata.` or `data.`, contain 2–12 identifier segments and at most 200 characters. Segments use letters/digits/underscores, start with a letter/underscore and are at most 64 characters. Prototype keys, array indices, wildcards, secret-field names and before/after value containers reject. Selection must resolve to a scalar leaf (including null). Selecting an object or array rejects capture rather than approving undeclared descendants; projection does not traverse array indices. Structured operation changes continue to carry approved field names through their separate schema.

| Action | Result |
| --- | --- |
| `allow` | Copy an explicitly selected existing scalar leaf after protected-container removal. |
| `omit` | Exclude that exact path; can override a lower-priority selection of the same path. |
| `mask` | Replace an existing selected scalar with the constant `[MASKED]`. |
| `hash` | Replace an existing selected scalar with a full HMAC-SHA-256 pseudonym. |

Absent paths produce no selected value. Mandatory secret containers are removed before traversal using the shared secret-name predicate. Common password/token/API-key/credential/cookie/key variants across camel/snake/kebab spelling cannot be restored with a permissive parent allow. Before/after value containers are also omitted in this slice; use the operation schema's changed field names. Parent container selection rejects for allow, mask and hash, so it cannot transform or copy protected descendants indirectly. Policy explanations list trusted configured paths, never actual removed values or unapproved input field names.

Hashing derives a key from the private logger pseudonymization key using a versioned purpose label, policy ID, tenant ID and field path, then hashes canonical selected JSON. Equal values in different tenants, policy purposes or paths receive different pseudonyms; key rotation changes them. Policy version is not a derivation component, permitting deliberate continuity across versions of the same policy purpose/path. Initial event redaction can already have pseudonymized personal fields, so a policy hash on those paths hashes the normalized pseudonym rather than recovering the original value.

Tenant separation depends on trusted tenant identity and a protected key. Pseudonymization is not anonymization. A separate privacy-key ID/rotation workflow, verification access and persisted policy/key provenance require deployment design; this slice does not implement a KMS or policy-specific encryption. Labels and arbitrary strings remain application-controlled: no key-name system guarantees removal of a secret embedded in approved text.

## Exact configuration identity and local history

`createPolicyRegistry()` exposes:

- `register(policy)`: validate, normalize and return a deeply frozen snapshot with a SHA-256 `contentHash` over canonical normalized configuration. Re-registering the same ID/version/content returns the prior snapshot; different content under the same identity rejects.
- `activate(id, version)`: activate a registered immutable snapshot and append a monotonic local activation sequence referencing its hash.
- `history()`: return a frozen snapshot of registered policy snapshots and activation references. Previous returned histories do not change after registration/activation.
- `evaluate(normalizedEvent)`: return a frozen no-payload decision, or reject if no policy is active. This evaluates capture/projection instructions; it does not store evidence or project values.

The registry holds at most 128 snapshots and 256 activations and rejects exhaustion without deleting previous history. History is process-local memory. Restart loses it unless the application separately persists/reloads approved configuration and activation provenance; the PostgreSQL activation-history option below provides durable revisions and a separate authorization boundary. Anyone with a registry reference can register/activate policies, so application access controls remain necessary.

Accepted events receive signed `policyDecision` metadata containing policy ID/version/content hash, activation sequence, capture decision, generic reason code, matched rule IDs and selected path/action/rule references. This identifies the exact evaluated configuration. It does not establish legal applicability, deployment enforcement beyond this path or completeness of instrumentation. Old signed records and their original policy labels are preserved.

## Observable suppression

An excluded event throws `PolicySuppressionError` with code `AUDIT_POLICY_SUPPRESSED` and a frozen `decision`. Its message and decision contain no event payload. Nothing is appended and no chain position is advanced. The caller must handle this explicit result according to the application's capture requirements.

Exclusions emit no audit event. An optional separate suppression sink can acknowledge the bounded evidence record documented below. Its durability depends on the configured destination. Do not send the original input to logs or an error sink when handling it. A configured registry without an active policy throws `AUDIT_POLICY_NOT_ACTIVE`, rather than silently bypassing policy enforcement.

The internal integration point is `applyPolicy(registry, normalizedEvent, privacyKey, trustedIdentityFacts?, options?)`. It must run before signing and before all persistence boundaries. The optional fourth argument contains only `actorType`, `actorRole` and `resourceType` from the JSON-safe event input before configurable identity redaction/truncation; these labels override the display fields for matching. They are not copied into decisions or projected evidence. This prevents configurable display transformations from silently changing mandatory matching. It does not authenticate their provenance. The helper returns a deeply frozen projected event or throws the classified suppression error. Its event snapshot defaults to 256 KiB and accepts `options.maxBytes` up to 16 MiB (automatically propagated from `AuditLogger.maxEventBytes`); passing a larger normalized event rejects rather than truncating. It accepts only registries created by this module.

## Evidence and remaining work

Tests cover deterministic matching/order, conservative mandatory conflicts, projection conflicts, immutable identity/history/capacity, tenant/purpose/path hash separation, secret-container removal, no-value explanations, executable-input rejection and signed adapter-boundary minimization/suppression after logger integration. These tests do not prove source-driver coverage or durable delivery.

The [selected-change helper](SELECTED_CHANGES.md) and revision store below extend these guarantees. Call `projectAuditError(error,{category,correlationId})` for allowlisted category/code/correlation evidence from source, delivery or validation failures. Raw driver messages, stacks and parameters are outside that API. The host supplies an approved opaque correlation ID. Deployment-wide configuration rollout, suppression evidence persistence and process-independent review of the effective rules remain open.

## PostgreSQL activation history

Install the DDL from `buildPostgresPolicySchema()` under a migration role. Configure `createPostgresPolicyHistory({pool,authorize,statementTimeoutMs,lockTimeoutMs})` with an authorization callback returning a bounded opaque administrator reference for an allowed read or activation. Optional `statementTimeoutMs` and `lockTimeoutMs` (1 ms–one day) apply transaction-local PostgreSQL deadlines via bound `set_config` calls. Restrict database access to the application roles needed for SELECT, INSERT and the table lock; set host connection timeouts as well. The table owner retains administrative power.

Call `activate({revisionId,expectedRevision,reasonCode,policy}, credentials)` with a UUID allocated once per activation. Concurrent activations serialize in PostgreSQL; conflicting identities and stale revisions fail. Reuse the same request after an ambiguous acknowledgement. Every revision stores actor, reason, time, normalized policy and content hash. A trigger rejects updates, deletions and truncation. `audit_policy_history` enforces a hard ceiling of 256 activations (`revision BETWEEN 1 AND 256`) matching the bounded `PolicyRegistry` capacity; plan a reviewed table rollover and archival before reaching that ceiling. `load(credentials)` validates the full bounded history and returns a reconstructed registry and revision receipts. Create new loggers from that registry when rolling out a revision. Each process's loaded registry stays at its snapshot until explicitly reloaded. Protect administrator credentials, maintain independent backups and reconcile the expected head independently for truncation detection.

## Capture obligations and exclusion evidence

Use `checkPolicyObligations(registry, fixtures)` to check deployment-approved example conditions against the active policy before enabling instrumentation. Each fixture has an opaque `id`, example event `facts` and required `fields` with path and action. An obligation is satisfied only for a required capture decision and all expected field actions. Reports contain the fixture ID, result and policy reference. The deployment must decide which facts and obligations adequately represent its requirements.

An optional logger `suppressionSink` receives a bounded record containing only the exclusion reason, matched rule IDs, policy reference and activation sequence. It must acknowledge by returning true. Configure a dedicated, authorized append destination with its own retention. The logger reports missing acknowledgement, includes callbacks in its queue budget and flush, and rejects recursive logger calls from that sink. Suppressed source content, tenant identity and changed field values are absent from the receipt. Stable delivery and destination idempotency for external evidence sinks depend on the host.
