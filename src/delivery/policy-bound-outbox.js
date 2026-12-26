'use strict';

const { createHash } = require('node:crypto');
const { types } = require('node:util');
const { createPolicyRegistry, PolicySuppressionError } = require('../policy');
const { snapshotJson, deepFreeze } = require('../validation');
const { canonicalStringify } = require('../integrity');

const ADMISSIONS = new WeakSet();
const RESOLVERS = new WeakSet();
const FAILURES = new WeakSet();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const HASH = /^[0-9a-f]{64}$/u;
const BINDING_FIELDS = ['version', 'revision', 'revisionId', 'policyId', 'policyVersion', 'contentHash', 'decisionHash', 'capture'];

function problem(code) {
  const error = new Error('Outbox policy binding could not be verified');
  error.code = code; FAILURES.add(error); return Object.freeze(error);
}

function record(value, allowed) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new TypeError('Outbox policy input must be a plain data object');
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== 'string' || !allowed.includes(key) || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || descriptor.value === undefined) throw new TypeError('Unsupported outbox policy field');
  }
}

function label(value) {
  if (typeof value !== 'string' || value.length > 100 || !/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/u.test(value)) throw new TypeError('Invalid outbox policy label');
  return value;
}

function revision(raw) {
  record(raw, ['revision', 'revisionId', 'contentHash']);
  if (!Number.isSafeInteger(raw.revision) || raw.revision < 1 || raw.revision > 256 || typeof raw.revisionId !== 'string' || !UUID.test(raw.revisionId) ||
    typeof raw.contentHash !== 'string' || !HASH.test(raw.contentHash)) throw new TypeError('Invalid outbox policy revision');
  return deepFreeze({ revision: raw.revision, revisionId: raw.revisionId, contentHash: raw.contentHash });
}

function normalizeOutboxPolicyBinding(raw) {
  record(raw, BINDING_FIELDS);
  const reference = revision({ revision: raw.revision, revisionId: raw.revisionId, contentHash: raw.contentHash });
  if (raw.version !== 1 || typeof raw.decisionHash !== 'string' || !HASH.test(raw.decisionHash) || !['include', 'required'].includes(raw.capture)) throw new TypeError('Invalid outbox policy decision binding');
  return deepFreeze(snapshotJson({ version: 1, ...reference, policyId: label(raw.policyId), policyVersion: label(raw.policyVersion),
    decisionHash: raw.decisionHash, capture: raw.capture }, { maxBytes: 1024, maxDepth: 2, maxNodes: 16, rejectUnsafeKeys: true }));
}

function digest(decision) {
  return createHash('sha256').update('auditweaver:outbox-policy-decision:v1\0').update(canonicalStringify(decision)).digest('hex');
}

const { eventFacts, definitionFor } = require('./event-registry');
const { optionsFor } = require('../options');

function sourceFacts(transaction, intent, registry) {
  const prepared = require('./postgres-outbox').prepareOutboxIntent(intent,registry);
  return { ...eventFacts(transaction.actor,prepared,registry), tenantId: transaction.tenantId, actor: transaction.actor,
    operation: { kind: prepared.kind, result:prepared.result, ...(prepared.sensitivity ? { sensitivity: prepared.sensitivity } : {}) },
    metadata:null, data:null };
}

function decisionFor(selection, transaction, intent, registry) {
  const decision = deepFreeze({ ...selection.registry.evaluate(sourceFacts(transaction, intent,registry)), activationSequence: selection.reference.revision });
  if (decision.capture === 'exclude') {
    const suppressed = new PolicySuppressionError(decision); FAILURES.add(suppressed); throw suppressed;
  }
  return decision;
}

function bindingFor(selection, transaction, intent, registry) {
  const decision = decisionFor(selection, transaction, intent,registry);
  return normalizeOutboxPolicyBinding({ version: 1, ...selection.reference, policyId: decision.policy.id, policyVersion: decision.policy.version,
    decisionHash: digest(decision), capture: decision.capture });
}

function historySource(options) {
  const { policyHistory, policyCredentials } = options;
  if (!policyHistory || typeof policyHistory.load !== 'function') throw new TypeError('Outbox policies require an authorized immutable policy-history loader');
  return async () => {
    try {
      const loaded = await policyHistory.load(policyCredentials);
      if (!loaded || !loaded.registry || typeof loaded.registry.history !== 'function' || !Array.isArray(loaded.revisions) || loaded.revisions.length > 256) throw new Error();
      const history = loaded.registry.history();
      if (!Array.isArray(history.policies) || history.policies.length > 128 || !Array.isArray(history.activations) || history.activations.length !== loaded.revisions.length) throw new Error();
      const selections = new Map();
      const identifiers = new Set();
      for (const [index, row] of loaded.revisions.entries()) {
        const reference = revision({ revision: row.revision, revisionId: row.revisionId, contentHash: row.contentHash });
        if (reference.revision !== index + 1 || identifiers.has(reference.revisionId)) throw new Error();
        identifiers.add(reference.revisionId);
        const activation = history.activations[index];
        if (activation.sequence !== reference.revision || activation.policy.contentHash !== reference.contentHash) throw new Error();
        const snapshot = history.policies.find((policy) => policy.id === activation.policy.id && policy.version === activation.policy.version && policy.contentHash === reference.contentHash);
        if (!snapshot) throw new Error();
        const registry = createPolicyRegistry();
        const checked = registry.register({ id: snapshot.id, version: snapshot.version, rules: snapshot.rules });
        if (checked.contentHash !== reference.contentHash) throw new Error();
        registry.activate(checked.id, checked.version);
        selections.set(reference.revision, Object.freeze({ reference, registry, policy: { id: checked.id, version: checked.version } }));
      }
      return selections;
    } catch (error) {
      if (FAILURES.has(error)) throw error;
      throw problem('AUDIT_OUTBOX_POLICY_HISTORY_UNAVAILABLE');
    }
  };
}

function select(selections, expected) {
  const found = selections.get(expected.revision);
  if (!found) throw problem('AUDIT_OUTBOX_POLICY_REVISION_NOT_LOADED');
  if (found.reference.revisionId !== expected.revisionId || found.reference.contentHash !== expected.contentHash) throw problem('AUDIT_OUTBOX_POLICY_BINDING_INVALID');
  return found;
}

function createPolicyBoundPostgresOutbox(options = {}) {
  const { policyHistory, policyCredentials, policyRevision, ...outboxOptions } = optionsFor(options,
    [...require('./postgres-outbox').captureKeys,'policyHistory','policyCredentials','policyRevision'],'Policy-bound outbox');
  if (Object.hasOwn(outboxOptions, 'policyAdmission')) throw new TypeError('Caller-provided outbox policy admission is not supported');
  const admission = createAdmission(policyHistory,policyCredentials,policyRevision,outboxOptions.eventRegistry);
  return require('./postgres-outbox').createPostgresOutbox({ ...outboxOptions, policyAdmission: admission });
}

function createAdmission(policyHistory,policyCredentials,policyRevision,eventRegistry) {
  const expected = revision(policyRevision);
  const load = historySource({ policyHistory, policyCredentials });
  // Pinned revisions are immutable once verified against authorized history.
  let cached = null;
  let pending = null;
  async function resolvedSelection() {
    if (cached) return cached;
    pending ??= load().then((selections) => {
      cached = select(selections, expected);
      return cached;
    }).finally(() => { pending = null; });
    return pending;
  }
  const admission = Object.freeze({ async begin(transaction, deferred) {
    const selection = await resolvedSelection();
    return Object.freeze({ primaryBinding: deferred ? null : bindingFor(selection, transaction, transaction.intent,eventRegistry), bind: (intent) => bindingFor(selection, transaction, intent,eventRegistry) });
  } });
  ADMISSIONS.add(admission);
  return admission;
}

function createPostgresOutboxPolicyResolver(options = {}) {
  const checked = optionsFor(options,['policyHistory','policyCredentials'],'Outbox policy resolver');
  const load = historySource(checked);
  const { policyHistory, policyCredentials } = checked;
  let selections = null;
  let loadedRevision = -1;
  const resolver = async (rawEnvelope, registry) => {
    const envelope = snapshotJson(rawEnvelope, { maxBytes: 4096, maxDepth: 6, maxNodes: 128, rejectUnsafeKeys: true });
    if (envelope?.version === 1 && !Object.hasOwn(envelope, 'policyBinding')) return undefined;
    try {
      if (![2,3].includes(envelope?.version)) throw new Error();
      if (envelope.version === 3 && definitionFor(registry,envelope).hash !== envelope.definitionHash) throw new Error();
      const binding = normalizeOutboxPolicyBinding(envelope.policyBinding);
      if (!selections) throw problem('AUDIT_OUTBOX_POLICY_NOT_READY');
      const selection = select(selections, binding);
      if (selection.policy.id !== binding.policyId || selection.policy.version !== binding.policyVersion) throw new Error();
      const fields = require('./postgres-outbox').INTENT_FIELDS;
      const intent = Object.fromEntries(fields.filter((field) => Object.hasOwn(envelope, field)).map((field) => [field, envelope[field]]));
      const decision = decisionFor(selection, envelope, intent,envelope.version === 3 ? registry : undefined);
      if (decision.capture !== binding.capture || digest(decision) !== binding.decisionHash) throw new Error();
      return decision;
    } catch (error) {
      if (FAILURES.has(error)) throw error;
      throw problem('AUDIT_OUTBOX_POLICY_BINDING_INVALID');
    }
  };
  Object.defineProperty(resolver, 'ready', { value: async () => {
    if (selections !== null && typeof policyHistory.latestRevision === 'function') {
      try {
        const latest = await policyHistory.latestRevision(policyCredentials);
        if (latest === loadedRevision) return;
      } catch {
        throw problem('AUDIT_OUTBOX_POLICY_HISTORY_UNAVAILABLE');
      }
    }
    const next = await load();
    selections = next;
    loadedRevision = next.size;
  } });
  RESOLVERS.add(resolver);
  return Object.freeze(resolver);
}

module.exports = { createAdmission, createPolicyBoundPostgresOutbox, createPostgresOutboxPolicyResolver, normalizeOutboxPolicyBinding,
  isOutboxPolicyAdmission: (value) => ADMISSIONS.has(value), isOutboxPolicyResolver: (value) => RESOLVERS.has(value),
  isOutboxPolicyError: (value) => FAILURES.has(value) };
