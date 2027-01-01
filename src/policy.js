'use strict';

const crypto = require('node:crypto');
const { types } = require('node:util');
const { snapshotJson, deepFreeze, keyBuffer } = require('./validation');
const { capacityError, snapshotCapacity, trackCapacity } = require('./capacity');
const { optionsFor } = require('./options');
const { canonicalStringify } = require('./integrity');
const { isMandatorySecretKey } = require('./redaction');

const STATES = new WeakMap();
const MATCH_FIELDS = ['eventType', 'action', 'resourceType', 'actorType', 'actorRole', 'tenantId', 'sensitivity', 'jurisdiction', 'classification', 'severity', 'subjectType', 'purposeCode', 'result'];
const VALUE_CONTAINER_KEYS = new Set(['before', 'after', 'beforevalue', 'aftervalue']);
const ABSENT = Symbol('absent');
const capacityCode = 'AUDIT_POLICY_CAPACITY_EXCEEDED';

function exact(value, fields) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new TypeError('Policy objects must be plain records');
  for (const field of Reflect.ownKeys(value)) {
    if (typeof field !== 'string' || !fields.includes(field)) throw new TypeError('Unknown policy field');
    const descriptor = Object.getOwnPropertyDescriptor(value, field);
    if (!Object.hasOwn(descriptor, 'value') || !descriptor.enumerable || descriptor.value === undefined) throw new TypeError('Policy fields must be enumerable defined values without accessors');
  }
}

function label(value, max = 100) {
  if (typeof value !== 'string' || value.length > max || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$/u.test(value)) throw new TypeError('Invalid policy identifier');
  return value;
}

function boundedText(value) {
  // eslint-disable-next-line no-control-regex
  if (typeof value !== 'string' || !value || value.length > 200 || value.trim() !== value || /[\u0000-\u001f\u007f]/u.test(value)) throw new TypeError('Invalid policy match label');
  return value;
}

function array(value, limit, validate, metric, nonempty = false) {
  if (types.isProxy(value) || !Array.isArray(value) || (nonempty && !value.length)) throw new TypeError('Invalid bounded policy list');
  if (value.length > limit) throw capacityError(capacityCode, metric, value.length, limit, 'Invalid bounded policy list', TypeError);
  for (const field of Reflect.ownKeys(value)) {
    if (field === 'length') continue;
    if (typeof field !== 'string' || !/^(0|[1-9][0-9]*)$/u.test(field)) throw new TypeError('Invalid policy list property');
    const descriptor = Object.getOwnPropertyDescriptor(value, field);
    if (!Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Policy lists cannot contain accessors or hidden entries');
  }
  const result = [];
  for (let index = 0; index < value.length; index++) {
    if (!Object.hasOwn(value, index)) throw new TypeError('Policy lists cannot be sparse');
    result.push(validate(value[index]));
  }
  return result;
}

function fieldPath(value) {
  if (typeof value !== 'string' || value.length > 200) throw new TypeError('Invalid policy projection path');
  const parts = value.split('.');
  if (parts.length < 2 || parts.length > 12 || !['metadata', 'data'].includes(parts[0]) || parts.some((part) =>
    !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/u.test(part) || ['__proto__', 'constructor', 'prototype'].includes(part) || protectedKey(part))) {
    throw new TypeError('Invalid or protected policy projection path');
  }
  return value;
}

function protectedKey(value) {
  return isMandatorySecretKey(value) || VALUE_CONTAINER_KEYS.has(value.replace(/[^a-z0-9]/giu, '').toLowerCase());
}

function matchesOverlap(left, right) {
  return MATCH_FIELDS.every((field) => field === 'jurisdiction' || !left[field] || !right[field] || left[field].some((value) => right[field].has(value)));
}

function ruleOrder(a,b) {
  return b.priority - a.priority || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

function validatePolicy(raw, limits) {
  const { maxRules, maxMatchValues, maxProjections, maxPolicyBytes, maxNodes } = limits;
  exact(raw, ['id', 'version', 'rules']);
  label(raw.id); label(raw.version);
  let projections = 0, matchValues = 0, totalLabels = 0;
  const rules = array(raw.rules, maxRules, (rule) => {
    exact(rule, ['id', 'priority', 'match', 'capture', 'fields']);
    label(rule.id);
    if (!Number.isSafeInteger(rule.priority) || Math.abs(rule.priority) > 1000) throw new TypeError('Invalid policy priority');
    if (!['required', 'include', 'exclude'].includes(rule.capture)) throw new TypeError('Invalid policy capture action');
    exact(rule.match, MATCH_FIELDS);
    const match = {};
    for (const name of Object.keys(rule.match).sort()) {
      const values = array(rule.match[name], maxMatchValues, boundedText, 'matchValues', true);
      totalLabels += values.length;
      // A lower bound on the node count, before expanding all rules into memory.
      if (totalLabels > maxNodes) throw capacityError(capacityCode,'nodes',totalLabels,maxNodes,'Audit input is too complex');
      matchValues = Math.max(matchValues, values.length);
      if (new Set(values).size !== values.length) throw new TypeError('Policy match labels must be unique');
      match[name] = values.sort();
    }
    const fields = array(rule.fields ?? [], 64, (field) => {
      exact(field, ['path', 'action']);
      if (!['allow', 'omit', 'mask', 'hash'].includes(field.action)) throw new TypeError('Invalid policy projection action');
      return { path: fieldPath(field.path), action: field.action };
    }, 'fieldsPerRule');
    projections += fields.length;
    if (projections > maxProjections) throw capacityError(capacityCode,'projections',projections,maxProjections,'Policy projection capacity exceeded');
    if (new Set(fields.map((field) => field.path)).size !== fields.length) throw new TypeError('Policy projection paths must be unique within a rule');
    if (rule.capture === 'exclude' && fields.length) throw new TypeError('Exclusion rules cannot project fields');
    return { id: rule.id, priority: rule.priority, match, capture: rule.capture, fields: fields.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) };
  }, 'rules');
  if (new Set(rules.map((rule) => rule.id)).size !== rules.length) throw new TypeError('Policy rule identifiers must be unique');
  // Bound the compiled configuration before pairwise overlap/conflict validation.
  const {value:snapshot,bytes,nodes} = snapshotCapacity({ id: raw.id, version: raw.version, rules },
    {maxBytes:maxPolicyBytes, maxDepth:10, maxNodes, rejectUnsafeKeys:true}, capacityCode);
  const indexes = rules.map(rule=>Object.fromEntries(Object.entries(rule.match).map(([key,values])=>[key,new Set(values)])));
  for (let left = 0; left < rules.length; left++) {
    for (let right = left; right < rules.length; right++) {
      const a = rules[left]; const b = rules[right];
      const mandatoryConflict = (a.capture === 'required' && b.capture === 'exclude') || (b.capture === 'required' && a.capture === 'exclude');
      const priorityConflict = a.priority === b.priority && a.capture !== b.capture;
      if (!mandatoryConflict && !priorityConflict && (!a.fields.length || !b.fields.length)) continue;
      if (!matchesOverlap(a.match, indexes[right])) continue;
      if (mandatoryConflict) throw new TypeError('Policy exclusion may overlap mandatory capture');
      if (priorityConflict) throw new TypeError('Policy capture conflict at equal priority');
      for (const fa of a.fields) for (const fb of b.fields) {
        if (fa.path === fb.path && fa.action !== fb.action && a.priority === b.priority) throw new TypeError('Policy field conflict at equal priority');
        if (fa.path !== fb.path && (fa.path.startsWith(`${fb.path}.`) || fb.path.startsWith(`${fa.path}.`))) throw new TypeError('Policy ancestor and descendant projection paths may overlap');
      }
    }
  }
  rules.sort(ruleOrder);
  snapshot.rules = rules;
  const contentHash = crypto.createHash('sha256').update(canonicalStringify(snapshot)).digest('hex');
  return {policy:deepFreeze({ ...snapshot, contentHash }), usage:{rules:rules.length,projections,matchValues,bytes,nodes}};
}

function facts(event, trustedFacts) {
  const result = { classification:event.classification, severity:event.severity, subjectType:event.subject?.type,
    purposeCode:event.compliance?.purposeCode, result:event.operation?.result ?? event.outcome?.result, eventType: event.eventType, action: event.action, resourceType: event.resource?.type, actorType: event.actor?.type,
    actorRole: event.actor?.role, tenantId: event.tenantId, sensitivity: event.operation?.sensitivity, jurisdiction: event.compliance?.jurisdictions ?? [] };
  if (trustedFacts !== undefined) {
    if (!trustedFacts || typeof trustedFacts !== 'object' || Array.isArray(trustedFacts) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(trustedFacts))) throw new TypeError('Invalid policy identity facts');
    for (const field of Reflect.ownKeys(trustedFacts)) {
      if (!['actorType', 'actorRole', 'resourceType'].includes(field)) throw new TypeError('Unknown policy identity fact');
      const descriptor = Object.getOwnPropertyDescriptor(trustedFacts, field);
      if (!Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Policy identity facts cannot contain accessors');
      result[field] = descriptor.value == null ? undefined : boundedText(descriptor.value);
    }
  }
  return result;
}

// Index only the currently active snapshot. Merge the already ordered wildcard
// and event-specific lists so priority and ID ties stay identical to a full scan.
function indexRules(rules) {
  const byType = new Map();
  for (const rule of rules) for (const type of rule.match.eventType ?? [undefined]) {
    if (!byType.has(type)) byType.set(type, []);
    byType.get(type).push(rule);
  }
  return byType;
}

function candidatesFor(byType, type) {
  const wildcard = byType.get(undefined) ?? [];
  const specific = byType.get(type);
  if (type === undefined || !specific) return wildcard;
  if (!wildcard.length) return specific;
  let i = 0, j = 0;
  const merged = [];
  while (i < wildcard.length || j < specific.length) {
    if (j === specific.length || (i < wildcard.length && ruleOrder(wildcard[i], specific[j]) < 0)) merged.push(wildcard[i++]);
    else merged.push(specific[j++]);
  }
  return merged;
}

function evaluate(state, rawEvent, trustedFacts, maxBytes = 262144) {
  if (!state.active) {
    const error = new Error('No audit policy is active'); error.code = 'AUDIT_POLICY_NOT_ACTIVE'; throw error;
  }
  const event = snapshotJson(rawEvent, { maxBytes, rejectUnsafeKeys: true });
  const policy = state.active.policy;
  const values = facts(event, trustedFacts);
  const matched = candidatesFor(state.active.byType, values.eventType).filter((rule) => Object.entries(rule.match).every(([field, candidates]) =>
    field === 'jurisdiction' ? values.jurisdiction.some((value) => candidates.includes(value)) : candidates.includes(values[field])));
  const required = matched.some((rule) => rule.capture === 'required');
  const capture = required ? 'required' : matched[0]?.capture ?? 'include';
  const projections = new Map();
  for (const rule of matched) for (const field of rule.fields) {
    if (!projections.has(field.path)) projections.set(field.path, { path: field.path, action: field.action, ruleId: rule.id });
  }
  return deepFreeze({ policy: { id: policy.id, version: policy.version, contentHash: policy.contentHash }, activationSequence: state.active.sequence,
    capture, reasonCode: required ? 'mandatory_capture' : capture === 'exclude' ? 'rule_exclusion' : matched.length ? 'rule_capture' : 'default_capture',
    matchedRuleIds: matched.map((rule) => rule.id), fields: [...projections.values()].sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) });
}

function createPolicyRegistry(options = {}) {
  if (arguments.length > 1) throw new TypeError('Expected a single policy registry configuration');
  const maxima = { maxRules: 1024, maxPolicyBytes: 524288, maxProjections: 1024, maxMatchValues: 128 };
  const { maxRules = 128, maxPolicyBytes = 65536, maxProjections = 256, maxMatchValues = 32 } =
    optionsFor(options, Object.keys(maxima), 'Policy registry');
  const limits = { maxRules, maxPolicyBytes, maxProjections, maxMatchValues };
  for (const [name, value] of Object.entries(limits)) {
    if (!Number.isSafeInteger(value) || value < 1 || value > maxima[name]) throw new RangeError(`${name} must be an integer from 1 to ${maxima[name]}`);
  }
  limits.maxNodes = Math.max(4096, 32 * maxRules);
  const peaks = { rules: 0, projections: 0, matchValues: 0, bytes: 0, nodes: 0 };
  const state = { policies: [], activations: [], active: null };
  const registry = Object.freeze({
    register(raw) {
      const { policy, usage } = validatePolicy(raw, limits);
      const existing = state.policies.find((item) => item.id === policy.id && item.version === policy.version);
      if (existing) {
        if (existing.contentHash !== policy.contentHash) throw new TypeError('Policy identity and version already have different content');
        return existing;
      }
      if (state.policies.length >= 128) throw capacityError(capacityCode, 'snapshots', state.policies.length + 1, 128, 'Policy registry snapshot capacity exceeded');
      for (const key of Object.keys(peaks)) peaks[key] = Math.max(peaks[key], usage[key]);
      state.policies.push(policy); return policy;
    },
    activate(id, version) {
      label(id); label(version);
      const policy = state.policies.find((item) => item.id === id && item.version === version);
      if (!policy) throw new TypeError('Policy snapshot is not registered');
      if (state.activations.length >= 256) throw capacityError(capacityCode, 'activations', state.activations.length + 1, 256, 'Policy registry activation capacity exceeded');
      const activation = deepFreeze({ sequence: state.activations.length + 1, policy: { id, version, contentHash: policy.contentHash } });
      const byType = indexRules(policy.rules);
      state.activations.push(activation); state.active = { sequence: activation.sequence, policy, byType }; return activation;
    },
    history() { return deepFreeze({ policies: [...state.policies], activations: [...state.activations] }); },
    evaluate(event) { return evaluate(state, event); }
  });
  STATES.set(registry, state);
  return trackCapacity(registry, 'policy', () => ({
    snapshots: [state.policies.length, 128], activations: [state.activations.length, 256],
    rules: [peaks.rules, maxRules], projections: [peaks.projections, maxProjections],
    matchValues: [peaks.matchValues, maxMatchValues], bytes: [peaks.bytes, maxPolicyBytes], nodes: [peaks.nodes, limits.maxNodes]
  }));
}

class PolicySuppressionError extends Error {
  constructor(decision) {
    super('Audit event excluded by configured policy');
    this.name = 'PolicySuppressionError'; this.code = 'AUDIT_POLICY_SUPPRESSED'; this.decision = decision;
  }
}

function removeProtected(value) {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(removeProtected);
  const output = {};
  for (const [key, item] of Object.entries(value)) {
    if (!protectedKey(key)) output[key] = removeProtected(item);
  }
  return output;
}

function readPath(event, parts) {
  let value = event;
  for (const part of parts) {
    if (!value || typeof value !== 'object' || Array.isArray(value) || !Object.hasOwn(value, part)) return ABSENT;
    value = value[part];
  }
  return value;
}

function writePath(event, parts, value) {
  let target = event;
  for (const part of parts.slice(0, -1)) {
    if (!target[part] || typeof target[part] !== 'object') target[part] = {};
    target = target[part];
  }
  target[parts.at(-1)] = value;
}

function assertPolicyRegistry(registry) {
  if (!STATES.has(registry)) throw new TypeError('Expected an AuditWeaver policy registry');
}

/** Apply only before signing and before any store, outbox, retry or dead-letter persistence. */
function applyPolicy(registry, rawEvent, privacyKey, trustedFacts, options = {}) {
  assertPolicyRegistry(registry);
  const state = STATES.get(registry);
  const maxBytes = options?.maxBytes ?? 262144;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 16 * 1024 * 1024) throw new RangeError('Invalid policy maxBytes bound');
  const event = snapshotJson(rawEvent, { maxBytes, rejectUnsafeKeys: true });
  const decision = evaluate(state, event, trustedFacts, maxBytes);
  if (decision.capture === 'exclude') throw new PolicySuppressionError(decision);
  const key = keyBuffer(privacyKey, 'policy pseudonymization key');
  const safe = { ...event, metadata: null, data: null, policyDecision: decision };
  const protectedInput = { metadata: removeProtected(event.metadata), data: removeProtected(event.data) };
  for (const field of decision.fields) {
    if (field.action === 'omit') continue;
    const parts = field.path.split('.');
    let value = readPath(protectedInput, parts);
    if (value === ABSENT) continue;
    if (value !== null && typeof value === 'object') throw new TypeError('Policy projection requires an explicitly selected scalar leaf');
    if (field.action === 'mask') value = '[MASKED]';
    if (field.action === 'hash') {
      const scopedKey = crypto.createHmac('sha256', key).update(canonicalStringify({ purpose: 'auditweaver:policy-field:v1',
        policyId: decision.policy.id, tenantId: event.tenantId ?? null, path: field.path })).digest();
      value = `hmac:${crypto.createHmac('sha256', scopedKey).update(canonicalStringify(value)).digest('hex')}`;
    }
    writePath(safe, parts, value);
  }
  return deepFreeze(safe);
}

module.exports = { assertPolicyRegistry, createPolicyRegistry, PolicySuppressionError, applyPolicy };
