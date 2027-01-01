'use strict';

const { createHash } = require('node:crypto');
const { types } = require('node:util');
const { deepFreeze } = require('../validation');
const { capacityError, snapshotCapacity, trackCapacity } = require('../capacity');
const { canonicalStringify } = require('../integrity');
const { COMPLIANCE_PRESETS, COMPLIANCE_PROFILES, CONSUMER_REQUEST_TYPES, resolveRetention } = require('../compliance');
const { dateValue } = require('../transports/shared');
const { optionsFor } = require('../options');

const registries = new WeakMap();
const kinds = ['create','read','update','delete','bulk','authentication','authorization','permission_change','admin','export','share'];
const results = ['success','failure','denied','error','unknown'];
const selectors = ['eventType','definitionVersion','subjectId','requestId','reasonCode','consumerRequest'];
const definitionKeys = ['eventType','version','action','kind','results','classification','severity','purposeCode','jurisdictions',
  'retention','resourceType','resourceOptionalOnFailure','subjectType','reasonCodes','consent','allowAnonymous'];
const requestKeys = ['type','phase','correlationId','requestedAt','respondedAt','decision','denialReason'];

function requireFact(ok, field) {
  if (!ok) throw new TypeError('Invalid or unapproved transactional ' + field);
}

function code(value) {
  return typeof value === 'string' && value.length <= 64 && /^[A-Za-z0-9][A-Za-z0-9_.-]*$/u.test(value) &&
    !['constructor','prototype'].includes(value);
}

function list(values, max, predicate) {
  return Array.isArray(values) && values.length <= max && new Set(values).size === values.length && values.every(predicate);
}

function createOutboxEventRegistry(input, options = {}) {
  const { singleTenant = false, maxDefinitions = 256, maxRegistryBytes = 262144 } =
    optionsFor(options,['singleTenant','maxDefinitions','maxRegistryBytes'],'Event registry');
  requireFact(typeof singleTenant === 'boolean','singleTenant setting');
  requireFact(Number.isSafeInteger(maxDefinitions) && maxDefinitions >= 1 && maxDefinitions <= 10000, 'maxDefinitions (1–10000)');
  requireFact(Number.isSafeInteger(maxRegistryBytes) && maxRegistryBytes >= 1 && maxRegistryBytes <= 16777216, 'maxRegistryBytes (1–16777216)');
  const capacityCode = 'AUDIT_REGISTRY_CAPACITY_EXCEEDED';
  requireFact(!types.isProxy(input) && Array.isArray(input) && input.length > 0, 'event definitions');
  if (input.length > maxDefinitions) throw capacityError(capacityCode, 'definitions', input.length, maxDefinitions,
    'Invalid or unapproved transactional event definitions', TypeError);
  const maxNodes = maxDefinitions <= 256 ? 16000 : maxDefinitions * 64;
  const { value: entries, bytes, nodes } = snapshotCapacity(input, { maxBytes: maxRegistryBytes,
    maxNodes, maxDepth: 5, rejectUnsafeKeys: true, rejectUndefined: true }, capacityCode);
  const definitions = new Map();
  const typesUsed = new Set();
  for (const entry of entries) {
    const d = optionsFor(entry, definitionKeys, 'Event definition');
    for (const name of ['eventType','version','action','purposeCode']) requireFact(code(d[name]), name);
    for (const name of ['resourceType','subjectType']) if (Object.hasOwn(d,name)) requireFact(code(d[name]), name);
    requireFact(kinds.includes(d.kind) && list(d.results,5,v=>results.includes(v)) && d.results.length, 'operation');
    requireFact(typeof d.classification === 'string' && Object.hasOwn(COMPLIANCE_PRESETS,d.classification), 'classification');
    requireFact(['low','medium','high','critical'].includes(d.severity), 'severity');
    requireFact(list(d.jurisdictions,16,v=>typeof v === 'string' && Object.hasOwn(COMPLIANCE_PROFILES,v)), 'jurisdictions');
    if (Object.hasOwn(d,'reasonCodes')) requireFact(list(d.reasonCodes,32,code),'reason codes');
    if (Object.hasOwn(d,'allowAnonymous')) requireFact(typeof d.allowAnonymous === 'boolean','anonymous actor setting');
    if (Object.hasOwn(d,'resourceOptionalOnFailure')) {
      requireFact(typeof d.resourceOptionalOnFailure === 'boolean' && Object.hasOwn(d,'resourceType'),'resource optionality setting');
    }
    if (d.classification === 'consent') requireFact(d.subjectType && ['given','withdrawn'].includes(d.consent),'consent');
    else requireFact(!Object.hasOwn(d,'consent'),'consent classification');
    if (d.classification === 'consumer_request') requireFact(d.subjectType,'consumer subject');
    const retention = optionsFor(d.retention, ['days','months','policyVersion','startsAt'], 'Event retention');
    const unit=Object.hasOwn(retention,'months') ? 'months' : 'days';
    if (Object.hasOwn(retention,'startsAt')) requireFact(['createdAt','occurredAt'].includes(retention.startsAt),'retention.startsAt');
    requireFact(Object.hasOwn(retention,'days') !== Object.hasOwn(retention,'months') && Number.isSafeInteger(retention[unit]) && retention[unit] >= 1 &&
      retention[unit] <= (unit==='months' ? 1200 : 36500) && code(retention.policyVersion), 'retention');
    const key = d.eventType + ':' + d.version;
    requireFact(!definitions.has(key), 'duplicate definition');
    const hash = createHash('sha256').update('auditweaver:definition:v1\0').update(canonicalStringify({singleTenant,entry})).digest('hex');
    definitions.set(key, deepFreeze({ ...entry, hash }));
    typesUsed.add(d.eventType);
  }
  const registry = Object.freeze({ size: entries.length, singleTenant });
  registries.set(registry,definitions);
  const typeCount = typesUsed.size;
  return trackCapacity(registry, 'registry', () => ({
    definitions: [registry.size, maxDefinitions], eventTypes: [typeCount, maxDefinitions],
    revisions: [registry.size - typeCount, maxDefinitions], bytes: [bytes, maxRegistryBytes], nodes: [nodes, maxNodes]
  }));
}

function assertRegistry(registry) {
  if (registry !== undefined && !registries.has(registry)) throw new TypeError('eventRegistry requires createOutboxEventRegistry');
}

function definitionFor(registry, input) {
  requireFact(code(input.eventType) && code(input.definitionVersion), 'event selector');
  const def = registries.get(registry)?.get(input.eventType + ':' + input.definitionVersion);
  requireFact(def && (!Object.hasOwn(input,'definitionHash') || input.definitionHash === def.hash), 'definition revision');
  return def;
}

// The caller supplies a stored selector. Never return the registry's internal
// entry, the source envelope, or a best-effort match from a newer revision.
function resolveOutboxEventDefinition(registry, selector) {
  assertRegistry(registry);
  const input = optionsFor(selector, ['eventType','definitionVersion','definitionHash'], 'Outbox definition selector');
  requireFact(typeof input.definitionHash === 'string' && /^[a-f0-9]{64}$/u.test(input.definitionHash), 'definitionHash');
  const d = definitionFor(registry, input);
  return Object.freeze({
    eventType: d.eventType, version: d.version, hash: d.hash, action: d.action, kind: d.kind,
    classification: d.classification, severity: d.severity,
    ...(d.resourceType ? { resourceType: d.resourceType } : {}),
    ...(d.subjectType ? { subjectType: d.subjectType } : {})
  });
}

function timestamp(value) {
  requireFact(typeof value === 'string','consumer timestamp');
  return dateValue(value).toISOString();
}

// Known at admission, including when the result and resource ID are deferred.
function assertOccurrenceRetention(def, occurredAt) {
  if (def.retention.startsAt !== 'occurredAt') return;
  const { retainUntil } = occurrenceRetention(def, occurredAt);
  const end = new Date(retainUntil);
  requireFact(Number.isFinite(end.getTime()) && end.getUTCFullYear() >= 1000 && end.getUTCFullYear() <= 9999, 'retention end');
  dateValue(retainUntil);
}

function registeredFields(input, registry, uuid) {
  const def = definitionFor(registry, input);
  requireFact(input.kind === def.kind && def.results.includes(input.result), 'operation result');
  const hasResource = Object.hasOwn(input,'resourceId');
  const allowMissingResource = def.resourceOptionalOnFailure === true && input.result !== 'success';
  requireFact(def.resourceType ? (hasResource || allowMissingResource) : !hasResource, 'resource reference');
  requireFact(Boolean(def.subjectType) === Object.hasOwn(input,'subjectId'), 'subject reference');
  assertOccurrenceRetention(def, input.occurredAt);
  const fields = { eventType: def.eventType, definitionVersion: def.version };
  for (const name of ['subjectId','requestId']) if (Object.hasOwn(input,name)) fields[name] = uuid(input[name]);
  if (Object.hasOwn(input,'reasonCode')) {
    requireFact(def.reasonCodes?.includes(input.reasonCode),'reason code');
    fields.reasonCode = input.reasonCode;
  }
  if (def.classification === 'consumer_request') {
    const raw = optionsFor(input.consumerRequest,requestKeys,'Consumer request');
    requireFact(CONSUMER_REQUEST_TYPES.includes(raw.type) && ['received','responded'].includes(raw.phase),'request type or phase');
    const request = { type: raw.type, phase: raw.phase, correlationId: uuid(raw.correlationId), requestedAt: timestamp(raw.requestedAt) };
    if (raw.phase === 'responded') {
      request.respondedAt = timestamp(raw.respondedAt);
      requireFact(request.respondedAt >= request.requestedAt && ['fulfilled','partial','denied'].includes(raw.decision),'response');
      request.decision = raw.decision;
      if (raw.decision === 'denied' || Object.hasOwn(raw,'denialReason')) {
        requireFact(raw.decision !== 'fulfilled' && def.reasonCodes?.includes(raw.denialReason),'denial reason');
        request.denialReason = raw.denialReason;
      }
    } else requireFact(!['decision','respondedAt','denialReason'].some(k=>Object.hasOwn(raw,k)),'premature response');
    fields.consumerRequest = request;
  } else requireFact(!Object.hasOwn(input,'consumerRequest'),'request classification');
  return fields;
}

function definitionRetention(d) {
  return { duration: d.retention.months ? {months:d.retention.months} : {days:d.retention.days},
    policyVersion:d.retention.policyVersion,
    note: d.retention.startsAt === 'occurredAt' ? 'Application-defined transactional retention from occurredAt.' :
      'Application-defined transactional retention.' };
}

function occurrenceRetention(d, occurredAt) {
  return resolveRetention({ classification:d.classification, now:dateValue(occurredAt), retention:definitionRetention(d) });
}

// Exactly the same logical facts are used on both sides of policy admission.
function eventFacts(actor, intent, registry) {
  const d = intent.eventType ? definitionFor(registry,intent) : null;
  if (actor.type === 'anonymous') requireFact(d?.allowAnonymous,'anonymous actor');
  return {
    eventType: d?.eventType ?? 'audit.outbox.' + intent.kind, action: d?.action ?? intent.kind,
    resource: intent.resourceId ? { type: d?.resourceType ?? 'opaque_reference', id: intent.resourceId } : null,
    compliance: { jurisdictions: d?.jurisdictions ?? [], ...(d ? { purposeCode: d.purposeCode, policyVersion: d.version } : {}) },
    ...(d ? { classification: d.classification, severity: d.severity,
      subject: intent.subjectId ? { type: d.subjectType, id: intent.subjectId } : null,
      request: intent.requestId ? { requestId: intent.requestId } : {},
      consumerRequest: intent.consumerRequest ?? null,
      retention: definitionRetention(d) } : {})
  };
}

module.exports = { code, assertOccurrenceRetention, occurrenceRetention, resolveOutboxEventDefinition, createOutboxEventRegistry, assertRegistry, selectors, definitionFor, registeredFields, eventFacts, kinds, results };
