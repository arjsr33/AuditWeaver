'use strict';

const { createHash } = require('node:crypto');
const { deepFreeze, snapshotJson } = require('../validation');
const { canonicalStringify } = require('../integrity');
const { COMPLIANCE_PRESETS, COMPLIANCE_PROFILES, CONSUMER_REQUEST_TYPES } = require('../compliance');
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
  const { singleTenant = false } = optionsFor(options,['singleTenant'],'Event registry');
  requireFact(typeof singleTenant === 'boolean','singleTenant setting');
  const entries = snapshotJson(input, { maxBytes: 262144, maxNodes: 16000, maxDepth: 5, rejectUnsafeKeys: true, rejectUndefined: true });
  requireFact(Array.isArray(entries) && entries.length > 0 && entries.length <= 256, 'event definitions');
  const definitions = new Map();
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
    const retention = optionsFor(d.retention, ['days','months','policyVersion'], 'Event retention');
    const unit=Object.hasOwn(retention,'months') ? 'months' : 'days';
    requireFact(Object.keys(retention).length===2 && Number.isSafeInteger(retention[unit]) && retention[unit] >= 1 &&
      retention[unit] <= (unit==='months' ? 1200 : 36500) && code(retention.policyVersion), 'retention');
    const key = d.eventType + ':' + d.version;
    requireFact(!definitions.has(key), 'duplicate definition');
    const hash = createHash('sha256').update('auditweaver:definition:v1\0').update(canonicalStringify({singleTenant,entry})).digest('hex');
    definitions.set(key, deepFreeze({ ...entry, hash }));
  }
  const registry = Object.freeze({ size: entries.length, singleTenant });
  registries.set(registry,definitions);
  return registry;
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

function timestamp(value) {
  requireFact(typeof value === 'string','consumer timestamp');
  return dateValue(value).toISOString();
}

function registeredFields(input, registry, uuid) {
  const def = definitionFor(registry, input);
  requireFact(input.kind === def.kind && def.results.includes(input.result), 'operation result');
  const hasResource = Object.hasOwn(input,'resourceId');
  const allowMissingResource = def.resourceOptionalOnFailure === true && input.result !== 'success';
  requireFact(def.resourceType ? (hasResource || allowMissingResource) : !hasResource, 'resource reference');
  requireFact(Boolean(def.subjectType) === Object.hasOwn(input,'subjectId'), 'subject reference');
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
      retention: { duration: d.retention.months ? {months:d.retention.months} : {days:d.retention.days}, policyVersion:d.retention.policyVersion,
        note:'Application-defined transactional retention.' } } : {})
  };
}

module.exports = { createOutboxEventRegistry, assertRegistry, selectors, definitionFor, registeredFields, eventFacts, kinds, results };
