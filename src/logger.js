'use strict';
const { validateEvidenceOptions } = require('./compliance');
const { optionsFor } = require('./options');
const crypto = require('node:crypto');
const { privacyKey, purposeKey: derivePurposeKey } = require('./pseudonym');
const {compileRetention,selectRetention,retentionUsage} = require('./policy/retention');
const { reportSuppression, ensureOutsideSuppressionSink } = require('./suppression');
const { applyPolicy, assertPolicyRegistry, PolicySuppressionError } = require('./policy');
const { createAuditTimings, timingsFor, clock, record } = require('./timings');
const { trackCapacity } = require('./capacity');
const { collectConsumerRequestMetrics } = require('./request-metrics');
const { normalizeOperation } = require('./operation');
const {
  normalizeClassification, normalizeConsumerRequest, resolvePreset, resolveRetention,
  COMPLIANCE_PROFILES, STARTER_RETENTION_POLICIES, validateRetentionPolicies
} = require('./compliance');
const { assertNoSecretValues, normalizeOptions, protectRequestContext, redactObject } = require('./redaction');
const { assertRecord, text, snapshotJson, deepFreeze, keyBuffer } = require('./validation');
const { guardSelectedChanges } = require('./changes');
const { calculateHash, createCheckpoint } = require('./integrity');

function snapshotInput(input, maxBytes) {
  assertRecord(input, 'Audit event');
  const field = Object.getOwnPropertyDescriptor(input, 'operation');
  if (field && (!field.enumerable || !Object.hasOwn(field, 'value'))) throw new TypeError('Invalid operation property');
  const operation = field ? normalizeOperation(field.value) : undefined;
  const safe = snapshotJson(input, { maxBytes });
  if (operation) safe.operation = operation;
  return safe;
}

const compiledToken = Symbol('compiled logger configuration');
const sharedOptions = [
  'policyRegistry', 'suppressionSink', 'integrityKey', 'pseudonymizationKey', 'serviceName', 'environment',
  'tenantId', 'keyId', 'privacyKeyId', 'pseudonymScope', 'jurisdictions', 'redaction', 'retentionPolicies',
  'retentionSchedule', 'retentionLimits', 'now', 'captureRawRequestIdentifiers', 'maxEventBytes', 'maxPending', 'timings'
];

function validateTransport(transport) {
  if (!transport || typeof transport.append !== 'function') throw new TypeError('AuditLogger requires a transport with append(event)');
  return transport;
}

// Factory templates never contain a client, a stream cursor, a pending queue or a fault.
// Secrets are copied once into private state and never exposed on the public fields.
function configure(input, factory) {
  const options = optionsFor(input, factory ? sharedOptions : ['transport', ...sharedOptions], 'AuditLogger');
  if (Object.values(options).includes(null)) throw new TypeError('Omit unused AuditLogger options instead of supplying null');
  const transport = factory ? undefined : validateTransport(options.transport);
  const { policyRegistry, suppressionSink } = options;
  if (policyRegistry !== undefined) assertPolicyRegistry(policyRegistry);
  if (suppressionSink !== undefined && (!policyRegistry || typeof suppressionSink !== 'function')) {
    throw new TypeError('Suppression evidence requires a callback and a policy registry');
  }
  const key = keyBuffer(options.integrityKey);
  const privacy = privacyKey(key, options.pseudonymizationKey);
  const timings = timingsFor(options.timings);
  const fields = {};
  fields.pseudonymScope = options.pseudonymScope ?? 'logger';
  if (!['tenant','logger'].includes(fields.pseudonymScope)) throw new TypeError('Invalid pseudonym scope');
  if (fields.pseudonymScope === 'tenant') fields.privacyKeyId = text(options.privacyKeyId, 'privacyKeyId', 100);
  else if (options.privacyKeyId !== undefined) throw new TypeError('A privacy key ID requires tenant pseudonyms');
  fields.serviceName = text(options.serviceName ?? 'unknown-service', 'serviceName', 120);
  fields.environment = text(options.environment ?? process.env.NODE_ENV ?? 'development', 'environment', 50);
  fields.tenantId = text(options.tenantId, 'tenantId', 200, true);
  fields.keyId = text(options.keyId ?? 'default', 'keyId', 100);
  fields.jurisdictions = validateJurisdictions(options.jurisdictions ?? []);
  if (options.captureRawRequestIdentifiers !== undefined && typeof options.captureRawRequestIdentifiers !== 'boolean') {
    throw new TypeError('captureRawRequestIdentifiers must be boolean');
  }
  optionsFor(options.redaction ?? {},['maxDepth','maxArrayLength','maxObjectKeys','maxStringLength','redactKeys','hashKeys',
    'scrubSecretValues','hashPrefix','requestHeaderAllowlist','requestQueryAllowlist'],'Redaction');
  fields.redaction = deepFreeze(snapshotJson(options.redaction ?? {}));
  normalizeOptions(fields.redaction);
  const customRetention = snapshotJson(options.retentionPolicies ?? {},{rejectUnsafeKeys:true,rejectUndefined:true});
  validateRetentionPolicies(customRetention);
  fields.retentionPolicies = deepFreeze(snapshotJson({ ...STARTER_RETENTION_POLICIES, ...customRetention }));
  fields.retentionSchedule = compileRetention(options.retentionSchedule, fields.retentionPolicies, options.retentionLimits);
  fields.now = options.now ?? (() => new Date());
  if (typeof fields.now !== 'function') throw new TypeError('now must be a function');
  fields.captureRawRequestIdentifiers = options.captureRawRequestIdentifiers === true;
  fields.maxEventBytes = options.maxEventBytes ?? 262144;
  fields.maxPending = options.maxPending ?? 1000;
  for (const name of ['maxEventBytes', 'maxPending']) {
    if (!Number.isSafeInteger(fields[name]) || fields[name] < 1) throw new TypeError(`${name} must be a positive safe integer`);
  }
  if (fields.maxEventBytes > 16 * 1024 * 1024) throw new RangeError('maxEventBytes must not exceed 16777216');
  return { transport, key, privacy, policyRegistry, suppressionSink, timings, fields };
}

function createAuditLoggerFactory(options) {
  if (arguments.length !== 1) throw new TypeError('Provide one logger factory configuration');
  const compiled = configure(options, true);
  Object.freeze(compiled.fields);
  Object.freeze(compiled);
  const factory = Object.freeze({
    create(transport) {
      if (arguments.length !== 1) throw new TypeError('Provide one audit transport');
      return new AuditLogger(compiled, compiledToken, transport);
    }
  });
  return trackCapacity(factory, 'loggerFactory', () => retentionUsage(compiled.fields.retentionSchedule));
}

// Internal witness writes use the same normalization, queue and signing path.
// Validate the policy output before it can advance the stream or reach storage.
let appendWitness;
class AuditLogger {
  static {
    appendWitness = (logger,input) => logger.#write(input,true);
  }
  #key;
  #policyRegistry;
  #suppressionSink;
  #privacyKey;
  #tail = Promise.resolve();
  #pending = 0;
  #closed = false;
  #fault = null;
  #sequence = 0;
  #lastHash = null;
  #checkpoint = null;

  #timings;
  constructor(options = {}, token, transport) {
    const compiled = token === compiledToken ? options : configure(options, false);
    this.transport = token === compiledToken ? validateTransport(transport) : compiled.transport;
    this.#key = compiled.key;
    this.#privacyKey = compiled.privacy;
    this.#policyRegistry = compiled.policyRegistry;
    this.#suppressionSink = compiled.suppressionSink;
    this.#timings = compiled.timings;
    Object.assign(this, compiled.fields);
    this.streamId = crypto.randomUUID();
    trackCapacity(this, 'logger', () => ({
      pending: [this.#pending, this.maxPending], ...retentionUsage(this.retentionSchedule)
    }));
    Object.freeze(this);
  }

  log(input = {}) { return this.#write(input,false); }

  async #write(input, witness) {
    ensureOutsideSuppressionSink();
    if (this.#closed) throw new Error('AuditLogger is closed');
    if (this.#fault) throw new Error('Audit stream stopped after a persistence failure; reconcile storage and create a new logger', { cause: this.#fault });
    if (this.#pending >= this.maxPending) throw new Error('AuditLogger backpressure: maxPending exceeded');
    const stats = this.#timings;
    const started = stats && clock();
    let event;
    try {
      const safe = snapshotInput(input, this.maxEventBytes);
      assertRecord(safe, 'Audit event');
      event = this.#normalize(safe);
      if (witness && (event.actor?.id !== safe.actor.id || event.tenantId !== safe.tenantId ||
          event.eventType !== safe.eventType || event.outcome?.result !== safe.outcome.result)) {
        throw new Error('Audit policy must preserve witness identity and outcome');
      }
    } catch (error) {
      if (stats) record(stats, 'prepare', started, true);
      if (error instanceof PolicySuppressionError && this.#suppressionSink) {
        this.#pending++;
        const observed = this.#tail.then(()=>reportSuppression(this.#suppressionSink,error.decision));
        this.#tail = observed.then(()=>undefined,()=>undefined).finally(()=>{this.#pending--;});
        await observed;
      }
      throw error;
    }
    if (stats) record(stats, 'prepare', started);
    this.#pending++;
    const queued = stats && clock();
    const write = this.#tail.then(async () => {
      if (stats) record(stats, 'queueWait', queued, !!this.#fault);
      if (this.#fault) throw new Error('Audit stream stopped after a persistence failure', { cause: this.#fault });
      const signing = stats && clock();
      const finalEvent = {
        ...event,
        integrity: { algorithm: 'hmac-sha256', keyId: this.keyId, streamId: this.streamId,
          sequence: this.#sequence + 1, prevHash: this.#lastHash }
      };
      try {
        finalEvent.integrity.hash = calculateHash(finalEvent, this.#key);
        if (Buffer.byteLength(JSON.stringify(finalEvent)) > this.maxEventBytes) throw new RangeError('Signed event exceeds maxEventBytes');
        deepFreeze(finalEvent);
      } catch (error) {
        if (stats) record(stats, 'sign', signing, true);
        throw error;
      }
      if (stats) record(stats, 'sign', signing);
      const appending = stats && clock();
      try {
        await this.transport.append(finalEvent);
      } catch (error) {
        if (stats) record(stats, 'append', appending, true);
        // A rejected write may have committed. Do not retry or reuse sequence numbers.
        this.#fault = error instanceof Error ? error : new Error('Audit transport rejected the write');
        throw error;
      }
      if (stats) record(stats, 'append', appending);
      this.#sequence++;
      this.#lastHash = finalEvent.integrity.hash;
      this.#checkpoint = createCheckpoint(finalEvent);
      return finalEvent;
    });
    this.#tail = write.then(() => undefined, () => undefined).finally(() => { this.#pending--; });
    return write;
  }

  #normalize(input) {
    const allowed = new Set(['eventType', 'action', 'classification', 'severity', 'actor', 'subject', 'resource', 'request', 'outcome', 'data', 'metadata', 'consumerRequest', 'compliance', 'retention', 'tenantId', 'correlationId', 'operation']);
    for (const field of Object.keys(input)) if (!allowed.has(field)) throw new TypeError('Unknown audit event field');
    if (!this.#policyRegistry && input.data && Object.hasOwn(input.data, 'selectedChanges')) {
      throw new TypeError('Selected change values require a configured capture policy');
    }
    if (input.data && Object.hasOwn(input.data, 'selectedChanges')) guardSelectedChanges(input.data,this.redaction);
    const now = this.now();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime()) || now.getUTCFullYear() < 1000 || now.getUTCFullYear() > 9999) throw new TypeError('now() must return a valid Date in years 1000–9999');
    const classification = normalizeClassification(input.classification);
    const eventType = text(input.eventType, 'eventType', 150);
    const severity = input.severity ?? 'low';
    if (!['low', 'medium', 'high', 'critical'].includes(severity)) throw new TypeError('Invalid severity');
    for (const name of ['actor', 'subject', 'resource', 'request', 'outcome', 'metadata', 'compliance', 'retention']) {
      if (input[name] != null) assertRecord(input[name], name);
    }
    for (const name of ['actor', 'subject', 'resource']) {
      if (this.redaction.scrubSecretValues) {
        assertNoSecretValues([input[name]?.id, input[name]?.type, input[name]?.role]);
      }
      if (input[name]?.id != null) text(input[name].id, `${name}.id`, 200);
    }
    validateEvidenceOptions(input);
    const compliance = input.compliance ?? {};
    const preset = resolvePreset(classification, compliance);
    const jurisdictions = validateJurisdictions(compliance.jurisdictions ?? this.jurisdictions);
    const basisHints = Object.fromEntries(jurisdictions.map((name) => [name, preset.basisHints[name] ?? 'review_required']));
    // Persistence acknowledgement cannot establish the business operation's result.
    if (input.operation && input.outcome?.result !== undefined && input.outcome.result !== input.operation.result) {
      throw new TypeError('Outcome conflicts with operation result');
    }
    const outcome = { ...(input.outcome ?? {}), result: input.outcome?.result ?? input.operation?.result ?? 'unknown' };
    for (const name of Object.keys(outcome)) if (!['result', 'httpStatus', 'durationMs', 'reasonCode'].includes(name)) throw new TypeError('Unknown outcome field');
    if (!['success', 'failure', 'denied', 'error', 'unknown'].includes(outcome.result)) throw new TypeError('Invalid outcome.result');
    if (outcome.httpStatus !== undefined && (!Number.isInteger(outcome.httpStatus) || outcome.httpStatus < 100 || outcome.httpStatus > 599)) throw new TypeError('Invalid outcome.httpStatus');
    if (outcome.durationMs !== undefined && (typeof outcome.durationMs !== 'number' || outcome.durationMs < 0)) throw new TypeError('Invalid outcome.durationMs');
    if (outcome.reasonCode != null) text(outcome.reasonCode, 'outcome.reasonCode', 150);
    const tenantId = input.tenantId ?? this.tenantId;
    const tenantScoped = this.pseudonymScope === 'tenant';
    if (tenantScoped) text(tenantId,'trusted tenant for pseudonymization',200);
    const purposeKey = purpose => derivePurposeKey(this.#privacyKey, purpose, tenantScoped ? this.privacyKeyId : undefined, tenantId);
    const protect = (value,purpose) => redactObject(value, this.redaction, purposeKey(purpose));
    const consumerRequest = normalizeConsumerRequest(input.consumerRequest);
    if (classification === 'consumer_request' && !consumerRequest) throw new TypeError('consumer_request events require consumerRequest');
    const event = {
      schemaVersion: 2, eventId: crypto.randomUUID(), eventType,
      ...(input.operation ? { operation: input.operation } : {}),
      ...(input.correlationId === undefined ? {} : { correlationId: text(input.correlationId, 'correlationId', 200) }),
      action: text(input.action ?? eventType.replace(/\./gu, '_'), 'action', 150), classification, severity,
      service: this.serviceName, environment: this.environment,
      ...(input.tenantId != null || this.tenantId ? { tenantId: text(input.tenantId ?? this.tenantId, 'tenantId', 200) } : {}),
      actor: protect(input.actor ?? null,'actor'), subject: protect(input.subject ?? null,'subject'), resource: protect(input.resource ?? null,'resource'),
      request: protectRequestContext(input.request ?? {}, purposeKey('request'), { ...this.redaction, captureRawRequestIdentifiers: this.captureRawRequestIdentifiers }),
      outcome: { ...outcome, ...(outcome.reasonCode ? { reasonCode: protect({ reasonCode: outcome.reasonCode },'outcome').reasonCode } : {}) },
      data: protect(input.data ?? null,'data'), metadata: protect(input.metadata ?? null,'metadata'),
      ...(tenantScoped ? {privacy:{pseudonymScope:'tenant',derivation:'hmac-sha256-v1',keyId:this.privacyKeyId}} : {}),
      consumerRequest: consumerRequest ? {
        ...redactObject(consumerRequest, { ...this.redaction, maxObjectKeys: 20 }, purposeKey('consumer_request')),
        type: consumerRequest.type, phase: consumerRequest.phase, decision: consumerRequest.decision,
        requestedAt: consumerRequest.requestedAt, respondedAt: consumerRequest.respondedAt
      } : null,
      compliance: { jurisdictions, purposeCode: text(preset.purposeCode, 'purposeCode', 120), basisHints,
        ...(compliance.policyVersion ? { policyVersion: text(compliance.policyVersion, 'policyVersion', 100) } : {}) },
      retention: resolveRetention({ classification, now, retention: selectRetention(this.retentionSchedule,input), retentionPolicies: this.retentionPolicies }),
      createdAt: now.toISOString()
    };
    if (new Date(event.retention.retainUntil).getUTCFullYear() > 9999) throw new RangeError('Retention must end within year 9999');
    const prepared = this.#policyRegistry === undefined ? event :
      applyPolicy(this.#policyRegistry, event, purposeKey('policy'), {
        actorType: input.actor?.type, actorRole: input.actor?.role, resourceType: input.resource?.type
      }, { maxBytes: this.maxEventBytes });
    const safe = snapshotJson(prepared, { maxBytes: this.maxEventBytes });
    if (this.redaction.scrubSecretValues) {
      assertNoSecretValues(safe);
      assertNoSecretValues(this.keyId);
    }
    return safe;
  }

  async #classified(event, classification, defaults = {}) {
    const safe = snapshotInput(event, this.maxEventBytes);
    assertRecord(safe, 'Audit event');
    return this.log({ ...defaults, ...(safe.operation ? { outcome: { result: safe.operation.result } } : {}), ...safe, classification });
  }
  logSecurityEvent(event = {}) { return this.#classified(event, 'security', { severity: 'medium', outcome: { result: 'failure' } }); }
  logAdminAction(event = {}) { return this.#classified(event, 'admin_change', { severity: 'medium' }); }
  logDataAccess(event = {}) { return this.#classified(event, 'data_access'); }
  logConsentEvent(event = {}) { return this.#classified(event, 'consent'); }
  logDataSubjectRequest(event = {}) { return this.#classified(event, 'consumer_request'); }
  logBreachEvent(event = {}) { return this.#classified(event, 'breach', { severity: 'high' }); }
  async query(filters = {}) {
    if (typeof this.transport.query !== 'function') throw new Error('The configured transport does not support querying');
    return this.transport.query(filters);
  }
  async purgeExpired(referenceDate = new Date()) {
    if (typeof this.transport.purgeExpired !== 'function') throw new Error('The configured transport does not support purgeExpired');
    await this.flush();
    return this.transport.purgeExpired(referenceDate);
  }
  async getConsumerRequestMetrics(filters = {}, limits = {}) {
    return collectConsumerRequestMetrics(this, filters, limits);
  }
  getCheckpoint() { return this.#checkpoint ? { ...this.#checkpoint } : null; }
  async flush() {
    ensureOutsideSuppressionSink();
    await this.#tail;
    if (this.#fault) throw new Error('Audit stream has a persistence failure', { cause: this.#fault });
    if (typeof this.transport.flush === 'function') await this.transport.flush();
  }
  async close() { ensureOutsideSuppressionSink(); this.#closed = true; await this.flush(); }
}

function validateJurisdictions(value) {
  if (!Array.isArray(value) || value.some((name) => typeof name !== 'string' || !Object.hasOwn(COMPLIANCE_PROFILES,name)) || new Set(value).size !== value.length) {
    throw new TypeError('jurisdictions must be a unique array of gdpr, ccpa, dpdpa');
  }
  return Object.freeze([...value]);
}

function createAuditLogger(options) { return new AuditLogger(options); }
module.exports = { AuditLogger, createAuditLogger, createAuditLoggerFactory, createAuditTimings, appendWitness };
