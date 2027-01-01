'use strict';
const { optionsFor } = require('./options');

const CONSUMER_REQUEST_TYPES = Object.freeze([
  'delete', 'correct', 'know', 'access', 'portability', 'restrict_processing',
  'object', 'withdraw_consent', 'grievance', 'access_admt', 'appeal_admt',
  'opt_out_sale_share', 'limit_sensitive_use', 'opt_out_admt'
]);

const COMPLIANCE_PROFILES = Object.freeze({
  gdpr: Object.freeze({
    name: 'EU GDPR', reviewedAt: '2026-10-29', status: 'in_force',
    effectiveDate: '2018-05-25',
    references: Object.freeze(['Articles 5, 6, 7, 17, 25, 30, 32 and 33']),
    sources: Object.freeze([
      'https://eur-lex.europa.eu/eli/reg/2016/679/oj',
      'https://www.edpb.europa.eu/system/files/2025-01/edpb_cef-report-2024_20250116_rightofaccess_en.pdf'
    ]),
    guidance: 'Determine purpose, lawful basis and justified retention per processing activity. No universal audit-log retention period.'
  }),
  ccpa: Object.freeze({
    name: 'California CCPA as amended by CPRA', reviewedAt: '2026-10-29', status: 'in_force_with_staged_requirements',
    effectiveDate: '2026-01-01',
    references: Object.freeze(['11 CCR sections 7101 and 7102']),
    sources: Object.freeze(['https://www.cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf']),
    guidance: 'Section 7101 requires at least 24 months for applicable consumer-request records. Applicability and newer staged requirements require review.'
  }),
  dpdpa: Object.freeze({
    name: 'India DPDP Act 2023 and Rules 2025', reviewedAt: '2026-10-29', status: 'phased_commencement',
    effectiveDate: null,
    commencement: 'Rule 4: one year after publication; core Rules 3, 5–16, 22 and 23: eighteen months after publication (scheduled May 2027).',
    references: Object.freeze(['G.S.R. 843(E)', 'G.S.R. 846(E), Rules 1, 6(1)(e), 8(3)', 'G.S.R. 892(E)']),
    sources: Object.freeze([
      'https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf',
      'https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf',
      'https://www.meity.gov.in/static/uploads/2025/12/3c7ebbae0e5456f493f486e6845df86b.pdf'
    ]),
    guidance: 'Core obligations are not yet commenced as of reviewedAt. Rules 6 and 8 include one-year retention for relevant logs/data; assess scope and commencement before configuring production policy.'
  })
});

const STARTER_RETENTION_POLICIES = Object.freeze({
  general: Object.freeze({ days: 90, note: 'Operational example; review purpose, applicability and retention before use.' }),
  security: Object.freeze({ days: 90, note: 'Operational example; not an India DPDP Rules retention policy.' }),
  admin_change: Object.freeze({ days: 365, note: 'Operational administrative-accountability example.' }),
  consumer_request: Object.freeze({ months: 24, note: 'Sample CCPA request-record policy (11 CCR 7101); review applicability and retention trigger.' }),
  consent: Object.freeze({ days: 365, note: 'Operational consent-evidence example; not a legal minimum or maximum.' }),
  data_access: Object.freeze({ days: 90, note: 'Operational access-accountability example; not an India DPDP Rules retention policy.' }),
  breach: Object.freeze({ days: 365, note: 'Operational incident-evidence example.' })
});

const PURPOSES = {
  general: 'operational_accountability', security: 'security_monitoring',
  admin_change: 'administrative_accountability', consumer_request: 'data_subject_request_handling',
  consent: 'consent_evidence', data_access: 'access_accountability', breach: 'breach_response'
};
const COMPLIANCE_PRESETS = Object.freeze(Object.fromEntries(Object.entries(PURPOSES).map(([key, purposeCode]) => [key, Object.freeze({
  purposeCode,
  basisHints: Object.freeze({ gdpr: 'review_required', ccpa: 'review_required', dpdpa: 'review_required' }),
  retentionKey: key
})])));

function object(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new TypeError(`${label} must be a plain object`);
  }
  for (const key of Object.keys(value)) {
    if (['__proto__', 'prototype', 'constructor'].includes(key) || !('value' in Object.getOwnPropertyDescriptor(value, key))) {
      throw new TypeError(`${label} contains an unsupported property`);
    }
  }
  return value;
}

function text(value, label, max = 500) {
  if (typeof value !== 'string' || !value.trim() || value.length > max) {
    throw new TypeError(`${label} must be a non-empty string of at most ${max} characters`);
  }
  return value;
}

function date(value, label) {
  if (!(value instanceof Date) && (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value))) {
    throw new TypeError(`${label} must be a Date or UTC ISO timestamp`);
  }
  const result = new Date(value);
  if (!Number.isFinite(result.getTime())) throw new TypeError(`${label} must be a valid date`);
  if (typeof value === 'string' && result.toISOString().slice(0, 19) !== value.slice(0, 19)) {
    throw new TypeError(`${label} must be a valid calendar date`);
  }
  return result;
}

function addDuration(start, policy) {
  object(policy, 'retention duration');
  const units = ['years', 'months', 'days', 'hours'];
  const present = units.filter((key) => policy[key] !== undefined);
  if (!present.length) throw new TypeError('retention duration requires years, months, days or hours');
  for (const key of present) {
    const amount = policy[key];
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0 ||
        (['years', 'months'].includes(key) && !Number.isSafeInteger(amount))) {
      throw new TypeError(`retention ${key} must be positive and finite; years and months must be integers`);
    }
  }
  const end = new Date(start.getTime());
  const months = (policy.years || 0) * 12 + (policy.months || 0);
  if (months) {
    const day = end.getUTCDate();
    end.setUTCDate(1);
    end.setUTCMonth(end.getUTCMonth() + months);
    const lastDay = new Date(end.getTime());
    lastDay.setUTCMonth(lastDay.getUTCMonth() + 1, 0);
    end.setUTCDate(Math.min(day, lastDay.getUTCDate()));
  }
  end.setTime(end.getTime() + ((policy.days || 0) * 24 + (policy.hours || 0)) * 3600000);
  if (!Number.isFinite(end.getTime()) || end <= start) throw new RangeError('retention duration is outside the supported date range');
  return end;
}

function normalizeClassification(classification) {
  if (classification === undefined || classification === null) return 'general';
  if (typeof classification !== 'string' || !Object.hasOwn(COMPLIANCE_PRESETS, classification)) {
    throw new TypeError('Unsupported audit classification');
  }
  return classification;
}

function validateEvidenceOptions({compliance,retention,consumerRequest}) {
  if (compliance!=null) {
    const options=optionsFor(compliance,['jurisdictions','purposeCode','basisHints','policyVersion'],'Compliance');
    if (options.basisHints!==undefined) optionsFor(options.basisHints,Object.keys(COMPLIANCE_PROFILES),'Basis hints');
    if (options.jurisdictions!==undefined && (!Array.isArray(options.jurisdictions) ||
      new Set(options.jurisdictions).size!==options.jurisdictions.length ||
      options.jurisdictions.some(key=>typeof key!=='string' || !Object.hasOwn(COMPLIANCE_PROFILES,key)))) {
      throw new TypeError('Unsupported or duplicate jurisdictions');
    }
  }
  if (retention!=null) {
    const options=optionsFor(retention,['key','duration','retainUntil','legalHold','note','policyVersion'],'Retention');
    if (options.duration!==undefined) {
      if (options.retainUntil!==undefined) throw new TypeError('Provide one retention duration or end time');
      optionsFor(options.duration,['years','months','days','hours'],'Retention duration');
      addDuration(new Date('2026-01-01T00:00:00Z'),options.duration);
    }
    if (options.legalHold!==undefined && typeof options.legalHold!=='boolean') throw new TypeError('Invalid retention legalHold');
  }
  if (consumerRequest!=null) optionsFor(consumerRequest,['type','phase','correlationId','channel','decision','denialReason','requestedAt','respondedAt'],'Consumer request');
}

function resolvePreset(classification, overrides = {}) {
  object(overrides, 'compliance');
  const key = normalizeClassification(classification);
  const preset = COMPLIANCE_PRESETS[key];
  const basisHints = { ...preset.basisHints };
  if (overrides.basisHints !== undefined) {
    object(overrides.basisHints, 'compliance.basisHints');
    for (const [jurisdiction, hint] of Object.entries(overrides.basisHints)) {
      text(jurisdiction, 'jurisdiction', 64);
      basisHints[jurisdiction] = text(hint, 'basis hint');
    }
  }
  return {
    classification: key,
    purposeCode: overrides.purposeCode === undefined ? preset.purposeCode : text(overrides.purposeCode, 'purposeCode', 150),
    basisHints,
    retentionKey: overrides.retentionKey === undefined ? preset.retentionKey : text(overrides.retentionKey, 'retentionKey', 64)
  };
}

function resolveRetention({ classification, now, retention = {}, retentionPolicies = STARTER_RETENTION_POLICIES }) {
  object(retention, 'retention');
  object(retentionPolicies, 'retentionPolicies');
  const start = date(now, 'now');
  const key = retention.key === undefined ? normalizeClassification(classification) : text(retention.key, 'retention.key', 64);
  const namedPolicy = Object.hasOwn(retentionPolicies, key) ? retentionPolicies[key] : undefined;
  if (namedPolicy !== undefined) object(namedPolicy, 'retention policy');
  if (retention.legalHold !== undefined && typeof retention.legalHold !== 'boolean') {
    throw new TypeError('retention.legalHold must be a boolean');
  }
  if (retention.retainUntil !== undefined && retention.duration !== undefined) {
    throw new TypeError('Specify retention.retainUntil or retention.duration, not both');
  }
  if (!namedPolicy && retention.retainUntil === undefined && retention.duration === undefined) {
    throw new TypeError('Unknown retention policy');
  }
  const retainUntil = retention.retainUntil === undefined
    ? addDuration(start, retention.duration === undefined ? namedPolicy : retention.duration)
    : date(retention.retainUntil, 'retention.retainUntil');
  if (retainUntil <= start) throw new RangeError('retention.retainUntil must be after the event time');
  const result = {
    key,
    legalHold: retention.legalHold === true,
    note: text(retention.note === undefined ? (namedPolicy?.note || 'Application-defined retention policy; review required.') : retention.note, 'retention.note', 1000),
    retainUntil: retainUntil.toISOString()
  };
  const policyVersion = retention.policyVersion === undefined ? namedPolicy?.policyVersion : retention.policyVersion;
  if (policyVersion !== undefined) result.policyVersion = text(policyVersion, 'retention.policyVersion', 100);
  return result;
}

function normalizeConsumerRequest(request) {
  if (request === undefined || request === null) return null;
  object(request, 'consumerRequest');
  if (!CONSUMER_REQUEST_TYPES.includes(request.type)) throw new TypeError('Unsupported consumerRequest.type');
  const phase = request.phase === undefined ? 'received' : request.phase;
  if (!['received', 'responded'].includes(phase)) throw new TypeError('Unsupported consumerRequest.phase');
  if (request.decision !== undefined && request.decision !== null && !['fulfilled', 'partial', 'denied'].includes(request.decision)) {
    throw new TypeError('Unsupported consumerRequest.decision');
  }
  const normalized = { type: request.type, phase };
  for (const key of ['correlationId', 'channel', 'denialReason']) {
    normalized[key] = request[key] === undefined || request[key] === null ? null : text(request[key], `consumerRequest.${key}`);
  }
  normalized.decision = request.decision || null;
  for (const key of ['requestedAt', 'respondedAt']) {
    normalized[key] = request[key] === undefined || request[key] === null ? null : date(request[key], `consumerRequest.${key}`).toISOString();
  }
  if (normalized.requestedAt && normalized.respondedAt && normalized.respondedAt < normalized.requestedAt) {
    throw new RangeError('consumerRequest.respondedAt must not precede requestedAt');
  }
  return normalized;
}

function createMetricsBucket() {
  return { received: 0, compliedInWholeOrPart: 0, denied: 0, meanResponseDays: null, medianResponseDays: null };
}

function summarizeConsumerRequestMetrics(events = []) {
  if (!Array.isArray(events)) throw new TypeError('events must be an array');
  const requests = new Map();
  addConsumerRequestPage(requests, events);
  return finishConsumerRequestMetrics(requests);
}

// Keep only the earliest receipt and latest decision per scoped identity.
// Never keep a database page, event payload or response body in the map.
function addConsumerRequestPage(requests, events, maxRequests = Infinity) {
  // Aggregate a supplied snapshot. Sorting/selection is independent of input order.
  for (const event of events) {
    if (event?.classification !== 'consumer_request' || !event.consumerRequest) continue;
    const request = normalizeConsumerRequest(event.consumerRequest);
    const id = request.correlationId || event.eventId;
    if (typeof id !== 'string' || !id) throw new TypeError('Metrics require a correlationId or eventId');
    const key = JSON.stringify([event.tenantId ?? null, event.service ?? null, request.type, id]);
    const current = requests.get(key) || { type: request.type, receivedAt: null, response: null };
    const createdAt = date(event.createdAt, 'event.createdAt').toISOString();
    if (request.phase === 'received') {
      const receivedAt = request.requestedAt || createdAt;
      if (!current.receivedAt || receivedAt < current.receivedAt) current.receivedAt = receivedAt;
    } else {
      const respondedAt = request.respondedAt || createdAt;
      // Stable tie-break includes the decision, so duplicate IDs cannot make ordering significant.
      const rank = JSON.stringify([respondedAt, createdAt, event.eventId || '', request.decision || '']);
      if (!current.response || rank > current.response.rank) current.response = { respondedAt, decision: request.decision, rank };
    }
    if (requests.size >= maxRequests && !requests.has(key)) {
      throw new RangeError('Metrics exceed maxRequests; use a narrower reporting window');
    }
    requests.set(key, current);
  }
}

function finishConsumerRequestMetrics(requests) {
  const metrics = Object.fromEntries(CONSUMER_REQUEST_TYPES.map((type) => [type, createMetricsBucket()]));
  const durations = new Map(CONSUMER_REQUEST_TYPES.map((type) => [type, []]));
  for (const request of requests.values()) {
    const bucket = metrics[request.type];
    if (request.receivedAt) bucket.received += 1;
    if (['fulfilled', 'partial'].includes(request.response?.decision)) bucket.compliedInWholeOrPart += 1;
    if (request.response?.decision === 'denied') bucket.denied += 1;
    if (request.receivedAt && request.response) {
      const days = (Date.parse(request.response.respondedAt) - Date.parse(request.receivedAt)) / 86400000;
      if (Number.isFinite(days) && days >= 0) durations.get(request.type).push(days);
    }
  }
  for (const [type, values] of durations) {
    if (!values.length) continue;
    values.sort((a, b) => a - b);
    const middle = Math.floor(values.length / 2);
    metrics[type].meanResponseDays = Number((values.reduce((sum, value) => sum + value, 0) / values.length).toFixed(2));
    metrics[type].medianResponseDays = Number((values.length % 2 ? values[middle] : (values[middle - 1] + values[middle]) / 2).toFixed(2));
  }
  return metrics;
}

function validateRetentionPolicies(retentionPolicies) {
  object(retentionPolicies, 'retentionPolicies');
  const allowed = new Set(['years', 'months', 'days', 'hours', 'note', 'policyVersion']);
  const reference = new Date('2026-01-01T00:00:00.000Z');
  for (const [key, policy] of Object.entries(retentionPolicies)) {
    text(key, 'retention policy key', 64);
    object(policy, 'retention policy');
    if (Object.keys(policy).some((field) => !allowed.has(field))) throw new TypeError('Unknown retention policy field');
    const end = addDuration(reference, policy);
    if (end.getUTCFullYear() > 9999) throw new RangeError('Retention must end within year 9999');
    if (policy.note !== undefined) text(policy.note, 'retention.note', 1000);
    if (policy.policyVersion !== undefined) text(policy.policyVersion, 'retention.policyVersion', 100);
  }
}

module.exports = {
  COMPLIANCE_PRESETS, COMPLIANCE_PROFILES, CONSUMER_REQUEST_TYPES, STARTER_RETENTION_POLICIES,
  validateEvidenceOptions, normalizeClassification, normalizeConsumerRequest, resolvePreset, resolveRetention,
  summarizeConsumerRequestMetrics, addConsumerRequestPage, finishConsumerRequestMetrics, validateRetentionPolicies
};
