'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  COMPLIANCE_PROFILES, normalizeClassification, normalizeConsumerRequest,
  resolvePreset, resolveRetention, summarizeConsumerRequestMetrics
} = require('../src/compliance');

const now = new Date('2026-01-31T12:34:56.123Z');
const retention = (overrides, at = now) => resolveRetention({ classification: 'general', now: at, retention: overrides });

function request(phase, extra = {}) {
  return {
    eventId: `${phase}-1`, service: 'api', tenantId: 'tenant-a', classification: 'consumer_request',
    createdAt: phase === 'received' ? '2026-03-01T00:00:00.000Z' : '2026-03-03T00:00:00.000Z',
    ...extra,
    consumerRequest: { type: 'delete', correlationId: 'request-1', phase, ...(phase === 'responded' ? { decision: 'fulfilled' } : {}), ...extra.consumerRequest }
  };
}

test('classifications reject typos and prototype properties', () => {
  assert.equal(normalizeClassification(), 'general');
  assert.equal(normalizeClassification('security'), 'security');
  for (const value of ['securty', '', '__proto__', 'constructor', 2]) {
    assert.throws(() => normalizeClassification(value), TypeError);
  }
});

test('presets describe review requirements and reject malformed overrides', () => {
  assert.equal(resolvePreset('consent').basisHints.gdpr, 'review_required');
  assert.equal(resolvePreset('security', { purposeCode: 'custom' }).purposeCode, 'custom');
  assert.throws(() => resolvePreset('security', { basisHints: 'consent' }), TypeError);
  assert.throws(() => resolvePreset('security', JSON.parse('{"__proto__":{}}')), TypeError);
});

test('profiles are dated guidance and preserve staged DPDPA status', () => {
  assert.equal(COMPLIANCE_PROFILES.dpdpa.status, 'phased_commencement');
  assert.equal(COMPLIANCE_PROFILES.dpdpa.reviewedAt, '2026-10-29');
  assert.equal(COMPLIANCE_PROFILES.dpdpa.effectiveDate, null);
  assert.equal(Object.isFrozen(COMPLIANCE_PROFILES.gdpr.sources), true);
});

test('calendar-month and year retention clamp to the end of the target month', () => {
  assert.equal(retention({ duration: { months: 1 } }).retainUntil, '2026-02-28T12:34:56.123Z');
  assert.equal(retention({ duration: { months: 1 } }, new Date('2024-01-31T00:00:00.000Z')).retainUntil, '2024-02-29T00:00:00.000Z');
  assert.equal(retention({ duration: { years: 1 } }, new Date('2024-02-29T00:00:00.000Z')).retainUntil, '2025-02-28T00:00:00.000Z');
});

test('retention preserves subsecond precision and explicit holds/policy versions', () => {
  const result = retention({ duration: { hours: 1.5 }, legalHold: true, policyVersion: '2026.1' });
  assert.equal(result.retainUntil, '2026-01-31T14:04:56.123Z');
  assert.equal(result.legalHold, true);
  assert.equal(result.policyVersion, '2026.1');
  assert.equal(retention({}).legalHold, false);
});

test('retention rejects nonpositive, nonfinite, fractional calendar and overflowing durations', () => {
  for (const duration of [{}, { days: 0 }, { days: -1 }, { days: NaN }, { days: Infinity }, { hours: '4' }, { months: 0.5 }, { years: 1e20 }, { days: 1e20 }]) {
    assert.throws(() => retention({ duration }));
  }
  assert.throws(() => retention({ legalHold: 'false' }), TypeError);
  assert.throws(() => retention({ duration: { days: 1 }, retainUntil: '2026-03-01T00:00:00.000Z' }), TypeError);
});

test('retention rejects invalid dates, dates at or before the event, and unknown policy names', () => {
  for (const retainUntil of ['2026-02-30T00:00:00.000Z', '2026-02-01', 'bad', now.toISOString(), '2020-01-01T00:00:00.000Z']) {
    assert.throws(() => retention({ retainUntil }));
  }
  assert.throws(() => retention({ key: 'missing' }), TypeError);
  assert.equal(retention({ key: 'custom', duration: { days: 1 } }).key, 'custom');
});

test('named policies carry an optional policy version', () => {
  const result = resolveRetention({ classification: 'general', now, retentionPolicies: { general: { days: 1, policyVersion: 'v2' } } });
  assert.equal(result.policyVersion, 'v2');
});

test('consumer requests validate types, phases, decisions, and chronology', () => {
  assert.equal(normalizeConsumerRequest(null), null);
  assert.equal(normalizeConsumerRequest({ type: 'portability' }).phase, 'received');
  for (const value of [{}, { type: 'typo' }, { type: 'delete', phase: 'done' }, { type: 'delete', decision: 'maybe' }, { type: 'delete', requestedAt: 'yesterday' }, { type: 'delete', correlationId: 4 }]) {
    assert.throws(() => normalizeConsumerRequest(value), TypeError);
  }
  assert.throws(() => normalizeConsumerRequest({ type: 'delete', requestedAt: '2026-03-03T00:00:00Z', respondedAt: '2026-03-01T00:00:00Z' }), RangeError);
});

test('consumer-request normalization never invokes accessors', () => {
  let invoked = false;
  const input = { get type() { invoked = true; return 'delete'; } };
  assert.throws(() => normalizeConsumerRequest(input), TypeError);
  assert.equal(invoked, false);
});

test('metrics deduplicate intake/response, preserve two-day baseline and ignore order', () => {
  const events = [request('received'), request('responded'), request('received'), request('responded')];
  const result = summarizeConsumerRequestMetrics(events);
  assert.deepEqual(result, summarizeConsumerRequestMetrics([...events].reverse()));
  assert.deepEqual(result.delete, { received: 1, compliedInWholeOrPart: 1, denied: 0, meanResponseDays: 2, medianResponseDays: 2 });
});

test('metrics isolate tenant/service scopes for identical correlation IDs', () => {
  const result = summarizeConsumerRequestMetrics([
    request('received'), request('responded'),
    request('received', { tenantId: 'tenant-b' }), request('responded', { tenantId: 'tenant-b' }),
    request('received', { service: 'other-service' })
  ]);
  assert.equal(result.delete.received, 3);
  assert.equal(result.delete.compliedInWholeOrPart, 2);
});

test('response-only events do not count as received or fabricate a denial', () => {
  const result = summarizeConsumerRequestMetrics([request('responded', { consumerRequest: { decision: null } })]);
  assert.equal(result.delete.received, 0);
  assert.equal(result.delete.denied, 0);
  assert.equal(result.delete.meanResponseDays, null);
});

test('metrics exclude negative response durations and choose latest response consistently', () => {
  const first = request('responded', { eventId: 'old-response', createdAt: '2026-02-01T00:00:00.000Z', consumerRequest: { decision: 'denied' } });
  assert.equal(summarizeConsumerRequestMetrics([request('received'), first]).delete.meanResponseDays, null);
  const events = [request('received'), request('responded'), first];
  assert.deepEqual(summarizeConsumerRequestMetrics(events), summarizeConsumerRequestMetrics([...events].reverse()));
  assert.equal(summarizeConsumerRequestMetrics(events).delete.denied, 0);
});
