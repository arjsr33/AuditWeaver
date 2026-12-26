'use strict';

const FILTER_FIELDS = Object.freeze({
  eventType: 'event_type',
  classification: 'classification',
  actorId: 'actor_id',
  subjectId: 'subject_id',
  tenantId: 'tenant_id',
  service: 'service_name',
  streamId: 'stream_id'
});
const ALLOWED_FILTERS = new Set([...Object.keys(FILTER_FIELDS), 'from', 'to', 'limit', 'offset']);
const FIELD_LIMITS = { eventType: 200, classification: 50, service: 120, streamId: 100 };
// eslint-disable-next-line no-control-regex -- These characters must be rejected in indexed identifiers.
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

function assertSafeIdentifier(value, label = 'identifier') {
  if (typeof value !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,39}$/.test(value)) {
    throw new TypeError(`${label} must be a SQL identifier of 1–40 letters, digits or underscores`);
  }
  return value;
}

function identifierValue(value, field, optional = false) {
  if (optional && (value === undefined || value === null)) return null;
  if (typeof value !== 'string' || value.length === 0 || value.length > (FIELD_LIMITS[field] || 255) || value.trim() !== value || CONTROL_CHARACTERS.test(value)) {
    throw new TypeError(`${field} must be a nonempty bounded string without surrounding whitespace or control characters`);
  }
  return value;
}

function dateValue(value, field = 'date') {
  if (!(value instanceof Date) && (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value))) {
    throw new TypeError(`${field} must be a Date or ISO timestamp with an explicit timezone`);
  }
  if (typeof value === 'string') {
    const [year, month, day, hour, minute, second] = value.slice(0, 19).split(/[-T:]/).map(Number);
    const calendar = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
    if (calendar.getUTCFullYear() !== year || calendar.getUTCMonth() !== month - 1 || calendar.getUTCDate() !== day ||
      calendar.getUTCHours() !== hour || calendar.getUTCMinutes() !== minute || calendar.getUTCSeconds() !== second) {
      throw new TypeError(`${field} must be a valid calendar timestamp`);
    }
  }
  const date = new Date(value);
  if (!Number.isFinite(date.getTime()) || date.getUTCFullYear() < 1000 || date.getUTCFullYear() > 9999) {
    throw new TypeError(`${field} must be a valid timestamp in years 1000–9999`);
  }
  return date;
}

function validateFilters(filters = {}) {
  if (!filters || typeof filters !== 'object' || Array.isArray(filters) || ![Object.prototype, null].includes(Object.getPrototypeOf(filters))) {
    throw new TypeError('query filters must be a plain object');
  }
  const result = {};
  for (const key of Reflect.ownKeys(filters)) {
    if (!ALLOWED_FILTERS.has(key)) throw new TypeError('Unknown audit query filter');
    const descriptor = Object.getOwnPropertyDescriptor(filters, key);
    if (!Object.hasOwn(descriptor, 'value')) throw new TypeError('Query filters cannot contain accessors');
    const value = descriptor.value;
    if (value === undefined) continue;
    if (Object.hasOwn(FILTER_FIELDS, key)) result[key] = identifierValue(value, key);
    else if (key === 'from' || key === 'to') result[key] = dateValue(value, key).toISOString();
    else result[key] = value;
  }
  if (result.limit === undefined) result.limit = 100;
  if (result.offset === undefined) result.offset = 0;
  if (!Number.isSafeInteger(result.limit) || result.limit < 1 || result.limit > 1000) {
    throw new TypeError('query limit must be an integer from 1 to 1000');
  }
  if (!Number.isSafeInteger(result.offset) || result.offset < 0 || result.offset > 2147483647) {
    throw new TypeError('query offset must be an integer from 0 to 2147483647');
  }
  if (result.from && result.to && result.from > result.to) throw new TypeError('query from must not be after to');
  return result;
}

function eventColumns(event) {
  if (!event || typeof event !== 'object') throw new TypeError('append requires a normalized audit event');
  const sequence = event.integrity?.sequence;
  if (!Number.isSafeInteger(sequence) || sequence < 1) throw new TypeError('event integrity.sequence must be a positive safe integer');
  if (typeof event.retention?.legalHold !== 'boolean') throw new TypeError('event retention.legalHold must be boolean');
  return {
    event_id: identifierValue(event.eventId, 'eventId'),
    stream_id: identifierValue(event.integrity?.streamId, 'streamId'),
    sequence_number: sequence,
    event_type: identifierValue(event.eventType, 'eventType'),
    classification: identifierValue(event.classification, 'classification'),
    service_name: identifierValue(event.service, 'service'),
    actor_id: identifierValue(event.actor?.id, 'actorId', true),
    subject_id: identifierValue(event.subject?.id, 'subjectId', true),
    tenant_id: identifierValue(event.tenantId, 'tenantId', true),
    created_at: dateValue(event.createdAt, 'createdAt'),
    retention_until: dateValue(event.retention?.retainUntil, 'retainUntil'),
    legal_hold: event.retention.legalHold,
    event_json: JSON.stringify(event)
  };
}

function sqlDate(value) {
  return dateValue(value).toISOString().slice(0, -1).replace('T', ' ');
}

function readEnvelope(value) {
  if (Buffer.isBuffer(value)) value = value.toString('utf8');
  const event = typeof value === 'string' ? JSON.parse(value) : structuredClone(value);
  if (!event || typeof event !== 'object' || Array.isArray(event)) throw new Error('Invalid stored audit envelope');
  return event;
}

function compareEvents(left, right) {
  return left.createdAt < right.createdAt ? -1 : left.createdAt > right.createdAt ? 1 :
    left.eventId < right.eventId ? -1 : left.eventId > right.eventId ? 1 : 0;
}

// pg-pool removes its idle 'error' listener while a client is checked out. Attach a
// temporary listener during checkout and detach it after release so mid-transaction
// TCP terminations surface through rejected queries instead of crashing the process.
function guardPostgresClient(client, onError) {
  if (typeof client?.on !== 'function') return () => {};
  const handler = () => { if (onError) onError(); };
  client.on('error', handler);
  return () => {
    if (typeof client.removeListener === 'function') client.removeListener('error', handler);
    else if (typeof client.off === 'function') client.off('error', handler);
  };
}

module.exports = { FILTER_FIELDS, assertSafeIdentifier, dateValue, validateFilters, eventColumns, sqlDate, readEnvelope, compareEvents, guardPostgresClient };
