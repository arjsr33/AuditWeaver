'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { PostgresAuditTransport, buildPostgresSchema } = require('../src/transports/postgres');
const { createAuditLogger } = require('../src/logger');
const { verifyEvent } = require('../src/integrity');

async function signedEvent() {
  const key = randomBytes(32);
  let event;
  const logger = createAuditLogger({ integrityKey: key, transport: { append: async (value) => { event = value; } },
    now: () => new Date('2026-12-09T12:00:00.123Z'), serviceName: 'accounts' });
  await logger.log({ eventType: 'account.changed', tenantId: 'tenant-one', actor: { id: 'actor-one' },
    subject: { id: 'subject-one' }, metadata: { unicode: 'नमस्ते 🌐', zero: 0, no: false },
    retention: { retainUntil: '2026-12-10T12:00:00.123Z' } });
  await logger.close();
  return { event, key };
}

test('PostgreSQL binds every value and preserves a complete signed envelope with milliseconds', async () => {
  const calls = [];
  let saved;
  const transport = new PostgresAuditTransport({ schemaName: 'audit', tableName: 'records', client: { async query(statement, values) {
    calls.push({ statement, values });
    if (statement.startsWith('INSERT')) { saved = values.at(-1); return { rowCount: 1, rows: [] }; }
    if (statement.startsWith('DELETE')) return { rowCount: 2, rows: [] };
    return { rows: [{ event_json: saved }] };
  } } });
  const { event, key } = await signedEvent();
  await transport.append(event);
  assert.match(calls[0].statement, /^INSERT INTO "audit"\."records"/);
  assert.match(calls[0].statement, /VALUES \(\$1, \$2, .*\$13\)$/);
  assert.deepEqual(JSON.parse(saved), event);
  assert.equal(calls[0].values[9], event.createdAt);
  assert.equal(calls[0].values[11], false);
  const injection = "tenant-one' OR 1=1 --";
  const records = await transport.query({ tenantId: injection, from: event.createdAt, to: event.createdAt, limit: 2, offset: 1 });
  assert.deepEqual(records, [event]);
  assert.equal(verifyEvent(records[0], key), true);
  assert.ok(!calls[1].statement.includes(injection));
  assert.match(calls[1].statement, /ORDER BY created_at ASC, event_id ASC LIMIT \$4 OFFSET \$5/);
  assert.deepEqual(calls[1].values, [injection, event.createdAt, event.createdAt, 2, 1]);
  await transport.query({ streamId: event.integrity.streamId });
  assert.match(calls[2].statement, /ORDER BY sequence_number ASC LIMIT \$2 OFFSET \$3/);
  assert.deepEqual(await transport.purgeExpired('2026-12-10T12:00:00.123Z'), { deletedCount: 2 });
  assert.match(calls[3].statement, /legal_hold = FALSE AND retention_until <= \$1/);
  assert.deepEqual(calls[3].values, ['2026-12-10T12:00:00.123Z']);
  assert.equal(await transport.getLastIntegrity(), event.integrity.hash);
  assert.equal(transport.adapterMetadata.kind, 'storage');
  assert.equal(transport.adapterMetadata.capabilities.tenantIsolation, 'none');
});

test('PostgreSQL rejects invalid queries and identifiers before touching the client', async () => {
  const client = { query() { assert.fail('Invalid input must not query storage'); } };
  assert.throws(() => new PostgresAuditTransport(), /pg client or pool/);
  const transport = new PostgresAuditTransport({ client });
  for (const filters of [{ tenantId: { $ne: null } }, { tenantId: '' }, { actorId: 'x\n' }, { limit: 1001 },
    { offset: -1 }, { raw: 'DROP TABLE' }, { from: '2026-02-30T00:00:00Z' },
    { from: '2026-12-10T00:00:00Z', to: '2026-12-09T00:00:00Z' }, JSON.parse('{"__proto__":{}}'), null, []]) {
    await assert.rejects(transport.query(filters), TypeError);
  }
  const filters = Object.defineProperty({}, 'tenantId', { enumerable: true, get() { throw new Error('Getter must not run'); } });
  await assert.rejects(transport.query(filters), /accessors/);
  await assert.rejects(transport.purgeExpired(new Date(NaN)), /valid timestamp/);
  for (const name of ['a; DROP TABLE users', 'schema.table', '', 'x'.repeat(41), '1table']) {
    assert.throws(() => buildPostgresSchema(name), TypeError);
    assert.throws(() => buildPostgresSchema('audit', name), TypeError);
    assert.throws(() => new PostgresAuditTransport({ client, tableName: name }), TypeError);
    assert.throws(() => new PostgresAuditTransport({ client, schemaName: name }), TypeError);
  }
});

test('PostgreSQL checks acknowledgement counts and result shape while propagating outages', async () => {
  const { event } = await signedEvent();
  const offline = new PostgresAuditTransport({ client: { async query() { throw new Error('synthetic outage'); } } });
  await assert.rejects(offline.append(event), /synthetic outage/);
  await assert.rejects(offline.query(), /synthetic outage/);
  await assert.rejects(offline.purgeExpired(), /synthetic outage/);
  for (const result of [undefined, {}, { rowCount: 0 }, { rowCount: 2 }]) {
    const transport = new PostgresAuditTransport({ client: { async query() { return result; } } });
    await assert.rejects(transport.append(event), /not acknowledged/);
  }
  for (const rowCount of [undefined, null, -1, 1.5]) {
    const transport = new PostgresAuditTransport({ client: { async query() { return { rowCount }; } } });
    await assert.rejects(transport.purgeExpired(), /deletion count/);
    await assert.rejects(transport.query(), /did not return rows/);
    await assert.rejects(transport.getLastIntegrity(), /did not return rows/);
  }
  const empty = new PostgresAuditTransport({ client: { async query() { return { rows: [], rowCount: 0 }; } } });
  assert.equal(await empty.getLastIntegrity(), null);
  assert.deepEqual(await empty.purgeExpired(), { deletedCount: 0 });
});

test('PostgreSQL schema uses exact text, timezone-aware milliseconds, unique streams and explicit expiry', () => {
  const schema = buildPostgresSchema('audit_records', 'audit');
  assert.match(schema, /CREATE TABLE IF NOT EXISTS "audit"\."audit_records"/);
  assert.match(schema, /event_json TEXT NOT NULL CHECK \(json_typeof\(event_json::json\) = 'object'\)/);
  assert.match(schema, /UNIQUE \(stream_id, sequence_number\)/);
  assert.match(schema, /tenant_id VARCHAR\(255\) COLLATE "C"/);
  assert.match(schema, /TIMESTAMPTZ\(3\)/);
  assert.match(schema, /legal_hold, retention_until/);
  assert.match(schema, /created_at, event_id/);
  assert.ok(!schema.includes('CREATE SCHEMA'));
});
