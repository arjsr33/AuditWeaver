'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { MemoryAuditTransport, MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport,
  MongoDbAuditTransport, buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema } = require('../src/transports');

function event(sequence = 1, overrides = {}) {
  return { schemaVersion: 2, eventId: `event-${sequence}`, eventType: 'account.changed', classification: 'admin_change',
    service: 'accounts', actor: { id: 'actor-1' }, subject: { id: 'subject-1' }, tenantId: 'tenant-1',
    metadata: { unicode: 'नमस्ते 🌐', deep: { zero: 0, no: false, missing: null } },
    createdAt: '2026-10-29T12:00:00.123Z', retention: { legalHold: false, retainUntil: '2026-10-30T12:00:00.123Z' },
    integrity: { algorithm: 'hmac-sha256', streamId: 'stream-1', sequence, hash: 'f'.repeat(64), prevHash: null, keyId: 'key-1' }, ...overrides };
}

test('memory query is ordered, paginated, exact and isolated from caller mutation', async () => {
  const transport = new MemoryAuditTransport();
  const second = event(2);
  await transport.append(second);
  await transport.append(event(1));
  second.metadata.deep.zero = 9;
  assert.deepEqual((await transport.query({ limit: 1 })).map((record) => record.eventId), ['event-1']);
  assert.deepEqual((await transport.query({ limit: 1, offset: 1 })).map((record) => record.eventId), ['event-2']);
  const records = await transport.query({ tenantId: 'tenant-1', actorId: 'actor-1', subjectId: 'subject-1', service: 'accounts', streamId: 'stream-1' });
  records[0].metadata.deep.zero = 10;
  assert.equal((await transport.query())[0].metadata.deep.zero, 0);
  assert.equal((await transport.query({ tenantId: 'tenant-2' })).length, 0);
  assert.equal((await transport.query({ actorId: 'Actor-1' })).length, 0);
  assert.equal((await transport.query({ from: '2026-10-29T12:00:00.123Z', to: '2026-10-29T12:00:00.123Z' })).length, 2);
  assert.equal((await transport.query({ from: '2026-10-29T12:00:00.124Z' })).length, 0);
});

test('memory refuses duplicate event IDs and stream sequence positions', async () => {
  const transport = new MemoryAuditTransport([event(1)]);
  await assert.rejects(transport.append(event(1)), { code: 'AUDIT_DUPLICATE_EVENT' });
  await assert.rejects(transport.append(event(1, { eventId: 'different-id' })), { code: 'AUDIT_DUPLICATE_EVENT' });
  assert.equal(transport.records.length, 1);
});

test('stream-filtered queries preserve sequence order with identical timestamps and reversed IDs', async () => {
  const first = event(1, { eventId: 'z-first' });
  const second = event(2, { eventId: 'a-second' });
  const third = event(3, { eventId: 'm-third' });
  const transport = new MemoryAuditTransport([third, second, first]);
  assert.deepEqual((await transport.query()).map((record) => record.eventId), ['a-second', 'm-third', 'z-first']);
  assert.deepEqual((await transport.query({ streamId: 'stream-1' })).map((record) => record.integrity.sequence), [1, 2, 3]);
  assert.deepEqual(await transport.query({ streamId: 'stream-1', limit: 1, offset: 1 }), [second]);
});

test('expiry includes exact cutoff but preserves immutable legal holds', async () => {
  const held = event(2, { retention: { legalHold: true, retainUntil: '2026-10-30T12:00:00.123Z' } });
  const transport = new MemoryAuditTransport([event(1), held]);
  assert.deepEqual(await transport.purgeExpired(new Date('2026-10-30T12:00:00.122Z')), { deletedCount: 0 });
  assert.deepEqual(await transport.purgeExpired(new Date('2026-10-30T12:00:00.123Z')), { deletedCount: 1 });
  assert.deepEqual(await transport.query(), [held]);
  await assert.rejects(transport.purgeExpired(new Date(NaN)), /valid timestamp/);
});

test('all transports reject unsafe or misleading filters before any storage access', async () => {
  const types = fakeSqlTypes();
  const transports = [new MemoryAuditTransport(), new MySqlAuditTransport({ execute: () => assert.fail('query must not run') }),
    new MariaDbAuditTransport({ execute: () => assert.fail('query must not run') }),
    new MsSqlAuditTransport({ pool: { request: () => assert.fail('query must not run') }, sql: types }),
    new MongoDbAuditTransport({ collection: { find: () => assert.fail('query must not run'), insertOne() {}, deleteMany() {} } })];
  const bad = [{ limit: 0 }, { limit: 1001 }, { limit: 1.5 }, { limit: null }, { offset: -1 }, { offset: 2 ** 32 },
    { actorId: { $ne: null } }, { tenantId: '' }, { tenantId: 'x\n' }, { subjectId: [] }, { sort: 'DROP TABLE' },
    { from: '2026-01-01' }, { from: 'bad' }, { from: '2026-02-30T00:00:00Z' }, { from: '2026-10-29T24:00:00Z' },
    { from: '2026-02-02T00:00:00Z', to: '2026-02-01T00:00:00Z' },
    JSON.parse('{"__proto__":{}}'), [], null];
  for (const transport of transports) {
    for (const filters of bad) await assert.rejects(transport.query(filters), TypeError);
    const accessor = Object.defineProperty({}, 'actorId', { get() { throw new Error('getter must not run'); }, enumerable: true });
    await assert.rejects(transport.query(accessor), /accessors/);
  }
});

test('SQL schema identifiers cannot inject syntax and schemas preserve full event JSON', () => {
  for (const build of [buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema]) {
    for (const name of ['audit; DROP TABLE users', 'schema.table', '', 'x'.repeat(41), '1table']) assert.throws(() => build(name), TypeError);
    const schema = build('custom_audit');
    assert.match(schema, /event_json/);
    assert.match(schema, /stream_id, sequence_number/);
    assert.match(schema, /legal_hold/);
  }
  assert.throws(() => buildMsSqlSchema('audit', 'dbo];DROP'), TypeError);
});

for (const [name, Transport, tuple] of [['MySQL', MySqlAuditTransport, true], ['MariaDB', MariaDbAuditTransport, false]]) {
  test(`${name} binds values, stores the complete envelope, and round trips precision`, async () => {
    const calls = [];
    let saved;
    const transport = new Transport({ execute: async (statement, values) => {
      calls.push({ statement, values });
      let result;
      if (statement.startsWith('INSERT')) { saved = values.at(-1); result = { affectedRows: 1 }; }
      else if (statement.startsWith('DELETE')) result = { affectedRows: 2 };
      else result = [{ event_json: saved }];
      return tuple ? [result, []] : result;
    } });
    const record = event(1);
    await transport.append(record);
    assert.equal(calls[0].values[9], '2026-10-29 12:00:00.123');
    assert.deepEqual(JSON.parse(saved), record);
    const dangerous = "x' OR 1=1 --";
    assert.deepEqual(await transport.query({ tenantId: dangerous, limit: 12, offset: 3 }), [record]);
    assert.ok(!calls[1].statement.includes(dangerous));
    assert.deepEqual(calls[1].values, [dangerous, 12, 3]);
    assert.deepEqual(await transport.purgeExpired(new Date('2026-10-30T12:00:00.123Z')), { deletedCount: 2 });
    assert.match(calls[2].statement, /legal_hold = 0/);
    assert.deepEqual(calls[2].values, ['2026-10-30 12:00:00.123']);
    await transport.query({ streamId: 'stream-1' });
    assert.match(calls[3].statement, /ORDER BY sequence_number ASC LIMIT/);
    assert.deepEqual(calls[3].values, ['stream-1', 100, 0]);
  });

  test(`${name} propagates outages and rejects unacknowledged writes`, async () => {
    const offline = new Transport({ execute: async () => { throw new Error('synthetic outage'); } });
    await assert.rejects(offline.append(event()), /synthetic outage/);
    const silent = new Transport({ execute: async () => tuple ? [{ affectedRows: 0 }, []] : { affectedRows: 0 } });
    await assert.rejects(silent.append(event()), /not acknowledged/);
  });
}

function fakeSqlTypes() {
  return { NVarChar: (length) => ({ name: 'NVarChar', length }), DateTime2: (scale) => ({ name: 'DateTime2', scale }),
    BigInt: 'BigInt', Int: 'Int', Bit: 'Bit', MAX: 'MAX' };
}

test('SQL Server binds typed parameters and uses full envelope storage with bounded pagination', async () => {
  const calls = [];
  let saved;
  const pool = { request() {
    const inputs = [];
    return { input(name, type, value) { inputs.push({ name, type, value }); return this; }, async query(statement) {
      calls.push({ statement, inputs });
      if (statement.startsWith('INSERT')) { saved = inputs.at(-1).value; return { rowsAffected: [1] }; }
      if (statement.startsWith('DELETE')) return { rowsAffected: [2] };
      return { recordset: [{ event_json: saved }] };
    } };
  } };
  const transport = new MsSqlAuditTransport({ pool, sql: fakeSqlTypes(), schemaName: 'dbo', tableName: 'audit_events' });
  const record = event();
  await transport.append(record);
  assert.equal(calls[0].inputs[9].value.toISOString(), record.createdAt);
  assert.deepEqual(calls[0].inputs[9].type, { name: 'DateTime2', scale: 3 });
  assert.deepEqual(await transport.query({ tenantId: "x'; DROP TABLE a; --", limit: 2, offset: 1 }), [record]);
  assert.match(calls[1].statement, /OFFSET @p1 ROWS FETCH NEXT @p2 ROWS ONLY/);
  assert.ok(!calls[1].statement.includes('DROP TABLE'));
  assert.deepEqual(await transport.purgeExpired(new Date()), { deletedCount: 2 });
  assert.match(calls[2].statement, /legal_hold = 0 AND retention_until <= @p0/);
  await transport.query({ streamId: 'stream-1' });
  assert.match(calls[3].statement, /ORDER BY sequence_number ASC OFFSET/);
});

test('MongoDB uses separate envelope, majority acknowledgements, exact filters and no TTL deletion', async () => {
  const calls = [];
  let saved;
  const collection = {
    async insertOne(document, options) { saved = structuredClone(document); calls.push({ insert: document, options }); return { acknowledged: true }; },
    find(predicate, options) {
      const call = { predicate, options }; calls.push(call);
      return { sort(value) { call.sort = value; return this; }, skip(value) { call.skip = value; return this; },
        limit(value) { call.limit = value; return this; }, async toArray() { return [saved]; } };
    },
    async deleteMany(predicate, options) { calls.push({ deleted: predicate, options }); return { acknowledged: true, deletedCount: 1 }; },
    async createIndex(keys, options) { calls.push({ index: keys, options }); }
  };
  const transport = new MongoDbAuditTransport({ collection });
  const record = event();
  await transport.append(record);
  assert.equal(saved._id, record.eventId);
  assert.equal(saved.created_at.toISOString(), record.createdAt);
  assert.deepEqual(calls[0].options, { writeConcern: { w: 'majority' } });
  assert.deepEqual(await transport.query({ tenantId: 'tenant-1', from: record.createdAt, limit: 10, offset: 4 }), [record]);
  assert.equal(calls[1].predicate.tenant_id, 'tenant-1');
  assert.equal(calls[1].predicate.created_at.$gte.toISOString(), record.createdAt);
  assert.deepEqual(calls[1].sort, { created_at: 1, _id: 1 });
  assert.deepEqual(await transport.purgeExpired(new Date()), { deletedCount: 1 });
  assert.equal(calls[2].deleted.legal_hold, false);
  await transport.query({ streamId: 'stream-1' });
  assert.deepEqual(calls[3].sort, { sequence_number: 1 });
  await transport.initialize();
  assert.ok(calls.filter((call) => call.index).every((call) => !Object.hasOwn(call.options, 'expireAfterSeconds')));
  assert.equal(calls.find((call) => call.index?.sequence_number).options.unique, true);
  collection.insertOne = async () => ({ acknowledged: false });
  await assert.rejects(transport.append(record), /not acknowledged/);
});

test('SQL Server binds the last UTC deadline without a driver-local year overflow', async () => {
  const args = {};
  const pool = { request: () => ({
    input(name, type, value) { args[name] = { type, value }; },
    async query() { return { rowsAffected: [1] }; }
  }) };
  const transport = new MsSqlAuditTransport({ pool, sql: fakeSqlTypes() });
  const until = '9999-12-31T23:59:59.999Z';
  await transport.append(event(1, { retention: { legalHold: false, retainUntil: until } }));
  assert.deepEqual(args.p10, { type: { name: 'NVarChar', length: 23 }, value: until.slice(0, -1) });
  assert.deepEqual(args.p9.type, { name: 'DateTime2', scale: 3 });
});
