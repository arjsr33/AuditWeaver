'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  createAuditLogger, MemoryAuditTransport, verifyEvent, verifyChain, createCheckpoint
} = require('../src');

const KEY = 'synthetic-integrity-key-for-core-tests-32-bytes';
const OTHER_KEY = 'different-synthetic-key-for-core-tests-32-bytes';
const NOW = () => new Date('2026-10-30T09:00:00.123Z');

function logger(options = {}) {
  return createAuditLogger({ integrityKey: KEY, transport: new MemoryAuditTransport(), now: NOW, ...options });
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

async function sampleChain(length = 4) {
  const audit = logger();
  const events = await Promise.all(Array.from({ length }, (_, index) => audit.log({
    eventType: 'record.updated', metadata: { revision: index }
  })));
  return { audit, events };
}

test('logger requires a transport and keys of at least 32 bytes', () => {
  assert.throws(() => createAuditLogger({ integrityKey: KEY }), /transport/u);
  for (const integrityKey of [undefined, null, '', 'short-key', Buffer.alloc(31), 42]) {
    assert.throws(() => logger({ integrityKey }), TypeError);
  }
  assert.throws(() => logger({ pseudonymizationKey: 'short' }), /32 bytes/u);
  assert.doesNotThrow(() => logger({ integrityKey: Buffer.alloc(32, 1) }));
  assert.doesNotThrow(() => logger({ integrityKey: 'x'.repeat(32) }));
});

test('logger snapshots Buffer keys and keeps key material out of signed evidence', async () => {
  const key = Buffer.from(KEY);
  const audit = logger({ integrityKey: key, keyId: 'key-2026' });
  key.fill(0);
  const event = await audit.log({ eventType: 'session.created' });
  assert.equal(verifyEvent(event, KEY), true);
  assert.equal(verifyEvent(event, key), false);
  assert.equal(JSON.stringify(event).includes(KEY), false);
  assert.equal(event.integrity.keyId, 'key-2026');
});

test('concurrent writes persist serially as one verifiable stream', async () => {
  const records = [];
  let inFlight = 0;
  let highestInFlight = 0;
  const audit = logger({
    transport: {
      async append(event) {
        inFlight += 1;
        highestInFlight = Math.max(highestInFlight, inFlight);
        await new Promise((resolve) => setImmediate(resolve));
        records.push(structuredClone(event));
        inFlight -= 1;
      }
    }
  });
  const returned = await Promise.all(Array.from({ length: 50 }, (_, index) => audit.log({
    eventType: 'item.updated', metadata: { index }
  })));
  await audit.flush();
  assert.equal(highestInFlight, 1);
  assert.equal(records.length, 50);
  assert.equal(new Set(records.map((event) => event.eventId)).size, 50);
  assert.deepEqual(records.map((event) => event.integrity.sequence), Array.from({ length: 50 }, (_, index) => index + 1));
  assert.deepEqual(returned.map((event) => event.integrity.hash), records.map((event) => event.integrity.hash));
  assert.equal(verifyChain(records, KEY, { expectedCheckpoint: audit.getCheckpoint() }).valid, true);
});

test('event verification rejects changed payloads, envelopes, and unknown keys', async () => {
  const { events } = await sampleChain(1);
  const original = events[0];
  assert.equal(verifyEvent(original, KEY), true);
  assert.equal(verifyEvent(original, OTHER_KEY), false);
  for (const change of [
    (event) => { event.metadata.revision = 999; },
    (event) => { event.retention.legalHold = true; },
    (event) => { event.integrity.sequence = 2; },
    (event) => { event.integrity.streamId = 'altered-stream'; },
    (event) => { event.integrity.keyId = 'unknown-key'; },
    (event) => { event.integrity.algorithm = 'none'; }
  ]) {
    const altered = structuredClone(original);
    change(altered);
    assert.equal(verifyEvent(altered, { default: KEY }), false);
  }
  for (const malformed of [null, {}, { integrity: {} }, { ...original, schemaVersion: 1 }]) {
    assert.equal(verifyEvent(malformed, KEY), false);
  }
});

test('chain verification detects interior deletions, duplicate events, and reordered records', async () => {
  const { events } = await sampleChain();
  assert.equal(verifyChain(events, KEY).valid, true);
  assert.equal(verifyChain([events[0], events[2], events[3]], KEY).valid, false);
  assert.equal(verifyChain([events[0], events[1], events[1], events[2]], KEY).valid, false);
  assert.equal(verifyChain([events[0], events[2], events[1], events[3]], KEY).valid, false);
});

test('trusted checkpoints detect truncation and authorize verification of a retained suffix', async () => {
  const { audit, events } = await sampleChain();
  const expectedCheckpoint = audit.getCheckpoint();
  const previousCheckpoint = createCheckpoint(events[1]);
  assert.deepEqual(expectedCheckpoint, createCheckpoint(events[3]));
  // A valid prefix alone cannot reveal that later events existed.
  assert.equal(verifyChain(events.slice(0, -1), KEY).valid, true);
  assert.equal(verifyChain(events.slice(0, -1), KEY, { expectedCheckpoint }).valid, false);
  assert.equal(verifyChain([], KEY, { expectedCheckpoint }).valid, false);
  assert.equal(verifyChain(events.slice(2), KEY).valid, false);
  assert.equal(verifyChain(events.slice(2), KEY, { previousCheckpoint, expectedCheckpoint }).valid, true);
  assert.equal(verifyChain(events.slice(2), KEY, {
    previousCheckpoint: { ...previousCheckpoint, hash: '0'.repeat(64) }, expectedCheckpoint
  }).valid, false);
  assert.equal(verifyChain(events, KEY, { expectedCheckpoint: { ...expectedCheckpoint, sequence: 0 } }).valid, false);
});

test('independent logger instances sharing storage use independent verifiable streams', async () => {
  const transport = new MemoryAuditTransport();
  const first = logger({ transport });
  const second = logger({ transport });
  assert.notEqual(first.streamId, second.streamId);
  await Promise.all([
    first.log({ eventType: 'first.created' }), second.log({ eventType: 'second.created' }),
    first.log({ eventType: 'first.updated' }), second.log({ eventType: 'second.updated' })
  ]);
  for (const audit of [first, second]) {
    const stream = transport.records.filter((event) => event.integrity.streamId === audit.streamId);
    assert.equal(verifyChain(stream, KEY, { expectedCheckpoint: audit.getCheckpoint() }).valid, true);
    assert.equal(stream[0].integrity.sequence, 1);
    assert.equal(stream[0].integrity.prevHash, null);
  }
  assert.equal(verifyChain(transport.records, KEY).valid, false);
});

test('verification resolves rotated keys by key ID through a map or synchronous resolver', async () => {
  const first = await logger({ keyId: 'key-a' }).log({ eventType: 'key.a.used' });
  const second = await logger({ keyId: 'key-b', integrityKey: OTHER_KEY }).log({ eventType: 'key.b.used' });
  const keys = { 'key-a': KEY, 'key-b': OTHER_KEY };
  const lookedUp = [];
  const resolve = (id) => { lookedUp.push(id); return keys[id]; };
  assert.equal(verifyEvent(first, keys), true);
  assert.equal(verifyEvent(second, keys), true);
  assert.equal(verifyEvent(first, resolve), true);
  assert.equal(verifyEvent(second, resolve), true);
  assert.deepEqual(lookedUp, ['key-a', 'key-b']);
  assert.equal(verifyEvent(first, () => undefined), false);
  assert.equal(verifyEvent(first, () => { throw new Error('key unavailable'); }), false);
});

test('returned evidence is deeply immutable and checkpoints cannot mutate logger state', async () => {
  const audit = logger();
  assert.equal(audit.getCheckpoint(), null);
  const event = await audit.log({ eventType: 'settings.changed', metadata: { nested: { enabled: true }, fields: ['enabled'] } });
  assert.equal(Object.isFrozen(event), true);
  assert.equal(Object.isFrozen(event.metadata.nested), true);
  assert.equal(Object.isFrozen(event.metadata.fields), true);
  assert.throws(() => { event.metadata.nested.enabled = false; }, TypeError);
  assert.throws(() => event.metadata.fields.push('injected'), TypeError);
  assert.throws(() => { event.integrity.hash = 'changed'; }, TypeError);
  const checkpoint = audit.getCheckpoint();
  checkpoint.hash = 'not-the-saved-hash';
  assert.equal(audit.getCheckpoint().hash, event.integrity.hash);
  assert.equal(verifyEvent(event, KEY), true);
});

test('input is snapshotted before caller mutation and jurisdiction selection is explicit', async () => {
  const audit = logger();
  const input = { eventType: 'document.updated', metadata: { nested: { revision: 1 }, fields: ['title'] } };
  const writing = audit.log(input);
  input.eventType = 'changed.by.caller';
  input.metadata.nested.revision = 999;
  input.metadata.fields.push('secret');
  const event = await writing;
  assert.equal(event.eventType, 'document.updated');
  assert.deepEqual(event.metadata, { nested: { revision: 1 }, fields: ['title'] });
  assert.deepEqual(event.compliance.jurisdictions, []);
  assert.deepEqual(event.compliance.basisHints, {});
  assert.equal(verifyEvent(event, KEY), true);
});

test('invalid events never reach the transport and do not poison a valid stream', async () => {
  const transport = new MemoryAuditTransport();
  const audit = logger({ transport });
  const cycle = {};
  cycle.self = cycle;
  const invalid = [
    null, [], 'event', {}, { eventType: '' }, { eventType: 'event\nforged' },
    { eventType: 'bad.classification', classification: 'typo' },
    { eventType: 'bad.severity', severity: 'severe' },
    { eventType: 'bad.outcome', outcome: { result: 'probably' } },
    { eventType: 'bad.status', outcome: { httpStatus: 700 } },
    { eventType: 'bad.duration', outcome: { durationMs: -1 } },
    { eventType: 'bad.cycle', data: cycle },
    { eventType: 'bad.number', metadata: { value: NaN } },
    { eventType: 'bad.infinity', metadata: { value: Infinity } },
    { eventType: 'bad.function', metadata: { value() {} } },
    { eventType: 'bad.bigint', metadata: { value: 1n } },
    { eventType: 'bad.symbol', metadata: { value: Symbol('unsupported') } },
    { eventType: 'bad.instance', metadata: new Map() },
    { eventType: 'bad.field', eventId: 'caller-controlled' }
  ];
  for (const input of invalid) await assert.rejects(audit.log(input));
  assert.equal(transport.records.length, 0);
  const event = await audit.log({ eventType: 'valid.after.rejection' });
  assert.equal(event.integrity.sequence, 1);
  assert.equal(verifyChain(transport.records, KEY).valid, true);
});

test('payload accessors and serialization hooks are rejected without invocation', async () => {
  const audit = logger();
  let getterCalls = 0;
  let serializationCalls = 0;
  const withGetter = { get value() { getterCalls += 1; return 'sensitive'; } };
  const withSerialization = { toJSON() { serializationCalls += 1; return 'sensitive'; } };
  await assert.rejects(audit.log({ eventType: 'getter', metadata: withGetter }), /getter|setter/u);
  await assert.rejects(audit.log({ eventType: 'serialization', data: withSerialization }));
  assert.equal(getterCalls, 0);
  assert.equal(serializationCalls, 0);
});

test('classification helpers reject top-level getters without evaluating them', async () => {
  const audit = logger();
  let calls = 0;
  for (const method of ['logSecurityEvent', 'logAdminAction', 'logDataAccess', 'logConsentEvent', 'logDataSubjectRequest', 'logBreachEvent']) {
    const input = { get eventType() { calls += 1; return 'getter.invoked'; } };
    await assert.rejects(Promise.resolve().then(() => audit[method](input)));
  }
  assert.equal(calls, 0);
});

test('oversized input is rejected before storage and subsequent valid input still works', async () => {
  const transport = new MemoryAuditTransport();
  const audit = logger({ transport, maxEventBytes: 4096 });
  await assert.rejects(audit.log({ eventType: 'too.large', metadata: { payload: 'x'.repeat(5000) } }), /maxEventBytes/u);
  assert.equal(transport.records.length, 0);
  const event = await audit.log({ eventType: 'small.event' });
  assert.equal(event.integrity.sequence, 1);
});

test('backpressure rejects excess work while allowing accepted writes to finish', async () => {
  const gate = deferred();
  const records = [];
  const audit = logger({ maxPending: 1, transport: { async append(event) { await gate.promise; records.push(event); } } });
  const first = audit.log({ eventType: 'accepted' });
  await assert.rejects(audit.log({ eventType: 'over.capacity' }), /backpressure/u);
  gate.resolve();
  await first;
  await audit.flush();
  const second = await audit.log({ eventType: 'accepted.after.drain' });
  assert.equal(records.length, 2);
  assert.equal(second.integrity.sequence, 2);
});

test('an ambiguous commit fail-stops queued and future writes without retrying', async () => {
  const gate = deferred();
  const records = [];
  let appends = 0;
  const audit = logger({ transport: {
    async append(event) {
      appends += 1;
      records.push(event); // Simulate a database commit before the connection fails.
      await gate.promise;
    }
  } });
  const writes = [
    audit.log({ eventType: 'possibly.committed' }),
    audit.log({ eventType: 'queued.second' }),
    audit.log({ eventType: 'queued.third' })
  ];
  const settled = Promise.allSettled(writes);
  gate.reject(new Error('connection lost after commit'));
  const results = await settled;
  assert.deepEqual(results.map((result) => result.status), ['rejected', 'rejected', 'rejected']);
  await assert.rejects(audit.log({ eventType: 'future.write' }), /stopped/u);
  await assert.rejects(audit.flush(), /persistence failure/u);
  await assert.rejects(audit.close(), /persistence failure/u);
  assert.equal(appends, 1);
  assert.equal(records.length, 1);
  assert.equal(audit.getCheckpoint(), null);
});

test('close rejects new writes, drains accepted work, and leaves host-owned connections open', async () => {
  const gate = deferred();
  const records = [];
  let flushed = 0;
  let closed = 0;
  let ended = 0;
  const audit = logger({ transport: {
    async append(event) { await gate.promise; records.push(event); },
    async flush() { flushed += 1; },
    async close() { closed += 1; },
    async end() { ended += 1; }
  } });
  const writing = audit.log({ eventType: 'accepted.before.close' });
  let closeFinished = false;
  const closing = audit.close().then(() => { closeFinished = true; });
  await assert.rejects(audit.log({ eventType: 'rejected.after.close' }), /closed/u);
  assert.equal(closeFinished, false);
  gate.resolve();
  await Promise.all([writing, closing]);
  assert.equal(closeFinished, true);
  assert.equal(records.length, 1);
  assert.equal(flushed, 1);
  assert.equal(closed, 0);
  assert.equal(ended, 0);
});

test('metrics accept exactly the reporting limit and reject overflow instead of returning partial totals', async () => {
  const calls = [];
  let overflow = false;
  const event = { eventId: 'one-request', classification: 'consumer_request', createdAt: NOW().toISOString(),
    consumerRequest: { type: 'delete', phase: 'received', correlationId: 'one-request' } };
  const page = Array(1000).fill(event);
  const audit = logger({ transport: {
    async append() {},
    async query(filters) {
      calls.push(filters);
      return filters.offset < 100000 ? page : overflow ? [event] : [];
    }
  } });
  const report = await audit.getConsumerRequestMetrics();
  assert.equal(report.delete.received, 1);
  assert.equal(calls.length, 101);
  assert.equal(calls.at(-1).limit, 1);
  overflow = true;
  await assert.rejects(audit.getConsumerRequestMetrics(), /100000 events/u);
});
