'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { prepareOutboxIntent, createPostgresOutbox, buildPostgresOutboxSchema } = require('../src/delivery/postgres-outbox');

function intent(overrides = {}) {
  return { deliveryId: randomUUID(), occurredAt: '2026-12-09T12:34:56.789Z', kind: 'update', result: 'success', ...overrides };
}

function transaction(overrides = {}) {
  return { transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
    correlationId: randomUUID(), intent: intent(), ...overrides };
}

function fakePool() {
  const state = { rows: new Map(), businessCount: 0, calls: [], releases: [], connects: 0,
    loseCommit: false, failBusiness: false, loseRollback: false, foreignErrorCode: false, errorSecret: 'synthetic-driver-secret-not-for-evidence' };
  const pool = { async connect() {
    state.connects++;
    let rows;
    let count;
    return {
      async query(statement, values = []) {
        state.calls.push({ statement, values });
        if (statement === 'BEGIN' || statement === 'BEGIN ISOLATION LEVEL READ COMMITTED') { rows = new Map(state.rows); count = state.businessCount; return { command: 'BEGIN' }; }
        if (statement === 'ROLLBACK') {
          if (state.loseRollback) throw new Error(state.errorSecret);
          rows = null;
          return { command: 'ROLLBACK' };
        }
        if (statement === 'COMMIT') {
          state.rows = rows;
          state.businessCount = count;
          if (state.loseCommit) throw new Error(state.errorSecret);
          return { command: 'COMMIT' };
        }
        if (typeof statement === 'string' && statement.startsWith('LOCK TABLE')) return { command: 'LOCK' };
        if (typeof statement === 'string' && statement.includes('set_config')) return { rows: [{ set_config: values[0] }] };
        if (typeof statement === 'string' && statement.startsWith('SELECT COUNT(*)')) {
          return { rows: [{ stored_events: String(rows.size),
            stored_bytes: String([...rows.values()].reduce((sum, row) => sum + Buffer.byteLength(row.intent_json), 0)) }] };
        }
        if (typeof statement === 'object') {
          if (state.failBusiness) {
            const failure = new Error(state.errorSecret);
            if (state.foreignErrorCode) failure.code = 'AUDIT_OUTBOX_UNTRUSTED_FOREIGN_ERROR';
            throw failure;
          }
          assert.equal(statement.queryMode, 'extended');
          count++;
          return { command: 'INSERT', rowCount: 1, rows: [{ businessResult: true }] };
        }
        if (statement.includes('INSERT INTO')) {
          const [delivery_id, transaction_id, is_primary, content_hash, intent_json] = values;
          const conflict = rows.has(delivery_id) || (is_primary && [...rows.values()].some((row) => row.transaction_id === transaction_id && row.is_primary));
          if (conflict) return { rowCount: 0, rows: [] };
          rows.set(delivery_id, { delivery_id, transaction_id, is_primary, content_hash, intent_json });
          return { rowCount: 1, rows: [{ delivery_id, queued_id: delivery_id, stored_events:String(rows.size),
            stored_bytes:String([...rows.values()].reduce((sum,row)=>sum+Buffer.byteLength(row.intent_json),0)) }] };
        }
        if (statement.startsWith('SELECT')) {
          const visible = rows ?? state.rows;
          if (statement.includes('WHERE delivery_id')) {
            return { rows: [...visible.values()].filter((row) => row.delivery_id === values[0] || (row.transaction_id === values[1] && row.is_primary)) };
          }
          return { rows: [...visible.values()].filter((row) => row.transaction_id === values[0]).sort((a, b) => a.delivery_id.localeCompare(b.delivery_id)) };
        }
        assert.fail('Unexpected SQL command');
      },
      release(destroyed) { state.releases.push(destroyed); }
    };
  } };
  return { pool, state };
}

function assertSanitized(failure, code, secret) {
  assert.equal(failure.code, code);
  assert.equal(failure.cause, undefined);
  assert.equal(`${failure.message} ${failure.stack} ${JSON.stringify(failure)}`.includes(secret), false);
  return true;
}

test('prepared intents are restrictive immutable snapshots and reject sensitive payload channels before connecting', async () => {
  const original = intent({ resourceId: randomUUID() });
  const prepared = prepareOutboxIntent(original);
  assert.deepEqual(prepared, original);
  assert(Object.isFrozen(prepared));
  original.kind = 'delete';
  assert.equal(prepared.kind, 'update');
  const secret = 'synthetic-outbox-secret-must-not-persist';
  let invoked = false;
  const getter = intent();
  Object.defineProperty(getter, 'metadata', { get() { invoked = true; return secret; }, enumerable: true });
  const hidden = intent();
  Object.defineProperty(hidden, 'body', { value: secret });
  const bad = [
    intent({ metadata: { password: secret } }), intent({ before: secret }), intent({ error: secret }),
    intent({ deliveryId: secret }), intent({ resourceId: secret }), intent({ occurredAt: '2026-02-30T00:00:00Z' }),
    intent({ result: 'committed' }), intent({ kind: 'read' }), intent({ occurredAt: new Date() }), getter, hidden
  ];
  const { pool, state } = fakePool();
  const outbox = createPostgresOutbox({ pool });
  for (const value of bad) {
    assert.throws(() => prepareOutboxIntent(value));
    await assert.rejects(outbox.transaction(transaction({ intent: value }), () => assert.fail('Invalid work executed')));
  }
  assert.equal(invoked, false);
  assert.equal(state.connects, 0);
});

test('primary capture gates work and additional capture commits on the same owned client', async () => {
  const { pool, state } = fakePool();
  const outbox = createPostgresOutbox({ pool });
  const request = transaction();
  const extra = intent({ kind: 'export' });
  let saved;
  const result = await outbox.transaction(request, async (tx) => {
    saved = tx;
    assert(Object.isFrozen(tx));
    assert.deepEqual(Object.keys(tx).sort(), ['capture', 'query']);
    const query = await tx.query('INSERT INTO business (id) VALUES ($1)', [request.transactionId]);
    assert.equal(query.rowCount, 1);
    const provisional = await tx.capture(extra);
    assert.equal(provisional.status, 'provisional');
    return 'application-result';
  });
  assert.equal(result.status, 'committed');
  assert.equal(result.value, 'application-result');
  assert.equal(result.receipts.length, 2);
  assert.equal(result.receipts.every((item) => item.status === 'captured'), true);
  assert.equal(state.rows.size, 2);
  assert.equal(state.businessCount, 1);
  assert.equal(state.calls[0].statement, 'BEGIN ISOLATION LEVEL READ COMMITTED');
  assert(state.calls[1].statement.includes('INSERT INTO'));
  assert.equal(state.calls.at(-1).statement, 'COMMIT');
  const calls = state.calls.length;
  await assert.rejects(saved.query('SELECT 1'), { code: 'AUDIT_OUTBOX_SCOPE_CLOSED' });
  await assert.rejects(saved.capture(intent()), { code: 'AUDIT_OUTBOX_SCOPE_CLOSED' });
  assert.equal(state.calls.length, calls);
  assert.deepEqual(state.releases, [false]);
});

test('bulk capture permits only bounded counts and explicit sensitive-read classification', () => {
  const original = intent({ kind: 'bulk', bulk: { kind: 'update', count: 3 } });
  const prepared = prepareOutboxIntent(original);
  original.bulk.count = 99;
  assert.equal(prepared.bulk.count, 3);
  assert(Object.isFrozen(prepared.bulk));
  for (const bulk of [undefined, null, { kind: 'raw', count: 1 }, { kind: 'update', count: -1 },
    { kind: 'update', count: 1.5 }, { kind: 'update', count: 1000001 }, { kind: 'update', count: 1, values: ['synthetic-secret'] }]) {
    assert.throws(() => prepareOutboxIntent(intent({ kind: 'bulk', bulk })), TypeError);
  }
  assert.throws(() => prepareOutboxIntent(intent({ bulk: { kind: 'update', count: 1 } })), TypeError);
  assert.throws(() => prepareOutboxIntent(intent({ kind: 'bulk', bulk: { kind: 'read', count: 1 } })), TypeError);
  assert.equal(prepareOutboxIntent(intent({ kind: 'bulk', sensitivity: 'restricted', bulk: { kind: 'read', count: 0 } })).bulk.count, 0);
});

test('callback failure rolls back business and capture and exposes only sanitized failure evidence', async () => {
  const { pool, state } = fakePool();
  const request = transaction();
  await assert.rejects(createPostgresOutbox({ pool }).transaction(request, async (tx) => {
    await tx.query('UPDATE business SET state = $1', ['changed']);
    await tx.capture(intent());
    throw new Error(state.errorSecret);
  }), (failure) => assertSanitized(failure, 'AUDIT_OUTBOX_WORK_FAILED', state.errorSecret));
  assert.equal(state.rows.size, 0);
  assert.equal(state.businessCount, 0);
  assert.equal(state.calls.at(-1).statement, 'ROLLBACK');
  assert.equal(state.calls.some((call) => call.statement === 'COMMIT'), false);
});

test('caught statement or capture failures still poison the transaction and forbid commit', async () => {
  for (const invalidCapture of [false, true]) {
    const { pool, state } = fakePool();
    state.failBusiness = !invalidCapture;
    const outbox = createPostgresOutbox({ pool });
    await assert.rejects(outbox.transaction(transaction(), async (tx) => {
      try {
        if (invalidCapture) await tx.capture(intent({ metadata: { token: state.errorSecret } }));
        else await tx.query('INSERT INTO business VALUES ($1)', ['bound-value']);
      } catch { /* Application catching a failure must not permit commit. */ }
    }), (failure) => assertSanitized(failure, 'AUDIT_OUTBOX_STATEMENT_FAILED', state.errorSecret));
    assert.equal(state.rows.size, 0);
    assert.equal(state.calls.some((call) => call.statement === 'COMMIT'), false);
    const outboxWrites = state.calls.filter((call) => typeof call.statement === 'string' && call.statement.includes('INSERT INTO'));
    assert.equal(JSON.stringify(outboxWrites).includes(state.errorSecret), false);
  }
});

test('replaying a committed primary identity never executes business work twice', async () => {
  const { pool, state } = fakePool();
  const request = transaction();
  const outbox = createPostgresOutbox({ pool });
  const first = await outbox.transaction(request, (tx) => tx.query('INSERT INTO business VALUES ($1)', [request.transactionId]));
  const replay = await outbox.transaction(request, () => assert.fail('Committed business work must not replay'));
  assert.equal(first.status, 'committed');
  assert.equal(replay.status, 'already_committed');
  assert.deepEqual(replay.receipts, first.receipts);
  assert.equal(state.businessCount, 1);
  assert.equal(state.rows.size, 1);
});

test('delivery or transaction identity reuse with different canonical content fails before work', async () => {
  const { pool, state } = fakePool();
  const request = transaction();
  const outbox = createPostgresOutbox({ pool });
  await outbox.transaction(request, () => {});
  for (const changed of [
    { ...request, intent: { ...request.intent, kind: 'delete' } },
    { ...request, intent: { ...request.intent, deliveryId: randomUUID() } },
    { ...request, transactionId: randomUUID() },
    { ...request, tenantId: randomUUID() }
  ]) {
    await assert.rejects(outbox.transaction(changed, () => assert.fail('Conflicting work must not execute')),
      { code: 'AUDIT_OUTBOX_IDENTITY_MISMATCH' });
  }
  assert.equal(state.rows.size, 1);
});

test('count and byte limits reject excess capture and roll back even if the callback suppresses it', async () => {
  const first = fakePool();
  await assert.rejects(createPostgresOutbox({ pool: first.pool, maxBytes: 1 }).transaction(transaction(), () => {}),
    { code: 'AUDIT_OUTBOX_CAPACITY_EXCEEDED' });
  assert.equal(first.state.connects, 0);
  const second = fakePool();
  await assert.rejects(createPostgresOutbox({ pool: second.pool, maxEvents: 1 }).transaction(transaction(), async (tx) => {
    await tx.capture(intent()).catch(() => {});
  }), { code: 'AUDIT_OUTBOX_CAPACITY_EXCEEDED' });
  assert.equal(second.state.rows.size, 0);
});

test('retained source quotas reject new business work at capacity while preserving exact replay', async () => {
  const { pool, state } = fakePool();
  const outbox = createPostgresOutbox({ pool, maxStoredEvents: 1, statementTimeoutMs: 1000, lockTimeoutMs: 500 });
  const request = transaction();
  const committed = await outbox.transaction(request, () => {});
  const replay = await outbox.transaction(request, () => assert.fail('At-capacity replay executed business work'));
  assert.deepEqual(replay.receipts, committed.receipts);
  await assert.rejects(outbox.transaction(transaction(), () => assert.fail('Over-capacity transaction executed business work')),
    { code: 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED' });
  assert.equal(state.rows.size, 1);
  assert(state.calls.some((call) => typeof call.statement === 'string' && call.statement.includes('SHARE ROW EXCLUSIVE')));
  assert(state.calls.some((call) => typeof call.statement === 'string' && call.statement.includes("set_config('statement_timeout'")));
});

test('configured transaction-local timeouts share one bound query while omitted or single settings retain their behavior', async () => {
  for (const [settings, expected, values] of [
    [{}, [], []],
    [{ statementTimeoutMs: 1000 }, ['statement_timeout'], ['1000ms']],
    [{ lockTimeoutMs: 500 }, ['lock_timeout'], ['500ms']],
    [{ statementTimeoutMs: 1000, lockTimeoutMs: 500 }, ['statement_timeout', 'lock_timeout'], ['1000ms', '500ms']]
  ]) {
    const { pool, state } = fakePool();
    const result = await createPostgresOutbox({ pool, maxStoredEvents: 1, ...settings }).transaction(transaction(), () => {});
    assert.equal(result.status, 'committed');
    const calls = state.calls.filter((call) => typeof call.statement === 'string' && call.statement.includes('set_config'));
    assert.equal(calls.length, expected.length ? 1 : 0);
    if (expected.length) {
      assert.deepEqual(calls[0].values, values);
      assert.equal((calls[0].statement.match(/set_config/gu) || []).length, expected.length);
      for (const [index, name] of expected.entries()) assert(calls[0].statement.includes(`set_config('${name}', $${index + 1}, TRUE)`));
      assert.equal(state.calls[0].statement, 'BEGIN ISOLATION LEVEL READ COMMITTED');
      assert.equal(state.calls[1], calls[0], 'Local deadlines must be configured before lock/capture work');
    }
  }
});

test('stored byte quota and an extra capture cannot commit beyond retained capacity', async () => {
  const first = fakePool();
  await assert.rejects(createPostgresOutbox({ pool: first.pool, maxStoredBytes: 1 }).transaction(transaction(), () => {}),
    { code: 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED' });
  assert.equal(first.state.rows.size, 0);
  const second = fakePool();
  await assert.rejects(createPostgresOutbox({ pool: second.pool, maxStoredEvents: 1 }).transaction(transaction(), async (tx) => {
    await tx.capture(intent()).catch(() => {});
  }), { code: 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED' });
  assert.equal(second.state.rows.size, 0);
  for (const changed of [{ maxStoredEvents: 0 }, { maxStoredBytes: Infinity }, { statementTimeoutMs: 0 }, { lockTimeoutMs: 86400001 }]) {
    assert.throws(() => createPostgresOutbox({ pool: second.pool, ...changed }), TypeError);
  }
});

test('admitted asynchronous capture is drained and frozen prepared identity is reused for duplicates', async () => {
  const { pool, state } = fakePool();
  const outbox = createPostgresOutbox({ pool });
  const extra = intent();
  const request = transaction();
  const result = await outbox.transaction(request, (tx) => {
    tx.capture(extra);
    tx.capture({ ...extra });
  });
  assert.equal(result.receipts.length, 2);
  assert.equal(state.rows.size, 2);
  const replay = await outbox.transaction(request, () => assert.fail('Duplicate transaction replayed'));
  assert.deepEqual(replay.receipts, result.receipts);
});

test('a synchronous callback revokes retained handles before queued microtasks and never executes business return-value accessors', async () => {
  const { pool, state } = fakePool();
  let detached;
  let invoked = false;
  const businessValue = Object.defineProperty({}, 'then', { get() { invoked = true; throw new Error('Return-value accessor executed'); } });
  const result = await createPostgresOutbox({ pool }).transaction(transaction(), (tx) => {
    queueMicrotask(() => { detached = tx.query('INSERT INTO business VALUES ($1)', ['late']).catch((failure) => failure); });
    return businessValue;
  });
  assert.equal(result.status, 'committed');
  assert.equal(result.value, businessValue);
  assert.equal((await detached).code, 'AUDIT_OUTBOX_SCOPE_CLOSED');
  assert.equal(invoked, false);
  assert.equal(state.businessCount, 0);
});

test('foreign errors with project-looking codes never bypass sanitized failure projection', async () => {
  const { pool, state } = fakePool();
  state.failBusiness = true;
  state.foreignErrorCode = true;
  await assert.rejects(createPostgresOutbox({ pool }).transaction(transaction(), (tx) => tx.query('SELECT $1', [true])),
    (failure) => assertSanitized(failure, 'AUDIT_OUTBOX_STATEMENT_FAILED', state.errorSecret));
});

test('commit acknowledgement loss is unknown, destroys the client and reconciles on a fresh connection', async () => {
  const { pool, state } = fakePool();
  state.loseCommit = true;
  const request = transaction();
  const outbox = createPostgresOutbox({ pool });
  await assert.rejects(outbox.transaction(request, (tx) => tx.query('UPDATE business SET done = $1', [true])), (failure) => {
    assertSanitized(failure, 'AUDIT_OUTBOX_COMMIT_UNKNOWN', state.errorSecret);
    assert.equal(failure.status, 'unknown');
    assert.equal(failure.receipts.length, 1);
    return true;
  });
  assert.deepEqual(state.releases, [true]);
  assert.equal(state.calls.some((call) => call.statement === 'ROLLBACK'), false);
  const reconciliation = await outbox.reconcile(request);
  assert.equal(reconciliation.status, 'committed');
  assert.equal(reconciliation.receipts.length, 1);
  assert.equal(state.connects, 2);
  assert.equal((await outbox.reconcile(transaction())).status, 'not_observed');
});

test('reconciliation rejects tampered content and hash rather than reporting committed capture', async () => {
  const { pool, state } = fakePool();
  const request = transaction();
  const outbox = createPostgresOutbox({ pool });
  await outbox.transaction(request, () => {});
  const stored = state.rows.get(request.intent.deliveryId);
  stored.content_hash = 'a'.repeat(64);
  await assert.rejects(outbox.reconcile(request), { code: 'AUDIT_OUTBOX_STORED_CONTENT_INVALID' });
});

test('rollback loss reports uncertainty without leaking the business error', async () => {
  const { pool, state } = fakePool();
  state.loseRollback = true;
  await assert.rejects(createPostgresOutbox({ pool }).transaction(transaction(), () => { throw new Error(state.errorSecret); }),
    (failure) => assertSanitized(failure, 'AUDIT_OUTBOX_ROLLBACK_UNKNOWN', state.errorSecret));
  assert.deepEqual(state.releases, [true]);
});

test('transaction ownership rejects direct control, multiple statements and unsafe schema identifiers', async () => {
  for (const statement of ['COMMIT', 'ROLLBACK', 'BEGIN', 'CALL do_business()', 'SELECT 1; COMMIT', 'SELECT 1 -- hidden']) {
    const { pool, state } = fakePool();
    await assert.rejects(createPostgresOutbox({ pool }).transaction(transaction(), (tx) => tx.query(statement)),
      { code: 'AUDIT_OUTBOX_STATEMENT_FAILED' });
    assert.equal(state.rows.size, 0);
  }
  for (const name of ['table;DROP', 'schema.table', '', 'x'.repeat(41)]) {
    assert.throws(() => buildPostgresOutboxSchema(name), TypeError);
    assert.throws(() => createPostgresOutbox({ pool: fakePool().pool, schemaName: name }), TypeError);
  }
  const schema = buildPostgresOutboxSchema('safe_outbox', 'safe_schema');
  assert.match(schema, /delivery_id UUID NOT NULL PRIMARY KEY/);
  assert.match(schema, /CREATE UNIQUE INDEX.*transaction_id.*WHERE is_primary = TRUE/);
  assert.match(schema, /CREATE TABLE IF NOT EXISTS "safe_schema"\."safe_outbox_queue"/);
  assert.match(schema, /CREATE TRIGGER "safe_outbox_immutable" BEFORE UPDATE ON "safe_schema"\."safe_outbox"/);
  assert.equal(/DELETE/u.test(schema), false);
});

test('opt-in batched admission validates settings, fences the data query and discards ambiguous checkouts', async () => {
  const id = transaction();
  const {pool} = fakePool();
  assert.throws(()=>createPostgresOutbox({pool,batchAdmission:true}),/retained quota/u);
  for(const invalid of [1,'true',null,{}]) {
    assert.throws(()=>createPostgresOutbox({pool,batchAdmission:invalid,maxStoredEvents:1}),/boolean/u);
  }
  const calls=[];
  for(const ack of [undefined,{command:'LOCK'},[{command:'BEGIN'}],[{command:'BEGIN'},{command:'SET'},{command:'SET'},{command:'ROLLBACK'}]]) {
    let destroyed;
    const broken = {connect:async()=>({
      query:async sql=>{calls.push(sql);return ack;},
      release:flag=>{destroyed=flag;}
    })};
    const store=createPostgresOutbox({pool:broken,maxStoredBytes:512,statementTimeoutMs:1234,lockTimeoutMs:120,batchAdmission:true});
    await assert.rejects(store.transaction(id,()=>assert.fail('unconfirmed setup')), {code:'AUDIT_OUTBOX_BEGIN_UNKNOWN'});
    assert.equal(destroyed,true);
  }
  assert.equal(calls.length,4);
  for(const sql of calls) assert.equal(sql,
    'BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL statement_timeout = 1234; SET LOCAL lock_timeout = 120; LOCK TABLE "public"."audit_outbox" IN SHARE ROW EXCLUSIVE MODE');
});
