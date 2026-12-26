'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const { createPostgresOutbox, buildPostgresOutboxSchema } = require('../../src/delivery/postgres-outbox');

const enabled = process.env.AUDIT_INTEGRATION === '1';
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
const request = () => ({ transactionId: randomUUID(), tenantId: randomUUID(), actor: { type: 'user', id: randomUUID() },
  correlationId: randomUUID(), intent: { deliveryId: randomUUID(), occurredAt: '2026-12-09T12:34:56.789Z', kind: 'update', result: 'success' } });

test('PostgreSQL outbox: atomic capture, rollback, concurrent replay, mismatch and committed-acknowledgement reconciliation', {
  skip: !enabled || Boolean(selected && !selected.includes('postgres')), timeout: 60000
}, async () => {
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD, 'AUDIT_TEST_DB_PASSWORD is required');
  const { Pool } = require('pg');
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 5,
    connectionTimeoutMillis: 10000, statement_timeout: 10000, query_timeout: 15000 });
  const schemaName = `outbox_test_${randomBytes(8).toString('hex')}`;
  const outboxTable = `"${schemaName}"."outbox"`;
  const businessTable = `"${schemaName}"."business"`;
  const secret = 'synthetic-business-body-not-permitted-in-outbox';
  try {
    await pool.query(`CREATE SCHEMA "${schemaName}"`);
    await pool.query(buildPostgresOutboxSchema('outbox', schemaName));
    await pool.query(buildPostgresOutboxSchema('outbox', schemaName));
    await pool.query(`CREATE TABLE ${businessTable} (id UUID PRIMARY KEY, body TEXT NOT NULL)`);
    const outbox = createPostgresOutbox({ pool, tableName: 'outbox', schemaName });

    const committed = request();
    let retained;
    const capture = await outbox.transaction(committed, async (tx) => {
      retained = tx;
      await tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [committed.transactionId, secret]);
      // A separate connection cannot observe either provisional write before COMMIT.
      assert.equal((await pool.query(`SELECT id FROM ${businessTable} WHERE id = $1`, [committed.transactionId])).rowCount, 0);
      assert.equal((await pool.query(`SELECT delivery_id FROM ${outboxTable} WHERE transaction_id = $1`, [committed.transactionId])).rowCount, 0);
      const additional = await tx.capture({ deliveryId: randomUUID(), occurredAt: committed.intent.occurredAt,
        kind: 'admin', result: 'success', resourceId: randomUUID() });
      assert.equal(additional.status, 'provisional');
      return 'business-value';
    });
    assert.equal(capture.status, 'committed');
    assert.equal(capture.receipts.length, 2);
    assert.equal(capture.value, 'business-value');
    assert.equal((await pool.query(`SELECT id FROM ${businessTable} WHERE id = $1`, [committed.transactionId])).rowCount, 1);
    const committedRows = await pool.query(`SELECT intent_json, content_hash FROM ${outboxTable} WHERE transaction_id = $1`, [committed.transactionId]);
    assert.equal(committedRows.rowCount, 2);
    assert.equal(JSON.stringify(committedRows.rows).includes(secret), false);
    assert.equal(committedRows.rows.every((row) => /^[a-f0-9]{64}$/u.test(row.content_hash)), true);
    await assert.rejects(retained.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [randomUUID(), 'late']),
      { code: 'AUDIT_OUTBOX_SCOPE_CLOSED' });

    const rolledBack = request();
    await assert.rejects(outbox.transaction(rolledBack, async (tx) => {
      await tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [rolledBack.transactionId, 'must-roll-back']);
      await tx.capture({ ...rolledBack.intent, deliveryId: randomUUID() });
      throw new Error(secret);
    }), (failure) => {
      assert.equal(failure.code, 'AUDIT_OUTBOX_WORK_FAILED');
      assert.equal(JSON.stringify(failure).includes(secret), false);
      return true;
    });
    assert.equal((await pool.query(`SELECT id FROM ${businessTable} WHERE id = $1`, [rolledBack.transactionId])).rowCount, 0);
    assert.equal((await pool.query(`SELECT delivery_id FROM ${outboxTable} WHERE transaction_id = $1`, [rolledBack.transactionId])).rowCount, 0);

    const replay = request();
    let businessExecutions = 0;
    const race = await Promise.all(Array.from({ length: 4 }, () => outbox.transaction(replay, async (tx) => {
      businessExecutions++;
      await tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [replay.transactionId, 'once']);
    })));
    assert.equal(businessExecutions, 1);
    assert.equal(race.filter((result) => result.status === 'committed').length, 1);
    assert.equal(race.filter((result) => result.status === 'already_committed').length, 3);
    assert.equal((await pool.query(`SELECT delivery_id FROM ${outboxTable} WHERE transaction_id = $1`, [replay.transactionId])).rowCount, 1);
    await assert.rejects(outbox.transaction({ ...replay, intent: { ...replay.intent, kind: 'delete' } }, () => assert.fail('Mismatched replay executed work')),
      { code: 'AUDIT_OUTBOX_IDENTITY_MISMATCH' });

    const ambiguous = request();
    const losesCommitAcknowledgement = {
      async connect() {
        const client = await pool.connect();
        return {
          async query(statement, values) {
            const result = await client.query(statement, values);
            if (statement === 'COMMIT') {
              // Fault injection occurs after a real server COMMIT, before the outbox
              // manager sees its acknowledgement. Its client is discarded below.
              client.connection.stream.destroy();
              throw new Error(secret);
            }
            return result;
          },
          release(destroyed) { client.release(destroyed); }
        };
      }
    };
    const uncertainOutbox = createPostgresOutbox({ pool: losesCommitAcknowledgement, tableName: 'outbox', schemaName });
    await assert.rejects(uncertainOutbox.transaction(ambiguous, (tx) => tx.query(
      `INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [ambiguous.transactionId, 'committed-before-lost-ack'])),
    (failure) => {
      assert.equal(failure.code, 'AUDIT_OUTBOX_COMMIT_UNKNOWN');
      assert.equal(failure.status, 'unknown');
      assert.equal(failure.cause, undefined);
      assert.equal(`${failure.message} ${failure.stack} ${JSON.stringify(failure)}`.includes(secret), false);
      return true;
    });
    // A fresh manager/client models recovery of capture state, not delivery replay.
    const restarted = createPostgresOutbox({ pool, tableName: 'outbox', schemaName });
    const reconciled = await restarted.reconcile(ambiguous);
    assert.equal(reconciled.status, 'committed');
    assert.equal(reconciled.receipts.length, 1);
    const noReplay = await restarted.transaction(ambiguous, () => assert.fail('Ambiguous committed work must not run twice'));
    assert.equal(noReplay.status, 'already_committed');
    assert.equal((await pool.query(`SELECT id FROM ${businessTable} WHERE id = $1`, [ambiguous.transactionId])).rowCount, 1);
    assert.equal((await restarted.reconcile(request())).status, 'not_observed');

    // A later statement error poisons PostgreSQL's transaction, and a caught host
    // error must still produce rollback rather than a successful capture receipt.
    const poisoned = request();
    await assert.rejects(outbox.transaction(poisoned, async (tx) => {
      await tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [poisoned.transactionId, 'rollback-after-error']);
      await tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [poisoned.transactionId, 'duplicate']).catch(() => {});
    }), { code: 'AUDIT_OUTBOX_STATEMENT_FAILED' });
    assert.equal((await pool.query(`SELECT id FROM ${businessTable} WHERE id = $1`, [poisoned.transactionId])).rowCount, 0);
    assert.equal((await pool.query(`SELECT delivery_id FROM ${outboxTable} WHERE transaction_id = $1`, [poisoned.transactionId])).rowCount, 0);

    const synchronous = request();
    let lateQuery;
    const synchronousResult = await outbox.transaction(synchronous, (tx) => {
      queueMicrotask(() => {
        lateQuery = tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`,
          [synchronous.transactionId, 'must-not-admit-after-sync-return']).catch((failure) => failure);
      });
      return 'synchronous-value';
    });
    assert.equal(synchronousResult.status, 'committed');
    assert.equal(synchronousResult.value, 'synchronous-value');
    assert.equal((await lateQuery).code, 'AUDIT_OUTBOX_SCOPE_CLOSED');
    assert.equal((await pool.query(`SELECT id FROM ${businessTable} WHERE id = $1`, [synchronous.transactionId])).rowCount, 0);
    assert.equal((await outbox.transaction(synchronous, () => assert.fail('Synchronous committed capture replayed'))).status, 'already_committed');

    // Configured capacity checks use an actual table lock, so racing producers
    // cannot both admit a new primary beyond the retained source quota.
    await pool.query(buildPostgresOutboxSchema('quota_outbox', schemaName));
    const quota = createPostgresOutbox({ pool, tableName: 'quota_outbox', schemaName,
      maxStoredEvents: 1, maxStoredBytes: 65536, statementTimeoutMs: 1000, lockTimeoutMs: 1000 });
    const groupedQuota = createPostgresOutbox({ pool, tableName: 'quota_outbox', schemaName, batchAdmission:true,
      maxStoredEvents: 1, maxStoredBytes: 65536, statementTimeoutMs: 1000, lockTimeoutMs: 1000 });
    const admissions = Array.from({ length: 4 }, request);
    let admittedWork = 0;
    const capacityRace = await Promise.allSettled(admissions.map((descriptor,i) => (i % 2 ? quota : groupedQuota).transaction(descriptor, async (tx) => {
      admittedWork++;
      await tx.query(`INSERT INTO ${businessTable} (id, body) VALUES ($1, $2)`, [descriptor.transactionId, 'capacity-admitted']);
    })));
    assert.equal(capacityRace.filter((result) => result.status === 'fulfilled').length, 1);
    assert.equal(admittedWork, 1);
    for (const rejected of capacityRace.filter((result) => result.status === 'rejected')) {
      assert.equal(rejected.reason.code, 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED');
    }
    const winner = admissions[capacityRace.findIndex((result) => result.status === 'fulfilled')];
    assert.equal((await groupedQuota.transaction(winner, () => assert.fail('Batched replay ran work'))).status, 'already_committed');
    await assert.rejects(groupedQuota.transaction(request(), () => assert.fail('Batched overflow ran work')),
      {code:'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED'});
    assert.equal((await quota.transaction(winner, () => assert.fail('Full-quota replay ran work'))).status, 'already_committed');
    assert.equal((await pool.query(`SELECT delivery_id FROM "${schemaName}"."quota_outbox"`)).rowCount, 1);

    await pool.query(buildPostgresOutboxSchema('byte_outbox', schemaName));
    const byteQuota = createPostgresOutbox({ pool, tableName: 'byte_outbox', schemaName, maxStoredBytes: 1 });
    await assert.rejects(byteQuota.transaction(request(), () => assert.fail('Byte-overflow work ran')),
      { code: 'AUDIT_OUTBOX_STORED_CAPACITY_EXCEEDED' });
    assert.equal((await pool.query(`SELECT delivery_id FROM "${schemaName}"."byte_outbox"`)).rowCount, 0);

    // Server-side statement and lock deadlines fail closed and roll back capture.
    await pool.query(buildPostgresOutboxSchema('timeout_outbox', schemaName));
    const timeBound = createPostgresOutbox({ pool, tableName: 'timeout_outbox', schemaName, statementTimeoutMs: 1000, lockTimeoutMs: 50 });
    await assert.rejects(timeBound.transaction(request(), (tx) => tx.query('SELECT pg_sleep($1)', [2])),
      { code: 'AUDIT_OUTBOX_STATEMENT_FAILED' });
    const holder = await pool.connect();
    try {
      await holder.query('BEGIN');
      await holder.query(`LOCK TABLE "${schemaName}"."timeout_outbox" IN ACCESS EXCLUSIVE MODE`);
      await assert.rejects(timeBound.transaction(request(), () => assert.fail('Locked transaction ran work')),
        { code: 'AUDIT_OUTBOX_TRANSACTION_FAILED' });
    } finally { await holder.query('ROLLBACK'); holder.release(); }
    assert.equal((await pool.query(`SELECT delivery_id FROM "${schemaName}"."timeout_outbox"`)).rowCount, 0);
  } finally {
    try { await pool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`); } finally { await pool.end(); }
  }
});
