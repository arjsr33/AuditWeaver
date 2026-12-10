'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { createPrismaAuditExtension } = require('../../../src/instrumentation/prisma');
const { createAuditLogger } = require('../../../src/logger');
const { createAuditContext } = require('../../../src/context');
const { MemoryAuditTransport } = require('../../../src/transports/memory');
const { verifyEvent } = require('../../../src/integrity');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
test('Prisma 6.19.3 / PostgreSQL: CRUD/read statement facts, rollback evidence, explicit bypasses and sanitized failures', {
  skip: process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && !selected.includes('postgres')), timeout: 120000
}, async () => {
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD, 'AUDIT_TEST_DB_PASSWORD is required');
  const { PrismaClient, Prisma } = require('./node_modules/.auditweaver-prisma-client');
  const { Pool } = require('pg');
  assert.equal(Prisma.prismaVersion.client, '6.19.3');
  const port = Number(process.env.AUDIT_POSTGRES_PORT || 15432);
  const password = process.env.AUDIT_TEST_DB_PASSWORD;
  const schema = `prisma_test_${crypto.randomBytes(8).toString('hex')}`;
  const url = `postgresql://postgres:${encodeURIComponent(password)}@127.0.0.1:${port}/auditweaver_test?schema=${schema}`;
  const pool = new Pool({ host: '127.0.0.1', port, user: 'postgres', password, database: 'auditweaver_test' });
  const original = new PrismaClient({ datasources: { db: { url } } });
  const transport = new MemoryAuditTransport();
  const key = crypto.randomBytes(32);
  const logger = createAuditLogger({ transport, integrityKey: key });
  const context = createAuditContext();
  const bound = context.bind(logger);
  const notices = [];
  const config = { clientVersion: Prisma.prismaVersion.client, models: ['Account', 'Entry'], excludedModels: ['AuditEvent', 'AuditOutbox'],
    onAuditError: async (notice) => { notices.push(notice); }, sourceId: 'prisma-qualification' };
  const prisma = original.$extends(createPrismaAuditExtension((event) => bound.log(event), config));
  const identity = { tenantId: 'tenant-prisma', actor: { type: 'user', id: 'actor-prisma' }, correlationId: 'correlation-prisma' };
  const secret = 'synthetic-prisma-secret-must-not-reach-audit';
  try {
    try {
      execFileSync(process.execPath, [path.join(__dirname, 'node_modules/prisma/build/index.js'), 'db', 'push', '--schema',
        path.join(__dirname, 'schema.prisma'), '--skip-generate'], { cwd: __dirname,
        env: { ...process.env, DATABASE_URL: url, PRISMA_HIDE_UPDATE_MESSAGE: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch { throw new Error('Prisma fixture schema setup failed'); }
    await context.run(identity, async () => {
      const created = await prisma.account.create({ data: { id: 'one', secret, label: 'first' } });
      assert.equal(created.secret, secret);
      const updated = await prisma.account.update({ where: { id: 'one' }, data: { label: 'updated' } });
      assert.equal(updated.label, 'updated');
      const deleted = await prisma.account.delete({ where: { id: 'one' } });
      assert.equal(deleted.id, 'one');
    });
    assert.deepEqual(transport.records.map((event) => event.operation.kind), ['create', 'update', 'delete']);

    // Default reads, raw SQL, bulk, upsert and excluded internals are deliberate gaps.
    let before = transport.records.length;
    await context.run(identity, async () => {
      await prisma.account.findMany();
      await prisma.account.createMany({ data: [{ id: 'bulk-one', secret, label: 'bulk' }, { id: 'bulk-two', secret, label: 'bulk' }] });
      await prisma.account.upsert({ where: { id: 'bulk-one' }, create: { id: 'bulk-one', secret, label: 'create' }, update: { label: 'upsert' } });
      assert.equal((await prisma.$queryRaw`SELECT 1 AS value`)[0].value, 1);
      await prisma.auditEvent.create({ data: { id: 'audit-one', secret } });
      await prisma.auditOutbox.create({ data: { id: 'outbox-one', secret } });
    });
    assert.equal(transport.records.length, before);

    // A nested write produces only its parent statement observation, not child coverage.
    await context.run(identity, async () => {
      await prisma.account.create({ data: { id: 'parent', secret, label: 'parent', entries: { create: { id: 'nested', secret } } } });
    });
    assert.equal(transport.records.length, before + 1);
    assert.equal(transport.records.at(-1).resource.type, 'Account');
    assert.ok(await original.entry.findUnique({ where: { id: 'nested' } }));

    const reads = original.$extends(createPrismaAuditExtension((event) => bound.log(event),
      { ...config, captureReads: true, readSensitivity: 'restricted' }));
    before = transport.records.length;
    await context.run(identity, async () => {
      await reads.account.findUnique({ where: { id: 'parent' } });
      await reads.account.findFirst();
      await reads.account.findMany({ cursor: { id: 'parent' }, take: 1 });
    });
    assert.equal(transport.records.length, before + 3);
    assert.equal(transport.records.slice(before).every((event) => event.operation.kind === 'read' && event.operation.sensitivity === 'restricted'), true);

    // Failed queries retain the driver's error for the business caller, without copying it.
    before = transport.records.length;
    await assert.rejects(context.run(identity, async () => {
      await prisma.account.update({ where: { id: 'missing' }, data: { secret } });
    }), { code: 'P2025' });
    assert.equal(transport.records.length, before + 1);
    assert.equal(transport.records.at(-1).operation.result, 'error');
    assert.equal(transport.records.at(-1).outcome.reasonCode, 'prisma_query_failed');

    // An observed successful statement can later roll back in an interactive transaction.
    before = transport.records.length;
    const rollback = new Error('explicit synthetic rollback');
    await assert.rejects(context.run(identity, async () => {
      await prisma.$transaction(async (transaction) => {
        await transaction.account.create({ data: { id: 'rolled-back', secret, label: 'rollback' } });
        throw rollback;
      });
    }), (error) => error === rollback);
    assert.equal(await original.account.findUnique({ where: { id: 'rolled-back' } }), null);
    assert.equal(transport.records.length, before + 1);
    assert.equal(transport.records.at(-1).operation.phase, 'statement');
    assert.equal(transport.records.at(-1).operation.result, 'success');
    assert.equal(transport.records.at(-1).operation.transactionId, undefined);

    // Batch rollback likewise cannot turn prior statement evidence into commit evidence.
    before = transport.records.length;
    await assert.rejects(context.run(identity, async () => {
      await prisma.$transaction([
        prisma.account.create({ data: { id: 'batch-rolled-back', secret, label: 'rollback' } }),
        prisma.account.update({ where: { id: 'missing-batch' }, data: { secret } })
      ]);
    }), { code: 'P2025' });
    assert.equal(await original.account.findUnique({ where: { id: 'batch-rolled-back' } }), null);
    assert.equal(transport.records.length, before + 2);
    assert.equal(transport.records.slice(before).every((event) => event.operation.phase === 'statement'), true);

    // Concurrent contexts are associated with facts at the emitter; no args supply identity.
    await Promise.all(['one', 'two'].map((id) => context.run({ tenantId: `tenant-${id}`, actor: { type: 'user', id: `actor-${id}` },
      correlationId: `correlation-${id}` }, async () => {
      await prisma.account.create({ data: { id: `concurrent-${id}`, secret, label: id } });
    })));
    for (const id of ['one', 'two']) {
      const events = transport.records.filter((event) => event.tenantId === `tenant-${id}`);
      assert.equal(events.length, 1);
      assert.equal(events[0].actor.id, `actor-${id}`);
      assert.equal(events[0].correlationId, `correlation-${id}`);
    }

    const failedSinkNotices = [];
    const failedSink = original.$extends(createPrismaAuditExtension(async () => { throw new Error('synthetic-private-audit-error'); },
      { ...config, onAuditError: (notice) => { failedSinkNotices.push(notice); } }));
    await assert.rejects(failedSink.account.create({ data: { id: 'business-created-before-audit-failure', secret, label: 'created' } }),
      { code: 'AUDIT_PRISMA_WRITE_FAILED' });
    assert.ok(await original.account.findUnique({ where: { id: 'business-created-before-audit-failure' } }));
    assert.equal(failedSinkNotices.length, 1);
    assert.equal(JSON.stringify(failedSinkNotices).includes('synthetic-private-audit-error'), false);
    assert.equal(transport.records.every((event) => verifyEvent(event, key)), true);
    assert.equal(transport.records.every((event) => event.operation.phase === 'statement'), true);
    assert.equal(JSON.stringify(transport.records).includes(secret), false);
    assert.deepEqual(notices, []);
  } finally {
    await original.$disconnect();
    try { await logger.close(); } finally {
      try { await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await pool.end(); }
    }
  }
});
