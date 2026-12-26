'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createAuditLogger } = require('../../../src/logger');
const { createAuditContext } = require('../../../src/context');
const { PostgresAuditTransport, buildPostgresSchema } = require('../../../src/transports/postgres');
const { createPrismaAuditExtension } = require('../../../src/instrumentation/prisma');
const { observeMongoCollection } = require('../../../src/instrumentation/mongo');
const { verifyChain, verifyEvent } = require('../../../src/integrity');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
test('Concurrent Prisma/PostgreSQL and native MongoDB sources share one verified tenant-scoped audit destination', {
  skip: process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && (!selected.includes('postgres') || !selected.includes('mongodb'))),
  timeout: 120000
}, async () => {
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD, 'AUDIT_TEST_DB_PASSWORD is required');
  const { Pool } = require('pg');
  const { MongoClient } = require('mongodb');
  const { PrismaClient, Prisma } = require('./node_modules/.auditweaver-prisma-client');
  assert.equal(Prisma.prismaVersion.client, '6.19.3');
  const postgresPort = Number(process.env.AUDIT_POSTGRES_PORT || 15432);
  const password = process.env.AUDIT_TEST_DB_PASSWORD;
  const suffix = crypto.randomBytes(8).toString('hex');
  const businessSchema = `mixed_source_${suffix}`;
  const auditSchema = `mixed_audit_${suffix}`;
  const mongoDatabase = `mixed_source_${suffix}`;
  const pool = new Pool({ host: '127.0.0.1', port: postgresPort, user: 'postgres', password, database: 'auditweaver_test', max: 6 });
  const url = `postgresql://postgres:${encodeURIComponent(password)}@127.0.0.1:${postgresPort}/auditweaver_test?schema=${businessSchema}`;
  const original = new PrismaClient({ datasources: { db: { url } } });
  const mongo = new MongoClient(`mongodb://127.0.0.1:${Number(process.env.AUDIT_MONGODB_PORT || 12717)}`, { directConnection:true, serverSelectionTimeoutMS: 10000 });
  const key = crypto.randomBytes(32);
  const context = createAuditContext();
  const loggers = [];
  const secret = 'synthetic-mixed-source-secret-must-not-persist-in-audit';
  try {
    await pool.query(`CREATE SCHEMA "${auditSchema}"`);
    await pool.query(buildPostgresSchema('audit_events', auditSchema));
    try {
      execFileSync(process.execPath, [path.join(__dirname, 'node_modules/prisma/build/index.js'), 'db', 'push', '--schema',
        path.join(__dirname, 'schema.prisma'), '--skip-generate'], { cwd: __dirname,
        env: { ...process.env, DATABASE_URL: url, PRISMA_HIDE_UPDATE_MESSAGE: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch { throw new Error('Mixed-source Prisma fixture schema setup failed'); }
    await mongo.connect();
    const collection = mongo.db(mongoDatabase).collection('accounts');
    const transport = new PostgresAuditTransport({ client: pool, schemaName: auditSchema });
    const reports = [];
    const tenants = ['one', 'two'].map((id) => {
      // Separate tenant streams share one physical destination and signing key.
      const logger = createAuditLogger({ transport, integrityKey: key, serviceName: 'mixed-integration' });
      loggers.push(logger);
      const bound = context.bind(logger);
      const emit = (event) => bound.log(event);
      const prisma = original.$extends(createPrismaAuditExtension(emit, {
        clientVersion: Prisma.prismaVersion.client, models: ['Account'], excludedModels: ['AuditEvent', 'AuditOutbox'],
        sourceId: 'sql-source', captureReads: true, readSensitivity: 'restricted', onAuditError: (notice) => { reports.push(notice); }
      }));
      const observedMongo = observeMongoCollection(collection, {
        sourceId: 'mongo-source', allowedNamespaces: [collection.namespace],
        excludedNamespaces: [`${mongoDatabase}.audit_events`, `${mongoDatabase}.audit_outbox`],
        readSensitivity: 'restricted', emit, onAuditError: (notice) => { reports.push(notice); }
      });
      return { id, logger, bound, prisma, observedMongo, identity: {
        tenantId: `tenant-${id}`, actor: { type: 'user', id: `actor-${id}` }, correlationId: `correlation-${id}`
      } };
    });
    await Promise.all(tenants.map(({ id, identity, prisma, observedMongo }) => context.run(identity, async () => {
      await Promise.all([
        prisma.account.create({ data: { id, secret, label: 'created' } }),
        observedMongo.insertOne({ _id: id, secret, label: 'created' })
      ]);
      await Promise.all([
        prisma.account.update({ where: { id }, data: { label: 'updated' } }),
        observedMongo.updateOne({ _id: id }, { $set: { label: 'updated' } })
      ]);
      const errors = await Promise.allSettled([
        prisma.account.update({ where: { id: `missing-${id}` }, data: { secret } }),
        observedMongo.insertOne({ _id: id, secret })
      ]);
      assert.equal(errors[0].status, 'rejected');
      assert.equal(errors[0].reason.code, 'P2025');
      assert.equal(errors[1].status, 'rejected');
      assert.equal(errors[1].reason.code, 11000);
      const reads = await Promise.all([
        prisma.account.findUnique({ where: { id } }), observedMongo.findOne({ _id: id })
      ]);
      assert.equal(reads[0].secret, secret);
      assert.equal(reads[1].secret, secret);
      await Promise.all([
        prisma.account.delete({ where: { id } }), observedMongo.deleteOne({ _id: id })
      ]);
    })));
    assert.deepEqual(reports, []);
    for (const { logger, bound, identity } of tenants) {
      await context.run(identity, async () => {
        const records = await bound.query({ streamId: logger.streamId });
        assert.equal(records.length, 10);
        assert.equal(records.every((event) => event.tenantId === identity.tenantId && event.actor.id === identity.actor.id &&
          event.correlationId === identity.correlationId && event.operation.phase === 'statement'), true);
        assert.equal(records.filter((event) => event.operation.sourceId === 'sql-source').length, 5);
        assert.equal(records.filter((event) => event.operation.sourceId === 'mongo-source').length, 5);
        assert.equal(records.filter((event) => event.operation.result === 'error').length, 2);
        assert.equal(verifyChain(records, key, { expectedCheckpoint: logger.getCheckpoint() }).valid, true);
        await assert.rejects(bound.query({ tenantId: 'another-tenant' }), /cannot be supplied or overridden/);
      });
    }
    const all = await transport.query({ service: 'mixed-integration' });
    assert.equal(all.length, 20);
    assert.equal(all.every((event) => verifyEvent(event, key)), true);
    assert.equal(JSON.stringify(all).includes(secret), false);
    const raw = await pool.query(`SELECT event_json FROM "${auditSchema}"."audit_events"`);
    assert.equal(JSON.stringify(raw.rows).includes(secret), false);
  } finally {
    await original.$disconnect();
    for (const logger of loggers) await logger.close();
    try { await mongo.db(mongoDatabase).dropDatabase(); } finally { await mongo.close(); }
    try {
      await pool.query(`DROP SCHEMA IF EXISTS "${businessSchema}" CASCADE`);
      await pool.query(`DROP SCHEMA IF EXISTS "${auditSchema}" CASCADE`);
    } finally { await pool.end(); }
  }
});
