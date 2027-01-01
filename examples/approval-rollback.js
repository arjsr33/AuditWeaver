'use strict';
// Run only against an isolated PostgreSQL database. This walkthrough owns
// exactly one random schema. Use a durable key and stream in your service.
const assert = require('node:assert/strict');
const {randomUUID, randomBytes} = require('node:crypto');
const {verifyChain} = require('auditweaver/core');
const {buildPostgresSchema, buildPostgresOutboxSchema, buildPostgresOutboxWorkerSchema,
  PostgresAuditTransport, createPostgresOutbox, createPostgresOutboxWorker} = require('auditweaver/postgres');

async function runDemo(pool) {
  const schemaName = 'demo_' + randomBytes(10).toString('hex');
  const documents = schemaName + '.documents';
  const tenantId = randomUUID(), id = randomUUID(), streamId = randomUUID(), key = randomBytes(32);
  const outbox = createPostgresOutbox({pool,schemaName});
  const history = new PostgresAuditTransport({client:pool,schemaName});
  const worker = createPostgresOutboxWorker({pool,schemaName,streamId,integrityKey:key,keyId:'demo',
    serviceName:'approvals',retentionDays:7,retentionPolicyVersion:'demo-v1'});
  const command = {tenantId, actor:{type:'user',id:randomUUID()}, correlationId:randomUUID(),
    transactionId:randomUUID(), intent:{deliveryId:randomUUID(),kind:'update',result:'success',
      resourceId:id,occurredAt:new Date().toISOString()}};
  let updated = 0;
  async function approve(forceRollback) {
    return outbox.transaction(command, async tx => {
      const result = await tx.query(`UPDATE ${documents} SET status='approved'
        WHERE tenant_id=$1 AND id=$2 AND status='pending'`,[tenantId,id]);
      if (result.rowCount !== 1) throw new Error('Document unavailable');
      updated++;
      if (forceRollback) throw new Error('Simulated failure after update');
    });
  }
  async function check(status, intents) {
    const result = await pool.query(`SELECT status FROM ${documents} WHERE tenant_id=$1 AND id=$2`,[tenantId,id]);
    assert.equal(result.rows[0].status,status);
    assert.equal((await pool.query(`SELECT delivery_id FROM ${schemaName}.audit_outbox`)).rowCount,intents);
  }
  await pool.query('CREATE SCHEMA ' + schemaName);
  try {
    await pool.query(buildPostgresSchema('audit_events',schemaName));
    await pool.query(buildPostgresOutboxSchema('audit_outbox',schemaName));
    await pool.query(buildPostgresOutboxWorkerSchema({schemaName}));
    await pool.query(`CREATE TABLE ${documents}(tenant_id uuid,id uuid,status text,PRIMARY KEY (tenant_id,id))`);
    await pool.query(`INSERT INTO ${documents} VALUES($1,$2,'pending')`,[tenantId,id]);
    await assert.rejects(approve(true),{code:'AUDIT_OUTBOX_WORK_FAILED'});
    assert.equal(updated,1);
    await check('pending',0);
    assert.equal((await worker.runOnce()).succeeded,0);
    assert.equal((await history.query({tenantId})).length,0);
    await approve(false);
    assert.equal(updated,2);
    await check('approved',1);
    assert.equal((await worker.runOnce()).succeeded,1);
    assert.equal((await worker.runOnce()).succeeded,0);
    const events = await history.query({tenantId,streamId});
    assert.equal(events.length,1);
    assert.equal(events[0].resource.id,id);
    assert.equal(verifyChain(events,key).valid,true);
    return {rollback:{status:'pending',intents:0,events:0},commit:{status:'approved',intents:1,verified:1}};
  } finally {
    try { await worker.close(); }
    finally { await pool.query('DROP SCHEMA ' + schemaName + ' CASCADE'); }
  }
}
module.exports = {runDemo};
if (require.main === module) {
  if (process.env.AUDIT_DISPOSABLE !== 'YES') throw new Error('Use an isolated test database and set AUDIT_DISPOSABLE=YES');
  const {Pool} = require('pg');
  const pool = new Pool();
  runDemo(pool).then(console.log).catch(() => {
    console.error('Demo failed. Check the disposable PostgreSQL connection and schema privileges.');
    process.exitCode = 1;
  }).finally(() => pool.end());
}
