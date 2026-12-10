'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {buildPostgresSchema,PostgresAuditTransport}=require('../../src');
const enabled=process.env.AUDIT_INTEGRATION==='1' && (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));
test('PostgreSQL per-role health detects missing identity indexes and denies append/purge to a reader',{skip:!enabled,timeout:60000},async()=>{
  const {Pool}=require('pg');
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
  const pool=new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),database:'auditweaver_test',user:'postgres',password:process.env.AUDIT_TEST_DB_PASSWORD,connectionTimeoutMillis:5000,statement_timeout:5000});
  const schemaName='h_'+randomUUID().replaceAll('-',''), role='r_'+randomUUID().replaceAll('-','');
  const client=await pool.connect();
  try {
    const store=new PostgresAuditTransport({client,schemaName});
    assert.equal((await store.health()).tablePresent,false);
    await client.query('CREATE SCHEMA '+schemaName);
    await client.query(buildPostgresSchema('audit_events',schemaName));
    assert.equal((await store.health()).ready,true);
    await client.query('CREATE ROLE '+role);
    await client.query('GRANT USAGE ON SCHEMA '+schemaName+' TO '+role);
    await client.query('GRANT SELECT ON '+schemaName+'.audit_events TO '+role);
    await client.query('SET ROLE '+role);
    const health=await store.health();
    assert.equal(health.readable,true);assert.equal(health.writable,false);assert.equal(health.ready,false);
    assert.deepEqual(await store.query({tenantId:'tenant'}),[]);
    await assert.rejects(store.purgeExpired(),{code:'42501'});
    await client.query('RESET ROLE');
    await client.query('ALTER TABLE '+schemaName+'.audit_events DROP CONSTRAINT audit_events_stream_id_sequence_number_key');
    assert.equal((await store.health()).identityKeys,false);
  } finally {
    try {await client.query('RESET ROLE');await client.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');await client.query('DROP ROLE IF EXISTS '+role);}
    finally {client.release();await pool.end();}
  }
});
