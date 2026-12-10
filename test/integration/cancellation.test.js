'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {createPostgresOutbox,buildPostgresOutboxSchema}=require('../../src');
const enabled=process.env.AUDIT_INTEGRATION==='1' && (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));
test('real PostgreSQL abort rolls back business query and capture together and closes retained handles',{skip:!enabled,timeout:30000},async()=>{
  const {Pool}=require('pg');
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
  const pool=new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',password:process.env.AUDIT_TEST_DB_PASSWORD,database:'auditweaver_test',statement_timeout:3000,connectionTimeoutMillis:3000});
  const schemaName='stop_'+randomUUID().replaceAll('-','');
  try {
    await pool.query('CREATE SCHEMA '+schemaName);
    await pool.query(buildPostgresOutboxSchema('audit_outbox',schemaName));
    await pool.query('CREATE TABLE '+schemaName+'.biz (id int PRIMARY KEY)');
    const api=createPostgresOutbox({pool,schemaName,statementTimeoutMs:2000});
    const input={transactionId:randomUUID(),tenantId:randomUUID(),actor:{type:'user',id:randomUUID()},correlationId:randomUUID(),
      intent:{deliveryId:randomUUID(),kind:'create',result:'success',occurredAt:new Date().toISOString()}};
    const aborter=new AbortController();let late,started,finish;
    const ready=new Promise(done=>{started=done;});
    const work=api.transaction(input,async handle=>{
      late=handle;
      await handle.query('INSERT INTO '+schemaName+'.biz (id) VALUES ($1)',[1]);
      started();
      await new Promise(done=>{finish=done;});
    },{signal:aborter.signal});
    await ready;
    aborter.abort();
    await assert.rejects(work,{code:'AUDIT_OUTBOX_CANCELLED'});
    finish();
    assert.equal((await pool.query('SELECT * FROM '+schemaName+'.biz')).rowCount,0);
    assert.equal((await api.reconcile(input)).status,'not_observed');
    await assert.rejects(late.query('SELECT 1'),{code:'AUDIT_OUTBOX_SCOPE_CLOSED'});
    await assert.rejects(api.transaction(input,()=>assert.fail(),{signal:aborter.signal}),{code:'AUDIT_OUTBOX_CANCELLED'});
    assert.equal((await api.transaction(input,async handle=>handle.query('INSERT INTO '+schemaName+'.biz (id) VALUES ($1)',[1]))).status,'committed');
  } finally {try{await pool.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');}finally{await pool.end();}}
});
