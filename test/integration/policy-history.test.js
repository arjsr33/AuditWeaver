'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const {buildPostgresPolicySchema,createPostgresPolicyHistory} = require('../../src');
const enabled = process.env.AUDIT_INTEGRATION==='1' && (!process.env.AUDIT_INTEGRATION_DATABASES || process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));
test('PostgreSQL policy activation is immutable, authorized, replayable and reproducible after reload',{skip:!enabled,timeout:60000},async () => {
  const {Pool} = require('pg');
  assert.ok(process.env.AUDIT_TEST_DB_PASSWORD);
  const pool = new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),
    user:'postgres',database:'auditweaver_test',password:process.env.AUDIT_TEST_DB_PASSWORD,connectionTimeoutMillis:5000,statement_timeout:5000});
  const schemaName='p_'+randomUUID().replaceAll('-','');
  try {
    await pool.query('CREATE SCHEMA "'+schemaName+'"');
    await pool.query(buildPostgresPolicySchema({schemaName}));
    const open=()=>createPostgresPolicyHistory({pool,schemaName,authorize:(_,token)=>token==='admin'?'reviewer':false});
    const request={revisionId:randomUUID(),expectedRevision:0,reasonCode:'deploy',policy:{id:'policy',version:'v1',rules:[]}};
    await assert.rejects(open().activate(request,'user'),/denied/u);
    const receipts=await Promise.all([open().activate(request,'admin'),open().activate(request,'admin')]);
    assert.deepEqual(receipts[0],receipts[1]);
    await assert.rejects(open().activate({...request,reasonCode:'changed'},'admin'));
    await assert.rejects(open().activate({...request,revisionId:randomUUID()},'admin'));
    const next=await open().activate({...request,revisionId:randomUUID(),expectedRevision:1,policy:{...request.policy,version:'v2'}},'admin');
    assert.equal(next.revision,2);
    await assert.rejects(pool.query('DELETE FROM "'+schemaName+'".audit_policy_history'));
    const {registry,revisions}=await open().load('admin');
    assert.deepEqual(revisions.map(r=>r.revision),[1,2]);
    assert.equal(registry.evaluate({eventType:'x'}).policy.contentHash,next.contentHash);
  } finally {try {await pool.query('DROP SCHEMA IF EXISTS "'+schemaName+'" CASCADE');} finally {await pool.end();}}
});
