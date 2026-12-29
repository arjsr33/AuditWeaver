'use strict';

// Seed real canonical v3 sources in a private schema. This measures the startup
// scan, not capture throughput. No connection string or caller-provided SQL.
const {randomBytes, randomUUID:id} = require('node:crypto');
const {performance} = require('node:perf_hooks');
const assert = require('node:assert/strict');
const {Pool} = require('pg');
const api = require('auditweaver');
const {prepareTransaction, preparedEnvelope} = require('../src/delivery/postgres-outbox');

async function benchmark() {
  assert.equal(process.env.AUDIT_DISPOSABLE,'YES');
  const pool = new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    database:'auditweaver_test',user:'postgres',password:process.env.AUDIT_TEST_DB_PASSWORD,statement_timeout:30000});
  const schemaName = 'aw_probe_'+randomBytes(8).toString('hex');
  const first = {eventType:'item.created',version:'v1',action:'create',kind:'create',classification:'general',
    severity:'medium',results:['success'],jurisdictions:[],retention:{days:30,policyVersion:'r1'},purposeCode:'operations'};
  const eventRegistry = api.createOutboxEventRegistry([first,{...first,version:'v2'}]);
  const options = {pool,schemaName,streamId:id(),keyId:'a',integrityKey:randomBytes(32),serviceName:'example',
    eventRegistry,retentionMode:'registry-only',maxEvents:32};
  const count = 10001;
  const measurements = [];
  const workers = [];
  const make = overrides => {
    const worker = api.createPostgresOutboxWorker({...options,...overrides});
    workers.push(worker);
    return worker;
  };
  const record = async (worker,status,checked) => {
    const start=performance.now();
    const h=await worker.health();
    measurements.push({status:h.registryStatus,checked:h.registryChecked,ms:Math.round(performance.now()-start)});
    assert.equal(h.registryStatus,status);
    assert.equal(h.registryChecked,checked);
    assert.equal(h.ready,status==='compatible');
  };
  try {
    await pool.query('CREATE SCHEMA '+schemaName);
    await pool.query(api.buildPostgresSchema('audit_events',schemaName));
    await pool.query(api.buildPostgresOutboxSchema('audit_outbox',schemaName));
    await pool.query(api.buildPostgresOutboxWorkerSchema({schemaName}));
    const full=make({registryScanLimit:count});
    await record(full,'compatible',0);
    for (let i=0; i<count; i+=250) {
      const columns=[[],[],[],[]];
      for(let j=i;j<Math.min(count,i+250);j++) {
        const tx=prepareTransaction({transactionId:id(),tenantId:id(),actor:{type:'user',id:id()},correlationId:id(),
          intent:{deliveryId:id(),kind:'create',eventType:first.eventType,definitionVersion:j===count-1?'v2':'v1',
            result:'success',occurredAt:new Date().toISOString()}},eventRegistry);
        const {contentHash,content}=preparedEnvelope(tx,tx.intent,true,undefined,eventRegistry);
        [tx.intent.deliveryId,tx.transactionId,contentHash,content].forEach((x,k)=>columns[k].push(x));
      }
      await pool.query('INSERT INTO '+schemaName+'.audit_outbox(delivery_id,transaction_id,content_hash,intent_json,is_primary) '+
        'SELECT *,true FROM unnest($1::uuid[],$2::uuid[],$3::text[],$4::text[])',columns);
    }
    await record(make({}),'incomplete',10000);
    await record(make({registryScanLimit:count,eventRegistry:api.createOutboxEventRegistry([first])}),'incompatible',count);
    await record(full,'compatible',count);
    assert.equal((await full.metrics()).attempts,0);
    const start=performance.now();
    const result=await full.runOnce();
    const deliveryMs=Math.round(performance.now()-start);
    assert.equal(result.succeeded,32);
    const snapshot=await api.verifyPostgresSnapshot({pool,schemaName,keys:{a:options.integrityKey}});
    assert.equal(snapshot.valid,true);
    assert.equal(snapshot.checked,32);
    console.log(JSON.stringify({node:process.version,count,measurements,deliveryMs,verified:snapshot.checked}));
  } finally {
    try {
      await Promise.all(workers.map(worker=>worker.close()));
      await pool.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');
    } finally { await pool.end(); }
  }
}

benchmark().catch(()=>{console.error('Registry benchmark failed');process.exitCode=1;});
