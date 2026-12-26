'use strict';

// Only use against the disposable PostgreSQL test cluster. The old package is
// supplied locally so the drill itself never downloads or runs install scripts.
const {Pool}=require('pg');
const {randomUUID:id,randomBytes}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {resolve}=require('node:path');
const assert=require('node:assert/strict');
const api=require('auditweaver');

async function main(){
  const container=process.env.AUDIT_TEST_CONTAINER;
  if (process.env.AUDIT_INTEGRATION!=='1'||!process.env.AUDIT_TEST_DB_PASSWORD||
    !/^[0-9a-f]{12,64}$/u.test(container||'')||!process.argv[2]) throw new Error();
  const old=require(resolve(process.argv[2]));
  const original='auditweaver_test',schemaName='restore_'+randomBytes(8).toString('hex');
  const config={host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',
    password:process.env.AUDIT_TEST_DB_PASSWORD,database:original,statement_timeout:10000,connectionTimeoutMillis:5000};
  const pool=new Pool(config);
  const run=(command,args,input)=>execFileSync('docker',['exec','-i',container,command,'-U','postgres',...args],
    {input,timeout:30000,stdio:['pipe','pipe','pipe']});
  const keys={v1:randomBytes(32),v2:randomBytes(32)};
  let created=false;
  const workerOptions={pool,schemaName,integrityKey:keys.v1,keyId:'v1',streamId:id(),serviceName:'upgrade',
    retentionDays:30,retentionPolicyVersion:'r1'};
  const request=()=>({actor:{type:'service',id:id()},correlationId:id(),transactionId:id(),tenantId:id(),
    intent:{deliveryId:id(),kind:'create',occurredAt:new Date().toISOString(),result:'success'}});
  try {
    await pool.query('CREATE SCHEMA '+schemaName);
    await pool.query(old.buildPostgresSchema('audit_events',schemaName));
    await pool.query(old.buildPostgresOutboxSchema('audit_outbox',schemaName));
    await pool.query(old.buildPostgresOutboxWorkerSchema({schemaName}));
    const outbox=old.createPostgresOutbox({pool,schemaName});
    const first=request(),second=request();
    await outbox.transaction(first,()=>{});
    const previous=old.createPostgresOutboxWorker(workerOptions);
    assert.equal((await previous.runOnce()).succeeded,1);
    await previous.close();
    await outbox.transaction(second,()=>{});
    await pool.query('BEGIN;'+api.buildPostgresOutboxMigration({schemaName,fromVersion:1})+'COMMIT;');
    const current=api.createPostgresOutboxWorker(workerOptions);
    assert.equal((await current.reconcile(first.intent.deliveryId)).status,'succeeded');
    assert.equal((await current.runOnce()).succeeded,1);
    await current.close();
    const third=request();
    await api.createPostgresOutbox({pool,schemaName}).transaction(third,()=>{});
    const rotated={...workerOptions,streamId:id(),integrityKey:keys.v2,keyId:'v2'};
    const worker=api.createPostgresOutboxWorker(rotated);
    assert.equal((await worker.runOnce()).succeeded,1);
    await worker.close();
    const before=await api.verifyPostgresSnapshot({pool,schemaName,keys});
    assert.deepEqual([before.valid,before.checked,before.streams],[true,3,2]);
    const dump=run('pg_dump',['-Fc','-n',schemaName,original]);
    run('createdb',[schemaName]);created=true;
    run('pg_restore',['--exit-on-error','--single-transaction','-d',schemaName],dump);
    const restored=new Pool({...config,database:schemaName});
    try {
      const compare=await api.verifyPostgresSnapshot({pool:restored,schemaName,keys,expectedDigest:before.sha256});
      assert.deepEqual(compare,before);
      const restart=api.createPostgresOutboxWorker({...rotated,pool:restored});
      assert.equal((await restart.reconcile(third.intent.deliveryId)).status,'succeeded');
      assert.equal((await restart.runOnce()).succeeded,0);
      await restart.close();
      console.log(JSON.stringify({upgrade:true,restore:true,replayDuplicates:0,...compare}));
    } finally { await restored.end(); }
  } finally {
    try {await pool.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');} finally {await pool.end();}
    if (created) run('dropdb',[schemaName]);
  }
}
main().catch(()=>{console.error('Upgrade or restore verification failed');process.exitCode=1;});
