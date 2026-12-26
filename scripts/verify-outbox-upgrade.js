'use strict';

// Only use against the disposable PostgreSQL test cluster. The old package is
// supplied locally so the drill itself never downloads or runs install scripts.
const {Pool}=require('pg');
const {randomUUID:id,randomBytes}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {resolve}=require('node:path');
const assert=require('node:assert/strict');
// The optional second path is the installed CI archive. Keep the original
// one-path command available for local source-tree drills.
const api=process.argv[3]?require(resolve(process.argv[3])):require('auditweaver');

async function main(){
  const container=process.env.AUDIT_TEST_CONTAINER;
  if (process.env.AUDIT_INTEGRATION!=='1'||!process.env.AUDIT_TEST_DB_PASSWORD||
    !/^[0-9a-f]{12,64}$/u.test(container||'')||!process.argv[2]) throw new Error();
  const old=require(resolve(process.argv[2]));
  const from=require(resolve(process.argv[2],'package.json')).version;
  const migrate=from.startsWith('0.0.');
  console.log('PostgreSQL upgrade and restore from auditweaver@'+from);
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
    await pool.query(old.buildPostgresLifecycleSchema({schemaName}));
    const definition={eventType:'record.viewed',version:'v1',action:'view',kind:'read',results:['success'],
      classification:'data_access',severity:'medium',purposeCode:'accountability',jurisdictions:['gdpr'],
      resourceType:'record',retention:{days:15,policyVersion:'r1'}};
    const registry=lib=>migrate?{}:{eventRegistry:lib.createOutboxEventRegistry([definition])};
    const outbox=old.createPostgresOutbox({pool,schemaName,...registry(old)});
    const first=request(),second=request();
    if (!migrate) for (const input of [first,second]) Object.assign(input.intent,{kind:'read',sensitivity:'restricted',resourceId:id(),
      eventType:definition.eventType,definitionVersion:definition.version});
    await outbox.transaction(first,()=>{});
    const previous=old.createPostgresOutboxWorker({...workerOptions,...registry(old)});
    assert.equal((await previous.runOnce()).succeeded,1);
    await previous.close();
    await outbox.transaction(second,()=>{});
    const hold={tenantId:first.tenantId,holdId:id(),reasonCode:'review',policyVersion:'r1'};
    const lifecycle=(lib,db)=>lib.createPostgresLifecycle({pool:db,schemaName,
      authorize:scope=>scope.tenantId===hold.tenantId,verify:event=>lib.verifyEvent(event,keys)});
    const placed=await lifecycle(old,pool).placeHold(hold,{});
    const evidence='SELECT record_id, evidence_json FROM '+schemaName+'.audit_lifecycle ORDER BY record_id';
    const historical=(await pool.query(evidence)).rows;
    assert.equal(historical.length,1);
    if (migrate && process.argv[3]) {
      // Review the installed CLI output against the original builders before
      // exercising it on the isolated copy. Each preview owns its transaction.
      for (const [target,build] of [['migrate-outbox',api.buildPostgresOutboxMigration],
        ['migrate-lifecycle',api.buildPostgresLifecycleMigration]]) {
        const sql=execFileSync(process.execPath,[resolve(process.argv[3],'bin/auditweaver.js'),
          'schema',target,'--schema',schemaName],{encoding:'utf8'}).trim();
        assert.equal(sql,'BEGIN ISOLATION LEVEL READ COMMITTED;\n'+build({schemaName,fromVersion:1})+'\nCOMMIT;');
        await pool.query(sql);
      }
    } else if (migrate) {
      const client=await pool.connect();
      try {
        await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
        await client.query(api.buildPostgresOutboxMigration({schemaName,fromVersion:1}));
        await client.query(api.buildPostgresLifecycleMigration({schemaName,fromVersion:1}));
        await client.query('COMMIT');
      } finally {client.release(true);}
    }
    assert.deepEqual(await lifecycle(api,pool).placeHold(hold,{}),placed);
    assert.deepEqual((await pool.query(evidence)).rows,historical);
    const upgraded=api.createPostgresOutbox({pool,schemaName,...registry(api)});
    for (const input of [first,second]) {
      assert.equal((await upgraded.reconcile(input)).status,'committed');
      await upgraded.transaction(input,()=>assert.fail('Business operation ran twice'));
    }
    const current=api.createPostgresOutboxWorker({...workerOptions,...registry(api)});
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
      assert.deepEqual((await restored.query(evidence)).rows,historical);
      assert.equal((await lifecycle(api,restored).releaseHold({...hold,reasonCode:'review_complete'},{})).kind,'release');
      const restart=api.createPostgresOutboxWorker({...rotated,pool:restored,...registry(api)});
      assert.equal((await restart.reconcile(third.intent.deliveryId)).status,'succeeded');
      assert.equal((await restart.runOnce()).succeeded,0);
      await restart.close();
      console.log(JSON.stringify({from,migrated:migrate,holdPreserved:true,upgrade:true,restore:true,replayDuplicates:0,...compare}));
    } finally { await restored.end(); }
  } finally {
    try {await pool.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');} finally {await pool.end();}
    if (created) run('dropdb',[schemaName]);
  }
}
main().catch(()=>{console.error('Upgrade or restore verification failed');process.exitCode=1;});
