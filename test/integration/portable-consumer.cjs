'use strict';

const process=require('node:process');
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes,randomUUID}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {mkdtempSync,writeFileSync,rmSync}=require('node:fs');
const {createRequire}=require('node:module');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {fixture}=require('./portable-fixtures');

if(process.env.AUDIT_INTEGRATION!=='1'||!process.argv[2])throw new Error('Supply an archive and disposable databases');
const temp=mkdtempSync(join(tmpdir(),'auditweaver-consumer-'));
process.once('exit',()=>rmSync(temp,{recursive:true,force:true}));
const manifest=join(temp,'package.json');
writeFileSync(manifest,'{"private":true}\n');
execFileSync(process.platform==='win32'?'npm.cmd':'npm',['install','--offline','--ignore-scripts','--no-fund','--no-audit',
  resolve(process.argv[2])],{cwd:temp,stdio:'pipe'});
const load=createRequire(manifest);
const api=load('auditweaver');
assert.equal(load.resolve('auditweaver'),join(temp,'node_modules/auditweaver/src/index.js'));

// Only borrow the harness's connection and isolated database cleanup. All
// schema creation, transactions and verification use the installed entry.
const {boundaries}=require('./retention-boundaries');
test('postgres installed retention boundaries',()=>require('./registry-fixture').postgres(
  ({options})=>boundaries(api,'Postgres',options),api));
const connections=(engine,name,admin,options,work)=>work(options);
for(const [engine,name] of Object.entries({mysql:'MySql',mariadb:'MariaDb',mssql:'MsSql',mongodb:'MongoDb'})) {
  const withStorage=work=>fixture(engine,async options=>{
    const key=randomBytes(32),streamId=randomUUID(),deliveryId=randomUUID();
    const outbox=api['create'+name+'Outbox'](options);
    const worker=api['create'+name+'OutboxWorker']({...options,integrityKey:key,keyId:'a',streamId,
      serviceName:'demo',retentionDays:30,retentionPolicyVersion:'v1'});
    try {
      if(engine==='mongodb'){
        await outbox.initialize();
        await worker.initialize();
      }else for(const part of ['','Outbox','OutboxWorker']){
        for(const statement of api['build'+name+part+'Schema']().split('\n-- auditweaver:batch\n')){
          if(engine==='mssql')await options.pool.request().batch(statement);
          else await options.pool.query(statement);
        }
      }
      assert.equal((await outbox.health()).captureReady,true);
      assert.equal((await worker.health()).workerReady,true);
      await work({options,worker,outbox,key,deliveryId});
    }finally {await worker.close();}
  },connections);
  test(engine+' installed retention boundaries',()=>withStorage(({options})=>boundaries(api,name,options)));
  test(engine+' installed consumer',()=>withStorage(async ({options,worker,outbox,key,deliveryId})=>{
      const descriptor={transactionId:randomUUID(),tenantId:randomUUID(),correlationId:randomUUID(),
        actor:{type:'service',id:randomUUID()},intent:{deliveryId,kind:'update',result:'success',occurredAt:new Date().toISOString()}};
      assert.equal((await outbox.transaction(descriptor,()=>{})).status,'committed');
      assert.equal((await worker.runOnce()).succeeded,1);
      assert.equal((await worker.reconcile(deliveryId)).status,'succeeded');
      const verified=await api['verify'+name+'Snapshot']({...options,keys:key});
      assert.equal(verified.valid,true);
      assert.equal(verified.checked,1);
  }));
}
