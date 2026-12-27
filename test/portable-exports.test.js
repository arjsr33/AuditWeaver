'use strict';

const test=require('node:test');
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {resolve}=require('node:path');
const {randomBytes,randomUUID}=require('node:crypto');
const api=require('auditweaver');

test('offline DDL CLI mirrors all twelve SQL builders and rejects mixed namespaces',()=>{
  for(const [engine,name] of Object.entries({mysql:'MySql',mariadb:'MariaDb',mssql:'MsSql'})) {
    for(const [part,suffix] of Object.entries({outbox:'Outbox',worker:'OutboxWorker',policy:'Policy',lifecycle:'Lifecycle'})) {
      const build=api['build'+name+suffix+'Schema'];
      const sql=execFileSync(process.execPath,[resolve(__dirname,'../bin/auditweaver.js'),'schema',engine+'-'+part],{encoding:'utf8'});
      assert.equal(sql.trim(),build().trim());
      assert.throws(()=>build({schemaName:'a',databaseName:'b'}));
      assert.throws(()=>build({schemaName:'invalid name'}));
      assert.throws(()=>build({misspelled:true}));
    }
  }
});

test('new configuration surfaces reject inactive settings before accessing any driver',async()=>{
  const extras={retentionDayz:10};
  for(const name of ['MySql','MariaDb','MsSql','MongoDb']) {
    for(const suffix of ['PolicyHistory','Outbox','OutboxWorker','TransactionSigner','Lifecycle']) {
      assert.throws(()=>api['create'+name+suffix](extras),/unsupported option/iu);
    }
    assert.throws(()=>api['createPolicyBound'+name+'Outbox'](extras),/unsupported option/iu);
    assert.throws(()=>api['validate'+name+'AuditConfig']({}));
    await assert.rejects(api['check'+name+'Readiness'](extras),/unsupported option/iu);
    await assert.rejects(api['verify'+name+'Snapshot'](extras),/unsupported option/iu);
    await assert.rejects(api['capture'+name+'ContinuityReference'](extras),/unsupported option/iu);
    const bogus={valid:true,engine:name,version:1,tables:{}};
    assert.throws(()=>api['compare'+name+'ContinuityReferences'](bogus,bogus));
  }
  const pool={getConnection(){assert.fail('offline validation used a connection');}};
  const worker={pool,integrityKey:randomBytes(32),keyId:'a',streamId:randomUUID(),serviceName:'test',
    retentionDays:14,retentionPolicyVersion:'v1'};
  assert.equal(api.validateMySqlAuditConfig({capture:{pool},worker}).worker,true);
  assert.throws(()=>api.validateMySqlAuditConfig({capture:{pool,tableName:'other'},worker}));
  assert.throws(()=>api.validateMySqlAuditConfig({capture:{pool},policyCapture:{pool}}));
  assert.throws(()=>api.validateMariaDbAuditConfig({worker:{...worker,registryTable:'other'}}));
  for(const extra of [{maxStoredBytes:0},{maxStoredEvents:Infinity},{statementTimeoutMs:NaN},{lockTimeoutMs:0}]) {
    assert.throws(()=>api.createMariaDbOutbox({pool,...extra}));
  }
});

test('unreachable database checks return explicit false readiness without leaking driver errors',async()=>{
  const unavailable={async getConnection(){throw new Error('synthetic-private-driver-message');}};
  for(const name of ['MySql','MariaDb'])assert.deepEqual(await api['check'+name+'Readiness']({pool:unavailable}),
    {ready:false,captureReady:false,workerReady:false,reachable:false,readReady:false,writeReady:false});
});

test('builder and lifecycle aliases select the same controls and reject ambiguity',()=>{
  for(const name of ['MySql','MariaDb','MsSql']){
    for(const kind of ['Outbox','Policy']){
      const build=api['build'+name+kind+'Schema'];
      const config={[kind.toLowerCase()+'TableName']:'custom'};
      assert.equal(build({tableName:'custom'}),build(config));
      assert.throws(()=>build({...config,tableName:'custom'}),/one table name/u);
    }
  }
  const config={pool:{getConnection(){}},authorize:()=>false,verify:()=>false};
  assert.ok(api.createMySqlLifecycle({...config,timeoutMs:100}));
  assert.throws(()=>api.createMySqlLifecycle({...config,timeoutMs:0}),/timeout/u);
  assert.throws(()=>api.createMySqlLifecycle({...config,statementTimeoutMs:1,timeoutMs:1}),/one statement timeout/u);
});
