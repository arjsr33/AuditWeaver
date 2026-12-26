'use strict';

const test=require('node:test');
const assert=require('node:assert/strict');
const {EventEmitter}=require('node:events');
const {MySqlAuditTransport,MariaDbAuditTransport,MsSqlAuditTransport,buildMySqlSchema,buildMariaDbSchema}=require('../src/transports/sql');
const {createSqlStore}=require('../src/portable/sql-store');
const {tables}=require('../src/portable/shape');
const {buildSqlSchema}=require('../src/portable/sql-schema');
const {statements}=require('../src/portable/sql-statements');

for(const [family,Transport,build] of [['MySQL',MySqlAuditTransport,buildMySqlSchema],['MariaDB',MariaDbAuditTransport,buildMariaDbSchema]]) {
  test(family+' scoped schemas preserve callback conventions and bound purge limits',async()=>{
    const calls=[];
    const execute=async(text,args)=>{
      calls.push({text,args});
      const result={affectedRows:2};
      return family==='MySQL'?[result,[]]:result;
    };
    const tableName='events',databaseName='evidence';
    assert.equal(build({tableName,databaseName}),build(tableName,databaseName));
    assert.throws(()=>build({databaseName,schemaName:databaseName}),TypeError);
    assert.throws(()=>build({tableName,databaseName:'not.a.name'}),TypeError);
    for(const bad of [{pool:{}},{statementTimeoutMs:10},{lockTimeoutMs:0},{retentionDayz:3}]) {
      assert.throws(()=>new Transport({execute,...bad}));
    }
    const writer=new Transport({execute,tableName,databaseName});
    for(const bad of [{batchSize:2,limit:2},{limit:0},{batchSize:10001},{limit:1.1},{limit:'2'},{batch:1}]) {
      await assert.rejects(writer.purgeExpired(new Date(),bad));
    }
    const when=new Date('2026-01-01T12:00:00Z');
    assert.deepEqual(await writer.purgeExpired(when,{batchSize:2}),{deletedCount:2});
    assert.equal(calls.length,1);
    assert.match(calls[0].text,/DELETE FROM \x60evidence\x60\.\x60events\x60 .*LIMIT 2$/u);
    assert.deepEqual(calls[0].args,['2026-01-01 12:00:00.000']);
  });
}

test('SQL direct metadata honors SELECT and INSERT independently, requiring both identity indexes',async()=>{
  const columns=Object.keys(tables().audit.columns).map(colname=>({colname,can_read:0,can_write:1,txn:1}));
  const indexes=[{name:'PK',colname:'event_id'},{name:'seq',colname:'stream_id'},{name:'seq',colname:'sequence_number'}];
  const writer=new MySqlAuditTransport({execute:async text=>{
    if(text.includes('information_schema.COLUMNS'))return [columns];
    if(text.includes('information_schema.STATISTICS'))return [indexes];
    if(!text.includes('WHERE 1=0'))assert.fail('Unexpected SQL health query');
    return [[]];
  }});
  function project({ready,readReady,writeReady,identityKeys}) {return [ready,readReady,writeReady,identityKeys];}
  assert.deepEqual(project(await writer.health()),[false,false,true,true]);
  for(const c of columns)c.can_read=1;
  assert.deepEqual(project(await writer.health()),[true,true,true,true]);
  indexes[1].prefix_length=1;
  assert.deepEqual(project(await writer.health()),[false,false,false,false]);
  const missing=columns.pop().colname;
  assert.deepEqual((await writer.health()).missingColumns,[missing]);
  const offline=new MariaDbAuditTransport({execute:async()=>{throw new Error('unavailable');}});
  assert.deepEqual(project(await offline.health()),[false,false,false,false]);
});

test('MySQL checks out a guarded client and restores timeouts after operation failure',async()=>{
  const client=new EventEmitter();
  const sets=[];
  let release=0,destroy=0;
  client.release=()=>release++;
  client.destroy=()=>destroy++;
  client.execute=async({sql,timeout},args)=>{
    assert.equal(timeout,750);
    if(sql.startsWith('SELECT @@'))return [[{innodb_lock_wait_timeout:6,max_execution_time:5000}]];
    if(sql.startsWith('SET')) {sets.push(args);return [{}];}
    throw new Error('statement failed');
  };
  const store=new MySqlAuditTransport({pool:{getConnection:async()=>client},lockTimeoutMs:1201,statementTimeoutMs:750});
  await assert.rejects(store.query(),/statement failed/u);
  assert.deepEqual(sets,[[2,750],[6,5000]]);
  assert.equal(release,1);
  client.execute=async()=>{client.emit('error',new Error('socket closed'));return [[]];};
  await assert.rejects(store.query(),/SQL connection lost/u);
  assert.equal(destroy,1);
  assert.equal(release,1);
  assert.equal(client.listenerCount('error'),0);
});

test('SQL Server uses declared widths and per-request lock budgets',async()=>{
  const sql={NVarChar:n=>'nvarchar('+n+')',DateTime2:n=>'datetime2('+n+')',Int:'int',BigInt:'bigint',Bit:'bit',MAX:-1};
  const seen=[];
  const pool=Object.assign(new EventEmitter(),{
    request:({requestTimeout})=>({overrides:{requestTimeout},input:(name,type)=>seen.push([name,type]),query:async text=>{
      assert.match(text,/^SET LOCK_TIMEOUT 25;/u);
      assert.equal(requestTimeout,1000);
      assert.equal(pool.listenerCount('error'),1);
      return {recordset:[],rowsAffected:[0]};
    }})
  });
  const transport=new MsSqlAuditTransport({pool,sql,statementTimeoutMs:1000,lockTimeoutMs:25});
  await transport.query({eventType:'test.event',tenantId:'tenant'});
  assert.deepEqual(seen.slice(0,2),[['p0','nvarchar(200)'],['p1','nvarchar(255)']]);
  await transport.purgeExpired(new Date(),{limit:1});
  assert.equal(pool.listenerCount('error'),0);
});

test('SQL transaction cleanup never acknowledges a lost commit or rollback',async()=>{
  for(const fail of ['COMMIT','ROLLBACK']) {
    let destroyed=false;
    const client=Object.assign(new EventEmitter(),{
      query:async text=>{if(text===fail)throw new Error('socket');},
      destroy:()=>{destroyed=true;},release:()=>assert.fail('Lost transaction returned to pool')
    });
    const store=createSqlStore('mysql',{pool:{getConnection:async()=>client}});
    await assert.rejects(store.transaction(async()=>{if(fail==='ROLLBACK')throw new Error('fail');}),{status:'unknown'});
    assert.equal(destroyed,true);
  }
});

test('SQL transactional schemas and queue claims enforce engine-specific locking and bound payloads',async()=>{
  for(const engine of ['mysql','mariadb','mssql']) {
    const ms=engine==='mssql';
    const ddl=buildSqlSchema(engine,'outbox');
    assert.match(ddl,/audit_outbox_queue/u);
    assert.match(ddl,ms?/CREATE OR ALTER TRIGGER/u:/BEFORE UPDATE/u);
    const calls=[];
    const tx=statements(async(text,args)=>{calls.push({text,args});return {rows:[]};},tables(),{ms,maria:engine==='mariadb'});
    const cutoff=new Date();
    await tx.find('queue',{available_at:{lte:cutoff}},{lock:true,skipLocked:true,limit:32,order:['capture_order']});
    assert.match(calls[0].text,ms?/UPDLOCK, ROWLOCK, READPAST/u:/FOR UPDATE SKIP LOCKED/u);
    await tx.find('outbox',{transaction_id:'id'},{lock:true});
    assert.match(calls[1].text,ms?/DATALENGTH\(intent_json\)>8192/u:/OCTET_LENGTH\(intent_json\)>4096/u);
    await assert.rejects(tx.find('queue',{}, {order:['not_a_field']}),TypeError);
  }
});

test('SQL Server auto-rollback on deadlock is retryable only for the failed statement before commit',async()=>{
  const sql={ISOLATION_LEVEL:{READ_COMMITTED:2},Int:1,BigInt:2,Bit:3,NVarChar:()=>1,DateTime2:()=>2};
  const victim=()=>Object.assign(new Error('deadlock victim'),{number:1205});
  const pool={transaction:()=>({
    begin:async()=>{},rollback:async()=>{throw new Error('rollback already executed');},
    commit:async()=>{throw victim();},request:()=>({query:async()=>{throw victim();}})
  })};
  const store=createSqlStore('mssql',{sql,pool});
  await assert.rejects(store.transaction(tx=>tx.now()),{code:'AUDIT_STORE_BUSY'});
  await assert.rejects(store.transaction(async()=>{throw victim();}),{status:'unknown'});
  await assert.rejects(store.transaction(async()=>undefined),{status:'unknown'});
});
