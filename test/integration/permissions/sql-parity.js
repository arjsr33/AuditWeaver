'use strict';

const assert=require('node:assert/strict');
const {randomBytes,randomUUID}=require('node:crypto');
const {createSqlStore,buildSqlSchema}=require('../../../src/portable/sql-store');
const direct=require('../../../src/transports/sql');
const api=require('auditweaver');

// Each invocation provisions an isolated database and non-owner logins for six scopes.
// Do not surface driver errors from account provisioning in CI output.
async function sqlPermissions(engine,{pool,sql,rootOptions}) {
  const ms=engine==='mssql',maria=engine==='mariadb';
  const label=ms?'MsSql':maria?'MariaDb':'MySql';
  const driver=ms?sql:require(maria?'mariadb':'mysql2/promise');
  const id='aw_'+randomBytes(6).toString('hex');
  const database=id+'_roles';
  const db=ms?'['+database+']':'\x60'+database+'\x60';
  const sessions=[],users=[],roles=[];
  const query=(client,statement)=>ms?client.request().batch(statement):client.query(statement);
  const open=async(config={})=>{
    const opts={...rootOptions,database,...config};
    const conn=ms?await new driver.ConnectionPool(opts).connect():driver.createPool(opts);
    sessions.push(conn);
    return conn;
  };
  const grantLock=maria?'SELECT':'SELECT, UPDATE';
  const grants={
    writer:{audit_events:'INSERT'},
    auditor:{audit_events:'SELECT'},
    producer:{audit_outbox:'SELECT, INSERT',audit_outbox_queue:'INSERT'},
    delivery:{audit_events:'SELECT, INSERT',audit_outbox:'SELECT',audit_outbox_queue:'SELECT, INSERT, DELETE, UPDATE',
      outbox_progress:'SELECT, INSERT, UPDATE',outbox_streams:'SELECT, INSERT, UPDATE'},
    policy_admin:{audit_policy_history:'SELECT, INSERT'},
    lifecycle:{audit_events:'SELECT, DELETE',audit_lifecycle:'SELECT, INSERT',audit_outbox:'SELECT, DELETE',
      audit_outbox_queue:'SELECT',outbox_progress:'SELECT, DELETE',outbox_streams:'SELECT'}
  };
  if(!ms) {
    Object.assign(grants.producer,{audit_outbox_checks:'EXECUTE',audit_outbox_lock:grantLock});
    Object.assign(grants.delivery,{audit_outbox_checks:'EXECUTE',outbox_streams_lock:grantLock});
    grants.policy_admin.audit_policy_history_lock=grantLock;
    grants.lifecycle.audit_lifecycle_lock=grantLock;
    grants.lifecycle.audit_outbox_lock=grantLock;
  }
  const capabilities={
    writer:[false,true,false,false],auditor:[true,false,false,false],producer:[false,false,true,false],
    delivery:[true,true,false,true],policy_admin:[false,false,false,false],lifecycle:[true,false,false,false]
  };
  const rolePools={},stores={};
  let created=false;
  try {
    await query(pool,'CREATE DATABASE '+db);
    created=true;
    if(ms) {
      await query(pool,'ALTER DATABASE '+db+' SET READ_COMMITTED_SNAPSHOT ON');
      await query(pool,'ALTER DATABASE '+db+' SET ALLOW_SNAPSHOT_ISOLATION OFF');
    }
    let admin=await open();
    await query(admin,direct['build'+label+'Schema']());
    for(const part of ['outbox','worker','policy','lifecycle']) {
      for(const batch of buildSqlSchema(engine,part).split('\n-- auditweaver:batch\n'))await query(admin,batch);
    }

    // Readiness checks must not run the queued action, even as a test probe.
    async function checkWorker(client,expected) {
      const input=ms?{pool:client,sql}:{pool:client,databaseName:database};
      const state=await api['check'+label+'Readiness'](input);
      assert.equal(state.readReady,true);
      assert.equal(state.writeReady,true);
      assert.equal(state.workerReady,expected);
      const worker=api['create'+label+'OutboxWorker']({...input,integrityKey:randomBytes(32),keyId:'a',
        serviceName:'permission',streamId:randomUUID(),retentionDays:1,retentionPolicyVersion:'v1'});
      try {
        assert.deepEqual(await worker.health(),{reachable:true,workerReady:expected,ready:expected});
      } finally {await worker.close();}
      return state;
    }
    if(ms) {
      // GN-07. RCSI is not the qualified locking mode. Successful direct
      // reads and independent capture remain available without snapshots.
      const unsupported=await checkWorker(admin,false);
      assert.equal(unsupported.captureReady,true);
      assert.equal(unsupported.snapshotReady,false);
      assert.equal(unsupported.ready,false);
      await admin.close();
      sessions.pop();
      await query(pool,'ALTER DATABASE '+db+' SET READ_COMMITTED_SNAPSHOT OFF');
      admin=await open();
      assert.equal((await checkWorker(admin,true)).snapshotReady,false);
      await query(pool,'ALTER DATABASE '+db+' SET ALLOW_SNAPSHOT_ISOLATION ON');
      assert.equal((await checkWorker(admin,true)).snapshotReady,true);
      const createIndex='CREATE UNIQUE INDEX aw_primary_tx ON dbo.audit_outbox(transaction_id) WHERE is_primary=';
      await query(admin,'DROP INDEX aw_primary_tx ON dbo.audit_outbox');
      await query(admin,createIndex+'0');
      assert.equal((await checkWorker(admin,false)).captureReady,false);
      await query(admin,'DROP INDEX aw_primary_tx ON dbo.audit_outbox');
      await query(admin,createIndex+'1');
      assert.equal((await checkWorker(admin,true)).captureReady,true);
    }
    async function grant(table,privileges,recipient) {
      await query(admin,'GRANT '+privileges+' ON '+(ms?'OBJECT::dbo.['+table+']':
        (table==='audit_outbox_checks'?'PROCEDURE ':'')+db+'.\x60'+table+'\x60')+' TO '+recipient);
    }
    for(const [role,access] of Object.entries(grants)) {
      const user=id+'_'+role,password='Aw_'+randomBytes(24).toString('hex')+'!';
      try {
        if(ms)await pool.request().input('login',sql.NVarChar(128),user).input('secret',sql.NVarChar(128),password)
          .query("DECLARE @stmt nvarchar(max)=N'CREATE LOGIN '+QUOTENAME(@login)+N' WITH PASSWORD='+QUOTENAME(@secret,''''); EXEC sys.sp_executesql @stmt;");
        else await pool.query("CREATE USER '"+user+"'@'%' IDENTIFIED BY ?",[password]);
        users.push(user);
        if(ms)await query(admin,'CREATE USER ['+user+'] FOR LOGIN ['+user+']');
      } catch {assert.fail('Unable to provision '+label+' role '+role);}
      for(const [table,privileges] of Object.entries(access)) {
        await grant(table,privileges,ms?'['+user+']':"'"+user+"'@'%'");
      }
      if(ms&&['producer','delivery'].includes(role))await query(admin,'GRANT VIEW DEFINITION ON OBJECT::dbo.audit_outbox TO ['+user+']');
      const client=rolePools[role]=await open({user,password});
      const opts={pool:client,sql,statementTimeoutMs:10000,lockTimeoutMs:2000};
      const store=stores[role]=createSqlStore(engine,opts);
      const state=await store.readiness();
      assert.equal(state.reachable,true,label+' '+role);
      assert.deepEqual([state.readReady,state.writeReady,state.captureReady,state.workerReady],capabilities[role],label+' '+role);
      if(ms)assert.equal(state.snapshotReady,capabilities[role][0],label+' snapshot read for '+role);
      if(role==='writer'||role==='auditor') {
        if(!ms)delete opts.sql;
        const health=await new direct[label+'AuditTransport'](opts).health();
        assert.equal(health.ready,role==='auditor');
        assert.equal(health.readReady,role==='auditor');
        assert.equal(health.writeReady,role==='writer');
      }
    }
    const delivery_id=randomUUID(),transaction_id=randomUUID();
    // Host-owned transactions may have read before another producer committed.
    // A stale snapshot must not undercount storage or overlook a replay.
    const external=ms?rolePools.producer.transaction():await rolePools.producer.getConnection();
    try {
      if(ms)await external.begin(sql.ISOLATION_LEVEL.SNAPSHOT);
      else {
        await external.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        await external.beginTransaction();
      }
      await query(external,'SELECT COUNT(*) AS tally FROM audit_outbox');
      await stores.producer.transaction(async tx=>{
        await tx.lock('capture');
        await tx.enqueue({delivery_id,transaction_id,is_primary:true,content_hash:'a'.repeat(64),intent_json:'{}',
          intent_bytes:2,captured_at:await tx.now()});
      });
      await stores.producer.transaction(async tx=>{
        await tx.lock('capture');
        const [source]=await tx.find('outbox',{transaction_id});
        assert.equal(source?.delivery_id,delivery_id,'Replay observed through current read');
        assert.deepEqual(await tx.totals(),{events:1,bytes:2},'Storage totals observed through current read');
      },{external});
    } finally {
      try {await external.rollback();}
      finally {if(!ms)await external.release();}
    }
    if(!ms) {
      // GN-04. Exercise both inherited privileges and escaped schema names.
      // The negative fixture differs only by queue DELETE. Confirm each
      // effective permission on the server and leave the delivery untouched.
      for(const mode of ['missing','inherited','escaped']) {
        const user=id+'_'+mode,password='Aw_'+randomBytes(24).toString('hex')+'!';
        const login="'"+user+"'@'%'";
        const role=id+'_worker';
        const recipient=mode==='inherited'?role:login;
        try {
          await pool.query('CREATE USER '+login+' IDENTIFIED BY ?',[password]);
          users.push(user);
          if(mode==='inherited') {
            await query(pool,'CREATE ROLE '+role);
            roles.push(role);
          }
          for(const [table,privileges] of Object.entries(grants.delivery)) {
            const scope=table==='audit_outbox_queue'&&mode!=='inherited'?privileges.replace('DELETE, ',''):privileges;
            await grant(table,scope,recipient);
          }
          if(mode==='inherited') {
            await query(pool,'GRANT '+role+' TO '+login);
            await query(pool,'SET DEFAULT ROLE '+role+(maria?' FOR ':' TO ')+login);
          } else if(mode==='escaped') {
            await query(pool,'GRANT DELETE ON '+db.replaceAll('_','\\_')+'.* TO '+login);
          }
        } catch {assert.fail('Unable to provision '+label+' '+mode+' permission test');}
        const client=await open({user,password});
        await checkWorker(client,mode!=='missing');
        const [row]=await stores.delivery.transaction(tx=>tx.find('queue',{delivery_id},{limit:1}));
        assert.equal(row?.delivery_id,delivery_id,mode+' probe changed the queue');
        const checkPermission=()=>query(client,'DELETE FROM audit_outbox_queue WHERE 1=0');
        if(mode==='missing')await assert.rejects(checkPermission,e=>e.errno===1142);
        else await checkPermission();
      }
    }
    await stores.delivery.transaction(async tx=>{
      await tx.lock('stream');
      const queue=await tx.find('queue',{}, {lock:true,skipLocked:true,limit:1,order:['capture_order']});
      assert.equal(queue[0].delivery_id,delivery_id);
      const [row]=await tx.find('outbox',{delivery_id},{lock:true});
      assert.equal(row.transaction_id,transaction_id);
      assert.equal(await tx.remove('queue',{delivery_id}),1);
    });
    await stores.policy_admin.transaction(async tx=>{
      await tx.lock('policy');
      await tx.insert('policy',{revision:1,revision_id:randomUUID(),actor_ref:'operator',reason_code:'test',
        content_hash:'b'.repeat(64),policy_json:'{}',recorded_at:await tx.now()});
    });
    await stores.lifecycle.transaction(async tx=>{
      await tx.lock('lifecycle');
      await tx.insert('lifecycle',{entry_id:randomUUID(),target_table:'audit_events',kind:'hold',scope_kind:'single_tenant',
        tenant_id:null,hold_id:randomUUID(),evidence_json:'{}',recorded_at:await tx.now()});
    });
    const denied=error=>ms?error.number===229:[1142,1143].includes(error.errno);
    await assert.rejects(query(rolePools.writer,'SELECT * FROM audit_events'),denied);
    await assert.rejects(query(rolePools.auditor,'DELETE FROM audit_events'),denied);
    await assert.rejects(query(rolePools.producer,'SELECT * FROM audit_outbox_queue'),denied);
    await assert.rejects(query(rolePools.delivery,'DELETE FROM audit_outbox'),denied);
    await assert.rejects(query(rolePools.policy_admin,'DELETE FROM audit_policy_history'),denied);
    await assert.rejects(query(rolePools.lifecycle,'DELETE FROM audit_lifecycle'),denied);
    await assert.rejects(query(rolePools.lifecycle,'TRUNCATE TABLE audit_lifecycle'));
    const immutable=error=>ms?error.number===50001:error.sqlState==='45000';
    await assert.rejects(query(admin,"UPDATE audit_outbox SET intent_json='invalid'"),immutable);
    await assert.rejects(query(admin,'DELETE FROM audit_policy_history'),immutable);
    await assert.rejects(query(admin,'DELETE FROM audit_lifecycle'),immutable);
    await query(admin,ms?'DISABLE TRIGGER dbo.audit_outbox_immutable ON dbo.audit_outbox':'DROP TRIGGER audit_outbox_immutable');
    assert.equal((await stores.producer.readiness()).captureReady,false);
    assert.equal((await stores.delivery.readiness()).workerReady,false);
  } finally {
    await Promise.allSettled(sessions.map(client=>ms?client.close():client.end()));
    if(created)await query(pool,'DROP DATABASE '+db);
    for(const user of users)await query(pool,ms?'DROP LOGIN ['+user+']':"DROP USER '"+user+"'@'%'");
    for(const role of roles)await query(pool,'DROP ROLE '+role);
  }
}
module.exports={sqlPermissions};
