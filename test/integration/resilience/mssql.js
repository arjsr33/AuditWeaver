'use strict';

// Only disposable, locally created SQL Server containers. No external server,
// database name, key or operator account can be supplied to this launcher.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const {setTimeout: delay} = require('node:timers/promises');
const sql = require('mssql');
const {seed, resume} = require('./mssql-scenario');

const image = 'mcr.microsoft.com/mssql/server:2022-latest';
const network = 'aw-ag-' + randomBytes(5).toString('hex');
const names = ['a','b'].map(s => network + s);
const containers = [];
const pools = [];
const secret = () => 'Aw_' + randomBytes(28).toString('hex') + '!';
const password = secret();
let stage = 'preflight', createdNetwork = false;
const report = {engine:'mssql', node:process.version, mode:'planned-manual', cluster:'NONE'};

function docker(args) {
  return execFileSync('docker',args,{encoding:'utf8', timeout:180000, stdio:['ignore','pipe','pipe'],
    env:{...process.env,MSSQL_SA_PASSWORD:password}}).trim();
}

function cleanup() {
  let cleanupFailed = false;
  for(const container of containers.splice(0)) {
    try { docker(['rm','-fv',container]); } catch { cleanupFailed = true; }
  }
  if(createdNetwork) {
    try { docker(['network','rm',network]); createdNetwork = false; } catch { cleanupFailed = true; }
  }
  assert.equal(cleanupFailed,false);
}

function config(port,database) {
  return {server:'127.0.0.1',port, database, user:'sa',password,
    requestTimeout:45000,connectionTimeout:3000,pool:{min:0,max:6},
    options:{encrypt:true,trustServerCertificate:true,useUTC:true}};
}

async function connect(port,database='master') {
  const pool = new sql.ConnectionPool(config(port,database));
  pool.on('error',()=>{});
  try { await pool.connect(); } catch(error) { await pool.close(); throw error; }
  pools.push(pool);
  return pool;
}

async function waitFor(work, timeout=90000) {
  const deadline = Date.now() + timeout;
  do {
    const result = await work();
    if(result) return result;
    await delay(500);
  } while(Date.now()<deadline);
  throw new Error('deadline');
}

const batch = async (pool,query) => (await pool.request().batch(query)).recordset;
const single = async (pool,query) => (await batch(pool,query))[0];

async function start(name) {
  // Use process memory configuration rather than a low container limit.
  // SQL Server rejects a container with less than 2 GiB visible at startup.
  const id = docker(['create','--name',name,'--hostname',name,'--network',network,
    '--publish','127.0.0.1::1433','--tmpfs','/var/opt/mssql:rw,size=768m,uid=10001,gid=0,mode=0770',
    '-e','ACCEPT_EULA=Y','-e','MSSQL_PID=Developer','-e','MSSQL_SA_PASSWORD',
    '-e','MSSQL_ENABLE_HADR=1','-e','MSSQL_MEMORY_LIMIT_MB=2048',image]);
  assert.match(id,/^[a-f0-9]{64}$/u);
  containers.push(id);
  docker(['start',id]);
  const endpoint = docker(['port',id,'1433/tcp']);
  assert.match(endpoint,/^127\.0\.0\.1:\d+$/u);
  const port=Number(endpoint.split(':')[1]);
  const admin = await waitFor(async()=>{
    assert.equal(docker(['inspect','--format','{{.State.Running}}',id]),'true');
    try { return await connect(port); } catch { return false; }
  },180000);
  const row=await single(admin,`SELECT @@SERVERNAME AS instance, SERVERPROPERTY('IsHadrEnabled') AS enabled,
    CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(40)) AS version`);
  assert.equal(row.instance.toLowerCase(),name);
  assert.equal(row.enabled,1);
  assert.match(row.version,/^16\.0\.\d+\.\d+$/u);
  await batch(admin,"EXEC sys.sp_configure 'show advanced options', 1; RECONFIGURE;");
  await batch(admin,"EXEC sys.sp_configure 'max server memory (MB)', 512; RECONFIGURE;");
  return {admin,port,version:row.version,imageId:docker(['inspect','--format','{{.Image}}',id])};
}

// Exchange only public certificates. The random private keys stay in each
// isolated master database. All SQL tokens below come from this fixture.
async function certificate(admin) {
  await batch(admin,"CREATE MASTER KEY ENCRYPTION BY PASSWORD = '"+secret()+"'");
  await batch(admin,"CREATE CERTIFICATE aw_local WITH SUBJECT = 'aw test'");
  const {der}=await single(admin,"SELECT CERTENCODED(CERT_ID('aw_local')) AS der");
  assert.ok(Buffer.isBuffer(der) && der.length>64);
  return der.toString('hex');
}

async function endpoint(admin,peer) {
  assert.match(peer,/^[0-9a-f]+$/u);
  await batch(admin,`CREATE LOGIN aw_peer WITH PASSWORD = '${secret()}';
    CREATE USER aw_peer FOR LOGIN aw_peer;
    CREATE CERTIFICATE aw_remote AUTHORIZATION aw_peer FROM BINARY = 0x${peer};`);
  await batch(admin,`CREATE ENDPOINT aw_end STATE=STARTED AS TCP (LISTENER_PORT=5022)
    FOR DATABASE_MIRRORING(ROLE=ALL, AUTHENTICATION=CERTIFICATE aw_local,
      ENCRYPTION=REQUIRED ALGORITHM AES)`);
  await batch(admin,'GRANT CONNECT ON ENDPOINT::aw_end TO aw_peer');
}

async function group(a,b) {
  const [left,right] = await Promise.all([certificate(a),certificate(b)]);
  stage='endpoints';
  await Promise.all([endpoint(a,right),endpoint(b,left)]);
  stage='create-group';
  const replicas=names.map(n=>`N'${n}' WITH (ENDPOINT_URL='TCP://${n}:5022',
    AVAILABILITY_MODE=SYNCHRONOUS_COMMIT, FAILOVER_MODE=MANUAL, SEEDING_MODE=AUTOMATIC,
    SECONDARY_ROLE(ALLOW_CONNECTIONS=ALL))`);
  await batch(a,'CREATE AVAILABILITY GROUP aw_group WITH (CLUSTER_TYPE=NONE) FOR REPLICA ON '+replicas.join(','));
  await batch(a,'ALTER AVAILABILITY GROUP aw_group GRANT CREATE ANY DATABASE');
  await batch(b,'ALTER AVAILABILITY GROUP aw_group JOIN WITH (CLUSTER_TYPE=NONE)');
  await batch(b,'ALTER AVAILABILITY GROUP aw_group GRANT CREATE ANY DATABASE');
  stage='seeding';
  await batch(a,'CREATE DATABASE aw_db');
  await batch(a,'ALTER DATABASE aw_db SET ALLOW_SNAPSHOT_ISOLATION ON');
  await batch(a,'ALTER DATABASE aw_db SET RECOVERY FULL');
  await batch(a,"BACKUP DATABASE aw_db TO DISK='/var/opt/mssql/init.bak' WITH CHECKSUM, COMPRESSION");
  await batch(a,'ALTER AVAILABILITY GROUP aw_group ADD DATABASE aw_db');
  await synchronized(a,b);
  await batch(a,'ALTER AVAILABILITY GROUP aw_group SET (REQUIRED_SYNCHRONIZED_SECONDARIES_TO_COMMIT=1)');
}

async function synchronized(primary,secondary,afterPromotion=false) {
  await waitFor(async()=>{
    let ready=true;
    for(const [index,db] of [primary,secondary].entries()) {
      const row=await single(db,`SELECT drs.is_primary_replica AS isPrimary, drs.synchronization_state_desc AS state,
        drs.is_suspended AS suspended, ar.availability_mode_desc AS mode
        FROM sys.dm_hadr_database_replica_states drs
        JOIN sys.availability_replicas ar ON ar.replica_id=drs.replica_id
        WHERE drs.is_local=1 AND drs.database_id=DB_ID(N'aw_db')`);
      // A replica can first report the new role and only then suspend
      // movement. Recheck on every poll until both copies agree.
      if(afterPromotion && row?.suspended && row.isPrimary===(index===0)) {
        await batch(db,'ALTER DATABASE aw_db SET HADR RESUME');
      }
      if(!row||row.isPrimary!==(index===0)||row.state!=='SYNCHRONIZED'||row.suspended||row.mode!=='SYNCHRONOUS_COMMIT')ready=false;
    }
    return ready;
  });
}

async function restore(primary,checkpoint) {
  stage='backup';
  const start=Date.now();
  const {admin,port}=primary;
  await batch(admin,"BACKUP DATABASE aw_db TO DISK='/var/opt/mssql/full.bak' WITH COPY_ONLY, CHECKSUM, COMPRESSION");
  await batch(admin,"RESTORE VERIFYONLY FROM DISK='/var/opt/mssql/full.bak' WITH CHECKSUM");
  const backupMs=Date.now()-start;
  stage='restore';
  await batch(admin,`RESTORE DATABASE aw_recovered FROM DISK='/var/opt/mssql/full.bak' WITH CHECKSUM, RECOVERY,
    MOVE 'aw_db' TO '/var/opt/mssql/data/aw_recovered.mdf',
    MOVE 'aw_db_log' TO '/var/opt/mssql/data/aw_recovered_log.ldf'`);
  await batch(admin,'DBCC CHECKDB (aw_recovered) WITH NO_INFOMSGS, ALL_ERRORMSGS');
  const restored=await connect(port,'aw_recovered');
  const restoreCheckMs=Date.now()-start-backupMs;
  stage='restored-evidence';
  const proof=await resume(restored,checkpoint);
  await restored.close();
  return {backupMs,restoreCheckMs,...proof};
}

async function promote(a,b) {
  // No new writers. Require both synchronized, fence old writer *before*
  // promotion, then follow the SQL Server CLUSTER_TYPE=NONE role transition.
  stage='confirm-sync';
  await synchronized(a,b);
  const {required}=await single(a,'SELECT required_synchronized_secondaries_to_commit AS required FROM sys.availability_groups');
  assert.equal(required,1);
  stage='offline';
  const start=Date.now();
  await batch(a,'ALTER AVAILABILITY GROUP aw_group OFFLINE');
  const row=await single(a,`SELECT role_desc AS role FROM sys.dm_hadr_availability_replica_states WHERE is_local=1`);
  assert.ok(row && row.role!=='PRIMARY');
  stage='promote';
  await batch(b,'ALTER AVAILABILITY GROUP aw_group FORCE_FAILOVER_ALLOW_DATA_LOSS');
  stage='primary-role';
  await waitFor(async()=>(await single(b,`SELECT role_desc AS role FROM sys.dm_hadr_availability_replica_states WHERE is_local=1`))?.role==='PRIMARY');
  stage='rejoin';
  const role = async pool => (await single(pool,
    'SELECT role_desc AS role FROM sys.dm_hadr_availability_replica_states WHERE is_local=1'))?.role;
  await require('./rejoin').rejoin(() => Promise.all([role(a), role(b)]),
    () => batch(a,'ALTER AVAILABILITY GROUP aw_group SET (ROLE=SECONDARY)'), report);
  stage='reverse-sync';
  await synchronized(b,a,true);
  return Date.now()-start;
}

async function main() {
  assert.equal(process.env.AUDIT_INTEGRATION,'1');
  docker(['network','create',network]);
  createdNetwork=true;
  try {
    stage='start-primary';
    const a=await start(names[0]);
    stage='start-secondary';
    const b=await start(names[1]);
    assert.equal(a.imageId,b.imageId);
    assert.equal(a.version,b.version);
    Object.assign(report,{version:a.version,imageId:a.imageId});
    stage='certificates';
    await group(a.admin,b.admin);
    stage='seed';
    const source=await connect(a.port,'aw_db');
    const checkpoint=await seed(source,config(a.port,'aw_db'));
    await source.close();
    report.physical=await restore(a,checkpoint);
    const promotionMs=await promote(a.admin,b.admin);
    stage='promoted-evidence';
    report.replication={promotionMs,synchronizedBefore:true,requiredSecondaries:1,priorWriterOffline:true,...await resume(await connect(b.port,'aw_db'),checkpoint)};
    stage='verify-return';
    await synchronized(b.admin,a.admin);
    await waitFor(async()=>{
      const row=await single(a.admin,'SELECT COUNT(*) AS total FROM aw_db.dbo.audit_events');
      return row.total===report.replication.verified;
    });
    report.reverseSynchronized=true;
    stage='cleanup';
  } finally {
    try { await Promise.allSettled(pools.map(pool=>pool.close())); }
    finally { cleanup(); }
  }
}

if(require.main===module) {
  for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{ cleanup(); process.exit(1); });
  main().then(()=>console.log(JSON.stringify({...report,ok:true,cleanup:'complete'})),error=>{
    const code=Number.isInteger(error?.number)?error.number:undefined;
    const at=/\/(mssql(?:-scenario)?\.js:\d+)/u.exec(error.stack??'')?.[1];
    console.error(JSON.stringify({ok:false,stage,sqlNumber:code,at,rejoin:report.rejoin}));
    process.exitCode=1;
  });
}
