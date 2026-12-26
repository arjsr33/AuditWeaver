'use strict';

// No external datadir, server, credential, network or host port is accepted.
// Fixture data and TLS keys live only on short-lived Docker tmpfs mounts.
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { execFileSync, spawn } = require('node:child_process');
const { once } = require('node:events');
const { pipeline } = require('node:stream/promises');
const { setTimeout: delay } = require('node:timers/promises');
const { setDefaultResultOrder } = require('node:dns');

const versions = {
  mysql: ['mysql:8.0', /^8\.0\./u],
  mariadb: ['mariadb:11.4', /^11\.4\..*MariaDB/iu]
};

function driver(engine) {
  setDefaultResultOrder('ipv4first');
  return engine === 'mysql' ? require('mysql2/promise') : require('mariadb');
}
function docker(args, env = {}, input) {
  return execFileSync('docker', args, { encoding:'utf8', env:{...process.env, ...env}, timeout:30000,
    input, stdio:['pipe','pipe','pipe'] }).trim();
}

async function transfer(source, restored) {
  // The writer process has stopped. Pipe every physical file, including InnoDB
  // redo and system tablespaces, into an independent empty datadir.
  const read = spawn('docker', ['exec',source,'tar','-C','/var/lib/mysql','-cf','-','.'],
    { stdio:['ignore','pipe','ignore'], timeout:120000 });
  const write = spawn('docker', ['exec','-i',restored,'tar','-C','/var/lib/mysql','-xpf','-'],
    { stdio:['pipe','ignore','ignore'], timeout:120000 });
  try {
    const [r,w] = await Promise.all([once(read,'exit'), once(write,'exit'), pipeline(read.stdout, write.stdin)]);
    assert.equal(r[0],0);
    assert.equal(w[0],0);
  } finally {
    if (read.exitCode === null) read.kill();
    if (write.exitCode === null) write.kill();
  }
}

const tls = [
  'umask 077',
  'cd /run/aw',
  'openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=Fixture CA" -addext "basicConstraints=critical,CA:TRUE" -keyout ca.key -out ca.pem',
  'openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost -keyout server.key -out server.csr',
  'printf "%s\\n" "subjectAltName=DNS:localhost,DNS:$1" "extendedKeyUsage=serverAuth" "basicConstraints=CA:FALSE" > server.ext',
  'openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile server.ext -out server.pem',
  'rm ca.key',
  'chown mysql:mysql ca.pem server.key server.pem',
].join('\n');

async function wait(check) {
  const until = Date.now()+180000;
  do {
    if (await check()) return;
    await delay(300);
  } while (Date.now() < until);
  throw new Error('Timeout waiting for disposable InnoDB fixture');
}

async function withCluster(engine, work) {
  assert.ok(Object.hasOwn(versions,engine));
  const mysql = engine === 'mysql';
  const [image,expected] = versions[engine];
  const client = driver(engine);
  const password = randomBytes(24).toString('hex');
  const network = 'aw-'+engine+'-'+randomBytes(8).toString('hex');
  const names = [];
  const pools = new Set();
  const imageId = docker(['image','inspect','--format','{{.Id}}',image]);
  assert.match(imageId,/^sha256:[0-9a-f]{64}$/u);
  const root = mysql ? 'MYSQL_ROOT_PASSWORD' : 'MARIADB_ROOT_PASSWORD';

  function create(label) {
    const name = network + '-' + label;
    const args = ['run','--detach','--network',network,'--name',name,'--publish','127.0.0.1::3306',
      '--tmpfs','/var/lib/mysql:rw,size=512m','--tmpfs','/run/aw:rw,size=8m,mode=0755',
      '--env',root,'--env', (mysql ? 'MYSQL' : 'MARIADB')+'_ROOT_HOST=%',
      '--entrypoint','sh',imageId,'-ec','exec sleep infinity'];
    docker(args, { [root]:password });
    names.push(name);
    docker(['exec',name,'sh','-ec',tls,'sh',name]);
    const ca = docker(['exec',name,'cat','/run/aw/ca.pem'])+'\n';
    const port = Number(docker(['port',name,'3306/tcp']).match(/^127\.0\.0\.1:(\d+)$/u)[1]);
    const config = { host:'localhost', port, user:'root', password, timezone:'Z',
      ssl:{ ca, rejectUnauthorized:true, ...(mysql ? { verifyIdentity:true } : { servername:'localhost' }) },
      connectTimeout:5000, connectionLimit:4, ...(mysql ? {} : { minimumIdle:0 }) };
    const pool = client.createPool(config);
    pools.add(pool);
    async function query(sql, params = []) {
      const result = await pool.query(sql,params);
      return mysql ? result[0] : result;
    }
    async function boot(serverId) {
      const options = [mysql ? 'mysqld' : 'mariadbd', '--server-id='+serverId, '--log-bin=aw-bin',
        '--binlog-format=ROW','--sync-binlog=1','--innodb-flush-log-at-trx-commit=1','--require-secure-transport=ON',
        '--pid-file=/run/mysqld/aw.pid','--ssl-ca=/run/aw/ca.pem','--ssl-cert=/run/aw/server.pem','--ssl-key=/run/aw/server.key',
        '--innodb-buffer-pool-size=48M','--max-connections=30','--performance-schema=OFF',
        ...(mysql ? ['--innodb-redo-log-capacity=32M'] : ['--innodb-log-file-size=16M'])];
      docker(['exec','-d',name,'sh','-c',
        'docker-entrypoint.sh "$@" >/run/aw/startup.log 2>&1 && touch /run/aw/stopped || touch /run/aw/failed','sh',...options]);
      await wait(async()=>{
        assert.equal(docker(['exec',name,'sh','-c','[ ! -f /run/aw/failed ] || echo failed']), '');
        try {
          docker(['exec',name,'sh','-ec',
            'MYSQL_PWD="$'+root+'" '+(mysql?'mysql':'mariadb')+' --ssl-ca=/run/aw/ca.pem --protocol=tcp -hlocalhost -uroot -e "SELECT 1"']);
          return true;
        } catch { return false; }
      });
      const [{version}] = await query('SELECT VERSION() AS version');
      assert.match(version,expected);
      assert.ok((await query("SHOW SESSION STATUS LIKE 'Ssl_cipher'"))[0].Value);
      return version;
    }
    async function shutdown(crash = false) {
      await pool.end();
      pools.delete(pool);
      if (crash) {
        // Kill only the test database process, preserving its tmpfs datadir
        // for an independent crash-consistent physical recovery exercise.
        const process = mysql ? 'mysqld' : 'mariadbd';
        const pid = docker(['exec',name,'cat','/run/mysqld/aw.pid']);
        assert.match(pid,/^[1-9][0-9]*$/u);
        assert.equal(docker(['exec',name,'cat','/proc/'+pid+'/comm']),process);
        docker(['exec',name,'sh','-ec','kill -KILL "$1"','sh',pid]);
        await wait(()=>docker(['exec',name,'sh','-c','[ ! -f /run/aw/failed ] || echo down'])==='down');
        docker(['exec',name,'test','!','-d','/proc/'+pid]);
        return;
      }
      docker(['exec',name,'sh','-ec','MYSQL_PWD="$'+root+'" '+(mysql?'mysqladmin':'mariadb-admin')+' -uroot shutdown']);
      await wait(()=>docker(['exec',name,'sh','-c','[ ! -f /run/aw/stopped ] || echo stopped'])==='stopped');
    }
    return {name,config,query,pool,boot,shutdown};
  }

  async function replicate(source, replica) {
    const token = randomBytes(14).toString('hex');
    await source.query("CREATE USER 'aw_sync'@'%' IDENTIFIED BY '"+token+"' REQUIRE SSL");
    await source.query("GRANT REPLICATION SLAVE ON *.* TO 'aw_sync'@'%'");
    const [position] = await source.query('SHOW MASTER STATUS');
    assert.match(position.File,/^aw-bin\.\d+$/u);
    const start = Number(position.Position);
    assert.ok(Number.isSafeInteger(start) && start>0);
    docker(['exec','-i',replica.name,'sh','-ec','cat >/run/aw/source.pem; chmod 644 /run/aw/source.pem'],{},source.config.ssl.ca);
    await replica.query('SET GLOBAL read_only=ON');
    const prefix = mysql?'SOURCE_':'MASTER_';
    const options = ["HOST='"+source.name+"'","USER='aw_sync'","PASSWORD='"+token+"'",
      "LOG_FILE='"+position.File+"'",'LOG_POS='+start,'SSL=1',"SSL_CA='/run/aw/source.pem'",'SSL_VERIFY_SERVER_CERT=1'];
    await replica.query((mysql?'CHANGE REPLICATION SOURCE TO ':'CHANGE MASTER TO ')+options.map(x=>prefix+x).join(', '));
    await replica.query('START REPLICA');
    async function sync() {
      const [head] = await source.query('SHOW MASTER STATUS');
      await wait(async()=>{
        const [state] = await replica.query('SHOW REPLICA STATUS');
        assert.equal(Number(state.Last_IO_Errno),0);
        assert.equal(Number(state.Last_SQL_Errno),0);
        assert.equal(state.Source_SSL_Allowed??state.Master_SSL_Allowed,'Yes');
        assert.equal(state.Source_SSL_Verify_Server_Cert??state.Master_SSL_Verify_Server_Cert,'Yes');
        return (state.Replica_IO_Running??state.Slave_IO_Running)==='Yes' &&
          (state.Replica_SQL_Running??state.Slave_SQL_Running)==='Yes' &&
          (state.Relay_Source_Log_File??state.Relay_Master_Log_File)===head.File &&
          Number(state.Exec_Source_Log_Pos??state.Exec_Master_Log_Pos)===Number(head.Position);
      });
      return {file:head.File,position:Number(head.Position)};
    }
    await sync();
    return sync;
  }

  docker(['network','create',network]);
  try {
    return await work({create,replicate,transfer,imageId});
  } finally {
    const closed = await Promise.allSettled([...pools].map(pool=>pool.end()));
    const failures = closed.filter(r=>r.status==='rejected').length;
    if (names.length) docker(['rm','-f','-v',...names]);
    docker(['network','rm',network]);
    assert.equal(failures,0);
  }
}

module.exports = {driver,withCluster};
