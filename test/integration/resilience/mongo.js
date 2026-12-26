'use strict';

// Explicit Linux qualification. The driver and the three mongod processes run
// inside one isolated container with loopback only and read-only input mounts.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {resolve} = require('node:path');
const {randomUUID} = require('node:crypto');

const root = resolve(__dirname, '../../..');
const runId = randomUUID();
const label = 'auditweaver.mongo-resilience='+runId;
const summary = {ok:false,engine:'mongodb',phase:'image',cleanup:'pending'};
let cancelled=false;
for (const signal of ['SIGINT','SIGTERM']) process.once(signal,()=>{cancelled=true;});

function docker(args, timeout=30000) {
  return execFileSync('docker', args, {
    encoding:'utf8',timeout,stdio:['ignore','pipe','pipe'],maxBuffer:65536
  }).trim();
}

function mount(source, target) {
  assert.ok(!source.includes(','));
  return ['--mount', 'type=bind,source='+source+',target='+target+',readonly'];
}

function owned() {
  return docker(['ps','-aq','--no-trunc','--filter','label='+label]).split('\n').filter(Boolean);
}

function run() {
  summary.imageId=docker(['image','inspect','mongo:7','--format','{{.Id}}']);
  assert.match(summary.imageId,/^sha256:[0-9a-f]{64}$/u);
  summary.phase='create';
  const id=docker(['create','--label',label,'--name','aw-mongo-recovery-'+runId,'--network','none',
    '--init','--read-only','--user','mongodb','--cap-drop','ALL','--security-opt','no-new-privileges',
    '--tmpfs','/tmp:rw,nosuid,nodev,size=2048m,mode=1777',
    '--tmpfs','/data/db:rw,size=8m','--tmpfs','/data/configdb:rw,size=8m',
    ...mount(process.execPath,'/usr/local/bin/node'),
    ...mount(resolve(root,'src'),'/auditweaver/src'),
    ...mount(resolve(root,'package.json'),'/auditweaver/package.json'),
    ...mount(resolve(root,'node_modules'),'/auditweaver/node_modules'),
    ...mount(resolve(__dirname,'mongo-members.js'),'/auditweaver/mongo-members.js'),
    '-w','/auditweaver','--entrypoint','/usr/bin/timeout',summary.imageId,
    '-k','10s','210s','/usr/local/bin/node','mongo-members.js']);
  assert.match(id,/^[0-9a-f]{64}$/u);
  assert.deepEqual(owned(),[id]);
  summary.phase='launch';
  docker(['start',id]);
  const status=docker(['wait',id],240000);
  const result=JSON.parse(docker(['logs',id]));
  if(!result.ok) {
    summary.phase=result.phase;
    summary.line=result.line;
    throw new Error();
  }
  assert.equal(status,'0');
  assert.ok(!cancelled);
  Object.assign(summary,result);
  delete summary.phase;
}

if(require.main===module) {
  try {run();}
  catch {summary.ok=false;}
  finally {
    try {
      for(const id of owned()){
        assert.match(id,/^[0-9a-f]{64}$/u);
        docker(['rm','-f','-v',id]);
      }
      assert.deepEqual(owned(),[]);
      summary.cleanup='complete';
    } catch {summary.ok=false;summary.cleanup='incomplete';}
  }
  console.log(JSON.stringify(summary));
  if(!summary.ok||cancelled)process.exitCode=1;
}
