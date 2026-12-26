'use strict';
const { randomBytes,randomUUID:id }=require('node:crypto');
const {performance}=require('node:perf_hooks');
const assert=require('node:assert/strict');
const {Pool}=require('pg');
const api=require('auditweaver');

async function main(){
  const count=Number(process.argv[2]||1000);
  if(process.env.AUDIT_INTEGRATION!=='1'||!process.env.AUDIT_TEST_DB_PASSWORD||
    !Number.isSafeInteger(count)||count<10||count>5000) throw new Error('Use a disposable integration database and 10–5000 events');
  const pool=new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',
    password:process.env.AUDIT_TEST_DB_PASSWORD,database:'auditweaver_test',max:8,connectionTimeoutMillis:5000,statement_timeout:15000});
  const schemaName='bench_'+randomBytes(8).toString('hex'),key=randomBytes(32);
  const eventRegistry=api.createOutboxEventRegistry([{eventType:'record.added',kind:'create',action:'add',version:'v1',
    severity:'low',classification:'general',jurisdictions:[],purposeCode:'accountability',resourceType:'record',
    results:['success'],retention:{days:30,policyVersion:'r1'}}]);
  const cfg={pool,schemaName,eventRegistry};
  const actor={type:'service',id:id()},tenantId=id();
  const initial=process.memoryUsage().rss;let peak=initial;
  const sample=()=>{peak=Math.max(peak,process.memoryUsage().rss);};
  const rate=ms=>Math.round(1000*count/ms);
  async function measure(fn){
    const samples=[],start=performance.now();
    let sent=0;
    await Promise.all(Array.from({length:8},async()=>{
      while(sent++<count) {
        const t=performance.now();await fn(id());samples.push(performance.now()-t);sample();
      }
    }));
    const ms=performance.now()-start;
    samples.sort((a,b)=>a-b);
    const pct=p=>Number(samples[Math.ceil(p*count)-1].toFixed(3));
    return {perSec:rate(ms),p50ms:pct(.5),p95ms:pct(.95),p99ms:pct(.99)};
  }
  const sizes=async()=>Object.fromEntries((await pool.query(`SELECT relname,pg_total_relation_size(oid)::float8 AS bytes
    FROM pg_class WHERE relnamespace=$1::regnamespace AND relkind='r' ORDER BY relname`,[schemaName])).rows.map(r=>[r.relname,r.bytes]));
  try{
    await pool.query('CREATE SCHEMA '+schemaName);
    await pool.query(api.buildPostgresSchema('audit_events',schemaName));
    await pool.query(api.buildPostgresOutboxSchema('audit_outbox',schemaName));
    await pool.query(api.buildPostgresOutboxWorkerSchema({schemaName}));
    await pool.query('CREATE TABLE '+schemaName+'.business(id UUID PRIMARY KEY)');
    const sql='INSERT INTO '+schemaName+'.business VALUES ($1)';
    const plain=await measure(async resourceId=>{
      const c=await pool.connect();
      try {await c.query('BEGIN');await c.query(sql,[resourceId]);await c.query('COMMIT');}
      finally {c.release();}
    });
    const before=await sizes();
    const outbox=api.createPostgresOutbox(cfg);
    const capture=await measure(resourceId=>outbox.transaction({tenantId,actor,correlationId:id(),transactionId:id(),
      intent:{deliveryId:id(),eventType:'record.added',definitionVersion:'v1',resourceId,kind:'create',result:'success',
        occurredAt:new Date().toISOString()}},h=>h.query(sql,[resourceId])));
    const afterCapture=await sizes();
    const streamId=id();
    // Measure only the drain. Keep fixed counters, never SQL text or values.
    const delivery={queries:0,commits:0,selections:0,selectionMs:0,queryMs:0};
    let measuring=false;
    const workerPool={async connect(){
      const client=await pool.connect();
      return {release:destroy=>client.release(destroy),async query(sql,values){
        if(!measuring) return client.query(sql,values);
        const start=performance.now();
        try {return await client.query(sql,values);}
        finally {
          const elapsed=performance.now()-start;
          delivery.queries++;
          delivery.queryMs+=elapsed;
          if(sql==='COMMIT') delivery.commits++;
          if(sql.includes('SKIP LOCKED')){delivery.selections++;delivery.selectionMs+=elapsed;}
        }
      }};
    }};
    const worker=api.createPostgresOutboxWorker({...cfg,pool:workerPool,streamId,integrityKey:key,serviceName:'benchmark',keyId:'v1',
      retentionDays:30,retentionPolicyVersion:'r1',maxEvents:100});
    const backlog=await worker.metrics();
    assert.equal(backlog.pending,count);
    measuring=true;
    const start=performance.now();let delivered=0,head;
    while(delivered<count){
      const batch=await worker.runOnce();
      assert.ok(batch.succeeded && batch.bytes<=262144);
      assert.equal(batch.unknown+batch.retried+batch.quarantined,0);
      delivered+=batch.succeeded;sample();
      head=batch.receipts.at(-1);
    }
    const elapsed=performance.now()-start;
    measuring=false;
    const deliveryPerSec=rate(elapsed);
    delivery.elapsedMs=Math.round(elapsed);
    delivery.queryMs=Math.round(delivery.queryMs);
    delivery.selectionMs=Math.round(delivery.selectionMs);
    assert.equal(head.sequence,count);
    const final=await worker.metrics();
    assert.equal(final.succeeded,count);
    assert.equal(final.pending+final.quarantined+final.retries,0);
    const afterDelivery=await sizes();
    const verifyStart=performance.now();
    const verified=await api.verifyPostgresSnapshot({pool,schemaName,keys:key,batchSize:32});
    assert.equal(verified.checked,count);assert.equal(verified.valid,true);
    const verifyPerSec=rate(performance.now()-verifyStart);
    const logger=api.createAuditLogger({transport:new api.PostgresAuditTransport({client:pool,schemaName}),integrityKey:key});
    const context=api.createAuditContext();
    const exporter=context.bindStreamExporter(logger,{authorize:()=>true,keys:key});
    const t=performance.now();
    let exportBytes=0;
    await context.run({actor,tenantId,correlationId:id()},()=>exporter({
      expectedCheckpoint:{streamId,sequence:head.sequence,hash:head.eventHash},maxBytes:16777216,maxEvents:count,format:'json'
    },async chunk=>{exportBytes+=Buffer.byteLength(chunk);sample();}));
    const exportPerSec=rate(performance.now()-t);
    await logger.close();await worker.close();
    const storage=Object.entries(afterDelivery).filter(([k])=>k!=='business');
    const bytes=storage.reduce((sum,[k,v])=>sum+v-before[k],0);
    const rssGrowthMiB=Number(((peak-initial)/1048576).toFixed(2));
    const withinBudget=capture.p95ms<=250 && deliveryPerSec>=10 && rssGrowthMiB<=128;
    console.log(JSON.stringify({node:process.version,pg:require('pg/package.json').version,server:(await pool.query('SHOW server_version')).rows[0].server_version,
      count,concurrency:8,plain,capture,incrementalMedianMs:Number((capture.p50ms-plain.p50ms).toFixed(3)),
      backlog:backlog.pending,sourcePayload:backlog.sourceBytes,captureGrowth:afterCapture.audit_outbox-before.audit_outbox,
      deliveryPerSec,delivery,verifyPerSec,exportPerSec,exportBytes,retainedGrowth:bytes,retainedBytesPerEvent:Math.round(bytes/count),
      rssGrowthMiB,withinBudget},null,2));
    if(!withinBudget)process.exitCode=1;
  } finally {
    try {await pool.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');} finally {await pool.end();}
  }
}
main().catch(()=>{console.error('Transactional workload failed');process.exitCode=1;});
