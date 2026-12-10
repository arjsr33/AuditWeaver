'use strict';
const {performance}=require('node:perf_hooks');
const {randomUUID,randomBytes}=require('node:crypto');
const {Pool}=require('pg');
const {PostgresAuditTransport,buildPostgresSchema,createAuditLogger,createPolicyRegistry,verifyChain}=require('../src');
async function main() {
  if (process.env.AUDIT_INTEGRATION!=='1' || !process.env.AUDIT_TEST_DB_PASSWORD) throw new Error();
  const pool=new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',
    database:'auditweaver_test',password:process.env.AUDIT_TEST_DB_PASSWORD,connectionTimeoutMillis:5000,statement_timeout:5000});
  const schemaName='bench_'+randomUUID().replaceAll('-','');
  try {
    await pool.query('CREATE SCHEMA '+schemaName);
    await pool.query(buildPostgresSchema('audit_events',schemaName));
    const registry=createPolicyRegistry();
    registry.register({id:'perf',version:'v1',rules:[{id:'project',priority:1,match:{},capture:'required',fields:[{path:'metadata.reason',action:'allow'}]}]});
    registry.activate('perf','v1');
    const results=[];
    for (const concurrency of [1,8]) {
      const key=randomBytes(32);
      const audit=createAuditLogger({transport:new PostgresAuditTransport({client:pool,schemaName}),policyRegistry:registry,integrityKey:key});
      const event={eventType:'benchmark.write',tenantId:'synthetic',metadata:{reason:'workload'}};
      for(let i=0;i<50;i++) await audit.log(event);
      const samples=[],rss=process.memoryUsage().rss;
      let maxRss=rss,largest=0;
      const start=performance.now();
      for(let i=0;i<500;i+=concurrency){
        await Promise.all(Array.from({length:Math.min(concurrency,500-i)},async()=>{
          const submitted=performance.now();
          const row=await audit.log(event);
          samples.push(performance.now()-submitted);
          largest=Math.max(largest,Buffer.byteLength(JSON.stringify(row)));
        }));
        maxRss=Math.max(maxRss,process.memoryUsage().rss);
      }
      const throughput=Math.round(500000/(performance.now()-start));
      samples.sort((a,b)=>a-b);
      const pct=p=>Number(samples[Math.ceil(p*samples.length)-1].toFixed(3));
      const verified=verifyChain(await audit.query({streamId:audit.streamId,limit:1000}),key,{expectedCheckpoint:audit.getCheckpoint()});
      if (!verified.valid || verified.checked!==550) throw new Error();
      const growth=Number(((maxRss-rss)/1048576).toFixed(2));
      results.push({concurrency,p50ms:pct(.5),p95ms:pct(.95),p99ms:pct(.99),eventsPerSecond:throughput,maxEnvelopeBytes:largest,rssGrowthMiB:growth,
        metBudget:pct(.5)<=40 && pct(.95)<=100 && pct(.99)<=250 && throughput>=50 && growth<=96});
      await audit.close();
    }
    console.log(JSON.stringify({node:process.version,server:(await pool.query('SHOW server_version')).rows[0].server_version,driver:require('pg/package.json').version,results},null,2));
    if(results.some(row=>!row.metBudget)) process.exitCode=1;
  } finally {try{await pool.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');}finally {await pool.end();}}
}
main().catch(()=>{console.error('PostgreSQL benchmark could not finish');process.exitCode=1;});
