#!/usr/bin/env node
'use strict';
const process=require('node:process');
const console=require('node:console');
// Run explicitly as a separate process. No polling starts on import.
// Avoid passing startup statement_timeout/idle_in_transaction_session_timeout on
// pooled/PgBouncer connections (e.g. Neon -pooler); AuditWeaver sets deadlines
// transaction-locally via set_config(..., TRUE) inside every transaction.
const {readFileSync}=require('node:fs');
const {setTimeout:delay}=require('node:timers/promises');
const {Pool}=require('pg');
const {createPostgresOutboxWorker,createOutboxEventRegistry}=require('auditweaver');

async function run(env=process.env) {
  const pool=new Pool({connectionString:readFileSync(env.AUDIT_DATABASE_FILE,'utf8').trim(),
    max:2,connectionTimeoutMillis:10000,idleTimeoutMillis:30000});
  let stopping=false,worker;
  const stop=()=>{stopping=true;};
  // Idle client drops (e.g. serverless scale-to-zero or compute restarts) are
  // handled by pg.Pool replacement on the next connect(); do not crash the process.
  pool.on('error',()=>{console.error(JSON.stringify({event:'pool_idle_error'}));});
  process.once('SIGINT',stop);process.once('SIGTERM',stop);
  const idleBaseMs=Math.max(100,Number(env.AUDIT_IDLE_BASE_MS)||1000);
  const idleMaxMs=Math.max(idleBaseMs,Number(env.AUDIT_IDLE_MAX_MS)||30000);
  const maxEvents=Math.min(1000,Math.max(1,Number(env.AUDIT_MAX_EVENTS)||96));
  const groupSize=Math.min(64,Math.max(1,Number(env.AUDIT_GROUP_SIZE)||32));
  const exitOnQuarantine=env.AUDIT_EXIT_ON_QUARANTINE==='1';
  let idleMs=idleBaseMs;
  try {
    const registry=JSON.parse(readFileSync(env.AUDIT_DEFINITIONS_FILE,'utf8'));
    const integrityKey=readFileSync(env.AUDIT_KEY_FILE);
    if(integrityKey.length!==32) throw new Error();
    worker=createPostgresOutboxWorker({pool,integrityKey,keyId:env.AUDIT_KEY_ID,serviceName:env.AUDIT_SERVICE,
      eventRegistry:createOutboxEventRegistry(registry.definitions,{singleTenant:registry.singleTenant}),
      schemaName:env.AUDIT_SCHEMA,streamId:env.AUDIT_STREAM_ID,retentionDays:Number(env.AUDIT_LEGACY_DAYS),
      retentionPolicyVersion:env.AUDIT_LEGACY_REVISION,statementTimeoutMs:10000,lockTimeoutMs:3000,maxEvents,groupSize});
    if (!(await worker.health()).ready) throw new Error();
    do {
      const {succeeded,unknown,retried,quarantined}=await worker.runOnce();
      console.log(JSON.stringify({succeeded,unknown,retried,quarantined}));
      if (unknown || (exitOnQuarantine && quarantined)) {process.exitCode=1;break;}
      if (env.AUDIT_ONCE==='1' || stopping) break;
      if (succeeded) { idleMs=idleBaseMs; continue; }
      await delay(idleMs);
      idleMs=Math.min(idleMaxMs,idleMs*2);
    } while (!stopping);
  } finally {
    process.removeListener('SIGINT',stop);process.removeListener('SIGTERM',stop);
    try {await worker?.close();} finally {await pool.end();}
  }
}
if (require.main===module) run().catch(()=>{console.error('Worker configuration, readiness or delivery failed');process.exitCode=1;});
module.exports={run};
