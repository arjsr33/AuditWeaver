'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {verifyChain,verifyPostgresSnapshot}=require('auditweaver');

const IDENTIFIER=/^[A-Za-z_][A-Za-z0-9_]{0,39}$/u;
const DEFAULT_CONTINUITY_TABLES=['audit_events','audit_outbox','audit_outbox_queue','outbox_progress','outbox_streams','audit_policy_history','audit_lifecycle'];

function safeIdent(name,label) {
  if (typeof name!=='string' || !IDENTIFIER.test(name)) throw new TypeError(`Invalid ${label}`);
  return name;
}

async function assertRollback(outbox,transaction) {
  assert.equal((await outbox.reconcile(transaction)).status,'not_observed');
}
async function assertDelivery(worker,id) {
  const receipt=await worker.reconcile(id);
  assert.equal(receipt.status,'succeeded');
  assert.equal(receipt.eventId,id);
  return receipt;
}
async function assertRole(transport,read,write) {
  const h=await transport.health();
  assert.equal(h.readReady,read);assert.equal(h.writeReady,write);assert.equal(h.ready,read && write);
}
function assertNoCanary(values,marker) {
  assert.ok(typeof marker==='string' && marker.length>0);
  assert.ok(!JSON.stringify(values).includes(marker),'Sensitive canary found');
}
async function assertSnapshot(options) {
  const result=await verifyPostgresSnapshot(options);
  assert.ok(result.valid,'Snapshot verification failed');return result;
}
function assertStream(events,keys,expectedCheckpoint) {
  assert.ok(verifyChain(events,keys,{expectedCheckpoint}).valid,'Stream verification failed');
}

// Captures a read-only, REPEATABLE READ reference spanning both the signed event snapshot
// and ordered full-row digests across AuditWeaver lifecycle, policy, outbox, and optional
// application tables so restore drills detect missing post-backup holds or policy revisions
// even when audit_events signatures verify identically.
async function capturePostgresContinuityReference(options) {
  const {
    pool, schemaName='public', keys, expectedDigest, tables, extraTables=[],
    batchSize=64, statementTimeoutMs
  }=options;
  safeIdent(schemaName,'schemaName');
  const snapshot=await verifyPostgresSnapshot({
    pool, schemaName, keys, batchSize,
    ...(expectedDigest!==undefined ? {expectedDigest} : {}),
    ...(statementTimeoutMs!==undefined ? {statementTimeoutMs} : {})
  });
  assert.ok(snapshot.valid,`Snapshot verification failed: ${snapshot.reason||'invalid'}`);
  const client=await pool.connect();
  let broken=false;
  const onErr=()=>{ broken=true; };
  if (typeof client.on==='function') client.on('error',onErr);
  try {
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    await client.query("SET LOCAL TIME ZONE 'UTC'");
    if (statementTimeoutMs!==undefined) {
      await client.query("SELECT set_config('statement_timeout', $1, TRUE)",[`${statementTimeoutMs}ms`]);
    }
    let selected;
    if (Array.isArray(tables)) {
      selected=tables.map((t)=>safeIdent(t,'table'));
    } else {
      const existing=new Set((await client.query(
        "SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('r','p')",
        [schemaName]
      )).rows.map((r)=>r.relname));
      selected=[...DEFAULT_CONTINUITY_TABLES.filter((t)=>existing.has(t)), ...extraTables.map((t)=>safeIdent(t,'extraTable'))];
    }
    const tableDigests={};
    for (const name of [...new Set(selected)]) {
      const rows=(await client.query(
        `SELECT to_jsonb(t)::text AS row FROM "${schemaName}"."${name}" t ORDER BY (to_jsonb(t)::text) COLLATE "C"`
      )).rows.map((r)=>r.row);
      const digest=createHash('sha256').update(`auditweaver:continuity:v1:${name}\0`).update(JSON.stringify(rows)).digest('hex');
      tableDigests[name]={rows:rows.length,sha256:digest};
    }
    const ledger=tableDigests.audit_lifecycle
      ? (await client.query(`SELECT kind, count(*)::int AS count FROM "${schemaName}"."audit_lifecycle" GROUP BY kind ORDER BY kind`)).rows
      : null;
    await client.query('COMMIT');
    return Object.freeze({snapshot,tables:Object.freeze(tableDigests),ledger});
  } catch (err) {
    broken=true;
    try { await client.query('ROLLBACK'); } catch { /* connection closed */ }
    throw err;
  } finally {
    try { client.release(broken); }
    finally {
      if (typeof client.removeListener==='function') client.removeListener('error',onErr);
    }
  }
}

function comparePostgresContinuityReferences(expected,actual) {
  const snapshotMatches=Boolean(expected?.snapshot?.valid && actual?.snapshot?.valid &&
    expected.snapshot.sha256===actual.snapshot.sha256 && expected.snapshot.checked===actual.snapshot.checked);
  const allTables=[...new Set([...Object.keys(expected?.tables||{}), ...Object.keys(actual?.tables||{})])].sort();
  const changedTables=allTables.filter((name)=>{
    const a=expected?.tables?.[name], b=actual?.tables?.[name];
    return !a || !b || a.rows!==b.rows || a.sha256!==b.sha256;
  });
  return Object.freeze({match:snapshotMatches && changedTables.length===0,snapshotMatches,changedTables:Object.freeze(changedTables)});
}

module.exports={
  assertRollback,assertDelivery,assertRole,assertNoCanary,assertSnapshot,assertStream,
  capturePostgresContinuityReference,comparePostgresContinuityReferences
};
