'use strict';

const { createHash } = require('node:crypto');
const { verifyChain } = require('../integrity');
const { optionsFor } = require('../options');
const { assertSafeIdentifier, eventColumns, guardPostgresClient } = require('./shared');

function consistent(row,event) {
  const expected = eventColumns(event);
  return Object.entries(expected).every(([name,value])=>{
    if (name === 'event_json') return true;
    if (name === 'sequence_number') return String(row[name]) === String(value);
    if (value instanceof Date) return row[name] instanceof Date && row[name].getTime()===value.getTime();
    return row[name]===value;
  });
}

// An administrative, whole-table snapshot. Never expose it as a tenant query.
// Uses keyset pagination over UNIQUE (stream_id, sequence_number) inside one
// REPEATABLE READ READ ONLY transaction to avoid external disk sorts and cursors.
async function verifyPostgresSnapshot(input) {
  const {pool,schemaName='public',tableName='audit_events',keys,batchSize=64,maxEvents=1000000,expectedDigest,
    maxEventBytes=262144,statementTimeoutMs,onProgress}=optionsFor(input,['pool','schemaName','tableName','keys','batchSize','maxEvents','expectedDigest',
    'maxEventBytes','statementTimeoutMs','onProgress'],'PostgreSQL snapshot');
  assertSafeIdentifier(schemaName);assertSafeIdentifier(tableName);
  if (typeof pool?.connect!=='function' || !keys || !['string','object','function'].includes(typeof keys)) {
    throw new TypeError('A dedicated pool and verification keys are required');
  }
  if ((onProgress!==undefined && typeof onProgress!=='function') || ![batchSize,maxEvents,maxEventBytes].every(Number.isSafeInteger) || batchSize<1 || batchSize>512 ||
    maxEvents<1 || maxEventBytes<1 || maxEventBytes*batchSize>16777216 ||
    (statementTimeoutMs!==undefined && (!Number.isSafeInteger(statementTimeoutMs) || statementTimeoutMs<1 || statementTimeoutMs>86400000)) ||
    (expectedDigest!==undefined && (typeof expectedDigest!=='string'||!/^[a-f0-9]{64}$/u.test(expectedDigest)))) {
    throw new TypeError('Invalid snapshot limits or digest');
  }
  let client,checked=0,pages=0,streams=0,previous,destroy=false,unguard=()=>{};
  const fail=reason=>Object.freeze({valid:false,checked,reason});
  const digest=createHash('sha256').update('auditweaver:postgres-snapshot:v1\0');
  const selectCols = `event_id,stream_id,sequence_number,event_type,classification,service_name,actor_id,subject_id,
        tenant_id,created_at,retention_until,legal_hold,
        CASE WHEN octet_length(event_json)<=$1 THEN event_json END AS event_json`;
  const firstPageSql = `SELECT ${selectCols} FROM "${schemaName}"."${tableName}"
        ORDER BY stream_id COLLATE "C",sequence_number LIMIT $2`;
  const nextPageSql = `SELECT ${selectCols} FROM "${schemaName}"."${tableName}"
        WHERE (stream_id COLLATE "C", sequence_number) > ($2 COLLATE "C", $3::bigint)
        ORDER BY stream_id COLLATE "C",sequence_number LIMIT $4`;
  try {
    client=await pool.connect();
    unguard=guardPostgresClient(client, () => { destroy = true; });
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    await client.query('SET LOCAL row_security = off');
    if (statementTimeoutMs!==undefined) {
      await client.query("SELECT set_config('statement_timeout', $1, TRUE)", [`${statementTimeoutMs}ms`]);
    }
    let lastStream = null, lastSeq = null;
    for (;;) {
      const {rows} = lastStream === null
        ? await client.query(firstPageSql, [maxEventBytes, batchSize])
        : await client.query(nextPageSql, [maxEventBytes, lastStream, lastSeq, batchSize]);
      for (const row of rows) {
        if (checked>=maxEvents || !row.event_json) return fail('snapshot_limit');
        let event;
        try { event=JSON.parse(row.event_json); } catch { return fail('invalid_envelope'); }
        const next=previous?.streamId!==row.stream_id;
        const check=verifyChain([event],keys,next ? {} : {previousCheckpoint:previous});
        if (!check.valid) return fail(check.reason);
        if (!consistent(row,event)) return fail('index_mismatch');
        previous=check.checkpoint;
        if (next) streams++;
        digest.update(JSON.stringify([event.eventId,previous.streamId,previous.sequence,previous.hash])+'\n');
        checked++;
        lastStream = row.stream_id;
        lastSeq = row.sequence_number;
      }
      if (onProgress && rows.length) {
        try { await onProgress(Object.freeze({checked, streams, pages: ++pages})); }
        catch { return fail('progress_failed'); }
      }
      if (rows.length<batchSize) break;
    }
    const sha256=digest.digest('hex');
    if (expectedDigest && expectedDigest!==sha256) return fail('checkpoint_mismatch');
    return Object.freeze({valid:true,checked,streams,sha256});
  } catch { destroy=true;return fail('snapshot_failed'); }
  finally {
    if (client) {
      try { await client.query('ROLLBACK'); } catch { destroy=true; }
      try { client.release(destroy); } finally { unguard(); }
    }
  }
}

module.exports={consistent,verifyPostgresSnapshot};
