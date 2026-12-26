'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const api = require('auditweaver');
const enabled = process.env.AUDIT_INTEGRATION==='1' && (!process.env.AUDIT_INTEGRATION_DATABASES ||
  process.env.AUDIT_INTEGRATION_DATABASES.split(',').includes('postgres'));

test('AW-01 distinct PostgreSQL read/write privileges, schema damage and lost connectivity',{skip:!enabled,timeout:60000},async()=>{
  const { Pool } = require('pg');
  const pool = new Pool({host:'127.0.0.1',port:Number(process.env.AUDIT_POSTGRES_PORT||15432),user:'postgres',
    password:process.env.AUDIT_TEST_DB_PASSWORD,database:'auditweaver_test',connectionTimeoutMillis:5000,statement_timeout:10000});
  const schemaName = 'aw_'+randomBytes(8).toString('hex');
  const role = schemaName+'_role', reader = schemaName+'_reader', table = schemaName+'.audit_events';
  const client = await pool.connect(), other = await pool.connect();
  const transport = new api.PostgresAuditTransport({client,schemaName});
  const auditor = new api.PostgresAuditTransport({client:other,schemaName});
  const key = randomBytes(32);
  const check = (h,read,write)=>{
    assert.equal(h.ready,read && write);
    assert.equal(h.readReady,read);
    assert.equal(h.writeReady,write);
  };
  try {
    await client.query('CREATE SCHEMA '+schemaName);
    await client.query(api.buildPostgresSchema('audit_events',schemaName));
    await client.query('CREATE ROLE '+role+'; CREATE ROLE '+reader);
    await client.query('GRANT USAGE ON SCHEMA '+schemaName+' TO '+role+','+reader);
    await client.query('GRANT SELECT ON '+table+' TO '+reader);
    await other.query('SET ROLE '+reader);
    let written=0;
    for (const [read,write] of [[false,false],[false,true],[true,false],[true,true],[true,false],[false,true]]) {
      await client.query('REVOKE ALL ON '+table+' FROM '+role);
      if (read) await client.query('GRANT SELECT ON '+table+' TO '+role);
      if (write) await client.query('GRANT INSERT ON '+table+' TO '+role);
      await client.query('SET ROLE '+role);
      const h=await transport.health();
      assert.equal(h.readable,read);
      assert.equal(h.writable,write);
      check(h,read,write);
      assert.equal((await auditor.query()).length,written);
      const logger = api.createAuditLogger({transport,integrityKey:key,serviceName:'role-test'});
      const attempt = logger.log({eventType:'test.created',tenantId:randomUUID()});
      if (write) {
        const event=await attempt;
        written++;
        const [stored]=await auditor.query({streamId:event.integrity.streamId});
        assert.equal(api.verifyEvent(stored,key),true);
        assert.equal(stored.eventId,event.eventId);
      } else await assert.rejects(attempt,e=>e.code==='42501' || e.cause?.code==='42501');
      await logger.close().catch(()=>{});
      if (!read) await assert.rejects(transport.query(),{code:'42501'});
      await client.query('RESET ROLE');
    }
    await client.query('ALTER TABLE '+table+' RENAME COLUMN event_json TO unavailable');
    const damaged=await transport.health();
    assert.equal(damaged.writable,true);
    assert.deepEqual(damaged.missingColumns,['event_json']);
    check(damaged,false,false);
    await client.query('ALTER TABLE '+table+' RENAME COLUMN unavailable TO event_json');
    await client.query('ALTER TABLE '+table+' DROP CONSTRAINT audit_events_stream_id_sequence_number_key');
    const damagedIndex=await transport.health();
    assert.equal(damagedIndex.identityKeys,false);
    check(damagedIndex,false,false);
    await client.query('ALTER TABLE '+table+' RENAME TO unavailable');
    const missing=await transport.health();
    assert.equal(missing.tablePresent,false);
    check(missing,false,false);
    const disconnected=await pool.connect();
    const probe=new api.PostgresAuditTransport({client:disconnected,schemaName});
    disconnected.release(true);
    const offline=await probe.health();
    assert.equal(offline.reachable,false);
    check(offline,false,false);
  } finally {
    await other.query('RESET ROLE'); await client.query('RESET ROLE');
    await client.query('DROP SCHEMA IF EXISTS '+schemaName+' CASCADE');
    await client.query('DROP ROLE IF EXISTS '+role+','+reader);
    other.release(); client.release(); await pool.end();
  }
});
