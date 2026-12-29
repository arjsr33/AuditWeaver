'use strict';
const { schemaStatus } = require('../transports/strict-schema');

const { PostgresAuditTransport } = require('../transports/postgres');
const { assertSafeIdentifier, guardPostgresClient } = require('../transports/shared');
const { optionsFor } = require('../options');

const names = ['schemaName','outboxTableName','progressTableName','streamTableName'];
const sourceV2 = [
  'capture_order BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE',
  'captured_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp()',
  'lock_guard BOOLEAN GENERATED ALWAYS AS (TRUE) STORED'
];
const progressV2 = [
  'delivered_at TIMESTAMPTZ(3)',
  'prior_attempts INTEGER NOT NULL DEFAULT 0 CHECK (prior_attempts >= 0)',
  'recoveries INTEGER NOT NULL DEFAULT 0 CHECK (recoveries BETWEEN 0 AND 100)',
  'last_recovery_at TIMESTAMPTZ(3)'
];
const defaults = ['public','audit_outbox','outbox_progress','outbox_streams'];

function resolve(options) {
  return names.map((key,i)=>assertSafeIdentifier(options[key] === undefined ? defaults[i] : options[key],key));
}

function buildPostgresOutboxMigration(input) {
  const options = optionsFor(input,[...names.slice(0,3),'fromVersion'],'Outbox migration');
  if (options.fromVersion !== 1) throw new TypeError('Only the outbox schema upgrade from version 1 to 2 is supported');
  const [schema,source,progress] = resolve(options);
  const srcTable = `"${schema}"."${source}"`;
  const progTable = `"${schema}"."${progress}"`;
  const queueTable = `"${schema}"."${source}_queue"`;
  const enqueueFn = `"${schema}"."${source}_enqueue"`;
  const immutableFn = `"${schema}"."${source}_deny_mutation"`;
  const add = (table,fields)=>`ALTER TABLE ${table} ADD COLUMN ${fields.join(', ADD COLUMN ')};`;
  return [
    add(srcTable, sourceV2),
    add(progTable, progressV2),
    `ALTER TABLE ${progTable} SET (toast_tuple_target = 128, autovacuum_vacuum_scale_factor = 0.05, autovacuum_vacuum_threshold = 50);`,
    `DROP INDEX IF EXISTS "${schema}"."${progress}_ready";`,
    `CREATE INDEX IF NOT EXISTS "${progress}_ready" ON ${progTable} (status, next_attempt_at, lease_until) WHERE status IN ('pending', 'quarantined');`,
    `CREATE INDEX IF NOT EXISTS "${progress}_event_id" ON ${progTable} (event_id) WHERE event_id IS NOT NULL;`,
    `CREATE INDEX IF NOT EXISTS "${progress}_succeeded_delivered" ON ${progTable} (delivered_at, delivery_id) WHERE status = 'succeeded' AND delivered_at IS NOT NULL;`,
    `CREATE TABLE IF NOT EXISTS ${queueTable} (\n  delivery_id UUID NOT NULL PRIMARY KEY,\n  capture_order BIGINT NOT NULL UNIQUE\n) WITH (autovacuum_vacuum_scale_factor = 0.05, autovacuum_vacuum_threshold = 50);`,
    `CREATE OR REPLACE FUNCTION ${enqueueFn}() RETURNS trigger LANGUAGE plpgsql AS $body$\nBEGIN\n  INSERT INTO ${queueTable} (delivery_id, capture_order) VALUES (NEW.delivery_id, NEW.capture_order) ON CONFLICT DO NOTHING;\n  RETURN NEW;\nEND;\n$body$;`,
    `DO $body$ BEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = '${srcTable}'::regclass AND tgname = '${source}_enqueue_trg') THEN\n    CREATE TRIGGER "${source}_enqueue_trg" AFTER INSERT ON ${srcTable}\n      FOR EACH ROW EXECUTE FUNCTION ${enqueueFn}();\n  END IF;\nEND $body$;`,
    `CREATE OR REPLACE FUNCTION ${immutableFn}() RETURNS trigger LANGUAGE plpgsql AS $body$\nBEGIN RAISE EXCEPTION 'Audit outbox records are immutable'; END;\n$body$;`,
    `DO $body$ BEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = '${srcTable}'::regclass AND tgname = '${source}_immutable') THEN\n    CREATE TRIGGER "${source}_immutable" BEFORE UPDATE ON ${srcTable}\n      FOR EACH ROW EXECUTE FUNCTION ${immutableFn}();\n  END IF;\nEND $body$;`,
    `INSERT INTO ${queueTable} (delivery_id, capture_order)\n  SELECT o.delivery_id, o.capture_order FROM ${srcTable} o\n  LEFT JOIN ${progTable} p ON p.delivery_id = o.delivery_id\n  WHERE p.delivery_id IS NULL OR p.status = 'pending'\n  ON CONFLICT DO NOTHING;`
  ].join('\n');
}

const unavailable = Object.freeze({reachable:false,captureReady:false,workerReady:false,readReady:false,writeReady:false});
async function checkPostgresReadiness(input) {
  const options = optionsFor(input,[...names,'client','auditTableName','capacityLimited','strictSchema'],'PostgreSQL readiness');
  const { client,auditTableName='audit_events',capacityLimited=false } = options;
  const [schemaName,outbox,progress,stream] = resolve(options);
  const queue = `${outbox}_queue`;
  const audit = new PostgresAuditTransport({client, schemaName,tableName:auditTableName,strictSchema:options.strictSchema});
  if (typeof capacityLimited !== 'boolean') throw new TypeError('capacityLimited requires a boolean');
  try {
    // Validate unique keys by attribute and predicate, required enabled triggers,
    // and lock_guard-only UPDATE privilege on audit_outbox for non-owner worker roles.
    const {rows}=await client.query(`SELECT c.relname, has_schema_privilege(n.oid,'USAGE') AS usable,
      has_table_privilege(c.oid,'SELECT') AS r, has_table_privilege(c.oid,'INSERT') AS w,
      has_table_privilege(c.oid,'DELETE') AS d,
      (has_table_privilege(c.oid,'UPDATE,DELETE,TRUNCATE') OR
        CASE WHEN current_setting('server_version_num')::int >= 170000 THEN has_table_privilege(c.oid,'MAINTAIN') ELSE false END) AS quota,
      has_table_privilege(c.oid,'UPDATE') AS u,
      (CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attname='lock_guard' AND NOT a.attisdropped)
        THEN has_column_privilege(c.oid,'lock_guard','UPDATE') ELSE false END) AS lock_guard_updatable,
      EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
        AND a.attname <> 'lock_guard' AND has_column_privilege(c.oid,a.attname,'UPDATE')) AS source_mutable,
      (pg_has_role(current_user,c.relowner,'USAGE') OR current_setting('is_superuser')='on') AS privileged_role,
      EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
        JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
        WHERE t.tgrelid=c.oid AND NOT t.tgisinternal AND t.tgconstraint=0 AND NOT t.tgdeferrable
          AND t.tgenabled IN ('O','A') AND t.tgname=$3 AND t.tgtype=5 AND t.tgattr=''::int2vector
          AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND pn.nspname=$1 AND p.proname=$4) AS enqueue_trg_ok,
      EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
        JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
        WHERE t.tgrelid=c.oid AND NOT t.tgisinternal AND t.tgconstraint=0 AND NOT t.tgdeferrable
          AND t.tgenabled IN ('O','A') AND t.tgname=$5 AND t.tgtype=19 AND t.tgattr=''::int2vector
          AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND pn.nspname=$1 AND p.proname=$6) AS immutable_trg_ok,
      ARRAY(SELECT attname::text FROM pg_catalog.pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped) AS cols,
      ARRAY(SELECT a.attname::text || COALESCE(pg_get_expr(i.indpred,i.indrelid),'')
        FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=i.indkey[0]
        WHERE i.indrelid=c.oid AND i.indisunique AND i.indisvalid AND i.indisready AND i.indimmediate
          AND i.indnkeyatts=1 AND i.indexprs IS NULL) AS keys
      FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname=$1 AND c.relname=ANY($2::name[]) AND c.relkind IN ('r','p')`,
      [schemaName,[outbox,queue,progress,stream],`${outbox}_enqueue_trg`,`${outbox}_enqueue`,`${outbox}_immutable`,`${outbox}_deny_mutation`]);
    const valid=(name,fields,keys,grants)=>{
      const row=rows.find(r=>r.relname===name);
      return Boolean(row?.usable && grants.every(g=>row[g]===true) &&
        fields.split(' ').every(x=>row.cols.includes(x)) && keys.every(k=>row.keys.includes(k)));
    };
    const outboxRow = rows.find(r=>r.relname===outbox);
    const lockGuardSafe = Boolean(outboxRow?.lock_guard_updatable === true &&
      (outboxRow?.privileged_role === true || outboxRow?.source_mutable === false));
    const triggersOk = Boolean(outboxRow?.enqueue_trg_ok === true && outboxRow?.immutable_trg_ok === true);
    const source=(grants)=>valid(outbox,'delivery_id transaction_id is_primary content_hash intent_json capture_order captured_at lock_guard',
      ['delivery_id','transaction_id(is_primary = true)','capture_order'],grants) && triggersOk;
    const queueValid=(grants)=>valid(queue,'delivery_id capture_order',['delivery_id','capture_order'],grants);
    const captureReady=source(capacityLimited ? ['r','w','quota'] : ['r','w']) && queueValid(['w']);
    const {readReady,writeReady,schemaChecked,incompatibleColumns}=await audit.health();
    const workerReady=readReady && writeReady && source(['r']) && lockGuardSafe && queueValid(['r','w','d']) &&
      valid(progress,'delivery_id content_hash status attempts started_at next_attempt_at lease_token lease_until last_code prepared_json event_id event_hash stream_id sequence_number delivered_at prior_attempts recoveries last_recovery_at',['delivery_id'],['r','w','u']) &&
      valid(stream,'stream_id key_id sequence_number event_hash last_event_id',['stream_id'],['r','w','u']);
    return Object.freeze({reachable:true,captureReady,workerReady,readReady,writeReady,
      ...(options.strictSchema && {schemaChecked,incompatibleColumns})});
  } catch { return options.strictSchema ? Object.freeze({...unavailable,...schemaStatus()}) : unavailable; }
}

async function poolReadiness(pool,options) {
  let client;
  let broken = false;
  let unguard = () => {};
  try {
    client = await pool.connect();
    unguard = guardPostgresClient(client, () => { broken = true; });
    return await checkPostgresReadiness({...options,client});
  } catch { broken = true; return unavailable; }
  finally {
    if (client) {
      try { client.release(broken); } finally { unguard(); }
    }
  }
}

module.exports = { sourceV2,progressV2,buildPostgresOutboxMigration,checkPostgresReadiness,poolReadiness };
