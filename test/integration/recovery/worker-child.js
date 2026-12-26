'use strict';

const { Pool } = require('pg');
const { createPostgresOutboxWorker } = require('../../../src/delivery/postgres-worker');

const {window: crashWindow, timestamp, ...config} = JSON.parse(process.env.AUDIT_RECOVERY_WORKER_CONFIG);
const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT), user: 'postgres',
  password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test', max: 2 });
const audit = `"${config.schemaName}"."audit_events"`;
const pause = async (stage) => {
  process.send({ stage });
  await new Promise(() => {});
};
const wrapped = { async connect() {
  const client = await pool.connect();
  let inserted = false;
  return { async query(statement, values) {
    const append = typeof statement === 'string' && statement.startsWith(`INSERT INTO ${audit}`);
    if (append && crashWindow === 'before_append') await pause(crashWindow);
    const result = await client.query(statement, values);
    if (append) {
      inserted = true;
      if (crashWindow === 'after_append') await pause(crashWindow);
    }
    if (statement === 'COMMIT' && inserted && crashWindow === 'after_commit') await pause(crashWindow);
    return result;
  }, release(destroyed) { client.release(destroyed); } };
} };
const worker = createPostgresOutboxWorker({ ...config, pool: wrapped, outboxTableName: 'outbox',
  integrityKey: Buffer.from(config.integrityKey, 'base64'), now: () => new Date(timestamp) });
worker.runOnce().then(() => process.send({ stage: 'unexpected_completion' }), () => process.send({ stage: 'unexpected_failure' }));
