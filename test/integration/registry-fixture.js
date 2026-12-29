'use strict';
const { randomBytes } = require('node:crypto');
const api = require('auditweaver');

async function postgres(work) {
  const { Pool } = require('pg');
  const pool = new Pool({ host: '127.0.0.1', port: Number(process.env.AUDIT_POSTGRES_PORT || 15432),
    user: 'postgres', password: process.env.AUDIT_TEST_DB_PASSWORD, database: 'auditweaver_test',
    connectionTimeoutMillis: 5000, statement_timeout: 15000 });
  const schemaName = 'aw_' + randomBytes(8).toString('hex');
  try {
    await pool.query('CREATE SCHEMA ' + schemaName);
    await pool.query(api.buildPostgresSchema('audit_events', schemaName));
    await pool.query(api.buildPostgresOutboxSchema('audit_outbox', schemaName));
    await pool.query(api.buildPostgresOutboxWorkerSchema({ schemaName }));
    const host = async fn => {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const result = await fn(client);
        await client.query('COMMIT');
        return result;
      } finally { client.release(true); }
    };
    await work({ host, options: { pool, schemaName }, engineName: 'Postgres' });
  } finally {
    try { await pool.query('DROP SCHEMA IF EXISTS ' + schemaName + ' CASCADE'); }
    finally { await pool.end(); }
  }
}

module.exports = { postgres };
