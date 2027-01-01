'use strict';

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { setDefaultResultOrder } = require('node:dns');
const { readFileSync } = require('node:fs');
const { createStore, engines: names } = require('../../src/portable/store');
const api = require('auditweaver');

const engines = Object.freeze(Object.keys(names));
const env = process.env;

async function hostTransaction(engine, options, work, commit = true) {
  if (engine === 'mongodb') {
    const session = options.client.startSession();
    try {
      session.startTransaction({ readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' }, readPreference: 'primary' });
      const result = await work(session);
      if (commit) await session.commitTransaction();
      else if (session.inTransaction()) await session.abortTransaction();
      return result;
    } finally {
      try { if (session.inTransaction()) await session.abortTransaction(); }
      finally { await session.endSession(); }
    }
  }
  if (engine === 'mssql') {
    const transaction = options.pool.transaction();
    let ended = false;
    transaction.on('rollback', () => { ended = true; });
    await transaction.begin(options.sql.ISOLATION_LEVEL.READ_COMMITTED);
    try {
      const result = await work(transaction);
      if (commit) await transaction.commit();
      else await transaction.rollback();
      ended = true;
      return result;
    } finally { if (!ended) await transaction.rollback(); }
  }
  const connection = await options.pool.getConnection();
  let active = false;
  try {
    await connection.query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
    await connection.beginTransaction();
    active = true;
    const result = await work(connection);
    if (commit) await connection.commit();
    else await connection.rollback();
    active = false;
    return result;
  } finally {
    try { if (active) await connection.rollback(); }
    finally { await connection.release(); }
  }
}

async function setup(engine, databaseName, admin, options, work, port, connectAt) {
  const engineName = names[engine], store = createStore(engine, options);
  if (engine === 'mongodb') {
    for (const part of ['outbox', 'worker', 'policy', 'lifecycle']) await store.initialize(part);
  } else {
    for (const part of ['', 'Outbox', 'OutboxWorker', 'Policy', 'Lifecycle']) {
      const ddl = api['build' + engineName + part + 'Schema']();
      for (const statement of ddl.split('\n-- auditweaver:batch\n')) {
        if (engine === 'mssql') await options.pool.request().batch(statement);
        else await options.pool.query(statement);
      }
    }
  }
  const host = (fn, commit) => hostTransaction(engine, options, fn, commit);
  return work({ api, engineName, store, options, admin, databaseName, host, port, connectAt });
}

async function disposeSqlServer(admin, pool, databaseName, failure) {
  // Only the random database created above. Drain relay connections
  // that can still be closing on the server after pool.close().
  const errors = [];
  try { await pool.close(); } catch (error) { errors.push(error); }
  try {
    await admin.request().batch(`ALTER DATABASE [${databaseName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
      DROP DATABASE [${databaseName}]`);
  } catch (error) { errors.push(error); }
  if (errors.length) {
    const numbers = errors.map(error => error.number).filter(Number.isInteger);
    if (failure) errors.unshift(failure);
    throw new AggregateError(errors, 'SQL Server fixture disposal failed, SQL numbers ' + numbers.join(','));
  }
}

async function fixture(engine, work, prepare = setup) {
  assert.ok(engines.includes(engine));
  const databaseName = 'aw_' + randomBytes(8).toString('hex');
  if (engine === 'mongodb') {
    const { MongoClient } = require('mongodb');
    const port = Number(env.AUDIT_MONGODB_PORT || 12717);
    const url = 'mongodb://127.0.0.1:' + port;
    const client = new MongoClient(url, { directConnection: true, serverSelectionTimeoutMS: 10000 });
    try {
      await client.connect();
      const hello = await client.db('admin').command({ hello: 1 });
      assert.ok(hello.setName && hello.isWritablePrimary, 'A writable replica set is required');
      const connectAt = async (relayPort, fn) => {
        const other = new MongoClient('mongodb://127.0.0.1:' + relayPort,
          { directConnection: true, serverSelectionTimeoutMS: 5000, socketTimeoutMS: 5000 });
        try { await other.connect(); return await fn({ client: other, databaseName }); }
        finally { await other.close(); }
      };
      try { return await prepare(engine, databaseName, client, { client, databaseName }, work, port, connectAt); }
      finally { await client.db(databaseName).dropDatabase(); }
    } finally { await client.close(); }
  }

  const password = env.AUDIT_TEST_DB_PASSWORD;
  assert.ok(password, 'AUDIT_TEST_DB_PASSWORD is required');
  if (engine === 'mssql') {
    const sql = require('mssql');
    const config = { server: '127.0.0.1', port: Number(env.AUDIT_MSSQL_PORT || 11433),
      user: 'sa', password, options: { encrypt: true, trustServerCertificate: true, useUTC: true },
      pool: { min: 0, max: 8 }, requestTimeout: 20000 };
    const admin = new sql.ConnectionPool({ ...config, database: 'master' });
    const pool = new sql.ConnectionPool({ ...config, database: databaseName });
    try {
      await admin.connect();
      await admin.request().batch('CREATE DATABASE [' + databaseName + ']');
      let failure;
      try {
        await admin.request().batch('ALTER DATABASE [' + databaseName + '] SET ALLOW_SNAPSHOT_ISOLATION ON');
        await pool.connect();
        const connectAt = async (port, fn) => {
          const other = new sql.ConnectionPool({ ...config, database: databaseName, port });
          try { await other.connect(); return await fn({ pool: other, sql }); }
          finally { await other.close(); }
        };
        return await prepare(engine, databaseName, admin, { pool, sql }, work, config.port, connectAt);
      } catch (error) {
        failure = error;
        throw error;
      } finally {
        await disposeSqlServer(admin, pool, databaseName, failure);
      }
    } finally { await admin.close(); }
  }

  const mysql = engine === 'mysql';
  const driver = mysql ? require('mysql2/promise') : require('mariadb');
  const ssl = mysql && env.AUDIT_MYSQL_CA_FILE ?
    { ca: readFileSync(env.AUDIT_MYSQL_CA_FILE, 'utf8'), rejectUnauthorized: true, verifyIdentity: true } : undefined;
  const host = ssl ? env.AUDIT_MYSQL_HOST || 'localhost' : '127.0.0.1';
  if (host === 'localhost') setDefaultResultOrder('ipv4first');
  const config = { user: 'root', host, password, timezone: 'Z', connectTimeout: 10000,
    port: Number(mysql ? env.AUDIT_MYSQL_PORT || 13306 : env.AUDIT_MARIADB_PORT || 13307),
    connectionLimit: 8, ...(ssl ? { ssl } : {}) };
  const admin = driver.createPool({ ...config, connectionLimit: 1 });
  try {
    if (ssl) {
      const [cipher] = await admin.query("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
      assert.ok(cipher[0]?.Value, 'Expected a verified MySQL TLS session');
    }
    await admin.query('CREATE DATABASE ' + databaseName + ' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
    try {
      const pool = driver.createPool({ ...config, database: databaseName });
      const connectAt = async (port, fn) => {
        const other = driver.createPool({ ...config, database: databaseName, port });
        try { return await fn({ pool: other }); }
        finally { await other.end(); }
      };
      try { return await prepare(engine, databaseName, admin, { pool }, work, config.port, connectAt); }
      finally { await pool.end(); }
    } finally { await admin.query('DROP DATABASE ' + databaseName); }
  } finally { await admin.end(); }
}

module.exports = { fixture, engines };
