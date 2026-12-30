'use strict';

const { optionsFor } = require('../options');
const { assertSafeIdentifier } = require('../transports/shared');

function namespace({schemaName, databaseName}, mssql = false) {
  if (databaseName !== undefined && (schemaName !== undefined || mssql)) {
    throw new TypeError('Supply a single SQL namespace');
  }
  if (schemaName !== undefined) return assertSafeIdentifier(schemaName, 'schemaName');
  if (databaseName !== undefined) return assertSafeIdentifier(databaseName, 'databaseName');
  return mssql ? 'dbo' : undefined;
}

function qualify(table, schema, mssql) {
  assertSafeIdentifier(table, 'tableName');
  if (schema !== undefined) assertSafeIdentifier(schema, 'schemaName');
  if (mssql) return '[' + (schema ?? 'dbo') + '].[' + table + ']';
  return (schema ? '\x60' + schema + '\x60.' : '') + '\x60' + table + '\x60';
}

function timeouts({statementTimeoutMs,lockTimeoutMs}) {
  for (const value of [statementTimeoutMs, lockTimeoutMs]) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 1 || value > 86400000)) {
      throw new RangeError('SQL timeouts require 1 to 86400000 milliseconds');
    }
  }
  return Object.freeze({statementTimeoutMs,lockTimeoutMs});
}

function deleteLimit(config = {}) {
  const {limit, batchSize} = optionsFor(config,['limit','batchSize'],'Audit purge');
  if (limit !== undefined && batchSize !== undefined) throw new TypeError('Supply one audit purge limit');
  const value = limit === undefined ? batchSize : limit;
  if (value === undefined) return '';
  if (!Number.isSafeInteger(value) || value < 1 || value > 10000) throw new RangeError('Purge limit requires 1 to 10000 rows');
  return value;
}

// This guard belongs to a checkout, never the application's pool. A client
// emitting a connection error is not eligible for release back to that pool.
function guard(client, fail) {
  if (!client?.on) return () => {};
  client.on('error', fail);
  return () => client.removeListener('error', fail);
}

function mysqlResult(maria, response) {
  if (maria) return response;
  if (!Array.isArray(response)) throw new TypeError('MySQL execute must return the mysql2 [result, fields] tuple');
  return response[0];
}

// Restore session settings before release, even if an application callback
// failed. Never pool a connection with unknown settings or transaction state.
async function mysqlCheckout(pool, maria, limits, callback, external) {
  const client = external ?? await pool.getConnection();
  let broken = false;
  const discard = () => { broken = true; };
  const unguard = guard(client, discard);
  const {statementTimeoutMs, lockTimeoutMs} = limits;
  const settings = [];
  if (lockTimeoutMs !== undefined) settings.push(['innodb_lock_wait_timeout', Math.ceil(lockTimeoutMs/1000)]);
  if (statementTimeoutMs !== undefined) settings.push(maria ?
    ['max_statement_time', statementTimeoutMs/1000] : ['max_execution_time', statementTimeoutMs]);
  const raw = async (statement, values = []) => {
    if (broken) throw new Error('SQL connection lost');
    const query = statementTimeoutMs === undefined ? statement : {sql:statement,timeout:statementTimeoutMs};
    const response = await client.execute(query, values);
    if (broken) throw new Error('SQL connection lost');
    return mysqlResult(maria,response);
  };
  let restore,value,problem,failed=false;
  try {
    if (settings.length) {
      const [old] = await raw('SELECT ' + settings.map(([k])=>'@@SESSION.'+k+' AS '+k).join(','));
      const set = 'SET ' + settings.map(([k])=>'SESSION '+k+(k==='max_statement_time'?'=?':'=CAST(? AS UNSIGNED)')).join(',');
      restore = () => raw(set, settings.map(([k])=>old[k]));
      await raw(set, settings.map(([,v])=>v));
    }
    value = await callback(raw, client, discard);
  } catch (error) {
    failed=true;
    problem=error;
  } finally {
    try {
      if (!broken && restore) {
        try { await restore(); } catch { discard(); }
      }
      if (!external) {
        if (broken) client.destroy();
        else await client.release();
      }
    } finally { unguard(); }
  }
  if(external && broken)throw Object.assign(new Error('Discard external SQL connection'),{status:'unknown'});
  if(failed)throw problem;
  return value;
}

// node-mssql query() uses sp_executesql. SET applies only within this RPC,
// including when the request terminates abnormally. Do not use batch().
// Tedious can check the local year before encoding a UTC DateTime2. In
// positive offsets the final UTC day can look like year 10000. Bind that
// day as ISO 8601 text for SQL Server's lossless conversion to datetime2(3).
function msInput(request, sql, name, type, value) {
  if (value instanceof Date && value.getUTCFullYear() === 9999 &&
      value.getUTCMonth() === 11 && value.getUTCDate() === 31) {
    return request.input(name, sql.NVarChar(23), value.toISOString().slice(0, -1));
  }
  return request.input(name, type, value);
}

function msQuery(request, statement, limits) {
  const lock = limits.lockTimeoutMs;
  return request.query(lock===undefined ? statement : 'SET LOCK_TIMEOUT '+lock+';\n'+statement);
}

function msRequest(pool, limits) {
  if (limits.statementTimeoutMs === undefined) return pool.request();
  const request = pool.request({requestTimeout:limits.statementTimeoutMs});
  if (request.overrides?.requestTimeout !== limits.statementTimeoutMs) {
    throw new TypeError('MSSQL driver must support requestTimeout overrides');
  }
  return request;
}

const listening=new WeakMap();
async function withPoolGuard(pool,work) {
  // node-mssql forwards Tedious errors to the pool. Share one temporary
  // listener for overlapping checkouts without disturbing application hooks.
  if(!pool.on)return work();
  let state=listening.get(pool);
  if(!state) {
    state={users:0,listener:()=>{}};
    listening.set(pool,state);
    pool.on('error',state.listener);
  }
  state.users++;
  try{return await work();}
  finally {
    if(--state.users===0) {
      pool.removeListener('error',state.listener);
      listening.delete(pool);
    }
  }
}

module.exports = { msInput, withPoolGuard, namespace, qualify, timeouts, deleteLimit, guard, mysqlResult, mysqlCheckout, msQuery, msRequest };
