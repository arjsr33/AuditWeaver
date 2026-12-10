'use strict';

const { MemoryAuditTransport } = require('./transports/memory');
const {
  MySqlAuditTransport,
  MariaDbAuditTransport,
  MsSqlAuditTransport,
  buildMySqlSchema,
  buildMariaDbSchema,
  buildMsSqlSchema
} = require('./transports/sql');
const { MongoDbAuditTransport } = require('./transports/mongodb');

const { PostgresAuditTransport, buildPostgresSchema } = require('./transports/postgres');

module.exports = {
  PostgresAuditTransport, buildPostgresSchema,
  MemoryAuditTransport,
  MySqlAuditTransport,
  MariaDbAuditTransport,
  MsSqlAuditTransport,
  MongoDbAuditTransport,
  buildMySqlSchema,
  buildMariaDbSchema,
  buildMsSqlSchema
};
