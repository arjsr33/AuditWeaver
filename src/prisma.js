'use strict';
const api = require('./index.js');
module.exports = {
  PrismaAuditError: api.PrismaAuditError,
  createPrismaAuditExtension: api.createPrismaAuditExtension
};
