'use strict';

const {
  buildMySqlSchema,
  createAuditContext,
  createAuditLogger,
  createExpressAuditMiddleware,
  MySqlAuditTransport
} = require('auditweaver');

// Mount after authentication. identity(req, res) reads the application's verified session.
// onFailure receives sanitized evidence of writes the response middleware could not complete.
function createExpressMysqlAudit({
  execute,
  integrityKey,
  serviceName,
  environment = process.env.NODE_ENV || 'development',
  tableName = 'audit_events',
  identity,
  onFailure,
  shouldLog = req => !(req.method === 'GET' && req.originalUrl?.split('?', 1)[0] === '/health')
}) {
  if (typeof identity !== 'function' || typeof onFailure !== 'function') {
    throw new TypeError('Provide an authenticated identity resolver and an audit failure observer');
  }
  const transport = new MySqlAuditTransport({
    execute,
    tableName
  });

  const logger = createAuditLogger({
    serviceName,
    environment,
    integrityKey,
    transport
  });

  const context = createAuditContext();
  return {
    logger,
    context,
    middleware: createExpressAuditMiddleware(logger, {trustedContext:{context, identity}, shouldLog, onFailure}),
    schemaSql: buildMySqlSchema(tableName)
  };
}

function attachRouteAudit(event) {
  return function routeAuditContext(req, res, next) {
    res.locals.audit = typeof event === 'function' ? event(req, res) : event;
    next();
  };
}

module.exports = {
  attachRouteAudit,
  createExpressMysqlAudit
};
