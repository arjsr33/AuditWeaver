'use strict';

const { randomUUID } = require('node:crypto');
const express = require('express');
const { createAuditContext, createAuditLogger, createExpressAuditMiddleware,
  createPostgresOutbox, PostgresAuditTransport, verifyEvent } = require('auditweaver');

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

// Mount these protected routes after your session system. The application owns
// the pool, permission decisions, key storage and outbox worker scheduler.
function createDocumentApp({ pool, integrityKey, keyId, schemaName = 'public', verificationKeys = { [keyId]: integrityKey },
  resolveSession, onAuditFailure }) {
  if (typeof resolveSession !== 'function' || typeof onAuditFailure !== 'function') {
    throw new TypeError('Provide a session resolver and an audit failure monitor');
  }
  const app = express();
  const context = createAuditContext();
  const logger = createAuditLogger({ transport: new PostgresAuditTransport({ client: pool, schemaName }),
    serviceName: 'documents-api', integrityKey, keyId });
  const reader = context.bind(logger);
  const outbox = createPostgresOutbox({ pool, schemaName, maxStoredEvents: 10000,
    maxStoredBytes: 8 * 1024 * 1024, statementTimeoutMs: 5000, lockTimeoutMs: 2000 });

  app.use(async (req, res, next) => {
    const session = await resolveSession(req);
    if (!session) return res.sendStatus(401);
    res.locals.identity = Object.freeze({ tenantId: session.tenantId,
      actor: Object.freeze({ type: 'user', id: session.actorId }), correlationId: randomUUID() });
    res.locals.canApprove = session.canApprove === true;
    res.locals.canReview = session.canReview === true;
    next();
  });
  const httpAudit = createExpressAuditMiddleware(logger, {
    trustedContext: { context, identity: (_req, res) => res.locals.identity },
    onFailure: onAuditFailure
  });
  app.use(httpAudit);

  app.post('/documents/:id/approve', async (req, res) => {
    if (!res.locals.canApprove) return res.sendStatus(403);
    if (!uuid.test(req.params.id)) return res.sendStatus(400);
    const identity = res.locals.identity;
    const transactionId = randomUUID();
    const descriptor = { ...identity, transactionId, intent: { deliveryId: randomUUID(),
      occurredAt: new Date().toISOString(), kind: 'update', result: 'success', resourceId: req.params.id } };
    let unavailable = false;
    try {
      await outbox.transaction(descriptor, async tx => {
        const updated = await tx.query(
          "UPDATE app_documents SET status = 'approved' WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
          [identity.tenantId, req.params.id]
        );
        if (updated.rowCount !== 1) {
          unavailable = true;
          throw new Error('Document unavailable for approval');
        }
      });
    } catch (error) {
      if (unavailable && error.code === 'AUDIT_OUTBOX_WORK_FAILED') return res.sendStatus(409);
      // Correlate an uncertain result with the host's retained command descriptor.
      return res.status(503).json({ code: 'APPROVAL_UNCONFIRMED', transactionId });
    }
    return res.status(200).json({ transactionId });
  });

  app.get('/audit/changes', async (_req, res) => {
    if (!res.locals.canReview) return res.sendStatus(403);
    const rows = await context.run(res.locals.identity, () => reader.query({ eventType: 'audit.outbox.update', limit: 50 }));
    for (const event of rows) {
      if (!verifyEvent(event, verificationKeys) || event.eventType !== 'audit.outbox.update') {
        return res.status(503).json({ code: 'HISTORY_UNVERIFIED' });
      }
    }
    return res.json(rows.map(event => ({ id: event.eventId, documentId: event.resource.id,
      transactionId: event.operation.transactionId, occurredAt: event.operation.occurredAt })));
  });
  app.use((error, _req, res, next) => {
    if (res.headersSent) return next(error);
    res.status(503).json({ code: 'REQUEST_UNAVAILABLE' });
  });
  return { app, async close() { await httpAudit.flush(); await logger.close(); } };
}

module.exports = { createDocumentApp };
