'use strict';
const { optionsFor } = require('./options');

const { types } = require('node:util');
const { capacityReporter } = require('./frameworks/capacity');
const { runDetachedContext } = require('./context');
const { validateEvidenceOptions, normalizeClassification } = require('./compliance');
const { text, assertRecord, snapshotJson } = require('./validation');
const { projectAuditError } = require('./errors');
const { stripQueryString } = require('./redaction');

const CORRELATION_ID = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/u;

function safeCorrelationId(value) {
  return typeof value === 'string' && CORRELATION_ID.test(value) ? value : 'express-hook';
}

function safeRequestId(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return undefined;
}

function defaultResultForStatus(statusCode) {
  if (statusCode >= 200 && statusCode < 400) return 'success';
  if (statusCode === 401 || statusCode === 403) return 'denied';
  if (statusCode >= 500) return 'error';
  return 'failure';
}

function createExpressAuditMiddleware(logger, options = {}) {
  options = optionsFor(options,['eventType', 'action', 'classification', 'severity', 'tenantId', 'metadata', 'compliance', 'retention', 'shouldLog', 'onError', 'onFailure', 'trustedContext', 'maxPending'],'Express');
  if (!logger || typeof logger.log !== 'function') {
    throw new TypeError('createExpressAuditMiddleware requires an AuditLogger instance');
  }
  if (options.trustedContext !== undefined) {
    options.trustedContext=optionsFor(options.trustedContext,['context','identity'],'Express trusted context');
    if (options.tenantId!==undefined) throw new TypeError('Trusted identity already selects the tenant');
  }
  if (options.trustedContext && (typeof options.trustedContext.context?.bind !== 'function' ||
    typeof options.trustedContext.context?.run !== 'function' || typeof options.trustedContext.identity !== 'function')) {
    throw new TypeError('Express trusted context requires a manager and authenticated identity resolver');
  }
  for (const [key,bound] of [['eventType',150],['action',150],['tenantId',200]]) {
    if (options[key]!==undefined) text(options[key],key,bound);
  }
  normalizeClassification(options.classification);
  if (options.severity!==undefined && !['low','medium','high','critical'].includes(options.severity)) throw new TypeError('Invalid Express severity');
  for (const key of ['compliance','retention']) {
    if (options[key]!=null) options[key]=snapshotJson(options[key],{rejectUnsafeKeys:true,rejectUndefined:true});
  }
  validateEvidenceOptions(options);
  const trusted = options.trustedContext;
  const scoped = trusted?.context.bind(logger);
  for (const key of ['shouldLog', 'onError','onFailure']) {
    if (options[key] !== undefined && typeof options[key] !== 'function') {
      throw new TypeError(`Audit middleware ${key} must be a function`);
    }
  }
  let baseMetadata = {};
  if (options.metadata !== undefined && options.metadata !== null) {
    assertRecord(options.metadata, 'Audit middleware metadata');
    baseMetadata = snapshotJson(options.metadata, { maxBytes: logger.maxEventBytes, rejectUnsafeKeys: true });
    assertRecord(baseMetadata, 'Audit middleware metadata');
  }
  const maxPending = options.maxPending ?? logger.maxPending ?? 1000;
  if (!Number.isSafeInteger(maxPending) || maxPending < 1) throw new TypeError('Express maxPending must be a positive safe integer');
  const pending = new Set();
  const capacity = capacityReporter((droppedCount, req, res) => {
    const error = Object.assign(new Error('HTTP audit hook capacity exceeded'), { code: 'AUDIT_HOOK_CAPACITY', droppedCount });
    return reportError(error, req, res, droppedCount);
  });
  const shouldLog = options.shouldLog || (() => true);
  async function reportError(error, req, res, droppedCount, correlationId) {
    if (options.onFailure) {
      try {
        const resolvedId = safeCorrelationId(correlationId ?? safeRequestId(req?.id));
        const evidence = droppedCount
          ? Object.freeze({category:'instrumentation',code:'hook_capacity_exceeded',correlationId:resolvedId,droppedCount})
          : projectAuditError(error,{category:'instrumentation',correlationId:resolvedId});
        await options.onFailure(evidence);
      }
      catch { process.emitWarning('The audit failure observer failed', {code:'AUDIT_ERROR_HANDLER_FAILED'}); }
      return;
    }
    if (options.onError) {
      try {
        await options.onError(error, req, res);
        return;
      } catch {
        process.emitWarning('The audit middleware error handler failed; check the configured error sink.', { code: 'AUDIT_ERROR_HANDLER_FAILED' });
        return;
      }
    }
    if (droppedCount) {
      process.emitWarning(`HTTP audit hook capacity exceeded for ${droppedCount} completions.`, { code:'AUDIT_HOOK_CAPACITY' });
      return;
    }
    process.emitWarning('An HTTP audit event could not be persisted; configure onError to monitor audit failures.', { code: 'AUDIT_WRITE_FAILED' });
  }

  function expressAuditMiddleware(req, res, next) {
    const startedAt = process.hrtime.bigint();
    let completed = false;
    async function persist(aborted) {
      let correlationId;
      try {
        if (!await shouldLog(req, res)) return;
        const locals = res.locals;
        if (types.isProxy(locals)) throw new TypeError('Audit route locals must be data properties');
        const descriptor = locals && Object.getOwnPropertyDescriptor(locals, 'audit');
        if (descriptor && !Object.hasOwn(descriptor, 'value')) throw new TypeError('Audit route locals must be data properties');
        const snapshotOptions = { maxBytes: logger.maxEventBytes, rejectUnsafeKeys: true };
        const localAudit = snapshotJson(descriptor?.value ?? {}, snapshotOptions);
        assertRecord(localAudit, 'Audit route context');
        for (const section of ['metadata', 'outcome', 'compliance', 'retention']) {
          if (localAudit[section] != null) assertRecord(localAudit[section], `Audit route ${section}`);
        }
        const routeTemplate = localAudit.route || req.route?.path;
        const route = typeof routeTemplate === 'string' ? stripQueryString(routeTemplate) : '[unmatched]';
        const event = {
          eventType: localAudit.eventType || options.eventType || (aborted ? 'http.request.aborted' : 'http.request.completed'),
          action: localAudit.action || options.action || (aborted ? 'http_request_aborted' : 'http_request_completed'),
          classification: localAudit.classification || options.classification || 'general',
          severity: localAudit.severity || options.severity || 'low',
          subject: localAudit.subject || null,
          resource: localAudit.resource || { type: 'http_route', id: route },
          request: {
            requestId: req.id == null ? null : String(req.id),
            ip: req.ip || req.socket?.remoteAddress || null,
            userAgent: typeof req.get === 'function' ? req.get('user-agent') : req.headers?.['user-agent'],
            method: req.method,
            route
          },
          outcome: {
            ...localAudit.outcome,
            result: aborted ? 'error' : localAudit.outcome?.result || defaultResultForStatus(res.statusCode),
            httpStatus: aborted ? undefined : res.statusCode,
            reasonCode: aborted ? 'connection_closed' : localAudit.outcome?.reasonCode,
            durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6
          },
          data: localAudit.data || null,
          metadata: { ...baseMetadata, ...(localAudit.metadata || {}) },
          compliance: localAudit.compliance || options.compliance || {},
          retention: localAudit.retention || options.retention || {},
          consumerRequest: localAudit.consumerRequest || null
        };
        if (trusted) {
          const identity = await trusted.identity(req,res);
          correlationId = identity?.correlationId;
          await runDetachedContext(trusted.context, identity, () => scoped.log(event));
        } else {
          event.tenantId = localAudit.tenantId ?? options.tenantId;
          event.actor = localAudit.actor || {
            type: req.user?.user_type || (req.user ? 'user' : 'anonymous'),
            id: req.user?.id == null ? null : String(req.user.id),
            role: req.user?.role || req.user?.user_type || null
          };
          await logger.log(event);
        }
      } catch (error) {
        await reportError(error, req, res, undefined, correlationId);
      }
    }
    function complete(aborted) {
      if (completed) return;
      completed = true;
      res.removeListener('finish', onFinish);
      res.removeListener('close', onClose);
      if (pending.size >= maxPending) {
        capacity.record(req, res);
        return;
      }
      const task = persist(aborted);
      pending.add(task);
      // Catch the entire hook, including an error sink that itself fails.
      task.then(() => pending.delete(task), () => pending.delete(task));
    }
    function onFinish() { complete(false); }
    function onClose() { complete(!res.writableFinished); }
    res.once('finish', onFinish);
    res.once('close', onClose);
    next();
  }
  // Call after the HTTP server stops accepting work and active responses finish.
  expressAuditMiddleware.flush = async function flush() {
    while (pending.size) await Promise.allSettled([...pending]);
    await capacity.flush();
  };
  return expressAuditMiddleware;
}

module.exports = { createExpressAuditMiddleware };
