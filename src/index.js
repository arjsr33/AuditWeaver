'use strict';
const { validatePostgresAuditConfig } = require('./delivery/configuration');
const { verifyPostgresSnapshot } = require('./transports/snapshot');
const { checkPostgresReadiness, buildPostgresOutboxMigration } = require('./delivery/readiness');
const { createPostgresTransactionSigner } = require('./delivery/transaction-signer');
const { createOutboxEventRegistry, resolveOutboxEventDefinition } = require('./delivery/event-registry');
const {verifyExport} = require('./verify-export');
const {createPolicyBoundPostgresOutbox,createPostgresOutboxPolicyResolver} = require('./delivery/policy-bound-outbox');
const {checkPolicyObligations} = require('./policy/obligations');
const {checkStorageConformance, checkInstrumentationConformance, checkDeliveryConformance} = require('./conformance');
const { projectAuditError } = require('./errors');
const { createCoverageRegistry } = require('./coverage');
const { prepareSelectedChanges } = require('./changes');
const { runAuditWorker, summarizeQuarantine } = require('./delivery/worker-loop');
const { createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema } = require('./delivery/postgres-worker');
const { buildPostgresPolicySchema, createPostgresPolicyHistory } = require('./policy/postgres');
const { CONTROL_CATALOG } = require('./controls/report');
const { createPostgresLifecycle, buildPostgresLifecycleSchema, buildPostgresLifecycleMigration } = require('./lifecycle/postgres');
const { observeMongoCollection } = require('./instrumentation/mongo');
const { createPrismaAuditExtension, PrismaAuditError } = require('./instrumentation/prisma');
const { registerFastifyAudit, createNestAuditInterceptor } = require('./frameworks/hooks');
const { createPostgresOutbox, buildPostgresOutboxSchema, prepareOutboxIntent } = require('./delivery/postgres-outbox');
const { createPolicyRegistry, PolicySuppressionError } = require('./policy');
const { createAuditContext } = require('./context');
const { AuditLogger, createAuditLogger, createAuditLoggerFactory, createAuditTimings } = require('./logger');
const { inspectAuditCapacity } = require('./capacity');
const { createExpressAuditMiddleware } = require('./express');
const { COMPLIANCE_PRESETS, COMPLIANCE_PROFILES, CONSUMER_REQUEST_TYPES, STARTER_RETENTION_POLICIES, summarizeConsumerRequestMetrics } = require('./compliance');
const { PostgresAuditTransport, buildPostgresSchema, MemoryAuditTransport, MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport, MongoDbAuditTransport, buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema } = require('./transports');
const { verifyEvent, verifyChain, createCheckpoint } = require('./integrity');
const { ADAPTER_CONTRACT_VERSION, validateAdapterMetadata, inspectAdapter } = require('./contracts');
const { computeAuditPseudonym } = require('./pseudonym');
module.exports = {
  ...require('./portable'),
  computeAuditPseudonym,
  createPostgresTransactionSigner,
  checkPostgresReadiness, buildPostgresOutboxMigration,
  verifyPostgresSnapshot,
  validatePostgresAuditConfig,
  verifyExport, checkPolicyObligations, checkStorageConformance, checkInstrumentationConformance, checkDeliveryConformance,
  runAuditWorker, summarizeQuarantine,
  projectAuditError, createCoverageRegistry, prepareSelectedChanges, createPostgresOutboxWorker, buildPostgresOutboxWorkerSchema,
  createPolicyBoundPostgresOutbox, createPostgresOutboxPolicyResolver,
  buildPostgresPolicySchema, createPostgresPolicyHistory,
  CONTROL_CATALOG, createPostgresLifecycle, buildPostgresLifecycleSchema, buildPostgresLifecycleMigration,
  observeMongoCollection, createPrismaAuditExtension, PrismaAuditError,
  registerFastifyAudit, createNestAuditInterceptor,
  createOutboxEventRegistry, resolveOutboxEventDefinition, createPostgresOutbox, buildPostgresOutboxSchema, prepareOutboxIntent,
  createPolicyRegistry, PolicySuppressionError, createAuditContext, AuditLogger, createAuditLogger, createAuditLoggerFactory, createAuditTimings,
  inspectAuditCapacity, createExpressAuditMiddleware,
  COMPLIANCE_PRESETS, COMPLIANCE_PROFILES, CONSUMER_REQUEST_TYPES, STARTER_RETENTION_POLICIES, summarizeConsumerRequestMetrics,
  PostgresAuditTransport, buildPostgresSchema, MemoryAuditTransport, MySqlAuditTransport, MariaDbAuditTransport, MsSqlAuditTransport, MongoDbAuditTransport,
  buildMySqlSchema, buildMariaDbSchema, buildMsSqlSchema, verifyEvent, verifyChain, createCheckpoint,
  ADAPTER_CONTRACT_VERSION, validateAdapterMetadata, inspectAdapter
};
