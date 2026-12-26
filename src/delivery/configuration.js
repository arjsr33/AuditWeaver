'use strict';

const {optionsFor}=require('../options');
const {PostgresAuditTransport}=require('../transports/postgres');
const {createPostgresOutbox}=require('./postgres-outbox');
const {createPolicyBoundPostgresOutbox}=require('./policy-bound-outbox');
const {createPostgresOutboxWorker}=require('./postgres-worker');
const {createPostgresTransactionSigner}=require('./transaction-signer');

// Build with the real constructors. Do not issue probes or retain secrets.
function validatePostgresAuditConfig(input) {
  const {transport,capture,policyCapture,worker,signer}=optionsFor(input,
    ['transport','capture','policyCapture','worker','signer'],'PostgreSQL configuration');
  if ([transport,capture,policyCapture,worker,signer].every(c=>c===undefined) ||
      (capture!==undefined && policyCapture!==undefined)) throw new TypeError('Choose at least one component and only one capture mode');
  if (transport!==undefined) new PostgresAuditTransport(transport);
  if (capture!==undefined) createPostgresOutbox(capture);
  if (policyCapture!==undefined) createPolicyBoundPostgresOutbox(policyCapture);
  if (worker!==undefined) createPostgresOutboxWorker(worker);
  if (signer!==undefined) createPostgresTransactionSigner(signer);
  const source=capture ?? policyCapture;
  if (source && worker && ((source.schemaName ?? 'public')!==(worker.schemaName ?? 'public') ||
    (source.tableName ?? 'audit_outbox')!==(worker.outboxTableName ?? 'audit_outbox') ||
    source.eventRegistry!==worker.eventRegistry || (policyCapture && !worker.policyResolver))) {
    throw new TypeError('Capture and worker require matching source tables, shared event registry and a resolver for policy capture');
  }
  return Object.freeze({transport:!!transport,capture:!!source,policyBound:!!policyCapture,worker:!!worker,signer:!!signer});
}

module.exports={validatePostgresAuditConfig};
