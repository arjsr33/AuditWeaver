import { createAuditLogger, MemoryAuditTransport, MySqlAuditTransport, MariaDbAuditTransport, MongoDbAuditTransport, verifyChain, verifyEvent, createCheckpoint, createExpressAuditMiddleware, COMPLIANCE_PROFILES, type AuditEventInput } from 'auditweaver';
import mysql from 'mysql2/promise';
import mariadb from 'mariadb';
import { MongoClient } from 'mongodb';
const memory = new MemoryAuditTransport();
const logger = createAuditLogger({ transport: memory, integrityKey: Buffer.alloc(32, 1), jurisdictions: ['gdpr'], keyId: 'key-1' });
const event: AuditEventInput = { eventType: 'user.changed', actor: { id: 'opaque-1' }, data: { at: new Date() }, outcome: { durationMs: 0 } };
const unknownOutcome: AuditEventInput = { eventType: 'operation.observed', outcome: { result: 'unknown' } };
void unknownOutcome;
async function exercise() {
  const stored = await logger.log(event);
  verifyEvent(stored, { 'key-1': Buffer.alloc(32, 1) });
  verifyChain([stored], Buffer.alloc(32, 1), { expectedCheckpoint: createCheckpoint(stored) });
  await logger.logDataSubjectRequest({ eventType: 'privacy.request.received', consumerRequest: { type: 'portability', phase: 'received' } });
  const middleware = createExpressAuditMiddleware(logger, { onError(error) { void error; } });
  await middleware.flush();
  await logger.close();
}
const pool = mysql.createPool({});
new MySqlAuditTransport({ execute: (sql, params) => pool.execute(sql, params) });
const maria = mariadb.createPool({});
new MariaDbAuditTransport({ execute: (sql, params) => maria.query(sql, params) });
const mongo = new MongoClient('mongodb://localhost:27017');
new MongoDbAuditTransport({ collection: mongo.db('example').collection('events') });
void COMPLIANCE_PROFILES.dpdpa.commencement;
void exercise;
// @ts-expect-error unknown jurisdiction
createAuditLogger({ transport: memory, integrityKey: 'key', jurisdictions: ['invented'] });
// @ts-expect-error eventType required
logger.log({ action: 'missing_type' });
// @ts-expect-error transaction commit is not part of the result vocabulary
logger.log({ eventType: 'operation.changed', outcome: { result: 'committed' } });
// @ts-expect-error phase is a constrained vocabulary
logger.logDataSubjectRequest({ eventType: 'privacy', consumerRequest: { type: 'delete', phase: 'bogus' } });
import express from 'express';
import sql from 'mssql';
import { MsSqlAuditTransport } from 'auditweaver';
const app = express();
app.use(createExpressAuditMiddleware(logger));
const sqlPool = new sql.ConnectionPool({ server: 'localhost' });
new MsSqlAuditTransport({ pool: sqlPool, sql });
import type { Pool } from 'pg';
import { PostgresAuditTransport, buildPostgresSchema } from 'auditweaver';
declare const postgres: Pool;
new PostgresAuditTransport({client: postgres});
void buildPostgresSchema('audit_test');
import { createPolicyRegistry, createAuditContext } from 'auditweaver';
const policyRegistry = createPolicyRegistry();
policyRegistry.register({id:'accounts',version:'1',rules:[{id:'capture',priority:1,match:{action:['update']},capture:'required'}]});
const managed = createAuditLogger({policyRegistry,transport:memory,integrityKey:Buffer.alloc(32)});
const context = createAuditContext();
const exporter = context.bindExporter(managed,{keys:Buffer.alloc(32),authorize:({actor}) => actor.type === 'reviewer'});
void exporter;

import {createPostgresOutbox} from 'auditweaver';
createPostgresOutbox({pool: postgres});
import {createPostgresOutboxWorker,createPostgresLifecycle,createPostgresPolicyHistory,prepareSelectedChanges,registerFastifyAudit,createNestAuditInterceptor,projectAuditError} from 'auditweaver';
import Fastify from 'fastify';
import type {NestInterceptor} from '@nestjs/common';
const worker=createPostgresOutboxWorker({pool:postgres,streamId:'uuid',serviceName:'fixture',integrityKey:Buffer.alloc(32),keyId:'k',retentionDays:30,retentionPolicyVersion:'1',statementTimeoutMs:5000,lockTimeoutMs:2000});
const life=createPostgresLifecycle({pool:postgres,authorize:(_scope,token:string)=>token==='authorized',verify:e=>verifyEvent(e,Buffer.alloc(32)),maxEventBytes:512*1024});
const history=createPostgresPolicyHistory({pool:postgres,authorize:(_scope,token:string)=>token==='authorized'?'admin':false,statementTimeoutMs:5000,lockTimeoutMs:2000});
const chosen=prepareSelectedChanges({kind:'update',before:{tier:'one'},after:{tier:'two'},fields:[{key:'tier',path:'tier'}]});
void managed.log({eventType:'tier.change',data:chosen.data});
const hooks={record:async (_request:unknown,e:AuditEventInput)=>{await managed.log(e);},onError:()=>{}};
registerFastifyAudit(Fastify(),hooks);
const interceptor:NestInterceptor=createNestAuditInterceptor(hooks);
const safer=projectAuditError(new Error(),{category:'validation',correlationId:'opaque'});
void [interceptor,safer,worker,life,history];

import {observeMongoCollection, prepareOutboxIntent, type OutboxTransaction, type RouteAuditContext, type TrustedAuditContext} from 'auditweaver';
declare const bufferKey: Buffer;
createAuditLogger({transport:memory,integrityKey:bufferKey});
// @ts-expect-error a generic Uint8Array is rejected by the runtime key validator
createAuditLogger({transport:memory,integrityKey:new Uint8Array(32)});
declare const transaction: OutboxTransaction;
createPostgresOutbox({pool:postgres}).transaction(transaction, async () => {}, {signal:new AbortController().signal});
// @ts-expect-error cancellation needs a real AbortSignal
createPostgresOutbox({pool:postgres}).transaction(transaction, async () => {}, {signal:{aborted:false}});

const outboxIds = {deliveryId:'opaque',occurredAt:new Date().toISOString(),result:'success'} as const;
prepareOutboxIntent({...outboxIds,kind:'read',sensitivity:'restricted'});
// @ts-expect-error durable sensitive read capture requires classification
prepareOutboxIntent({...outboxIds,kind:'read'});
// @ts-expect-error bulk evidence needs explicit operation and count
prepareOutboxIntent({...outboxIds,kind:'bulk'});
// @ts-expect-error route middleware cannot attest a business transaction outcome through locals
const unsupportedLocal:RouteAuditContext = {operation:{kind:'update',phase:'commit',result:'success',transactionId:'txn',occurredAt:new Date()}};
void unsupportedLocal;

const requestContext = new WeakMap<express.Request, TrustedAuditContext>();
app.use(createExpressAuditMiddleware(logger, {
  maxPending:100,
  trustedContext:{context,identity(req:express.Request) {
    const identity = requestContext.get(req);
    if (!identity) throw new Error('Missing authenticated request');
    return {...identity,actor:{...identity.actor,role:'reviewer'}};
  }},
  async onFailure(evidence) {const count:number|undefined = evidence.droppedCount; void count;}
}));
const minimalLogger = {log:logger.log.bind(logger)};
createExpressAuditMiddleware(minimalLogger);
// @ts-expect-error a trusted-context manager binds a full AuditLogger
createExpressAuditMiddleware(minimalLogger,{trustedContext:{context,identity:()=>context.current()}});

const accounts = mongo.db('example').collection<{balance:number}>('accounts');
const observation = {sourceId:'accounts',allowedNamespaces:['example.accounts'],excludedNamespaces:['example.audit_events'],
  emit:(input:AuditEventInput)=>logger.log(input),onAuditError() {}};
const writes = observeMongoCollection(accounts,observation);
writes.insertOne({balance:0});
// @ts-expect-error the write-only facade does not expose reads
writes.findOne({});
// @ts-expect-error the facade preserves MongoDB's required document fields
writes.insertOne({label:'untyped'});
const reads = observeMongoCollection(accounts,{...observation,readSensitivity:'restricted'});
reads.findOne({}).then(row => { const balance:number|undefined=row?.balance; void balance; });
const writeOnlySource = {namespace:accounts.namespace, insertOne:accounts.insertOne, updateOne:accounts.updateOne, deleteOne:accounts.deleteOne};
observeMongoCollection(writeOnlySource,observation);
// @ts-expect-error opting in to reads requires findOne on the observed source
observeMongoCollection(writeOnlySource,{...observation,readSensitivity:'restricted'});
