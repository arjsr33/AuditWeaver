import * as aw from 'auditweaver';
import type {Pool as MariaPool, PoolConnection as MariaClient} from 'mariadb';
import type {Pool, PoolConnection} from 'mysql2/promise';
import type {MongoClient,ClientSession} from 'mongodb';
import sql from 'mssql';

declare const mysql:Pool, maria:MariaPool, microsoft:sql.ConnectionPool, client:MongoClient;
declare const mx:PoolConnection, ma:MariaClient, ms:sql.Transaction, session:ClientSession;
declare const input:aw.OutboxTransaction, eventRegistry:aw.OutboxEventRegistry<false>, integrityKey:Buffer;
const options={eventRegistry,integrityKey,keyId:'current',serviceName:'demo'};
const mongo={client,databaseName:'demo'};
const server={pool:microsoft,sql};
const delivery={...options,retentionDays:10,retentionPolicyVersion:'v1',streamId:'id'};

aw.createMySqlTransactionSigner({...options,pool:mysql}).append(mx,input);
aw.createMariaDbTransactionSigner({...options,pool:maria}).append(ma,input);
aw.createMsSqlTransactionSigner({...options,...server}).append(ms,input);
aw.createMongoDbTransactionSigner({...options,...mongo}).append(session,input);
aw.createMySqlOutbox({pool:mysql,databaseName:'demo'}).transaction(input,h=>h.query('SELECT ?',[1]));
aw.createMariaDbOutbox({pool:maria}).captureInTransaction(ma,input);
aw.createMsSqlOutbox(server).captureInTransaction(ms,input);
aw.createMongoDbOutbox(mongo).transaction(input,h=>h.query({operation:'findOne',collection:'demo',filter:{_id:1}}));
aw.createMongoDbOutboxWorker({...mongo,...delivery}).initialize();
aw.runAuditWorker(aw.createMsSqlOutboxWorker({...server,...delivery}),{signal:new AbortController().signal});
aw.createMariaDbPolicyHistory({pool:maria,authorize:(_,token:string)=>token}).latestRevision('token');
aw.createMySqlLifecycle({pool:mysql,singleTenant:true,authorize:()=>true,verify:e=>aw.verifyEvent(e,integrityKey)})
  .getRun({runId:'demo'},undefined);
aw.verifyMariaDbSnapshot({pool:maria,keys:integrityKey});
aw.checkMongoDbReadiness(mongo);
aw.validateMsSqlAuditConfig({capture:server,worker:{...server,...delivery}});
aw.buildMariaDbOutboxSchema({databaseName:'demo'});
aw.buildMsSqlLifecycleSchema({registryTable:'holds'});
new aw.MySqlAuditTransport({pool:mysql,lockTimeoutMs:1000}).health().then(h=>h.writeReady);
new aw.MariaDbAuditTransport({pool:maria}).purgeExpired(new Date(),{limit:100});
// @ts-expect-error SQL only accepts one namespace
aw.createMySqlOutbox({pool:mysql,schemaName:'a',databaseName:'b'});
// @ts-expect-error Mongo sessions are not SQL transactions
aw.createMsSqlOutbox(server).captureInTransaction(session,input);
// @ts-expect-error No query text on MongoDB
aw.createMongoDbOutbox(mongo).transaction(input,h=>h.query('SELECT 1'));
// @ts-expect-error No ignored worker options
aw.createMariaDbOutboxWorker({...delivery,pool:maria,retentionDayz:1});

declare const postgresCapture: aw.PostgresOutboxOptions;
aw.createPostgresOutbox({...postgresCapture, maxStoredEvents:100, batchAdmission:true});
// @ts-expect-error SQL control batching uses PostgreSQL-specific command acknowledgements.
aw.createMySqlOutbox({pool:mysql,maxStoredEvents:10,batchAdmission:true});
aw.checkMsSqlReadiness(server).then(state => { const snapshot: boolean = state.snapshotReady; void snapshot; });
aw.buildMySqlOutboxSchema({tableName:'custom_outbox'});
aw.buildMariaDbPolicySchema({tableName:'custom_history'});
aw.createMsSqlLifecycle({...server,timeoutMs:4000,authorize:()=>false,verify:()=>false});
// @ts-expect-error Do not combine schema aliases.
aw.buildMySqlOutboxSchema({tableName:'custom_outbox',outboxTableName:'other'});
// @ts-expect-error Do not combine timeout aliases.
aw.createMsSqlLifecycle({...server,timeoutMs:4000,statementTimeoutMs:1000,authorize:()=>false,verify:()=>false});

const registration=aw.createOutboxEventRegistry([{eventType:'item.created',action:'create',version:'v2',
  kind:'create',classification:'general',severity:'medium',results:['success'],purposeCode:'service',
  jurisdictions:[],retention:{startsAt:'occurredAt',days:365,policyVersion:'r1'},resourceType:'item'}]);
const info=aw.resolveOutboxEventDefinition(registration,{eventType:'item.created',definitionVersion:'v2',definitionHash:'hash'});
const resource:string|undefined=info.resourceType;
// @ts-expect-error hash is mandatory
aw.resolveOutboxEventDefinition(registration,{eventType:'item.created',definitionVersion:'v2'});
// @ts-expect-error output is immutable
info.action='changed';
const strictDelivery={...options,retentionMode:'registry-only' as const,streamId:'id',registryScanLimit:1000};
declare const postgres:Parameters<typeof aw.createPostgresOutboxWorker>[0]['pool'];
aw.createPostgresOutboxWorker({...strictDelivery,pool:postgres}).health().then(h=>h.registryStatus);
aw.createMySqlOutboxWorker({...strictDelivery,pool:mysql}).runOnce().then(r=>r.code);
aw.createMariaDbOutboxWorker({...strictDelivery,pool:maria});
aw.createMsSqlOutboxWorker({...strictDelivery,...server});
aw.createMongoDbOutboxWorker({...strictDelivery,...mongo});
aw.createMySqlOutboxWorker({...delivery,pool:mysql,registryCompatibility:'strict'});
// @ts-expect-error registry-only does not accept fallback
aw.createMySqlOutboxWorker({...strictDelivery,pool:mysql,retentionDays:1});
// @ts-expect-error registry-only requires a registry
aw.createPostgresOutboxWorker({...strictDelivery,pool:postgres,eventRegistry:undefined});
aw.checkMySqlReadiness({pool:mysql,strictSchema:true}).then(h=>h.schemaChecked);
aw.checkMariaDbReadiness({pool:maria,strictSchema:true}).then(h=>h.incompatibleColumns);
aw.checkMsSqlReadiness({...server,strictSchema:true});
aw.checkMongoDbReadiness({...mongo,strictSchema:true});
declare const pgClient:aw.PostgresClientLike;
aw.checkPostgresReadiness({client:pgClient,strictSchema:true});
new aw.PostgresAuditTransport({client:pgClient,strictSchema:true}).health().then(h=>h.incompatibleColumns);
new aw.MySqlAuditTransport({pool:mysql,strictSchema:true});
new aw.MariaDbAuditTransport({pool:maria,strictSchema:true});
new aw.MsSqlAuditTransport({...server,strictSchema:true});
declare const col:aw.MongoCollectionLike;
new aw.MongoDbAuditTransport({collection:col,strictSchema:true});
