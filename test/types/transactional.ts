import {createOutboxEventRegistry, createPostgresTransactionSigner, createPostgresOutbox, checkPostgresReadiness,
  createPostgresOutboxWorker, createPostgresLifecycle, createPostgresPolicyHistory, verifyPostgresSnapshot,
  PostgresAuditTransport, buildPostgresOutboxMigration, buildPostgresLifecycleMigration} from 'auditweaver';
import type {Pool, PoolClient} from 'pg';
declare const pool:Pool, client:PoolClient, key:Buffer;
const eventRegistry=createOutboxEventRegistry([{kind:'create',eventType:'record.added',action:'add',version:'v1',
  classification:'general',severity:'low',jurisdictions:[],purposeCode:'accountability',results:['success','denied'],
  resourceType:'record',resourceOptionalOnFailure:true,retention:{days:3,policyVersion:'r1'}}],{singleTenant:true});
const cfg={pool,eventRegistry};
const signing={eventRegistry,keyId:'id',integrityKey:key,serviceName:'app'};
const w={...cfg,...signing,streamId:'uuid',retentionDays:15,retentionPolicyVersion:'v1',groupSize:32};
const worker=createPostgresOutboxWorker({...w,authorizeRecovery:(_,credentials:string)=>credentials==='approved'});
worker.inspectQuarantine('credentials').then(rows=>rows.map(x=>x.deliveryId));
worker.repairQueue('credentials',{limit:100,dryRun:true}).then(r=>r.missing+r.repaired+r.pruned);
worker.backlog().then(b=>b.pending);
worker.metrics().then(m=>m.pendingDelta===null ? m.unagedSucceeded : m.pendingDelta);
const singleLifecycle=createPostgresLifecycle({pool,singleTenant:true,protectOutbox:{},
  authorize:(scope,token:string)=>token==='ok' && (scope.scopeKind==='single_tenant' || scope.scopeKind==='outbox'),verify:()=>true});
singleLifecycle.purge({runId:'run-1',cutoff:'2026-01-01T00:00:00Z',limit:10,reasonCode:'expiry',policyVersion:'r1'},'ok');
singleLifecycle.compactOutbox({runId:'compact-1',cutoff:'2026-01-01T00:00:00Z',limit:10,reasonCode:'compact',policyVersion:'r1',includeLegacyUnaged:true},'ok').then(r=>r.compactedTransactions);
singleLifecycle.getCompactionRun({runId:'compact-1'},'ok');
buildPostgresLifecycleMigration({fromVersion:1});
buildPostgresLifecycleMigration({fromVersion:1,lockTimeoutMs:2500});
const history=createPostgresPolicyHistory({pool,authorize:(_action,token:string)=>token==='ok'?'admin':false});
history.latestRevision('ok').then(n=>n+1);
const outbox=createPostgresOutbox(cfg);
const tx={actor:{type:'system',id:'uuid'},transactionId:'uuid',correlationId:'uuid',intent:{
  eventType:'record.added',definitionVersion:'v1',deliveryId:'uuid',occurredAt:'iso',kind:'create'}} as const;
outbox.transactionAfter(tx,async()=>({outcome:{result:'success',resourceId:'uuid'}}));
const filled={...tx,intent:{...tx.intent,result:'success',resourceId:'uuid'}} as const;
outbox.captureInTransaction(client,filled);
createPostgresTransactionSigner(signing).append(client,filled);
new PostgresAuditTransport({client}).health().then(h=>h.writeReady && h.readReady);
checkPostgresReadiness({client}).then(h=>h.captureReady);
verifyPostgresSnapshot({pool,keys:{v1:key},statementTimeoutMs:30000}).then(s=>s.valid?s.sha256:s.reason);
buildPostgresOutboxMigration({fromVersion:1});
// @ts-expect-error unsupported worker settings
createPostgresOutboxWorker({...w,retentionDayz:1});
// @ts-expect-error the migration only accepts schema version one
buildPostgresOutboxMigration({fromVersion:2});
// @ts-expect-error lifecycle migration only accepts version one
buildPostgresLifecycleMigration({fromVersion:2});
// @ts-expect-error credentials must match the authorization callback
worker.recover('uuid',false);
// @ts-expect-error a pool must never be injected as an active transaction
outbox.captureInTransaction(pool,filled);
// @ts-expect-error a single-tenant registry disallows tenant overrides
outbox.transaction({...filled,tenantId:'uuid'},()=>{});
// @ts-expect-error tenant context required by default
createPostgresOutbox({pool}).transaction(filled,()=>{});
// @ts-expect-error single-tenant lifecycle disallows tenantId on purge
singleLifecycle.purge({tenantId:'t1',runId:'run-2',cutoff:'2026-01-01T00:00:00Z',limit:10,reasonCode:'expiry',policyVersion:'r1'},'ok');
