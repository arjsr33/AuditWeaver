import * as api from 'auditweaver';
declare const defs:readonly api.OutboxEventDefinition[], base:api.AuditLoggerOptions;
declare const verify:Parameters<typeof api.verifyMySqlSnapshot>[0];
declare const port:Parameters<typeof api.createMongoDbTransactionSigner>[0];
declare const pg:Parameters<typeof api.createPostgresTransactionSigner>[0];
declare const worker:ReturnType<typeof api.createMySqlOutboxWorker>;
const {transport,...settings}=base;
const timings=api.createAuditTimings();
const factory=api.createAuditLoggerFactory({...settings,timings,retentionLimits:{maxRules:512,maxScheduleBytes:50000}});
const log=factory.create(transport);
const registry=api.createOutboxEventRegistry(defs,{maxDefinitions:512,maxRegistryBytes:1048576});
for (const target of [log,factory,registry,api.createPolicyRegistry({maxRules:256,maxPolicyBytes:131072,
  maxProjections:400,maxMatchValues:80}),api.createCoverageRegistry({maxRegistrations:400,maxOperations:50,
  maxRouteSources:128,maxRoutesPerSource:250})]) {
  const snapshot=api.inspectAuditCapacity(target,{warnAtPercent:75});
  void snapshot.metrics.definitions.remaining;
}
void timings.measureConnection(async()=>transport);
void timings.snapshot().append.totalMs;
void log.getConsumerRequestMetrics({tenantId:'scope'},{pageSize:10,maxRequests:100,maxEvents:200000});
void api.verifyMySqlSnapshot({...verify,onProgress:async page=>{void page.pages;}});
api.createPostgresTransactionSigner({...pg,batch:true,timings});
api.createMongoDbTransactionSigner({...port,timings});
void api.runAuditWorker(worker,{signal:new AbortController().signal,startupDrainBatches:10});
// @ts-expect-error only the PostgreSQL signer has a batch switch
api.createMongoDbTransactionSigner({...port,batch:true});
// @ts-expect-error startup recovery requires a continuous loop
void api.runAuditWorker(worker,{once:true,startupDrainBatches:1});
// @ts-expect-error the limit is numeric
api.createOutboxEventRegistry(defs,{maxDefinitions:'512'});
