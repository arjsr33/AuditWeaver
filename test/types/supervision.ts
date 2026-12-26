import { createAuditContext, createPostgresOutboxWorker, runAuditWorker, summarizeQuarantine,
  type AuditLogger, type RedactionOptions, type EvidenceAccessAudit } from 'auditweaver';
declare const logger: AuditLogger, source: AuditLogger, keys: Buffer;
declare const worker: ReturnType<typeof createPostgresOutboxWorker<string>>;
const redaction: RedactionOptions = {scrubSecretValues:true};
const signal = new AbortController().signal;
runAuditWorker(worker,{once:true});
runAuditWorker(worker,{signal, onBatch: b=>{void b.unknown;}});
summarizeQuarantine(worker,'approved',5);
const accessAudit: EvidenceAccessAudit = {logger,operatorRef: ctx=>ctx.actor.id,signal};
const ctx = createAuditContext();
ctx.bind(source,{accessAudit,authorize: (_, filters)=>filters.limit===10});
ctx.bindExporter(source,{keys,accessAudit,authorize:()=>true});
ctx.bindStreamExporter(source,{keys,accessAudit,authorize:()=>true});
// @ts-expect-error continuous work needs cancellation
runAuditWorker(worker,{once:false});
// @ts-expect-error no unauthenticated inspection
summarizeQuarantine(worker);
// @ts-expect-error audited reads require authorization
ctx.bind(source,{accessAudit});
// @ts-expect-error scrub setting must be boolean
redaction.scrubSecretValues='false';
