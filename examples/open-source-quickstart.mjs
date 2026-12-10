import {randomBytes} from 'node:crypto';
import {createAuditContext,createAuditLogger,createPolicyRegistry,MemoryAuditTransport} from 'auditweaver';

// Local demo only. In a service, keep keys in a secret manager and use an audit database.
const key=randomBytes(32),registry=createPolicyRegistry();
registry.register({id:'accounts',version:'v1',rules:[{id:'required_update',priority:1,
  match:{eventType:['account.updated']},capture:'required',fields:[{path:'metadata.reasonCode',action:'allow'}]}]});
registry.activate('accounts','v1');
const audit=createAuditLogger({transport:new MemoryAuditTransport(),integrityKey:key,policyRegistry:registry});
const ctx=createAuditContext(),record=ctx.bind(audit);
const exportStream=ctx.bindStreamExporter(audit,{keys:key,authorize:identity=>identity.actor.id==='demo-reviewer'});
const demoIdentity={tenantId:'demo',actor:{type:'user',id:'demo-reviewer'},correlationId:'demo-request'};
await ctx.run(demoIdentity,async ()=>{
  await record.log({eventType:'account.updated',operation:{kind:'update',phase:'statement',result:'success',
    occurredAt:new Date(),sourceId:'demo-app',changes:{fields:['tier']}},metadata:{reasonCode:'review',privateNote:'omitted'}});
  // In production retrieve a checkpoint from a separately protected service.
  const endpoint=audit.getCheckpoint();
  const chunks=[];
  const manifest=await exportStream({expectedCheckpoint:endpoint},async chunk=>{chunks.push(chunk);});
  if (JSON.parse(chunks.join('')).length!==manifest.count) throw new Error('Unexpected export count');
  console.log(JSON.stringify({records:manifest.count,streamId:manifest.streamId,sha256:manifest.sha256}));
});
await audit.close();
