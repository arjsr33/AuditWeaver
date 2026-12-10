import { randomBytes } from 'node:crypto';
import { createAuditLogger, createPolicyRegistry, MemoryAuditTransport } from 'auditweaver';

const policies = createPolicyRegistry();
policies.register({id:'account-operations',version:'1',rules:[{
  id:'account-review',priority:1,match:{eventType:['account.reviewed']},capture:'required',
  fields:[{path:'metadata.reasonCode',action:'allow'}]
}]});
policies.activate('account-operations','1');
const logger = createAuditLogger({policyRegistry:policies,transport:new MemoryAuditTransport(),integrityKey:randomBytes(32)});
const event = await logger.log({eventType:'account.reviewed',metadata:{reasonCode:'scheduled',freeText:'omit this'}});
console.log(event.metadata, event.policyDecision.policy.contentHash);
await logger.close();
