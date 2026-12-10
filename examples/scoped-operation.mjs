import { randomBytes } from 'node:crypto';
import { createAuditContext, createAuditLogger, MemoryAuditTransport } from 'auditweaver';

const logger = createAuditLogger({ integrityKey: randomBytes(32), transport: new MemoryAuditTransport() });
const context = createAuditContext();
const audit = context.bind(logger);
// Supply these opaque identifiers from the application's authenticated session.
await context.run({ tenantId: 'example-org', actor: { type: 'user', id: 'example-user' }, correlationId: 'request-01' }, async () => {
  await audit.log({
    eventType: 'account.update.attempt',
    operation: { kind: 'update', phase: 'attempt', result: 'unknown', occurredAt: new Date(),
      id: 'change-01', sourceId: 'accounts', changes: { fields: ['displayName'] } }
  });
  const [record] = await audit.query({eventType: 'account.update.attempt'});
  console.log(record.operation.phase, record.tenantId);
});
await logger.close();
