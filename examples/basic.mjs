// Runnable demonstration: node examples/basic.mjs
// Production keys must be persisted in a secret manager, and storage must be durable.
import { randomBytes } from 'node:crypto';
import { createAuditLogger, MemoryAuditTransport, verifyChain } from 'auditweaver';
const key = randomBytes(32);
const audit = createAuditLogger({ serviceName: 'example-service', integrityKey: key, keyId: 'demo', transport: new MemoryAuditTransport() });
await audit.log({ eventType: 'example.started', metadata: { accessToken: 'synthetic-secret' } });
// State success only when the application has established the result it describes.
await audit.logAdminAction({ eventType: 'example.setting.changed', actor: { id: 'opaque-user-1' }, outcome: { result: 'success' } });
const events = await audit.query({ streamId: audit.streamId });
const result = verifyChain(events, { demo: key }, { expectedCheckpoint: audit.getCheckpoint() });
console.log(JSON.stringify({ count: events.length, valid: result.valid, secret: events[0].metadata.accessToken,
  outcomes: events.map((event) => event.outcome.result) }, null, 2));
await audit.close();
