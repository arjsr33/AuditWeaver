// Frozen 0.0.x call sites. Exercise named imports under both NodeNext resolutions.
import {
  createAuditLogger, createAuditContext, createExpressAuditMiddleware,
  MemoryAuditTransport, PostgresAuditTransport, createCheckpoint, verifyEvent, verifyChain,
  createPostgresOutbox, createPostgresOutboxWorker, prepareOutboxIntent,
  type AuditEventInput, type OutboxTransaction, type PostgresOutboxOptions
} from 'auditweaver';

declare const key: string;
declare const options: PostgresOutboxOptions;
declare const tx: OutboxTransaction;
declare const transport: PostgresAuditTransport;

async function existingService() {
  const logger = createAuditLogger({ transport: new MemoryAuditTransport(), integrityKey: key, jurisdictions: ['gdpr'] });
  const input: AuditEventInput = { eventType: 'record.viewed', outcome: { result: 'success' } };
  const event = await logger.log(input);
  const valid: boolean = verifyEvent(event, key);
  verifyChain([event], key, { expectedCheckpoint: createCheckpoint(event) });
  createAuditContext().bind(logger);
  await createExpressAuditMiddleware(logger).flush();
  await logger.close();

  const ready: boolean = (await transport.health()).ready;
  prepareOutboxIntent(tx.intent);
  const outbox = createPostgresOutbox(options);
  await outbox.transaction(tx, async () => 1);
  await outbox.reconcile(tx);
  const worker = createPostgresOutboxWorker({ pool: options.pool, streamId: 'stream', keyId: 'id',
    integrityKey: key, serviceName: 'example', retentionDays: 30, retentionPolicyVersion: 'v1' });
  const count: number = (await worker.runOnce()).succeeded;
  await worker.close();
  return { valid, ready, count };
}
void existingService;
