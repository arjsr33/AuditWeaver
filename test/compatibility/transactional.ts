// Public additions from 0.1.0. Keep the legacy caller in consumer.ts unchanged.
import {
  createOutboxEventRegistry, createPostgresOutbox, createPostgresOutboxWorker,
  buildPostgresOutboxMigration, buildPostgresLifecycleMigration, PostgresAuditTransport,
  type OutboxEventDefinition, type PostgresOutboxOptions
} from 'auditweaver';

declare const transport: PostgresAuditTransport;
declare const pool: PostgresOutboxOptions['pool'];
declare const key: string;
declare const definition: OutboxEventDefinition;
const eventRegistry = createOutboxEventRegistry([definition]);
const outbox = createPostgresOutbox({ pool, eventRegistry });
const worker = createPostgresOutboxWorker({ pool, eventRegistry, integrityKey: key, keyId: 'id',
  serviceName: 'example', streamId: 'stream', retentionDays: 30, retentionPolicyVersion: 'v1', groupSize: 32 });

async function readiness() {
  const { readReady, writeReady } = await transport.health();
  const pending: number = (await worker.backlog()).pending;
  return { readReady, writeReady, pending, capture: outbox.transactionAfter };
}

const migration: string[] = [
  buildPostgresOutboxMigration({ fromVersion: 1 }),
  buildPostgresLifecycleMigration({ fromVersion: 1 })
];
void migration;
void readiness;
