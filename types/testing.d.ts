import type {AuditEvent, AuditLogger, AuditLoggerOptions, Outcome, verifyChain} from './index.js';
export interface AuditTestHarness {
  readonly logger: AuditLogger;
  events(): AuditEvent[];
  verify(): ReturnType<typeof verifyChain>;
  failNextAppend(): void;
  close(): Promise<void>;
}
export function createAuditTestHarness(options?: Pick<AuditLoggerOptions,
  'now'|'redaction'|'tenantId'|'serviceName'|'maxPending'>): AuditTestHarness;
export function assertEventRecorded(events: readonly AuditEvent[], expected: {
  eventType: string; tenantId?: string; result?: Outcome['result'];
}): AuditEvent;
export function assertNoSensitiveLeak(events: readonly AuditEvent[], marker: string): void;
