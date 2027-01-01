// Resolve host platform types when present. String-keyed logging needs only the ECMAScript library.
type NodeBuffer = typeof globalThis extends { Buffer: { isBuffer(value: unknown): value is infer B } } ? B : never;
type HostAbortSignal = typeof globalThis extends { AbortSignal: { prototype: infer S } } ? S : never;

export type Jurisdiction = 'gdpr' | 'ccpa' | 'dpdpa';
export type Classification = 'general' | 'security' | 'admin_change' | 'consumer_request' | 'consent' | 'data_access' | 'breach';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue | undefined };
export type JsonInput = string | number | boolean | null | Date | JsonInput[] | { [key: string]: JsonInput | undefined };
export type JsonObject = { [key: string]: JsonInput | undefined };
export type ConsumerRequestType = 'delete' | 'correct' | 'know' | 'access' | 'portability' | 'restrict_processing' | 'object' | 'withdraw_consent' | 'grievance' | 'access_admt' | 'appeal_admt' | 'opt_out_sale_share' | 'limit_sensitive_use' | 'opt_out_admt';
export interface Entity extends JsonObject { type?: string; id?: string | null; }
export interface Outcome {
  /** Defaults to unknown for generic events; an explicit result is a caller assertion, not proof of transaction commit. */
  result?: 'success' | 'failure' | 'denied' | 'error' | 'unknown';
  httpStatus?: number; durationMs?: number; reasonCode?: string | null;
}
export interface ConsumerRequest {
  type: ConsumerRequestType; phase?: 'received' | 'responded'; correlationId?: string | null;
  channel?: string | null; decision?: 'fulfilled' | 'partial' | 'denied' | null; denialReason?: string | null;
  requestedAt?: string | Date | null; respondedAt?: string | Date | null;
}
export interface Duration { years?: number; months?: number; days?: number; hours?: number; }
export interface RetentionPolicy extends Duration { note?: string; policyVersion?: string; }
export interface RetentionOptions {
  key?: string; duration?: Duration; retainUntil?: string | Date; legalHold?: boolean; note?: string; policyVersion?: string;
}
export interface ComplianceOptions { jurisdictions?: Jurisdiction[]; purposeCode?: string; basisHints?: Partial<Record<Jurisdiction, string>>; policyVersion?: string; }
export interface RequestContext {
  requestId?: string | null; method?: string | null; route?: string | null; source?: string | null;
  ip?: string | null; userAgent?: string | null; headers?: JsonObject; query?: JsonObject;
}
export type OperationKind = 'create' | 'read' | 'update' | 'delete' | 'bulk' | 'authentication' | 'authorization' | 'permission_change' | 'admin' | 'export' | 'share';
export type Sensitivity = 'public' | 'internal' | 'confidential' | 'restricted';
type Result = NonNullable<Outcome['result']>;
type OperationPhase =
  | { phase: 'attempt' | 'unknown'; result: 'unknown'; transactionId?: string }
  | { phase: 'statement'; result: Result; transactionId?: string }
  | { phase: 'commit'; result: 'success'; transactionId: string }
  | { phase: 'rollback'; result: 'failure'; transactionId: string };
type OperationCategory =
  | { kind: 'read'; sensitivity: 'confidential' | 'restricted'; bulk?: never }
  | { kind: 'bulk'; sensitivity: 'confidential' | 'restricted'; bulk: { kind: 'read'; count: number } }
  | { kind: 'bulk'; sensitivity?: Sensitivity; bulk: { kind: 'create' | 'update' | 'delete' | 'mixed'; count: number } }
  | { kind: Exclude<OperationKind, 'read' | 'bulk'>; sensitivity?: Sensitivity; bulk?: never };
type OperationFacts<TTime> = OperationPhase & OperationCategory & {
  occurredAt: TTime; id?: string; sourceId?: string;
  dataCategories?: readonly string[]; changes?: {fields: readonly string[]};
};
export type OperationInput = OperationFacts<string | Date>;
export type StoredOperation = OperationFacts<string>;
export interface AuditEventInput {
  eventType: string; action?: string; classification?: Classification; severity?: Severity; tenantId?: string;
  correlationId?: string; operation?: OperationInput;
  actor?: Entity | null; subject?: Entity | null; resource?: Entity | null; request?: RequestContext | null;
  outcome?: Outcome | null; data?: JsonInput; metadata?: JsonObject | null;
  consumerRequest?: ConsumerRequest | null; compliance?: ComplianceOptions | null; retention?: RetentionOptions | null;
}
export interface Integrity { algorithm: 'hmac-sha256'; keyId: string; streamId: string; sequence: number; prevHash: string | null; hash: string; }
export interface Checkpoint { streamId: string; sequence: number; hash: string; }
export type PreviousCheckpoint = Checkpoint | { streamId: string; sequence: 0; hash: null };
export interface StoredConsumerRequest {
  type: ConsumerRequestType; phase: 'received' | 'responded'; correlationId: string | null; channel: string | null;
  decision: 'fulfilled' | 'partial' | 'denied' | null; denialReason: string | null; requestedAt: string | null; respondedAt: string | null;
}
export interface AuditEvent {
  eventDefinition?: {version:string;hash:string;consent?:'given'|'withdrawn'};
  schemaVersion: 2; eventId: string; eventType: string; action: string; classification: Classification; severity: Severity;
  service: string; environment: string; tenantId?: string; createdAt: string;
  privacy?: {pseudonymScope:'tenant';derivation:'hmac-sha256-v1';keyId:string};
  correlationId?: string; operation?: StoredOperation; policyDecision?: PolicyDecision;
  actor: { [key: string]: JsonValue | undefined; id?: string | null } | null;
  subject: { [key: string]: JsonValue | undefined; id?: string | null } | null;
  resource: { [key: string]: JsonValue | undefined; id?: string | null } | null;
  request: { [key: string]: JsonValue | undefined }; outcome: Outcome & { result: NonNullable<Outcome['result']> };
  data: JsonValue; metadata: JsonValue;
  consumerRequest: StoredConsumerRequest | null;
  compliance: { jurisdictions: Jurisdiction[]; purposeCode: string; basisHints: Partial<Record<Jurisdiction, string>>; policyVersion?: string };
  retention: { key: string; legalHold: boolean; retainUntil: string; note: string; policyVersion?: string };
  integrity: Integrity;
}
export interface QueryFilters {
  eventType?: string; classification?: Classification; actorId?: string; subjectId?: string; tenantId?: string;
  service?: string; streamId?: string; from?: string | Date; to?: string | Date; limit?: number; offset?: number;
}
export interface AuditTransport {
  append(event: AuditEvent): Promise<unknown>;
  query?(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired?(referenceDate?: Date | string): Promise<{ deletedCount: number }>;
  flush?(): Promise<unknown>;
}
export const ADAPTER_CONTRACT_VERSION: 1;
export type AdapterKind = 'storage' | 'instrumentation' | 'delivery';
export type SourceOperation = 'create' | 'read' | 'update' | 'delete' | 'bulk' | 'raw' | 'nested' | 'cursor' | 'stream'
  | 'authentication' | 'authorization' | 'permission_change' | 'admin' | 'export' | 'share';
interface AdapterDescriptor<K extends AdapterKind, C> {
  readonly contractVersion: 1;
  readonly kind: K;
  readonly name: string;
  readonly capabilities: Readonly<C>;
}
export type StorageMetadata = AdapterDescriptor<'storage', {
  acknowledgement: 'volatile' | 'backend-dependent'; query: boolean; purgeExpired: boolean; flush: boolean;
  tenantIsolation: 'none'; idempotency: 'none';
}>;
export type InstrumentationMetadata = AdapterDescriptor<'instrumentation', {
  source: string; versions: readonly string[]; operations: readonly SourceOperation[];
  transactionObservation: 'none' | 'statement'; excludesAuditInternals: true;
}>;
export type DeliveryMetadata = AdapterDescriptor<'delivery', {
  buffering: 'none' | 'volatile'; retry: false; reconciliation: false;
}>;
export type AdapterMetadata = StorageMetadata | InstrumentationMetadata | DeliveryMetadata;
export function validateAdapterMetadata(value: unknown): AdapterMetadata;
export function inspectAdapter<K extends AdapterKind>(adapter: unknown, expectedKind: K): Extract<AdapterMetadata, {kind: K}>;
export function inspectAdapter(adapter: unknown, expectedKind?: AdapterKind): AdapterMetadata;
export interface StorageAdapter extends AuditTransport { readonly adapterMetadata: StorageMetadata; }
export interface InstrumentationAdapter<TObservation = never> {
  readonly adapterMetadata: InstrumentationMetadata;
  start(emit: (observation: TObservation) => Promise<void>): Promise<void>;
  stop(): Promise<void>;
}
export interface DeliveryReceipt {
  readonly deliveryId: string; readonly status: 'pending' | 'succeeded' | 'failed' | 'unknown'; readonly eventId?: string;
}
export interface DeliveryAdapter<TPrepared = never> {
  readonly adapterMetadata: DeliveryMetadata;
  deliver(prepared: TPrepared): Promise<DeliveryReceipt>;
  flush(): Promise<void>;
  close(): Promise<void>;
}
export interface TrustedAuditContext {
  readonly tenantId: string;
  readonly actor: { readonly type: string; readonly id: string; readonly role?: string };
  readonly correlationId: string;
}
export interface BoundAuditLogger {
  log(input: Omit<AuditEventInput, 'tenantId' | 'actor' | 'correlationId'>): Promise<AuditEvent>;
  query(filters?: Omit<QueryFilters, 'tenantId'>): Promise<AuditEvent[]>;
}
export interface TenantStreamExport {
  expectedCheckpoint: Checkpoint; format?: 'json' | 'csv'; maxEvents?: number; maxBytes?: number;
}
export interface ExportManifest {
  readonly version: 1; readonly tenantId: string; readonly streamId: string; readonly count: number;
  readonly format: 'json' | 'csv'; readonly bytes: number; readonly sha256: string; readonly checkpoint: Checkpoint; readonly policies:readonly PolicyReference[];
}
export type ControlId = 'gdpr.minimisation'|'india.access_visibility';
export interface ControlMapping {readonly id:ControlId;readonly jurisdiction:Jurisdiction;readonly reference:string;readonly sources:readonly string[];readonly condition:string;readonly commencement:string;readonly implementation:string;readonly evidence:string;readonly limit:string}
export const CONTROL_CATALOG:{readonly version:string;readonly sourceCheckedAt:string;readonly legalReview:'not_performed';readonly controls:readonly ControlMapping[]};
export interface ControlEvidenceReport {readonly catalogVersion:string;readonly legalReview:'not_performed';readonly since:string;readonly asOf:string;
  readonly manifest:ExportManifest;readonly controls:readonly {readonly id:ControlId;readonly configured:boolean;readonly policyContentHash:string|null;
  readonly enforcementObserved:boolean;readonly evidence:'missing'|'observed'|'stale';readonly observations:number;readonly latest:string|null}[]}
export type DsrEvidence = {caseId:string;type:ConsumerRequestType;evidenceRef?:string} & (
  {phase:'received';status?:never;decision?:never} | {phase:'status';status:'reviewing'|'awaiting_verification'|'awaiting_response';decision?:never} |
  {phase:'responded';status?:never;decision:'fulfilled'|'partial'|'denied'});
export interface AuditArchiveDestination {
  begin(runId:string):Promise<{
    write(chunk:string):Promise<void>; abort():Promise<void>;
    commit(manifest:ExportManifest):Promise<{runId:string;sha256:string;objectVersion:string}>;
  }>
}
export interface EvidenceAccessAudit {
  logger: AuditLogger;
  operatorRef:(context:TrustedAuditContext)=>string|Promise<string>;
  signal?:HostAbortSignal;
}
export interface AuditContext {
  bindArchiver(logger:AuditLogger,options:{keys:VerificationKeys;destination:AuditArchiveDestination;
    authorize:(context:TrustedAuditContext,request:Readonly<TenantStreamExport>)=>boolean|Promise<boolean>}):
    (request:TenantStreamExport,runId:string)=>Promise<Readonly<{runId:string;objectVersion:string;manifest:ExportManifest}>>;
  bindDsrWriter(logger:AuditLogger,options:{authorize:(context:TrustedAuditContext,scope:Readonly<Pick<DsrEvidence,'caseId'|'type'|'phase'>>)=>boolean|Promise<boolean>}):
    (evidence:DsrEvidence)=>Promise<AuditEvent>;
  bindControlReporter(logger:AuditLogger, options:{keys:VerificationKeys;authorize:(context:TrustedAuditContext,request:Readonly<TenantStreamExport>)=>boolean|Promise<boolean>}):
    (request:Omit<TenantStreamExport,'format'>,config:{asOf:Date|string;since:Date|string;policies:Partial<Record<ControlId,string>>})=>Promise<ControlEvidenceReport>;
  bindStreamExporter(logger: AuditLogger, options:{accessAudit?:EvidenceAccessAudit; keys:VerificationKeys; authorize:(context:TrustedAuditContext,
    request:Readonly<TenantStreamExport>)=> boolean | Promise<boolean>}):
    (request:TenantStreamExport, write:(chunk:string)=>void|Promise<void>)=>Promise<ExportManifest>;
  bindExporter(logger: AuditLogger, options: {accessAudit?:EvidenceAccessAudit; keys: VerificationKeys; authorize: (context: TrustedAuditContext,
    request: Readonly<TenantStreamExport>) => boolean | Promise<boolean>}):
    (request: TenantStreamExport) => Promise<{readonly content:string; readonly manifest:ExportManifest}>;
  run<T>(context: TrustedAuditContext, callback: () => T): T;
  current(): TrustedAuditContext;
  bind(logger: AuditLogger, options?:{accessAudit:EvidenceAccessAudit;
    authorize:(context:TrustedAuditContext,filters:Readonly<Omit<QueryFilters,'tenantId'>>)=>boolean|Promise<boolean>}): BoundAuditLogger;
}
export function createAuditContext(): AuditContext;
export interface RedactionOptions {
  scrubSecretValues?: boolean;
  redactKeys?: string[]; hashKeys?: string[]; hashPrefix?: string;
  maxDepth?: number; maxArrayLength?: number; maxObjectKeys?: number; maxStringLength?: number;
  requestHeaderAllowlist?: string[]; requestQueryAllowlist?: string[];
}
export type MatchFact = 'eventType' | 'action' | 'resourceType' | 'actorType' | 'actorRole' | 'tenantId' | 'sensitivity' | 'jurisdiction' | 'classification' | 'severity' | 'subjectType' | 'purposeCode' | 'result';
export type Capture = 'required' | 'include' | 'exclude';
export interface PolicyField { readonly path:string; readonly action: 'allow' | 'omit' | 'mask' | 'hash'; }
export interface PolicyRule {
  readonly id:string; readonly priority:number; readonly match: Readonly<Partial<Record<MatchFact, readonly string[]>>>;
  readonly capture:Capture; readonly fields?: readonly PolicyField[];
}
export interface AuditPolicy { readonly id:string; readonly version:string; readonly rules:readonly PolicyRule[]; }
export interface PolicyReference { readonly id:string; readonly version:string; readonly contentHash:string; }
export interface PolicyActivation { readonly sequence:number; readonly policy:PolicyReference; }
export interface PolicyDecision {
  readonly policy:PolicyReference; readonly activationSequence:number; readonly capture:Capture; readonly reasonCode:string;
  readonly matchedRuleIds:readonly string[]; readonly fields:readonly (PolicyField & {readonly ruleId:string})[];
}
export interface PolicyRegistry {
  register(policy:AuditPolicy): AuditPolicy & PolicyReference;
  activate(id:string, version:string): PolicyActivation;
  history(): {readonly policies:readonly (AuditPolicy & PolicyReference)[]; readonly activations:readonly PolicyActivation[]};
  evaluate(event:AuditEvent): PolicyDecision;
}
export function createPolicyRegistry(options?:{maxRules?:number;maxPolicyBytes?:number;maxProjections?:number;maxMatchValues?:number}): PolicyRegistry;
export class PolicySuppressionError extends Error { constructor(decision:PolicyDecision); readonly code:'AUDIT_POLICY_SUPPRESSED'; readonly decision:PolicyDecision; }
export type AuditPseudonymOptions = {
  purpose: 'actor' | 'subject' | 'resource' | 'request' | 'outcome' | 'metadata' | 'data' | 'consumer_request';
  hashPrefix?: string;
} & (
  | { pseudonymizationKey: string | NodeBuffer; integrityKey?: never }
  | { integrityKey: string | NodeBuffer; pseudonymizationKey?: never }
) & (
  | { pseudonymScope?: 'logger'; tenantId?: never; privacyKeyId?: never }
  | { pseudonymScope: 'tenant'; tenantId: string; privacyKeyId: string }
);
/** Reproduce a direct logger's redaction digest for an exact string. Performs no query or authorization. */
export function computeAuditPseudonym(value: string, options: AuditPseudonymOptions): string;

declare const timingsBrand:unique symbol;
export type AuditTimingStage = 'connectionWait'|'queueWait'|'prepare'|'sign'|'append';
export interface AuditTimings {
  readonly [timingsBrand]:true;
  measureConnection<T>(acquire:()=>Promise<T>):Promise<T>;
  snapshot():Readonly<Record<AuditTimingStage,Readonly<{count:number;failed:number;totalMs:number;maxMs:number}>>>;
}
export function createAuditTimings():AuditTimings;
export interface AuditLoggerFactory {create(transport:AuditTransport):AuditLogger}
export function createAuditLoggerFactory(options:Omit<AuditLoggerOptions,'transport'>):AuditLoggerFactory;
export type AuditCapacityMetric = Readonly<{used:number;limit:number;remaining:number;warning:boolean}>;
export function inspectAuditCapacity(target:OutboxEventRegistry|PolicyRegistry|ReturnType<typeof createCoverageRegistry>|AuditLogger|AuditLoggerFactory,
  options?:{warnAtPercent?:number}):Readonly<{kind:'registry'|'policy'|'coverage'|'logger'|'loggerFactory';warning:boolean;
  metrics:Readonly<Record<string,AuditCapacityMetric>>}>;
export interface ConsumerRequestMetricsLimits {maxEvents?:number;maxRequests?:number;pageSize?:number}
export interface AuditLoggerOptions {
  timings?:AuditTimings;
  retentionLimits?:{maxRules?:number;maxScheduleBytes?:number};
  suppressionSink?:(receipt:Readonly<{kind:'policy_exclusion';policy:PolicyReference;activationSequence:number;ruleIds:readonly string[];reasonCode:'rule_exclusion'}>)=>boolean|Promise<boolean>;
  retentionSchedule?:{version:string;defaultKey:string;rules:readonly {id:string;priority:number;key:string;eventType?:string;dataCategory?:string}[]};
  policyRegistry?: PolicyRegistry; pseudonymScope?:'tenant'|'logger'; privacyKeyId?:string;
  transport: AuditTransport; integrityKey: string | NodeBuffer; pseudonymizationKey?: string | NodeBuffer;
  serviceName?: string; environment?: string; tenantId?: string; keyId?: string;
  jurisdictions?: Jurisdiction[]; redaction?: RedactionOptions; retentionPolicies?: Record<string, RetentionPolicy>;
  now?: () => Date; captureRawRequestIdentifiers?: boolean; maxEventBytes?: number; maxPending?: number;
}
export class AuditLogger {
  constructor(options: AuditLoggerOptions);
  readonly transport: AuditTransport; readonly serviceName: string; readonly environment: string;
  readonly tenantId?: string; readonly keyId: string; readonly streamId: string;
  log(event: AuditEventInput): Promise<AuditEvent>;
  logSecurityEvent(event: AuditEventInput): Promise<AuditEvent>;
  logAdminAction(event: AuditEventInput): Promise<AuditEvent>;
  logDataAccess(event: AuditEventInput): Promise<AuditEvent>;
  logConsentEvent(event: AuditEventInput): Promise<AuditEvent>;
  logDataSubjectRequest(event: AuditEventInput & { consumerRequest: ConsumerRequest }): Promise<AuditEvent>;
  logBreachEvent(event: AuditEventInput): Promise<AuditEvent>;
  query(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired(referenceDate?: Date | string): Promise<{ deletedCount: number }>;
  getConsumerRequestMetrics(filters?: Omit<QueryFilters, 'limit' | 'offset'>, limits?:ConsumerRequestMetricsLimits): Promise<ConsumerRequestMetrics>;
  getCheckpoint(): Checkpoint | null;
  flush(): Promise<void>;
  close(): Promise<void>;
}
export function createAuditLogger(options: AuditLoggerOptions): AuditLogger;
export type VerificationKeys = string | NodeBuffer | Record<string, string | NodeBuffer> | ((keyId: string) => string | NodeBuffer | undefined);
export function verifyEvent(event: unknown, keys: VerificationKeys): boolean;
export function verifyChain(events: AuditEvent[], keys: VerificationKeys, options?: { previousCheckpoint?: PreviousCheckpoint; expectedCheckpoint?: PreviousCheckpoint }):
  { valid: true; checked: number; checkpoint: PreviousCheckpoint | null } | { valid: false; checked: number; index: number; reason: string };
export function createCheckpoint(event: AuditEvent): Checkpoint;
export interface MetricsBucket { received: number; compliedInWholeOrPart: number; denied: number; meanResponseDays: number | null; medianResponseDays: number | null; }
export type ConsumerRequestMetrics = Record<ConsumerRequestType, MetricsBucket>;
export function summarizeConsumerRequestMetrics(events?: AuditEvent[]): ConsumerRequestMetrics;
export interface ComplianceProfile {
  readonly name: string; readonly reviewedAt: string; readonly status: string; readonly effectiveDate: string | null;
  readonly references: readonly string[]; readonly sources: readonly string[]; readonly guidance: string; readonly commencement?: string;
}
export const COMPLIANCE_PROFILES: Readonly<Record<Jurisdiction, ComplianceProfile>>;
export const CONSUMER_REQUEST_TYPES: readonly ConsumerRequestType[];
export const STARTER_RETENTION_POLICIES: Readonly<Record<Classification, Readonly<RetentionPolicy>>>;
export const COMPLIANCE_PRESETS: Readonly<Record<Classification, { readonly purposeCode: string; readonly retentionKey: string; readonly basisHints: Readonly<Record<Jurisdiction, string>> }>>;
export class MemoryAuditTransport implements StorageAdapter {
  readonly adapterMetadata: StorageMetadata;
  constructor(seed?: AuditEvent[]);
  records: AuditEvent[];
  append(event: AuditEvent): Promise<void>;
  query(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired(referenceDate?: Date | string): Promise<{ deletedCount: number }>;
  getLastIntegrity(): Promise<string | null>;
}
export interface OutboxEventDefinition {
  eventType:string;version:string;action:string;kind:OperationKind;results:readonly Result[];
  classification:Classification;severity:Severity;purposeCode:string;jurisdictions:readonly Jurisdiction[];
  retention:{policyVersion:string;startsAt?:'createdAt'|'occurredAt'} & ({days:number;months?:never}|{months:number;days?:never}); resourceType?:string;resourceOptionalOnFailure?:boolean;subjectType?:string;reasonCodes?:readonly string[];
  consent?:'given'|'withdrawn';allowAnonymous?:boolean;
}
declare const eventRegistryBrand:unique symbol;
export interface OutboxEventRegistry<Single extends boolean=boolean> {readonly size:number;readonly singleTenant:Single;readonly [eventRegistryBrand]:true}
export function createOutboxEventRegistry<Single extends boolean=false>(definitions:readonly OutboxEventDefinition[],options?:{singleTenant?:Single;maxDefinitions?:number;maxRegistryBytes?:number}):OutboxEventRegistry<Single>;
export function resolveOutboxEventDefinition(registry:OutboxEventRegistry,
  selector:{eventType:string;definitionVersion:string;definitionHash:string}):
  Readonly<Pick<OutboxEventDefinition,'eventType'|'version'|'action'|'kind'|'classification'|'severity'|'resourceType'|'subjectType'> & {hash:string}>;
export type OutboxConsumerRequest = { type:ConsumerRequestType;correlationId:string;requestedAt:string } & (
  | {phase:'received';respondedAt?:never;decision?:never;denialReason?:never}
  | {phase:'responded';respondedAt:string} & ({decision:'fulfilled';denialReason?:never} |
    {decision:'partial';denialReason?:string} | {decision:'denied';denialReason:string}));
export type OutboxIntent = OperationCategory & (
  | {eventType?:never;definitionVersion?:never;subjectId?:never;requestId?:never;reasonCode?:never;consumerRequest?:never}
  | {eventType:string;definitionVersion:string;subjectId?:string;requestId?:string;reasonCode?:string;consumerRequest?:OutboxConsumerRequest}
) & {
  deliveryId:string; occurredAt:string; result:Result; resourceId?:string;
};
export type OutboxTransaction<Single extends boolean=false> = (Single extends true ? {tenantId?:never} : {tenantId:string}) & {
  transactionId:string; actor:{type:'user'|'service'|'system'|'job';id:string}|{type:'anonymous';id?:never}; correlationId:string; intent:OutboxIntent;
}
export interface OutboxReceipt {readonly deliveryId:string; readonly contentHash:string; readonly status:'captured';}
export interface OutboxHandle {
  query(statement:string, values?:JsonInput[]):Promise<{rows:any[];rowCount:number|null;command:string}>;
  capture(intent:OutboxIntent):Promise<Omit<OutboxReceipt,'status'> & {readonly status:'provisional'}>;
}
export type DeferredTransaction<Single extends boolean=false> = Omit<OutboxTransaction<Single>,'intent'> & {
  intent:OperationCategory & {deliveryId:string;occurredAt:string;eventType:string;definitionVersion:string;subjectId?:string;requestId?:string}
};
export interface DeferredOutcome {result:Result;resourceId?:string;reasonCode?:string;consumerRequest?:OutboxConsumerRequest}
export interface PostgresOutbox<Single extends boolean=false> {
  health():Promise<Readonly<{reachable:boolean;captureReady:boolean;ready:boolean}>>;
  transactionAfter<T=undefined>(input:DeferredTransaction<Single>,work:(handle:OutboxHandle)=>Promise<{outcome:DeferredOutcome;value?:T}>|{outcome:DeferredOutcome;value?:T},
    options?:{signal?:HostAbortSignal}):Promise<{status:'committed';transactionId:string;receipts:readonly OutboxReceipt[];value:T|undefined} |
      {status:'already_committed';transactionId:string;receipts:readonly OutboxReceipt[]}>;
  reconcileAfter(input:DeferredTransaction<Single>):Promise<{status:'committed'|'not_observed';transactionId:string;receipts:readonly OutboxReceipt[]}>;
  captureInTransaction(client:PostgresClientLike & {totalCount?:never},input:OutboxTransaction<Single>,additional?:readonly OutboxIntent[]):Promise<{
    status:'provisional';transactionId:string;receipts:readonly (Omit<OutboxReceipt,'status'> & {status:'provisional'})[]
  }>;
  transaction<T>(input:OutboxTransaction<Single>, work:(handle:OutboxHandle)=>Promise<T> | T,options?:{signal?:HostAbortSignal}):Promise<
    {status:'committed';transactionId:string;receipts:readonly OutboxReceipt[];value:T} |
    {status:'already_committed';transactionId:string;receipts:readonly OutboxReceipt[]}>;
  reconcile(input:OutboxTransaction<Single>):Promise<{status:'committed'|'not_observed';transactionId:string;receipts:readonly OutboxReceipt[]}>;
}
export interface PostgresOutboxOptions<Single extends boolean=boolean> {eventRegistry?:OutboxEventRegistry<Single>;pool:{connect(): Promise<PostgresClientLike & {release(destroy?:boolean):void}>};
  schemaName?:string; tableName?:string; maxBytes?:number; maxEvents?:number; maxStoredEvents?:number; maxStoredBytes?:number; batchAdmission?:boolean; statementTimeoutMs?:number; lockTimeoutMs?:number}
export function createPostgresOutbox<Single extends boolean=false>(options:PostgresOutboxOptions<Single>):PostgresOutbox<Single>;
export function prepareOutboxIntent(input:OutboxIntent,eventRegistry?:OutboxEventRegistry):Readonly<OutboxIntent>;
export function buildPostgresOutboxSchema(tableName?:string, schemaName?:string):string;
export interface PostgresClientLike {
  query(statement: string, values?: any[]): Promise<{ rowCount: number | null; rows: any[] }>;
}
type SchemaOptions = {strictSchema?:boolean};
type SchemaDiagnostics = {readonly schemaChecked?:boolean;readonly incompatibleColumns?:readonly string[]};
export type PostgresStorageHealth = SchemaDiagnostics & (
  | {readonly reachable:false;readonly readReady:false;readonly writeReady:false;readonly ready:false}
  | {readonly reachable:true;readonly tablePresent:false;readonly readReady:false;readonly writeReady:false;readonly ready:false}
  | {readonly reachable:true;readonly tablePresent:true;readonly readable:boolean;readonly writable:boolean;readonly missingColumns:readonly string[];readonly identityKeys:boolean;readonly readReady:boolean;readonly writeReady:boolean;readonly ready:boolean});
export class PostgresAuditTransport implements StorageAdapter {
  health():Promise<PostgresStorageHealth>;
  constructor(options: SchemaOptions & { client: PostgresClientLike; tableName?: string; schemaName?: string });
  readonly adapterMetadata: StorageMetadata;
  append(event: AuditEvent): Promise<void>;
  query(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired(referenceDate?: Date | string): Promise<{ deletedCount: number }>;
  getLastIntegrity(): Promise<string | null>;
}
export function buildPostgresSchema(tableName?: string, schemaName?: string): string;
export type StorageHealth = {readonly ready:boolean;readonly schemaReadable:boolean;readonly identityKeys?:boolean};
export interface SqlExecuteOptions { execute: (statement: string, values: any[]) => Promise<any>; tableName?: string; }
export interface DatabaseTimeouts {statementTimeoutMs?:number;lockTimeoutMs?:number}
export type MySqlNamespace = {databaseName?:string;schemaName?:never}|{schemaName?:string;databaseName?:never};
export type MySqlConnection = DatabaseTimeouts & MySqlNamespace & {pool:{getConnection():Promise<any>}};
export type MySqlDirectOptions = SchemaOptions & ((SqlExecuteOptions & MySqlNamespace & {pool?:never;statementTimeoutMs?:never;lockTimeoutMs?:never}) |
  (MySqlConnection & {tableName?:string;execute?:never}));
export type PurgeBatch = {limit?:number;batchSize?:never}|{batchSize?:number;limit?:never};
export type DatabaseStorageHealth = SchemaDiagnostics & StorageHealth & Readonly<{reachable:boolean;tablePresent:boolean;identityKeys:boolean;
  missingColumns:readonly string[];readReady:boolean;writeReady:boolean;readable:boolean;writable:boolean}>;
export class MySqlAuditTransport implements StorageAdapter {
  health():Promise<DatabaseStorageHealth>;
  readonly adapterMetadata: StorageMetadata;
  constructor(options: MySqlDirectOptions);
  append(event: AuditEvent): Promise<void>;
  query(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired(referenceDate?: Date | string, options?:PurgeBatch): Promise<{ deletedCount: number }>;
  getLastIntegrity(): Promise<string | null>;
}
export class MariaDbAuditTransport extends MySqlAuditTransport {}
/** Structural driver interfaces avoid forcing unused database drivers on consumers. */
export interface MsSqlPoolLike { request(): { input(name: string, type: any, value: any): any; query(statement: string): Promise<any> }; }
export interface MsSqlTypesLike { NVarChar(length?: number): any; DateTime2(scale?: number): any; MAX: number; BigInt: any; Int: any; Bit: any; }
export class MsSqlAuditTransport implements StorageAdapter {
  health():Promise<DatabaseStorageHealth>;
  readonly adapterMetadata: StorageMetadata;
  constructor(options: SchemaOptions & DatabaseTimeouts & { pool: MsSqlPoolLike; sql: MsSqlTypesLike; tableName?: string; schemaName?: string });
  append(event: AuditEvent): Promise<void>;
  query(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired(referenceDate?: Date | string, options?:PurgeBatch): Promise<{ deletedCount: number }>;
  getLastIntegrity(): Promise<string | null>;
}
export interface MongoCollectionLike {
  insertOne(document: any, options?: any): Promise<{ acknowledged: boolean }>;
  find(filter: any, options?: any): { sort(order: any): any; skip(offset: number): any; limit(limit: number): any; toArray(): Promise<any[]> };
  deleteMany(filter: any, options?: any): Promise<{ acknowledged: boolean; deletedCount: number }>;
  createIndex?(keys: any, options?: any): Promise<any>;
}
export class MongoDbAuditTransport implements StorageAdapter {
  health():Promise<DatabaseStorageHealth>;
  readonly adapterMetadata: StorageMetadata;
  constructor(options: SchemaOptions & DatabaseTimeouts & { collection: MongoCollectionLike });
  initialize(): Promise<void>;
  append(event: AuditEvent): Promise<void>;
  query(filters?: QueryFilters): Promise<AuditEvent[]>;
  purgeExpired(referenceDate?: Date | string, options?:PurgeBatch): Promise<{ deletedCount: number }>;
  getLastIntegrity(): Promise<string | null>;
}
export function buildMySqlSchema(tableName?: string | (MySqlNamespace & {tableName?:string}), databaseName?:string): string;
export function buildMariaDbSchema(tableName?: string | (MySqlNamespace & {tableName?:string}), databaseName?:string): string;
export function buildMsSqlSchema(tableName?: string, schemaName?: string): string;
export interface ExpressRequestLike {
  method: string; id?: string | number; ip?: string; headers?: Record<string, string | string[] | undefined>;
  user?: { id?: string | number; user_type?: string; role?: string }; route?: { path?: unknown };
  socket?: { remoteAddress?: string }; get?(name: string): string | undefined;
}
export type RouteAuditContext = Partial<Pick<AuditEventInput, 'eventType' | 'action' | 'classification' | 'severity' |
  'tenantId' | 'actor' | 'subject' | 'resource' | 'data' | 'metadata' | 'compliance' | 'retention' | 'consumerRequest'>> & {
  route?: string; outcome?: Pick<Outcome, 'result' | 'reasonCode'>;
};
export interface ExpressResponseLike {
  statusCode: number; writableFinished?: boolean; locals?: { audit?: RouteAuditContext; [key: string]: unknown };
  once(event: string, listener: (...args: any[]) => void): unknown;
  removeListener(event: string, listener: (...args: any[]) => void): unknown;
}
export interface ExpressAuditOptions<Req extends ExpressRequestLike = ExpressRequestLike, Res extends ExpressResponseLike = ExpressResponseLike> extends Pick<AuditEventInput, 'eventType' | 'action' | 'classification' | 'severity' | 'tenantId' | 'metadata' | 'compliance' | 'retention'> {
  maxPending?: number;
  trustedContext?:{context:AuditContext;identity:(req:Req,res:Res)=>TrustedAuditContext|Promise<TrustedAuditContext>};
  onFailure?:(evidence:Readonly<{category:'instrumentation';code:string;correlationId:string;droppedCount?:number}>)=>void|Promise<void>;
  shouldLog?: (req: Req, res: Res) => boolean | Promise<boolean>;
  onError?: (error: unknown, req: Req, res: Res) => void | Promise<void>;
}
export interface ExpressAuditMiddleware<Req extends ExpressRequestLike = ExpressRequestLike, Res extends ExpressResponseLike = ExpressResponseLike> {
  (req: Req, res: Res, next: (error?: unknown) => void): void;
  flush(): Promise<void>;
}
export function createExpressAuditMiddleware<Req extends ExpressRequestLike = ExpressRequestLike, Res extends ExpressResponseLike = ExpressResponseLike>(
  logger: AuditLogger, options?: Partial<ExpressAuditOptions<Req, Res>> & ({tenantId?:never}|{trustedContext?:never})): ExpressAuditMiddleware<Req, Res>;
export function createExpressAuditMiddleware<Req extends ExpressRequestLike = ExpressRequestLike, Res extends ExpressResponseLike = ExpressResponseLike>(
  logger: Pick<AuditLogger, 'log'>, options?: Partial<ExpressAuditOptions<Req, Res>> & { trustedContext?: never }): ExpressAuditMiddleware<Req, Res>;

export interface FrameworkAuditHooks<TRequest> {
  record(request:TRequest,event:AuditEventInput): Promise<unknown>;
  onError(code:'AUDIT_HOOK_CAPACITY'|'AUDIT_HOOK_WRITE_FAILED',droppedCount?:number): void | Promise<void>;
}
export function registerFastifyAudit<TRequest>(server: {addHook(name:'onResponse', hook:(request:any,reply:any)=>Promise<void>):unknown},
  options:FrameworkAuditHooks<TRequest>):{flush():Promise<void>};
export function createNestAuditInterceptor<TRequest>(options:FrameworkAuditHooks<TRequest>):{
  intercept(context:any,next:any):any; flush():Promise<void>;
};

export interface MongoSourceOptions {
  sourceId:string; allowedNamespaces:readonly string[]; excludedNamespaces:readonly string[];
  readSensitivity?: 'restricted'|'confidential'; emit(event:AuditEventInput):Promise<unknown>;
  onAuditError(code:'AUDIT_MONGO_WRITE_FAILED'):void | Promise<void>;
}
type MongoSourceWrites = {namespace:string;insertOne:Function;updateOne:Function;deleteOne:Function};
type MongoSourceShape = MongoSourceWrites & {findOne:Function};
export function observeMongoCollection<C extends MongoSourceShape>(collection:C,options:MongoSourceOptions & {readSensitivity:'restricted'|'confidential'}):
  Pick<C,'findOne'|'insertOne'|'deleteOne'|'updateOne'>;
export function observeMongoCollection<C extends MongoSourceWrites>(collection:C,options:MongoSourceOptions & {readSensitivity?:never}):Pick<C,'insertOne'|'deleteOne'|'updateOne'>;
export function observeMongoCollection<C extends MongoSourceShape>(collection:C,options:MongoSourceOptions):Pick<C,'insertOne'|'deleteOne'|'updateOne'>;
export class PrismaAuditError extends Error { readonly code:string; }
export type PrismaAuditOptions = {
  /** Pass Prisma.prismaVersion.client. The runtime accepts exactly 6.19.3. */
  clientVersion:string; models:readonly string[]; excludedModels:readonly string[]; sourceId?:string;
  onAuditError(info:{code:'AUDIT_PRISMA_WRITE_FAILED';model:string;operation:string;businessResult:'success'|'error'}):void|Promise<void>;
} & ({captureReads:true; readSensitivity:'confidential'|'restricted'} | {captureReads?:false; readSensitivity?:never});
export function createPrismaAuditExtension(emit:(event:AuditEventInput)=>Promise<unknown>,options:PrismaAuditOptions):{
  name:string; readonly adapterMetadata:InstrumentationMetadata;
  query:{$allModels:{$allOperations(args:{model:string;operation:string;args:any;query:(args:any)=>Promise<any>}):Promise<any>}};
};

export type LifecycleScopeKind = 'tenant'|'single_tenant'|'outbox';
export interface LifecycleHold {eventId?:string;tenantId:string;holdId:string;reasonCode:string;policyVersion:string}
export type SingleTenantLifecycleHold = Omit<LifecycleHold,'tenantId'>;
export interface LifecyclePurge {tenantId:string;runId:string;reasonCode:string;policyVersion:string;cutoff:string|Date;limit:number}
export type SingleTenantLifecyclePurge = Omit<LifecyclePurge,'tenantId'>;
export interface LifecycleOutboxCompaction {runId:string;reasonCode:string;policyVersion:string;cutoff:string|Date;limit:number;includeLegacyUnaged?:boolean}
export interface LifecycleReport<Tenant extends string|null=string> {
  readonly scopeKind:Tenant extends null ? 'single_tenant' : 'tenant';
  readonly protectOutbox?:Readonly<Required<OutboxProtection>>;
  readonly tenantId:Tenant;readonly runId:string;readonly status:'succeeded';readonly target:string;
  readonly cutoff:string;readonly limit:number;readonly policyVersion:string;readonly reasonCode:string;
  readonly deletedCount:number;readonly blockedByHold:boolean;readonly mayHaveMore:boolean;
  readonly boundaries:readonly (Checkpoint & {readonly eventId:string;readonly prevHash:string|null})[];
}
export interface LifecycleCompactionReport {
  readonly scopeKind:'outbox';
  readonly protectOutbox:Readonly<Required<OutboxProtection>>;
  readonly runId:string;readonly status:'succeeded';readonly target:string;
  readonly cutoff:string;readonly limit:number;readonly policyVersion:string;readonly reasonCode:string;
  readonly includeLegacyUnaged?:true;
  readonly compactedCount:number;readonly compactedTransactions:number;readonly mayHaveMore:boolean;
}
export interface LifecycleSchemaOptions {schemaName?:string; registryTable?:string}
export function buildPostgresLifecycleSchema(options?:LifecycleSchemaOptions):string;
export function buildPostgresLifecycleMigration(input:LifecycleSchemaOptions & {fromVersion:1; lockTimeoutMs?:number}):string;
export interface OutboxProtection {outboxTableName?:string;progressTableName?:string;streamTableName?:string}
export function createPostgresLifecycle<Auth>(options:LifecycleSchemaOptions & {
  singleTenant:true; protectOutbox:OutboxProtection;
  pool:{connect():Promise<PostgresClientLike & {release(destroy?:boolean):void}>}; tableName?:string;
  authorize:(scope:Readonly<{action:'hold'|'release'|'purge'|'read_run';scopeKind:'single_tenant';tenantId:null}|{action:'compact_outbox';scopeKind:'outbox';tenantId:null;includeLegacyUnaged?:true}|{action:'read_compaction_run';scopeKind:'outbox';tenantId:null}>,authorization:Auth)=>boolean|Promise<boolean>;
  verify:(envelope:AuditEvent)=>boolean;timeoutMs?:number;lockTimeoutMs?:number;maxEventBytes?:number
}):{
  placeHold(input:SingleTenantLifecycleHold,authorization:Auth):Promise<Readonly<SingleTenantLifecycleHold & {scopeKind:'single_tenant';tenantId:null;kind:'hold';target:string}>>;
  releaseHold(input:SingleTenantLifecycleHold,authorization:Auth):Promise<Readonly<SingleTenantLifecycleHold & {scopeKind:'single_tenant';tenantId:null;kind:'release';target:string}>>;
  purge(input:SingleTenantLifecyclePurge,authorization:Auth):Promise<LifecycleReport<null>>;
  compactOutbox(input:LifecycleOutboxCompaction,authorization:Auth):Promise<LifecycleCompactionReport>;
  getCompactionRun(input:{runId:string},authorization:Auth):Promise<readonly {readonly kind:'run_started'|'run_succeeded'|'run_failed';readonly evidence:Readonly<JsonObject>}[]>;
  getRun(input:{runId:string},authorization:Auth):Promise<readonly {readonly kind:'run_started'|'run_succeeded'|'run_failed';readonly evidence:Readonly<JsonObject>}[]>;
};
export function createPostgresLifecycle<Auth>(options:LifecycleSchemaOptions & {
  singleTenant:true; protectOutbox?:never;
  pool:{connect():Promise<PostgresClientLike & {release(destroy?:boolean):void}>}; tableName?:string;
  authorize:(scope:Readonly<{action:'hold'|'release'|'purge'|'read_run';scopeKind:'single_tenant';tenantId:null}>,authorization:Auth)=>boolean|Promise<boolean>;
  verify:(envelope:AuditEvent)=>boolean;timeoutMs?:number;lockTimeoutMs?:number;maxEventBytes?:number
}):{
  placeHold(input:SingleTenantLifecycleHold,authorization:Auth):Promise<Readonly<SingleTenantLifecycleHold & {scopeKind:'single_tenant';tenantId:null;kind:'hold';target:string}>>;
  releaseHold(input:SingleTenantLifecycleHold,authorization:Auth):Promise<Readonly<SingleTenantLifecycleHold & {scopeKind:'single_tenant';tenantId:null;kind:'release';target:string}>>;
  purge(input:SingleTenantLifecyclePurge,authorization:Auth):Promise<LifecycleReport<null>>;
  getRun(input:{runId:string},authorization:Auth):Promise<readonly {readonly kind:'run_started'|'run_succeeded'|'run_failed';readonly evidence:Readonly<JsonObject>}[]>;
};
export function createPostgresLifecycle<Auth>(options:LifecycleSchemaOptions & {
  singleTenant?:false; protectOutbox:OutboxProtection;
  pool:{connect():Promise<PostgresClientLike & {release(destroy?:boolean):void}>}; tableName?:string;
  authorize:(scope:Readonly<{action:'hold'|'release'|'purge'|'read_run';scopeKind:'tenant';tenantId:string}|{action:'compact_outbox';scopeKind:'outbox';tenantId:null;includeLegacyUnaged?:true}|{action:'read_compaction_run';scopeKind:'outbox';tenantId:null}>,authorization:Auth)=>boolean|Promise<boolean>;
  verify:(envelope:AuditEvent)=>boolean;timeoutMs?:number;lockTimeoutMs?:number;maxEventBytes?:number
}):{
  placeHold(input:LifecycleHold,authorization:Auth):Promise<Readonly<LifecycleHold & {scopeKind:'tenant';kind:'hold';target:string}>>;
  releaseHold(input:LifecycleHold,authorization:Auth):Promise<Readonly<LifecycleHold & {scopeKind:'tenant';kind:'release';target:string}>>;
  purge(input:LifecyclePurge,authorization:Auth):Promise<LifecycleReport<string>>;
  compactOutbox(input:LifecycleOutboxCompaction,authorization:Auth):Promise<LifecycleCompactionReport>;
  getCompactionRun(input:{runId:string},authorization:Auth):Promise<readonly {readonly kind:'run_started'|'run_succeeded'|'run_failed';readonly evidence:Readonly<JsonObject>}[]>;
  getRun(input:{tenantId:string;runId:string},authorization:Auth):Promise<readonly {readonly kind:'run_started'|'run_succeeded'|'run_failed';readonly evidence:Readonly<JsonObject>}[]>;
};
export function createPostgresLifecycle<Auth>(options:LifecycleSchemaOptions & {
  singleTenant?:false; protectOutbox?:never;
  pool:{connect():Promise<PostgresClientLike & {release(destroy?:boolean):void}>}; tableName?:string;
  authorize:(scope:Readonly<{action:'hold'|'release'|'purge'|'read_run';scopeKind:'tenant';tenantId:string}>,authorization:Auth)=>boolean|Promise<boolean>;
  verify:(envelope:AuditEvent)=>boolean;timeoutMs?:number;lockTimeoutMs?:number;maxEventBytes?:number
}):{
  placeHold(input:LifecycleHold,authorization:Auth):Promise<Readonly<LifecycleHold & {scopeKind:'tenant';kind:'hold';target:string}>>;
  releaseHold(input:LifecycleHold,authorization:Auth):Promise<Readonly<LifecycleHold & {scopeKind:'tenant';kind:'release';target:string}>>;
  purge(input:LifecyclePurge,authorization:Auth):Promise<LifecycleReport<string>>;
  getRun(input:{tenantId:string;runId:string},authorization:Auth):Promise<readonly {readonly kind:'run_started'|'run_succeeded'|'run_failed';readonly evidence:Readonly<JsonObject>}[]>;
};

export interface PolicyRevision {readonly revision:number;readonly revisionId:string;readonly contentHash:string}
export interface PolicyHistorySchema {schemaName?:string;tableName?:string}
export function buildPostgresPolicySchema(options?:PolicyHistorySchema):string;
export function createPostgresPolicyHistory<Auth>(options:PolicyHistorySchema & {
  pool:{connect():Promise<PostgresClientLike & {release(destroy?:boolean):void}>};
  authorize:(action:'activate'|'read',credentials:Auth)=>string|false|Promise<string|false>;
  statementTimeoutMs?:number;lockTimeoutMs?:number
}):{
  activate(input:{revisionId:string;expectedRevision:number;reasonCode:string;policy:AuditPolicy},credentials:Auth):Promise<PolicyRevision>;
  latestRevision(credentials:Auth):Promise<number>;
  load(credentials:Auth):Promise<{registry:PolicyRegistry;revisions:readonly (PolicyRevision & {readonly actorRef:string;readonly reasonCode:string})[]}>;
};

export type SelectedScalar = string|number|boolean|null;
export interface SelectedChangeField {readonly path:string; readonly key:string; readonly capture?:'names'|'value'}
type SelectedChangeInput =
  | {kind:'create';after:JsonObject;before?:never;fields:readonly SelectedChangeField[]}
  | {kind:'delete';before:JsonObject;after?:never;fields:readonly SelectedChangeField[]}
  | {kind:'update';before:JsonObject;after:JsonObject;fields:readonly SelectedChangeField[]}
  | {kind:'bulk';fields:readonly (Omit<SelectedChangeField,'capture'> & {capture?:'names'})[];bulk:{kind:'create'|'update'|'delete'|'mixed';count:number}};
export interface SelectedChangeDetail extends JsonObject {
  readonly path:string;readonly change:'added'|'removed'|'updated';readonly priorPresent:boolean;readonly nextPresent:boolean;
  readonly prior?:SelectedScalar;readonly next?:SelectedScalar;readonly priorCount?:number;readonly nextCount?:number;
}
export function prepareSelectedChanges(input:SelectedChangeInput,options?:{allowValueCapture?:boolean}):{
  readonly changes:{readonly fields:readonly string[]};readonly data:{readonly selectedChanges:Readonly<Record<string,SelectedChangeDetail|{kind:string;count:number}>>};
  readonly bulk?:{readonly kind:'create'|'update'|'delete'|'mixed';readonly count:number}
};
export type WorkerReceipt =
  | {readonly deliveryId:string;readonly status:'succeeded';readonly attempts:number;readonly eventId:string;readonly eventHash:string;readonly streamId:string;readonly sequence:number}
  | {readonly deliveryId:string;readonly status:'pending'|'quarantined';readonly attempts:number;readonly nextAttemptAt:string;readonly code:string|null};
export interface WorkerSchemaOptions {schemaName?:string;progressTableName?:string;streamTableName?:string}
export function buildPostgresOutboxWorkerSchema(options?:WorkerSchemaOptions):string;
export function buildPostgresOutboxMigration(input:Omit<WorkerSchemaOptions,'streamTableName'> & {fromVersion:1;outboxTableName?:string}):string;
export function checkPostgresReadiness(input:SchemaOptions & WorkerSchemaOptions & {client:PostgresClientLike;outboxTableName?:string;auditTableName?:string;capacityLimited?:boolean}):
  Promise<SchemaDiagnostics & Readonly<{reachable:boolean;captureReady:boolean;workerReady:boolean;readReady:boolean;writeReady:boolean}>>;
export interface WorkerBacklog {
  readonly pending:number; readonly quarantined:number; readonly oldestPendingMs:number|null;
  readonly unknownOutcomes:number; readonly capacityWarning:boolean;
}
export interface WorkerQueueRepairReport {
  readonly missing:number; readonly repaired:number; readonly stale:number; readonly pruned:number;
  readonly mayHaveMore:boolean; readonly dryRun:boolean;
}
export interface WorkerMetrics {
  readonly retained:number; readonly sourceBytes:number; readonly pending:number; readonly quarantined:number; readonly succeeded:number;
  readonly unagedSucceeded:number; readonly attempts:number; readonly retries:number; readonly recoveries:number; readonly oldestPendingMs:number|null; readonly meanDeliveryMs:number|null;
  readonly pendingDelta:number|null; readonly unknownOutcomes:number; readonly capacityWarning:boolean;
}
type WorkerRetention = {retentionMode?:'fallback';retentionDays:number;retentionPolicyVersion:string;eventRegistry?:OutboxEventRegistry} |
  {retentionMode:'registry-only';retentionDays?:never;retentionPolicyVersion?:never;eventRegistry:OutboxEventRegistry};
type RegistryPauseCode = 'AUDIT_WORKER_UPGRADE_REQUIRED'|'AUDIT_WORKER_REGISTRY_MISMATCH'|'AUDIT_WORKER_REGISTRY_INCOMPLETE'|'AUDIT_WORKER_POLICY_NOT_READY';
export function createPostgresOutboxWorker<Auth=unknown>(options:WorkerSchemaOptions & WorkerRetention & {
  registryCompatibility?:'strict';registryScanLimit?:number;
  authorizeRecovery?:(action:'inspect'|'recover',credentials:Auth)=>boolean|Promise<boolean>;warnPending?:number;
  pool:{connect():Promise<PostgresClientLike & {release(destroy?:boolean):void}>}; streamId:string;integrityKey:string|NodeBuffer;keyId:string;
  serviceName:string;outboxTableName?:string;auditTableName?:string;environment?:string;
  policyResolver?:OutboxPolicyResolver;maxEvents?:number;groupSize?:number;maxBytes?:number;maxAttempts?:number;baseDelayMs?:number;maxDelayMs?:number;leaseMs?:number;maxElapsedMs?:number;statementTimeoutMs?:number;lockTimeoutMs?:number;now?:()=>Date
}):{
  health():Promise<Readonly<{reachable:boolean;workerReady:boolean;ready:boolean;registryReady?:boolean;
    registryStatus?:'compatible'|'incompatible'|'incomplete'|'unchecked';registryChecked?:number;code?:RegistryPauseCode}>>;
  backlog():Promise<WorkerBacklog>;
  metrics():Promise<WorkerMetrics>;
  inspectQuarantine(credentials:Auth,count?:number):Promise<readonly Readonly<{deliveryId:string;attempts:number;recoveries:number;code:string|null;quarantinedAt:string}>[]>;
  recover(deliveryId:string,credentials:Auth):Promise<WorkerReceipt>;
  repairQueue(credentials:Auth,options?:{limit?:number;dryRun?:boolean}):Promise<WorkerQueueRepairReport>;
  runOnce():Promise<{readonly succeeded:number;readonly retried:number;readonly quarantined:number;readonly unknown:number;readonly bytes:number;readonly receipts:readonly WorkerReceipt[];readonly code?:RegistryPauseCode}>;
  reconcile(deliveryId:string):Promise<WorkerReceipt|{readonly deliveryId:string;readonly status:'not_observed'}>;close():Promise<void>
};

export type WorkerBatchCounts = Readonly<{succeeded:number; retried:number; quarantined:number; unknown:number}>;
export type AuditWorkerLoopOptions = ({once:true; signal?:HostAbortSignal;startupDrainBatches?:never} | {once?:false; signal:HostAbortSignal;startupDrainBatches?:number}) & {
  idleBaseMs?:number; idleMaxMs?:number; exitOnQuarantine?:boolean;
  onBatch?:(batch:WorkerBatchCounts)=>void|Promise<void>;
};
export function runAuditWorker(worker:Pick<ReturnType<typeof createPostgresOutboxWorker>,'health'|'runOnce'>,
  options:AuditWorkerLoopOptions):Promise<void>;
export function summarizeQuarantine<Auth>(worker:Pick<ReturnType<typeof createPostgresOutboxWorker<Auth>>,'inspectQuarantine'>,
  credentials:Auth,limit?:number):Promise<Readonly<{sampled:number; limitReached:boolean; attempts:number; recoveries:number}>>;

export function createCoverageRegistry(options?:{maxRegistrations?:number;maxOperations?:number;maxRouteSources?:number;maxRoutesPerSource?:number}):{
  registerRoutes<R,T>(config:{sourceId:string;routes:readonly {method:string;template:string}[]},emit:(request:R,event:AuditEventInput)=>Promise<T>):
    (request:R,event:AuditEventInput)=>Promise<T>;
  register<T>(registration:{sourceId:string;resourceType:string;operations:readonly OperationKind[]},
    emit:(event:AuditEventInput)=>Promise<T>):(event:AuditEventInput)=>Promise<T>;
  report():{readonly frameworks:readonly {readonly sourceId:string;readonly routes:readonly {readonly method:string;readonly template:string;readonly observations:number;readonly acknowledged:number;readonly rejected:number}[]}[];
    readonly scope:string;readonly since:string;readonly elapsedMs:number;readonly gaps:readonly string[];
    readonly sources:readonly {readonly sourceId:string;readonly resourceType:string; readonly operations:readonly {
      readonly kind:OperationKind;readonly observations:number;readonly acknowledged:number;readonly rejected:number}[]}[]}
};

export function projectAuditError<C extends 'authorization'|'database'|'instrumentation'|'delivery'|'validation'>(error:unknown,context:{category:C;correlationId:string}):
  Readonly<{category:C;code:string;correlationId:string}>;

export function checkStorageConformance(store:StorageAdapter,event:AuditEvent,keys:VerificationKeys):Promise<Readonly<{kind:'storage';appended:true;roundTrip:boolean}>>;
export function checkInstrumentationConformance<T>(source:InstrumentationAdapter<T>,trigger:()=>void|Promise<void>,expected:(event:T)=>boolean):Promise<Readonly<{kind:'instrumentation';observed:number;stopped:true}>>;
export function checkDeliveryConformance<T>(delivery:DeliveryAdapter<T>,prepared:T,deliveryId:string):Promise<Readonly<{kind:'delivery';deliveryId:string;status:'pending'|'succeeded'}>>;

export interface PolicyObligation {id:string;facts:Pick<AuditEventInput,'eventType'|'action'|'actor'|'resource'|'tenantId'|'operation'|'compliance'>;fields:readonly PolicyField[]}
export function checkPolicyObligations(registry:PolicyRegistry,fixtures:readonly PolicyObligation[]):{
  readonly satisfied:boolean;readonly obligations:readonly {readonly id:string;readonly fulfilled:boolean;readonly policy:PolicyReference}[]};

export interface OutboxPolicyHistory<Auth> {
  latestRevision?(credentials:Auth):Promise<number>;
  load(credentials:Auth):Promise<{registry:PolicyRegistry;revisions:readonly (PolicyRevision & {readonly actorRef:string;readonly reasonCode:string})[]}>;
}
declare const outboxPolicyResolverBrand:unique symbol;
export interface OutboxPolicyResolver {readonly [outboxPolicyResolverBrand]:true;ready():Promise<void>; (envelope:unknown,eventRegistry?:OutboxEventRegistry):Promise<PolicyDecision|undefined>}
export function createPolicyBoundPostgresOutbox<Auth,Single extends boolean=false>(options:PostgresOutboxOptions<Single> & {policyHistory:OutboxPolicyHistory<Auth>;policyCredentials:Auth;policyRevision:PolicyRevision}):PostgresOutbox<Single>;
export function createPostgresOutboxPolicyResolver<Auth>(options:{policyHistory:OutboxPolicyHistory<Auth>;policyCredentials:Auth}):OutboxPolicyResolver;

export function verifyExport(content:string,manifest:ExportManifest,options:{keys:VerificationKeys;expectedCheckpoint:Checkpoint;tenantId:string}):
  Readonly<{valid:true;checked:number}|{valid:false;reason:string}>;

export function createPostgresTransactionSigner<Single extends boolean>(options:{
  timings?:AuditTimings;batch?:boolean;
  eventRegistry:OutboxEventRegistry<Single>;integrityKey:string|NodeBuffer;keyId:string;serviceName:string;
  schemaName?:string;tableName?:string;environment?:string;now?:()=>Date
}):{
  append(client:PostgresClientLike & {totalCount?:never},input:OutboxTransaction<Single>,additional?:readonly OutboxIntent[]):Promise<{
    readonly status:'provisional';readonly events:readonly AuditEvent[];readonly checkpoint:ReturnType<typeof createCheckpoint>
  }>
};

export type SnapshotProgress=Readonly<{checked:number;streams:number;pages:number}>;
export function verifyPostgresSnapshot(options:{
  onProgress?:(progress:SnapshotProgress)=>void|Promise<void>;
  pool:PostgresOutboxOptions['pool'];keys:VerificationKeys;schemaName?:string;tableName?:string;
  batchSize?:number;maxEvents?:number;maxEventBytes?:number;statementTimeoutMs?:number;expectedDigest?:string
}):Promise<Readonly<{valid:true;checked:number;streams:number;sha256:string}|{valid:false;checked:number;reason:string}>>;

export function validatePostgresAuditConfig<Auth=unknown,Recovery=unknown>(input:{
  transport?:ConstructorParameters<typeof PostgresAuditTransport>[0];
  capture?:PostgresOutboxOptions;policyCapture?:Parameters<typeof createPolicyBoundPostgresOutbox<Auth,boolean>>[0];
  worker?:Parameters<typeof createPostgresOutboxWorker<Recovery>>[0];signer?:Parameters<typeof createPostgresTransactionSigner>[0]
}):Readonly<{transport:boolean;capture:boolean;policyBound:boolean;worker:boolean;signer:boolean}>;


export type MsSqlConnection = DatabaseTimeouts & {pool:MsSqlPoolLike & {transaction():any};
  sql:MsSqlTypesLike & {ISOLATION_LEVEL:object};schemaName?:string};
export type MongoDbConnection = DatabaseTimeouts & {client:{db(name:string):any;startSession():any};databaseName:string};
export type MySqlTransaction = {query:Function;execute:Function;beginTransaction:Function;getConnection?:never};
export type MsSqlTransaction = {begin:Function;request:Function;commit:Function;rollback:Function};
export type MongoDbTransaction = {inTransaction():boolean;abortTransaction():Promise<void>};
export interface DatabaseTables extends OutboxProtection {auditTableName?:string;policyTableName?:string;registryTable?:string}
export type DatabaseReadiness = SchemaDiagnostics & Readonly<{reachable:boolean;ready:boolean;readReady:boolean;writeReady:boolean;captureReady:boolean;workerReady:boolean}>;
type Initialized = {initialize():Promise<void>};
type BusinessFields = Record<string,string|number|boolean|null>;
export type MongoDbBusinessOperation = {collection:string} & (
  {operation:'insertOne';document:BusinessFields & {_id:string|number}} |
  {operation:'updateOne';filter:BusinessFields;update:BusinessFields} |
  {operation:'findOne'|'deleteOne';filter:BusinessFields});
export type DatabaseOutboxHandle<Mongo extends boolean> = Pick<OutboxHandle,'capture'> & {
  query(...args:Mongo extends true?[command:MongoDbBusinessOperation]:[statement:string,values?:JsonInput[]]):
    Promise<{rows:any[];rowCount:number}>
};
export type DatabaseOutbox<Tx,Single extends boolean,Mongo extends boolean> =
  Pick<PostgresOutbox<Single>,'health'|'reconcile'|'reconcileAfter'> & {
  captureInTransaction(tx:Tx,input:OutboxTransaction<Single>,additional?:readonly OutboxIntent[]):
    ReturnType<PostgresOutbox<Single>['captureInTransaction']>;
  transaction<T>(input:OutboxTransaction<Single>,work:(handle:DatabaseOutboxHandle<Mongo>)=>T|Promise<T>,options?:{signal?:HostAbortSignal}):
    Promise<{status:'committed';transactionId:string;receipts:readonly OutboxReceipt[];value:T}|
      {status:'already_committed';transactionId:string;receipts:readonly OutboxReceipt[]}>;
  transactionAfter<T=undefined>(input:DeferredTransaction<Single>,work:(handle:DatabaseOutboxHandle<Mongo>)=>
    {outcome:DeferredOutcome;value?:T}|Promise<{outcome:DeferredOutcome;value?:T}>,options?:{signal?:HostAbortSignal}):
    Promise<{status:'committed';transactionId:string;receipts:readonly OutboxReceipt[];value:T|undefined}|
      {status:'already_committed';transactionId:string;receipts:readonly OutboxReceipt[]}>;
};
type ShareOptions<T> = T extends unknown ? Omit<T,'pool'|'schemaName'> : never;
type CaptureOptions<S extends boolean> = Omit<ShareOptions<PostgresOutboxOptions<S>>,'batchAdmission'>;
type Binding<A> = {policyHistory:OutboxPolicyHistory<A>;policyCredentials:A;policyRevision:PolicyRevision};
type SignerOptions<S extends boolean> = Omit<ShareOptions<Parameters<typeof createPostgresTransactionSigner<S>>[0]>,'batch'>;
type PolicyOptions<A> = ShareOptions<Parameters<typeof createPostgresPolicyHistory<A>>[0]>;
type WorkerOptions<A> = ShareOptions<Parameters<typeof createPostgresOutboxWorker<A>>[0]>;
type SnapshotOptions = ShareOptions<Parameters<typeof verifyPostgresSnapshot>[0]>;
type ContinuityOptions = DatabaseTables & Omit<SnapshotOptions,'tableName'|'onProgress'>;
export interface DatabaseContinuityReference {
  readonly version:1;readonly engine:'mysql'|'mariadb'|'mssql'|'mongodb';readonly valid:true;
  readonly checked:number;readonly streams:number;readonly sha256:string;
  readonly tables:Readonly<Record<'audit'|'outbox'|'queue'|'progress'|'stream'|'policy'|'lifecycle',Readonly<{count:number;sha256:string}>>>;
}
type ContinuityResult = DatabaseContinuityReference|Readonly<{valid:false;checked:number;reason:string}>;
type CompareContinuity = (before:DatabaseContinuityReference,after:DatabaseContinuityReference)=>
  Readonly<{match:boolean;changed:readonly string[]}>;
type TenantScope<S extends boolean> = S extends true?{scopeKind:'single_tenant';tenantId:null}:{scopeKind:'tenant';tenantId:string};
type ScopeAction<S extends boolean> = ({action:'hold'|'release'|'purge'|'read_run'} & TenantScope<S>)|
  {scopeKind:'outbox';tenantId:null;action:'compact_outbox'|'read_compaction_run';includeLegacyUnaged?:true};
type LifecycleConfig<A,S extends boolean> = ({timeoutMs?:number;statementTimeoutMs?:never}|{timeoutMs?:never;statementTimeoutMs?:number}) & {tableName?:string;registryTable?:string;singleTenant?:S;protectOutbox?:OutboxProtection;
  authorize:(scope:Readonly<ScopeAction<S>>,credentials:A)=>boolean|Promise<boolean>;verify:(event:AuditEvent)=>boolean;maxEventBytes?:number};
type HoldOf<S extends boolean> = S extends true?SingleTenantLifecycleHold:LifecycleHold;
type RunRecords = Promise<readonly {readonly kind:'run_started'|'run_failed'|'run_succeeded';readonly evidence:Readonly<JsonObject>}[]>;
export interface DatabaseLifecycle<A,S extends boolean> {
  placeHold(input:HoldOf<S>,credentials:A):Promise<Readonly<HoldOf<S> & TenantScope<S> & {kind:'hold';target:string}>>;
  releaseHold(input:HoldOf<S>,credentials:A):Promise<Readonly<HoldOf<S> & TenantScope<S> & {kind:'release';target:string}>>;
  purge(input:S extends true?SingleTenantLifecyclePurge:LifecyclePurge,credentials:A):Promise<LifecycleReport<S extends true?null:string>>;
  getRun(input:S extends true?{runId:string}:{tenantId:string;runId:string},credentials:A):RunRecords;
  /** Requires protectOutbox and outbox-wide authorization. */
  compactOutbox(input:LifecycleOutboxCompaction,credentials:A):Promise<LifecycleCompactionReport>;
  /** Requires protectOutbox and outbox-wide authorization. */
  getCompactionRun(input:{runId:string},credentials:A):RunRecords;
}
type Configuration<C,T,A,R> = {transport?:T;worker?:C & WorkerOptions<R>;signer?:C & SignerOptions<boolean>;
  policyHistory?:C & PolicyOptions<A>;lifecycle?:C & LifecycleConfig<A,boolean>} & (
  {capture?:C & CaptureOptions<boolean>;policyCapture?:never}|{capture?:never;policyCapture:C & CaptureOptions<boolean> & Binding<A>});
type ConfigurationResult = ReturnType<typeof validatePostgresAuditConfig> & Readonly<{policyHistory:boolean;lifecycle:boolean}>;

export function buildMySqlOutboxSchema(options?:MySqlNamespace & ({outboxTableName?:string;tableName?:never}|{tableName:string;outboxTableName?:never})):string;
export function buildMySqlOutboxWorkerSchema(options?:MySqlNamespace & {progressTableName?:string;streamTableName?:string}):string;
export function buildMySqlPolicySchema(options?:MySqlNamespace & ({policyTableName?:string;tableName?:never}|{tableName:string;policyTableName?:never})):string;
export function buildMySqlLifecycleSchema(options?:MySqlNamespace & {registryTable?:string}):string;
export function createMySqlOutbox<S extends boolean=false>(options:MySqlConnection & CaptureOptions<S>):DatabaseOutbox<MySqlTransaction,S,false>;
export function createPolicyBoundMySqlOutbox<A,S extends boolean=false>(options:MySqlConnection & CaptureOptions<S> & Binding<A>):DatabaseOutbox<MySqlTransaction,S,false>;
export function createMySqlPolicyHistory<A>(options:MySqlConnection & PolicyOptions<A>):ReturnType<typeof createPostgresPolicyHistory<A>>;
export const createMySqlOutboxPolicyResolver:typeof createPostgresOutboxPolicyResolver;
export function createMySqlOutboxWorker<A=unknown>(options:MySqlConnection & WorkerOptions<A>):ReturnType<typeof createPostgresOutboxWorker<A>>;
export function createMySqlTransactionSigner<S extends boolean>(options:MySqlConnection & SignerOptions<S>):{
  append(tx:MySqlTransaction,input:OutboxTransaction<S>,additional?:readonly OutboxIntent[]):ReturnType<ReturnType<typeof createPostgresTransactionSigner<S>>['append']>
};
export function createMySqlLifecycle<A,S extends boolean=false>(options:MySqlConnection & LifecycleConfig<A,S>):DatabaseLifecycle<A,S>;
export function checkMySqlReadiness(options:MySqlConnection & DatabaseTables & SchemaOptions):Promise<DatabaseReadiness>;
export function verifyMySqlSnapshot(options:MySqlConnection & SnapshotOptions):ReturnType<typeof verifyPostgresSnapshot>;
export function captureMySqlContinuityReference(options:MySqlConnection & ContinuityOptions):Promise<ContinuityResult>;
export const compareMySqlContinuityReferences:CompareContinuity;
export function validateMySqlAuditConfig<A=unknown,R=unknown>(input:Configuration<MySqlConnection,ConstructorParameters<typeof MySqlAuditTransport>[0],A,R>):ConfigurationResult;

export function buildMariaDbOutboxSchema(options?:MySqlNamespace & ({outboxTableName?:string;tableName?:never}|{tableName:string;outboxTableName?:never})):string;
export function buildMariaDbOutboxWorkerSchema(options?:MySqlNamespace & {progressTableName?:string;streamTableName?:string}):string;
export function buildMariaDbPolicySchema(options?:MySqlNamespace & ({policyTableName?:string;tableName?:never}|{tableName:string;policyTableName?:never})):string;
export function buildMariaDbLifecycleSchema(options?:MySqlNamespace & {registryTable?:string}):string;
export function createMariaDbOutbox<S extends boolean=false>(options:MySqlConnection & CaptureOptions<S>):DatabaseOutbox<MySqlTransaction,S,false>;
export function createPolicyBoundMariaDbOutbox<A,S extends boolean=false>(options:MySqlConnection & CaptureOptions<S> & Binding<A>):DatabaseOutbox<MySqlTransaction,S,false>;
export function createMariaDbPolicyHistory<A>(options:MySqlConnection & PolicyOptions<A>):ReturnType<typeof createPostgresPolicyHistory<A>>;
export const createMariaDbOutboxPolicyResolver:typeof createPostgresOutboxPolicyResolver;
export function createMariaDbOutboxWorker<A=unknown>(options:MySqlConnection & WorkerOptions<A>):ReturnType<typeof createPostgresOutboxWorker<A>>;
export function createMariaDbTransactionSigner<S extends boolean>(options:MySqlConnection & SignerOptions<S>):{
  append(tx:MySqlTransaction,input:OutboxTransaction<S>,additional?:readonly OutboxIntent[]):ReturnType<ReturnType<typeof createPostgresTransactionSigner<S>>['append']>
};
export function createMariaDbLifecycle<A,S extends boolean=false>(options:MySqlConnection & LifecycleConfig<A,S>):DatabaseLifecycle<A,S>;
export function checkMariaDbReadiness(options:MySqlConnection & DatabaseTables & SchemaOptions):Promise<DatabaseReadiness>;
export function verifyMariaDbSnapshot(options:MySqlConnection & SnapshotOptions):ReturnType<typeof verifyPostgresSnapshot>;
export function captureMariaDbContinuityReference(options:MySqlConnection & ContinuityOptions):Promise<ContinuityResult>;
export const compareMariaDbContinuityReferences:CompareContinuity;
export function validateMariaDbAuditConfig<A=unknown,R=unknown>(input:Configuration<MySqlConnection,ConstructorParameters<typeof MariaDbAuditTransport>[0],A,R>):ConfigurationResult;

export function buildMsSqlOutboxSchema(options?:{schemaName?:string} & ({outboxTableName?:string;tableName?:never}|{tableName:string;outboxTableName?:never})):string;
export function buildMsSqlOutboxWorkerSchema(options?:{schemaName?:string} & {progressTableName?:string;streamTableName?:string}):string;
export function buildMsSqlPolicySchema(options?:{schemaName?:string} & ({policyTableName?:string;tableName?:never}|{tableName:string;policyTableName?:never})):string;
export function buildMsSqlLifecycleSchema(options?:{schemaName?:string} & {registryTable?:string}):string;
export function createMsSqlOutbox<S extends boolean=false>(options:MsSqlConnection & CaptureOptions<S>):DatabaseOutbox<MsSqlTransaction,S,false>;
export function createPolicyBoundMsSqlOutbox<A,S extends boolean=false>(options:MsSqlConnection & CaptureOptions<S> & Binding<A>):DatabaseOutbox<MsSqlTransaction,S,false>;
export function createMsSqlPolicyHistory<A>(options:MsSqlConnection & PolicyOptions<A>):ReturnType<typeof createPostgresPolicyHistory<A>>;
export const createMsSqlOutboxPolicyResolver:typeof createPostgresOutboxPolicyResolver;
export function createMsSqlOutboxWorker<A=unknown>(options:MsSqlConnection & WorkerOptions<A>):ReturnType<typeof createPostgresOutboxWorker<A>>;
export function createMsSqlTransactionSigner<S extends boolean>(options:MsSqlConnection & SignerOptions<S>):{
  append(tx:MsSqlTransaction,input:OutboxTransaction<S>,additional?:readonly OutboxIntent[]):ReturnType<ReturnType<typeof createPostgresTransactionSigner<S>>['append']>
};
export function createMsSqlLifecycle<A,S extends boolean=false>(options:MsSqlConnection & LifecycleConfig<A,S>):DatabaseLifecycle<A,S>;
export function checkMsSqlReadiness(options:MsSqlConnection & DatabaseTables & SchemaOptions):Promise<DatabaseReadiness & Readonly<{snapshotReady:boolean}>>;
export function verifyMsSqlSnapshot(options:MsSqlConnection & SnapshotOptions):ReturnType<typeof verifyPostgresSnapshot>;
export function captureMsSqlContinuityReference(options:MsSqlConnection & ContinuityOptions):Promise<ContinuityResult>;
export const compareMsSqlContinuityReferences:CompareContinuity;
export function validateMsSqlAuditConfig<A=unknown,R=unknown>(input:Configuration<MsSqlConnection,ConstructorParameters<typeof MsSqlAuditTransport>[0],A,R>):ConfigurationResult;

export function createMongoDbOutbox<S extends boolean=false>(options:MongoDbConnection & CaptureOptions<S>):DatabaseOutbox<MongoDbTransaction,S,true> & Initialized;
export function createPolicyBoundMongoDbOutbox<A,S extends boolean=false>(options:MongoDbConnection & CaptureOptions<S> & Binding<A>):DatabaseOutbox<MongoDbTransaction,S,true> & Initialized;
export function createMongoDbPolicyHistory<A>(options:MongoDbConnection & PolicyOptions<A>):ReturnType<typeof createPostgresPolicyHistory<A>> & Initialized;
export const createMongoDbOutboxPolicyResolver:typeof createPostgresOutboxPolicyResolver;
export function createMongoDbOutboxWorker<A=unknown>(options:MongoDbConnection & WorkerOptions<A>):ReturnType<typeof createPostgresOutboxWorker<A>> & Initialized;
export function createMongoDbTransactionSigner<S extends boolean>(options:MongoDbConnection & SignerOptions<S>):{
  append(tx:MongoDbTransaction,input:OutboxTransaction<S>,additional?:readonly OutboxIntent[]):ReturnType<ReturnType<typeof createPostgresTransactionSigner<S>>['append']>
};
export function createMongoDbLifecycle<A,S extends boolean=false>(options:MongoDbConnection & LifecycleConfig<A,S>):DatabaseLifecycle<A,S> & Initialized;
export function checkMongoDbReadiness(options:MongoDbConnection & DatabaseTables & SchemaOptions):Promise<DatabaseReadiness>;
export function verifyMongoDbSnapshot(options:MongoDbConnection & SnapshotOptions):ReturnType<typeof verifyPostgresSnapshot>;
export function captureMongoDbContinuityReference(options:MongoDbConnection & ContinuityOptions):Promise<ContinuityResult>;
export const compareMongoDbContinuityReferences:CompareContinuity;
export function validateMongoDbAuditConfig<A=unknown,R=unknown>(input:Configuration<MongoDbConnection,ConstructorParameters<typeof MongoDbAuditTransport>[0],A,R>):ConfigurationResult;

export {};
