import type {TrustedAuditContext, Outcome} from './index.js';
export interface FetchObservation {
  eventType: 'http.handler.returned'|'http.handler.threw'|'http.handler.aborted';
  request: {method:string; route:string};
  outcome: Outcome;
}
export type FetchAuditFailure = 'AUDIT_HOOK_CAPACITY'|'AUDIT_HOOK_WRITE_FAILED'|'AUDIT_HOOK_IDENTITY_MISSING';
export function createFetchAuditHandler<Req extends {method:string;signal:{aborted:boolean;
  addEventListener(type:'abort', fn:()=>void, options:{once:true}):void;
  removeEventListener(type:'abort',fn:()=>void):void}}, Args extends unknown[], Res extends {status:number}>(options:{
  route:string;
  resolveIdentity(request:Req, ...args:Args): TrustedAuditContext | undefined | Promise<TrustedAuditContext | undefined>;
  handler(request:Req, ...args:Args): Res | Promise<Res>;
  record(identity:TrustedAuditContext, event:FetchObservation):Promise<unknown>;
  onError(code:FetchAuditFailure, droppedCount?:number):unknown;
}): {handle(request:Req,...args:Args):Promise<Res>; flush():Promise<void>};
