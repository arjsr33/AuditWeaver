'use strict';

const {envelopeHash}=require('../delivery/postgres-outbox');
const {createHash}=require('node:crypto');
const {canonicalStringify}=require('../integrity');
const {snapshotJson,deepFreeze}=require('../validation');
const {optionsFor}=require('../options');
const {consistent}=require('../transports/snapshot');
const {input,failure,validateAndNormalizeRecord}=require('../lifecycle/postgres');
const {createStore,locked,connectionKeys,initialization}=require('./store');

const match=(a,b)=>canonicalStringify(a)===canonicalStringify(b);

function createLifecycle(engine,config) {
  const options=optionsFor(config,[...connectionKeys,'authorize','verify','singleTenant','protectOutbox',
    'registryTable','tableName','maxEventBytes','timeoutMs'],'Lifecycle');
  if(options.timeoutMs!==undefined){
    if(options.statementTimeoutMs!==undefined)throw new TypeError('Choose one statement timeout');
    options.statementTimeoutMs=options.timeoutMs;
    delete options.timeoutMs;
  }
  const {authorize,verify,singleTenant=false,protectOutbox,tableName='audit_events',maxEventBytes=16777216}=options;
  if(typeof authorize!=='function'||typeof verify!=='function'||typeof singleTenant!=='boolean'||
    !Number.isSafeInteger(maxEventBytes)||maxEventBytes<1||maxEventBytes>16777216)throw new TypeError('Invalid lifecycle controls');
  let guard;
  if(protectOutbox!==undefined) {
    const {outboxTableName='audit_outbox',progressTableName='outbox_progress',streamTableName='outbox_streams'}=
      optionsFor(protectOutbox,['outboxTableName','progressTableName','streamTableName'],'Lifecycle outbox protection');
    guard=Object.freeze({outboxTableName,progressTableName,streamTableName});
  }
  const store=createStore(engine,{...options,...guard,auditTableName:tableName});
  const target=tableName;
  const serialize=work=>locked(store,'lifecycle',work);
  async function scopeFor(action,raw,credentials) {
    const scope=input(raw,action,singleTenant);
    if(scope.scopeKind==='outbox'&&!guard)throw new TypeError('Outbox compaction requires protectOutbox');
    try {
      if(await authorize(deepFreeze({action,scopeKind:scope.scopeKind,tenantId:scope.tenantId,
        ...(scope.includeLegacyUnaged?{includeLegacyUnaged:true}:{})}),credentials)===true)return scope;
    } catch { /* fail closed */ }
    throw failure('AUDIT_LIFECYCLE_UNAUTHORIZED');
  }
  const partition=s=>({target_table:target,scope_kind:s.scopeKind,tenant_id:s.tenantId});
  function entry(scope,kind) {
    const phase=kind==='run_failed'||kind==='run_succeeded'?'terminal':kind;
    return createHash('sha256').update(JSON.stringify([target,scope.scopeKind,scope.tenantId,phase,scope.holdId??scope.runId])).digest('hex');
  }
  async function append(tx,scope,kind,evidence) {
    const evidence_json=JSON.stringify(evidence);
    if(Buffer.byteLength(evidence_json)>1048576)throw new Error();
    await tx.insert('lifecycle',{...partition(scope),kind,entry_id:entry(scope,kind),evidence_json,
      hold_id:scope.holdId??null,run_id:scope.runId??null,event_id:scope.eventId??null,recorded_at:await tx.now()});
    return deepFreeze(evidence);
  }
  function decode(row) {
    const {kind,evidence,legacy}=validateAndNormalizeRecord(row,target);
    if(legacy||entry({...evidence,tenantId:row.tenant_id},kind)!==row.entry_id)throw new Error();
    return {kind,evidence};
  }
  async function history(tx,scope) {
    const kinds=scope.holdId?['hold','release']:['run_started','run_succeeded'];
    const keys=kinds.map(kind=>entry(scope,kind));
    const rows=await tx.find('lifecycle',{entry_id:keys},{limit:3});
    return rows.sort((a,b)=>keys.indexOf(a.entry_id)-keys.indexOf(b.entry_id)).map(decode);
  }
  function validated(row) {
    const event=deepFreeze(snapshotJson(JSON.parse(row.event_json),{maxBytes:maxEventBytes,rejectUnsafeKeys:true}));
    if(verify(event)!==true||!consistent(row,event))throw new Error();
    return event;
  }
  async function hold(raw,credentials,kind) {
    const scope=await scopeFor(kind,raw,credentials);
    const evidence={...scope,target,kind};
    try {
      return await serialize(async tx=>{
        const prior=await history(tx,scope);
        const original=prior.find(r=>r.kind==='hold');
        const same=prior.find(r=>r.kind===kind);
        if(kind==='hold'&&prior.some(r=>r.kind==='release'))throw new Error();
        if(kind==='release'&&(!original||original.evidence.eventId!==scope.eventId))throw new Error();
        if(same) {
          if(!match(same.evidence,evidence))throw new Error();
          return deepFreeze(same.evidence);
        }
        if(kind==='hold'&&scope.eventId!==undefined) {
          const [row]=await tx.find('audit',{event_id:scope.eventId},{limit:1,maxEventBytes});
          if(!row||row.tenant_id!==scope.tenantId||validated(row).eventId!==scope.eventId)throw new Error();
        }
        return append(tx,scope,kind,evidence);
      });
    } catch {throw failure('AUDIT_LIFECYCLE_UNKNOWN');}
  }

  async function held(tx,scope,id) {
    let after;
    for(;;) {
      const rows=await tx.find('lifecycle',{...partition(scope),kind:'hold',event_id:id},{order:['entry_id'],after,limit:64});
      for(const row of rows) {
        const {evidence}=decode(row);
        if(evidence.tenantId!==scope.tenantId||(evidence.eventId??null)!==id)throw new Error();
        const [released]=await tx.find('lifecycle',{entry_id:entry(evidence,'release')},{limit:1});
        if(!released)return true;
        const record=decode(released);
        if(record.kind!=='release'||record.evidence.eventId!==evidence.eventId)throw new Error();
      }
      if(rows.length<64)return false;
      after=[rows.at(-1).entry_id];
    }
  }
  const exists=async(tx,entity,where)=>(await tx.find(entity,where,{limit:1})).length>0;
  async function protectedEvent(tx,id) {
    return guard&&(await exists(tx,'outbox',{delivery_id:id})||await exists(tx,'progress',{delivery_id:id})||
      await exists(tx,'progress',{event_id:id})||await exists(tx,'stream',{last_event_id:id}));
  }
  async function purge(tx,scope) {
    const blockedByHold=await held(tx,scope,null);
    const boundaries=[];
    if(!blockedByHold) {
      if(guard)await tx.lock('capture');
      const cutoff=new Date(scope.cutoff);
      const page=Math.max(1,Math.min(64,Math.floor(16777216/maxEventBytes)));
      let after;
      while(boundaries.length<scope.limit) {
        const rows=await tx.find('audit',{tenant_id:scope.tenantId,legal_hold:false,retention_until:{lte:cutoff}},
          {order:['event_id'],after,limit:page,maxEventBytes});
        for(const row of rows) {
          if(row.tenant_id!==scope.tenantId||row.legal_hold!==false||row.retention_until>cutoff)throw new Error();
          const id=row.event_id;
          if(await held(tx,scope,id)||await protectedEvent(tx,id))continue;
          const {integrity:{streamId,sequence,hash,prevHash}}=validated(row);
          boundaries.push({eventId:id,streamId,sequence,hash,prevHash});
          if(boundaries.length===scope.limit)break;
        }
        if(rows.length<page)break;
        after=[rows.at(-1).event_id];
      }
      if(boundaries.length&&await tx.remove('audit',{tenant_id:scope.tenantId,event_id:boundaries.map(b=>b.eventId)})!==boundaries.length)throw new Error();
    }
    return {blockedByHold,deletedCount:boundaries.length,mayHaveMore:boundaries.length===scope.limit,boundaries};
  }

  // Inspect primary rows only. A late, unverified or queued sibling makes
  // the entire transaction ineligible. Never remove a subset of its receipts.
  async function compact(tx,scope) {
    await tx.lock('capture');
    const cutoff=new Date(scope.cutoff);
    const ids=[];
    let after,compactedTransactions=0,mayHaveMore=false;
    for(;;) {
      const rows=await tx.find('outbox',{is_primary:true},{order:['delivery_id'],limit:16,after});
      for(const row of rows) {
        const siblings=await tx.find('outbox',{transaction_id:row.transaction_id},{limit:scope.limit+1});
        if(siblings.length+ids.length>scope.limit) {mayHaveMore=true;continue;}
        if(siblings.filter(r=>r.is_primary).length!==1)throw new Error();
        let eligible=true;
        for(const source of siblings) {
          const id=source.delivery_id;
          const [p]=await tx.find('progress',{delivery_id:id},{limit:1});
          if(!p||p.status!=='succeeded'||(p.delivered_at===null?!scope.includeLegacyUnaged:p.delivered_at>cutoff)||
            await exists(tx,'queue',{delivery_id:id})) {eligible=false;break;}
          const [signed]=await tx.find('audit',{event_id:id},{limit:1,maxEventBytes});
          if(!signed||p.event_id!==id||p.content_hash!==source.content_hash||
            envelopeHash(JSON.parse(source.intent_json).version,source.intent_json)!==source.content_hash)throw new Error();
          const event=validated(signed);
          if(event.integrity.hash!==p.event_hash||event.integrity.streamId!==p.stream_id||event.integrity.sequence!==p.sequence_number)throw new Error();
          const owner={scopeKind:signed.tenant_id===null?'single_tenant':'tenant',tenantId:signed.tenant_id};
          if(signed.legal_hold||await held(tx,owner,null)||await held(tx,owner,id)){eligible=false;break;}
        }
        // A stream head pins every receipt in its source transaction, even
        // when it is a secondary event. The checks above bind each source ID
        // to its signed event ID. Check all streams once per eligible group.
        if(eligible) {
          const group=siblings.map(s=>s.delivery_id);
          if(await exists(tx,'stream',{last_event_id:group}))continue;
          ids.push(...group);
          compactedTransactions++;
        }
        if(ids.length===scope.limit){mayHaveMore=true;break;}
      }
      if(rows.length<16||ids.length===scope.limit)break;
      after=[rows.at(-1).delivery_id];
    }
    if(ids.length) {
      if(await tx.remove('progress',{delivery_id:ids,status:'succeeded'})!==ids.length||
        await tx.remove('outbox',{delivery_id:ids})!==ids.length)throw new Error();
    }
    return {compactedCount:ids.length,compactedTransactions,mayHaveMore};
  }

  async function run(raw,credentials,compaction) {
    const scope=await scopeFor(compaction?'compact_outbox':'purge',raw,credentials);
    const base={...scope,target,...(guard?{protectOutbox:guard}:{})};
    if(compaction)delete base.tenantId;
    const start={...base,status:'started'};
    const terminal=report=>{
      if(report.status==='failed')throw failure('AUDIT_LIFECYCLE_FAILED',report);
      return deepFreeze(report);
    };
    try {
      const existing=await serialize(async tx=>{
        const [first,last]=await history(tx,scope);
        if(!first)await append(tx,scope,'run_started',start);
        else if(!match(first.evidence,start))throw new Error();
        return last?.evidence;
      });
      if(existing)return terminal(existing);
    } catch(error) {
      if(error?.code==='AUDIT_LIFECYCLE_FAILED')throw error;
      throw failure('AUDIT_LIFECYCLE_UNKNOWN');
    }
    let result;
    try {
      result=await serialize(async tx=>{
        const [,last]=await history(tx,scope);
        if(last)return last.evidence;
        if(new Date(scope.cutoff)>await tx.now())throw new Error();
        const summary=await (compaction?compact:purge)(tx,scope);
        return append(tx,scope,'run_succeeded',{...base,status:'succeeded',...summary});
      });
    } catch {
      // Reacquire the same mutex before deciding the previous transaction
      // rolled back. Never persist a failure over an uncertain success.
      try {
        result=await serialize(async tx=>{
          const [first,last]=await history(tx,scope);
          if(!first||!match(first.evidence,start))throw new Error();
          if(last)return last.evidence;
          const counts=compaction?{compactedCount:0,compactedTransactions:0}:{deletedCount:0,boundaries:[]};
          return append(tx,scope,'run_failed',{...base,status:'failed',errorCategory:'database_or_verification',errorCode:'unknown',...counts});
        });
      } catch {throw failure('AUDIT_LIFECYCLE_UNKNOWN',{runId:scope.runId,status:'unknown'});}
    }
    return terminal(result);
  }
  async function read(raw,credentials,action) {
    const scope=await scopeFor(action,raw,credentials);
    try{return deepFreeze(await serialize(tx=>history(tx,scope)));}
    catch{throw failure('AUDIT_LIFECYCLE_UNKNOWN');}
  }
  return Object.freeze({
    ...initialization(engine,store,'lifecycle'),
    placeHold:(raw,c)=>hold(raw,c,'hold'),releaseHold:(raw,c)=>hold(raw,c,'release'),
    purge:(raw,c)=>run(raw,c,false),compactOutbox:(raw,c)=>run(raw,c,true),
    getRun:(raw,c)=>read(raw,c,'read_run'),getCompactionRun:(raw,c)=>read(raw,c,'read_compaction_run')
  });
}
module.exports={createLifecycle};
