'use strict';

const {createHash}=require('node:crypto');
const {verifyChain}=require('../integrity');
const {consistent}=require('../transports/snapshot');
const {optionsFor}=require('../options');
const {deepFreeze,snapshotJson}=require('../validation');
const {tables}=require('./shape');
const {createStore,connectionKeys,storeKeys}=require('./store');

async function verifySnapshot(engine,input,continuity=false) {
  const options=optionsFor(input,[...(continuity?storeKeys:[...connectionKeys,'tableName','onProgress']),
    'keys','batchSize','maxEvents','expectedDigest','maxEventBytes'],'Snapshot');
  const {keys,batchSize=64,maxEvents=1000000,maxEventBytes=262144,expectedDigest,onProgress}=options;
  if((onProgress!==undefined && typeof onProgress!=='function')||!keys||!['string','object','function'].includes(typeof keys)||
    ![batchSize,maxEvents,maxEventBytes].every(Number.isSafeInteger)||batchSize<1||batchSize>512||
    maxEvents<1||maxEventBytes<1||maxEventBytes*batchSize>16777216||
    (expectedDigest!==undefined&&(typeof expectedDigest!=='string'||!/^[a-f0-9]{64}$/u.test(expectedDigest)))) {
    throw new TypeError('Invalid snapshot keys, limits or digest');
  }
  const config=continuity?options:{...options,auditTableName:options.tableName};
  const store=createStore(engine,config);
  let checked=0,pages=0,streams=0,previous;
  const fail=reason=>Object.freeze({valid:false,checked,reason});
  const digest=createHash('sha256').update('auditweaver:'+engine+'-snapshot:v1\0');
  try {
    return await store.transaction(async tx=>{
      let after;
      for(;;) {
        const rows=await tx.find('audit',{}, {order:['stream_id','sequence_number'],limit:batchSize,after,maxEventBytes});
        for(const row of rows) {
          if(checked>=maxEvents||!row.event_json||Buffer.byteLength(row.event_json)>maxEventBytes)return fail('snapshot_limit');
          let event;
          try{event=JSON.parse(row.event_json);}catch{return fail('invalid_envelope');}
          const next=previous?.streamId!==row.stream_id;
          if(next&&previous&&row.stream_id<=previous.streamId)return fail('invalid_order');
          const check=verifyChain([event],keys,next?{}:{previousCheckpoint:previous});
          if(!check.valid)return fail(check.reason);
          if(!consistent(row,event))return fail('index_mismatch');
          previous=check.checkpoint;
          if(next)streams++;
          checked++;
          digest.update(JSON.stringify([event.eventId,previous.streamId,previous.sequence,previous.hash])+'\n');
          after=[row.stream_id,row.sequence_number];
        }
        if (onProgress && rows.length) {
          try { await onProgress(Object.freeze({checked, streams, pages: ++pages})); }
          catch { return fail('progress_failed'); }
        }
        if(rows.length<batchSize)break;
      }
      const sha256=digest.digest('hex');
      if(expectedDigest&&expectedDigest!==sha256)return fail('checkpoint_mismatch');
      const result={valid:true,checked,streams,sha256};
      if(!continuity)return Object.freeze(result);
      const manifests={};
      for(const [entity,{columns,key}] of Object.entries(tables(config))) {
        const hash=createHash('sha256').update(engine+':'+entity+':v1\0');
        const order=[key],names=Object.keys(columns);
        let count=0,cursor;
        // Fetch one bounded page of potentially large history documents at a time.
        const limit=Math.min(4,batchSize);
        for(;;) {
          const rows=await tx.find(entity,{}, {order,limit,after:cursor});
          for(const row of rows) {
            if(++count>maxEvents||names.some(name=>row[name]===undefined))return fail('snapshot_limit');
            hash.update(JSON.stringify(names.map(name=>row[name]))+'\n');
            cursor=[row[key]];
          }
          if(rows.length<limit)break;
        }
        manifests[entity]={count,sha256:hash.digest('hex')};
      }
      return deepFreeze({...result,engine,version:1,tables:manifests});
    },{snapshot:true,readOnly:true});
  } catch {return fail('snapshot_failed');}
}

function compare(engine,before,after) {
  const pair=[before,after].map(value=>snapshotJson(value,{maxBytes:16384,rejectUnsafeKeys:true}));
  const [left,right]=pair;
  if(pair.some(x=>x?.valid!==true||x.engine!==engine||x.version!==1||!x.tables||
    !Number.isSafeInteger(x.checked)||!Number.isSafeInteger(x.streams)||x.checked!==x.tables.audit?.count||
    typeof x.sha256!=='string'||!/^[a-f0-9]{64}$/u.test(x.sha256)))throw new TypeError('Expected complete continuity references');
  const changed=[];
  for(const entity of Object.keys(tables())) {
    const [a,b]=pair.map(x=>x.tables[entity]);
    if([a,b].some(v=>!Number.isSafeInteger(v?.count)||v.count<0||typeof v.sha256!=='string'||!/^[a-f0-9]{64}$/u.test(v.sha256))) {
      throw new TypeError('Invalid continuity reference');
    }
    if(a.count!==b.count||a.sha256!==b.sha256||(entity==='audit'&&(left.sha256!==right.sha256||left.streams!==right.streams)))changed.push(entity);
  }
  return deepFreeze({match:!changed.length,changed});
}
module.exports={verifySnapshot,compare};
