'use strict';

const {optionsFor}=require('../options');
const {deepFreeze}=require('../validation');
const {ref,restore,validatedPolicy}=require('../policy/postgres');
const {createStore,locked,initialization,connectionKeys}=require('./store');

function createHistory(engine,input) {
  const options=optionsFor(input,[...connectionKeys,'tableName','authorize'],'Policy history');
  const {authorize,tableName}=options;
  if(typeof authorize!=='function')throw new TypeError('Policy history requires authorization');
  const store=createStore(engine,{...options,policyTableName:tableName});
  async function identity(action,credentials) {
    try{return ref(await authorize(action,credentials));}
    catch{throw new Error('Policy history authorization denied');}
  }
  async function use(work,write=false) {
    try{return await (write?locked(store,'policy',work):store.transaction(work,{readOnly:true}));}
    catch{throw new Error('Policy history operation failed. Reconcile using the revision ID');}
  }
  const list=tx=>tx.find('policy',{}, {order:['revision'],limit:257});
  return Object.freeze({
    ...initialization(engine,store,'policy'),
    async activate(input,credentials) {
      const actor=await identity('activate',credentials);
      const request=optionsFor(input,['revisionId','expectedRevision','reasonCode','policy'],'Policy activation');
      const {revisionId,expectedRevision,reasonCode}=request;
      const {validated,normalized}=validatedPolicy(request);
      const {contentHash}=validated;
      return use(async tx=>{
        const rows=await list(tx);
        const registry=restore(rows);
        const prior=rows.find(row=>row.revision_id===revisionId);
        if(prior) {
          if(prior.revision!==expectedRevision+1||prior.content_hash!==contentHash||
            prior.actor_ref!==actor||prior.reason_code!==reasonCode)throw new Error();
        } else {
          if(expectedRevision!==rows.length)throw new Error();
          registry.register(JSON.parse(normalized));
          registry.activate(validated.id,validated.version);
          await tx.insert('policy',{revision:expectedRevision+1,revision_id:revisionId,actor_ref:actor,
            reason_code:reasonCode,content_hash:contentHash,policy_json:normalized,recorded_at:await tx.now()});
        }
        return deepFreeze({revision:expectedRevision+1,revisionId,contentHash});
      },true);
    },
    async latestRevision(credentials) {
      await identity('read',credentials);
      return use(async tx=>{
        const [row]=await tx.find('policy',{}, {order:['-revision'],limit:1});
        if(!row)return 0;
        if(!Number.isSafeInteger(row.revision)||row.revision<1||row.revision>256)throw new Error();
        return row.revision;
      });
    },
    async load(credentials) {
      await identity('read',credentials);
      return use(async tx=>{
        const rows=await list(tx);
        const registry=restore(rows);
        const revisions=deepFreeze(rows.map(row=>({revision:row.revision,revisionId:row.revision_id,
          actorRef:row.actor_ref,reasonCode:row.reason_code,contentHash:row.content_hash})));
        return Object.freeze({registry,revisions});
      });
    }
  });
}
module.exports={createHistory};
