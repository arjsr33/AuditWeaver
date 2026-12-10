'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createAuditContext,createAuditLogger,createPolicyRegistry,MemoryAuditTransport,verifyChain,verifyEvent}=require('../src');

// Fixed PRNG seed makes the generated shapes and operation interleaving reproducible.
function generator(seed){
  let state=seed;
  return bound=>{state=(Math.imul(state,1664525)+1013904223)>>>0;return state%bound;};
}
test('seed 0xA17D: concurrent private inputs across tenant streams stay minimized and signatures detect per-event mutations',async()=>{
  const pick=generator(0xA17D),key=randomBytes(32);
  const registry=createPolicyRegistry();
  registry.register({id:'fuzz',version:'v1',rules:[{id:'keep_public',priority:1,match:{},capture:'required',
    fields:[{path:'metadata.publicValue',action:'allow'},{path:'data.businessReference',action:'hash'}]}]});
  registry.activate('fuzz','v1');
  const store=new MemoryAuditTransport(),ctx=createAuditContext(),tenants=Array.from({length:8},(_,i)=>'tenant-'+i);
  const loggers=tenants.map(()=>createAuditLogger({integrityKey:key,transport:store,policyRegistry:registry,
    pseudonymScope:'tenant',privacyKeyId:'test-privacy',maxPending:128}));
  const bound=loggers.map(logger=>ctx.bind(logger));
  const secrets=['accessToken','private_key','client-secret','newPassword','set_cookie','SigningKey'];
  const work=Array.from({length:256},(_,i)=>{
    // Use high PRNG bits for the tenant selection to exercise every stream.
    const t=(pick(65536)>>>8)%tenants.length;
    const hidden='SYNTHETIC_DENY_'+i;
    let shape=pick(2)?{value:hidden}:[hidden];
    for(let n=0,depth=pick(5);n<depth;n++) shape=pick(2)?[shape]:{nested:shape};
    const name=secrets[pick(secrets.length)];
    return {t,input:{eventType:'qualified.updated',metadata:{publicValue:i,[name]:shape},
      data:{businessReference:'common-reference',[name]:shape},operation:{kind:'update',phase:'statement',result:'success',
        occurredAt:'2026-12-09T00:00:00.000Z',changes:{fields:['tier']}}}};
  });
  await Promise.all(work.map(({t,input},i)=>ctx.run({tenantId:tenants[t],actor:{type:'user',id:'u-'+i},correlationId:'c-'+i},async()=>{
    await new Promise(done=>setImmediate(done));
    const stored=await bound[t].log(input);
    assert.equal(stored.tenantId,tenants[t]);assert.equal(stored.correlationId,'c-'+i);
  })));
  const hashes=new Set();
  for (const [t,logger] of loggers.entries()) {
    const rows=await logger.query({streamId:logger.streamId,limit:1000});
    assert(rows.length);
    assert(verifyChain(rows,key,{expectedCheckpoint:logger.getCheckpoint()}).valid);
    assert(rows.every(row=>row.tenantId===tenants[t]));
    hashes.add(rows[0].data.businessReference);
    for(const row of rows) {
      assert(!JSON.stringify(row).includes('SYNTHETIC_DENY_'));assert(!JSON.stringify(row).includes('common-reference'));
      const edited=structuredClone(row);edited.metadata.publicValue++;
      assert.equal(verifyEvent(edited,key),false);
    }
    await logger.close();
  }
  assert.equal(hashes.size,tenants.length);
  assert.equal(store.records.length,work.length);
});
