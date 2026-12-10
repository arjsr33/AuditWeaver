'use strict';
const {snapshotJson,deepFreeze} = require('../validation');

// A technical obligation is a host-supplied fixture with an expected decision.
// It applies only to the described facts. Legal applicability is selected elsewhere.
function checkPolicyObligations(registry, raw) {
  if (typeof registry?.evaluate!=='function') throw new TypeError('Obligations require an active registry');
  const fixtures = snapshotJson(raw,{maxBytes:65536,rejectUnsafeKeys:true});
  if (!Array.isArray(fixtures) || !fixtures.length || fixtures.length>64) throw new TypeError('Invalid policy obligation count');
  const ids=new Set();
  const result=[];
  for(const fixture of fixtures){
    if(!fixture || typeof fixture!=='object' || Object.keys(fixture).some(key=>!['id','facts','fields'].includes(key)) ||
      typeof fixture.id!=='string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,99}$/u.test(fixture.id) || ids.has(fixture.id)) throw new TypeError('Invalid policy obligation');
    ids.add(fixture.id);
    if(!fixture.facts || typeof fixture.facts!=='object' || Array.isArray(fixture.facts) ||
       typeof fixture.facts.eventType!=='string' || !Array.isArray(fixture.fields) || fixture.fields.length>32) throw new TypeError('Invalid obligation facts or fields');
    const fields = fixture.fields.map(field=>{
      if (!field || typeof field!=='object' || Object.keys(field).sort().join(',')!=='action,path' ||
        typeof field.path!=='string' || field.path.length>200 || !['allow','omit','mask','hash'].includes(field.action)) throw new TypeError('Invalid obligation projection');
      return field;
    });
    const decision=registry.evaluate(fixture.facts);
    const fulfilled=decision.capture==='required' && fields.every(field=>decision.fields.some(rule=>rule.path===field.path && rule.action===field.action));
    result.push({id:fixture.id,fulfilled,policy:decision.policy});
  }
  return deepFreeze({satisfied:result.every(item=>item.fulfilled),obligations:result});
}
module.exports={checkPolicyObligations};
