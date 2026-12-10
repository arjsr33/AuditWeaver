'use strict';
const {deepFreeze,snapshotJson} = require('../validation');

function code(value) {
  if (typeof value!=='string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/u.test(value)) throw new TypeError('Invalid retention rule label');
  return value;
}
function fields(object,keys) {
  if (!object || typeof object!=='object' || Array.isArray(object) || Object.keys(object).some(key=>!keys.includes(key))) throw new TypeError('Invalid retention rule field');
}
function compileRetention(raw, named) {
  if (raw===undefined) return null;
  const config=snapshotJson(raw,{maxBytes:32768,rejectUnsafeKeys:true});
  fields(config,['version','defaultKey','rules']);
  code(config.version);
  const target=key=>{
    code(key);
    if (!Object.hasOwn(named,key)) throw new TypeError('Unknown named retention policy');
    return key;
  };
  target(config.defaultKey);
  if (!Array.isArray(config.rules) || config.rules.length>128) throw new RangeError('Invalid retention rule count');
  for (const rule of config.rules) {
    fields(rule,['id','priority','eventType','dataCategory','key']);
    code(rule.id);target(rule.key);
    if (rule.eventType!==undefined) code(rule.eventType);
    if (rule.dataCategory!==undefined) code(rule.dataCategory);
    if ((!rule.eventType && !rule.dataCategory) || !Number.isSafeInteger(rule.priority) || Math.abs(rule.priority)>10000) throw new TypeError('Invalid retention rule conditions or priority');
  }
  if (new Set(config.rules.map(rule=>rule.id)).size!==config.rules.length) throw new TypeError('Duplicate retention rule');
  for (const [i,a] of config.rules.entries()) for (const b of config.rules.slice(i+1)) {
    // Multiple data categories can be present on a single operation.
    if (a.priority===b.priority && a.key!==b.key && (!a.eventType || !b.eventType || a.eventType===b.eventType)) throw new TypeError('Conflicting retention rules');
  }
  config.rules.sort((a,b)=>b.priority-a.priority || (a.id<b.id?-1:1));
  return deepFreeze(config);
}
function selectRetention(config,event) {
  if (!config) return event.retention ?? {};
  const supplied=event.retention ?? {};
  fields(supplied,['legalHold']);
  const selected=config.rules.find(rule=>(!rule.eventType || rule.eventType===event.eventType) &&
    (!rule.dataCategory || event.operation?.dataCategories?.includes(rule.dataCategory)));
  return {key:selected?.key ?? config.defaultKey,policyVersion:config.version,...supplied};
}
module.exports = {compileRetention,selectRetention};
