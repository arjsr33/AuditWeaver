'use strict';
const {deepFreeze} = require('../validation');
const {optionsFor} = require('../options');
const {capacityError, snapshotCapacity} = require('../capacity');

const compiled = new WeakMap();
const capacityCode = 'AUDIT_RETENTION_CAPACITY_EXCEEDED';

function code(value) {
  if (typeof value!=='string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/u.test(value)) throw new TypeError('Invalid retention rule label');
  return value;
}
function fields(object,keys) {
  if (!object || typeof object!=='object' || Array.isArray(object) || Object.keys(object).some(key=>!keys.includes(key))) throw new TypeError('Invalid retention rule field');
}
function compileRetention(raw, named, limits) {
  if (raw===undefined) {
    if (limits!==undefined) throw new TypeError('retentionLimits requires a retentionSchedule');
    return null;
  }
  const {maxRules=128,maxScheduleBytes=32768}=optionsFor(
    limits===undefined ? {} : limits,['maxRules','maxScheduleBytes'],'Retention limits');
  if (!Number.isSafeInteger(maxRules) || maxRules<1 || maxRules>10000) throw new RangeError('Retention maxRules must be 1–10000');
  if (!Number.isSafeInteger(maxScheduleBytes) || maxScheduleBytes<1 || maxScheduleBytes>4194304) {
    throw new RangeError('maxScheduleBytes must be 1–4194304');
  }
  const maxNodes=Math.max(20000,6*maxRules+4);
  const {value:config,bytes,nodes}=snapshotCapacity(raw,{maxBytes:maxScheduleBytes,maxNodes,rejectUnsafeKeys:true},capacityCode);
  fields(config,['version','defaultKey','rules']);
  code(config.version);
  const target=key=>{
    code(key);
    if (!Object.hasOwn(named,key)) throw new TypeError('Unknown named retention policy');
    return key;
  };
  target(config.defaultKey);
  if (!Array.isArray(config.rules)) throw new RangeError('Invalid retention rule count');
  if (config.rules.length>maxRules) throw capacityError(capacityCode,'retentionRules',config.rules.length,maxRules,'Invalid retention rule count');
  for (const rule of config.rules) {
    fields(rule,['id','priority','eventType','dataCategory','key']);
    code(rule.id);target(rule.key);
    if (rule.eventType!==undefined) code(rule.eventType);
    if (rule.dataCategory!==undefined) code(rule.dataCategory);
    if ((!rule.eventType && !rule.dataCategory) || !Number.isSafeInteger(rule.priority) || Math.abs(rule.priority)>10000) throw new TypeError('Invalid retention rule conditions or priority');
  }
  if (new Set(config.rules.map(rule=>rule.id)).size!==config.rules.length) throw new TypeError('Duplicate retention rule');
  config.rules.sort((a,b)=>b.priority-a.priority || (a.id<b.id?-1:1));
  const index=new Map();
  let priority;
  const keys=new Map();
  for (const {eventType,priority:rank,key,dataCategory} of config.rules) {
    if (rank!==priority) { keys.clear(); priority=rank; }
    // Categories can coexist. At equal priority a wildcard must agree with every
    // event type. Each priority group needs at most one scan of prior keys.
    if ((keys.has(eventType) && keys.get(eventType)!==key) ||
        (keys.has(undefined) && keys.get(undefined)!==key) ||
        (!eventType && !keys.has(undefined) && [...keys.values()].some(value=>value!==key))) {
      throw new TypeError('Conflicting retention rules');
    }
    keys.set(eventType,key);
    if (!index.has(eventType)) index.set(eventType,new Map());
    const categories=index.get(eventType);
    // The first sorted rule for an exact pair is always the highest priority.
    if (!categories.has(dataCategory)) categories.set(dataCategory,{key,priority:rank});
  }
  compiled.set(config,{index,usage:deepFreeze({
    retentionRules:[config.rules.length,maxRules],retentionBytes:[bytes,maxScheduleBytes],retentionNodes:[nodes,maxNodes]
  })});
  return deepFreeze(config);
}
function retentionUsage(config) { return compiled.get(config)?.usage ?? {}; }
function selectRetention(config,event) {
  if (!config) return event.retention ?? {};
  const supplied=event.retention ?? {};
  fields(supplied,['legalHold']);
  const {index}=compiled.get(config);
  let selected;
  for (const rules of [index.get(event.eventType),index.get(undefined)]) {
    if (!rules) continue;
    for (const category of [undefined,...(event.operation?.dataCategories ?? [])]) {
      const rule=rules.get(category);
      if (rule && (!selected || rule.priority>selected.priority)) selected=rule;
    }
  }
  return {key:selected?.key ?? config.defaultKey,policyVersion:config.version,...supplied};
}
module.exports = {compileRetention,selectRetention,retentionUsage};
