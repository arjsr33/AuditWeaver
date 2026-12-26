'use strict';

const { performance } = require('node:perf_hooks');
const { types } = require('node:util');
const { deepFreeze, snapshotJson } = require('./validation');

const gaps = Object.freeze(['alternate clients','external writers','unregistered routes','raw or nested operations outside the adapter contract']);
function label(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u.test(value)) throw new TypeError('Invalid coverage label');
  return value;
}
async function recordObservation(counter, emit, ...args) {
  if (counter) counter.observations++;
  try {
    const pending = emit(...args);
    if (!types.isPromise(pending)) throw new TypeError('Coverage emitters must return a persistence promise');
    const result = await pending;
    if (counter) counter.acknowledged++;
    return result;
  } catch (error) {
    if (counter) counter.rejected++;
    throw error;
  }
}

function createCoverageRegistry() {
  if (arguments.length) throw new TypeError("createCoverageRegistry takes no options");
  const registrations = new Map();
  const routes = new Map();
  const since = new Date().toISOString();
  const started = performance.now();
  function register(config, emit) {
    const safe = snapshotJson(config,{maxBytes:4096,rejectUnsafeKeys:true});
    if (!safe || typeof emit !== 'function' || Object.keys(safe).some(key=>!['sourceId','resourceType','operations'].includes(key)) ||
      !Array.isArray(safe.operations) || safe.operations.length<1 || safe.operations.length>32) throw new TypeError('Invalid coverage registration');
    const sourceId=label(safe.sourceId), resourceType=label(safe.resourceType);
    const id=JSON.stringify([sourceId,resourceType]);
    const counters = new Map(safe.operations.map(op=>[label(op),{observations:0, acknowledged:0, rejected:0}]));
    if (counters.size!==safe.operations.length || registrations.has(id) || registrations.size>=256) throw new Error('Coverage registration limit or duplicate');
    registrations.set(id,{sourceId,resourceType,counters});
    return async event => {
      const counter = Object.hasOwn(event ?? {},'operation') && event.operation?.sourceId===sourceId && event.resource?.type===resourceType
        ? counters.get(event.operation.kind) : undefined;
      return recordObservation(counter, emit, event);
    };
  }
  function registerRoutes(config, emit) {
    const safe = snapshotJson(config,{maxBytes:16384,rejectUnsafeKeys:true});
    if (!safe || typeof emit!=='function' || !Array.isArray(safe.routes) || !safe.routes.length ||
      safe.routes.length>128 || Object.keys(safe).some(key=>!['sourceId','routes'].includes(key))) throw new TypeError('Invalid route registration');
    const sourceId=label(safe.sourceId);
    const methods=new Set(['GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD']);
    const registered=new Map();
    for (const route of safe.routes) {
      if (!route || Object.keys(route).sort().join(',')!=='method,template' || !methods.has(route.method) ||
        typeof route.template!=='string' || route.template.length>200 || !/^\/[a-zA-Z0-9_/:.*{}-]*$/u.test(route.template)) throw new TypeError('Invalid route template');
      const id=route.method+' '+route.template;
      if (registered.has(id)) throw new TypeError('Duplicate route template');
      registered.set(id,{method:route.method,template:route.template,observations:0,acknowledged:0,rejected:0});
    }
    if (routes.has(sourceId) || routes.size>=64) throw new TypeError('Duplicate or excess route source');
    routes.set(sourceId,registered);
    return async (request,event)=>{
      const route=registered.get(event?.request?.method+' '+event?.request?.route);
      return recordObservation(route, emit, request, event);
    };
  }
  return Object.freeze({register,registerRoutes,report() {
    const sources = [...registrations.values()].map(({sourceId,resourceType,counters})=>({sourceId,resourceType,
      operations:[...counters].map(([kind,counts])=>({kind,...counts}))}));
    const frameworks=[...routes].map(([sourceId,registered])=>({sourceId,routes:[...registered.values()].map(route=>({...route}))}));
    return deepFreeze({frameworks,scope:'registered emitters in this process',since,elapsedMs:Math.round(performance.now()-started),sources,gaps});
  }});
}
module.exports = {createCoverageRegistry};
