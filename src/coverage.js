'use strict';

const { performance } = require('node:perf_hooks');
const { types } = require('node:util');
const { deepFreeze } = require('./validation');
const { optionsFor } = require('./options');
const { capacityError, snapshotCapacity, trackCapacity } = require('./capacity');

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

const capacityCode = 'AUDIT_COVERAGE_CAPACITY_EXCEEDED';
function createCoverageRegistry(options = {}) {
  if (arguments.length > 1) throw new TypeError('Expected one coverage options object');
  const maxima = { maxRegistrations:4096, maxOperations:128, maxRouteSources:1024, maxRoutesPerSource:4096 };
  const limits = optionsFor(options, Object.keys(maxima), 'Coverage registry');
  const {maxRegistrations=256, maxOperations=32, maxRouteSources=64, maxRoutesPerSource=128} = limits;
  for (const [name,value] of Object.entries(limits)) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 1 || value > maxima[name])) {
      throw new RangeError(name+' must be an integer from 1 to '+maxima[name]);
    }
  }
  const maxOperationBytes = limits.maxOperations === undefined ? 4096 : Math.max(4096, 1024 + 136 * maxOperations);
  const maxRouteBytes = limits.maxRoutesPerSource === undefined ? 16384 : Math.max(16384, 1024 + 240 * maxRoutesPerSource);
  // Independently cap the products of source and per-source budgets before allocating counters.
  const operationBound = Math.min(65536, maxRegistrations * maxOperations);
  const routeBound = Math.min(65536, maxRouteSources * maxRoutesPerSource);
  let operations = 0, templates = 0, largestOperationSet = 0, largestRouteSet = 0;
  const registrations = new Map();
  const routes = new Map();
  const since = new Date().toISOString();
  const started = performance.now();
  function register(config, emit) {
    const {value:safe} = snapshotCapacity(config,{maxBytes:maxOperationBytes,rejectUnsafeKeys:true},capacityCode);
    if (!safe || typeof emit !== 'function' || Object.keys(safe).some(key=>!['sourceId','resourceType','operations'].includes(key)) ||
      !Array.isArray(safe.operations) || safe.operations.length<1) throw new TypeError('Invalid coverage registration');
    const count=safe.operations.length;
    if (count>maxOperations) throw capacityError(capacityCode,'operationsPerRegistration',count,maxOperations,'Invalid coverage registration',TypeError);
    const sourceId=label(safe.sourceId), resourceType=label(safe.resourceType);
    const id=JSON.stringify([sourceId,resourceType]);
    if (registrations.has(id)) throw new Error('Coverage registration limit or duplicate');
    if (registrations.size>=maxRegistrations) throw capacityError(capacityCode,'registrations',registrations.size+1,maxRegistrations,'Coverage registration limit or duplicate',Error);
    if (operations+count>operationBound) throw capacityError(capacityCode,'operations',operations+count,operationBound,'Total coverage operation limit exceeded');
    const counters = new Map(safe.operations.map(op=>[label(op),{observations:0, acknowledged:0, rejected:0}]));
    if (counters.size!==count) throw new Error('Coverage registration limit or duplicate');
    registrations.set(id,{sourceId,resourceType,counters});
    operations+=count;
    largestOperationSet=Math.max(largestOperationSet,count);
    return async event => {
      const counter = Object.hasOwn(event ?? {},'operation') && event.operation?.sourceId===sourceId && event.resource?.type===resourceType
        ? counters.get(event.operation.kind) : undefined;
      return recordObservation(counter, emit, event);
    };
  }
  function registerRoutes(config, emit) {
    const {value:safe} = snapshotCapacity(config,{maxBytes:maxRouteBytes,rejectUnsafeKeys:true},capacityCode);
    if (!safe || typeof emit!=='function' || !Array.isArray(safe.routes) || !safe.routes.length ||
      Object.keys(safe).some(key=>!['sourceId','routes'].includes(key))) throw new TypeError('Invalid route registration');
    const count=safe.routes.length;
    if (count>maxRoutesPerSource) throw capacityError(capacityCode,'routesPerSource',count,maxRoutesPerSource,'Invalid route registration',TypeError);
    const sourceId=label(safe.sourceId);
    if (routes.has(sourceId)) throw new TypeError('Duplicate or excess route source');
    if (routes.size>=maxRouteSources) throw capacityError(capacityCode,'routeSources',routes.size+1,maxRouteSources,'Duplicate or excess route source',TypeError);
    if (templates+count>routeBound) throw capacityError(capacityCode,'routes',templates+count,routeBound,'Total coverage route limit exceeded');
    const methods=new Set(['GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD']);
    const registered=new Map();
    for (const route of safe.routes) {
      if (!route || Object.keys(route).sort().join(',')!=='method,template' || !methods.has(route.method) ||
        typeof route.template!=='string' || route.template.length>200 || !/^\/[a-zA-Z0-9_/:.*{}-]*$/u.test(route.template)) throw new TypeError('Invalid route template');
      const id=route.method+' '+route.template;
      if (registered.has(id)) throw new TypeError('Duplicate route template');
      registered.set(id,{method:route.method,template:route.template,observations:0,acknowledged:0,rejected:0});
    }
    routes.set(sourceId,registered);
    templates+=count;
    largestRouteSet=Math.max(largestRouteSet,count);
    return async (request,event)=>{
      const route=registered.get(event?.request?.method+' '+event?.request?.route);
      return recordObservation(route, emit, request, event);
    };
  }
  const registry=Object.freeze({register,registerRoutes,report() {
    const sources = [...registrations.values()].map(({sourceId,resourceType,counters})=>({sourceId,resourceType,
      operations:[...counters].map(([kind,counts])=>({kind,...counts}))}));
    const frameworks=[...routes].map(([sourceId,registered])=>({sourceId,routes:[...registered.values()].map(route=>({...route}))}));
    return deepFreeze({frameworks,scope:'registered emitters in this process',since,elapsedMs:Math.round(performance.now()-started),sources,gaps});
  }});
  return trackCapacity(registry,'coverage',()=>({
    registrations:[registrations.size,maxRegistrations], routeSources:[routes.size,maxRouteSources],
    operations:[operations,operationBound], routes:[templates,routeBound],
    operationsPerRegistration:[largestOperationSet,maxOperations], routesPerSource:[largestRouteSet,maxRoutesPerSource]
  }));
}
module.exports = {createCoverageRegistry};
