'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { registerFastifyAudit, createNestAuditInterceptor } = require('../src');
test('Fastify HTTP endpoint records the route template and status only', async () => {
  const server = require('fastify')(), events = [];
  const hooks = registerFastifyAudit(server, {record: async (_,e) => events.push(e), onError:assert.fail});
  server.get('/accounts/:id', async (_,reply) => reply.code(403).send({detail:'opaque-private'}));
  try {
    const url = await server.listen({port:0,host:'127.0.0.1'});
    assert.equal((await fetch(url+'/accounts/opaque-private')).status,403);
    await hooks.flush();
    assert.equal(events[0].outcome.result,'denied');
    assert.equal(events[0].request.route,'/accounts/:id');
    assert(!JSON.stringify(events).includes('opaque-private'));
  } finally { await server.close(); }
});
test('Nest HTTP interceptor captures handler completion and error without recording response values', async () => {
  require('reflect-metadata');
  const {NestFactory} = await import('@nestjs/core');
  const {Module, Controller, Get, UseGuards} = await import('@nestjs/common');
  class Endpoint {
    ok() { return 'synthetic-private'; }
    failed() { throw new Error('synthetic-private'); }
    guarded() { return 'unreachable'; }
  }
  Controller()(Endpoint);
  for (const route of ['ok','failed','guarded']) Get(route)(Endpoint.prototype,route,Object.getOwnPropertyDescriptor(Endpoint.prototype,route));
  UseGuards({canActivate:() => false})(Endpoint.prototype,'guarded',Object.getOwnPropertyDescriptor(Endpoint.prototype,'guarded'));
  class App {}
  Module({controllers:[Endpoint]})(App);
  const app = await NestFactory.create(App, {logger:false,abortOnError:false});
  const events = [];
  const hook = createNestAuditInterceptor({record:async (_,e) => events.push(e),onError:assert.fail});
  app.useGlobalInterceptors(hook);
  try {
    await app.listen(0, '127.0.0.1');
    const url = await app.getUrl();
    assert.equal((await fetch(url+'/ok')).status,200);
    assert.equal((await fetch(url+'/failed')).status,500);
    assert.equal((await fetch(url+'/guarded')).status,403);
    await hook.flush();
    assert.deepEqual(events.map(e=>e.outcome.result),['success','error']);
    assert(!JSON.stringify(events).includes('synthetic-private'));
  } finally { await app.close(); }
});

test('Nest assigns each RxJS subscription its own result, including early cancellation', async () => {
  const {Observable} = require('rxjs');
  const results = [];
  const hook = createNestAuditInterceptor({record:async (_,event) => results.push(event.outcome.result),onError:assert.fail});
  const context = {getType:() => 'http',switchToHttp:() => ({getRequest:() => ({method:'GET'})})};
  let subscriptions = 0;
  const source = new Observable(subscriber => { if (++subscriptions === 1) subscriber.complete(); });
  const handler = hook.intercept(context, {handle:() => source});
  handler.subscribe();
  handler.subscribe().unsubscribe();
  await hook.flush();
  assert.deepEqual(results,['success','unknown']);
});

test('Express completion derives tenant and actor from the authenticated callback and enforces the matched policy', async () => {
  const express=require('express'),api=require('../src'),{randomBytes}=require('node:crypto');
  const policyRegistry=api.createPolicyRegistry();
  policyRegistry.register({id:'http',version:'1',rules:[{id:'required',priority:1,match:{tenantId:['tenant-ok']},capture:'required'}]});
  policyRegistry.activate('http','1');
  const logger=api.createAuditLogger({policyRegistry,transport:new api.MemoryAuditTransport(),integrityKey:randomBytes(32)});
  const context=api.createAuditContext(),failures=[];
  const hook=api.createExpressAuditMiddleware(logger,{trustedContext:{context,
    identity:req=>{if(req.headers['x-test-mode']==='deny') throw new Error('private authentication failure');return {tenantId:'tenant-ok',actor:{type:'user',id:'host-verified'},correlationId:'opaque'};}},
  onFailure:info=>failures.push(info)});
  const app=express();
  app.use(hook);
  app.get('/resource',(req,res)=>{
    res.locals.audit={actor:{type:'user',id:'forged'},tenantId:'other',metadata:{payload:'synthetic-private'}};
    res.sendStatus(204);
  });
  const server=app.listen(0,'127.0.0.1');
  try {
    await new Promise(resolve=>server.once('listening',resolve));
    const url='http://127.0.0.1:'+server.address().port+'/resource';
    await fetch(url);await fetch(url,{headers:{'x-test-mode':'deny'}});await hook.flush();
    const events=await logger.query();
    assert.equal(events.length,1);
    assert.equal(events[0].actor.id,'host-verified'); assert.equal(events[0].tenantId,'tenant-ok');
    assert.equal(events[0].policyDecision.capture,'required');
    assert.equal(events[0].metadata,null);
    assert.equal(failures.length,1);
    assert(!JSON.stringify(failures).includes('private'));
  } finally {await new Promise(resolve=>server.close(resolve));await logger.close();}
});

test('Fastify rejects a recorder without a persistence promise and drains async failure observers', async () => {
  const server = require('fastify')();
  const started = Promise.withResolvers();
  const monitor = Promise.withResolvers();
  const failures = [];
  const hook = registerFastifyAudit(server, {
    record() {},
    onError: async code => { failures.push(code); started.resolve(); await monitor.promise; }
  });
  server.get('/ready', async () => 'ready');
  try {
    const url = await server.listen({port:0,host:'127.0.0.1'});
    const running = fetch(url+'/ready').then(async res => { await res.text(); return res.status; });
    await started.promise;
    let done = false;
    const flushing = hook.flush().then(() => { done = true; });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(done,false);
    monitor.resolve();
    await flushing;
    assert.equal(await running,200);
    assert.deepEqual(failures,['AUDIT_HOOK_WRITE_FAILED']);
  } finally { monitor.resolve(); await server.close(); }
});

test('Fastify reports saturated requests and resumes persisted writes after recovery', {timeout:30000}, async () => {
  const server = require('fastify')();
  const full = Promise.withResolvers();
  const releaseWrites = Promise.withResolvers();
  const monitorStarted = Promise.withResolvers();
  const releaseMonitor = Promise.withResolvers();
  const overflowHandled = Promise.withResolvers();
  const refusals = [];
  const written = new Set();
  let started = 0, overflowCount = 0;
  const hook = registerFastifyAudit(server, {
    record: async request => {
      if (++started === 256) full.resolve();
      await releaseWrites.promise;
      written.add(request.params.id);
    },
    onError: async (code, count) => {
      refusals.push({code, count});
      monitorStarted.resolve();
      await releaseMonitor.promise;
    }
  });
  server.addHook('onResponse', async request => {
    if (request.params.id.startsWith('overflow') && ++overflowCount === 3) overflowHandled.resolve();
  });
  server.get('/resource/:id', async () => 'ok');
  try {
    const url = await server.listen({port:0,host:'127.0.0.1'});
    const request = async id => {
      const res = await fetch(url+'/resource/'+id);
      await res.text();
      return res.status;
    };
    const batch = Array.from({length:256}, (_,i) => request(String(i)));
    await full.promise;
    batch.push(request('overflow1'));
    await monitorStarted.promise;
    batch.push(request('overflow2'), request('overflow3'));
    await overflowHandled.promise;
    releaseWrites.resolve();
    assert((await Promise.all(batch)).every(status => status === 200));
    let flushed = false;
    const flushing = hook.flush().then(() => { flushed = true; });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(flushed,false);
    releaseMonitor.resolve();
    await flushing;
    assert.deepEqual(refusals,[{code:'AUDIT_HOOK_CAPACITY',count:1},{code:'AUDIT_HOOK_CAPACITY',count:2}]);
    assert.equal(written.size,256);
    assert.equal(await request('recovered'),200);
    await hook.flush();
    assert(written.has('recovered'));
  } finally {
    releaseWrites.resolve();
    releaseMonitor.resolve();
    await server.close();
  }
});
