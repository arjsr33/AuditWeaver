'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {createFetchAuditHandler} = require('auditweaver/http');
const {createAuditTestHarness,assertNoSensitiveLeak} = require('auditweaver/testing');

const identity = tenantId => ({tenantId, actor:{type:'user',id:'actor'}, correlationId:'approved-id'});
function make(handler, overrides = {}) {
  const events = [], errors = [];
  const adapter = createFetchAuditHandler({handler, route:'/docs/:id', resolveIdentity:() => identity('one'),
    async record(context, event) { events.push({context,event}); },
    onError:(code,count) => errors.push([code,count]), ...overrides});
  return {...adapter,events,errors};
}
const request = signal => new Request('http://localhost/docs/private-marker?secret=private-marker',
  {method:'POST',body:'private-marker',headers:{authorization:'private-marker'},signal});

test('Fetch returns the exact stream and snapshots trusted context without reading request data', async () => {
  const h = createAuditTestHarness();
  const a = identity('one'), b = identity('two');
  const response = new Response('private-marker',{status:403});
  const adapter = make((req, ctx) => {
    assert.equal(req.bodyUsed,false);
    ctx.tenantId = 'changed';
    return response;
  }, {resolveIdentity:(_req,ctx) => ctx, async record(context,event) { await h.logger.log({...event,...context}); }});
  try {
    for (const result of await Promise.all([a,b].map(ctx => adapter.handle(request(),ctx)))) assert.equal(result,response);
    assert.equal(response.bodyUsed,false);
    await adapter.flush();
    const events = h.events();
    assert.deepEqual(events.map(e => e.tenantId).sort(),['one','two']);
    assert(events.every(e => e.outcome.result === 'denied' && e.request.route === '/docs/:id'));
    assertNoSensitiveLeak(events,'private-marker');
  } finally { await h.close(); }
});

test('Fetch preserves sync throws, rejections, redirects and abort ordering',async () => {
  const error = new Error('private-marker');
  for (const handler of [() => {throw error;}, () => Promise.reject(error)]) {
    const adapter = make(handler);
    await assert.rejects(adapter.handle(request()), e => e === error);
    await adapter.flush();
    assert.equal(adapter.events[0].event.eventType,'http.handler.threw');
    assert.doesNotMatch(JSON.stringify(adapter.events),/private-marker/);
  }
  for (const when of ['before','during','after']) {
    const controller = new AbortController();
    const adapter = make(() => {
      if (when === 'during') controller.abort();
      return Response.redirect('http://localhost/done',307);
    });
    if (when === 'before') controller.abort();
    assert.equal((await adapter.handle(request(controller.signal))).status,307);
    controller.abort();
    await adapter.flush();
    assert.deepEqual(adapter.events.map(e => e.event.eventType), [when === 'after' ? 'http.handler.returned' : 'http.handler.aborted']);
  }
});

test('Fetch observation fails closed on identity, preserves handler output and bounds work',async () => {
  const fail = () => {throw new Error('private-marker');};
  for (const [options,code] of [[{resolveIdentity:fail},'AUDIT_HOOK_IDENTITY_MISSING'],[{record:fail},'AUDIT_HOOK_WRITE_FAILED']]) {
    const adapter = make(() => new Response(null,{status:204}),options);
    assert.equal((await adapter.handle(request())).status,204);
    await adapter.flush();
    assert.deepEqual(adapter.events,[]);
    assert.deepEqual(adapter.errors,[[code,undefined]]);
  }
  const gate = Promise.withResolvers();
  const busy = make(() => new Response(null), {record:() => gate.promise});
  for (let i=0;i<257;i++) await busy.handle(request());
  gate.resolve();
  await busy.flush();
  assert.deepEqual(busy.errors,[['AUDIT_HOOK_CAPACITY',1]]);
  assert.throws(() => make(fail,{route:'/docs?raw=private-marker'}));
});

test('slow missing-identity reports coalesce without taking authenticated record slots', async () => {
  const gate = Promise.withResolvers();
  const notices = [];
  const adapter = make(() => new Response(null), {
    resolveIdentity:(_request, tenant) => tenant && identity(tenant),
    async onError(code, count) {
      notices.push([code, count]);
      await gate.promise;
    }
  });
  const missing = 'AUDIT_HOOK_IDENTITY_MISSING';
  try {
    for (let i = 0; i < 257; i++) await adapter.handle(request());
    await adapter.handle(request(), 'authenticated');
    let flushed = false;
    const draining = adapter.flush().then(() => { flushed = true; });
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(adapter.events.map(e => e.context.tenantId), ['authenticated']);
    assert.deepEqual(notices, [[missing, undefined]]);
    assert.equal(flushed, false);
    gate.resolve();
    await draining;
    assert.deepEqual(notices, [[missing, undefined], [missing, 256]]);
  } finally {
    gate.resolve();
    await adapter.flush();
  }
});

test('missing-identity observer failures warn once without reporting a write failure', async t => {
  const warnings = [];
  t.mock.method(process, 'emitWarning', (message, options) => warnings.push({message, code:options.code}));
  for (const fail of [() => { throw new Error('private-marker'); }, async () => { throw new Error('private-marker'); }]) {
    const codes = [];
    const adapter = make(() => new Response(null, {status:401}), {
      resolveIdentity:() => undefined,
      onError(code) { codes.push(code); return fail(); }
    });
    assert.equal((await adapter.handle(request())).status, 401);
    await adapter.flush();
    assert.deepEqual(codes, ['AUDIT_HOOK_IDENTITY_MISSING']);
    assert.deepEqual(adapter.events, []);
    assert.deepEqual(warnings.splice(0), [{message:'Audit error observer failed', code:'AUDIT_HOOK_ERROR'}]);
  }
});

test('missing Fetch method or incomplete signal does not prevent the handler from running', async () => {
  const unexpected = () => assert.fail('incomplete signal must not be subscribed or unsubscribed');
  const requests = [{method:'GET'}, {signal:{addEventListener:unexpected}},
    {signal:{removeEventListener:unexpected}}, {}, undefined];
  const response = new Response(null);
  const received = [];
  const adapter = make(req => { received.push(req); return response; });
  for (const req of requests) assert.equal(await adapter.handle(req), response);
  await adapter.flush();
  assert.deepEqual(received, requests);
  assert.deepEqual(adapter.events.map(e => e.event.request.method), ['GET','OTHER','OTHER','OTHER','OTHER']);
  assert.deepEqual(adapter.errors, []);
});
