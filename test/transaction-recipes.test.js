'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const express=require('express');
const {once}=require('node:events');
const {installHttpFailures}=require('../examples/express-injected.cjs');
const {assertNoCanary}=require('../examples/postgres-assertions.cjs');

test('Express recipe handles parser failures and unmatched paths after routes, exactly once',async()=>{
  const app=express(),events=[];
  app.use(express.json({limit:50}));
  app.post('/record',(_,res)=>res.sendStatus(204));
  installHttpFailures(app,async event=>{events.push(event);});
  const server=app.listen(0,'127.0.0.1');
  try {
    await once(server,'listening');
    const host='http://127.0.0.1:'+server.address().port;
    const post=body=>fetch(host+'/record',{method:'POST',headers:{'Content-Type':'application/json'},body});
    assert.equal((await post('{}')).status,204);
    assert.equal((await post('{"synthetic-canary":')).status,400);
    assert.equal((await post(JSON.stringify({value:'synthetic-canary'.repeat(10)}))).status,413);
    assert.equal((await fetch(host+'/unknown')).status,404);
    assert.deepEqual(events,[{status:400,outcome:'failure'},{status:413,outcome:'failure'},{status:404,outcome:'denied'}]);
    assertNoCanary(events,'synthetic-canary');
  } finally {server.close();}
});
