'use strict';

const test=require('node:test');
const assert=require('node:assert/strict');
const {MongoDbAuditTransport}=require('../src/transports/mongodb');
const {createMongoStore}=require('../src/portable/mongo-store');

function collection(options={}) {
  return {
    insertOne(){assert.fail('Unexpected write');},
    deleteMany(){assert.fail('Unexpected purge');},
    find(){assert.fail('Unexpected read');},
    ...options
  };
}
const identity=[{name:'_id_',key:{_id:1}},{key:{stream_id:1,sequence_number:1},unique:true}];

test('MongoDB direct readiness preserves index-based ready and tests action scope independently',async()=>{
  let indexes=identity;
  const transport=new MongoDbAuditTransport({collection:collection({
    collectionName:'audit_events',
    listIndexes:()=>({toArray:async()=>indexes}),
    db:{databaseName:'application',command:async()=>({authInfo:{
      authenticatedUsers:[{user:'writer'}],
      authenticatedUserPrivileges:[
        {resource:{db:'other',collection:'audit_events'},actions:['find']},
        {resource:{db:'application',collection:'other'},actions:['find']},
        {resource:{db:'application',collection:'audit_events'},actions:['insert','listIndexes']}
      ]}})}
  })});
  const result=await transport.health();
  assert.equal(result.ready,true);
  assert.equal(result.readReady,false);
  assert.equal(result.writeReady,true);
  assert.equal(JSON.stringify(result).includes('writer'),false);
  indexes=[...identity,{key:{retention_until:1},expireAfterSeconds:0}];
  assert.equal((await transport.health()).ready,true);
  assert.equal((await transport.health()).writeReady,false);
  indexes=[identity[0],{...identity[1],partialFilterExpression:{active:true}}];
  assert.equal((await transport.health()).ready,false);
  const unavailable=await new MongoDbAuditTransport({collection:collection()}).health();
  assert.ok(['reachable','ready','readReady','writeReady'].every(key=>unavailable[key]===false));
});

test('MongoDB bounded purges carry the tighter deadline, identity and hold predicates',async()=>{
  let deletes=0;
  const date=new Date('2026-12-01T00:00:00Z');
  const handle=collection({
    find(filter,options){
      assert.equal(options.maxTimeMS,250);
      assert.equal(filter.legal_hold,false);
      assert.deepEqual(filter.retention_until,{$lte:date});
      return {sort(){return this;},limit(n){assert.equal(n,1);return this;},toArray:async()=>[{_id:'first'}]};
    },
    async deleteMany(filter,options){
      deletes++;
      assert.equal(options.maxTimeMS,250);
      assert.deepEqual(options.writeConcern,{w:'majority'});
      assert.deepEqual(filter,{legal_hold:false,retention_until:{$lte:date},_id:{$in:['first']}});
      return {acknowledged:true,deletedCount:0};
    }
  });
  for(const bound of [0,-1,1.5,'1000',null]) assert.throws(()=>new MongoDbAuditTransport({collection:handle,lockTimeoutMs:bound}));
  const transport=new MongoDbAuditTransport({collection:handle,statementTimeoutMs:1000,lockTimeoutMs:250});
  for (const invalid of [{limit:0},{limit:1,batchSize:1},{batchSize:1001},{limt:1}]) {
    await assert.rejects(transport.purgeExpired(date,invalid));
  }
  assert.deepEqual(await transport.purgeExpired(date,{limit:1}),{deletedCount:0});
  assert.equal(deletes,1);
});

test('MongoDB transactional operations fail closed on standalone, secondary and unsupported server wire versions',async()=>{
  const hello={maxWireVersion:21,localTime:new Date(),logicalSessionTimeoutMinutes:30,isWritablePrimary:true};
  for(const server of [hello,{...hello,setName:'aw',isWritablePrimary:false},{...hello,setName:'aw',maxWireVersion:20}]) {
    const db={command:async()=>server,collection:()=>collection()};
    const client={db:()=>db,startSession:()=>assert.fail('No transactional fallback')};
    const store=createMongoStore('mongodb',{client,databaseName:'test'});
    await assert.rejects(store.initialize('outbox'),{code:'AUDIT_STORE_REPLICA_SET_REQUIRED'});
    await assert.rejects(store.transaction(()=>assert.fail()),{code:'AUDIT_STORE_REPLICA_SET_REQUIRED'});
  }
});

test('MongoDB host integrations require an active snapshot with majority acknowledgement on the same client',async()=>{
  const db={command:async()=>({setName:'aw',maxWireVersion:21,localTime:new Date(),logicalSessionTimeoutMinutes:30,isWritablePrimary:true})};
  const client={db:()=>db,startSession:()=>assert.fail()};
  const store=createMongoStore('mongodb',{client,databaseName:'test'});
  const session={client,inTransaction:()=>true,transaction:{options:{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}}}};
  for (const external of [{...session,client:{}},{...session,inTransaction:()=>false},
    {...session,transaction:{options:{readConcern:{level:'local'},writeConcern:{w:'majority'}}}},
    {...session,transaction:{options:{readConcern:{level:'snapshot'},writeConcern:{w:1}}}}]) {
    await assert.rejects(store.transaction(()=>assert.fail(),{external}),{code:'AUDIT_STORE_ACTIVE_SNAPSHOT_REQUIRED'});
  }
});

test('MongoDB never retries a business callback or declares a commit after losing acknowledgement',async()=>{
  let calls=0,closed=0;
  const db={command:async()=>({setName:'aw',maxWireVersion:21,localTime:new Date(),logicalSessionTimeoutMinutes:30,isWritablePrimary:true})};
  const client={db:()=>db,startSession:()=>({
    startTransaction(settings) {
      assert.equal(settings.readConcern.level,'snapshot');
      assert.equal(settings.writeConcern.w,'majority');
    },
    inTransaction:()=>true,
    async commitTransaction(){throw new Error('synthetic-driver-input');},
    async endSession(){closed++;},
    async abortTransaction(){assert.fail('Unknown commit must be reconciled');}
  })};
  const store=createMongoStore('mongodb',{client,databaseName:'test'});
  await assert.rejects(store.transaction(()=>{calls++;}),{status:'unknown',code:'AUDIT_STORE_COMMIT_UNKNOWN',message:'AUDIT_STORE_COMMIT_UNKNOWN'});
  assert.equal(calls,1);
  assert.equal(closed,1);
});
