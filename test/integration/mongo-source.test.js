'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {randomUUID, randomBytes} = require('node:crypto');
const {MongoClient} = require('mongodb');
const {createAuditLogger, MemoryAuditTransport, createAuditContext, verifyEvent, observeMongoCollection} = require('../../src');
const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',');
test('native MongoDB wrapper captures four scoped statement methods and preserves driver failures', {
  skip:process.env.AUDIT_INTEGRATION !== '1' || Boolean(selected && !selected.includes('mongodb')), timeout:60000
}, async () => {
  const mongo = new MongoClient('mongodb://127.0.0.1:'+(process.env.AUDIT_MONGODB_PORT || 12717), {directConnection:true,serverSelectionTimeoutMS:10000});
  const db = mongo.db('auditweaver_test'), name='source_'+randomUUID().replaceAll('-',''), collection=db.collection(name);
  const key = randomBytes(32), logger = createAuditLogger({integrityKey:key,transport:new MemoryAuditTransport()});
  const context = createAuditContext(), bound = context.bind(logger);
  try {
    const source = observeMongoCollection(collection,{sourceId:'mongo',allowedNamespaces:[collection.namespace],
      excludedNamespaces:['auditweaver_test.audit_events'], readSensitivity:'restricted', emit: e=>bound.log(e), onAuditError:assert.fail});
    await context.run({tenantId:'A',actor:{type:'job',id:'worker'},correlationId:'request'},async () => {
      await source.insertOne({_id:1,private:'secret-source-fixture'});
      await assert.rejects(source.insertOne({_id:1}),{code:11000});
      assert.equal((await source.findOne({_id:1})).private,'secret-source-fixture');
      await source.updateOne({_id:1},{$set:{private:'new'}});
      await source.deleteOne({_id:1});
      const records = await bound.query({streamId:logger.streamId});
      assert.deepEqual(records.map(e=>e.operation.result),['success','error','success','success','success']);
      const read = records.find(event => event.operation.kind === 'read');
      assert.equal(read.classification, 'data_access');
      assert.equal(read.operation.sensitivity, 'restricted');
      assert.equal(read.retention.key, 'data_access');
      assert(records.every(e=>verifyEvent(e,key)));
      assert(!JSON.stringify(records).includes('secret-source-fixture'));
    });
  } finally { try { await collection.drop(); } finally {await mongo.close(); await logger.close();} }
});
