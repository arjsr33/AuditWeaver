'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const {envelopeHash} = require('../src/delivery/postgres-outbox');
const {canonicalStringify} = require('../src/integrity');
const {registryGuard} = require('../src/delivery/registry-preflight');

test('only canonical, bounded, intact future frames can pause a worker', () => {
  const data = {version:4, deliveryId:randomUUID(), transactionId:randomUUID(), isPrimary:false, future:{unknown:true}};
  function row(fields = {}, suffix = '') {
    const value = {...data, ...fields};
    const text = canonicalStringify(value) + suffix;
    return {delivery_id:data.deliveryId, transaction_id:data.transactionId, is_primary:false,
      intent_json:text, content_hash:envelopeHash(value.version, text)};
  }
  for (const options of [{}, {registryCompatibility:'strict'}, {retentionMode:'registry-only'}]) {
    const {conflict} = registryGuard(options);
    for (const version of [4, 5, Number.MAX_SAFE_INTEGER]) {
      assert.equal(conflict(row({version})), 'AUDIT_WORKER_UPGRADE_REQUIRED');
    }
    for (const invalid of [
      row({version:4.5}), row({version:'4'}), row({version:2**53}), row({isPrimary:true}),
      row({deliveryId:randomUUID()}), row({transactionId:randomUUID()}), row({future:'é'.repeat(2048)}),
      row({}, ' '), {...row(),content_hash:'a'.repeat(64)}, {...row(),intent_json:'{'},
      {...row({deliveryId:'bad'}),delivery_id:'bad'}, {...row({isPrimary:0}),is_primary:0}
    ]) assert.equal(conflict(invalid), undefined);
  }
});
