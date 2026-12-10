'use strict';
const {inspectAdapter} = require('./contracts');
const {snapshotJson,deepFreeze} = require('./validation');
const {verifyEvent} = require('./integrity');

// Explicit opt-in developer fixtures. Call only against an isolated test instance.
async function checkStorageConformance(store, event, keys) {
  const metadata = inspectAdapter(store,'storage');
  const original = deepFreeze(snapshotJson(event,{rejectUnsafeKeys:true}));
  if (!verifyEvent(original,keys) || original.integrity.sequence!==1) throw new TypeError('Fixture requires a valid first event on a new stream');
  await store.append(original);
  if (metadata.capabilities.flush) await store.flush();
  if (metadata.capabilities.query) {
    const rows=await store.query({streamId:original.integrity.streamId,limit:2});
    if (!Array.isArray(rows) || rows.length!==1 || rows[0].eventId!==original.eventId ||
      rows[0].integrity.hash!==original.integrity.hash || !verifyEvent(rows[0],keys)) throw new Error('Storage conformance round trip failed');
  }
  return Object.freeze({kind:'storage',appended:true,roundTrip:metadata.capabilities.query});
}
async function checkInstrumentationConformance(source,trigger,expected) {
  inspectAdapter(source,'instrumentation');
  if (typeof trigger!=='function' || typeof expected!=='function') throw new TypeError('Instrumentation fixture requires trigger and matcher');
  let observed=0;
  await source.start(async observation=>{
    if (expected(observation)===true) observed++;
  });
  try { await trigger(); } finally { await source.stop(); }
  if (observed!==1) throw new Error('Expected one matching observation');
  await trigger();
  if (observed!==1) throw new Error('Instrumentation emitted after stop');
  return Object.freeze({kind:'instrumentation',observed,stopped:true});
}
async function checkDeliveryConformance(delivery,prepared,deliveryId) {
  inspectAdapter(delivery,'delivery');
  try {
    const receipt=await delivery.deliver(prepared);
    if (typeof deliveryId!=='string' || receipt?.deliveryId!==deliveryId || !['succeeded','pending'].includes(receipt.status)) throw new Error('Unexpected delivery receipt');
    await delivery.flush();
    return Object.freeze({kind:'delivery',deliveryId,status:receipt.status});
  } finally { await delivery.close(); }
}
module.exports={checkStorageConformance,checkInstrumentationConformance,checkDeliveryConformance};
