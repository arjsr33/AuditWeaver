'use strict';

const {CONSUMER_REQUEST_TYPES} = require('./compliance');
const {snapshotJson} = require('./validation');

function opaque(value) {
  if (typeof value!=='string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,99}$/u.test(value)) throw new TypeError('Invalid DSR evidence reference');
  return value;
}
function dsrWriter({authorize,current,write}) {
  if (typeof authorize!=='function') throw new TypeError('DSR writer requires authorization');
  return async raw=>{
    const identity=current();
    const item=snapshotJson(raw,{maxBytes:4096,rejectUnsafeKeys:true});
    if (!item || typeof item!=='object' || Array.isArray(item) || Object.keys(item).some(field=>!['caseId','type','phase','status','decision','evidenceRef'].includes(field))) throw new TypeError('Invalid DSR record');
    const caseId=opaque(item.caseId);
    if (!CONSUMER_REQUEST_TYPES.includes(item.type) || !['received','status','responded'].includes(item.phase)) throw new TypeError('Invalid DSR type or phase');
    if ((item.phase==='status')!==(item.status!==undefined) || (item.phase==='responded')!==(item.decision!==undefined)) throw new TypeError('Invalid DSR transition evidence');
    if (item.status!==undefined && !['reviewing','awaiting_verification','awaiting_response'].includes(item.status)) throw new TypeError('Invalid DSR status');
    if (item.decision!==undefined && !['fulfilled','partial','denied'].includes(item.decision)) throw new TypeError('Invalid DSR decision');
    if (item.evidenceRef!==undefined) opaque(item.evidenceRef);
    if (await authorize(identity,Object.freeze({caseId,type:item.type,phase:item.phase}))!==true) throw new Error('DSR action denied');
    current();
    const status=item.phase==='status';
    const input={eventType:'privacy.request.'+item.phase, classification:status?'admin_change':'consumer_request',
      resource:{type:'privacy_case',id:caseId}, action:'privacy_request_'+item.phase,
      ...(status?{}:{consumerRequest:{correlationId:caseId,type:item.type,phase:item.phase,...(item.decision?{decision:item.decision}:{})}}),
      metadata:{caseType:item.type,...(item.status?{caseStatus:item.status}:{}),...(item.evidenceRef?{evidenceRef:item.evidenceRef}:{})}};
    return write(input);
  };
}
module.exports = {dsrWriter};
