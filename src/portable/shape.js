'use strict';

const { assertSafeIdentifier } = require('../transports/shared');

const columns = {
  audit:{event_id:'str255',stream_id:'str100',sequence_number:'int',event_type:'str200',classification:'str50',service_name:'str120',
    actor_id:'str255?',subject_id:'str255?',tenant_id:'str255?',created_at:'date',retention_until:'date',legal_hold:'bool',event_json:'text'},
  outbox:{delivery_id:'str36',transaction_id:'str36',is_primary:'bool',content_hash:'str64',intent_json:'text',
    intent_bytes:'int',capture_order:'int',captured_at:'date'},
  queue:{delivery_id:'str36',capture_order:'int',available_at:'date'},
  progress:{delivery_id:'str36',content_hash:'str64',status:'str16',attempts:'int',prior_attempts:'int',recoveries:'int',
    started_at:'date',next_attempt_at:'date',lease_token:'str36?',lease_until:'date?',last_code:'str80?',prepared_json:'text?',
    prepared_hash:'str64?',event_id:'str36?',event_hash:'str64?',stream_id:'str36?',sequence_number:'int?',delivered_at:'date?',last_recovery_at:'date?'},
  stream:{stream_id:'str36',key_id:'str80',sequence_number:'int',event_hash:'str64?',last_event_id:'str36?'},
  policy:{revision:'int',revision_id:'str36',actor_ref:'str100',reason_code:'str100',content_hash:'str64',policy_json:'text',recorded_at:'date'},
  lifecycle:{entry_id:'str64',target_table:'str100',scope_kind:'str20',tenant_id:'str255?',kind:'str24',hold_id:'str100?',run_id:'str100?',
    event_id:'str255?',evidence_json:'text',recorded_at:'date'}
};
function tables(options = {}) {
  const {auditTableName='audit_events',outboxTableName='audit_outbox',progressTableName='outbox_progress',
    streamTableName='outbox_streams',policyTableName='audit_policy_history',registryTable='audit_lifecycle'} = options;
  const names = {audit:auditTableName,outbox:outboxTableName,queue:outboxTableName+'_queue',
    progress:progressTableName,stream:streamTableName,policy:policyTableName,lifecycle:registryTable};
  const result = {};
  for (const [entity,name] of Object.entries(names)) {
    assertSafeIdentifier(name);
    result[entity]={name,key:Object.keys(columns[entity])[0],columns:columns[entity]};
  }
  if (new Set(Object.values(names)).size!==Object.keys(names).length) throw new TypeError('Audit table names must be distinct');
  return result;
}
module.exports={tables};
