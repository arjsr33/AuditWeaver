'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID: id, randomBytes } = require('node:crypto');
const { engines, fixture } = require('./portable-fixtures');
const { postgres } = require('./registry-fixture');
const api = require('auditweaver');

const selected = process.env.AUDIT_INTEGRATION_DATABASES?.split(',') || ['postgres', ...engines];
const definition = { eventType: 'item.created', version: 'v1', action: 'create', kind: 'create',
  classification: 'general', severity: 'medium', results: ['success'], jurisdictions: ['gdpr'],
  resourceType: 'item', retention: { months: 1, policyVersion: 'r1' }, purposeCode: 'operations' };
const eventRegistry = api.createOutboxEventRegistry([definition, { ...definition, version: 'v2',
  retention: { months: 1, policyVersion: 'r2', startsAt: 'occurredAt' } }]);
const input = (version) => ({ transactionId: id(), tenantId: id(), correlationId: id(), actor: { type: 'user', id: id() },
  intent: { deliveryId: id(), occurredAt: '2024-01-31T12:30:00.000Z', resourceId: id(), result: 'success',
    kind: 'create', eventType: definition.eventType, definitionVersion: version } });

async function check({ engineName, options, host, store }) {
  const keys = { a: randomBytes(32) };
  const timings=api.createAuditTimings();
  const signing = { integrityKey: keys.a, keyId: 'a', serviceName: 'test', eventRegistry,
    now: () => new Date('2026-06-10T01:00:00.000Z') };
  const make = (suffix, extra) => api['create' + engineName + suffix]({ ...options, ...extra });
  const outbox = make('Outbox', { eventRegistry });
  const worker = make('OutboxWorker', { ...signing, streamId: id(), retentionMode: 'registry-only' });
  const signer = store ? make('TransactionSigner', { ...signing, timings }) :
    api.createPostgresTransactionSigner({ ...signing, timings, batch: true, schemaName: options.schemaName });
  const rows = kind => store ? store.transaction(tx => tx.find(kind, {}), { readOnly: true }) :
    options.pool.query('SELECT * FROM ' + options.schemaName + (kind === 'audit' ? '.audit_events' : '.audit_outbox')).then(r => r.rows);
  try {
    for (const version of ['v1','v2']) await outbox.transaction(input(version), async () => {});
    const pending = await rows('outbox');
    assert.equal(pending.length, 2);
    for (const {intent_json} of pending) {
      const {eventType, definitionVersion, definitionHash} = JSON.parse(intent_json);
      const summary = api.resolveOutboxEventDefinition(eventRegistry, {eventType, definitionVersion, definitionHash});
      assert.equal(summary.resourceType, 'item');
      assert.equal(summary.version, definitionVersion);
    }
    assert.equal((await worker.runOnce()).succeeded, 2);
    const receipt = await host(tx => signer.append(tx, input('v2')));
    assert.equal(receipt.events[0].retention.retainUntil, '2024-02-29T12:30:00.000Z');
    const events = (await rows('audit')).map(r => JSON.parse(r.event_json));
    assert.deepEqual(events.map(e => e.eventDefinition.version).sort(), ['v1','v2','v2']);
    for (const event of events) {
      assert.equal(api.verifyEvent(event, keys), true);
      assert.equal(event.createdAt, signing.now().toISOString());
      assert.equal(event.retention.retainUntil, event.eventDefinition.version === 'v1' ?
        '2026-07-10T01:00:00.000Z' : '2024-02-29T12:30:00.000Z');
    }
    const snapshot = await api['verify' + engineName + 'Snapshot']({ ...options, keys, batchSize: 1 });
    assert.equal(snapshot.valid, true);
    assert.equal(snapshot.checked, 3);
    assert.equal(timings.snapshot().append.count, 1);
    const progress=[];
    const again=await api['verify' + engineName + 'Snapshot']({...options, keys, batchSize:2,
      expectedDigest:snapshot.sha256, async onProgress(page) {
        assert.ok(Object.isFrozen(page));
        assert.deepEqual(Object.keys(page).sort(), ['checked','pages','streams']);
        progress.push(page);
      }});
    assert.deepEqual(again,snapshot);
    assert.deepEqual(progress.map(p=>[p.checked,p.pages]),[[2,1],[3,2]]);
    assert.equal(progress[1].streams,2);
    const interrupted=await api['verify' + engineName + 'Snapshot']({...options,keys,batchSize:1,
      async onProgress(){ throw new Error('private callback message'); }});
    assert.deepEqual(interrupted,{valid:false,checked:1,reason:'progress_failed'});
  } finally { await worker.close(); }
}

for (const engine of ['postgres', ...engines]) {
  test(engine + ': pinned resource type and retention basis on queued and provisional signatures', {
    skip: process.env.AUDIT_INTEGRATION !== '1' || !selected.includes(engine), timeout: 90000
  }, async () => {
    const run = work => engine === 'postgres' ? postgres(work) : fixture(engine,work);
    await run(check);
    await run(({engineName,options})=>require('./retention-boundaries').boundaries(api,engineName,options));
  });
}
