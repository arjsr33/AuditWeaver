import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import current, * as esm from 'auditweaver';

const require = createRequire(import.meta.url);
const cjs = require('auditweaver');
const { dependencies } = require('./package.json');
const json = value => JSON.parse(JSON.stringify(value));

function compareExports(before, after, format) {
  for (const [name, value] of Object.entries(before)) {
    assert(Object.hasOwn(after, name), format + ' removed ' + name);
    assert.equal(typeof after[name], typeof value, format + ' changed ' + name);
    if (typeof value === 'function' && value.prototype) {
      for (const member of Object.getOwnPropertyNames(value.prototype)) {
        if (typeof Object.getOwnPropertyDescriptor(value.prototype, member).value === 'function') {
          assert.equal(typeof after[name].prototype?.[member], 'function', name + ' lost ' + member);
        }
      }
    }
  }
}

async function produce(api, key) {
  const transport = new api.MemoryAuditTransport();
  const logger = api.createAuditLogger({ transport, integrityKey: key, keyId: 'previous', jurisdictions: ['gdpr'] });
  const context = api.createAuditContext();
  const bound = context.bind(logger);
  const exportStream = context.bindStreamExporter(logger, { keys: key, authorize: () => true });
  const tenantId = randomUUID();
  const canary = randomUUID();
  try {
    return await context.run({ tenantId, actor: { type: 'service', id: randomUUID() }, correlationId: randomUUID() }, async () => {
      await bound.log({ eventType: 'record.opened', metadata: { accessToken: canary } });
      await bound.log({ eventType: 'record.changed', outcome: { result: 'success' } });
      const rows = json(await bound.query({ streamId: logger.streamId }));
      assert.deepEqual(rows.map(row => row.outcome.result), ['unknown', 'success']);
      assert(rows.every(row => row.tenantId === tenantId));
      assert(!JSON.stringify(rows).includes(canary), 'Synthetic secret reached storage');
      const expectedCheckpoint = json(logger.getCheckpoint());
      const chunks = [];
      const manifest = await exportStream({ expectedCheckpoint }, chunk => { chunks.push(chunk); });
      const content = chunks.join('');
      assert(!content.includes(canary), 'Synthetic secret reached export');
      assert.equal(manifest.count, 2);
      return { rows, expectedCheckpoint, content, manifest: json(manifest), tenantId };
    });
  } finally {
    await logger.close();
  }
}

for (const [alias, spec] of Object.entries(dependencies)) {
  const previous = require(alias);
  test(spec + ' pseudonyms are reproducible with historical keys', async () => {
    const integrityKey = randomBytes(32);
    const tenantId = randomUUID();
    const id = randomUUID();
    for (const tenant of [true, false]) {
      const keys = tenant ? { pseudonymizationKey: randomBytes(32) } : { integrityKey };
      const scope = tenant ? { pseudonymScope: 'tenant', privacyKeyId: 'prior' } : {};
      const logger = previous.createAuditLogger({ integrityKey, ...keys, ...scope,
        transport: new previous.MemoryAuditTransport(), redaction: { hashKeys: ['id'] } });
      try {
        const event = await logger.log({ eventType: 'record.opened', tenantId, subject: { id } });
        const lookup = current.computeAuditPseudonym(id, {
          purpose: 'subject', ...scope, ...keys, ...(tenant ? { tenantId } : {})
        });
        assert.equal(event.subject.id, lookup);
      } finally { await logger.close(); }
    }
  });
  test(spec + ' public entry points and legacy capture contract', async () => {
    assert.equal(current, cjs);
    compareExports(previous, cjs, 'CommonJS');
    compareExports(await import(alias), esm, 'ESM');
    assert.equal(current.ADAPTER_CONTRACT_VERSION, previous.ADAPTER_CONTRACT_VERSION);
    const intent = { deliveryId: randomUUID(), occurredAt: new Date().toISOString(), kind: 'update', result: 'success' };
    assert.deepEqual(current.prepareOutboxIntent(intent), previous.prepareOutboxIntent(intent));
    assert.throws(() => current.prepareOutboxIntent({ ...intent, metadata: { text: 'unsupported' } }));
  });

  test(spec + ' verifier accepts opt-in signed access events and scrubbed records', async () => {
    const integrityKey = randomBytes(32);
    const sink = new current.MemoryAuditTransport();
    const witness = current.createAuditLogger({integrityKey,transport:sink,redaction:{scrubSecretValues:true}});
    const source = current.createAuditLogger({integrityKey:randomBytes(32),transport:new current.MemoryAuditTransport()});
    try {
      const context = current.createAuditContext();
      const actor = {type:'operator',id:randomUUID()};
      const accessAudit = {logger:witness,operatorRef:identity=>identity.actor.id};
      const tenantId = randomUUID();
      await witness.log({tenantId,eventType:'test',metadata:{note:'Bearer synthetic-placeholder'}});
      await context.run({tenantId,actor,correlationId:randomUUID()},()=>
        context.bind(source,{accessAudit,authorize:()=>true}).query());
      assert.equal(sink.records[0].metadata.note,'[REDACTED]');
      assert.equal(sink.records.length,3);
      assert(previous.verifyChain(json(sink.records),integrityKey,{expectedCheckpoint:json(witness.getCheckpoint())}).valid);
    } finally { await source.close(); await witness.close(); }
  });

  test(spec + ' stored events, checkpoints and exported evidence', async () => {
    const key = randomBytes(32);
    const { rows, expectedCheckpoint, content, manifest, tenantId } = await produce(previous, key);
    const keys = { previous: key };
    assert(rows.every(row => current.verifyEvent(row, keys)));
    assert(current.verifyChain(rows, keys, { expectedCheckpoint }).valid);
    assert(current.verifyExport(content, manifest, { keys, expectedCheckpoint, tenantId }).valid);
    assert.equal(current.verifyExport(content, manifest, { keys, expectedCheckpoint, tenantId: randomUUID() }).valid, false);
    assert.equal(current.verifyChain(rows.slice(0, 1), keys, { expectedCheckpoint }).valid, false);
    assert.equal(current.verifyEvent(rows[0], { other: randomBytes(32) }), false);
  });
}

test('existing consumer behavior on the candidate', async () => {
  const key = randomBytes(32);
  const { rows, expectedCheckpoint } = await produce(current, key);
  assert(current.verifyChain(rows, key, { expectedCheckpoint }).valid);
});

test('0.1.2 historical policy ordering, request aggregation and factory evidence remain interoperable', async () => {
  const previous = require('aw-0-1-2');
  const baseline = previous.createPolicyRegistry();
  const expanded = current.createPolicyRegistry({maxRules:512,maxPolicyBytes:262144});
  const rules = Array.from({length:90},(_,i)=>({
    id:'r'+i, priority:i%7, capture:'include', match:i%5===0 ? {} : {eventType:['type.'+(i%11)]}
  }));
  const policy = {id:'batch',version:'v1',rules};
  assert.deepEqual(expanded.register(policy),baseline.register(policy));
  assert.deepEqual(expanded.activate('batch','v1'),baseline.activate('batch','v1'));
  for(let i=0;i<13;i++) {
    const event={eventType:'type.'+i};
    assert.deepEqual(expanded.evaluate(event),baseline.evaluate(event));
  }
  const records=Array.from({length:151},(_,i)=>({
    eventId:'e'+i,tenantId:'t'+(i%3),service:'service',classification:'consumer_request',
    createdAt:new Date(Date.UTC(2026,0,i+1)).toISOString(),consumerRequest:{type:'delete',
      correlationId:'request'+(i%7),...(i%2===0?{phase:'received'}:{phase:'responded',decision:i%5?'denied':'fulfilled'})}
  })).reverse();
  const integrityKey=randomBytes(32);
  const factory=current.createAuditLoggerFactory({integrityKey});
  const logger=factory.create({async append(){},async query({offset,limit}){return records.slice(offset,offset+limit);}});
  assert.deepEqual(await logger.getConsumerRequestMetrics({},{pageSize:7}),previous.summarizeConsumerRequestMetrics(records));
  const event=await logger.log({eventType:'test.created'});
  assert(previous.verifyEvent(json(event),integrityKey));
  await logger.close();
});
