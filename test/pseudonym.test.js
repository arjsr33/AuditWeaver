'use strict';

const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const test = require('node:test');
const { computeAuditPseudonym: lookup, createAuditLogger, createAuditContext, MemoryAuditTransport } = require('auditweaver');

for (const scope of ['logger', 'tenant']) for (const separate of [true, false]) {
  test('pseudonym lookup matches stored and queried values with ' + scope + ' scope and ' +
    (separate ? 'independent key' : 'fallback key'), async () => {
    const integrityKey = randomBytes(32);
    const keys = separate ? { pseudonymizationKey: randomBytes(32).toString('hex') } : { integrityKey };
    const tenantId = randomUUID();
    const isolation = scope === 'tenant' ? { pseudonymScope: scope, privacyKeyId: 'k1' } : {};
    const options = { ...isolation, ...keys, ...(scope === 'tenant' ? { tenantId } : {}), hashPrefix: 'custom' };
    const logger = createAuditLogger({ integrityKey, ...keys, ...isolation, transport: new MemoryAuditTransport(),
      redaction: { hashPrefix: options.hashPrefix, hashKeys: ['id', 'reasonCode'] } });
    const value = randomUUID();
    const ctx = createAuditContext();
    const bound = ctx.bind(logger);
    const digest = purpose => lookup(value, { ...options, purpose });
    try {
      await ctx.run({ tenantId, actor: { type: 'user', id: value }, correlationId: randomUUID() }, async () => {
        const event = await bound.log({ eventType: 'record.changed', subject: { id: value }, resource: { id: value },
          request: { ip: value }, metadata: { email: value }, data: { name: value }, outcome: { reasonCode: value } });
        assert.equal(event.actor.id, digest('actor'));
        assert.equal(event.subject.id, digest('subject'));
        assert.equal(event.resource.id, digest('resource'));
        assert.equal(event.request.ipHash, digest('request'));
        assert.equal(event.metadata.email, digest('metadata'));
        assert.equal(event.data.name, digest('data'));
        assert.equal(event.outcome.reasonCode, digest('outcome'));
        assert(!JSON.stringify(event).includes(value));
        assert.equal((await bound.query({ subjectId: digest('subject'), actorId: digest('actor') })).length, 1);
        assert.equal((await bound.query({ subjectId: value })).length, 0);
        assert.equal(digest('actor') === digest('subject'), scope === 'logger');
        if (scope === 'tenant') {
          for (const change of [{ tenantId: randomUUID() }, { privacyKeyId: 'k2' }]) {
            const other = lookup(value, { ...options, ...change, purpose: 'subject' });
            assert.equal((await bound.query({ subjectId: other })).length, 0);
          }
        }
      });
    } finally { await logger.close(); }
  });
}

test('lookup rejects ambiguous scope, key and unsupported inputs without accessing or echoing data', () => {
  const marker = randomUUID();
  const integrityKey = randomBytes(32);
  const opts = { integrityKey, purpose: 'actor' };
  const tenant = { ...opts, pseudonymScope: 'tenant' };
  const invalid = e => e instanceof TypeError && !e.message.includes(marker);
  for (const input of [{}, { ...opts, integrityKey: 'short' }, { ...opts, pseudonymizationKey: integrityKey },
    { ...opts, hashPrefix: 'bad prefix' }, { ...opts, purpose: 'policy' }, { ...opts, purpose: marker },
    { ...opts, tenantId: marker }, { ...opts, privacyKeyId: marker }, { ...opts, pseudonymScope: null },
    { ...opts, [marker]: true }, { ...tenant, tenantId: marker }, { ...tenant, privacyKeyId: marker },
    { ...tenant, tenantId: ' ', privacyKeyId: marker }, { ...opts, integrityKey: new Uint8Array(32) }]) {
    assert.throws(() => lookup(marker, input), invalid);
  }
  let reads = 0;
  const guarded = Buffer.from(integrityKey);
  Object.defineProperty(guarded, 'valueOf', { get() { reads++; return undefined; } });
  assert.equal(lookup(marker, { ...opts, integrityKey: guarded }), lookup(marker, opts));
  const accessor = { get purpose() { reads++; return 'actor'; }, integrityKey };
  assert.throws(() => lookup(marker, accessor), invalid);
  assert.throws(() => lookup(marker, new Proxy(opts, { ownKeys() { reads++; return []; } })), invalid);
  for (const bad of ['', undefined, null, 42, 'x'.repeat(262145), { toJSON() { reads++; } }]) {
    assert.throws(() => lookup(bad, opts), invalid);
  }
  assert.equal(reads, 0);
});
