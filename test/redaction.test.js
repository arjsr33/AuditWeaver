'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  redactObject, protectRequestContext, createDigest, getIpPrefix
} = require('../src/redaction');
const secret = 'synthetic-redaction-key-32-bytes-minimum';

test('secret containers and common casing variants are completely removed before recursion', () => {
  const result = redactObject({
    accessToken: { value: 'token-value', nested: ['secret-value'] },
    'client-secret': ['private-value'],
    API_KEY: 'key-value',
    nested: { newPassword: 'password-value', authorization: 'Bearer sensitive' }
  }, {}, secret);
  assert.deepEqual(result, {
    accessToken: '[REDACTED]', 'client-secret': '[REDACTED]', API_KEY: '[REDACTED]',
    nested: { newPassword: '[REDACTED]', authorization: '[REDACTED]' }
  });
  for (const value of ['token-value', 'secret-value', 'private-value', 'key-value', 'password-value', 'Bearer sensitive']) {
    assert.equal(JSON.stringify(result).includes(value), false);
  }
});

test('personal data uses full keyed hashes with canonical object values', () => {
  const input = { email: 'synthetic@example.test', fullName: 'Example Person', address: { street: 'Example', number: 1 } };
  const result = redactObject(input, {}, secret);
  for (const hash of Object.values(result)) assert.match(hash, /^hmac:[a-f0-9]{64}$/);
  assert.equal(result.address, createDigest({ number: 1, street: 'Example' }, secret));
  assert.notEqual(result.email, createDigest(input.email, `${secret}-rotated`));
  assert.notEqual(createDigest(1, secret), createDigest('1', secret));
  assert.equal(JSON.stringify(result).includes('Example'), false);
  assert.deepEqual(input.address, { street: 'Example', number: 1 });
});

test('custom keys are additive and secret treatment takes priority over hashing', () => {
  const value = redactObject({ id: 'user-1', customSecret: { value: 'private' }, password: 'private', email: 'e@example.test' }, {
    hashKeys: ['id', 'custom-secret'], redactKeys: ['custom_secret']
  }, secret);
  assert.match(value.id, /^hmac:/);
  assert.equal(value.customSecret, '[REDACTED]');
  assert.equal(value.password, '[REDACTED]');
  assert.match(value.email, /^hmac:/);
});

test('bounds limit nested values, arrays, fields and strings', () => {
  const output = redactObject({ a: { b: { c: true } }, items: [1, 2, 3], text: 'abcdef', dropped: 'excluded' }, {
    maxDepth: 2, maxArrayLength: 2, maxObjectKeys: 3, maxStringLength: 3
  }, secret);
  assert.deepEqual(output, { a: { b: '[MAX_DEPTH_REACHED]' }, items: [1, 2], text: 'abc...[truncated]' });
  for (const options of [{ maxDepth: 0 }, { maxObjectKeys: Infinity }, { maxArrayLength: -1 }, { maxStringLength: 1.2 }, { hashKeys: [1] }]) {
    assert.throws(() => redactObject({}, options, secret), TypeError);
  }
});

test('prototype-related properties are dropped and accessors/cycles do not execute', () => {
  const unsafe = JSON.parse('{"__proto__":{"polluted":true},"constructor":{"x":1},"prototype":"bad","safe":1}');
  assert.deepEqual(redactObject(unsafe, {}, secret), { safe: 1 });
  assert.equal({}.polluted, undefined);
  let called = false;
  const accessor = Object.defineProperty({}, 'private', { enumerable: true, get() { called = true; return 'bad'; } });
  assert.throws(() => redactObject(accessor, {}, secret), /accessors/);
  assert.equal(called, false);
  const cycle = {};
  cycle.self = cycle;
  assert.throws(() => redactObject(cycle, {}, secret), /acyclic/);
});

test('request privacy omits raw paths, IP prefixes, headers and query by default', () => {
  const request = {
    url: '/users/person@example.test?password=private', path: '/users/private',
    ip: '203.0.113.77', userAgent: 'Synthetic Browser',
    headers: { authorization: 'Bearer private', 'x-custom': 'sensitive' },
    query: { email: 'synthetic@example.test' }
  };
  const result = protectRequestContext(request, secret);
  assert.equal(result.route, null);
  for (const omitted of ['ip', 'ipPrefix', 'userAgent', 'headers', 'query']) assert.equal(result[omitted], undefined);
  assert.match(result.ipHash, /^hmac:[a-f0-9]{64}$/);
  for (const sensitive of ['person@example.test', 'private', '203.0.113.77', 'Synthetic Browser', 'sensitive']) {
    assert.equal(JSON.stringify(result).includes(sensitive), false);
  }
});

test('request explicit allowlists still redact and raw identifiers require opt-in', () => {
  const result = protectRequestContext({
    route: '/users/:id?token=private#fragment', ip: '203.0.113.77', userAgent: 'Synthetic Browser',
    headers: { Authorization: 'Bearer private', 'x-safe': 'safe', other: 'excluded' },
    query: { email: 'synthetic@example.test', password: 'private', search: 'excluded' }
  }, secret, {
    requestHeaderAllowlist: ['authorization', 'x-safe'],
    requestQueryAllowlist: ['email', 'password'], captureRawRequestIdentifiers: true
  });
  assert.equal(result.route, '/users/:id');
  assert.deepEqual(result.headers, { Authorization: '[REDACTED]', 'x-safe': 'safe' });
  assert.match(result.query.email, /^hmac:/);
  assert.equal(result.query.password, '[REDACTED]');
  assert.equal(result.query.search, undefined);
  assert.equal(result.ip, '203.0.113.77');
  assert.equal(result.userAgent, 'Synthetic Browser');
});

test('IP prefix utility validates input and expands compressed IPv6 correctly', () => {
  assert.equal(getIpPrefix('203.0.113.77'), '203.0.113.0/24');
  assert.equal(getIpPrefix('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(getIpPrefix('999.0.0.1'), null);
});
