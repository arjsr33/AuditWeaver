'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const normalizeKey = (key) => String(key).replace(/[^a-z0-9]/gi, '').toLowerCase();
const HASHABLE_KEYS = new Set([
  'email', 'emailaddress', 'phone', 'phonenumber', 'mobile', 'fullname', 'name',
  'firstname', 'lastname', 'address', 'city', 'state', 'postalcode', 'zip',
  'dob', 'dateofbirth', 'aadhar', 'aadhaar', 'pan', 'passport', 'ssn', 'taxid'
]);
const REDACT_ONLY_KEYS = new Set([
  'password', 'passwd', 'pwd', 'currentpassword', 'newpassword', 'confirmpassword', 'dbpassword', 'passphrase',
  'token', 'refreshtoken', 'accesstoken', 'idtoken', 'authtoken', 'bearertoken', 'csrftoken', 'xsrftoken', 'jwt',
  'secret', 'clientsecret', 'secretkey', 'webhooksecret', 'sessionsecret', 'sessionid',
  'apikey', 'xapikey', 'xauthtoken', 'privatekey', 'signingkey', 'integritykey', 'pseudonymizationkey',
  'encryptionkey', 'masterkey', 'connectionstring', 'databaseurl', 'credentials',
  'otp', 'totp', 'mfacode', 'verificationcode', 'recoverycode', 'authorization',
  'proxyauthorization', 'cookie', 'setcookie', 'sessiontoken'
]);
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DEFAULT_OPTIONS = Object.freeze({
  hashPrefix: 'hmac', maxDepth: 6, maxArrayLength: 25,
  maxObjectKeys: 100, maxStringLength: 512
});

function normalizeOptions(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Redaction options must be an object');
  }
  const merged = { ...DEFAULT_OPTIONS, ...options };
  if (merged.scrubSecretValues !== undefined && typeof merged.scrubSecretValues !== 'boolean') {
    throw new TypeError('scrubSecretValues must be boolean');
  }
  for (const [key, upper] of Object.entries({
    maxDepth: 100, maxArrayLength: 10000, maxObjectKeys: 10000, maxStringLength: 1000000
  })) {
    if (!Number.isSafeInteger(merged[key]) || merged[key] < 1 || merged[key] > upper) {
      throw new TypeError(`Redaction ${key} must be a positive integer no greater than ${upper}`);
    }
  }
  if (typeof merged.hashPrefix !== 'string' || !/^[a-zA-Z0-9_-]{1,32}$/.test(merged.hashPrefix)) {
    throw new TypeError('Redaction hashPrefix must be a short alphanumeric identifier');
  }
  for (const key of ['redactKeys', 'hashKeys', 'requestHeaderAllowlist', 'requestQueryAllowlist']) {
    if (merged[key] !== undefined && (!Array.isArray(merged[key]) || merged[key].some((entry) => typeof entry !== 'string' || !entry))) {
      throw new TypeError(`Redaction ${key} must be an array of nonempty strings`);
    }
  }
  merged.secretKeys = new Set([...REDACT_ONLY_KEYS, ...(merged.redactKeys || []).map(normalizeKey)]);
  merged.personalKeys = new Set([...HASHABLE_KEYS, ...(merged.hashKeys || []).map(normalizeKey)]);
  return merged;
}

function safeEntries(value) {
  return Object.keys(value).filter((key) => !UNSAFE_KEYS.has(key)).map((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) {
      throw new TypeError('Audit values must not contain accessors');
    }
    return [key, descriptor.value];
  });
}

function digestValue(value, seen = new Set()) {
  if (value === null) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (typeof value === 'boolean') return String(value);
  if (value instanceof Date) return JSON.stringify(Date.prototype.toISOString.call(value));
  if (!value || typeof value !== 'object') throw new TypeError('Pseudonymization requires JSON-compatible values');
  if (seen.has(value) || seen.size >= 100) throw new TypeError('Pseudonymization values must be acyclic and bounded');
  seen.add(value);
  let result;
  if (Array.isArray(value)) {
    result = `[${safeEntries(value).map(([, item]) => digestValue(item, seen)).join(',')}]`;
  } else {
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
      throw new TypeError('Pseudonymization requires plain objects');
    }
    result = `{${safeEntries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => `${JSON.stringify(key)}:${digestValue(item, seen)}`).join(',')}}`;
  }
  seen.delete(value);
  return result;
}

function createDigest(value, secret, hashPrefix = 'hmac') {
  return `${hashPrefix}:${crypto.createHmac('sha256', secret).update(digestValue(value)).digest('hex')}`;
}

// Fixed prefixes and delimiter-disjoint components keep each scan linear in
// the bounded input. Never emit a matching fragment or truncate before testing.
const CREDENTIAL_PATTERNS = [
  /\bBearer[ \t]+[a-z0-9._~+/-]{8,}/iu,
  /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/u,
  /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----/u,
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|mssql|sqlserver|rediss?):\/\/[^/:\s@]+:[^/\s@]+@/iu
];
function credential(value) {
  return typeof value === 'string' && CREDENTIAL_PATTERNS.some(pattern => pattern.test(value));
}

// Walk only the already bounded, plain JSON snapshot. Identifiers, field names
// and policy facts that survive minimization cannot safely be rewritten.
function assertNoSecretValues(value) {
  if (credential(value)) throw new TypeError('Credential pattern in audit evidence');
  if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) {
      if (credential(key)) throw new TypeError('Credential pattern in audit evidence');
      assertNoSecretValues(value[key]);
    }
  }
}

function protectString(value, options) {
  if (options.scrubSecretValues && credential(value)) return '[REDACTED]';
  return truncateString(value, options.maxStringLength);
}

function truncateString(value, maxStringLength) {
  return typeof value === 'string' && value.length > maxStringLength
    ? `${value.slice(0, maxStringLength)}...[truncated]` : value;
}

function compact(value, seen = new Set()) {
  if (value instanceof Date) return Date.prototype.toISOString.call(value);
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) throw new TypeError('Audit values must be acyclic');
  seen.add(value);
  const output = Array.isArray(value) ? [] : {};
  for (const [key, item] of safeEntries(value)) {
    const normalized = compact(item, seen);
    if (normalized !== undefined) {
      if (Array.isArray(output)) output.push(normalized);
      else output[key] = normalized;
    }
  }
  seen.delete(value);
  return output;
}

function redactObject(value, options = {}, secret, depth = 0) {
  const merged = normalizeOptions(options);
  const seen = new Set();
  function visit(item, level) {
    if (item === undefined || item === null) return item;
    if (typeof item === 'string') return protectString(item, merged);
    if (typeof item === 'number' && Number.isFinite(item)) return item;
    if (typeof item === 'boolean') return item;
    if (item instanceof Date) return Date.prototype.toISOString.call(item);
    if (typeof item !== 'object') throw new TypeError('Audit values must be JSON-compatible');
    if (seen.has(item)) throw new TypeError('Audit values must be acyclic');
    if (level >= merged.maxDepth) return '[MAX_DEPTH_REACHED]';
    seen.add(item);
    let output;
    if (Array.isArray(item)) {
      output = safeEntries(item).slice(0, merged.maxArrayLength).map(([, entry]) => {
        const result = visit(entry, level + 1);
        return result === undefined ? null : result;
      });
    } else {
      if (Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null) {
        throw new TypeError('Audit values must use plain objects');
      }
      output = {};
      for (const [key, entry] of safeEntries(item).slice(0, merged.maxObjectKeys)) {
        if (entry === undefined) continue;
        const normalizedKey = normalizeKey(key);
        if (merged.secretKeys.has(normalizedKey)) output[key] = '[REDACTED]';
        else if (entry !== null && merged.personalKeys.has(normalizedKey)) output[key] = createDigest(entry, secret, merged.hashPrefix);
        else output[key] = visit(entry, level + 1);
      }
    }
    seen.delete(item);
    return output;
  }
  return visit(value, depth);
}

// Retained as a utility for callers with a separately reviewed need for network prefixes.
// protectRequestContext never captures a prefix by default.
function getIpPrefix(ipAddress) {
  if (typeof ipAddress !== 'string') return null;
  if (net.isIP(ipAddress) === 4) return `${ipAddress.split('.').slice(0, 3).join('.')}.0/24`;
  if (net.isIP(ipAddress) !== 6 || ipAddress.includes('.')) return null;
  const [left, right] = ipAddress.split('::');
  const start = left ? left.split(':') : [];
  const end = right ? right.split(':') : [];
  const groups = right === undefined ? start : [...start, ...Array(8 - start.length - end.length).fill('0'), ...end];
  return `${groups.slice(0, 4).map((part) => parseInt(part, 16).toString(16)).join(':')}::/64`;
}

function stripQueryString(url) {
  return typeof url === 'string' ? url.split(/[?#]/, 1)[0] : null;
}

function selectAllowed(object, allowlist, caseInsensitive) {
  if (!object || typeof object !== 'object' || !allowlist?.length) return undefined;
  const allowed = new Set(allowlist.map((key) => caseInsensitive ? key.toLowerCase() : key));
  const selected = {};
  for (const [key, value] of safeEntries(object)) {
    if (allowed.has(caseInsensitive ? key.toLowerCase() : key)) selected[key] = value;
  }
  return Object.keys(selected).length ? selected : undefined;
}

function protectRequestContext(request = {}, secret, options = {}) {
  const merged = normalizeOptions(options);
  const normalized = compact({
    requestId: request.requestId ?? null,
    method: request.method ?? null,
    route: typeof request.route === 'string' ? stripQueryString(request.route) : null,
    source: request.source ?? null
  });
  for (const field of ['requestId', 'method', 'route', 'source']) {
    if (normalized[field] !== null && typeof normalized[field] !== 'string') {
      throw new TypeError(`Request ${field} must be a string`);
    }
    normalized[field] = protectString(normalized[field], merged);
  }
  for (const [field, hashField] of [['ip', 'ipHash'], ['userAgent', 'userAgentHash']]) {
    if (request[field] !== undefined && request[field] !== null && request[field] !== '') {
      if (typeof request[field] !== 'string') throw new TypeError(`Request ${field} must be a string`);
      normalized[hashField] = createDigest(request[field], secret, merged.hashPrefix);
      if (options.captureRawRequestIdentifiers === true) normalized[field] = protectString(request[field], merged);
    }
  }
  const headers = selectAllowed(request.headers, merged.requestHeaderAllowlist, true);
  const query = selectAllowed(request.query, merged.requestQueryAllowlist, false);
  if (headers) normalized.headers = redactObject(headers, merged, secret);
  if (query) normalized.query = redactObject(query, merged, secret);
  return normalized;
}

module.exports = {
  isPseudonymizedKey: (key) => HASHABLE_KEYS.has(normalizeKey(key)),
  isMandatorySecretKey: (name) => REDACT_ONLY_KEYS.has(normalizeKey(name)),
  DEFAULT_REDACTION_OPTIONS: DEFAULT_OPTIONS,
  assertNoSecretValues, compact, createDigest, getIpPrefix, normalizeOptions, protectRequestContext, redactObject, stripQueryString
};
