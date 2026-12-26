'use strict';

const { createHmac } = require('node:crypto');
const { types } = require('node:util');
const { optionsFor } = require('./options');
const { keyBuffer, text } = require('./validation');
const { createDigest, normalizeOptions } = require('./redaction');

const purposes = new Set(['actor', 'subject', 'resource', 'request', 'outcome', 'metadata', 'data', 'consumer_request']);

// Preserve the derivation labels and ordering used by historical signed events.
function privacyKey(integrityKey, pseudonymizationKey) {
  if (pseudonymizationKey !== undefined) return keyBuffer(pseudonymizationKey, 'pseudonymizationKey');
  return createHmac('sha256', integrityKey).update('auditweaver:pseudonymization:v2').digest();
}

function purposeKey(key, purpose, privacyKeyId, tenantId) {
  if (privacyKeyId === undefined) return key;
  return createHmac('sha256', key)
    .update(JSON.stringify(['auditweaver:tenant-key:v1', privacyKeyId, tenantId, purpose])).digest();
}

function computeAuditPseudonym(value, options) {
  const { purpose, pseudonymScope = 'logger', tenantId, privacyKeyId, hashPrefix,
    integrityKey, pseudonymizationKey } = optionsFor(options, [
    'purpose', 'pseudonymScope', 'tenantId', 'privacyKeyId', 'hashPrefix', 'integrityKey', 'pseudonymizationKey'
  ], 'Pseudonym lookup');
  if (typeof value !== 'string' || !value.length || Buffer.byteLength(value) > 262144) {
    throw new TypeError('Pseudonym lookup requires a nonempty string up to 262144 bytes');
  }
  if (!purposes.has(purpose)) throw new TypeError('Unsupported pseudonym purpose');
  if (pseudonymScope === 'tenant') {
    text(tenantId, 'tenantId', 200);
    text(privacyKeyId, 'privacyKeyId', 100);
  } else if (pseudonymScope !== 'logger' || tenantId !== undefined || privacyKeyId !== undefined) {
    throw new TypeError('Choose logger scope or tenant scope with both tenantId and privacyKeyId');
  }
  if ((integrityKey === undefined) === (pseudonymizationKey === undefined)) {
    throw new TypeError('Provide exactly one of pseudonymizationKey or integrityKey');
  }
  const raw = pseudonymizationKey === undefined ? integrityKey : pseudonymizationKey;
  if (typeof raw !== 'string' && (!types.isUint8Array(raw) || !Buffer.isBuffer(raw))) {
    throw new TypeError('Pseudonym key must be a string or Buffer');
  }
  const prefix = normalizeOptions(hashPrefix === undefined ? {} : { hashPrefix }).hashPrefix;
  // Copy typed-array bytes without consulting application-supplied valueOf hooks.
  const material = typeof raw === 'string' ? raw : Buffer.from(new Uint8Array(raw));
  const key = pseudonymizationKey === undefined ? privacyKey(keyBuffer(material)) : privacyKey(undefined, material);
  return createDigest(value, purposeKey(key, purpose, privacyKeyId, tenantId), prefix);
}

module.exports = { computeAuditPseudonym, privacyKey, purposeKey };
