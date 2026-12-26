'use strict';
const { optionsFor } = require('./options');
const crypto = require('node:crypto');
const { keyBuffer, snapshotJson } = require('./validation');

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalStringify(item === undefined ? null : item)).join(',')}]`;
  return `{${Object.keys(value).filter((key) => value[key] !== undefined).sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalStringify(value[key])}`).join(',')}}`;
}

function calculateHash(event, key) {
  const integrity = { ...event.integrity };
  delete integrity.hash;
  return crypto.createHmac('sha256', key).update(canonicalStringify({ ...event, integrity })).digest('hex');
}

function resolveKey(keys, keyId) {
  if (typeof keys === 'function') return keys(keyId);
  if (typeof keys === 'string' || Buffer.isBuffer(keys)) return keys;
  return keys && Object.hasOwn(keys, keyId) ? keys[keyId] : undefined;
}

function verifyEvent(event, keys) {
  try {
    const safe = snapshotJson(event, { maxBytes: 16 * 1024 * 1024, rejectUnsafeKeys: true });
    const integrity = safe?.integrity;
    if (safe?.schemaVersion !== 2 || integrity?.algorithm !== 'hmac-sha256' ||
      typeof integrity.keyId !== 'string' || !integrity.keyId ||
      typeof integrity.streamId !== 'string' || !integrity.streamId ||
      !Number.isSafeInteger(integrity.sequence) || integrity.sequence < 1 ||
      !/^[a-f0-9]{64}$/u.test(integrity.hash) ||
      !(integrity.prevHash === null || /^[a-f0-9]{64}$/u.test(integrity.prevHash))) return false;
    const key = keyBuffer(resolveKey(keys, integrity.keyId));
    return crypto.timingSafeEqual(Buffer.from(calculateHash(safe, key), 'hex'), Buffer.from(integrity.hash, 'hex'));
  } catch {
    return false;
  }
}

function createCheckpoint(event) {
  if (!event?.integrity) throw new TypeError('A signed event is required');
  const { streamId, sequence, hash } = event.integrity;
  return { streamId, sequence, hash };
}

function validCheckpoint(checkpoint) {
  return checkpoint && typeof checkpoint.streamId === 'string' && checkpoint.streamId.length > 0 &&
    Number.isSafeInteger(checkpoint.sequence) && checkpoint.sequence >= 0 &&
    (checkpoint.sequence === 0 ? checkpoint.hash === null : /^[a-f0-9]{64}$/u.test(checkpoint.hash));
}

// Events must be one stream in ascending sequence order. Anchors are trusted inputs.
function verifyChain(events, keys, options = {}) {
  const { previousCheckpoint, expectedCheckpoint } = optionsFor(options,['previousCheckpoint', 'expectedCheckpoint'],'Chain verification');
  if (!Array.isArray(events)) throw new TypeError('events must be an array');
  const fail = (index, reason) => ({ valid: false, checked: index, index, reason });
  if (previousCheckpoint && !validCheckpoint(previousCheckpoint)) return fail(0, 'invalid_previous_checkpoint');
  if (expectedCheckpoint && !validCheckpoint(expectedCheckpoint)) return fail(0, 'invalid_expected_checkpoint');
  let previous = previousCheckpoint || null;
  for (let index = 0; index < events.length; index++) {
    const event = events[index];
    if (!verifyEvent(event, keys)) return fail(index, 'invalid_signature');
    const current = event.integrity;
    if (!previous) {
      if (current.sequence !== 1 || current.prevHash !== null) return fail(index, 'missing_previous_checkpoint');
    } else if (current.streamId !== previous.streamId || current.sequence !== previous.sequence + 1 || current.prevHash !== previous.hash) {
      return fail(index, 'chain_mismatch');
    }
    previous = createCheckpoint(event);
  }
  if (expectedCheckpoint && (!previous || previous.streamId !== expectedCheckpoint.streamId ||
    previous.sequence !== expectedCheckpoint.sequence || previous.hash !== expectedCheckpoint.hash)) return fail(events.length, 'checkpoint_mismatch');
  return { valid: true, checked: events.length, checkpoint: previous };
}

module.exports = { canonicalStringify, calculateHash, verifyEvent, verifyChain, createCheckpoint };
