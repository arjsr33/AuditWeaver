'use strict';
const { schemaStatus, compatible, mongoSchema } = require('./strict-schema');

const { optionsFor } = require('../options');

// MongoDB does not expose a per-command lock wait limit. Apply the tighter
// supplied bound to the whole server operation without mutating pooled state.
function mongoDeadline(statementTimeoutMs, lockTimeoutMs) {
  const values = [statementTimeoutMs, lockTimeoutMs].filter(value => value !== undefined);
  if (!values.every(value => Number.isSafeInteger(value) && value > 0 && value <= 86400000)) {
    throw new RangeError('MongoDB timeouts must be positive integers up to 86400000 ms');
  }
  return Object.freeze(values.length ? { maxTimeMS: Math.min(...values) } : {});
}

function deleteLimit(input) {
  const { limit, batchSize } = optionsFor(input, ['limit', 'batchSize'], 'MongoDB purge');
  if (limit !== undefined && batchSize !== undefined) throw new TypeError('Choose one purge bound');
  const n = batchSize === undefined ? limit : batchSize;
  if (n !== undefined && (!Number.isSafeInteger(n) || n < 1 || n > 1000)) {
    throw new RangeError('MongoDB purge limit must be between 1 and 1000');
  }
  return n;
}

function hasIndex(indexes, key, unique = false, partial = undefined) {
  return indexes.some(index =>
    (!unique || index.unique === true) && !index.sparse && !index.hidden &&
    index.expireAfterSeconds === undefined && (!index.collation || index.collation.locale === 'simple') &&
    JSON.stringify(index.partialFilterExpression) === JSON.stringify(partial) &&
    JSON.stringify(index.key) === JSON.stringify(key));
}

// Resolve grants for the authenticated connection only. Never return its
// identities, role membership or permissions on unrelated resources.
async function mongoGrants(db, deadline) {
  const { authInfo } = await db.command({ connectionStatus: 1, showPrivileges: true, ...deadline });
  if (!Array.isArray(authInfo?.authenticatedUsers) || !Array.isArray(authInfo.authenticatedUserPrivileges)) {
    throw new Error('MongoDB privileges unavailable');
  }
  const privileges = authInfo.authenticatedUserPrivileges;
  // An anonymous client can execute connectionStatus even on an access-
  // controlled deployment. Require actual index visibility in this case.
  const unrestricted = !authInfo.authenticatedUsers.length && !privileges.length;
  return (name, action, indexesVisible = false) => (unrestricted && indexesVisible) || privileges.some(({resource, actions}) => {
    const matches = resource.anyResource === true || ((resource.db === db.databaseName || resource.db === '') &&
      (resource.collection === name || resource.collection === ''));
    return matches && (actions.includes('anyAction') || actions.includes(action));
  });
}

async function mongoHealth(collection, deadline, strictSchema = false) {
  const health = { reachable:false, schemaReadable:false, ready:false, tablePresent:false,
    identityKeys:false, missingColumns:Object.freeze([]), readable:false, writable:false,
    readReady:false, writeReady:false };
  let indexes;
  try {
    indexes = await collection.listIndexes(deadline).toArray();
    health.reachable = health.schemaReadable = health.tablePresent = true;
    // Keep the historical ready flag independent of role-aware operation probes.
    health.identityKeys = indexes.some(index=>index.name==='_id_') && indexes.some(index=>index.unique===true &&
      !index.sparse && !index.partialFilterExpression && (!index.collation || index.collation.locale==='simple') &&
      JSON.stringify(index.key)===JSON.stringify({stream_id:1,sequence_number:1}));
    health.ready = health.identityKeys;
  } catch { /* A missing namespace or listIndexes grant cannot prove indexes. */ }
  try {
    const grants = await mongoGrants(collection.db, deadline);
    health.reachable = true;
    health.readable = grants(collection.collectionName, 'find', health.schemaReadable);
    health.writable = grants(collection.collectionName, 'insert', health.schemaReadable);
    const structural = health.identityKeys && indexes.every(i => i.expireAfterSeconds === undefined) &&
      hasIndex(indexes, {stream_id:1,sequence_number:1}, true);
    health.readReady = structural && health.readable;
    health.writeReady = structural && health.writable;
  } catch { /* Missing privilege metadata must never yield a positive capability. */ }
  if (strictSchema) {
    let status = schemaStatus();
    try {
      const [info] = await collection.db.listCollections({ name: collection.collectionName },
        { ...deadline, nameOnly: false }).toArray();
      if (info?.type === 'collection') status = mongoSchema(info.options);
    } catch { /* Missing listCollections cannot establish the validator contract. */ }
    if (!compatible(status)) health.ready = health.readReady = health.writeReady = false;
    Object.assign(health, status);
  }
  return Object.freeze(health);
}

module.exports = { mongoDeadline, deleteLimit, hasIndex, mongoGrants, mongoHealth };
