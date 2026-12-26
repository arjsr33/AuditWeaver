'use strict';

const { randomUUID } = require('node:crypto');
const { calculateHash, createCheckpoint } = require('../integrity');
const { keyBuffer, deepFreeze, text } = require('../validation');
const { optionsFor } = require('../options');
const { PostgresAuditTransport } = require('../transports/postgres');
const { assertSafeIdentifier, dateValue } = require('../transports/shared');
const { assertRegistry } = require('./event-registry');
const { additionalIntents, prepareTransaction, preparedEnvelope } = require('./postgres-outbox');
const { prepareEvent } = require('./prepare-event');

function signerError(message, code, status = 'failed') {
  const err = new Error(message);
  err.code = code;
  err.status = status;
  return Object.freeze(err);
}

async function signBatch(items,{now,key,keyId,serviceName,environment,eventRegistry},append) {
      // No reusable stream cursor survives a release, rollback or ambiguous commit.
      const streamId = randomUUID();
      let previous = null;
      const events = [];
        for (const {envelope} of items) {
          const unsigned = await prepareEvent(envelope,dateValue(now()).toISOString(),{key,keyId,serviceName,environment,eventRegistry});
          const event = {...unsigned, integrity:{algorithm:'hmac-sha256',keyId,streamId,sequence:events.length+1,prevHash:previous}};
          previous = event.integrity.hash = calculateHash(event,key);
          await append(deepFreeze(event));
          events.push(event);
        }
      return deepFreeze({status:'provisional',events,checkpoint:createCheckpoint(events.at(-1))});
}

function createPostgresTransactionSigner(config) {
  const { integrityKey, keyId, serviceName, environment = 'production', eventRegistry,
    schemaName = 'public', tableName = 'audit_events', now = () => new Date() } = optionsFor(config,
    ['integrityKey','keyId','serviceName','environment','eventRegistry','schemaName','tableName','now'],'Transaction signer');
  assertRegistry(eventRegistry);
  if (!eventRegistry || typeof now !== 'function') throw new TypeError('Expected eventRegistry and a valid clock');
  const key = keyBuffer(integrityKey);
  text(keyId,'keyId',80); text(serviceName,'serviceName',120); text(environment,'environment',50);
  assertSafeIdentifier(schemaName); assertSafeIdentifier(tableName);
  return Object.freeze({
    async append(client,input,additional = []) {
      if (!client || typeof client.query !== 'function' || 'totalCount' in client) throw new TypeError('Use a checked-out PostgreSQL client');
      const tx = prepareTransaction(input,eventRegistry);
      const intents = [tx.intent,...additionalIntents(additional,eventRegistry,100)];
      const items = intents.map((intent,i)=>preparedEnvelope(tx,intent,i===0,null,eventRegistry));
      const transport = new PostgresAuditTransport({client,tableName,schemaName});
      let savepoint = false;
      try {
        if ((await client.query('SAVEPOINT auditweaver_signed'))?.command !== 'SAVEPOINT') throw new Error();
        savepoint = true;
        const signed = await signBatch(items,{now,key,keyId,serviceName,environment,eventRegistry},event=>transport.append(event));
        if ((await client.query('RELEASE SAVEPOINT auditweaver_signed'))?.command !== 'RELEASE') throw new Error();
        savepoint = false;
        return signed;
      } catch {
        if (savepoint) {
          try {
            await client.query('ROLLBACK TO SAVEPOINT auditweaver_signed');
            await client.query('RELEASE SAVEPOINT auditweaver_signed');
          } catch { throw signerError('Transaction state unknown. Discard the PostgreSQL client and reconcile.', 'AUDIT_SIGNER_TRANSACTION_UNKNOWN', 'unknown'); }
        }
        throw signerError('Provisional signed append failed. Roll back the application transaction.', 'AUDIT_SIGNER_FAILED', 'failed');
      }
    }
  });
}

module.exports = { signerError, signBatch, createPostgresTransactionSigner };
