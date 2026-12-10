'use strict';

const { validateAdapterMetadata } = require('../contracts');

function addStorageMetadata(Transport, name, acknowledgement = 'backend-dependent') {
  Object.defineProperty(Transport.prototype, 'adapterMetadata', {
    value: validateAdapterMetadata({
      contractVersion: 1, kind: 'storage', name,
      capabilities: { acknowledgement, query: true, purgeExpired: true, flush: false, tenantIsolation: 'none', idempotency: 'none' }
    })
  });
}

module.exports = { addStorageMetadata };
