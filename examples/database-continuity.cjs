'use strict';

// Administrative verification. Quiesce all writers before creating the
// reference. Store it off-host with the corresponding backup identity.
const api=require('auditweaver');
const supported=new Set(['MySql','MariaDb','MsSql','MongoDb']);

async function checkDatabase(engine,options,reference) {
  if(!supported.has(engine))throw new TypeError('Unknown verification engine');
  const current=await api['capture'+engine+'ContinuityReference'](options);
  if(!current.valid)throw new Error('Database continuity verification failed');
  if(reference===undefined)return current;
  return api['compare'+engine+'ContinuityReferences'](reference,current);
}
module.exports={checkDatabase};
