'use strict';
const { optionsFor } = require('./options');
const { types } = require('node:util');
const DOMAIN_CODES = Object.freeze({
  authorization:'authorization_denied', database:'database_failure', instrumentation:'observation_failed',
  delivery:'delivery_unknown', validation:'invalid_input'
});
// Only an own data property carrying an exact known code affects classification.
function projectAuditError(error, options = {}) {
  const {category,correlationId} = optionsFor(options,['category', 'correlationId'],'Error projection');
  if (typeof category!=='string' || !Object.hasOwn(DOMAIN_CODES,category) || typeof correlationId!=='string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/u.test(correlationId)) throw new TypeError('Invalid error evidence context');
  const raw = error && typeof error==='object' && !types.isProxy(error) ? Object.getOwnPropertyDescriptor(error,'code')?.value : undefined;
  let code = DOMAIN_CODES[category];
  if (category==='database' && (raw==='23505' || raw===11000 || raw==='ER_DUP_ENTRY')) code='duplicate_key';
  if (category==='database' && (raw==='40001' || raw==='40P01')) code='transaction_retry';
  return Object.freeze({category,code,correlationId});
}
module.exports = {projectAuditError};
