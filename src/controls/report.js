'use strict';
const { deepFreeze, snapshotJson } = require('../validation');
const { dateValue } = require('../transports/shared');

const CONTROL_CATALOG = deepFreeze(snapshotJson(require('./catalog-v1.json')));

function controlReport(verified, config) {
  const { asOf, since, policies } = config;
  const end = dateValue(asOf, 'asOf').toISOString();
  const start = dateValue(since, 'since').toISOString();
  if (start > end || !policies || typeof policies !== 'object' || Array.isArray(policies)) throw new TypeError('Invalid evidence report configuration');
  for (const [id, hash] of Object.entries(policies)) {
    if (!CONTROL_CATALOG.controls.some(control => control.id === id) || typeof hash !== 'string' || !/^[a-f0-9]{64}$/u.test(hash)) {
      throw new TypeError('Unknown control or invalid policy hash');
    }
  }
  const events = JSON.parse(verified.content);
  const controls = CONTROL_CATALOG.controls.map(control => {
    const hash = policies[control.id];
    let latest = null;
    let observations = 0;
    let enforcementObserved = false;
    if (hash) for (const event of events) {
      if (event.createdAt > end || event.policyDecision?.policy.contentHash !== hash ||
        !event.compliance.jurisdictions.includes(control.jurisdiction)) continue;
      enforcementObserved = true;
      const relevant = control.id === 'gdpr.minimisation' ? event.policyDecision.fields.length > 0 :
        event.operation?.kind === 'read' && event.operation?.phase === 'statement' && event.operation?.result === 'success';
      if (relevant) {
        if (!latest || event.createdAt > latest) latest = event.createdAt;
        if (event.createdAt >= start) observations++;
      }
    }
    return { id:control.id, configured:Boolean(hash), policyContentHash:hash ?? null, enforcementObserved,
      evidence:observations ? 'observed' : latest ? 'stale' : 'missing', observations, latest };
  });
  return deepFreeze({catalogVersion:CONTROL_CATALOG.version, legalReview:CONTROL_CATALOG.legalReview, since:start, asOf:end,
    manifest:verified.manifest, controls});
}
module.exports = { CONTROL_CATALOG, controlReport };
