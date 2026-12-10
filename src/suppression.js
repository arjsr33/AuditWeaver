'use strict';
const { AsyncLocalStorage } = require('node:async_hooks');
const {deepFreeze} = require('./validation');
const scope = new AsyncLocalStorage();

// The same sink may be attached to multiple loggers. Guard against recursive callbacks.
async function reportSuppression(sink, decision) {
  if (!sink) return;
  if (scope.getStore()) throw new Error('Recursive suppression evidence callback');
  const evidence = deepFreeze({kind:'policy_exclusion',policy:decision.policy,activationSequence:decision.activationSequence,
    ruleIds:[...decision.matchedRuleIds],reasonCode:'rule_exclusion'});
  try {
    const stored = await scope.run(true,()=>sink(evidence));
    if (stored!==true) throw new Error();
  } catch { throw Object.assign(new Error('Suppression evidence was not acknowledged'),{code:'AUDIT_SUPPRESSION_EVIDENCE_FAILED'}); }
}
function ensureOutsideSuppressionSink() {
  if (scope.getStore()) throw new Error('Recursive audit call from suppression sink');
}
module.exports={reportSuppression,ensureOutsideSuppressionSink};
