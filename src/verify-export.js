'use strict';
const { optionsFor } = require('./options');
const {createHash} = require('node:crypto');
const {verifyChain,canonicalStringify} = require('./integrity');
const {snapshotJson} = require('./validation');

function decodedRows(content,format) {
  if (format==='json') return JSON.parse(content);
  const lines=content.split('\r\n');
  if (lines.shift()!=='event_json' || lines.pop()!=='' || lines.length>10000) throw new Error();
  return lines.map(line=>{
    if (line[0]!=='"' || line.at(-1)!=='"') throw new Error();
    const inner=line.slice(1,-1);
    if (inner.replaceAll('""','').includes('"')) throw new Error();
    return JSON.parse(inner.replaceAll('""','"'));
  });
}

const MANIFEST_KEYS = ['bytes', 'checkpoint', 'count', 'format', 'policies', 'sha256', 'streamId', 'tenantId', 'version'];
const CHECKPOINT_KEYS = ['hash', 'sequence', 'streamId'];

function hasExactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Object.keys(value).sort();
  return keys.length === expected.length && keys.every((key, index) => key === expected[index]);
}

function verifyExport(content,rawManifest,options = {}) {
  const {keys,expectedCheckpoint,tenantId} = optionsFor(options,['keys', 'expectedCheckpoint', 'tenantId'],'Export verification');
  function invalid(reason){return Object.freeze({valid:false,reason});}
  if (typeof content!=='string' || Buffer.byteLength(content)>16*1024*1024) return invalid('invalid_size');
  try {
    const manifest=snapshotJson(rawManifest,{maxBytes:2*1024*1024,rejectUnsafeKeys:true});
    if (!hasExactKeys(manifest, MANIFEST_KEYS) || !hasExactKeys(manifest.checkpoint, CHECKPOINT_KEYS) ||
      !Array.isArray(manifest.policies) ||
      !['csv','json'].includes(manifest.format) || manifest.version!==1 || !Number.isSafeInteger(manifest.count) ||
      manifest.count<1 || manifest.count>10000 || !tenantId || manifest.tenantId!==tenantId ||
      manifest.streamId!==expectedCheckpoint?.streamId || manifest.count!==expectedCheckpoint?.sequence ||
      manifest.checkpoint?.hash!==expectedCheckpoint?.hash || manifest.checkpoint?.sequence!==manifest.count ||
      manifest.checkpoint?.streamId!==manifest.streamId || manifest.bytes!==Buffer.byteLength(content) ||
      manifest.sha256!==createHash('sha256').update(content).digest('hex')) return invalid('manifest_mismatch');
    const rows=decodedRows(content,manifest.format);
    if (!Array.isArray(rows) || rows.length!==manifest.count || rows.some(row=>row?.tenantId!==tenantId)) return invalid('scope_mismatch');
    const verified=verifyChain(rows,keys,{expectedCheckpoint});
    if (!verified.valid) return invalid(verified.reason);
    const policies=new Map();
    for(const row of rows) if(row.policyDecision?.policy) policies.set(row.policyDecision.policy.contentHash,row.policyDecision.policy);
    if(canonicalStringify(manifest.policies)!==canonicalStringify([...policies.values()])) return invalid('policy_mismatch');
    return Object.freeze({valid:true,checked:verified.checked});
  } catch { return invalid('invalid_export'); }
}
module.exports={verifyExport};
