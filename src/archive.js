'use strict';
const {deepFreeze} = require('./validation');

// Host commits by a unique run identity. Only the host can resolve an ambiguous commit.
function bindArchive(exporter, destination) {
  if (!destination || typeof destination.begin!=='function') throw new TypeError('Archive requires a host destination');
  return async (request,runId) => {
    if (typeof runId!=='string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,99}$/u.test(runId)) throw new TypeError('Invalid archive identity');
    let writer,committing=false;
    try {
      const manifest=await exporter(request,async chunk=>{
        // The exporter authorizes and checks the entire prefix before the first callback.
        writer ??= await destination.begin(runId);
        if (!writer || !['write','commit','abort'].every(name=>typeof writer[name]==='function')) throw new Error();
        await writer.write(chunk);
      });
      committing=true;
      const receipt=await writer.commit(manifest);
      if (receipt?.sha256!==manifest.sha256 || receipt?.runId!==runId || typeof receipt?.objectVersion!=='string' ||
        !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/u.test(receipt.objectVersion)) throw new Error();
      return deepFreeze({runId,objectVersion:receipt.objectVersion,manifest});
    } catch {
      if (!committing && writer && typeof writer.abort==='function') {
        try {await writer.abort();}catch{/* Host expires any abandoned temporary object. */}
      }
      throw Object.assign(new Error(committing?'Reconcile the archive commit using the run ID':'Archive staging failed'),
        {code:committing?'AUDIT_ARCHIVE_UNKNOWN':'AUDIT_ARCHIVE_FAILED',runId});
    }
  };
}
module.exports={bindArchive};
