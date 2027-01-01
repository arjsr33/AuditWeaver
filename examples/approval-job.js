'use strict';
// The host loads an immutable, authorized command from durable storage by
// job ID. Preserve its transaction ID, intent and tenant on every redelivery.
function createApprovalJob({outbox, loadAuthorizedCommand}) {
  const pending = new Set();
  let stopping = false;
  async function execute(jobId) {
    const command = await loadAuthorizedCommand(jobId);
    if (!command?.tenantId || !command.actor?.id || !command.intent?.resourceId) {
      throw new Error('Missing trusted job identity or document');
    }
    // Preserve unknown outcomes for reconciliation. Never invent another ID.
    return outbox.transaction(command, async tx => {
      const result = await tx.query(
        "UPDATE app_documents SET status='approved' WHERE tenant_id=$1 AND id=$2 AND status='pending'",
        [command.tenantId, command.intent.resourceId]);
      if (result.rowCount !== 1) throw new Error('Document unavailable');
    });
  }
  return {
    async run(jobId) {
      if (stopping || pending.size >= 16) throw new Error('Job intake paused');
      const task = execute(jobId);
      pending.add(task);
      try { return await task; }
      finally { pending.delete(task); }
    },
    async stop(timeoutMs = 5000) {
      stopping = true;
      let timer;
      try {
        return await Promise.race([Promise.allSettled([...pending]).then(() => true),
          new Promise(resolve => { timer = setTimeout(() => resolve(false), timeoutMs); })]);
      } finally { clearTimeout(timer); }
    }
  };
}
module.exports = {createApprovalJob};
