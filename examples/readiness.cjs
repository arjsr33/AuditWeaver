'use strict';

const { runAuditWorker } = require('auditweaver');

// Copy into trusted host code. Pass checkPostgresReadiness or the equivalent
// for your engine, with the same database, table names and role as the caller.
// Storage options exclude worker secrets. PostgreSQL uses { client, schemaName }.
async function probeRole(role, checkReadiness, storage, worker) {
  const state = await checkReadiness({ ...storage, strictSchema: true });
  const reachable = state.reachable === true;
  const checked = reachable && state.schemaChecked === true;
  switch (role) {
    case 'writer': return { ...state, ready: checked && state.writeReady === true };
    case 'reader': return { ...state, ready: checked && state.readReady === true };
    // Capture only writes the outbox. Audit-table shape is a delivery concern.
    case 'producer': return { ...state, ready: reachable && state.captureReady === true };
    case 'snapshot': return { ...state, ready: checked && state.readReady === true && state.snapshotReady === true };
    case 'delivery': {
      // Configure registryCompatibility: 'strict' or registry-only mode.
      const local = await worker.health();
      const { registryReady, registryStatus, registryChecked, code } = local;
      return { ...state, registryReady, registryStatus, registryChecked, code,
        ready: checked && state.workerReady === true && local.ready === true && registryReady === true };
    }
    default: throw new TypeError('Unknown readiness role');
  }
}

// Use at startup, outside high-frequency process liveness probes.
// The loop performs its own health check. The caller still owns shutdown.
async function startDelivery(checkReadiness, storage, worker, loopOptions) {
  const status = await probeRole('delivery', checkReadiness, storage, worker);
  if (!status.ready) throw new Error('Audit delivery is not ready');
  return runAuditWorker(worker, loopOptions);
}

module.exports = { probeRole, startDelivery };
