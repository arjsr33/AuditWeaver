'use strict';

// Run the unchanged 512-record quota workload under a repeatable CPU load.
// Busy workers have no access to the database, application records or credentials.
const { Worker } = require('node:worker_threads');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { availableParallelism } = require('node:os');
const { resolve } = require('node:path');

async function run() {
  const count = Number(process.env.AUDIT_BENCH_CPU_WORKERS ?? 2);
  if (process.env.AUDIT_INTEGRATION !== '1' || !Number.isSafeInteger(count) || count < 1 || count > 4) {
    throw new TypeError('Use an isolated database and 1–4 competing CPU workers');
  }
  const workers = [];
  let child;
  try {
    for (let i = 0; i < count; i++) {
      const worker = new Worker(`
        const {parentPort} = require('node:worker_threads');
        const data = new Uint32Array(4096);
        parentPort.postMessage('running');
        for (;;) for (let i = 0; i < data.length; i++) data[i] = Math.imul(data[i] + i, 31);
      `, {eval:true, env:{}});
      workers.push(worker);
      await once(worker, 'message');
    }
    child = spawn(process.execPath, [resolve(__dirname,'benchmark-capacity.js'), ...process.argv.slice(2)],
      { stdio:['ignore','pipe','inherit'], timeout:180000 });
    let output = '';
    child.stdout.on('data', chunk=>{output += chunk;});
    const [code] = await once(child,'close');
    const result = JSON.parse(output);
    console.log(JSON.stringify({cpuWorkers:count, availableParallelism:availableParallelism(), ...result},null,2));
    if (code !== 0 || !result.metBudget || !result.schemaRemoved) process.exitCode = 1;
  } finally {
    if (child && child.exitCode === null && !child.signalCode) child.kill();
    await Promise.all(workers.map(w=>w.terminate()));
  }
}
run().catch(()=>{console.error('Contention qualification failed. Check disposable fixtures and CPU worker count.');process.exitCode=1;});
