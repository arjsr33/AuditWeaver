#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { types } = require('node:util');
const api = require('../src');
const pkg = require('../package.json');

const schemas = new Map([
  ['postgres', api.buildPostgresSchema], ['mysql', api.buildMySqlSchema],
  ['mariadb', api.buildMariaDbSchema], ['mssql', api.buildMsSqlSchema], ['outbox',api.buildPostgresOutboxSchema], ['lifecycle',api.buildPostgresLifecycleSchema], ['policy',api.buildPostgresPolicySchema], ['worker',api.buildPostgresOutboxWorkerSchema]
]);
for(const [engine,name] of Object.entries({mysql:'MySql',mariadb:'MariaDb',mssql:'MsSql'})) {
  for(const [part,suffix] of Object.entries({outbox:'Outbox',worker:'OutboxWorker',policy:'Policy',lifecycle:'Lifecycle'})) {
    schemas.set(engine+'-'+part,api['build'+name+suffix+'Schema']);
  }
}
const usage = 'auditweaver init | doctor | coverage | verify <content> <manifest.json> <trust.cjs> | config check <trusted-config.cjs> | policy check <policy.json> | health <trusted-probe.cjs> | schema check <trusted-health-probe.cjs> | schema <postgres|mysql|mariadb|mssql|outbox|worker|lifecycle|policy>' +
  '\n  schema <mysql|mariadb|mssql>-<outbox|worker|policy|lifecycle>' +
  '\n  schema migrate-outbox [--schema NAME] [--outbox-table NAME] [--progress-table NAME]' +
  '\n  schema migrate-lifecycle [--schema NAME] [--registry-table NAME] [--lock-timeout-ms MS]' +
  '\n  Migration commands print PostgreSQL v1 to v2 SQL only. Both accept --from-version 1.';

function migration(target, args) {
  const outbox = target === 'migrate-outbox';
  const fields = new Map([
    ['--schema', 'schemaName'],
    ...(outbox ? [['--outbox-table', 'outboxTableName'], ['--progress-table', 'progressTableName']]
      : [['--registry-table', 'registryTable'], ['--lock-timeout-ms', 'lockTimeoutMs']]),
    ['--from-version', 'fromVersion']
  ]);
  const options = {};
  for (let i = 0; i < args.length; i += 2) {
    const key = fields.get(args[i]);
    const value = args[i + 1];
    if (!key || !value || Object.hasOwn(options, key)) throw new Error('usage');
    if (key === 'fromVersion' || key === 'lockTimeoutMs') {
      if (!/^[1-9][0-9]{0,4}$/u.test(value)) throw new Error('usage');
      options[key] = Number(value);
    } else options[key] = value;
  }
  const build = outbox ? api.buildPostgresOutboxMigration : api.buildPostgresLifecycleMigration;
  return 'BEGIN ISOLATION LEVEL READ COMMITTED;\n' + build({ fromVersion: 1, ...options }) + '\nCOMMIT;';
}

function readBounded(file,maxBytes) {
  const fd=fs.openSync(file,fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const stat=fs.fstatSync(fd);
    if (!stat.isFile() || stat.size>maxBytes) throw new Error('Invalid file');
    const buffer=Buffer.alloc(stat.size+1);
    let size=0;
    while (size<buffer.length) {
      const read=fs.readSync(fd,buffer,size,buffer.length-size,size);
      if (!read) break;
      size+=read;
    }
    if (size!==stat.size) throw new Error('File changed');
    return buffer.toString('utf8',0,size);
  } finally {fs.closeSync(fd);}
}
// Read only data properties. Never copy a probe object, accessor, arbitrary error code or column list.
function schemaReport(health) {
  if (!health || typeof health !== 'object' || types.isProxy(health)) throw new Error('Invalid schema probe result');
  const read = name => Object.getOwnPropertyDescriptor(health, name)?.value;
  const ready = read('ready');
  if (typeof ready !== 'boolean') throw new Error('Invalid schema probe result');
  const report = { ready };
  for (const flag of ['schemaReadable', 'reachable', 'tablePresent', 'readable', 'writable', 'identityKeys',
    'readReady', 'writeReady', 'captureReady', 'workerReady', 'snapshotReady', 'schemaChecked', 'registryReady']) {
    const value = read(flag);
    if (typeof value === 'boolean') report[flag] = value;
  }
  for (const kind of ['missing', 'incompatible']) {
    const columns = read(kind + 'Columns');
    if (!types.isProxy(columns) && Array.isArray(columns)) report[kind + 'ColumnCount'] = columns.length;
  }
  const status = read('registryStatus');
  if (['compatible', 'incompatible', 'incomplete', 'unchecked'].includes(status)) report.registryStatus = status;
  const checked = read('registryChecked');
  if (Number.isSafeInteger(checked) && checked >= 0 && checked <= 1000000) report.registryChecked = checked;
  const code = read('code');
  if (['AUDIT_WORKER_REGISTRY_MISMATCH', 'AUDIT_WORKER_REGISTRY_INCOMPLETE', 'AUDIT_WORKER_POLICY_NOT_READY'].includes(code)) {
    report.code = code;
  }
  return report;
}

async function run(args) {
  const [command, engine] = args;
  if (command === 'schema' && ['migrate-outbox', 'migrate-lifecycle'].includes(engine)) {
    return migration(engine, args.slice(2));
  }
  if (command === 'schema' && engine === 'check' && args.length === 3 && path.extname(args[2]) === '.cjs') {
    const probe = require(path.resolve(args[2]));
    if (typeof probe !== 'function') throw new Error('Invalid probe');
    const report = schemaReport(await probe());
    if (!report.ready) process.exitCode = 1;
    return report;
  }
  if (command === 'schema' && args.length === 2 && schemas.has(engine)) return schemas.get(engine)();
  if (command==='config' && engine==='check' && args.length===3 && path.extname(args[2])==='.cjs') {
    const factory=require(path.resolve(args[2]));
    const transport=new api.MemoryAuditTransport();
    const options=await factory(transport,require('node:crypto').randomBytes(32));
    if (!options || options.transport!==transport) throw new Error('Config check requires an injected test transport');
    const allowed=new Set(['transport','integrityKey','pseudonymizationKey','pseudonymScope','privacyKeyId','policyRegistry','suppressionSink','serviceName','environment',
      'tenantId','keyId','jurisdictions','redaction','retentionPolicies','retentionSchedule','now','captureRawRequestIdentifiers','maxEventBytes','maxPending']);
    if (Reflect.ownKeys(options).some(key=>!allowed.has(key))) throw new Error('Unknown logger option');
    const logger=api.createAuditLogger(options);
    await logger.close();
    return {valid:true,scope:'logger construction with injected test transport'};
  }
  if (command==='verify' && args.length===4 && path.extname(args[3])==='.cjs') {
    const options=await require(path.resolve(args[3]))();
    const verified=api.verifyExport(readBounded(args[1],16*1024*1024),JSON.parse(readBounded(args[2],2*1024*1024)),options);
    if (!verified.valid) process.exitCode=1;
    return verified;
  }
  if (command === 'policy' && engine === 'check' && args.length === 3) {
    const raw=JSON.parse(readBounded(args[2],262144));
    const policy = api.createPolicyRegistry().register(raw);
    return {valid:true,contentHash:policy.contentHash,rules:policy.rules.length};
  }
  if (command === 'health' && args.length === 2 && path.extname(engine) === '.cjs') {
    // Explicitly selected host code authenticates the probe tenant and owns its client lifecycle.
    const probe = require(path.resolve(engine));
    if (typeof probe !== 'function') throw new Error('Invalid probe');
    const ready = await probe() === true;
    if (!ready) process.exitCode = 1;
    return {ready,scope:'host-supplied probe'};
  }
  if (args.length === 0 || (args.length === 1 && command === '--help')) return usage;
  if (args.length !== 1) throw new Error('usage');
  if (command === 'doctor') {
    const nodeBaselineMet = Number(process.versions.node.split('.')[0]) >= 22;
    if (!nodeBaselineMet) process.exitCode = 1;
    return { package: pkg.name, version: pkg.version, node: process.versions.node, nodeBaselineMet,
      storageConnection: 'unchecked', adapterContract: api.ADAPTER_CONTRACT_VERSION };
  }
  if (command === 'coverage') return { scope: 'package declarations', storage: ['postgres','mysql','mariadb','mssql','mongodb','memory'],
    frameworkHooks:['express: finish or aborted close','fastify: onResponse','nest: HTTP handler termination'],
    sourceHooks:{prisma:'6.19.3 selected model operations',mongodb:'7.10.0 selected collection methods'},
    sourceOperations: require('../src/instrumentation/coverage.json'),
    applicationObservation: 'unmeasured', gaps: ['alternate clients', 'external processes', 'unregistered routes'] };
  if (command === 'init') {
    // Generate a reviewable factory. Client credentials and the signing key come from the host.
    fs.writeFileSync('auditweaver.config.cjs', `'use strict';
/** @param {import('auditweaver').AuditTransport} transport @param {import('auditweaver').AuditLoggerOptions['integrityKey']} integrityKey */
module.exports = function auditOptions(transport, integrityKey) {
  return { serviceName: 'my-service', transport, integrityKey, jurisdictions: [] };
};
`, {flag: 'wx', mode: 0o600});
    return {created: 'auditweaver.config.cjs'};
  }
  throw new Error('usage');
}
run(process.argv.slice(2)).then(result => {
  console.log(typeof result === 'string' ? result : JSON.stringify(result, null, 2));
}, error => {
  console.error(process.argv[2] === 'init' && error?.code === 'EEXIST' ? 'Configuration already exists. No file was replaced.' : 'Command failed. Usage: ' + usage);
  process.exitCode = 1;
});
