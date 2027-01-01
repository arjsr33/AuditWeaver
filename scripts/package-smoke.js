'use strict';
const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const root = path.resolve(__dirname, '..');
const temp = mkdtempSync(path.join(tmpdir(), 'auditweaver-package-'));
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const run = (command, args, cwd = temp) => execFileSync(command, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
try {
  const packed = require('./pack').packPackage(temp);
  assert.equal(packed.name, 'auditweaver');
  if (/^\d+\.\d+\.\d+$/u.test(packed.version)) {
    require('./check-supply-chain').checkPublicFiles(packed.files.map(file => file.path));
  }
  assert(packed.files.some((file) => file.path === 'types/index.d.ts'));
  assert(packed.files.some((file) => file.path === 'types/index.d.mts'));
  for (const { path: name } of packed.files) {
    assert(!/(^|\/)(node_modules|test|\.env|\.github)(\/|$)/u.test(name), `Unexpected package file: ${name}`);
    assert(/^(bin\/auditweaver\.js$|src\/|types\/|examples\/|docs\/|package.json$|README.md$|LICENSE$|CHANGELOG.md$|SECURITY.md$|CONTRIBUTING.md$)/u.test(name), `File outside allowlist: ${name}`);
  }
  writeFileSync(path.join(temp, 'package.json'), '{"private":true}\n');
  const generatedTarball = path.join(temp, packed.filename);
  const installTarball = process.argv[2] ? path.resolve(root, process.argv[2]) : generatedTarball;
  const digest = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
  assert.equal(digest(installTarball), digest(generatedTarball), 'Provided tarball must exactly match the reviewed source package');
  execFileSync(process.execPath, [path.join(root, 'node_modules/publint/src/cli.js'), installTarball, '--strict'],
    {cwd:temp,stdio:'inherit'});
  run(npm, ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', installTarball]);
  const installed = JSON.parse(readFileSync(path.join(temp, 'node_modules/auditweaver/package.json')));
  assert.equal(installed.version, packed.version, 'Installed manifest must match the pack report');
  const lock = JSON.parse(readFileSync(path.join(temp, 'package-lock.json')));
  assert.deepEqual(Object.keys(lock.packages).sort(), ['', 'node_modules/auditweaver'], 'Unexpected dependency in a core-only install');
  assert(!installed.dependencies || !Object.keys(installed.dependencies).length);
  for (const lifecycle of ['preinstall', 'install', 'postinstall', 'prepare']) assert(!installed.scripts?.[lifecycle]);
  const paths = ['core','postgres','mysql','mariadb','mssql','mongodb','express','fastify','nest','prisma','testing','http'];
  assert.deepEqual(Object.keys(installed.exports).sort(), ['.', './package.json', ...paths.map(p => './' + p)].sort());
  const declarations = run(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import {createRequire} from 'node:module';
    const require = createRequire(import.meta.url);
    const root = require('auditweaver');
    assert.equal(require('auditweaver/package.json').version, ${JSON.stringify(packed.version)});
    assert.throws(() => require('auditweaver/src/index.js'), {code:'ERR_PACKAGE_PATH_NOT_EXPORTED'});
    const covered = new Set();
    for (const path of ${JSON.stringify(paths)}) {
      const name = 'auditweaver/' + path;
      const cjs = require(name), esm = await import(name);
      assert.equal(cjs, esm.default);
      const keys = Object.keys(cjs).sort();
      assert(keys.length);
      assert.deepEqual(Object.keys(esm).filter(k => k !== 'default').sort(), keys);
      for (const key of keys) {
        assert.equal(esm[key], cjs[key]);
        assert.notEqual(cjs[key], undefined, key);
        if (!['testing','http'].includes(path)) {
          assert.equal(cjs[key], root[key]);
          assert(!covered.has(key));
          covered.add(key);
        }
      }
      console.log("import * as " + path + " from '" + name + "';");
      console.log("const " + path + "Keys: Record<Exclude<keyof typeof " + path + ", 'default'>, true> = {" +
        keys.map(k => k + ": true").join(",") + "};");
      for (const key of keys) console.log("void " + path + "." + key + ";");
    }
    assert.deepEqual([...covered].sort(), Object.keys(root).sort());
  `]);
  const result = run(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { randomBytes } from 'node:crypto';
    import { createRequire } from 'node:module';
    import * as esm from 'auditweaver';
    const cjs = createRequire(import.meta.url)('auditweaver');
    for (const name of ['resolveOutboxEventDefinition','runAuditWorker','summarizeQuarantine','computeAuditPseudonym','createPostgresOutbox','createPostgresOutboxWorker','createPostgresLifecycle','createPostgresPolicyHistory',
      'registerFastifyAudit','createNestAuditInterceptor','createPrismaAuditExtension','observeMongoCollection','prepareSelectedChanges','projectAuditError','createCoverageRegistry']) assert.equal(typeof cjs[name],'function');
    for (const engine of ['MySql','MariaDb','MsSql','MongoDb']) {
      for (const suffix of ['Outbox','PolicyHistory','TransactionSigner','OutboxWorker','Lifecycle']) {
        assert.equal(typeof cjs['create'+engine+suffix],'function');
      }
      for (const label of ['check'+engine+'Readiness','verify'+engine+'Snapshot','createPolicyBound'+engine+'Outbox',
        'create'+engine+'OutboxPolicyResolver','validate'+engine+'AuditConfig','capture'+engine+'ContinuityReference',
        'compare'+engine+'ContinuityReferences']) assert.equal(typeof esm[label],'function');
      if (engine!=='MongoDb') for (const part of ['Outbox','OutboxWorker','Policy','Lifecycle']) {
        assert.match(esm['build'+engine+part+'Schema'](),/CREATE TABLE/);
      }
    }
    assert.deepEqual(Object.keys(esm).filter(k => k !== 'default').sort(), Object.keys(cjs).sort());
    for (const api of [cjs, esm]) {
      const key = randomBytes(32);
      const timings = api.createAuditTimings();
      const factory = api.createAuditLoggerFactory({integrityKey:key,timings});
      const sample = factory.create(new api.MemoryAuditTransport());
      assert.equal(api.inspectAuditCapacity(sample).metrics.pending.used,0);
      assert.equal(api.inspectAuditCapacity(api.createPolicyRegistry({maxRules:300})).kind,'policy');
      const signed = await sample.log({eventType:'smoke.capacity'});
      assert(api.verifyEvent(signed,key));
      assert.equal(timings.snapshot().append.count,1);
      await sample.close();
      const logger = api.createAuditLogger({ integrityKey: key, transport: new api.MemoryAuditTransport() });
      assert.equal(api.inspectAdapter(logger.transport, 'storage').kind, 'storage');
      const privateLog = api.createAuditLogger({integrityKey:randomBytes(32), transport:new api.MemoryAuditTransport(),
        redaction:{scrubSecretValues:true}});
      const scrubbed = await privateLog.log({eventType:'test',metadata:{note:'Bearer synthetic-placeholder'}});
      assert.equal(scrubbed.metadata.note,'[REDACTED]');
      const context = api.createAuditContext();
      const bound = context.bind(logger);
      await context.run({ tenantId: 'tenant-01', actor: {type: 'service', id: 'test'}, correlationId: 'req-01' }, async () => {
        await bound.log({eventType:'operation.attempt', operation:{kind:'update',phase:'attempt',result:'unknown',occurredAt:new Date()}});
        const authorized = context.bind(logger, {authorize: () => true, accessAudit: {logger:privateLog,
          operatorRef: () => '13aa8c17-ddc1-4549-9850-0aed3d11cc34'}});
        assert.equal((await authorized.query()).length,1);
        assert.equal(privateLog.transport.records.at(-1).outcome.result,'success');
        await privateLog.close();
        const [entry] = await bound.query();
        assert.equal(entry.operation.phase,'attempt');
        assert.equal(entry.correlationId, 'req-01');
        assert(api.verifyEvent(entry, key));
      });
      const event = await logger.log({eventType: 'package.installed'});
      assert.equal(event.outcome.result, 'unknown');
      const explicit = await logger.log({eventType: 'package.verified', outcome: {result: 'success'}});
      assert.equal(explicit.outcome.result, 'success');
      assert(api.verifyEvent(event, key));
      assert(api.verifyChain(await logger.query({streamId: logger.streamId}), key).valid);
      await logger.close();
    }
    console.log('Packed CJS/ESM consumer checks passed');
  `]);
  const quickstart = JSON.parse(run(process.execPath, [path.join(temp, 'node_modules/auditweaver/examples/open-source-quickstart.mjs')]));
  assert.equal(quickstart.records, 1);
  assert.match(quickstart.sha256, /^[a-f0-9]{64}$/u);
  const readme = readFileSync(path.join(temp, 'node_modules/auditweaver/README.md'), 'utf8');
  const example = readme.split('## Quick start\n')[1]?.split('```js\n')[1]?.split('```')[0];
  assert(example, 'Expected an executable README quick start');
  const startup = "process.env.AUDIT_INTEGRITY_KEY = require('node:crypto').randomBytes(32).toString('base64');\n";
  assert.match(run(process.execPath, ['--input-type=commonjs', '-e', startup + example]).trim(), / true$/u);
  for (const target of ['migrate-outbox', 'migrate-lifecycle']) {
    const sql = run(npm, ['exec', '--offline', '--', 'auditweaver', 'schema', target, '--schema', 'example']);
    assert.match(sql, /^BEGIN ISOLATION LEVEL READ COMMITTED;\n[\s\S]+"example"\.[\s\S]+COMMIT;\s*$/u);
  }
  const cli = (...args) => JSON.parse(run(npm, ['exec', '--offline', '--', 'auditweaver', ...args]));
  const doctor = cli('doctor');
  assert.equal(doctor.version, packed.version);
  assert.equal(doctor.storageConnection, 'unchecked');
  assert.equal(cli('init').created, 'auditweaver.config.cjs');
  assert.equal(cli('config', 'check', 'auditweaver.config.cjs').valid, true);
  assert.equal(cli('coverage').applicationObservation, 'unmeasured');
  const runtimeNames = Object.keys(require(path.join(temp, 'node_modules/auditweaver'))).sort();
  const types = declarations + `import { computeAuditPseudonym, createAuditContext, inspectAdapter, type DeliveryAdapter, type InstrumentationAdapter, createAuditLogger, MemoryAuditTransport, verifyEvent } from 'auditweaver';
type ActualName = ${runtimeNames.map(name => JSON.stringify(name)).join(' | ')};
type DeclaredName = Exclude<keyof typeof import('auditweaver'), 'default'>;
type ExpectNever<T extends never> = T;
type MissingDeclaration = ExpectNever<Exclude<ActualName, DeclaredName>>;
type MissingImplementation = ExpectNever<Exclude<DeclaredName, ActualName>>;
declare const secret: string;
const lookup: string = computeAuditPseudonym('opaque', { integrityKey: secret, purpose: 'actor' });
const logger = createAuditLogger({transport: new MemoryAuditTransport(), integrityKey: secret});
// @ts-expect-error a plain byte array is not a Node Buffer
createAuditLogger({transport: new MemoryAuditTransport(), integrityKey: new Uint8Array(32)});
const storage = inspectAdapter(logger.transport, 'storage');
const ack: 'volatile'|'backend-dependent' = storage.capabilities.acknowledgement;
declare const delivery: DeliveryAdapter<string>;
declare const source: InstrumentationAdapter<number>;
source.start(async value => { await delivery.deliver(value.toString()); });
const bound = createAuditContext().bind(logger);
// @ts-expect-error a bound query cannot supply the tenant
bound.query({tenantId:'other'});
// @ts-expect-error commit requires a transaction id
bound.log({eventType:'op',operation:{kind:'create',phase:'commit',result:'success',occurredAt:new Date()}});
logger.log({eventType:'typed.event', outcome:{result:'unknown'}}).then(event => verifyEvent(event, secret));
// @ts-expect-error result is a constrained vocabulary
logger.log({eventType:'typed.invalid', outcome:{result:'committed'}});
// @ts-expect-error eventType is required
logger.log({});
`;
  writeFileSync(path.join(temp, 'consumer.cts'), types);
  writeFileSync(path.join(temp, 'consumer.mts'), types + "import api from 'auditweaver';\nvoid api.createAuditLogger;\n");
  writeFileSync(path.join(temp, 'tsconfig.json'), JSON.stringify({ compilerOptions: {
    strict: true, noEmit: true, target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext',
    types: [], lib: ['ES2022'], skipLibCheck: false, allowJs: true, checkJs: true
  }, include: ['consumer.cts', 'consumer.mts', 'auditweaver.config.cjs'] }));
  run(process.execPath, [path.join(root, 'node_modules/typescript/bin/tsc'), '-p', path.join(temp, 'tsconfig.json')]);
  process.stdout.write(result);
  console.log(`Packed CLI and isolated strict TypeScript consumers passed; ${packed.files.length} allowlisted files, ${packed.size} compressed bytes`);
} finally {
  rmSync(temp, { recursive: true, force: true });
}
