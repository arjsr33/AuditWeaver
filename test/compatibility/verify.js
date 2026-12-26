'use strict';

// Copy the lock and consumer into an unrelated directory so neither npm self-
// references nor the checkout's node_modules can supply the package under test.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const root = resolve(__dirname, '../..');
const { dependencies } = require('./package.json');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const flags = ['--ignore-scripts', '--no-fund', '--no-audit'];
const postgres = process.argv[2] === '--postgres';
assert(process.argv.length === 2 || (postgres && process.argv.length === 4),
  'Use npm run test:compat or npm run test:compat -- --postgres /path/to/package.tgz');
const temp = mkdtempSync(join(tmpdir(), 'aw-compat-'));
const run = (cmd, args) => execFileSync(cmd, args, { cwd: temp, stdio: 'inherit', timeout: 180000 });
try {
  for (const file of ['package.json', 'package-lock.json', 'consumer.mjs']) {
    copyFileSync(join(__dirname, file), join(temp, file));
  }
  const archive = postgres ? resolve(process.argv[3]) : join(temp, JSON.parse(execFileSync(npm,
    ['pack', '--ignore-scripts', '--json', '--pack-destination', temp], { cwd: root, encoding: 'utf8' }))[0].filename);
  run(npm, ['ci', '--prefer-offline', ...flags]);
  run(npm, ['install', '--offline', '--no-save', ...flags, archive]);
  const installed = name => join(temp, 'node_modules', name);
  const manifest = name => JSON.parse(readFileSync(join(installed(name), 'package.json'), 'utf8'));
  assert.equal(manifest('auditweaver').version, require('../../package.json').version);
  for (const [alias, spec] of Object.entries(dependencies)) {
    const { name, version } = manifest(alias);
    assert.equal('npm:' + name + '@' + version, spec);
    console.log('Testing published ' + name + '@' + version);
    // The published example must import the candidate, not the old package itself.
    const example = join(temp, alias + '-quickstart.mjs');
    copyFileSync(join(installed(alias), 'examples/open-source-quickstart.mjs'), example);
    const result = JSON.parse(execFileSync(process.execPath, [example], { cwd: temp, encoding: 'utf8' }));
    assert.equal(result.records, 1);
    assert.match(result.sha256, /^[0-9a-f]{64}$/u);
  }
  run(process.execPath, ['--test', 'consumer.mjs']);

  // Compile identical call sites against each release and the installed candidate.
  const sample = readFileSync(join(__dirname, 'consumer.ts'), 'utf8');
  for (const name of [...Object.keys(dependencies), 'auditweaver']) {
    const additions = name.startsWith('aw-0-0-') ? '' : readFileSync(join(__dirname, 'transactional.ts'), 'utf8');
    const source = sample.replaceAll("'auditweaver'", "'" + name + "'");
    if (additions) {
      for (const kind of ['cts', 'mts']) writeFileSync(join(temp, name + '-tx.' + kind),
        additions.replaceAll("'auditweaver'", "'" + name + "'"));
    }
    for (const kind of ['cts', 'mts']) writeFileSync(join(temp, name + '.' + kind), source);
  }
  writeFileSync(join(temp, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { noEmit: true, strict: true, target: 'ES2022', module: 'NodeNext',
      moduleResolution: 'NodeNext', types: [], lib: ['ES2022'], skipLibCheck: false },
    include: ['*.cts', '*.mts']
  }));
  run(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '-p', temp]);
  console.log('Strict CommonJS and ESM TypeScript consumers passed');

  if (postgres) {
    for (const alias of Object.keys(dependencies)) {
      run(process.execPath, [join(root, 'scripts/verify-outbox-upgrade.js'), installed(alias), installed('auditweaver')]);
    }
  }
} finally {
  rmSync(temp, { recursive: true, force: true });
}
