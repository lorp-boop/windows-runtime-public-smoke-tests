'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const guard = require('./path-guard.cjs');
const { runOwned } = require('./run-owned.cjs');
const manifestSha = 'f1bd07c8e9e856040d70ad2ce187028df351e64e2adfc1fa4b7a3a602a99640d';
const contractSha = '6b4c720a70c393bcbddd4b7520754266d63cf571a3809f398249392863e39e24';
const sha = data => crypto.createHash('sha256').update(data).digest('hex');

function need(ok, code) {
  if (!ok) throw Error(code);
}

async function runBuild(cfg) {
  const tag = /^public\.acfixture\.([a-f0-9]{32})$/.exec(cfg.appContainerName)?.[1];
  need(tag && /^[a-f0-9]{64}$/.test(cfg.nonce) && process.version === 'v24.22.3'
    && process.platform === 'win32' && process.arch === 'x64'
    && !process.env.NODE_OPTIONS && !process.env.NODE_PATH, 'NATIVE_GENERATION_SCOPE');
  const release = guard.ordinaryFile(cfg.allowed, path.join(cfg.allowed, 'release'));
  need(fs.readFileSync(release, 'utf8') === 'synthetic-complete', 'PRE_ADMISSION');
  const tree = guard.ordinaryDirectory(cfg.controls, path.join(cfg.controls, 'typert-import-' + tag));
  const manifest = guard.ordinaryFile(cfg.controls, path.join(cfg.controls, 'manifest.json'));
  const contractPath = guard.ordinaryFile(cfg.controls, path.join(cfg.controls, 'workspace-contract.json'));
  const contractBytes = fs.readFileSync(contractPath);
  need(guard.same(tree, cfg.diagnosticTools) && cfg.diagnosticSliceSha === manifestSha
    && sha(fs.readFileSync(manifest)) === manifestSha && sha(contractBytes) === contractSha
    && sha(fs.readFileSync(process.execPath)) === '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6',
  'NATIVE_GENERATION_SEAL');
  const contract = JSON.parse(contractBytes);
  const temp = guard.ordinaryDirectory(cfg.allowed, path.join(cfg.redirectRoot, 'Temp'));
  need(guard.same(temp, os.tmpdir()), 'TEMP_SCOPE');
  const cwd = path.join(temp, 'typert-import-lane-' + tag);
  fs.mkdirSync(cwd);
  guard.ordinaryDirectory(temp, cwd);
  const workspace = path.join(cwd, 'workspace');
  fs.mkdirSync(workspace);
  for (const [rel, text] of Object.entries(contract.files)) {
    need(rel.split('/').every(segment => /^[a-z][a-z0-9.-]*$/i.test(segment)), 'FIXTURE_PATH');
    const target = path.join(workspace, ...rel.split('/'));
    const parent = path.dirname(target);
    fs.mkdirSync(parent, { recursive: true });
    guard.ordinaryDirectory(workspace, parent);
    fs.writeFileSync(target, text, { flag: 'wx' });
  }
  const source = guard.ordinaryDirectory(tree, path.join(tree, 'source'));
  const fixture = guard.ordinaryFile(cfg.controls, path.join(cfg.controls, 'import-fixture.mjs'));
  const start = performance.now();
  const result = await runOwned(process.execPath,
    ['--preserve-symlinks', '--preserve-symlinks-main', '--max-old-space-size=4096',
      '--experimental-transform-types', fixture, source, cfg.nonce, contractPath],
    { cwd, timeout: 30000, maxBuffer: 16384 });

  const markers = [];
  for (const phase of contract.phases) {
    for (const state of ['BEGIN', 'DONE', 'FAILED']) {
      const at = path.join(cwd, phase.toLowerCase() + '-' + state.toLowerCase() + '.json');
      if (!fs.existsSync(at)) continue;
      const file = guard.ordinaryFile(temp, at);
      need(fs.lstatSync(file).size <= 1024, 'MARKER_LIMIT');
      markers.push(JSON.parse(fs.readFileSync(file, 'utf8')));
    }
  }
  const transport = result.error?.code === 'ETIMEDOUT' ? 'TIMEOUT'
    : (result.error || result.signal || !Number.isInteger(result.status) ? 'ERROR' : 'CLOSED');
  const status = Number.isInteger(result.status) && result.status >= 0 && result.status < 256 ? result.status : null;
  const receipt = { nonce: cfg.nonce, scope: 'SYNTHETIC_GENERATION', transport, status,
    ms: Math.round(performance.now() - start), stdoutEmpty: result.stdout === '', markers };
  fs.writeFileSync(path.join(cfg.allowed, 'minimal-generation-result.json'), JSON.stringify(receipt), { flag: 'wx' });
  return transport === 'CLOSED' && receipt.stdoutEmpty && (status === 0 || status === 41) ? 0 : 89;
}

module.exports = { runBuild };
