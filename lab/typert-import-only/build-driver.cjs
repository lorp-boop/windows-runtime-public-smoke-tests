'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const guard = require('./path-guard.cjs');
const { runOwned } = require('./run-owned.cjs');
const manifestSha = 'f1bd07c8e9e856040d70ad2ce187028df351e64e2adfc1fa4b7a3a602a99640d';
const sha = data => crypto.createHash('sha256').update(data).digest('hex');

function need(ok, code) {
  if (!ok) throw Error(code);
}

async function runBuild(cfg) {
  const tag = /^public\.acfixture\.([a-f0-9]{32})$/.exec(cfg.appContainerName)?.[1];
  need(tag && /^[a-f0-9]{64}$/.test(cfg.nonce) && process.version === 'v24.22.3'
    && process.platform === 'win32' && process.arch === 'x64'
    && !process.env.NODE_OPTIONS && !process.env.NODE_PATH, 'NATIVE_IMPORT_SCOPE');
  const release = guard.ordinaryFile(cfg.allowed, path.join(cfg.allowed, 'release'));
  need(fs.readFileSync(release, 'utf8') === 'synthetic-complete', 'PRE_ADMISSION');
  const tree = guard.ordinaryDirectory(cfg.controls, path.join(cfg.controls, 'typert-import-' + tag));
  const sealed = guard.ordinaryFile(cfg.controls, path.join(cfg.controls, 'manifest.json'));
  need(guard.same(tree, cfg.diagnosticTools) && cfg.diagnosticSliceSha === manifestSha
    && sha(fs.readFileSync(sealed)) === manifestSha
    && sha(fs.readFileSync(process.execPath)) === '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6',
  'NATIVE_IMPORT_SEAL');
  const temp = guard.ordinaryDirectory(cfg.allowed, path.join(cfg.redirectRoot, 'Temp'));
  need(guard.same(temp, os.tmpdir()), 'TEMP_SCOPE');
  const cwd = path.join(temp, 'typert-import-lane-' + tag);
  fs.mkdirSync(cwd);
  const entry = guard.ordinaryFile(tree, path.join(tree, 'source/scripts/generate-typert.ts'));
  const fixture = guard.ordinaryFile(cfg.controls, path.join(cfg.controls, 'import-fixture.mjs'));
  const start = performance.now();
  const result = await runOwned(process.execPath,
    ['--preserve-symlinks', '--preserve-symlinks-main', '--max-old-space-size=4096',
      '--experimental-transform-types', fixture, entry, cfg.nonce],
    { cwd, timeout: 30000, maxBuffer: 16384 });
  const markers = [];
  for (const name of ['before.json', 'after.json', 'error.json']) {
    const at = path.join(cwd, name);
    if (!fs.existsSync(at)) continue;
    const file = guard.ordinaryFile(temp, at);
    need(fs.lstatSync(file).size <= 1024, 'MARKER_LIMIT');
    markers.push(JSON.parse(fs.readFileSync(file, 'utf8')));
  }
  const transport = result.error?.code === 'ETIMEDOUT' ? 'TIMEOUT'
    : (result.error || result.signal || !Number.isInteger(result.status) ? 'ERROR' : 'CLOSED');
  const status = Number.isInteger(result.status) && result.status >= 0 && result.status < 256 ? result.status : null;
  const stdoutEmpty = result.stdout === '';
  const bootCodes = new Set(['EPERM', 'EACCES', 'ENOENT', 'ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND',
    'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX', 'ERR_UNKNOWN_FILE_EXTENSION', 'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING',
    'ERR_PACKAGE_PATH_NOT_EXPORTED', 'ERR_INVALID_PACKAGE_CONFIG', 'ERR_INVALID_MODULE_SPECIFIER']);
  const stderrCodes = String(result.stderr || '').match(/\b(?:ERR_[A-Z_]{4,64}|MODULE_NOT_FOUND|EPERM|EACCES|ENOENT)\b/g) || [];
  const startupCode = !markers.length && status !== 0 ? (stderrCodes.find(code => bootCodes.has(code)) || null) : null;
  const receipt = { nonce: cfg.nonce, scope: 'NATIVE_IMPORT_ONLY', transport, status,
    ms: Math.round(performance.now() - start), markers, startupCode, stdoutEmpty };
  fs.writeFileSync(path.join(cfg.allowed, 'native-import-result.json'), JSON.stringify(receipt), { flag: 'wx' });
  return transport === 'CLOSED' && stdoutEmpty && (status === 0 || status === 41) ? 0 : 89;
}

module.exports = { runBuild };
