'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { pathToFileURL } = require('node:url');
const { Worker } = require('node:worker_threads');
const key = Symbol.for('public.typert.diagnostic.v1');
const nodeSha = '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6';
const mono = /^public\.acfixture\.[a-f0-9]{32}$/;
const codes = new Set(['EPERM', 'EACCES', 'ENOENT', 'ELOOP', 'EINVAL', 'ETIMEDOUT', 'MAX_BUFFER',
  'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX', 'ERR_UNKNOWN_FILE_EXTENSION',
  'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING', 'ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND']);
const stageNames = new Set(['PRELOAD', 'UNCAUGHT', 'WORKER_START', 'WORKER_ROUNDTRIP',
  'PATHS_START', 'PATHS_RESULT', 'TYPESCRIPT_IMPORT_START', 'TYPESCRIPT_IMPORTED',
  'TYPESCRIPT_PARSE_RESULT', 'TS_EVALUATED', 'NET_CLIENT_CREATED', 'TSX_CLI_ENTRY']);

function need(condition, code) {
  if (!condition) throw new Error(code);
}

const codeOf = e => codes.has(e?.code) ? e.code : 'OTHER';
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const same = (a, b) => path.win32.resolve(a).toUpperCase() === path.win32.resolve(b).toUpperCase();

function identity(p) {
  const st = fs.statSync(p, { bigint: true });
  need(st.isFile() && st.ino !== 0n, 'FILE_ID');
  return st;
}

function equalId(a, b) {
  const left = identity(a), right = identity(b);
  return left.ino === right.ino && left.dev === right.dev;
}

function realpathResult(fn, file, target) {
  try {
    const resolved = fn(file);
    return same(resolved, target) ? 'TARGET' : (same(resolved, file) ? 'LOGICAL_ALIAS' : 'OTHER_TARGET');
  } catch (error) {
    return codeOf(error);
  }
}

function checkPath(file, target) {
  return {
    identity: equalId(file, target),
    js: realpathResult(fs.realpathSync, file, target),
    native: realpathResult(fs.realpathSync.native, file, target),
  };
}

function workerRoundTrip() {
  return new Promise((resolve, reject) => {
    // This builtin-only eval thread keeps the same OS process, token and Job.
    // It must not inherit the case preload or a custom loader.
    const worker = new Worker(
      'const {parentPort} = require("node:worker_threads"); if (process.execArgv.length || '
        + 'globalThis[Symbol.for("public.typert.diagnostic.v1")]) throw Error("WORKER_PRELOAD"); '
        + 'parentPort.once("message", x => { parentPort.postMessage(x + 1); parentPort.close(); });',
      { eval: true, execArgv: [] },
    );
    let answer = false;
    let failure = null;
    const deadline = setTimeout(() => {
      failure = new Error('WORKER_TIMEOUT');
      worker.terminate().catch(reject);
    }, 4000);
    worker.once('message', value => { answer = value === 42; });
    worker.once('error', error => { failure = error; });
    worker.once('exit', status => {
      clearTimeout(deadline);
      if (failure) reject(failure);
      else if (answer && status === 0) resolve();
      else reject(new Error('WORKER_RESULT'));
    });
    worker.postMessage(41);
  });
}

async function child() {
  const mark = globalThis[key];
  need(typeof mark === 'function', 'MISSING_PRELOAD');
  const lane = path.basename(process.cwd());
  const mode = process.argv[2];
  if (mode === 'stdio-worker' && lane === mode && process.argv.length === 3) {
    process.stdout.write('PUBLIC_TY_STDOUT_V1\n');
    process.stderr.write('PUBLIC_TY_STDERR_V1\n');
    mark('WORKER_START');
    await workerRoundTrip();
    mark('WORKER_ROUNDTRIP');
    return;
  }
  if (mode === 'paths' && lane === mode && process.argv.length === 5) {
    mark('PATHS_START');
    const ordinary = path.join(process.cwd(), 'ordinary.txt');
    const [link, target] = process.argv.slice(3);
    const ordinaryResult = checkPath(ordinary, ordinary);
    const linkResult = checkPath(link, target);
    need(fs.readFileSync(ordinary, 'utf8') === 'synthetic-ordinary'
      && fs.readFileSync(target, 'utf8') === 'public-host-junction-parent-a'
      && fs.readFileSync(link, 'utf8') === 'public-host-junction-parent-a', 'PATH_MARKER');
    mark('PATHS_RESULT', { ordinary: ordinaryResult, junction: linkResult });
    return;
  }
  if (mode === 'typescript' && lane === mode && process.argv.length === 4) {
    mark('TYPESCRIPT_IMPORT_START');
    const ts = require(process.argv[3]);
    need(ts.version === '6.0.3' && typeof ts.createSourceFile === 'function', 'TS_IDENTITY');
    mark('TYPESCRIPT_IMPORTED');
    const source = ts.createSourceFile('fixture.ts', 'class C { constructor(public x: number) {} }',
      ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS);
    need(source.parseDiagnostics.length === 0 && source.statements.length === 1
      && ts.isClassDeclaration(source.statements[0]), 'TS_PARSE');
    mark('TYPESCRIPT_PARSE_RESULT');
    return;
  }
  throw new Error('UNKNOWN_LEAF');
}

function readMarkers(dir, lane) {
  const entries = fs.readdirSync(dir).filter(name => name.startsWith('stage-')).sort();
  need(entries.length <= 16, 'MARKER_LIMIT');
  return entries.map((name, i) => {
    need(name === 'stage-' + String(i + 1).padStart(2, '0') + '.json', 'MARKER_ORDER');
    const file = path.join(dir, name), st = fs.lstatSync(file);
    need(st.isFile() && !st.isSymbolicLink() && st.size > 0 && st.size <= 1024, 'MARKER_FILE');
    const value = JSON.parse(fs.readFileSync(file, 'utf8'));
    need(value.lane === lane && stageNames.has(value.event), 'MARKER_SCHEMA');
    return value;
  });
}

function classify(lane, result, markers) {
  const events = markers.map(item => item.event);
  need(new Set(events).size === events.length && (!events.length || events[0] === 'PRELOAD'), 'MARKER_SEQUENCE');
  const timeout = result.error?.code === 'ETIMEDOUT';
  const coded = markers.find(item => item.event === 'UNCAUGHT')?.data;
  const output = String(result.stderr || '');
  const stderrCode = [...output.matchAll(/\b(?:ERR_[A-Z_]{4,64}|EPERM|EACCES|ENOENT|ELOOP|EINVAL)\b/g)]
    .map(match => match[0]).find(code => codes.has(code));
  const failure = codes.has(result.error?.code) ? result.error.code
    : (codes.has(coded) ? coded : (stderrCode || (result.status === 0 ? null : 'OTHER')));
  const outputsVerified = lane === 'stdio-worker' && result.stdout === 'PUBLIC_TY_STDOUT_V1\n'
    && result.stderr === 'PUBLIC_TY_STDERR_V1\n';
  const registerHooksAvailable = markers[0]?.data?.synchronousHooks === true;
  if (timeout) return { status: 'TIMEOUT', events, failure, outputsVerified, registerHooksAvailable };
  if (lane === 'native-strip' && !result.error && Number.isInteger(result.status)
      && result.status !== 0 && failure === 'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX'
      && events.includes('PRELOAD') && !events.includes('TS_EVALUATED')) {
    return { status: 'EXPECTED_STRIP_REJECTION', events, failure };
  }
  const ending = {
    'stdio-worker': 'WORKER_ROUNDTRIP', paths: 'PATHS_RESULT', 'native-transform': 'TS_EVALUATED',
    typescript: 'TYPESCRIPT_PARSE_RESULT', 'tsx-import': 'TSX_CLI_ENTRY',
  }[lane];
  const expectedSequence = {
    'stdio-worker': ['PRELOAD', 'WORKER_START', 'WORKER_ROUNDTRIP'],
    paths: ['PRELOAD', 'PATHS_START', 'PATHS_RESULT'],
    'native-transform': ['PRELOAD', 'TS_EVALUATED'],
    typescript: ['PRELOAD', 'TYPESCRIPT_IMPORT_START', 'TYPESCRIPT_IMPORTED', 'TYPESCRIPT_PARSE_RESULT'],
    'tsx-import': ['PRELOAD', 'TSX_CLI_ENTRY'],
  }[lane];
  const passed = result.status === 0 && !result.error && !result.signal && ending === events.at(-1)
    && expectedSequence?.join(',') === events.filter(e => lane !== 'tsx-import' || e !== 'NET_CLIENT_CREATED').join(',')
    && (lane !== 'stdio-worker' || outputsVerified);
  const response = { status: passed ? 'OBSERVED' : 'FAILED', events, failure, registerHooksAvailable };
  if (lane === 'stdio-worker') response.outputsVerified = outputsVerified;
  if (lane === 'paths' && passed) {
    const facts = markers.at(-1).data;
    const pathStates = new Set(['TARGET', 'LOGICAL_ALIAS', 'OTHER_TARGET', 'OTHER', ...codes]);
    need(['ordinary', 'junction'].every(k => typeof facts?.[k]?.identity === 'boolean'
      && pathStates.has(facts[k].js) && pathStates.has(facts[k].native)), 'PATH_RESULT_SHAPE');
    response.paths = Object.fromEntries(['ordinary', 'junction'].map(k => [
      k, { identity: facts[k].identity, js: facts[k].js, native: facts[k].native },
    ]));
  }
  return response;
}

function placedFile(guard, root, rel) {
  const parts = rel.split('/');
  need(parts.every(p => p && p !== '.' && p !== '..' && !/[:\\]/.test(p)), 'SLICE_PATH');
  return guard.ordinaryFile(root, path.join(root, ...parts));
}

function sealedTools(guard, root, manifest) {
  need(fs.readdirSync(root).sort().join(',') === 'esbuild,tsx,typescript', 'SLICE_ROOT_INVENTORY');
  for (const [alias, record] of Object.entries(manifest.staged)) {
    const base = guard.ordinaryDirectory(root, path.join(root, alias));
    const pending = [base], seen = new Set();
    while (pending.length) {
      const dir = pending.pop();
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const at = path.join(dir, entry.name);
        const rel = path.relative(base, at).split(path.sep).join('/');
        if (alias === 'tsx' && rel === 'node_modules') {
          // The host independently seals the sole exact esbuild junction.
          const children = fs.readdirSync(at);
          need(children.length === 1 && children[0] === 'esbuild', 'SLICE_LINKS');
          continue;
        }
        need(!entry.isSymbolicLink(), 'SLICE_REPARSE');
        if (entry.isDirectory()) pending.push(at);
        else {
          const expected = record.files[rel];
          need(Object.hasOwn(record.files, rel) && entry.isFile(), 'SLICE_INVENTORY');
          const file = placedFile(guard, base, rel);
          need(expected.bytes <= 16 * 1024 * 1024 && fs.statSync(file).size === expected.bytes, 'SLICE_BYTE_LIMIT');
          const actual = fs.readFileSync(file);
          need(actual.length === expected.bytes && sha(actual) === expected.sha256, 'SLICE_DIGEST');
          seen.add(rel);
        }
      }
    }
    need(seen.size === Object.keys(record.files).length, 'SLICE_INVENTORY');
  }
  need(equalId(path.join(root, 'tsx', 'node_modules', 'esbuild', 'lib', 'main.js'),
    path.join(root, 'esbuild', 'lib', 'main.js')), 'SLICE_LINK_IDENTITY');
}

async function runDiagnostic(cfg) {
  const guard = require('./path-guard.cjs');
  const { runOwned } = require('./run-owned.cjs');
  need(process.platform === 'win32' && process.arch === 'x64' && process.version === 'v24.22.3'
    && sha(fs.readFileSync(process.execPath)) === nodeSha && mono.test(cfg.appContainerName)
    && /^[a-f0-9]{64}$/.test(cfg.nonce), 'RUNTIME_PIN');
  need(!process.env.NODE_OPTIONS && !process.env.NODE_PATH && !process.env.ESBUILD_BINARY_PATH
    && !process.env.ESBUILD_WORKER_THREADS && !process.env.TSX_TSCONFIG_PATH, 'ENVIRONMENT');
  const release = guard.ordinaryFile(cfg.allowed, path.join(cfg.allowed, 'release'));
  need(fs.readFileSync(release, 'utf8') === 'synthetic-complete', 'PRE_ADMISSION');
  const tag = cfg.appContainerName.slice('public.acfixture.'.length);
  const temp = guard.ordinaryDirectory(cfg.allowed, path.join(cfg.redirectRoot, 'Temp'));
  need(guard.same(temp, os.tmpdir()), 'TEMP_SCOPE');
  const tools = guard.ordinaryDirectory(cfg.controls, path.join(cfg.controls, 'typert-tools-' + tag));
  need(guard.same(tools, cfg.diagnosticTools), 'TOOL_SCOPE');
  const manifestFile = guard.ordinaryFile(cfg.controls, path.join(__dirname, 'slice.json'));
  const raw = fs.readFileSync(manifestFile);
  need(raw.length <= 131072 && sha(raw) === cfg.diagnosticSliceSha, 'SLICE_SEAL');
  const manifest = JSON.parse(raw);
  need(Object.keys(manifest.staged).sort().join(',') === 'esbuild,tsx,typescript', 'SLICE_SCOPE');
  sealedTools(guard, tools, manifest);

  const junctionBase = path.join(temp, 'host-junctions-' + tag, 'parent');
  guard.ordinaryDirectory(temp, junctionBase);
  const target = guard.ordinaryFile(junctionBase, path.join(junctionBase, 'target-a', 'marker.txt'));
  const link = path.join(junctionBase, 'link-a', 'marker.txt');
  need(equalId(link, target), 'JUNCTION_IDENTITY');
  const slot = path.join(temp, 'typert-diag-' + tag);
  fs.mkdirSync(slot); // Fresh, within the already admitted writable root. Host cleans the owned Job slot.
  guard.ordinaryDirectory(temp, slot);
  const preload = guard.ordinaryFile(cfg.controls, path.join(__dirname, 'marker-preload.cjs'));
  const leaf = guard.ordinaryFile(cfg.controls, __filename);
  const typed = guard.ordinaryFile(cfg.controls, path.join(__dirname, 'parameter-fixture.mts'));
  const ts = placedFile(guard, tools, 'typescript/lib/typescript.js');
  const loader = pathToFileURL(placedFile(guard, tools, 'tsx/dist/esm/index.mjs')).href;
  const cases = [
    ['stdio-worker', [leaf, 'stdio-worker'], 12000],
    ['paths', [leaf, 'paths', link, target], 12000],
    ['native-strip', [typed], 12000],
    ['native-transform', ['--experimental-transform-types', typed], 12000],
    ['typescript', [leaf, 'typescript', ts], 15000],
    // JS eval enters only after loader evaluation/registration. No TS file and no esbuild executable.
    ['tsx-import', ['--import', loader, '-e', 'globalThis[Symbol.for("public.typert.diagnostic.v1")]("TSX_CLI_ENTRY")'], 20000],
  ];
  const phases = [];
  let transportStopped = false;
  for (const [lane, argv, timeout] of cases) {
    const cwd = path.join(slot, lane);
    fs.mkdirSync(cwd);
    if (lane === 'paths') fs.writeFileSync(path.join(cwd, 'ordinary.txt'), 'synthetic-ordinary', { flag: 'wx' });
    if (lane === 'tsx-import') {
      fs.writeFileSync(path.join(cwd, 'tsconfig.json'), '{"compilerOptions":{"target":"ES2024"}}', { flag: 'wx' });
    }
    const start = require('node:perf_hooks').performance.now();
    const result = await runOwned(process.execPath,
      ['--preserve-symlinks', '--preserve-symlinks-main', '--max-old-space-size=4096',
        '--require', preload, ...argv],
      { cwd, timeout, maxBuffer: 16384 });
    const phase = classify(lane, result, readMarkers(cwd, lane));
    transportStopped = Boolean(result.error || result.signal || !Number.isInteger(result.status)
      || (lane === 'stdio-worker' && phase.status !== 'OBSERVED'));
    const transport = result.error?.code === 'ETIMEDOUT' ? 'TIMEOUT' : (transportStopped ? 'FAILED' : 'COMPLETE');
    phases.push({ lane, ms: Math.round(require('node:perf_hooks').performance.now() - start), transport, ...phase });
    if (transportStopped) break;
  }
  sealedTools(guard, tools, manifest);
  return { nonce: cfg.nonce, scope: 'DIAGNOSTIC_ONLY', runtimeAdmission: false,
    phases, transportStopped, tsxTransform: 'HELD_NATIVE_EXECUTABLE', production: 'NOT_RUN' };
}

module.exports = { runDiagnostic, classify, workerRoundTrip };
if (require.main === module) {
  child().catch(error => {
    process.stderr.write(codes.has(error?.code) ? error.code + '\n' : 'DIAGNOSTIC_LEAF_FAILED\n');
    process.exitCode = 1;
  });
}
