'use strict';

// Entry point for the sealed, network-none guest only. A matching environment
// variable is bookkeeping, never evidence of isolation or payload provenance.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { runOwned } = require('./run-owned.cjs');
const guard=require('./path-guard.cjs');
const {plan}=require('./placement.cjs');
const { pathToFileURL } = require('node:url');

const pin = 'a27af8b2726eccfcbdbffc1c79b5100248bb81bc';
const nodeDigest = '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6';
let phase = 'ADMISSION';
let diagnostic = {};
let markerDir=null;
function progress(next){phase=next;if(markerDir)fs.writeFileSync(path.join(markerDir,'compiler-stage-'+next+'.json'),JSON.stringify({phase:next}),{flag:'wx'});}

function need(ok) {
  if (!ok) throw new Error('invariant');
}

function hash(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function fileHash(file) {
  return hash(fs.readFileSync(file));
}

function inside(root, file) {
  const relative = path.relative(root, file);
  return relative !== '' && !path.isAbsolute(relative)
    && relative !== '..' && !relative.startsWith('..' + path.sep);
}

function childPath(root, relative) {
  need(typeof relative === 'string' && !relative.includes('\\') && !relative.includes(':')
    && relative.split('/').every(part => part && part !== '.' && part !== '..'));
  const dest = path.resolve(root, relative);
  need(inside(root, dest));
  return dest;
}

function readObject(file, limit) {
  const size = fs.lstatSync(file);
  need(size.isFile() && size.size > 0 && size.size <= limit);
  const object = JSON.parse(fs.readFileSync(file, 'utf8'));
  need(object !== null && typeof object === 'object' && !Array.isArray(object));
  return object;
}

function fixedFile(file, limit) {
  const item = fs.lstatSync(file);
  need(item.isFile() && item.size > 0 && item.size <= limit);
}

function verifySource(source, original) {
  for (const [relative, meta] of Object.entries(original)) {
    const file = childPath(source, relative);
    guard.ordinaryFile(source,file);
    const item = fs.lstatSync(file);
    need(item.isFile() && item.size === meta.size && fileHash(file) === meta.sha256);
  }
}

function inspectSource(source, expected) {
  const dirs = [source];
  const seen = new Set();
  while (dirs.length) {
    for (const entry of fs.readdirSync(dirs.pop(), { withFileTypes: true })) {
      // The independent payload verifier checks each admitted placement and link.
      if (entry.name === 'node_modules') continue;
      const full = path.join(entry.parentPath, entry.name);
      const relative = path.relative(source, full).split(path.sep).join('/');
      need(!entry.isSymbolicLink());
      if (entry.isDirectory()) dirs.push(full);
      else {
        need(entry.isFile() && expected.has(relative) && !seen.has(relative));
        seen.add(relative);
      }
    }
  }
  need(seen.size === expected.size);
}

async function compile(cwd, args, timeout) {
  const result = await runOwned(process.execPath, ['--preserve-symlinks','--preserve-symlinks-main',...args], {
    cwd, timeout, maxBuffer: 1024 * 1024,
  });
  const output = (result.stdout || '') + '\n' + (result.stderr || '');
  if (result.error || result.status !== 0 || result.signal) {
    diagnostic = {
      exit: Number.isInteger(result.status) && result.status >= 0 && result.status < 256 ? result.status : null,
      timeout: result.error?.code === 'ETIMEDOUT',
      nativeCode: typeof result.error?.code==='string'&&/^[A-Z_]{1,40}$/.test(result.error.code)?result.error.code:null,
      accessDenied: /EPERM|EACCES|access is denied/i.test(output),
      missingModule: /ERR_MODULE_NOT_FOUND|Cannot find module|Cannot resolve/i.test(output),
      typertAnalysis: /TypertAnalysisError|TypertEmitError/i.test(output),
      tsCodes: [...new Set(output.match(/\bTS\d{4,5}\b/g) || [])].sort().slice(0, 12),
    };
    throw new Error('build failed');
  }
  return output;
}

async function main() {
  const layout = readObject(path.join(__dirname, 'layout.json'), 4 * 1024 * 1024);
  // Checked before resolving any tool or accepting any guest workspace.
  need(/^[a-f0-9]{64}$/.test(layout.final_markdown_lock_sha256 || '')
    && layout.missing_or_unapproved_packages.length === 0);
  need(layout.public_source.commit === pin
    && layout.node.exe_sha256 === nodeDigest
    && process.platform === 'win32' && process.arch === 'x64'
    && process.version === 'v24.22.3' && fileHash(process.execPath) === nodeDigest);
  need(process.argv.length === 4 && process.env.PUBLIC_CLI_GUEST_PREFLIGHT === 'VERIFIED'
    && !process.env.NODE_OPTIONS && !process.env.NODE_PATH);
  const temp=guard.ordinaryRoot(os.tmpdir());
  const source=guard.ordinaryDirectory(temp,path.resolve(process.argv[2]));
  const slot=path.dirname(source);
  need(path.basename(source) === 'source' && inside(temp, slot));
  const lock = path.join(slot, 'candidate-lock.yaml');
  fixedFile(lock, 16 * 1024 * 1024);
  need(fileHash(lock) === layout.final_markdown_lock_sha256);

  markerDir=slot;progress('SOURCE');
  const original = readObject(process.argv[3], 8 * 1024 * 1024);
  const products = new Set(layout.expected_products);
  need(Object.keys(original).length === 26549 && products.size === 280
    && layout.typert_contributor_paths.length === 56 && layout.cli_reference_configs.length === 89
    && layout.typert_contributor_paths.every(p => [...products].filter(f => f.startsWith(p + '/lib/')).length === 5)
    && [...products].every(p => !Object.hasOwn(original, p)));
  inspectSource(source, new Set(Object.keys(original)));
  verifySource(source, original);

  progress('TOOLS');
  const rootPlan=plan(layout).roots.get('workspace:.');
  const tool=relative=>{
    const parts=relative.split('/');need(parts.length>=3&&parts[0]==='node_modules');
    const alias=parts[1];need(['tsx','typescript','tsdown'].includes(alias));
    const matches=rootPlan.edges.filter(e=>e.alias===alias);need(matches.length===1);
    const link=childPath(source,'node_modules/'+alias),targetRoot=childPath(slot,matches[0].target);
    const rest=parts.slice(2).join('/');
    const target=guard.ordinaryFile(slot,childPath(targetRoot,rest));
    // Host separately verifies exact physical junction graph before and after the build.
    // AppContainer hides reparse metadata. Verify the logical file resolves to the same file ID.
    const expected=fs.lstatSync(target,{bigint:true}),logical=fs.statSync(childPath(link,rest),{bigint:true});
    need(expected.isFile()&&logical.isFile()&&expected.ino!==0n&&expected.ino===logical.ino&&expected.dev===logical.dev);
    need(inside(slot,target));fixedFile(target,16*1024*1024);return target;
  };
  const loader = pathToFileURL(tool('node_modules/tsx/dist/esm/index.mjs')).href;
  const tsc = tool('node_modules/typescript/bin/tsc');
  const tsdown = tool('node_modules/tsdown/dist/run.mjs');
  const cli = childPath(source, 'apps/cli');

  progress('TYPERT');
  const generated = await compile(source, ['--max-old-space-size=4096', '--import', loader,
    childPath(source, 'scripts/generate-typert.ts')], 300000);
  need(/^generate-typert: wrote 56 Typert artifact\(s\) for 56 package\(s\) in [0-9.]+s$/m.test(generated));

  progress('PRODUCTS');
  inspectSource(source, new Set([...Object.keys(original), ...products]));
  verifySource(source, original);
  for (const product of products) fixedFile(childPath(source, product), 8 * 1024 * 1024);

  progress('TSC');
  await compile(source, ['--max-old-space-size=4096', tsc, '-b', 'apps/cli/tsconfig.json', '--pretty', 'false'], 300000);
  for (const name of ['installed-bin', 'profile-boot']) {
    fixedFile(childPath(cli, 'lib/types/' + name + '.js'), 16 * 1024 * 1024);
    fixedFile(childPath(cli, 'lib/types/' + name + '.d.ts'), 16 * 1024 * 1024);
  }

  progress('BUNDLE');
  await compile(cli, ['--max-old-space-size=4096', tsdown, '--config-loader', 'native', '--config', 'tsdown.config.ts'], 180000);
  const bundles = {};
  for (const name of ['bin.js', 'profile-boot.js']) {
    const file = childPath(cli, 'lib/' + name);
    fixedFile(file, 64 * 1024 * 1024);
    await compile(cli, ['--check', file], 30000);
    bundles[name] = fileHash(file);
  }
  verifySource(source, original);
  process.stdout.write('PUBLIC_CLI_COMPILE_RESULT_V1:' + JSON.stringify({
    contributors: 56, products: 280, cliProjects: 89, bundles,
  }) + '\n');
}

main().catch(() => {
  process.stdout.write('PUBLIC_CLI_COMPILE_FAILED_V1:' + JSON.stringify({ phase, ...diagnostic }) + '\n');
  process.exitCode = 1;
});
