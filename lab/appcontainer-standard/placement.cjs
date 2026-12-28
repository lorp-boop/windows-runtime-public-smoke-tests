'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createHash } = require('node:crypto');
const guard=require('./path-guard.cjs');

const pkgName = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/;
const version = /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$/;
const digest = /^[a-f0-9]{64}$/;
const device = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])$/i;
const lexical = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const canonical = name => name.normalize('NFC').toUpperCase();
const same = (a, b) => canonical(a) === canonical(b);
let diagnosticStage='ENTRY';

function need(ok, reason) {
  if (!ok) throw new Error(reason);
}

function safe(name) {
  need(typeof name === 'string' && Buffer.byteLength(name) <= 512
    && name.split('/').every(part => part && part.length <= 255 && part !== '.' && part !== '..'
      && !/[. ]$/.test(part) && !/[\\:<>"|?*\x00-\x1f\x7f-\x9f]/.test(part)
      && !device.test(part.split('.')[0].trimEnd()) && !/^(\.git|node_modules)$/i.test(part)), 'PATH');
  return name;
}

function identifier(identifier) {
  const pos = identifier.lastIndexOf('@');
  const name = identifier.slice(0, pos);
  const release = identifier.slice(pos + 1);
  need(pkgName.test(name) && version.test(release), 'PACKAGE');
  return { name: safe(name), release };
}

function within(root, target) {
  const suffix = path.relative(root, target);
  return suffix && !path.isAbsolute(suffix) && suffix !== '..' && !suffix.startsWith('..' + path.sep);
}

function confined(root, child) {
  const dest = path.resolve(root, child);
  need(within(root, dest), 'ESCAPE');
  return dest;
}

function sha(data) {
  return createHash('sha256').update(data).digest('hex');
}

function hashFile(file) {
  const blob = fs.openSync(file, 'r');
  const hash = createHash('sha256');
  const chunk = Buffer.allocUnsafe(1024 * 1024);
  try {
    let count;
    while ((count = fs.readSync(blob, chunk, 0, chunk.length, null)) > 0) hash.update(chunk.subarray(0, count));
    return hash.digest('hex');
  } finally { fs.closeSync(blob); }
}

function templateId(artifact, patch) {
  return sha(artifact + '\0' + patch);
}

function plan(layout) {
  const keys = Object.keys(layout.placements).sort(lexical);
  need(keys.length <= 2500 && keys.includes('workspace:.'), 'GRAPH');
  const inputNames = new Set();
  const packages = new Set();
  const templates = new Map();
  const roots = new Map();
  let slots = 0;
  for (const id of keys) {
    if (id.startsWith('workspace:')) {
      const rel = id.slice('workspace:'.length);
      const target = rel === '.' ? 'source' : 'source/' + safe(rel);
      need(!inputNames.has(canonical(target)), 'WORKSPACE_ALIAS');
      inputNames.add(canonical(target));
      roots.set(id, { target, edges: [] });
      continue;
    }
    need(id.startsWith('snapshot:'), 'SNAPSHOT');
    const snapshot = id.slice('snapshot:'.length);
    const artifact = snapshot.split('(')[0];
    const { name, release } = identifier(artifact);
    need(Object.hasOwn(layout.artifact_integrities, artifact), 'UNPINNED');
    packages.add(artifact);
    const hashes = [...snapshot.matchAll(/\(patch_hash=([a-f0-9]{64})\)/g)];
    const patch = hashes[0]?.[1] || '';
    need(hashes.length <= 1 && (!snapshot.includes('patch_hash=') || hashes.length === 1), 'PATCH');
    need(patch ? layout.patch_sources[id]?.sha256 === patch : !Object.hasOwn(layout.patch_sources, id), 'PATCH');
    const template = templateId(artifact, patch);
    const target = 'placements/' + String(++slots).padStart(4, '0') + '/node_modules/' + name;
    templates.set(template, { name, release, artifact });
    roots.set(id, { target, template, edges: [] });
  }
  need(packages.size === Object.keys(layout.artifact_integrities).length, 'UNREACHABLE_ARTIFACT');
  let edgeCount = 0;
  for (const id of keys) {
    const aliases = new Set();
    for (const [alias, target] of Object.entries(layout.placements[id]).sort(([a],[b]) => lexical(a,b))) {
      need(pkgName.test(alias) && roots.has(target), 'EDGE');
      safe(alias);
      need(!aliases.has(canonical(alias)), 'ALIAS_COLLISION');
      aliases.add(canonical(alias));
      roots.get(id).edges.push({ alias, target: roots.get(target).target });
      edgeCount += 1;
    }
  }
  need(edgeCount > 0 && edgeCount <= 25000, 'EDGE_COUNT');
  const root = layout.placements['workspace:.'];
  need(['tsx', 'typescript', 'tsdown'].every(tool => /^snapshot:/.test(root[tool] || '')), 'ROOT_TOOLS');
  return { roots, templates, edgeCount };
}

function read(file, limit) {
  const info = fs.lstatSync(file);
  need(info.isFile() && info.size > 0 && info.size <= limit, 'MANIFEST');
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function regularParents(root, file) {
  need(within(root, file), 'ESCAPE');
  let parent = path.dirname(file);
  while (parent !== root) {
    const info = fs.lstatSync(parent);
    need(info.isDirectory() && !info.isSymbolicLink() && same(guard.ordinaryDirectory(root,parent), parent), 'REPARSE');
    parent = path.dirname(parent);
  }
}

function ensureDirectories(root, target) {
  const relative = path.relative(root, target);
  need(within(root, target), 'ESCAPE');
  let at = root;
  for (const component of relative.split(path.sep)) {
    at = path.join(at, component);
    if (!fs.existsSync(at)) fs.mkdirSync(at);
    const info = fs.lstatSync(at);
    need(info.isDirectory() && !info.isSymbolicLink() && same(guard.ordinaryDirectory(root,at), at), 'REPARSE');
  }
}

function readback(root, expected, allowDependencies = false) {
  const seen = new Set();
  const pending = [root];
  while (pending.length) {
    for (const entry of fs.readdirSync(pending.pop(), { withFileTypes: true })) {
      const full = path.join(entry.parentPath, entry.name);
      const relative = path.relative(root, full).split(path.sep).join('/');
      const info = fs.lstatSync(full);
      need(!info.isSymbolicLink(), 'UNEXPECTED_REPARSE');
      if (allowDependencies && relative === 'node_modules') {
        need(info.isDirectory(), 'DEPENDENCY_DIR');
        continue;
      }
      if (info.isDirectory()) pending.push(full);
      else {
        const metadata = expected[relative];
        need(Object.hasOwn(expected, relative) && info.isFile()
          && info.size === metadata.size && info.size <= 185900032
          && hashFile(full) === metadata.sha256, 'FILE_READBACK');
        seen.add(relative);
      }
    }
  }
  need(seen.size === Object.keys(expected).length, 'FILE_INVENTORY');
}

function verifyEdges(slot, item) {
  const dir = confined(slot, item.target + '/node_modules');
  if (!item.edges.length) {
    need(!fs.existsSync(dir), 'UNEXPECTED_DEPENDENCIES');
    return;
  }
  need(fs.lstatSync(dir).isDirectory() && same(guard.ordinaryDirectory(slot,dir), dir), 'DEPENDENCY_DIR');
  const expected = new Set(item.edges.map(entry => entry.alias));
  const seen = new Set();
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const at = path.join(dir, entry.name);
    if (entry.isDirectory() && !entry.isSymbolicLink() && entry.name.startsWith('@')) {
      need(same(guard.ordinaryDirectory(slot,at), at), 'REPARSE');
      const children = fs.readdirSync(at);
      need(children.length > 0, 'EXTRA_SCOPE');
      for (const child of children) seen.add(entry.name + '/' + child);
    } else seen.add(entry.name);
  }
  need(seen.size === expected.size && [...seen].every(name => expected.has(name)), 'LINK_INVENTORY');
  for (const edge of item.edges) {
    const link = confined(dir, edge.alias);
    const target = confined(slot, edge.target);
    diagnosticStage='JUNCTION_READBACK';
    need(same(guard.checkJunction(slot,link,target),target), 'LINK_READBACK');
  }
}

function probeJunctions(slot) {
  diagnosticStage='FIXTURE_MKDIR';
  const fixture = confined(slot, 'junction-fixture');
  fs.mkdirSync(fixture);
  diagnosticStage='FIXTURE_PARENTS';
  regularParents(slot, fixture);
  const vectors = [
    { target: 'target-a', alias: 'link-a', marker: 'public-junction-a\n' },
    { target: 'target-b', alias: 'link-b', marker: 'public-junction-b\n' },
  ];
  for (const item of vectors) {
    const target = confined(fixture, item.target);
    diagnosticStage='TARGET_MKDIR';
    fs.mkdirSync(target);
    diagnosticStage='TARGET_REALPATH';
    need(same(guard.ordinaryDirectory(slot,target), target), 'JUNCTION_TARGET');
    diagnosticStage='MARKER_WRITE';
    fs.writeFileSync(confined(target, 'marker.txt'), item.marker, { flag: 'wx' });
    fs.writeFileSync(confined(target,'module.cjs'),'module.exports=42\n',{flag:'wx'});
    fs.writeFileSync(confined(target,'module.mjs'),'export const answer=42;\n',{flag:'wx'});
    diagnosticStage='JUNCTION_CREATE';
    fs.symlinkSync(target, confined(fixture, item.alias), 'junction');
  }
  for (const item of vectors) {
    const target = confined(fixture, item.target);
    const link = confined(fixture, item.alias);
    diagnosticStage='JUNCTION_READBACK';
    need(same(guard.checkJunction(slot,link,target),target)
      && fs.readFileSync(confined(link, 'marker.txt'), 'utf8') === item.marker, 'JUNCTION_READBACK');
  }
  process.stdout.write('PUBLIC_CLI_JUNCTIONS_V1:2/2\n');
}

function run() {
  const [mode, slotInput] = process.argv.slice(2);
  need(process.argv.length === 4 && ['probe', 'create', 'verify'].includes(mode)
    && process.platform === 'win32' && process.arch === 'x64'
    && process.version === 'v24.22.3' && process.env.PUBLIC_CLI_GUEST_PREFLIGHT === 'VERIFIED', 'GUEST_ONLY');
  diagnosticStage='SLOT_REALPATH';
  const temp=guard.ordinaryRoot(os.tmpdir());
  const slot=guard.ordinaryDirectory(temp,path.resolve(slotInput));
  diagnosticStage='TEMP_REALPATH';
  need(same(slot, path.resolve(slotInput)) && within(temp,slot)
    && /^cli-build-[a-f0-9]{32}$/.test(path.basename(slot)), 'GUEST_SLOT');
  if (mode === 'probe') {
    probeJunctions(slot);
    return;
  }
  const layout = read(path.join(__dirname, 'layout.json'), 4 * 1024**2);
  need(digest.test(layout.final_markdown_lock_sha256 || '')
    && layout.missing_or_unapproved_packages.length === 0, 'UNADMITTED_LOCK');
  const index = read(path.join(__dirname, 'template-index.json'), 96 * 1024**2);
  const { roots, templates, edgeCount } = plan(layout);
  need(Object.keys(index).length === templates.size, 'TEMPLATE_INVENTORY');
  let bytes = 0;
  let files = 0;
  const folders = new Map([...templates.keys()].sort(lexical)
    .map((id, i) => [id, 't' + String(i + 1).padStart(4, '0')]));
  for (const [id, info] of templates) {
    need(Object.hasOwn(index, id) && index[id].folder === folders.get(id), 'TEMPLATE_FOLDER');
    const expected = index[id].files;
    need(Object.hasOwn(index, id) && Object.hasOwn(expected, 'package.json'), 'UNINDEXED_TEMPLATE');
    const directory = confined(slot, 'templates/' + folders.get(id));
    regularParents(slot, directory);
    need(same(guard.ordinaryDirectory(slot,directory), directory), 'REPARSE');
    readback(directory, expected);
    const meta = read(path.join(directory, 'package.json'), 1024**2);
    need(meta.name === info.name && meta.version === info.release, 'TEMPLATE_IDENTITY');
  }
  for (const item of roots.values()) {
    const target = confined(slot, item.target);
    if (item.template) {
      if (mode === 'create') {
        const directory = confined(slot, 'templates/' + folders.get(item.template));
        ensureDirectories(slot, path.dirname(target));
        fs.mkdirSync(target);
        // Only files checked against the sealed index are copied.
        for (const [name, meta] of Object.entries(index[item.template].files)) {
          const output = confined(target, safe(name));
          const parent = path.dirname(output);
          if (parent !== target) ensureDirectories(slot, parent);
          bytes += meta.size;
          files += 1;
          need(bytes <= 3 * 1024**3 && files <= 500000, 'PLACEMENT_CAP');
          fs.copyFileSync(confined(directory, name), output, fs.constants.COPYFILE_EXCL);
        }
      }
      readback(target, index[item.template].files, mode === 'verify');
    } else {
      need(same(guard.ordinaryDirectory(slot,target), target) && fs.lstatSync(target).isDirectory(), 'WORKSPACE');
    }
    regularParents(slot, target);
  }
  for (const item of roots.values()) {
    if (mode === 'create') {
      const depdir = confined(slot, item.target + '/node_modules');
      need(!fs.existsSync(depdir), 'LINK_PATH_OCCUPIED');
      for (const edge of item.edges) {
        const link = confined(depdir, edge.alias);
        const target = confined(slot, edge.target);
        ensureDirectories(slot, path.dirname(link));
        need(!fs.existsSync(link) && same(guard.ordinaryDirectory(slot,target), target), 'LINK_PATH_OCCUPIED');
        fs.symlinkSync(target, link, 'junction');
      }
    }
    verifyEdges(slot, item);
  }
  process.stdout.write('PUBLIC_CLI_PLACEMENT_V1:' + JSON.stringify({
    mode, placements: roots.size, templates: templates.size, edges: edgeCount,
  }) + '\n');
}

module.exports = { plan, safe, templateId };
if (require.main === module) {
  try {
    run();
  } catch (error) {
    const tag = /^[A-Z_]{1,32}$/.test(error.message) ? error.message : 'SYSTEM';
    process.stdout.write('PUBLIC_CLI_PLACEMENT_FAILED_V1:' + tag + '\n');
    const codes=new Set(['EACCES','EPERM','ENOENT','EEXIST','EINVAL','ETIMEDOUT','ENOSYS','ENOTSUP','EISDIR','ENOTDIR','EBUSY','ELOOP','UNKNOWN','ERR_INVALID_ARG_VALUE']);
    const calls=new Set(['realpath','lstat','stat','mkdir','symlink','open','read','write','readlink','unlink']);
    process.stdout.write('PUBLIC_AC_JUNCTION_DIAG_V1:'+JSON.stringify({stage:diagnosticStage,code:codes.has(error.code)?error.code:'none-or-other',syscall:calls.has(error.syscall)?error.syscall:'none-or-other'})+'\n');
    process.exitCode = 1;
  }
}
