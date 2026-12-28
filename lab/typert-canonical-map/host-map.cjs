'use strict';
// Host-only stock filesystem oracle. It never imports graph, package, or guest code.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const scopes = { workspace: 'workspace', library: 'compat/node_modules/typescript/lib' };
const missing = 'packages/diagnostic/absent.ts';

function need(ok, code) { if (!ok) throw Error(code); }
const digest = data => createHash('sha256').update(data).digest('hex');

function plain(file) {
  const st = fs.lstatSync(file, { bigint: true });
  need(!st.isSymbolicLink() && (st.isFile() || st.isDirectory()) && st.ino !== 0n, 'HOST_NOT_ORDINARY');
  return st;
}

function observe(file, kind) {
  const st = plain(file);
  need((kind === 'directory') === st.isDirectory(), 'HOST_KIND');
  const js = fs.realpathSync(file), native = fs.realpathSync.native(file);
  need(js === file && native === file, 'HOST_NONCANONICAL');
  return { kind, canonicalIdentity: [String(st.dev), String(st.ino)],
    stamp: kind === 'file' ? [String(st.size), String(st.mtimeNs), String(st.ctimeNs)] : null };
}

function absent(call) {
  try { call(); } catch (error) { need(error?.code === 'ENOENT', 'HOST_MISSING_ERROR'); return; }
  throw Error('HOST_EXPECTED_ABSENCE');
}

function sealTree(base, scope) {
  const entries = Object.create(null);
  const taken = new Set(), identities = new Set();
  function walk(dir, key) {
    need(Object.keys(entries).length < 256 && !taken.has(key.toUpperCase()), 'HOST_COLLISION');
    taken.add(key.toUpperCase());
    const st = plain(dir);
    const kind = st.isDirectory() ? 'directory' : 'file';
    const row = observe(dir, kind);
    const identity = row.canonicalIdentity.join(':');
    need(!identities.has(identity), 'HOST_IDENTITY_AMBIGUOUS');
    identities.add(identity);
    entries[key] = row;
    if (kind === 'directory') {
      for (const child of fs.readdirSync(dir).sort()) {
        need(/^[a-zA-Z0-9_.-]+$/.test(child) && !child.endsWith('.') && child !== '.' && child !== '..', 'HOST_COMPONENT');
        walk(path.join(dir, child), key === '.' ? child : key + '/' + child);
      }
    }
  }
  walk(base, '.');
  if (scope === 'workspace') {
    const file = path.join(base, ...missing.split('/'));
    absent(() => fs.lstatSync(file));
    absent(() => fs.realpathSync(file));
    absent(() => fs.realpathSync.native(file));
    entries[missing] = { kind: 'missing', canonicalIdentity: null, stamp: null };
    const alias = path.join(base, 'Packages', 'diagnostic', 'src', 'index.ts');
    const target = path.join(base, 'packages', 'diagnostic', 'src', 'index.ts');
    // Confirm on the disposable NTFS host that the fixed mixed-case spelling is a real alias.
    const st = plain(alias), targetStat = plain(target);
    const aliasNames = [fs.realpathSync(alias), fs.realpathSync.native(alias)];
    need(st.dev === targetStat.dev && st.ino === targetStat.ino
      && aliasNames.every(name => name === target || name === alias), 'HOST_ALIAS_REFERENCE');
  }
  return entries;
}

function main() {
  const [mode, slot] = process.argv.slice(2);
  const match = /^[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\typert-import-([a-f0-9]{32})$/.exec(slot);
  need(process.argv.length === 4 && match && match[1] === match[2] && ['seal', 'check'].includes(mode),
    'HOST_SCOPE');
  const rows = {};
  for (const [scope, rel] of Object.entries(scopes)) rows[scope] = sealTree(path.join(slot, ...rel.split('/')), scope);
  const anchors = Object.fromEntries(['.', 'compat', 'compat/node_modules', 'compat/node_modules/typescript']
    .map(rel => [rel, observe(path.join(slot, ...rel.split('/')), 'directory')]));
  const bytes = Buffer.from(JSON.stringify({ version: 1, tag: match[1], anchors, rows }) + '\n');
  const file = path.join(slot, 'canonical-map.json');
  if (mode === 'seal') fs.writeFileSync(file, bytes, { flag: 'wx' });
  need(plain(file).isFile() && fs.statSync(file).size <= 131072
    && fs.readFileSync(file).equals(bytes), 'HOST_SEAL_READBACK');
  process.stdout.write(digest(bytes) + '\n');
}

try { main(); }
catch (error) {
  const allowed = /^HOST_[A-Z_]+$/.test(error?.message) ? error.message : 'HOST_CHECK_FAILED';
  process.stderr.write(allowed + '\n');
  process.exitCode = 1;
}
