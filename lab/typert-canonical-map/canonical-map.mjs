import { lstatSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { win32 as path } from 'node:path';

const scopes = { workspace: 'workspace', library: 'compat/node_modules/typescript/lib' };
const missing = 'packages/diagnostic/absent.ts';
const libraryAnchors = ['compat', 'compat/node_modules', 'compat/node_modules/typescript'];
const allAnchors = ['.', ...libraryAnchors];
let active;

function fail(code) { throw Object.assign(Error(code), { code }); }
function need(ok, code) { if (!ok) fail(code); }
function digest(raw) { return createHash('sha256').update(raw).digest('hex'); }
function split(relative) {
  if (relative === '.') return [];
  const parts = relative.split('/');
  need(parts.every(p => /^[\w.-]+$/.test(p) && !p.endsWith('.') && p !== '..'), 'MAP_KEY');
  return parts;
}
function absolute(file) {
  need(typeof file === 'string' && /^[A-Za-z]:[\\/][\w.\-/\\]+$/.test(file), 'MAP_PATH');
  const normalized = file.replaceAll('/', '\\');
  need(normalized.slice(3).split('\\').every(p => p && !p.endsWith('.') && p !== '..'), 'MAP_PATH');
  return normalized;
}

function observation(file) {
  const stat = lstatSync(file, { bigint: true });
  need(!stat.isSymbolicLink() && (stat.isFile() || stat.isDirectory()), 'MAP_REPARSE');
  return stat;
}

function verify(file, row) {
  const stat = observation(file);
  const directory = stat.isDirectory();
  need((row.kind === 'directory') === directory && stat.ino !== 0n
    && row.canonicalIdentity[0] === String(stat.dev) && row.canonicalIdentity[1] === String(stat.ino)
    && (directory || row.stamp[0] === String(stat.size)
        && row.stamp[1] === String(stat.mtimeNs) && row.stamp[2] === String(stat.ctimeNs)), 'MAP_STALE');
}

function atRoot(slot, rel) {
  return path.join(slot, ...split(rel));
}

export function makeResolver(slot, document, observeFile = verify) {
  const roots = new Map();
  need(document.anchors && Object.keys(document.anchors).length === allAnchors.length
    && allAnchors.every(key => Object.hasOwn(document.anchors, key)
      && document.anchors[key]?.kind === 'directory'
      && Array.isArray(document.anchors[key].canonicalIdentity)
      && document.anchors[key].canonicalIdentity.length === 2
      && document.anchors[key].canonicalIdentity.every(id => typeof id === 'string' && /^-?\d+$/.test(id))),
  'MAP_ANCHORS');
  for (const [scope, rel] of Object.entries(scopes)) {
    const rows = document.rows[scope];
    need(rows && rows['.']?.kind === 'directory', 'MAP_ROOT');
    const collisions = new Set();
    for (const [key, row] of Object.entries(rows)) {
      split(key);
      need(!collisions.has(key.toUpperCase()), 'MAP_AMBIGUOUS');
      collisions.add(key.toUpperCase());
      need(['directory', 'file', 'missing'].includes(row.kind)
        && (row.kind === 'missing'
          ? scope === 'workspace' && key === missing && row.canonicalIdentity === null && row.stamp === null
          : Array.isArray(row.canonicalIdentity) && row.canonicalIdentity.length === 2
            && row.canonicalIdentity.every(v => typeof v === 'string' && /^-?\d+$/.test(v))
            && (row.kind === 'directory' ? row.stamp === null
              : Array.isArray(row.stamp) && row.stamp.length === 3
                && row.stamp.every(v => typeof v === 'string' && /^-?\d+$/.test(v)))), 'MAP_ROW');
    }
    roots.set(atRoot(slot, rel), { rows, anchors: scope === 'library' ? allAnchors : ['.'] });
  }

  function lookup(input) {
    const normalized = absolute(input);
    for (const [root, { rows, anchors }] of roots) {
      if (normalized !== root && !normalized.startsWith(root + '\\')) continue;
      const key = normalized === root ? '.' : normalized.slice(root.length + 1).replaceAll('\\', '/');
      need(Object.hasOwn(rows, key), 'MAP_UNKNOWN');
      for (const anchor of anchors) observeFile(atRoot(slot, anchor), document.anchors[anchor]);
      const parts = split(key);
      for (let depth = 0; depth < parts.length; depth++) {
        const ancestor = parts.slice(0, depth).join('/') || '.';
        need(Object.hasOwn(rows, ancestor) && rows[ancestor].kind === 'directory', 'MAP_ANCESTOR');
        observeFile(atRoot(root, ancestor), rows[ancestor]);
      }
      const row = rows[key], canonical = atRoot(root, key);
      if (row.kind !== 'missing') {
        observeFile(canonical, row);
        return canonical;
      }
      // Check absence again on every read. There is no fallback from access errors.
      try { observation(canonical); } catch (error) {
        if (error?.code === 'ENOENT') return null;
        throw error;
      }
      fail('MAP_STALE');
    }
    fail('MAP_OUTSIDE');
  }

  return {
    analyzer(file) { return lookup(file) ?? file; },
    native(file) { const result = lookup(file); if (result === null) fail('ENOENT'); return result; },
    compiler(file) { return lookup(file) ?? file; },
  };
}

function needError(call, code) {
  try { call(); }
  catch (error) { need(error?.code === code, 'MAP_VECTOR_MISMATCH'); return true; }
  fail('MAP_VECTOR_NO_ERROR');
}

export function admitMap(slot, tag, mapFile, declaredDigest, junction) {
  need(!active && mapFile === path.join(slot, 'canonical-map.json'), 'MAP_INSTALL_STATE');
  const st = observation(mapFile);
  need(st.isFile() && st.size > 0n && st.size <= 131072n, 'MAP_SIZE');
  const raw = readFileSync(mapFile);
  need(digest(raw) === declaredDigest, 'MAP_SEAL');
  const document = JSON.parse(raw);
  need(document.version === 1 && document.tag === tag && Object.keys(document.rows).sort().join(',') === 'library,workspace',
    'MAP_BINDING');
  const candidate = makeResolver(slot, document);
  const workspace = atRoot(slot, scopes.workspace);
  const first = atRoot(workspace, 'packages/diagnostic/src/index.ts');
  const stdlib = atRoot(atRoot(slot, scopes.library), 'lib.es5.d.ts');
  const absent = atRoot(workspace, missing);

  // The host oracle seals independent stock JS/native observations for these exact rows.
  const ordinary = candidate.native(workspace) === workspace && candidate.analyzer(first) === first
    && candidate.compiler(stdlib) === stdlib;
  const missingFile = candidate.analyzer(absent) === absent && candidate.compiler(absent) === absent
    && needError(() => candidate.native(absent), 'ENOENT');
  const alias = needError(() => candidate.native(atRoot(workspace, 'Packages/diagnostic/src/index.ts')), 'MAP_UNKNOWN');
  const outside = needError(() => candidate.native(workspace + '-unknown\\src.ts'), 'MAP_OUTSIDE')
    && needError(() => candidate.native(atRoot(slot, 'workspace/packages') + '\\..\\package.json'), 'MAP_PATH');
  const reparse = needError(() => observation(junction), 'MAP_REPARSE')
    && needError(() => candidate.native(junction), 'MAP_OUTSIDE');
  const stale = structuredClone(document);
  stale.rows.workspace['packages/diagnostic/src/index.ts'].canonicalIdentity =
    stale.rows.workspace['tsconfig.host.json'].canonicalIdentity;
  const staleId = needError(() => makeResolver(slot, stale).native(first), 'MAP_STALE');
  const duplicate = structuredClone(document);
  duplicate.rows.workspace['PACKAGES/diagnostic/src/index.ts'] = duplicate.rows.workspace['tsconfig.host.json'];
  const ambiguity = needError(() => makeResolver(slot, duplicate), 'MAP_AMBIGUOUS');
  const results = { ordinary, missingFile, alias, outside, reparse, staleId, ambiguity };
  need(Object.values(results).every(value => value === true), 'MAP_VECTOR_FALSE');
  active = candidate;
  return results;
}

function resolver() { need(active, 'MAP_NOT_ADMITTED'); return active; }
export function analyzerPath(file) { return resolver().analyzer(file); }
export function nativePath(file) { return resolver().native(file); }
export function compilerPath(file) { return resolver().compiler(file); }
