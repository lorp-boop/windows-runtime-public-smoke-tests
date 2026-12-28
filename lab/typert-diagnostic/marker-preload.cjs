'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isMainThread } = require('node:worker_threads');
const key = Symbol.for('public.typert.diagnostic.v1');

const lanes = new Set(['stdio-worker', 'paths', 'native-strip', 'native-transform', 'typescript', 'tsx-import']);
const codes = new Set(['EPERM', 'EACCES', 'ENOENT', 'ELOOP', 'EINVAL', 'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX',
  'ERR_UNKNOWN_FILE_EXTENSION', 'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING', 'ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND']);

function scope(cwd, temp) {
  const rel = path.win32.relative(temp, cwd);
  const parts = rel.split('\\');
  if (parts.length !== 2 || !/^typert-diag-[a-f0-9]{32}$/.test(parts[0]) || !lanes.has(parts[1])) {
    throw new Error('DIAGNOSTIC_SCOPE');
  }
  return parts[1];
}

if (isMainThread && require.main !== module) {
  const cwd = process.cwd();
  const lane = scope(cwd, os.tmpdir());
  for (const dir of [os.tmpdir(), path.dirname(cwd), cwd]) {
    const st = fs.lstatSync(dir);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('DIAGNOSTIC_SCOPE');
  }
  let sequence = 0;
  const mark = (event, data = null) => {
    if (!/^[A-Z][A-Z0-9_]{0,31}$/.test(event) || sequence >= 16) throw new Error('DIAGNOSTIC_MARKER');
    const payload = JSON.stringify({ lane, event, data });
    if (payload.length > 1024) throw new Error('DIAGNOSTIC_MARKER');
    fs.writeFileSync(path.join(cwd, 'stage-' + String(++sequence).padStart(2, '0') + '.json'), payload, { flag: 'wx' });
  };
  Object.defineProperty(globalThis, key, { value: mark });
  process.on('uncaughtExceptionMonitor', error => {
    try { mark('UNCAUGHT', codes.has(error?.code) ? error.code : 'OTHER'); } catch {}
  });
  mark('PRELOAD', { synchronousHooks: typeof require('node:module').registerHooks === 'function' });
  if (lane === 'tsx-import') {
    const channel = require('node:diagnostics_channel').channel('net.client.socket');
    const observe = () => {
      channel.unsubscribe(observe);
      try { mark('NET_CLIENT_CREATED'); } catch {}
    };
    channel.subscribe(observe);
  }
}

module.exports = { scope, lanes };
