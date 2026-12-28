import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [entry, nonce] = process.argv.slice(2);
const codes = new Set(['EPERM', 'EACCES', 'ENOENT', 'ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND',
  'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX', 'ERR_UNKNOWN_FILE_EXTENSION', 'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING',
  'ERR_PACKAGE_PATH_NOT_EXPORTED', 'ERR_INVALID_PACKAGE_CONFIG', 'ERR_INVALID_MODULE_SPECIFIER']);
if (!import.meta.main || process.argv.length !== 4 || !/^[a-f0-9]{64}$/.test(nonce)
    || !/^[A-Za-z]:\\.*\\source\\scripts\\generate-typert\.ts$/.test(entry)) throw Error('FIXTURE_SCOPE');

function mark(file, phase, details = {}) {
  writeFileSync(file + '.json', JSON.stringify({ phase, nonce, ...details }), { flag: 'wx' });
}

mark('before', 'BEFORE_IMPORT');
try {
  // This is the entry of this probe, so the target module's import.meta.main is false.
  // Keep the namespace uninvoked. Check its actual exports only.
  const namespace = await import(pathToFileURL(entry).href);
  if (typeof namespace.generateWorkspaceTypert !== 'function' || typeof namespace.main !== 'function') {
    throw Error('EXPORT_SHAPE');
  }
  mark('after', 'AFTER_IMPORT');
} catch (error) {
  mark('error', 'IMPORT_ERROR', { code: codes.has(error?.code) ? error.code : 'OTHER' });
  process.exitCode = 41;
}
