import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [tree, nonce, sealed] = process.argv.slice(2);
const digest = raw => createHash('sha256').update(raw).digest('hex');
const codes = new Set(['EPERM', 'EACCES', 'ENOENT', 'ENOTDIR', 'EISDIR', 'ERR_MODULE_NOT_FOUND',
  'MODULE_NOT_FOUND', 'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX', 'ERR_UNKNOWN_FILE_EXTENSION',
  'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING', 'ERR_PACKAGE_PATH_NOT_EXPORTED',
  'ERR_INVALID_PACKAGE_CONFIG', 'ERR_INVALID_MODULE_SPECIFIER']);
const syscalls = new Set(['lstat', 'stat', 'realpath', 'open', 'read', 'write', 'mkdir', 'unlink']);
const disk = readFileSync(sealed);
assert.equal(digest(disk), '6b4c720a70c393bcbddd4b7520754266d63cf571a3809f398249392863e39e24');
assert.ok(import.meta.main && process.argv.length === 5 && /^[a-f0-9]{64}$/.test(nonce)
  && /^[A-Za-z]:\\.*\\controls\\typert-import-[a-f0-9]{32}\\source$/.test(tree)
  && /\\typert-import-lane-[a-f0-9]{32}$/.test(process.cwd()), 'FIXTURE_SCOPE');
const expected = JSON.parse(disk).expected;
const workspace = join(process.cwd(), 'workspace');

function mark(phase, state, extra = {}) {
  writeFileSync(phase.toLowerCase() + '-' + state.toLowerCase() + '.json',
    JSON.stringify({ phase, state, nonce, ...extra }), { flag: 'wx' });
}

function errorFacts(error) {
  const code = codes.has(error?.code) ? error.code
    : error?.code === 'ERR_ASSERTION' ? 'FIXTURE_ORACLE'
      : ['TypertAnalysisError', 'TypertEmitError'].includes(error?.name) ? error.name : 'OTHER';
  const syscall = syscalls.has(error?.syscall) ? error.syscall : null;
  const realpathEperm = code === 'EPERM' && (syscall === 'realpath'
    || (typeof error.stack === 'string' && error.stack.split('\n').slice(1, 7).some(frame =>
      /^\s*at (?:Object\.)?realpathSync(?:\.native)? \(node:fs:\d+(?::\d+)?\)$/.test(frame))));
  return { code, syscall, realpathEperm };
}

let phase = 'IMPORT';
const begin = name => { phase = name; mark(phase, 'BEGIN'); };
try {
  begin('IMPORT');
  const get = rel => import(pathToFileURL(join(tree, rel)).href);
  const [entry, workspaceModule, analyzerModule, writer, faceModule] = await Promise.all([
    get('scripts/generate-typert.ts'),
    get('packages/typert/generator/src/workspace.ts'),
    get('packages/typert/generator/src/compiler/analyzer.ts'),
    get('packages/typert/generator/src/emit/artifact-files.ts'),
    get('scripts/typert-faces.ts'),
  ]);
  assert.equal(typeof entry.generateWorkspaceTypert, 'function');
  const { WorkspaceTypertGenerator, findWorkspaceRoot, hasTypertExport } = workspaceModule;
  const { WorkspaceAnalyzer } = analyzerModule;
  const { writeWorkspaceArtifacts } = writer;
  const faces = faceModule.WORKSPACE_TYPERT_FACES;
  assert.deepEqual(faces, ['host']);
  mark(phase, 'DONE');

  begin('LOCATE');
  const root = findWorkspaceRoot(workspace);
  assert.equal(root, resolve(workspace));
  mark(phase, 'DONE');

  begin('DISCOVER');
  const options = { checkDiagnostics: false, rejectBuildOutputs: true };
  const generator = new WorkspaceTypertGenerator(root, options);
  const candidates = generator.discover(faces, manifest => hasTypertExport(manifest.exports));
  assert.deepEqual(candidates.map(({ package: name, root: at, faces: observed }) => [name, at, observed]),
    [[expected.name, expected.root, [expected.face]]]);
  mark(phase, 'DONE');

  begin('ANALYZE');
  const model = new WorkspaceAnalyzer({ root, faces, ...options, packages: [expected.name] }).analyze();
  assert.deepEqual(model.faces.map(face => [face.face, face.packages.map(pkg => [
    pkg.name, pkg.root, pkg.schemas.map(schema => schema.export.name), pkg.invocations.length,
  ])]), [[expected.face, [[expected.name, expected.root, [expected.schemaExport], 0]]]]);
  mark(phase, 'DONE');

  begin('GENERATE');
  const artifacts = generator.generateContributors(faces);
  assert.equal(artifacts.length, 1);
  const [artifact] = artifacts;
  assert.deepEqual([artifact.package, artifact.packageRoot, artifact.face, artifact.exports, artifact.remote],
    [expected.name, expected.root, expected.face, [expected.schemaExport], undefined]);
  const output = { 'typert.host.d.ts': artifact.dts, 'typert.host.js': artifact.js };
  const digests = Object.fromEntries(expected.outputs.map(name => {
    const data = output[name];
    assert.ok(typeof data === 'string' && Buffer.byteLength(data) > 0
      && Buffer.byteLength(data) <= expected.maxOutputBytes);
    return [name, digest(data)];
  }));
  mark(phase, 'DONE', { digests });

  begin('WRITE');
  writeWorkspaceArtifacts(root, artifacts);
  mark(phase, 'DONE');
} catch (error) {
  mark(phase, 'FAILED', errorFacts(error));
  process.exitCode = 41;
}
