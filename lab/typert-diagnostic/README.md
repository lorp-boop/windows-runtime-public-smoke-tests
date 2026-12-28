# Public Typert diagnostic on Windows

This workflow investigates the 300-second generator timeout reported by run
52386358811. Its six synthetic probes cover owned file-descriptor transport
and a Worker, ordinary/junction file identity and realpath, Node's strip
rejection and parameter-property transformation, TypeScript library import
and parse, and entry to JavaScript after the pinned tsx loader. The original
generator, Harness, TSC, CLI bundling and esbuild native transformation remain
outside the workflow.

## Public runner inputs

- Push to `main` with `Collaudo public AppContainer Typert diagnostic once`
  as the exact head commit message and the dedicated workflow in the changed
  paths. Only the first attempt is eligible.
- The checkout uses anonymous HTTPS and the exact commit from the event.
  Assembly requires the unchanged controls from public commit
  `79c5d101dce708618f3e62b9ca1353bb403cdac4` in
  `lab/appcontainer-cli-compile`. The workflow checks each SHA-256. A missing
  or altered control stops assembly.
- Stage exact official Node 24.22.3 and the three npm archives in
  `slice.json` via direct HTTPS, with no redirects, registry resolver, scripts
  or installs. The archive and per-file digests are mandatory. The inventory
  covers 197 regular package files. The esbuild platform executable stays
  excluded, and the exact Node executable is the only staged executable.
- The host supplies the probe from the original post-release dispatch point.
  The copied package trees and the sole extra junction are under read-only
  controls. The original four synthetic host junctions still apply. Temporary
  lane directories use the admitted redirected Temp.

## Controller changes

`host-edits.json` replaces only controller wiring, payload placement, receipt
readback and diagnostic cleanup. It renames the compile-stage messages that
could be mistaken for build success. The original internal oracle slot
names `compileResult` and `bundleReadback` are retained to preserve the
pre-admission logic. They refer to receipt completion and independent marker
readback here. The original host heartbeat and worker remain byte-identical.
The native source, probe before dispatch, Job, token/image allowlist, six
canary controls, ACL checks and independent cleanup verifier are reused.

For the Worker, the main process retains its original flags. The builtin-only
eval thread has empty `execArgv`, uses a fixed exchange, closes its message
port and must exit successfully. The parent waits for the exit, and a lane
transport failure stops subsequent lanes. The runner also verifies the
nonce, marker order and ordinary/junction result shapes after the Job is
empty, rechecks the staged files and single link, removes the verified link,
and runs the original six independent cleanup checks with an additional check
of the separate data staging directory.

## Reading the result

The structured `PUBLIC_AC_TYPERT_DIAGNOSTIC_V1` receipt reports lane outcomes
and any transport stop. A socket creation marker is a Node diagnostic event.
Independent canary listeners and the firewall readback provide the network
observations. A complete diagnostic can contain a failed lane. Only the
final fixed completion line says all diagnostic orchestration and boundary
oracles completed. The workflow provides no G1a admission, performance
benchmark or proof of the generator's internal phase. A successful
`tsx-import` only reaches JavaScript after loader registration. A timeout or
failed lane with bounded markers identifies a candidate boundary for the next
investigation under the same controls.
