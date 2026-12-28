# Typert native import after the synthetic boundary

This candidate only imports `scripts/generate-typert.ts` from the exact public
source pin `a27af8b2726eccfcbdbffc1c79b5100248bb81bc` inside the existing
AppContainer fixture. The script is imported by a separate ESM main and its
`if (import.meta.main)` entry guard stays false. Neither exported function is
called. No generation, workspace build, Harness, TSX loader or native esbuild
is part of the run.

The run is eligible only after the supervisor confirms independent cleanup of
run 52396025322. The dedicated workflow runs once on a push to `main` with
the exact head message `Collaudo public AppContainer Typert native import once`
and its workflow path in the push. The existing controls under
`lab/appcontainer-cli-compile` and `lab/typert-diagnostic` must retain their
pinned bytes. The workflow uses anonymous checkout, direct HTTPS with no
redirects, and no artifact or connector credentials.

## Inputs and observation

The 18 static runtime modules are pinned by exact Git blob, SHA-256 and size.
Root/module package descriptors and the root license bring the source
inventory to 21 regular files. The direct runtime imports are TypeScript and
`@jridgewell/gen-mapping`, which reaches resolve-uri, sourcemap-codec and
trace-mapping. Only those five archives are staged, with SRI, expected
license, exact dependency declarations and 258 member hashes. Node 24.22.3
is pinned by its official archive and executable digests. The packages
occupy physical directories in the read-only controls. No new junction is
needed. The four synthetic boundary junctions and their cleanup are unchanged.

The original admission check, account, Job, token/image allowlist, monitor,
canaries and independent cleanup verifier are retained. The single diagnostic
leaf uses owned file descriptors and runs Node with the native TypeScript
transform flag and the established preserve-symlinks flags. It has a
30-second deadline. The host verifies the complete input inventory before and
after, and checks the nonce and the exact leaf markers after the Job empties.
`IMPORTED` means the graph evaluated and the two expected exports were
observed. `IMPORT_ERROR` means the leaf reached import and recorded a bounded
error class. A timeout or incomplete receipt cannot be reported as either
observation. The previous realpath observation stays independent. This run
cannot locate the earlier generator timeout within generation, or establish
G1a admission, artifact correctness or compatibility for the native path.

## Static follow-up on canonical paths

The current source is left intact. In analyzer.ts, `realPath` resolves the
input, returns a lexical absolute path for a missing input, and caches only
existing paths after successful `realpathSync`. The canonical path keys
drive containment checks, module identity, source deduplication and edits.
Build-output-guard.ts separately calls `realpathSync.native` and resolves the
nearest canonical ancestor for absent outputs. Its catch also sees access
errors. TypeScript's compiler-host `realpath` is another path that requires
inspection before any productive test. A lexical substitution, suppressing
EPERM, or treating EPERM as missing could change those decisions.

A future adapter could only reproduce the canonical behavior on a frozen,
enumerated compilation tree. The host would resolve the actual paths, record
file and ancestor volume/file identities, seal the map in read-only controls,
and validate aliases and canonical target paths from outside the Job. The
confined side would accept only uniquely mapped inputs, recheck observed
identity and ordinary ancestors, and preserve each call site's handling of
absent paths using independently verified missing entries without negative
caching. Changes in tree membership, case or short-name aliases, directory
links, reparse metadata or file identity would invalidate the map before
further use. Unmapped or ambiguous lookup would stop the probe. Existing
host/guest permissions would remain the same.

Before testing such an adapter, compare both call sites and the compiler
host with stock canonicalization on a disposable reference. Cover ordinary
files and directories, aliases, missing leaf and ancestors, new output
appearance, collision, cross-root targets and links changed after sealing.
If the required lookup set cannot be bounded or cannot be rechecked inside
the existing restrictions, the adapter cannot claim equivalent behavior.
No path adapter is applied by this candidate.
