"""Exact source-only edits for the two canonicalization owners in the disposable copy."""
import hashlib

ANALYZER = "packages/typert/generator/src/compiler/analyzer.ts"
GUARD = "packages/typert/generator/src/compiler/build-output-guard.ts"
ORIGINAL = {
    ANALYZER: "34fd985d8460d01e7d3d9cca681abad313a4376d01c7198629868eb1b11d990c",
    GUARD: "e830de7dfabd54b3d4ff5b2ae325472859d41d300044a98383855521a8e50965",
}
PATCHED = {ANALYZER: "cdbd9c320bbab81fad07fd156af7bf4001d4c054f2482bc6e3b1876f4fdc8464", GUARD: "fb7b5c1d28345567cc4629a63aebd12163366a3b448b4bb271a003d58b43ef71"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def replace_exact(text, before, after):
    if text.count(before) != 1:
        raise ValueError("PATCH_ANCHOR")
    return text.replace(before, after, 1)


def adapt(name, raw, validate_output=True):
    if sha(raw) != ORIGINAL[name]:
        raise ValueError("PATCH_INPUT")
    text = raw.decode("utf-8")
    if name == ANALYZER:
        text = replace_exact(text, "import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'",
            "import { existsSync, readFileSync, writeFileSync } from 'node:fs'\n"
            "import { analyzerPath, compilerPath } from './canonical-map.mjs'")
        text = replace_exact(text, "      const host = ts.createCompilerHost(options)\n",
            "      const host = ts.createCompilerHost(options)\n"
            "      if (host.realpath !== undefined) host.realpath = compilerPath\n")
        text = replace_exact(text, "const realPathCache = new Map<string, string>()\n", "")
        text = replace_exact(text, """  const cached = realPathCache.get(absolute)
  if (cached !== undefined) return cached
  // Only existing paths are memoized: a path can come into existence later,
  // but an existing path's canonical form is stable for the process lifetime
  // (analysis edits rewrite file contents, never the directory tree).
  if (!existsSync(absolute)) return absolute
  const resolved = realpathSync(absolute)
  realPathCache.set(absolute, resolved)
  return resolved""", "  return analyzerPath(absolute)")
    else:
        text = replace_exact(text, "import { existsSync, readFileSync, realpathSync } from 'node:fs'",
            "import { existsSync, readFileSync } from 'node:fs'\n"
            "import { nativePath } from './canonical-map.mjs'")
        text = replace_exact(text, "  private readonly realPaths = new Map<string, string>()\n", "")
        text = replace_exact(text, """    const cached = this.realPaths.get(absolute)
    if (cached !== undefined) return cached
""", "")
        text = replace_exact(text, "      real = realpathSync.native(absolute)", "      real = nativePath(absolute)")
        text = replace_exact(text, "    this.realPaths.set(absolute, real)\n", "")
    output = text.encode("utf-8")
    if validate_output and sha(output) != PATCHED[name]:
        raise ValueError("PATCH_OUTPUT")
    return output
