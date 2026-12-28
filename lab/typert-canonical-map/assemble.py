"""Assemble the proven boundary unchanged and replace only the diagnostic payload."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys

BASE = {
    "assemble.py": "d2d8d0aac83f7cf3340b6a0e0fb7d3af008c70c4448c5b166172cbce8df0cb0b",
    "build-driver.cjs": "c742d16b297e7eb456fea1ada201c5175f8d38ad77a54f78cbee72708f68cc40",
    "import-fixture.mjs": "d060054cb7138fc6cb279d4d682fb997cf12a36a091d557624b34e7b96e22dba",
    "stage.py": "c9fdd517a129ecfab221f4a0f1406961b342918fdaf9eaa48a528e973eff91ed",
    "workspace-contract.json": "6b4c720a70c393bcbddd4b7520754266d63cf571a3809f398249392863e39e24",
}
HOST_SHA = "dc02130d068e98d888b4a2eddeb07451f27a7a150c7cf7c2eaa22d657f7e9981"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, code):
    if not ok:
        raise ValueError(code)


def data(path):
    item = path.lstat()
    need(stat.S_ISREG(item.st_mode) and not getattr(item, "st_file_attributes", 0) & 0x400
         and 0 < item.st_size <= 131072, "ASSEMBLY_INPUT")
    return path.read_bytes()


def replace(text, old, new):
    need(text.count(old) == 1, "ASSEMBLY_ANCHOR")
    return text.replace(old, new, 1)


def leaf(raw):
    text = raw.decode("utf-8")
    text = replace(text, "import { join, resolve } from 'node:path';", "import { dirname, join, resolve } from 'node:path';")
    text = replace(text, "const [tree, nonce, sealed] = process.argv.slice(2);",
        "const [tree, nonce, sealed, mapSha, gateFile, junction] = process.argv.slice(2);")
    text = replace(text, "process.argv.length === 5", "process.argv.length === 8")
    text = replace(text, r"32}\\source$", r"32}\\compat$")
    text = replace(text, "const workspace = join(process.cwd(), 'workspace');",
        "const inputSlot = dirname(tree);\nconst workspace = join(inputSlot, 'workspace');\n"
        "const outputWorkspace = join(process.cwd(), 'workspace');")
    text = replace(text, "writeWorkspaceArtifacts(root, artifacts);", "writeWorkspaceArtifacts(outputWorkspace, artifacts);")
    text = replace(text, "let phase = 'IMPORT';", """// Confirm the sealed-map gate before any generator module is evaluated.
const tag = /typert-import-([a-f0-9]{32})$/.exec(inputSlot)?.[1];
assert.ok(tag && /^[a-f0-9]{64}$/.test(mapSha)
  && gateFile === join(dirname(dirname(inputSlot)), 'allowed', 'adapter-gate.json'));
try {
  const at = join(tree, 'packages/typert/generator/src/compiler/canonical-map.mjs');
  const { admitMap } = await import(pathToFileURL(at).href);
  const cases = admitMap(inputSlot, tag, join(inputSlot, 'canonical-map.json'), mapSha, junction);
  writeFileSync(gateFile, JSON.stringify({ nonce, mapSha256: mapSha, status: 'PASS', cases }), { flag: 'wx' });
} catch (error) {
  const code = typeof error?.code === 'string' && /^MAP_[A-Z_]+$/.test(error.code) ? error.code : 'MAP_CHECK_FAILED';
  writeFileSync(gateFile, JSON.stringify({ nonce, mapSha256: mapSha, status: 'REJECTED', code }), { flag: 'wx' });
  process.exit(42);
}

let phase = 'IMPORT';""")
    text = replace(text, "const code = codes.has(error?.code) ? error.code",
        "const code = (codes.has(error?.code) || "
        "['MAP_PATH','MAP_UNKNOWN','MAP_OUTSIDE','MAP_STALE','MAP_ANCESTOR','MAP_REPARSE'].includes(error?.code)) ? error.code")
    return text.encode("utf-8")


def driver(raw):
    text = raw.decode("utf-8")
    text = replace(text, "const source = guard.ordinaryDirectory(tree, path.join(tree, 'source'));",
        """const source = guard.ordinaryDirectory(tree, path.join(tree, 'compat'));
  const map = guard.ordinaryFile(tree, path.join(tree, 'canonical-map.json'));
  need(fs.lstatSync(map).size <= 131072, 'MAP_SIZE');
  const seal = sha(fs.readFileSync(map));
  const gate = path.join(cfg.allowed, 'adapter-gate.json');
  const junction = path.join(temp, 'host-junctions-' + tag, 'parent', 'link-a');""")
    text = replace(text, "fixture, source, cfg.nonce, contractPath]", "fixture, source, cfg.nonce, contractPath, seal, gate, junction]")
    return text.encode("utf-8")


def assemble(reference, diagnostic, import_only, generation, adapter, output):
    for path in (reference, diagnostic, import_only, generation, adapter, output.parent):
        info = path.lstat()
        need(stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400, "ASSEMBLY_DIR")
    pinned = {name: data(generation / name) for name in BASE}
    need(all(sha(pinned[name]) == digest for name, digest in BASE.items()), "PREVIOUS_ASSEMBLY")
    spec = importlib.util.spec_from_file_location("reviewed_assembler", generation / "assemble.py")
    previous = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(previous)
    previous.assemble(reference, diagnostic, import_only, generation, output)

    host = output / "host.ps1"
    need(sha(data(host)) == HOST_SHA, "HOST_CHANGED")
    new = {name: data(adapter / name) for name in ("host-map.cjs", "source-delta.py", "canonical-map.mjs")}
    new["stage-generation.py"] = pinned["stage.py"]
    overwrite = {"stage.py": data(adapter / "stage.py"), "import-fixture.mjs": leaf(pinned["import-fixture.mjs"]),
                 "build-driver.cjs": driver(pinned["build-driver.cjs"])}
    for name, content in new.items():
        with (output / name).open("xb") as target:
            target.write(content)
    for name, content in overwrite.items():
        need(data(output / name) == pinned[name], "ASSEMBLED_BASE")
        (output / name).write_bytes(content)
    need(sha(data(host)) == HOST_SHA, "HOST_CHANGED")
    # Seal after the ACL has been applied; the earlier seal was before the ACL.
    host_text = data(host).decode("utf-8")
    fixed_host = replace(host_text, " Set-FixtureAcl $compileSlot 'ReadAndExecute' 'ReadAndExecute'\n", " Set-FixtureAcl $compileSlot 'ReadAndExecute' 'ReadAndExecute'\n Initialize-DiagnosticMap $compileSlot\n").encode("utf-8")
    need(sha(fixed_host) == "0e4c30e5f91689b70b0a40ce7c225c4a69fcc10b8eb44f4d062df0c68016bfaa", "FIXED_HOST_HASH")
    host.write_bytes(fixed_host)
    prepare = output / "prepare.ps1"
    prepare_raw = data(prepare)
    need(sha(prepare_raw) == "0f049d84d8d9c1a16259101fcde862412be15e42516cbf1d78da092fa3465b26", "PREPARE_PIN")
    fixed_prepare = prepare_raw + "\n# The one exact canonical map is sealed only after the parent ACL is verified.\nfunction Initialize-DiagnosticMap([string]$slot){\n if($slot -cne (Join-Path $controls ('typert-import-'+$tag)) -or -not(Fixed-OrdinaryDirectory $root $slot)){throw 'MAP_SEAL_SCOPE'}\n if(Test-Path -LiteralPath (Join-Path $slot 'canonical-map.json')){throw 'MAP_SEAL_COLLISION'}\n if((Invoke-Diagnostic @('seal',(Join-Path $controls 'manifest.json'),$slot)) -cne $script:DiagnosticSliceSha){throw 'MAP_SEAL_FAILED'}\n}\n".encode("utf-8")
    need(sha(fixed_prepare) == "d7605ae13a8c163e6819f69a5c6b9817748d54cadb58b5d51744cde19ae06d8c", "FIXED_PREPARE_HASH")
    prepare.write_bytes(fixed_prepare)
    need(data(host) == fixed_host and data(prepare) == fixed_prepare, "POST_ACL_ASSEMBLY_READBACK")
    print("PUBLIC_TY_CANONICAL_ASSEMBLY_V1:" + sha(data(host)))


if __name__ == "__main__":
    assemble(*(Path(arg) for arg in sys.argv[1:]))
