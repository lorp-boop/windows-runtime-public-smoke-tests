"""Build only the public controller adapter, with the earlier monitor and native code unchanged."""
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import sys

BASE = {
    "assemble-controller.py": "055e64303780924edab0bc52349d7308c9ae2f48731f10b727275aa48d6e2dbb",
    "host-edits.json": "1a6f582d5b66e40842e21fd32146f50ecb0a2e819e5b619e350ac16cd2a7dc99",
    "diagnostic-data.py": "522ba886be505e48f221d483bd67ebad175d14fa3545d7ad5f2b6dcf803b6071",
}
ADAPTER = ("prepare.ps1", "stage.py", "manifest.json", "build-driver.cjs", "import-fixture.mjs")
SCOPE = "PUBLIC_AC_TYPERT_NATIVE_IMPORT"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ordinary(path, directory):
    st = path.lstat()
    need((stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)
         and not getattr(st, "st_file_attributes", 0) & 0x400, "ASSEMBLY_PATH")
    return st


def raw_file(path):
    st = ordinary(path, False)
    need(0 < st.st_size <= 131072, "ASSEMBLY_BOUNDS")
    return path.read_bytes()


def exact(text, before, after):
    need(text.count(before) == 1, "ADAPTER_ANCHOR")
    return text.replace(before, after, 1)


def module(path):
    spec = importlib.util.spec_from_file_location("reviewed_public_adapter", path)
    lib = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lib)
    return lib


def assemble(reference, previous, adapter, output):
    for path in (reference, previous, adapter, output.parent):
        ordinary(path, True)
    before = {name: raw_file(previous / name) for name in BASE}
    for name, digest in BASE.items():
        need(sha(before[name]) == digest, "BASE_" + name)
    common = module(previous / "assemble-controller.py")
    files = {name: raw_file(reference / name) for name in common.REFERENCE}
    for name, digest in common.REFERENCE.items():
        need(sha(files[name]) == digest, "REFERENCE_" + name)
    edits = json.loads(before["host-edits.json"])
    edits[0][1] = exact(edits[0][1], "'typert-probe.cjs','marker-preload.cjs','parameter-fixture.mts','slice.json'",
                         "'import-fixture.mjs','manifest.json'")
    edits[1][1] = exact(edits[1][1], "('typert-tools-'+$tag)", "('typert-import-'+$tag)")
    edits[1][1] = exact(edits[1][1], " New-DiagnosticJunction $compileSlot\n $checks.placementHost=$true\n",
                        " $checks.placementHost=Test-DiagnosticPlacement $compileSlot\n")
    edits[6][1] = (
        "  if($compileSlot -and (Test-Path -LiteralPath $compileSlot)){\n"
        "   $checks.layoutCleanup=(Fixed-OrdinaryDirectory $root $compileSlot) -and (Test-DiagnosticPlacement $compileSlot)\n"
        "  }else{$checks.layoutCleanup=$true}\n }}catch{}\n"
    )
    edits[3][1] = SCOPE + "_PRE_ADMISSION_V1:PASS"
    edits[7][1] = exact(edits[7][1], "PUBLIC_AC_TYPERT_DIAGNOSTIC", SCOPE + "_RECEIPT")
    edits[9][1] = "Write-Host '" + SCOPE + "_COMPLETE_V1:PASS'"
    files["host.ps1"] = common.adapt_host(files["host.ps1"], edits)
    files["shared-data.py"] = before["diagnostic-data.py"]
    files.update({name: raw_file(adapter / name) for name in ADAPTER})
    output.mkdir()
    for name, raw in files.items():
        with (output / name).open("xb") as target:
            target.write(raw)
        need(raw_file(output / name) == raw, "ASSEMBLY_READBACK")
    print("PUBLIC_AC_TYPERT_NATIVE_IMPORT_ASSEMBLED_V1:" + sha(files["host.ps1"]))


if __name__ == "__main__":
    assemble(*(Path(arg) for arg in sys.argv[1:]))
