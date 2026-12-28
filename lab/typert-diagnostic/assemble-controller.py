"""Assemble the diagnostic controller from exact public inputs without executing it."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

REFERENCE = {
    "host.ps1": "670d0b383865656c0afcf4f82ae4c236914726be17294c1d8a56eaf890149cea",
    "worker.ps1": "0d4fccb787aae64f0cac1665423adeb89d0c71a696f574d3a3e3f99eddeb1ce6",
    "native.cs": "540bf41ab2c1bb7de668b40a6edf86f51f4874def6550f5d40e2e2ff68c080ae",
    "verify-cleanup.ps1": "199fe9e3a39913b7b8811b489818079bcdf33cbdb217d5b0825fbe254f4ee41f",
    "probe.cjs": "31e998a6dad4bac9b08d6879fe92901d63629ccd6c33a80929515680841d2c8b",
    "compat.cjs": "4356088790648c28fbf005d5a8997474c80b8e501abdc6c64a836930e8629a07",
    "fixture.cjs": "d8ba574f0d3f0f0f6efee8cb42cd4f197a83fc6e4bc8a76a1bc69f409cdf4a57",
    "fixture.mjs": "e25ccbf7800286c390ba1041c9ea9bea079494c15bec75553f1293078064f5b8",
    "fixture.json": "7df4c3a5d2d577e3d08a941a2c77ba83defcee03618320b2e3643854336df3e4",
    "run-owned.cjs": "1ebcb2bf151623ee75195041ca0806fdd41ed6cea7b6f54be9807681c54b7e69",
    "path-guard.cjs": "7769ef4355e6fb89719ac354b549c45d128131ffa17fec38294e9b8a12bab4e2",
}
ADAPTERS = {
    "diagnostic-data.py": "diagnostic-data.py",
    "diagnostic_receipt.py": "diagnostic_receipt.py",
    "prepare.ps1": "prepare.ps1",
    "build-driver.cjs": "build-driver.cjs",
    "probe.cjs": "typert-probe.cjs",
    "marker-preload.cjs": "marker-preload.cjs",
    "parameter-fixture.mts": "parameter-fixture.mts",
    "slice.json": "slice.json",
}
MONITOR_START = "   $stage='compile-monitor'\n"
MONITOR_END = "   $stage='compile-exited'\n"
CLEANUP_START = " try{if($cleanup.process){if($ownedStation)"
CLEANUP_END = " try{if($cleanup.process){\n  if($compileSlot"


def need(condition, code):
    if not condition:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def protected_part(text, start, end):
    need(text.count(start) == 1 and text.count(end) == 1, "PROTECTED_RANGE")
    left = text.index(start)
    right = text.index(end)
    need(left < right, "PROTECTED_RANGE")
    return text[left:right]


def adapt_host(raw, edits):
    text = raw.decode("utf-8")
    before = text
    need(len(edits) == 10, "HOST_EDIT_COUNT")
    for old, new in edits:
        need(bool(old) and text.count(old) == 1, "HOST_EDIT_ANCHOR")
        text = text.replace(old, new, 1)
    need(protected_part(before, MONITOR_START, MONITOR_END) ==
         protected_part(text, MONITOR_START, MONITOR_END), "IMMUTABLE_HOST_MONITOR")
    need(protected_part(before, CLEANUP_START, CLEANUP_END) ==
         protected_part(text, CLEANUP_START, CLEANUP_END),
         "IMMUTABLE_BOUNDARY_CLEANUP")
    return text.encode("utf-8")


def data_file(path):
    f = path.lstat()
    need(stat.S_ISREG(f.st_mode) and not getattr(f, "st_file_attributes", 0) & 0x400
         and 0 < f.st_size <= 131072, "ASSEMBLY_INPUT")
    result = path.read_bytes()
    need(len(result) == f.st_size, "ASSEMBLY_SIZE")
    return result


def ordinary_dir(path):
    f = path.lstat()
    need(stat.S_ISDIR(f.st_mode) and not getattr(f, "st_file_attributes", 0) & 0x400, "ASSEMBLY_DIR")


def assemble(reference, adapter, output):
    for location in (reference, adapter, output.parent):
        ordinary_dir(location)
    files = {}
    for name, digest in REFERENCE.items():
        raw = data_file(reference / name)
        need(sha(raw) == digest, "REFERENCE_DIGEST_" + name)
        files[name] = raw
    edits = json.loads(data_file(adapter / "host-edits.json"))
    files["host.ps1"] = adapt_host(files["host.ps1"], edits)
    # Keep the original native helper; add a separate exact diagnostic path guard.
    raw_native = files["native.cs"].decode("utf-8")
    native_anchor = " public static bool VerifyProcessIdentity(uint pid,string user,string app) {"
    need(raw_native.count(native_anchor) == 1, "NATIVE_DIAGNOSTIC_ANCHOR")
    native_method = " public static bool RemoveOwnedDiagnosticJunction(string at){\n   // Diagnostic-only exact host-owned link. No existing fixture guard is widened.\n   var m=System.Text.RegularExpressions.Regex.Match(at,@\"^[A-Za-z]:\\\\public-acstd-([a-f0-9]{32})\\\\controls\\\\typert-tools-([a-f0-9]{32})\\\\tsx\\\\node_modules\\\\esbuild$\");\n   if(!m.Success||m.Groups[1].Value!=m.Groups[2].Value)return false;\n   System.IO.FileAttributes a=System.IO.File.GetAttributes(at);\n   if((a&System.IO.FileAttributes.ReparsePoint)==0||(a&System.IO.FileAttributes.Directory)==0)return false;\n   return RemoveDirectoryW(at);\n }\n"
    files["native.cs"] = raw_native.replace(native_anchor, native_method + native_anchor, 1).encode("utf-8")
    for src, dest in ADAPTERS.items():
        need(dest not in files, "DESTINATION_COLLISION")
        files[dest] = data_file(adapter / src)
    output.mkdir()
    for name, raw in files.items():
        with (output / name).open("xb") as target:
            target.write(raw)
        need(data_file(output / name) == raw, "ASSEMBLY_READBACK")
    return {name: sha(raw) for name, raw in sorted(files.items())}


if __name__ == "__main__":
    result = assemble(*(Path(arg) for arg in sys.argv[1:]))
    if os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
        print("PUBLIC_TY_CONTROLLER_V1:" + json.dumps(result, separators=(",", ":")))
