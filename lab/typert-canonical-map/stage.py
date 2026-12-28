"""Maintain a sealed compatibility copy and a stock-host-only path oracle."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

BASE_SHA = "c9fdd517a129ecfab221f4a0f1406961b342918fdaf9eaa48a528e973eff91ed"
NODE_SHA = "86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6"
RESOLVER_SHA = "be7eb63440f6b3d8256a7fcce9dbf1a12dc58a7e75fbb2b70dafec13bf1dd534"
COMPILER_DIR = "packages/typert/generator/src/compiler/"
CASES = {"ordinary", "missingFile", "alias", "outside", "reparse", "staleId", "ambiguity"}
FILES = Path(__file__).parent


def need(ok, tag):
    if not ok:
        raise ValueError(tag)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def load():
    base = FILES / "stage-generation.py"
    need(sha(base.read_bytes()) == BASE_SHA, "BASE_SHA")
    layer = module("generation_stage", base)
    layer.CODES |= {"MAP_PATH", "MAP_UNKNOWN", "MAP_OUTSIDE", "MAP_STALE", "MAP_ANCESTOR", "MAP_REPARSE"}
    delta = module("source_delta", FILES / "source-delta.py")
    prior = layer.load_prior()
    return layer, prior, prior.library(), delta


def safe_slot(slot, lib):
    text = str(slot)
    match = re.fullmatch(r"[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\typert-import-([a-f0-9]{32})", text)
    need(match and match[1] == match[2], "MAP_SCOPE")
    for at in (slot.parent.parent, slot.parent, slot):
        lib.ordinary(at, True)
    return match[1]


def compatible_manifest(manifest, resolver, delta):
    copy = dict(manifest, source_files=dict(manifest["source_files"]))
    for name, digest in delta.PATCHED.items():
        expected = copy["source_files"][name]
        copy["source_files"][name] = {"bytes": expected["bytes"], "sha256": digest}
        # The size is taken from the deterministic output during admission below.
    copy["source_files"][COMPILER_DIR + "canonical-map.mjs"] = {"bytes": len(resolver), "sha256": RESOLVER_SHA}
    return copy


def expected_compatible(slot, manifest, lib, delta):
    resolver = lib.read_bounded(FILES / "canonical-map.mjs", 131072)
    need(sha(resolver) == RESOLVER_SHA, "RESOLVER_SHA")
    compat = compatible_manifest(manifest, resolver, delta)
    patches = {}
    for name in delta.ORIGINAL:
        stock = lib.read_bounded(slot / "source" / name, lib.LIMIT)
        patches[name] = delta.adapt(name, stock)
        compat["source_files"][name]["bytes"] = len(patches[name])
    return compat, patches, resolver


def check_workspace(slot, layer, lib, contract):
    # Same author-provided fixture bytes, no output directory in the sealed analysis tree.
    found = layer.inspect_workspace(slot / "workspace", contract, lib)
    need(not found and not os.path.lexists(slot / "workspace" / contract["expected"]["root"] / "lib"),
         "SEALED_WORKSPACE")


def host_oracle(mode, slot, lib):
    safe_slot(slot, lib)
    node = slot.parent / "node.exe"
    need(sha(lib.read_bounded(node, 128 * 1024 * 1024)) == NODE_SHA, "HOST_NODE_PIN")
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    result = subprocess.run([str(node), str(FILES / "host-map.cjs"), mode, str(slot)], cwd=slot,
                            env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    if result.returncode and re.fullmatch(rb"HOST_[A-Z_]+\r?\n", result.stderr):
        raise ValueError(result.stderr.decode("ascii").strip())
    digest = result.stdout.decode("ascii", errors="strict").strip()
    need(result.returncode == 0 and not result.stderr and re.fullmatch(r"[a-f0-9]{64}", digest), "HOST_ORACLE")
    need(sha(lib.read_bounded(slot / "canonical-map.json", 131072)) == digest, "HOST_MAP_DIGEST")
    return digest


def complete_place(slot, manifest, layer, prior, lib, delta):
    safe_slot(slot, lib)
    prior.inventory(slot / "source", manifest, lib)
    checked, patches, resolver = expected_compatible(slot, manifest, lib, delta)
    compat = slot / "compat"
    # Source was checked immediately above and no guest has been started.
    shutil.copytree(slot / "source", compat)
    for name, data in patches.items():
        target = compat / name
        need(sha(lib.read_bounded(target, lib.LIMIT)) == delta.ORIGINAL[name], "PATCH_COPY")
        target.write_bytes(data)
    lib.file_write(compat / COMPILER_DIR / "canonical-map.mjs", resolver)
    prior.inventory(compat, checked, lib)

    contract = json.loads(layer.contract_bytes(lib))
    workspace = slot / "workspace"
    workspace.mkdir()
    for rel, content in contract["files"].items():
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        lib.file_write(target, content.encode("utf-8"))
    check_workspace(slot, layer, lib, contract)
    # Map is sealed after the host applies and checks read-only ACLs.


def inventory(slot, manifest, layer, prior, lib, delta):
    safe_slot(slot, lib)
    need({item.name for item in slot.iterdir()} == {"source", "compat", "workspace", "canonical-map.json"}, "MAP_SLOT")
    prior.inventory(slot / "source", manifest, lib)
    checked, _, _ = expected_compatible(slot, manifest, lib, delta)
    prior.inventory(slot / "compat", checked, lib)
    check_workspace(slot, layer, lib, json.loads(layer.contract_bytes(lib)))
    return host_oracle("check", slot, lib)


def gate_receipt(allowed, temp, tag, nonce, layer, prior, lib, delta):
    controls = allowed.parent / "controls"
    slot = controls / ("typert-import-" + tag)
    need(safe_slot(slot, lib) == tag, "MAP_SCOPE")
    manifest = prior.load_manifest(controls / "manifest.json", lib)
    digest = inventory(slot, manifest, layer, prior, lib, delta)
    contract = json.loads(layer.contract_bytes(lib))
    receipt = layer.receipt(allowed, temp, tag, nonce, lib, contract)
    at = allowed / "adapter-gate.json"
    gate = layer.read_json(at, lib, 4096) if os.path.lexists(at) else None
    if gate is None:
        need(receipt["lastStage"] is None, "MISSING_ADAPTER_GATE")
        return dict(receipt, complete=False, adapterGate="INCOMPLETE")
    need(gate.get("nonce") == nonce and gate.get("mapSha256") == digest, "GATE_BINDING")
    if gate.get("status") == "PASS":
        valid = (set(gate) == {"status", "nonce", "mapSha256", "cases"}
                 and type(gate.get("cases")) is dict and set(gate["cases"]) == CASES
                 and all(value is True for value in gate["cases"].values()))
        need(valid, "GATE_CASES")
        return dict(receipt, adapterGate="PASS", stockHostOracle="PASS", adapterCases=gate["cases"])
    need(gate.get("status") == "REJECTED" and set(gate) == {"status", "nonce", "mapSha256", "code"}
         and receipt["lastStage"] is None and re.fullmatch(r"MAP_[A-Z_]+", gate.get("code", "")), "GATE_FAILURE_SHAPE")
    return dict(receipt, complete=False, adapterGate="REJECTED", adapterCode=gate["code"])


def main(args):
    layer, prior, lib, delta = load()
    lib.hosted_environment()
    action, *rest = args
    if action == "place" and len(args) == 4:
        layer.main(args)
        complete_place(Path(rest[2]), prior.load_manifest(Path(rest[0]), lib), layer, prior, lib, delta)
    elif action == "seal" and len(args) == 3:
        slot = Path(rest[1])
        safe_slot(slot, lib)
        need({item.name for item in slot.iterdir()} == {"source", "compat", "workspace"}, "MAP_PRESEAL_SLOT")
        manifest = prior.load_manifest(Path(rest[0]), lib)
        prior.inventory(slot / "source", manifest, lib)
        checked, _, _ = expected_compatible(slot, manifest, lib, delta)
        prior.inventory(slot / "compat", checked, lib)
        check_workspace(slot, layer, lib, json.loads(layer.contract_bytes(lib)))
        host_oracle("seal", slot, lib)
        inventory(slot, manifest, layer, prior, lib, delta)
        print(prior.MANIFEST_SHA)
    elif action == "inventory" and len(args) == 3:
        inventory(Path(rest[1]), prior.load_manifest(Path(rest[0]), lib), layer, prior, lib, delta)
        print(prior.MANIFEST_SHA)
    elif action == "receipt" and len(args) == 5:
        allowed, temp, tag, nonce = rest
        result = gate_receipt(Path(allowed), Path(temp), tag, nonce, layer, prior, lib, delta)
        print(json.dumps(result, separators=(",", ":")))
    elif action in {"stage", "clean-data"}:
        layer.main(args)
    else:
        raise ValueError("ACTION_INVALID")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        known = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[A-Z][A-Z_]{1,63}", str(error)) else "CHECK_FAILED"
        print("PUBLIC_TY_CANONICAL_STAGE_FAILURE_V1:" + known, file=sys.stderr)
        sys.exit(1)
