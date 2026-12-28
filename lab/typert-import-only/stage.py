"""Data-only host staging and independent receipt readback for the native import probe."""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import sys

MANIFEST_SHA = "f1bd07c8e9e856040d70ad2ce187028df351e64e2adfc1fa4b7a3a602a99640d"
SHARED_SHA = "522ba886be505e48f221d483bd67ebad175d14fa3545d7ad5f2b6dcf803b6071"
PIN = "a27af8b2726eccfcbdbffc1c79b5100248bb81bc"
VERSIONS = {"typescript": "6.0.3", "@jridgewell/gen-mapping": "0.3.13",
            "@jridgewell/resolve-uri": "3.1.2", "@jridgewell/sourcemap-codec": "1.5.5",
            "@jridgewell/trace-mapping": "0.3.31"}
CODES = {"EPERM", "EACCES", "ENOENT", "ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND",
         "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX", "ERR_UNKNOWN_FILE_EXTENSION",
         "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING", "ERR_PACKAGE_PATH_NOT_EXPORTED",
         "ERR_INVALID_PACKAGE_CONFIG", "ERR_INVALID_MODULE_SPECIFIER", "OTHER"}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def library():
    path = Path(__file__).with_name("shared-data.py")
    need(sha(path.read_bytes()) == SHARED_SHA, "SHARED_DIGEST")
    spec = importlib.util.spec_from_file_location("verified_shared_data", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_path(name):
    need(re.fullmatch(r"(?:scripts/(?:generate-typert|typert-faces)\.ts|package\.json|LICENSE|"
                      r"packages/typert/generator/(?:package\.json|src/(?:[a-z][a-z0-9-]*/)*[a-z][a-z0-9-]*\.ts))",
                      name) is not None, "SOURCE_SCOPE")


def load_manifest(path, lib):
    raw = lib.read_bounded(path, 131072)
    need(sha(raw) == MANIFEST_SHA, "MANIFEST_DIGEST")
    manifest = json.loads(raw)
    need(manifest["source_pin"] == PIN and manifest["nodeExeSha256"] == lib.NODE_SHA
         and len(manifest["runtime_imports"]) == 18 and len(manifest["source_files"]) == 21
         and set(manifest["staged"]) == set(VERSIONS)
         and sum(len(record["files"]) for record in manifest["staged"].values()) == 258,
         "MANIFEST_SCOPE")
    for name in manifest["source_files"]:
        source_path(name)
    return manifest


def exact_get(host, path, expected=None, maximum=16 * 1024 * 1024):
    need(host in ("raw.githubusercontent.com", "registry.npmjs.org")
         and re.fullmatch(r"/[a-zA-Z0-9_@/.-]+", path)
         and all(part not in ("", ".", "..") for part in path.split("/")[1:]), "ORIGIN")
    for field in ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE"):
        os.environ.pop(field, None)
    conn = http.client.HTTPSConnection(host, context=ssl.create_default_context(), timeout=15)
    try:
        conn.request("GET", path, headers={"Accept-Encoding": "identity"})
        reply = conn.getresponse()
        length = reply.getheader("Content-Length")
        need(reply.status == 200 and not reply.getheader("Location")
             and reply.getheader("Content-Encoding") in (None, "identity")
             and (length is None or (length.isdecimal() and 0 < int(length) <= maximum)), "HTTPS_RESPONSE")
        data = reply.read(maximum + 1)
        need(0 < len(data) <= maximum and (length is None or int(length) == len(data))
             and (expected is None or len(data) == expected), "HTTPS_SIZE")
        return data
    finally:
        conn.close()


def validate_source(raw, fingerprint):
    header = f"blob {len(raw)}\0".encode("ascii")
    need(len(raw) == fingerprint["bytes"] and sha(raw) == fingerprint["sha256"]
         and hashlib.sha1(header + raw, usedforsecurity=False).hexdigest() == fingerprint["gitBlob"],
         "SOURCE_DIGEST")


def inventory(root, manifest, lib):
    """Walk ordinary paths only and require equality with the exact file and directory set."""
    expected = {name: (f["bytes"], f["sha256"]) for name, f in manifest["source_files"].items()}
    for name, record in manifest["staged"].items():
        expected.update({f"node_modules/{name}/{p}": (f["bytes"], f["sha256"])
                         for p, f in record["files"].items()})
    directories = {p.as_posix() for path in expected for p in Path(path).parents} - {"."}
    lib.ordinary(root, True)
    pending = [root]
    files, seen_dirs = set(), set()
    while pending:
        for item in pending.pop().iterdir():
            rel = item.relative_to(root).as_posix()
            if rel in directories:
                lib.ordinary(item, True)
                pending.append(item)
                seen_dirs.add(rel)
            else:
                need(rel in expected, "TREE_UNEXPECTED")
                raw = lib.read_bounded(item, lib.LIMIT)
                need((len(raw), sha(raw)) == expected[rel], "TREE_DIGEST")
                files.add(rel)
    need(files == expected.keys() and directories == seen_dirs, "TREE_INCOMPLETE")


def stage(folder, manifest, lib):
    folder.mkdir()
    tree = folder / "source"
    tree.mkdir()
    raw = lib.fetch("nodejs.org", f"/dist/v24.22.3/{lib.ZIP_NAME}.zip", 48 * 1024 * 1024)
    lib.file_write(folder / "node.exe", lib.node_bytes(raw))
    for path, fingerprint in manifest["source_files"].items():
        data = exact_get("raw.githubusercontent.com", f"/deepseek-ai/deepseek-harness/{PIN}/{path}",
                         fingerprint["bytes"], fingerprint["bytes"])
        validate_source(data, fingerprint)
        target = tree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        lib.file_write(target, data)
    for name, version in VERSIONS.items():
        record = manifest["staged"][name]
        rel = f"/{name}/-/{name.split('/')[-1]}-{version}.tgz"
        need(record["origin"] == "https://registry.npmjs.org" + rel
             and record["identity"] == name + "@" + version, "PACKAGE_ORIGIN")
        archive = exact_get("registry.npmjs.org", rel)
        files = lib.extract_package(archive, record, name, version)
        package = json.loads(files["package.json"])
        need(package.get("dependencies", {}) == manifest["package_imports"][name], "PACKAGE_EDGE")
        for path, raw in files.items():
            target = tree / "node_modules" / name / path
            target.parent.mkdir(parents=True, exist_ok=True)
            lib.file_write(target, raw)
    inventory(tree, manifest, lib)


def place(folder, manifest, controls, slot, lib):
    lib.ordinary(folder, True)
    lib.ordinary(controls, True)
    need({item.name for item in folder.iterdir()} == {"source", "node.exe"}
         and slot.parent == controls and re.fullmatch(r"typert-import-[a-f0-9]{32}", slot.name), "PLACEMENT_SCOPE")
    data = lib.read_bounded(folder / "node.exe", 128 * 1024 * 1024)
    need(sha(data) == lib.NODE_SHA, "NODE_DIGEST")
    inventory(folder / "source", manifest, lib)
    lib.file_write(controls / "node.exe", data)
    slot.mkdir()
    slotted = slot / "source"
    slotted.mkdir()
    names = list(manifest["source_files"])
    names.extend(f"node_modules/{name}/{p}" for name, rec in manifest["staged"].items() for p in rec["files"])
    for name in names:
        target = slotted / name
        target.parent.mkdir(parents=True, exist_ok=True)
        lib.file_write(target, lib.read_bounded(folder / "source" / name, lib.LIMIT))
    inventory(slotted, manifest, lib)


def read_receipt(allowed, temp, tag, nonce, lib):
    need(re.fullmatch(r"[a-f0-9]{32}", tag) and re.fullmatch(r"[a-f0-9]{64}", nonce), "RECEIPT_TAG")
    lib.ordinary(allowed, True)
    lib.ordinary(temp, True)
    slot = temp / ("typert-import-lane-" + tag)
    lib.ordinary(slot, True)
    result = json.loads(lib.read_bounded(allowed / "native-import-result.json", 4096))
    need(set(result) == {"nonce", "scope", "transport", "status", "ms", "markers", "startupCode", "stdoutEmpty"}
         and result["scope"] == "NATIVE_IMPORT_ONLY" and result["nonce"] == nonce
         and type(result["ms"]) is int and 0 <= result["ms"] <= 120000
         and result["transport"] in {"CLOSED", "TIMEOUT", "ERROR"}
         and type(result["stdoutEmpty"]) is bool and result["startupCode"] in CODES | {None}
         and (result["status"] is None or type(result["status"]) is int and 0 <= result["status"] < 256),
         "RECEIPT_SHAPE")
    names = sorted(p.name for p in slot.iterdir())
    need(names in ([], ["before.json"], ["after.json", "before.json"], ["before.json", "error.json"]),
         "MARKER_INVENTORY")
    marks = []
    for name, phase in (("before.json", "BEFORE_IMPORT"), ("after.json", "AFTER_IMPORT"),
                        ("error.json", "IMPORT_ERROR")):
        if name not in names:
            continue
        value = json.loads(lib.read_bounded(slot / name, 1024))
        expected = {"phase": phase, "nonce": nonce}
        if name == "error.json":
            need(value.get("code") in CODES, "ERROR_CLASS")
            expected["code"] = value["code"]
        need(value == expected, "MARKER_CONTENT")
        marks.append(value)
    need(result["markers"] == marks and (not marks or result["startupCode"] is None), "MARKER_READBACK")
    good = result["stdoutEmpty"] and result["transport"] == "CLOSED" and result["status"] == 0 and names == ["after.json", "before.json"]
    expected_error = (result["stdoutEmpty"] and result["transport"] == "CLOSED" and result["status"] == 41
                      and names == ["before.json", "error.json"])
    outcome = ("IMPORTED" if good else "IMPORT_ERROR" if expected_error else
               "TRANSPORT_TIMEOUT" if result["transport"] == "TIMEOUT" else "INCOMPLETE")
    return {"complete": good or expected_error, "outcome": outcome, "ms": result["ms"],
            "events": [mark["phase"] for mark in marks],
            "errorCode": marks[-1].get("code") if marks else result["startupCode"],
            "generation": "NOT_RUN", "runtimeAdmission": False}


def main(args):
    lib = library()
    base = lib.hosted_environment() / "typert-native-import-data-v1"
    action, *rest = args
    if action == "clean-data" and not rest:
        lib.cleanup_data(base)
        print("PUBLIC_TY_NATIVE_DATA_CLEANUP_V1:PASS")
    elif action == "receipt" and len(rest) == 4:
        allowed, temp, tag, nonce = rest
        print(json.dumps(read_receipt(Path(allowed), Path(temp), tag, nonce, lib), separators=(",", ":")))
    else:
        manifest = load_manifest(Path(rest[0]), lib)
        if action == "stage" and len(rest) == 1:
            stage(base, manifest, lib)
            print("PUBLIC_TY_NATIVE_DATA_SEAL_V1:PASS")
        elif action == "place" and len(rest) == 3:
            place(base, manifest, Path(rest[1]), Path(rest[2]), lib)
            print(MANIFEST_SHA)
        elif action == "inventory" and len(rest) == 2:
            slot = Path(rest[1])
            lib.ordinary(slot, True)
            need([item.name for item in slot.iterdir()] == ["source"], "LAYOUT_ROOT")
            inventory(slot / "source", manifest, lib)
            print(MANIFEST_SHA)
        else:
            raise ValueError("ARGUMENTS")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        known = {"MANIFEST_DIGEST", "PACKAGE_ORIGIN", "SOURCE_DIGEST", "HTTPS_RESPONSE", "HTTPS_SIZE",
                 "TAR_REGULAR", "TAR_MEMBER", "TAR_DIGEST", "PACKAGE_SRI", "MARKER_READBACK", "TREE_DIGEST"}
        code = str(error) if isinstance(error, ValueError) and str(error) in known else "CHECK_FAILED"
        print("PUBLIC_TY_NATIVE_STAGE_FAILURE_V1:" + code, file=sys.stderr)
        sys.exit(1)
