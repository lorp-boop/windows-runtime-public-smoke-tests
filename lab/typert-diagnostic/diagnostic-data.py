"""Host-only data staging for the public Windows diagnostic. No package is executed."""
import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import sys
import tarfile
import zipfile


SLICE_SHA = "6d597d14b24379f5843e714dc112fe63de7069ede58b61842bcb528e0ca59ab2"
NODE_SHA = "86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6"
ZIP_SHA = "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f"
ZIP_NAME = "node-v24.22.3-win-x64"
PACKAGES = {"tsx": "4.23.13", "esbuild": "0.28.1", "typescript": "6.0.3"}
LIMIT = 16 * 1024 * 1024
REPARSE = 0x400


def need(condition, code):
    if not condition:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ordinary(path, directory=False):
    result = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    need(kind(result.st_mode) and not getattr(result, "st_file_attributes", 0) & REPARSE,
         "ORDINARY")
    return result


def read_bounded(path, limit):
    result = ordinary(path)
    need(0 < result.st_size <= limit, "FILE_BOUNDS")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    need(len(data) == result.st_size, "FILE_LENGTH")
    return data


def file_write(path, data):
    with path.open("xb") as output:
        output.write(data)


def valid_path(name):
    need(len(name) <= 220 and all(re.fullmatch(r"[A-Za-z0-9_.-]+", part)
        and not part.endswith(".") and part.casefold() not in (".git", "node_modules")
        and not re.fullmatch(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", part, re.I)
        for part in name.split("/")), "MEMBER_PATH")


def load_manifest(path):
    raw = read_bounded(path, 131072)
    need(sha(raw) == SLICE_SHA, "SLICE_DIGEST")
    manifest = json.loads(raw)
    need(set(manifest["staged"]) == set(PACKAGES)
         and manifest["nodeExeSha256"] == NODE_SHA
         and manifest["junction"] == {"link": "tsx/node_modules/esbuild", "target": "esbuild"}
         and manifest["held"]["@esbuild/win32-x64@0.28.1"]["materialize"] is False,
         "SLICE_SHAPE")
    for name, version in PACKAGES.items():
        info = manifest["staged"][name]
        expected = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
        need(info["origin"] == expected and info["identity"] == f"{name}@{version}",
             "PACKAGE_PIN")
        names = set()
        for rel, item in info["files"].items():
            valid_path(rel)
            need(rel.casefold() not in names and 0 < item["bytes"] <= LIMIT
                 and re.fullmatch(r"[a-f0-9]{64}", item["sha256"]), "INVENTORY")
            names.add(rel.casefold())
    need(sum(len(record["files"]) for record in manifest["staged"].values()) == 197,
         "SLICE_FILE_COUNT")
    return manifest


def hosted_environment():
    required = {"RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Windows",
        "GITHUB_REPOSITORY": "lorp-boop/windows-runtime-public-smoke-tests",
        "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "push"}
    need(os.name == "nt" and all(os.environ.get(k) == v for k, v in required.items())
         and re.fullmatch(r"[0-9]+", os.environ.get("GITHUB_RUN_ID", "")), "HOSTED_ONLY")
    env = Path(os.environ["RUNNER_TEMP"])
    need(env.is_absolute(), "RUNNER_TEMP")
    for item in reversed((env, *env.parents)):
        ordinary(item, True)
    return env


def fetch(host, path, cap):
    # Direct pinned HTTPS, no redirects, proxies, auth headers, or package-manager config.
    need(host in ("nodejs.org", "registry.npmjs.org")
         and path.startswith("/") and re.fullmatch(r"/[a-zA-Z0-9/_.-]+", path), "ORIGIN")
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE"):
        os.environ.pop(key, None)
    ctx = ssl.create_default_context()
    connection = http.client.HTTPSConnection(host, timeout=15, context=ctx)
    try:
        connection.request("GET", path, headers={"Accept-Encoding": "identity"})
        reply = connection.getresponse()
        need(reply.status == 200 and not reply.getheader("Location")
             and reply.getheader("Content-Encoding") in (None, "identity"), "HTTPS_RESPONSE")
        length = reply.getheader("Content-Length")
        need(length is None or (length.isdecimal() and 0 < int(length) <= cap), "HTTPS_SIZE")
        result = reply.read(cap + 1)
        need(0 < len(result) <= cap and (length is None or len(result) == int(length)), "HTTPS_READ")
        return result
    finally:
        connection.close()


def node_bytes(raw):
    need(len(raw) == 37762649 and sha(raw) == ZIP_SHA, "NODE_ARCHIVE")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = [item for item in archive.infolist() if item.filename == f"{ZIP_NAME}/node.exe"]
        need(len(members) == 1, "NODE_MEMBER")
        item = members[0]
        need(not item.is_dir() and not item.flag_bits & 1 and 0 < item.file_size <= 128 * 1024 * 1024
             and (item.external_attr >> 16) & 0xF000 in (0, 0x8000)
             and not item.external_attr & 0x410, "NODE_TYPE")
        with archive.open(item) as source:
            data = source.read(item.file_size + 1)
        need(len(data) == item.file_size and sha(data) == NODE_SHA, "NODE_DIGEST")
        return data


def extract_package(raw, record, name, version):
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    need(integrity == record["integrity"], "PACKAGE_SRI")
    expected = record["files"]
    directories = {"package"}
    for rel in expected:
        valid_path(rel)
        directories.update("package/" + str(item) for item in Path(rel).parents if str(item) != ".")
    directories = {name.replace("\\", "/") for name in directories}
    seen = set()
    files = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for item in archive:
            full = item.name
            valid_path(full)
            need(full.casefold() not in seen and len(seen) < 512
                 and not item.sparse and not (set(item.pax_headers) - {"path", "mtime", "atime", "ctime"}),
                 "TAR_MEMBER")
            seen.add(full.casefold())
            if item.isdir():
                need(full in directories and item.size == 0, "TAR_DIRECTORY")
                continue
            rel = full.removeprefix("package/")
            need(rel != full and item.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                 and rel in expected and item.size == expected[rel]["bytes"]
                 and 0 < item.size <= LIMIT, "TAR_REGULAR")
            total += item.size
            need(total <= 64 * 1024 * 1024, "TAR_INFLATION")
            with archive.extractfile(item) as source:
                data = source.read(item.size + 1)
            need(len(data) == item.size and sha(data) == expected[rel]["sha256"], "TAR_DIGEST")
            files[rel] = data
    need(files.keys() == expected.keys(), "TAR_INVENTORY")
    package = json.loads(files["package.json"])
    need((package["name"], package["version"], package["license"]) == (name, version, record["license"]),
         "PACKAGE_IDENTITY")
    return files


def package_tree(base, expected, with_link=False):
    ordinary(base, True)
    seen = set()
    dirs = {parent.as_posix() for rel in expected for parent in Path(rel).parents} - {"."}
    pending = [base]
    while pending:
        for item in pending.pop().iterdir():
            rel = item.relative_to(base).as_posix()
            if with_link and rel == "node_modules":
                ordinary(item, True)
                need([p.name for p in item.iterdir()] == ["esbuild"], "LINK_INVENTORY")
            elif rel in dirs:
                ordinary(item, True)
                pending.append(item)
            else:
                need(rel in expected and rel not in seen, "PACKAGE_INVENTORY")
                data = read_bounded(item, LIMIT)
                need(expected[rel] == {"bytes": len(data), "sha256": sha(data)}, "PLACED_DIGEST")
                seen.add(rel)
    need(seen == expected.keys(), "MISSING_FILE")


def tools_tree(root, manifest, with_link=False):
    ordinary(root, True)
    need({item.name for item in root.iterdir()} == PACKAGES.keys(), "TOOLS_INVENTORY")
    for name in PACKAGES:
        package_tree(root / name, manifest["staged"][name]["files"], with_link and name == "tsx")
    if with_link:
        alias = root / "tsx/node_modules/esbuild"
        linked = alias.lstat()
        need(getattr(linked, "st_reparse_tag", None) == 0xA0000003
             and alias.resolve(strict=True) == (root / "esbuild").resolve(strict=True), "LINK_TARGET")
        left = ordinary(alias / "lib/main.js")
        right = ordinary(root / "esbuild/lib/main.js")
        need(left.st_ino and os.path.samestat(left, right), "LINK_FILE_ID")


def data_stage(stage, manifest):
    stage.mkdir()
    raw = fetch("nodejs.org", f"/dist/v24.22.3/{ZIP_NAME}.zip", 48 * 1024 * 1024)
    file_write(stage / "node.exe", node_bytes(raw))
    (stage / "tools").mkdir()
    for name, version in PACKAGES.items():
        record = manifest["staged"][name]
        archive = fetch("registry.npmjs.org", f"/{name}/-/{name}-{version}.tgz", LIMIT)
        files = extract_package(archive, record, name, version)
        base = stage / "tools" / name
        base.mkdir()
        for rel, data in files.items():
            destination = base / rel
            destination.parent.mkdir(parents=True, exist_ok=True)
            file_write(destination, data)
    tools_tree(stage / "tools", manifest)


def place(stage, manifest, controls, slot):
    ordinary(stage, True)
    ordinary(controls, True)
    need({item.name for item in stage.iterdir()} == {"node.exe", "tools"}
         and slot.parent == controls and re.fullmatch(r"typert-tools-[a-f0-9]{32}", slot.name),
         "PLACE_SCOPE")
    data = read_bounded(stage / "node.exe", 128 * 1024 * 1024)
    need(sha(data) == NODE_SHA, "NODE_COPY")
    tools_tree(stage / "tools", manifest)
    file_write(controls / "node.exe", data)
    slot.mkdir()
    for name, record in manifest["staged"].items():
        for rel in record["files"]:
            out = slot / name / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            file_write(out, read_bounded(stage / "tools" / name / rel, LIMIT))
    tools_tree(slot, manifest)


def cleanup_data(stage):
    if not os.path.lexists(stage):
        return
    pending = [stage]
    while pending:
        directory = pending.pop()
        ordinary(directory, True)
        for child in directory.iterdir():
            result = child.lstat()
            if stat.S_ISDIR(result.st_mode):
                pending.append(child)
            else:
                ordinary(child)
    shutil.rmtree(stage)
    need(not os.path.lexists(stage), "DATA_RESIDUE")


def main(args):
    temp = hosted_environment()
    stage = temp / "typert-public-data-v1"
    if args == ["clean-data"]:
        cleanup_data(stage)
        print("PUBLIC_TY_DATA_CLEANUP_V1:PASS")
    elif args[0] == "receipt" and len(args) == 5:
        _, allowed, redirected, tag, nonce = args
        # Both files are exact checkout inputs of the verified assembler.
        import importlib.util
        spec = importlib.util.spec_from_file_location("diagnostic_receipt", Path(__file__).with_name("diagnostic_receipt.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        print(json.dumps(module.read_receipt(Path(allowed), Path(redirected), tag, nonce), separators=(",", ":")))
    elif args[0] == "stage" and len(args) == 2:
        data_stage(stage, load_manifest(Path(args[1])))
        print("PUBLIC_TY_DATA_SEAL_V1:PASS")
    elif args[0] == "place" and len(args) == 4:
        place(stage, load_manifest(Path(args[1])), Path(args[2]), Path(args[3]))
        print(SLICE_SHA)
    elif args[0] == "inventory" and len(args) == 3:
        tools_tree(Path(args[2]), load_manifest(Path(args[1])), with_link=True)
        print(SLICE_SHA)
    else:
        raise ValueError("ARGUMENTS")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        # Never print exceptions containing host paths, archive names, or environment.
        known = {"HOSTED_ONLY", "PACKAGE_SRI", "TAR_MEMBER", "TAR_DIGEST", "LINK_FILE_ID",
                 "NODE_ARCHIVE", "NODE_DIGEST", "HTTPS_RESPONSE", "RECEIPT_MARKERS"}
        tag = str(error) if isinstance(error, ValueError) and str(error) in known else "CHECK_FAILED"
        print("PUBLIC_TY_HOST_FAILURE_V1:" + tag, file=sys.stderr)
        sys.exit(1)
