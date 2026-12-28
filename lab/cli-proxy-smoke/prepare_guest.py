"""Materialize the verified public smoke slice in fresh hosted-runner staging."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
NODE_MEMBER = "node-v24.22.3-win-x64/node.exe"
SOURCE_DELTA = {
    "from.js": (
        "8083ba1d38737d94fe02d51255a5b827f3f2a83894764f60c3a2f3bc28ea96e8",
        "6cf3f542e99f1cf3247bd095a410d5959e25e371599042e701518e55547402a2",
        [(b"import DOMException from 'node-domexception'\n", b""),
         (b"new DOMException(", b"new globalThis.DOMException(")]),
    "package.json": (
        "ee47bb73168049962586a09317017c44b1b10b2a90fc74e5c4561efdb361411b",
        "f50468ecb84301657e05ad5febff6c9d2121a8c67ffe43ef1a534129803025ca",
        [(b'        "node-domexception": "^1.0.0",\n', b"")]),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_new(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)


def transform(path, data, check):
    if path not in SOURCE_DELTA:
        return data
    before, after, edits = SOURCE_DELTA[path]
    check(sha(data) == before, "fetch-blob input mismatch")
    for old, new in edits:
        check(data.count(old) == 1, "fetch-blob unique edit mismatch")
        data = data.replace(old, new, 1)
    check(sha(data) == after, "fetch-blob output mismatch")
    return data


def main():
    bootstrap = runpy.run_path(str(HERE / "bootstrap.py"))
    check = bootstrap["check"]
    check(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.environ.get("RUNNER_OS") == "Windows",
          "hosted Windows runner required")
    receipts = bootstrap["verified_json"]("slice.json", bootstrap["SLICE_SHA"])
    stage = Path(os.environ["RUNNER_TEMP"]).resolve() / "cli-public-smoke-data"
    payload = stage / "smoke"
    payload.mkdir()
    check(payload.resolve() == payload, "ambiguous payload root")
    nodezip = (stage / "node-portable.zip").read_bytes()
    check(sha(nodezip) == receipts["node"]["zip_sha256"], "staged Node ZIP mismatch")
    with zipfile.ZipFile(io.BytesIO(nodezip)) as archive:
        launcher = archive.read(NODE_MEMBER)
    check(sha(launcher) == receipts["node"]["exe_sha256"], "staged Node executable mismatch")
    write_new(payload / "node.exe", launcher)
    del launcher, nodezip

    ids = receipts["artifact_integrities"]
    check(len({key.rsplit("@", 1)[0] for key in ids}) == len(ids) == 13, "flat context requires unique names")
    check(not any(key.startswith(("node-domexception@", "https-proxy-agent@7", "agent-base@7")) for key in ids),
          "excluded package in smoke")
    for key, sri in sorted(ids.items()):
        name, version = key.rsplit("@", 1)
        expected = base64.b64decode(sri[7:], validate=True)
        data = (stage / "archives" / (expected.hex() + ".tgz")).read_bytes()
        check(hashlib.sha512(data).digest() == expected, "materialization SRI mismatch")
        meta = bootstrap["read_archive"](data)
        check((meta["name"], meta["version"]) == (name, version)
              and not {"preinstall", "install", "postinstall"} & set(meta.get("scripts", {})),
              "materialization identity or lifecycle")
        pkg = payload / "node_modules" / name
        edits = set()
        # The preceding full archive validator rejects reparse/link types, non-canonical
        # Windows paths, duplicate members and multiple roots. This second pass strips
        # exactly the checked package/ prefix and copies each regular file exclusively.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for item in archive:
                if item.isdir():
                    continue
                check(item.isfile() and item.name.startswith("package/"), "unexpected member after preflight")
                keypath = item.name.removeprefix("package/")
                dest = pkg / keypath
                check(dest.resolve() == dest and dest.is_relative_to(pkg), "member escaped package")
                if name == "fetch-blob" and keypath in SOURCE_DELTA:
                    with archive.extractfile(item) as source:
                        write_new(dest, transform(keypath, source.read(), check))
                    edits.add(keypath)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(item) as source, dest.open("xb") as out:
                        shutil.copyfileobj(source, out)
        if name == "fetch-blob":
            check(edits == set(SOURCE_DELTA), "incomplete fetch-blob text candidate")
    for name in ("smoke.cjs", "vectors.json"):
        data = (HERE / name).read_bytes()
        if name == "vectors.json":
            check(sha(data) == bootstrap["VECTOR_SHA"], "vectors changed")
        write_new(payload / name, data)
    inventory = {p.relative_to(payload).as_posix(): sha(p.read_bytes())
                 for p in sorted(payload.rglob("*")) if p.is_file()}
    check(0 < len(inventory) <= 10000, "unexpected payload size")
    write_new(payload / "manifest.json", (json.dumps(inventory, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
