"""Assemble the public compile payload after an independently reviewed admission."""
import base64
import collections
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import sys
import tarfile
import tempfile
from urllib.parse import quote
import zipfile

from patching import apply_patch, collision_key, need, safe_path, sha, unique_paths

BASE = Path(__file__).resolve().parent
MIB = 1024**2
REPOSITORY = "lorp-boop/windows-runtime-public-smoke-tests"
LOCK_RUN, LOCK_ARTIFACT = 52341334311, 18070460240
LOCK_ZIP_SIZE, LOCK_SIZE = 233941, 1493071
LOCK_ZIP_SHA = "8770364752d034ac160806f2f8aca56da3400f081a2d3ca47130970d5fc06aab"
LOCK_SHA = "d4c6ce449fbcf1b88a0911a92f3ffda57205d4e899993cae42807a67c42ec03b"
LAYOUT_SHA = "9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d"
EMPTY_ADVISORY_SHA = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
REVIEWED_INPUTS = {
    "ADMISSION.sha256": 65, "admission.json": 4 * MIB, "layout.json": 4 * MIB,
    "fetch-blob@3.2.0-native-domexception.patch": 128 * 1024,
}
UPSTREAM = {
    "remote": "https://github.com/deepseek-ai/deepseek-harness.git",
    "commit": "a27af8b2726eccfcbdbffc1c79b5100248bb81bc",
    "tree": "432f09ce4b1e2da2c51a6e1c567bf2046d992018",
}
NODE = {
    "version": "24.22.3",
    "zip_sha256": "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f",
    "exe_sha256": "86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6",
}
PRIOR = "5c87e53b8e5866641ef1677518e7a929fb6225bd95591b69c2c1d534dae0743f"
PACKAGE = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+")
VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?")
HEX = re.compile(r"[a-f0-9]{64}")
LIFECYCLE = {"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare"}
LARGE_ARCHIVE = "@deepseek-ai/libreoffice-kit-win32-x64@0.2.4"
OFFSET_PATCH = "@earendil-works/pi-ai@1.11.0"
LEVELS = {"info", "low", "moderate", "high", "critical"}
PINNED_PATCH_PATHS = {
    "@earendil-works/pi-ai@1.11.0": "patches/@earendil-works__pi-ai@1.11.0.patch",
    "node-pty@1.2.0-beta.15": "patches/node-pty@1.2.0-beta.15.patch",
    "mdast-util-gfm-autolink-literal@2.0.1": "patches/mdast-util-gfm-autolink-literal@2.0.1.patch",
    "micromark-extension-gfm-autolink-literal@2.1.0": "patches/micromark-extension-gfm-autolink-literal@2.1.0.patch",
    "fetch-blob@3.2.0": "patches/fetch-blob@3.2.0-native-domexception.patch",
}


def regular(path, cap):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
         and 0 < info.st_size <= cap, "unexpected file type or size")
    return path.read_bytes()


def json_bytes(data):
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items), "duplicate JSON key")
        return result
    result = json.loads(data, object_pairs_hook=pairs)
    need(isinstance(result, dict), "expected JSON object")
    return result


def json_text(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode()


def artifact(key):
    name, version = key.rsplit("@", 1)
    need(PACKAGE.fullmatch(name) and VERSION.fullmatch(version), "unexpected npm identity")
    safe_path(name)
    return name, version


def sri_bytes(value):
    need(re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", value), "SRI format")
    data = base64.b64decode(value[7:], validate=True)
    need(len(data) == 64 and base64.b64encode(data).decode() == value[7:], "SRI encoding")
    return data


def package_url(key):
    name, version = artifact(key)
    return f"https://registry.npmjs.org/{name}/-/{name.rsplit('/',1)[-1]}-{version}.tgz"


def admission(source, expected):
    need(HEX.fullmatch(expected), "reviewed admission digest required")
    receipt_data = regular(source / "admission.json", 4 * MIB)
    need(sha(receipt_data) == expected, "admission digest mismatch")
    receipt = json_bytes(receipt_data)
    need(receipt["schema"] == 1 and receipt["derived_from_authenticated_lock"] is True
         and receipt["admission_status"] == "REVIEWED_FOR_HOSTED_COMPILE"
         and receipt["advisory_inventory_status"] == "REVIEWED_BY_ID"
         and receipt["hosted_registry_retrieval_approved"] is True
         and receipt["final_lock_run"] == LOCK_RUN and receipt["final_lock_artifact"] == LOCK_ARTIFACT,
         "lock provenance missing")
    layout_data = regular(source / "layout.json", 4 * MIB)
    lock = regular(source / "candidate-lock.yaml", LOCK_SIZE)
    layout = json_bytes(layout_data)
    need(sha(layout_data) == receipt["layout_sha256"] == LAYOUT_SHA
         and len(lock) == LOCK_SIZE
         and sha(lock) == receipt["final_lock_sha256"] == layout["final_markdown_lock_sha256"] == LOCK_SHA
         and layout["missing_or_unapproved_packages"] == []
         and layout.get("kind") == "AUTHENTICATED FINAL MARKDOWN LOCK",
         "final lock or regenerated layout not admitted")
    need(all(layout["public_source"].get(key) == value for key, value in UPSTREAM.items())
         and layout["node"] == NODE
         and len(layout["cli_reference_configs"]) == 89
         and len(set(layout["typert_contributor_paths"])) == 56
         and len(set(layout["expected_products"])) == 280, "compiler scope changed")
    integrity = layout["artifact_integrities"]
    records = receipt["artifacts"]
    direct = receipt["direct_advisory_review"]
    need(set(integrity) == set(records) and len(records) == direct["artifact_count"] == 472
         and len({artifact(key)[0] for key in records}) == direct["names"] == 455
         and direct["response_sha256"] == EMPTY_ADVISORY_SHA, "artifact or direct review inventory mismatch")
    for key, record in records.items():
        sri_bytes(integrity[key])
        need(record["integrity"] == integrity[key] and record["url"] == package_url(key)
             and isinstance(record["license"], str) and 0 < len(record["license"]) <= 192
             and record["license"].upper() not in {"UNKNOWN", "UNLICENSED", "NONE"}
             and not record["license"].startswith("SEE LICENSE IN ")
             and set(record["lifecycle"]) <= LIFECYCLE
             and record["advisories"] == [],
             "artifact review missing")
    reviewed = receipt["patches"]
    patches = layout["patch_sources"]
    names = {snapshot.removeprefix("snapshot:").split("(", 1)[0] for snapshot in patches}
    need(set(patches) == set(reviewed) and names == PINNED_PATCH_PATHS.keys()
         and len(patches) == len(names), "unexpected patch inventory")
    for snapshot, patch in patches.items():
        key = snapshot.removeprefix("snapshot:").split("(", 1)[0]
        record = reviewed[snapshot]
        need(record["max_shift"] == int(key == OFFSET_PATCH)
             and patch["public_pinned_path"] == PINNED_PATCH_PATHS[key]
             and HEX.fullmatch(patch["sha256"])
             and "(patch_hash=" + patch["sha256"] + ")" in snapshot
             and snapshot in layout["placements"] and record["sha256"] == patch["sha256"]
             and record["files"], "patch review missing")
        unique_paths(record["files"])
        for bounds in record["files"].values():
            need(HEX.fullmatch(bounds["before"]) and HEX.fullmatch(bounds["after"])
                 and bounds["before"] != bounds["after"], "patch digest evidence missing")
    return receipt, layout, lock, layout_data


def audit(get_https, artifacts):
    versions = collections.defaultdict(list)
    for key in artifacts:
        name, version = artifact(key)
        versions[name].append(version)
    result = json_bytes(get_https("registry.npmjs.org", "/-/npm/v1/security/advisories/bulk",
                                  8 * MIB, audit_body=json_text(versions)))
    need(result.keys() <= versions.keys(), "advisory response scope")
    for name in versions:
        group = result.get(name, [])
        need(isinstance(group, list), "advisory response schema")
        observed = set()
        for item in group:
            number = item["id"]
            level = item["severity"]
            need(isinstance(number, int) and number > 0 and number not in observed
                 and level in LEVELS - {"high", "critical"}, "advisory blocks build")
            observed.add(number)
        # Compare the conservative union over the exact versions offered for one name.
        allowed = {number for version in versions[name] for number in artifacts[name+"@"+version]["advisories"]}
        need(observed == allowed, "advisory inventory requires review")


def extract_archive(data, identity):
    # The exact Windows LibreOffice carrier has a 185,900,032-byte member.
    # Its SRI is checked first, and these larger caps apply only to that version.
    expanded_limit = 199645696 if identity == LARGE_ARCHIVE else 128 * MIB
    member_limit = 185900032 if identity == LARGE_ARCHIVE else 96 * MIB
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as decoded:
        payload = decoded.read(expanded_limit + 1)
    need(0 < len(payload) <= expanded_limit, "inflated package size limit")
    files = {}
    seen = set()
    root = None
    explicit = set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive:
            safe_path(member.name)
            parts = member.name.split("/")
            if root is None:
                root = parts[0]
            key = collision_key(member.name)
            need(parts[0] == root and len(seen) < 16000 and key not in seen, "tar inventory")
            seen.add(key)
            need((member.isfile() or member.isdir()) and member.sparse is None
                 and not any(k.startswith("GNU.sparse") for k in member.pax_headers)
                 and (not member.isdir() or member.size == 0)
                 and (member.isdir() or len(parts) > 1), "unsupported tar member")
            relative = "/".join(parts[1:])
            if member.isdir():
                if relative:
                    explicit.add(relative)
                continue
            need(0 <= member.size <= member_limit, "tar member limit")
            member_data = archive.extractfile(member).read(member.size + 1)
            need(len(member_data) == member.size, "tar member truncated")
            files[relative] = member_data
        trailer = payload[archive.offset:]
        need(len(trailer) >= 1024 and not any(trailer), "tar trailing data")
    unique_paths(files)
    # Include explicitly empty directories in case/collision checks without creating them.
    unique_paths([*files, *(name + "/.__dircheck__" for name in explicit)])
    return files


def verify_registry(get_https, key, record):
    name, release = artifact(key)
    version = json_bytes(get_https("registry.npmjs.org", f"/{quote(name, safe='@')}/{release}", 4 * MIB))
    need(version.get("name") == name and version.get("version") == release
         and not version.get("deprecated") and version.get("license") == record["license"]
         and version["dist"]["tarball"] == record["url"]
         and version["dist"]["integrity"] == record["integrity"], "registry metadata differs from review")
    tarball = get_https("registry.npmjs.org", record["url"].removeprefix("https://registry.npmjs.org"), 96 * MIB)
    need(hashlib.sha512(tarball).digest() == sri_bytes(record["integrity"]), "archive SRI mismatch")
    return tarball


def validate_package(key, record, files):
    meta = json_bytes(files["package.json"])
    need((meta["name"], meta["version"]) == artifact(key)
         and record["license"] == meta.get("license")
         and set(meta.get("scripts", {})) & LIFECYCLE == set(record["lifecycle"]),
         "archive package or lifecycle inventory mismatch")


def new_file(path, data):
    with path.open("xb") as out:
        out.write(data)
    need(sha(regular(path, len(data))) == sha(data), "host payload readback failed")


def stage(inputs, expected):
    receipt, layout, lock, layout_data = admission(inputs, expected)
    need(os.name == "nt" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("RUNNER_OS") == "Windows" and os.environ.get("CI") == "true",
         "hosted Windows only")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    preserve = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "SYSTEMDRIVE",
                "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_TEMP", "CI"}
    for var in list(os.environ):
        if var.upper() not in preserve:
            del os.environ[var]
    # The previously reviewed helper owns only public HTTPS and Git-object collection.
    helper = BASE.parent / "typert-source-smoke/bootstrap.py"
    need(sha(regular(helper, 128 * 1024)) == PRIOR, "public bootstrap digest differs")
    controls = runpy.run_path(str(helper))
    get_https = controls["get_https"]
    audit(get_https, receipt["artifacts"])
    stage = temp / "cli-public-compile-data"
    stage.mkdir()
    scratch = stage / "git-home"
    scratch.mkdir()
    os.environ.update({"HOME": str(scratch), "USERPROFILE": str(scratch),
                       "TEMP": str(scratch), "TMP": str(scratch),
                       "GIT_CONFIG_COUNT": "2",
                       "GIT_CONFIG_KEY_0": "init.templateDir", "GIT_CONFIG_VALUE_0": "",
                       "GIT_CONFIG_KEY_1": "credential.helper", "GIT_CONFIG_VALUE_1": ""})
    prepare(stage, layout, controls, receipt, lock, layout_data, inputs)


def prepare(stage, layout, controls, receipt, lock, layout_data, inputs):
    need(shutil.disk_usage(stage).free >= 8 * 1024**3, "insufficient workspace")
    payload = stage / "smoke"
    payload.mkdir()
    tools = {name: regular(BASE / name, 128 * 1024) for name in ("compile.cjs", "placement.cjs", "hyperv-guest.ps1")}
    controls["verify_node"](NODE, stage)
    with zipfile.ZipFile(stage / "node-portable.zip") as portable:
        node = portable.read("node-v24.22.3-win-x64/node.exe")
    need(sha(node) == NODE["exe_sha256"], "Node payload digest")
    new_file(payload / "node.exe", node)
    controls["fetch_source"]({**layout, "expected_outputs": layout["expected_products"]}, stage, payload)
    unique_paths(json_bytes(regular(payload / "source-index.json", 8 * MIB)))

    patches = collections.defaultdict(dict)
    for snapshot, record in layout["patch_sources"].items():
        identity = snapshot.removeprefix("snapshot:").split("(", 1)[0]
        filename = record["public_pinned_path"]
        if identity == "fetch-blob@3.2.0":
            patch = regular(inputs / "fetch-blob@3.2.0-native-domexception.patch", 128 * 1024)
        else:
            with zipfile.ZipFile(payload / "source.zip") as source:
                patch = source.read(filename)
        need(sha(patch) == record["sha256"], "patch source digest mismatch")
        patches[identity][record["sha256"]] = (patch, receipt["patches"][snapshot]["files"], receipt["patches"][snapshot]["max_shift"])
    variants = collections.defaultdict(set)
    for snapshot in layout["placements"]:
        if snapshot.startswith("snapshot:"):
            identity = snapshot.removeprefix("snapshot:").split("(", 1)[0]
            hashes = re.findall(r"\(patch_hash=([a-f0-9]{64})\)", snapshot)
            need(len(hashes) <= 1 and (not hashes or hashes[0] in patches[identity]), "unauthorized patch context")
            variants[identity].add(hashes[0] if hashes else "")
    need(set(variants) == set(receipt["artifacts"]), "registry and snapshot inventory differ")
    template_ids = sorted(sha((key + "\0" + variant).encode())
                          for key, group in variants.items() for variant in group)
    need(len(template_ids) == len(set(template_ids)), "template ID collision")
    template_slots = {name: f"t{index:04d}" for index, name in enumerate(template_ids, 1)}
    total = 0
    compressed = 0
    index = {}
    with zipfile.ZipFile(payload / "templates.zip", "x", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=2, allowZip64=False) as archive:
        for key, record in sorted(receipt["artifacts"].items()):
            tarball = verify_registry(controls["get_https"], key, record)
            compressed += len(tarball)
            need(compressed <= 2 * 1024**3, "aggregate registry transfer limit")
            files = extract_archive(tarball, key)
            validate_package(key, record, files)
            for patch in sorted(variants[key]):
                template = sha((key + "\0" + patch).encode())
                files_to_write = apply_patch(files, *patches[key][patch]) if patch else files
                validate_package(key, record, files_to_write)
                need(template not in index, "template identity collision")
                folder = template_slots[template]
                index[template] = {"folder": folder, "files": {}}
                for relative, data in sorted(files_to_write.items()):
                    total += len(data)
                    need(total <= 2 * 1024**3, "aggregate template inflation cap")
                    index[template]["files"][relative] = {"size": len(data), "sha256": sha(data)}
                    archive.writestr(folder + "/" + relative, data)
    need(sum(len(template["files"]) for template in index.values()) <= 360000, "template file count")
    need(len(json_text(index)) <= 96 * MIB, "template index size")
    for name, data in {
        **tools, "layout.json": layout_data, "candidate-lock.yaml": lock,
        "template-index.json": json_text(index),
    }.items():
        new_file(payload / name, data)
    index = {}
    for file in sorted(payload.iterdir()):
        info = file.lstat()
        need(stat.S_ISREG(info.st_mode) and not info.st_file_attributes & 0x400, "unexpected payload entry")
        with file.open("rb") as stream:
            index[file.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    new_file(payload / "manifest.json", json_text(index))
    print("Public compile payload sealed; program files have not executed.", flush=True)


def ordinary_directory(path):
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
         and path.resolve(strict=True) == path.absolute(), "unexpected input directory")


def verified_lock_zip(path):
    data = regular(path, LOCK_ZIP_SIZE)
    need(len(data) == LOCK_ZIP_SIZE and sha(data) == LOCK_ZIP_SHA, "artifact ZIP identity")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        need(len(members) == 1, "unexpected artifact inventory")
        entry = members[0]
        need(entry.filename == "pnpm-lock.yaml" and entry.file_size == LOCK_SIZE
             and not entry.is_dir() and entry.flag_bits & 1 == 0
             and stat.S_IFMT(entry.external_attr >> 16) == stat.S_IFREG
             and not entry.external_attr & 0x410, "unexpected artifact member")
        lock = archive.read(entry)
    need(len(lock) == LOCK_SIZE and sha(lock) == LOCK_SHA, "artifact member identity")
    return lock


def prepare_hosted_inputs(reviewed, download):
    expected_env = {
        "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Windows", "CI": "true",
        "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "push", "GITHUB_RUN_ATTEMPT": "1",
    }
    need(os.name == "nt" and all(os.environ.get(key) == value for key, value in expected_env.items()),
         "one-shot hosted Windows context required")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    need(download == temp / "cli-public-lock-download"
         and reviewed == temp / "cli-public-checkout/lab/cli-source-compile/reviewed",
         "unexpected artifact or review location")
    ordinary_directory(temp)
    ordinary_directory(download)
    ordinary_directory(reviewed)
    need({item.name for item in reviewed.iterdir()} == set(REVIEWED_INPUTS),
         "unexpected public reviewed file set")
    members = list(download.iterdir())
    need(len(members) == 1, "expected one downloaded archive")
    if stat.S_ISDIR(members[0].lstat().st_mode):
        ordinary_directory(members[0])
        members = list(members[0].iterdir())
        need(len(members) == 1, "expected one artifact member on disk")
    lock = verified_lock_zip(members[0])
    public = {name: regular(reviewed / name, limit) for name, limit in REVIEWED_INPUTS.items()}
    marker = public["ADMISSION.sha256"].decode("ascii")
    need(re.fullmatch(r"[a-f0-9]{64}\n", marker) and sha(public["admission.json"]) == marker[:-1],
         "reviewed admission marker mismatch")
    slot = Path(tempfile.mkdtemp(prefix="cli-reviewed-", dir=temp))
    ordinary_directory(slot)
    need(slot.parent == temp, "temporary review directory escaped")
    try:
        for name, data in {**public, "candidate-lock.yaml": lock}.items():
            new_file(slot / name, data)
        stage(slot, marker[:-1])
    finally:
        # Only known files created in this private runner slot are removed.
        for name in (*REVIEWED_INPUTS, "candidate-lock.yaml"):
            (slot / name).unlink(missing_ok=True)
        slot.rmdir()


if __name__ == "__main__":
    # -I excludes the script directory; the wrapper inserts only this reviewed directory.
    need(len(sys.argv) == 3, "reviewed input folder and downloaded artifact required")
    prepare_hosted_inputs(Path(sys.argv[1]), Path(sys.argv[2]))
