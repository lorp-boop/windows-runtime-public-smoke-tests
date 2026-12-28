"""Data-only preflight for 13 exact public npm archives and portable Node."""
import base64
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PureWindowsPath
import re
import ssl
import tarfile
from urllib.parse import quote
import zipfile

BASE = Path(__file__).resolve().parent
MIB = 1024 * 1024
SLICE_SHA = "ee0ad5fe127cd80ff29d8f93495e03a167c270beb9fc14da4e7e7e24034af56a"
VECTOR_SHA = "b12cbe8fca9fc9b43aed972f515d422d5aadcc794dc376b0f0447d9142cfa2d9"


def check(predicate, reason):
    if not predicate:
        raise ValueError(reason)


def verified_json(name, expected):
    data = (BASE / name).read_bytes()
    check(hashlib.sha256(data).hexdigest() == expected, f"{name} digest")
    return json.loads(data)


def get_https(host, endpoint, cap, *, audit_body=None):
    check(host in {"nodejs.org", "registry.npmjs.org"} and endpoint.startswith("/"),
          "unapproved request host or path")
    check(audit_body is None or (host == "registry.npmjs.org"
          and endpoint == "/-/npm/v1/security/advisories/bulk"), "unapproved POST")
    context = ssl.create_default_context()
    headers = {"Accept-Encoding": "identity", "User-Agent": "public-cli-windows-smoke-preflight"}
    if audit_body is not None:
        headers["Content-Type"] = "application/json"
    with_connection = http.client.HTTPSConnection(host, context=context, timeout=12)
    try:
        with_connection.request("POST" if audit_body is not None else "GET", endpoint,
                                body=audit_body, headers=headers)
        response = with_connection.getresponse()
        check(response.status == 200, f"HTTP {response.status}; redirects disallowed")
        check(response.headers.get("Content-Encoding", "identity") == "identity", "response encoding")
        length = response.headers.get("Content-Length")
        if length is not None:
            check(length.isdecimal() and 0 < int(length) <= cap, "advertised response size")
        data = response.read(cap + 1)
        check(0 < len(data) <= cap and (length is None or len(data) == int(length)), "response size")
        return data
    finally:
        with_connection.close()


def read_archive(data):
    # All reads, including gzip inflation, have explicit bounds. No member goes to disk.
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        payload = gz.read(96 * MIB + 1)
    check(0 < len(payload) <= 96 * MIB, "inflated archive cap")
    observed = set()
    files = {}
    manifest = None
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive:
            path = member.name
            parts = path.split("/")
            check(len(observed) < 10000 and len(path.encode("utf-8")) <= 512, "member bound")
            check(parts[0] == "package" and all(part and part not in {".", ".."}
                  and not part.endswith((" ", "."))
                  and not re.search(r'[\\:<>"|?*\x00-\x1f\x7f]', part)
                  and not PureWindowsPath(part).is_reserved() for part in parts), "member path")
            check((member.isfile() or member.isdir()) and member.sparse is None
                  and not any(key.startswith("GNU.sparse") for key in member.pax_headers)
                  and (len(parts) > 1 or member.isdir())
                  and (not member.isdir() or member.size == 0), "member type")
            normalized = path.casefold()
            check(normalized not in observed, "duplicate Windows member")
            observed.add(normalized)
            files[normalized] = member.isdir()
            if path == "package/package.json":
                check(member.isfile() and member.size <= MIB, "manifest shape")
                manifest = json.load(archive.extractfile(member))
        trailer = payload[archive.offset:]
        check(len(trailer) >= 1024 and not any(trailer), "tar terminator")
    for path in files:
        parts = path.split("/")
        check(all(files.get("/".join(parts[:i]), True) for i in range(1, len(parts))),
              "file as directory")
    check(isinstance(manifest, dict), "package manifest missing")
    return manifest


def verify_package(key, sri, store):
    name, version = key.rsplit("@", 1)
    check(re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name)
          and re.fullmatch(r"\d+\.\d+\.\d+", version), "package identity syntax")
    metadata = json.loads(get_https("registry.npmjs.org", f"/{quote(name,safe='@')}/{version}", 2 * MIB))
    check(metadata.get("name") == name and metadata.get("version") == version
          and not metadata.get("deprecated"), f"{key} registry identity or advisory")
    tar = f"/{name}/-/{name.rsplit('/',1)[-1]}-{version}.tgz"
    check(metadata["dist"]["tarball"] == "https://registry.npmjs.org" + tar
          and metadata["dist"]["integrity"] == sri and sri.startswith("sha512-"), f"{key} registry origin or SRI")
    data = get_https("registry.npmjs.org", tar, 24 * MIB)
    digest = hashlib.sha512(data).digest()
    check(digest == base64.b64decode(sri[7:], validate=True), f"{key} tarball SRI")
    manifest = read_archive(data)
    license_id = manifest.get("license")
    check(manifest.get("name") == name and manifest.get("version") == version
          and isinstance(license_id, str) and license_id == metadata.get("license")
          and license_id.upper() not in {"", "UNLICENSED", "UNKNOWN", "NONE"}
          and not license_id.startswith("SEE LICENSE IN "), f"{key} archive identity or license")
    check(not {"preinstall", "install", "postinstall"} & set(manifest.get("scripts", {})),
          f"{key} lifecycle not admitted")
    path = store / (digest.hex() + ".tgz")
    with path.open("xb") as out:
        out.write(data)
    check(hashlib.sha512(path.read_bytes()).digest() == digest, f"{key} readback")


def verify_node(record, stage):
    check(record["version"] == "24.22.3", "unexpected Node version")
    stem = "node-v24.22.3-win-x64"
    data = get_https("nodejs.org", f"/dist/v24.22.3/{stem}.zip", 52 * MIB)
    check(hashlib.sha256(data).hexdigest() == record["zip_sha256"], "Node ZIP digest")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = [m for m in z.infolist() if m.filename == f"{stem}/node.exe"]
        check(len(names) == 1 and names[0].file_size <= 150 * MIB, "Node binary ZIP member")
        digest = hashlib.sha256()
        with z.open(names[0]) as exe:
            for chunk in iter(lambda: exe.read(1024 * 1024), b""):
                digest.update(chunk)
        check(digest.hexdigest() == record["exe_sha256"], "Node executable digest")
    with (stage / "node-portable.zip").open("xb") as out:
        out.write(data)


def production_inventory_audit(artifacts):
    versions = {}
    for key in artifacts:
        name, version = key.rsplit("@", 1)
        versions.setdefault(name, []).append(version)
    # Bulk advisory lookup for each exact production-slice version, not npm's metavulnerability calculation.
    result = json.loads(get_https("registry.npmjs.org", "/-/npm/v1/security/advisories/bulk", 4 * MIB,
                                  audit_body=json.dumps(versions).encode("utf-8")))
    check(isinstance(result, dict) and set(result).issubset(versions), "malformed advisory response")
    totals = dict(info=0, low=0, moderate=0, high=0, critical=0)
    for group in result.values():
        check(isinstance(group, list), "malformed advisory group")
        for advisory in group:
            severity = advisory.get("severity")
            check(severity in totals, "unknown advisory severity")
            totals[severity] += 1
    print(json.dumps({"scope": "exact public production slice advisories", "counts": totals}))
    check(not totals["high"] and not totals["critical"], "production advisory threshold")


def main():
    # Disable ambient OpenSSL overrides. No auth headers, proxy, shell or npm configuration are used.
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE"):
        os.environ.pop(name, None)
    data = verified_json("slice.json", SLICE_SHA)
    vectors = verified_json("vectors.json", VECTOR_SHA)
    check([row["id"] for row in vectors["cases"]] ==
          [f"P{i:02}" for i in range(1, 10)] + [f"D{i:02}" for i in range(1, 5)], "fixture IDs")
    artifacts = data["artifact_integrities"]
    check(len(artifacts) == 13, "slice size")
    stage = Path(os.environ["RUNNER_TEMP"]).resolve() / "cli-public-smoke-data"
    stage.mkdir()
    store = stage / "archives"
    store.mkdir()
    verify_node(data["node"], stage)
    for key, integrity in sorted(artifacts.items()):
        verify_package(key, integrity, store)
    production_inventory_audit(artifacts)
    print("DATA PREFLIGHT ONLY. No dependency installed, loaded, extracted or executed.")


if __name__ == "__main__":
    main()
