"""Bounded public compiler archive verification, data-only on hosted runner."""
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
import shutil
import tarfile
from urllib.parse import quote
import zipfile

BASE = Path(__file__).resolve().parent
MIB = 1024 * 1024
SLICE_SHA = "91e9d1a4e836f7ab95b4f76788d28eb60c3aa6a16ce0ae6c42cf1bfdfa73f738"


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
    root = None
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive:
            path = member.name
            parts = path.split("/")
            check(len(observed) < 10000 and len(path.encode("utf-8")) <= 512, "member bound")
            if root is None:
                root = parts[0]
                check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,127}",root) is not None, "archive root")
            check(parts[0] == root and all(part and part not in {".", ".."}
                  and not part.endswith((" ", "."))
                  and not re.search(r'[\\:<>"|?*\x00-\x1f\x7f]', part)
                  and not PureWindowsPath(part).is_reserved() for part in parts), "member path")
            check((member.isfile() or member.isdir()) and member.sparse is None
                  and not any(key.startswith("GNU.sparse") for key in member.pax_headers)
                  and (len(parts) > 1 or member.isdir())
                  and (not member.isdir() or member.size == 0), "member type")
            path = "/".join(["package", *parts[1:]])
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
    return manifest, root


def verify_package(key, sri, store):
    name, version = key.rsplit("@", 1)
    check(re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name)
          and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.+-]+)?", version), "package identity syntax")
    metadata = json.loads(get_https("registry.npmjs.org", f"/{quote(name,safe='@')}/{version}", 2 * MIB))
    check(metadata.get("name") == name and metadata.get("version") == version
          and not metadata.get("deprecated"), f"{key} registry identity or advisory")
    tar = f"/{name}/-/{name.rsplit('/',1)[-1]}-{version}.tgz"
    check(metadata["dist"]["tarball"] == "https://registry.npmjs.org" + tar
          and metadata["dist"]["integrity"] == sri and sri.startswith("sha512-"), f"{key} registry origin or SRI")
    data = get_https("registry.npmjs.org", tar, 24 * MIB)
    digest = hashlib.sha512(data).digest()
    check(digest == base64.b64decode(sri[7:], validate=True), f"{key} tarball SRI")
    manifest, root = read_archive(data)
    license_id = manifest.get("license")
    check(manifest.get("name") == name and manifest.get("version") == version
          and isinstance(license_id, str) and license_id == metadata.get("license")
          and license_id.upper() not in {"", "UNLICENSED", "UNKNOWN", "NONE"}
          and not license_id.startswith("SEE LICENSE IN "), f"{key} archive identity or license")
    lifecycle = {"preinstall", "install", "postinstall"} & set(manifest.get("scripts", {}))
    check(not lifecycle or (key == "esbuild@0.28.1" and lifecycle == {"postinstall"}), f"{key} unexpected lifecycle")
    # The esbuild postinstall is deliberately NEVER run; its exact Windows optional binary is staged directly.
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
    check(not any(totals.values()), "compiler slice advisory threshold")


def write_new(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as h:
        h.write(data)

def place(key, target, stage, artifacts):
    expected=base64.b64decode(artifacts[key][7:],validate=True)
    data=(stage/"archives"/(expected.hex()+".tgz")).read_bytes()
    check(hashlib.sha512(data).digest()==expected,"materialization SRI")
    meta,root=read_archive(data)
    check(key==meta["name"]+"@"+meta["version"],"materialization identity")
    check(not target.exists() and target.resolve()==target,"target collision")
    target.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as archive:
        for m in archive:
            if m.isdir(): continue
            check(m.isfile() and m.name.startswith(root+"/"),"materialization type")
            relative=m.name[len(root)+1:]
            check("node_modules" not in relative.split("/"),"embedded dependency tree")
            dest=target/relative
            check(dest.resolve()==dest and dest.is_relative_to(target),"materialization escape")
            write_new(dest,archive.extractfile(m).read())
    check((target/"package.json").is_file(),"materialized metadata")

def materialize(data,stage):
    payload=stage/"smoke"; payload.mkdir()
    with zipfile.ZipFile(stage/"node-portable.zip") as archive:
        exe=archive.read("node-v24.22.3-win-x64/node.exe")
    check(hashlib.sha256(exe).hexdigest()==data["node"]["exe_sha256"],"Node executable digest")
    write_new(payload/"node.exe",exe)
    artifacts=data["artifact_integrities"]; graph=data["dependency_edges"]
    check(set(graph)==set(artifacts) and all(t in graph for v in graph.values() for t in v.values()),"graph closure")
    check(data["explicit_omitted_edge"]==[["rolldown-plugin-dts@0.25.2","dts-resolver","dts-resolver@3.0.0"]],"unapproved missing edge")
    check(not any(k.startswith("dts-resolver@") for k in graph),"held artifact")
    top={}
    for key in sorted(artifacts):
        name=key.rsplit("@",1)[0]
        if name not in top: top[name]=key
    check(len(top)==54 and top["picomatch"]=="picomatch@4.0.4" and top["tinyexec"]=="tinyexec@1.2.4","unexpected duplicate resolution")
    check(all(top[n]==k for n,k in data["root_packages"].items()),"root mapping")
    modules=payload/"node_modules"
    placed={}
    for name,key in sorted(top.items()):
        target=modules/name; place(key,target,stage,artifacts); placed[target]=key
    for target,key in list(placed.items()):
        for name,dep in graph[key].items():
            if top[name]!=dep:
                nested=target/"node_modules"/name
                place(dep,nested,stage,artifacts); placed[nested]=dep
    # Node's ancestor lookup, for each dependency edge. No symlinks, no package manager, no lifecycle.
    def locate(target,name):
        cur=target
        while cur.is_relative_to(payload):
            if cur.name!="node_modules":
                candidate=cur/"node_modules"/name
                if candidate in placed: return placed[candidate]
            if cur==payload: break
            cur=cur.parent
        return None
    for target,key in placed.items():
        for name,dep in graph[key].items():
            check(locate(target,name)==dep,"physical resolver differs: "+key+" -> "+name)
    check(len(set(placed.values()))==56,"artifact coverage")
    for p in (BASE/"fixture").rglob("*"):
        if p.is_file():
            rel=p.relative_to(BASE/"fixture")
            check(not p.is_symlink() and p.resolve()==p and p.stat().st_size<16384,"fixture file")
            write_new(payload/"fixture"/rel,p.read_bytes())
    write_new(payload/"smoke.cjs",(BASE/"smoke.cjs").read_bytes())
    index={p.relative_to(payload).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(payload.rglob("*")) if p.is_file()}
    check(0<len(index)<=10000,"payload index bound")
    write_new(payload/"manifest.json",(json.dumps(index,indent=2)+"\n").encode())
    print(json.dumps({"data_artifacts":len(artifacts),"placement_count":len(placed),"edge_count":sum(len(x) for x in graph.values()),"payload_files":len(index),"package_scripts_executed":False,"held_resolver_present":False}))

def main():
    check(os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("RUNNER_OS")=="Windows","hosted Windows only")
    for name in ("SSL_CERT_FILE","SSL_CERT_DIR","SSLKEYLOGFILE"): os.environ.pop(name,None)
    data=verified_json("slice.json",SLICE_SHA)
    artifacts=data["artifact_integrities"]
    check(len(artifacts)==56,"slice count")
    production_inventory_audit(artifacts)
    stage=Path(os.environ["RUNNER_TEMP"]).resolve()/"cli-public-smoke-data"
    stage.mkdir(); store=stage/"archives"; store.mkdir()
    check(shutil.disk_usage(stage).free>=2*1024**3,"stage free space")
    verify_node(data["node"],stage)
    total=0
    for key,integrity in sorted(artifacts.items()):
        verify_package(key,integrity,store)
        total+= (store/(base64.b64decode(integrity[7:],validate=True).hex()+".tgz")).stat().st_size
        check(total<=256*MIB,"archive aggregate cap")
    materialize(data,stage)
    print("DATA PREFLIGHT ONLY; no dependency or package lifecycle executed outside guest.")
if __name__=="__main__":
    main()
