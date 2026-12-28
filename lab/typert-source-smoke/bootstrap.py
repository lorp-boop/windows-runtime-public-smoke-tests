"""Verify public source and exact Typert execution dependencies as data before guest."""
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
import subprocess
import tarfile
from urllib.parse import quote
import zipfile

BASE = Path(__file__).resolve().parent
MIB = 1024 * 1024
SLICE_SHA = "f75fda9fc6c9f67828336309fd12818a2679bcee764d31d82599020d2dd45e55"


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

def fetch_source(data,stage,payload):
    git=shutil.which("git.exe") or shutil.which("git")
    check(git is not None,"git unavailable")
    source=data["public_source"]
    check(source["remote"]=="https://github.com/deepseek-ai/deepseek-harness.git" and source["commit"]=="a27af8b2726eccfcbdbffc1c79b5100248bb81bc","source identity")
    repo=stage/"public-source-objects"; repo.mkdir()
    env=dict(os.environ); env.update({"GIT_TERMINAL_PROMPT":"0","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"NUL","GIT_LFS_SKIP_SMUDGE":"1","GIT_OPTIONAL_LOCKS":"0"})
    def g(*args):
        return subprocess.check_output([git,"-c","core.hooksPath=NUL","-C",str(repo),*args],env=env,stderr=subprocess.STDOUT,timeout=240)
    g("init","--quiet"); g("remote","add","origin",source["remote"]); g("fetch","--quiet","--depth=1","--no-tags","origin",source["commit"])
    check(g("rev-parse","FETCH_HEAD").decode().strip()==source["commit"],"source commit")
    check(g("rev-parse",source["commit"]+"^{tree}").decode().strip()==source["tree"],"source tree")
    rows=[]; links=[]; seen=set(); source_bytes=0
    for entry in g("ls-tree","-r","-l","-z",source["commit"]).split(b"\0"):
        if not entry: continue
        hdr,name=entry.split(b"\t",1); mode,kind,oid,size=hdr.split()
        name=name.decode("utf-8"); parts=name.split("/")
        check(kind==b"blob" and mode in {b"100644",b"100755",b"120000"} and re.fullmatch(rb"[a-f0-9]{40}",oid) is not None,"git tree entry")
        check(all(p and p not in {".",".."} and not p.endswith((" ",".")) and not re.search(r'[\\:<>"|?*\x00-\x1f\x7f]',p) and not PureWindowsPath(p).is_reserved() for p in parts) and len(name.encode("utf-8"))<=512,"unsafe source name")
        check(name.casefold() not in seen and "node_modules" not in parts and parts[0]!=".git","source collision or reserved path")
        seen.add(name.casefold()); size=int(size)
        check(size<=2*MIB,"source blob bound")
        if mode==b"120000": links.append(name); continue
        rows.append((name,oid,size)); source_bytes+=size
    check(len(rows)==26549 and sorted(links)==data["expected_symlinks"] and source_bytes==199272986,"source inventory")
    # Read each authenticated Git blob directly. No checkout, filters, hooks, worktree execution, symlinks or archive extraction outside guest.
    index={}
    with subprocess.Popen([git,"-c","core.hooksPath=NUL","-C",str(repo),"cat-file","--batch"],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as cp:
        try:
            with zipfile.ZipFile(payload/"source.zip","x",compression=zipfile.ZIP_DEFLATED,compresslevel=3,allowZip64=False) as z:
                for name,oid,size in rows:
                    cp.stdin.write(oid+b"\n");cp.stdin.flush()
                    header=cp.stdout.readline().strip().split()
                    check(header==[oid,b"blob",str(size).encode()],"blob header")
                    data_bytes=cp.stdout.read(size);check(len(data_bytes)==size and cp.stdout.read(1)==b"\n","blob length")
                    check(hashlib.sha1(b"blob "+str(size).encode()+b"\0"+data_bytes).hexdigest()==oid.decode(),"git object digest")
                    z.writestr(name,data_bytes)
                    index[name]={"sha256":hashlib.sha256(data_bytes).hexdigest(),"size":size}
            cp.stdin.close()
            check(cp.wait(timeout=30)==0,"git batch exit")
        finally:
            if cp.poll() is None: cp.terminate();cp.wait(timeout=10)
    check(len(index)==26549 and (payload/"source.zip").stat().st_size<=256*MIB,"source archive bound")
    check(all(k not in index for k in data["expected_outputs"]),"generated outputs present before generation")
    write_new(payload/"source-index.json",(json.dumps(index,sort_keys=True,separators=(",",":"))+"\n").encode())
    write_new(payload/"expected-output.json",(json.dumps(data["expected_outputs"],indent=2)+"\n").encode())
    print(json.dumps({"public_source_blobs":len(index),"source_bytes":source_bytes,"excluded_links":len(links),"expected_generated_files":len(data["expected_outputs"])}))

def main():
    check(os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("RUNNER_OS")=="Windows","hosted Windows only")
    for n in ("SSL_CERT_FILE","SSL_CERT_DIR","SSLKEYLOGFILE"): os.environ.pop(n,None)
    data=verified_json("slice.json",SLICE_SHA)
    artifacts=data["artifact_integrities"]
    check(len(artifacts)==10 and len(data["expected_outputs"])==287,"exact source generator slice")
    production_inventory_audit(artifacts)
    stage=Path(os.environ["RUNNER_TEMP"]).resolve()/"cli-public-smoke-data"
    stage.mkdir();store=stage/"archives";store.mkdir();payload=stage/"smoke";payload.mkdir()
    check(shutil.disk_usage(stage).free>=2*1024**3,"stage free space")
    verify_node(data["node"],stage)
    total=0
    for k,i in sorted(artifacts.items()):
        verify_package(k,i,store)
        total+=(store/(base64.b64decode(i[7:],validate=True).hex()+".tgz")).stat().st_size
        check(total<=128*MIB,"archive aggregate cap")
    with zipfile.ZipFile(stage/"node-portable.zip") as z: exe=z.read("node-v24.22.3-win-x64/node.exe")
    check(hashlib.sha256(exe).hexdigest()==data["node"]["exe_sha256"],"Node executable digest")
    write_new(payload/"node.exe",exe)
    names={k.rsplit("@",1)[0]:k for k in artifacts};check(len(names)==10 and set(data["deps"])==set(artifacts),"flat exact generator closure")
    for k,deps in data["deps"].items():
        check(all(names[n]==v for n,v in deps.items()),"dependency identity")
    for n,k in names.items(): place(k,payload/"node_modules"/n,stage,artifacts)
    fetch_source(data,stage,payload)
    write_new(payload/"smoke.cjs",(BASE/"smoke.cjs").read_bytes())
    index={p.relative_to(payload).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(payload.rglob("*")) if p.is_file()}
    check(0<len(index)<=4000,"payload index bound")
    write_new(payload/"manifest.json",(json.dumps(index,indent=2)+"\n").encode())
    print(json.dumps({"data_artifacts":10,"payload_files":len(index),"package_scripts_executed":False,"source_execution_outside_guest":False}))
if __name__=="__main__":
    main()
