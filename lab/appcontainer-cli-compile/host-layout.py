"""Public data-only NTFS layout verifier/cleanup. No package code execution."""
import argparse, ctypes, hashlib, json, os, re, stat, sys
from pathlib import Path
REPARSE = 0x400
MOUNT_POINT = 0xA0000003
DIGEST = re.compile(r"^[a-f0-9]{64}$")
TAG = re.compile(r"^[a-f0-9]{32}$")
PACKAGE = re.compile(r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+$")
RESERVED = re.compile(r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])(?:\s*\.|$)", re.I)
def need(ok, code):
    if not ok: raise ValueError(code)
def is_reparse(st): return bool(getattr(st, "st_file_attributes", 0) & REPARSE)
def canon(path): return os.path.normcase(os.path.abspath(os.fspath(path)))
def inside(root, target):
    a,b=canon(root),canon(target)
    return a!=b and os.path.commonpath([a,b])==a
def safe_relative(value):
    need(isinstance(value,str) and value and len(value)<=512, "PATH_LENGTH")
    parts=value.split("/")
    for p in parts:
        need(p and p not in (".","..") and len(p)<=255 and not p.endswith((".", " "))
             and not re.search(r'[:\\<>"|?*\x00-\x1f\x7f-\x9f]',p) and not RESERVED.match(p),"PATH")
    return parts
def at_path(root, relative):
    dest=root.joinpath(*safe_relative(relative))
    need(inside(root,dest),"ESCAPE")
    return dest
def ordinary(root, dest, kind="dir"):
    root=Path(root); dest=Path(dest)
    rs=os.lstat(root); need(stat.S_ISDIR(rs.st_mode) and not is_reparse(rs),"ROOT_TYPE")
    if canon(root)==canon(dest):
        need(kind=="dir","ROOT_KIND"); return rs
    need(inside(root,dest),"ESCAPE")
    rel=Path(os.path.relpath(dest,root)); at=root
    for i,part in enumerate(rel.parts):
        need(part not in (".",".."),"RELATIVE")
        at=at/part; st=os.lstat(at)
        need(not is_reparse(st),"REPARSE_PARENT")
        need(stat.S_ISDIR(st.st_mode) if i<len(rel.parts)-1 or kind=="dir" else stat.S_ISREG(st.st_mode),"PATH_KIND")
    return st
def checked_slot(slot,tag):
    need(TAG.fullmatch(tag) is not None,"TAG")
    # Explicit hosted fixture path and unique moniker/tag only.
    expected=rf"^[A-Za-z]:\\public-acstd-{tag}\\allowed\\Packages\\public\.acfixture\.{tag}\\AC\\Temp\\cli-build-{tag}$"
    need(re.fullmatch(expected,str(slot),re.I) is not None,"SLOT")
    root=Path(slot.anchor)/f"public-acstd-{tag}"
    ordinary(root,slot)
def expected_links(slot, layout):
    places=layout.get("placements")
    need(isinstance(places,dict) and len(places)==873 and len(layout.get("artifact_integrities",{}))==472,"LAYOUT")
    keys=sorted(places)
    need(all(k.isascii() for k in keys),"ORDER")
    targets={}; index=0
    for key in keys:
        if key.startswith("workspace:"):
            rel=key[len("workspace:"):]
            targets[key]="source" if rel=="." else "source/"+rel
        else:
            need(key.startswith("snapshot:"),"SNAPSHOT")
            artifact=key[len("snapshot:"):].split("(",1)[0]
            need(artifact in layout["artifact_integrities"],"ARTIFACT")
            name=artifact.rsplit("@",1)[0]
            need(PACKAGE.fullmatch(name) is not None,"PACKAGE")
            index+=1; targets[key]=f"placements/{index:04d}/node_modules/{name}"
        at_path(slot,targets[key])
    result={}
    for key in keys:
        edges=places[key]
        need(isinstance(edges,dict),"EDGE")
        for alias,dst in edges.items():
            need(PACKAGE.fullmatch(alias) is not None and dst in targets,"EDGE")
            link=at_path(slot,targets[key]+"/node_modules/"+alias)
            target=at_path(slot,targets[dst])
            ck=canon(link);need(ck not in result,"ALIAS_COLLISION")
            result[ck]=(link,target)
    need(len(result)==3908,"EDGE_COUNT")
    return result
def target_path(link):
    p=os.readlink(link)
    if p.startswith("\\\\?\\") or p.startswith("\\??\\"):p=p[4:]
    need(re.fullmatch(r"[A-Za-z]:\\.*",p) is not None and ":" not in p[2:],"TARGET_NAMESPACE")
    return canon(p)
def verify_link(slot, link, target):
    ordinary(slot,link.parent); target_st=ordinary(slot,target)
    st=os.lstat(link)
    need(is_reparse(st) and getattr(st,"st_reparse_tag",None)==MOUNT_POINT,"JUNCTION_TYPE")
    need(target_path(link)==canon(target),"JUNCTION_TARGET")
    return target_st
def scan(slot, expected):
    pending=[slot]; seen={}; count=0
    while pending:
        parent=pending.pop()
        ordinary(slot,parent)
        with os.scandir(parent) as entries:
            for entry in entries:
                count+=1;need(count<=1400000,"SCAN_CAP")
                p=Path(entry.path);need(inside(slot,p),"SCAN_ESCAPE")
                st=entry.stat(follow_symlinks=False)
                if is_reparse(st):
                    key=canon(p)
                    need(key in expected and key not in seen,"UNKNOWN_REPARSE")
                    link,target=expected[key]
                    verify_link(slot,link,target);seen[key]=(link,target)
                elif stat.S_ISDIR(st.st_mode): pending.append(p)
                else: need(stat.S_ISREG(st.st_mode),"NONREGULAR")
    return seen
def cleanup(slot,seen,expected):
    # Pre-scan validated every reparse point; no recursion through a junction.
    api=ctypes.WinDLL("kernel32",use_last_error=True).RemoveDirectoryW
    api.argtypes=[ctypes.c_wchar_p];api.restype=ctypes.c_int
    removed=0
    for link,target in seen.values():
        before=verify_link(slot,link,target)
        need(api(str(link))!=0,"REMOVE_JUNCTION")
        need(not os.path.lexists(link),"LINK_PRESENT")
        after=ordinary(slot,target)
        need(before.st_dev==after.st_dev and before.st_ino==after.st_ino,"TARGET_CHANGED")
        removed+=1
    need(not scan(slot,expected),"REPARSE_REMAINS")
    return removed
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("verify","cleanup"))
    parser.add_argument("slot");parser.add_argument("layout");parser.add_argument("layout_sha");parser.add_argument("tag")
    a=parser.parse_args()
    need(os.name=="nt" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("RUNNER_OS")=="Windows"
      and os.environ.get("GITHUB_REPOSITORY")=="lorp-boop/windows-runtime-public-smoke-tests","HOSTED_SCOPE")
    slot=Path(a.slot); checked_slot(slot,a.tag)
    need(DIGEST.fullmatch(a.layout_sha) is not None,"LAYOUT_SHA")
    source=Path(a.layout)
    root=Path(slot.anchor)/f"public-acstd-{a.tag}"
    need(canon(source)==canon(root/"controls"/"layout.json"),"LAYOUT_SCOPE")
    st=ordinary(root,source,"file");need(0<st.st_size<=4*1024*1024,"LAYOUT_SIZE")
    raw=source.read_bytes();need(hashlib.sha256(raw).hexdigest()==a.layout_sha,"LAYOUT_SHA")
    expected=expected_links(slot,json.loads(raw));seen=scan(slot,expected)
    if a.mode=="verify":need(len(seen)==3908,"LINK_INVENTORY")
    count=len(seen);removed=cleanup(slot,seen,expected) if a.mode=="cleanup" else 0
    print("PUBLIC_AC_LAYOUT_V1:"+json.dumps({"mode":a.mode,"placements":873,"expectedLinks":3908,"observedLinks":count,"removed":removed},separators=(",",":")),flush=True)
if __name__=="__main__":
    try: main()
    except Exception as e:
        tag=str(e) if isinstance(e,ValueError) and re.fullmatch(r"[A-Z_]{1,32}",str(e)) else "SYSTEM"
        print("PUBLIC_AC_LAYOUT_FAILED_V1:"+tag,flush=True)
        sys.exit(1)
