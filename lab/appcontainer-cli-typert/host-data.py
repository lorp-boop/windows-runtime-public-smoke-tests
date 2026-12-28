"""Hosted data tools: exact refresh ingress, two-file copy patch, and output readback."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

NODE_SHA="86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6"
LAYOUT_SHA="9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d"
BASE_STAGE="465ea92fa30e2d2bf4064fc7350adaf2c38219fa301c6d5c6c22e94b477fe0fa"
BASE_DELTA="493bfe7e50a80783803d80d6c96497adff5763271048df15412fee6b3672be46"
RENEWED_ZIP="e787d1157b82e60fa04e2cb2e7a20c9e664466ca964c14ed5d43bfcec9130adc"
HEXDIGEST=re.compile(r"[a-f0-9]{64}")


def need(ok,code):
    if not ok:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ordinary(path, directory=False):
    st=path.lstat()
    need((stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)
         and not getattr(st,"st_file_attributes",0)&0x400,"DATA_ORDINARY")
    return st


def read(path,maximum,digest=None):
    info=ordinary(path)
    need(0<info.st_size<=maximum,"DATA_SIZE")
    raw=path.read_bytes()
    need(len(raw)==info.st_size and (digest is None or sha(raw)==digest),"DATA_DIGEST")
    return raw


def unique(items):
    result={}
    for key,value in items:
        need(key not in result,"DATA_JSON_DUPLICATE")
        result[key]=value
    return result


def import_reviewed(path,expected):
    read(path,131072,expected)
    spec=importlib.util.spec_from_file_location("reviewed_public_data",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def slot_id(slot):
    tag=re.fullmatch(r"[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\cli-build-([a-f0-9]{32})",str(slot))
    need(tag and tag[1]==tag[2],"DATA_SLOT")
    for folder in (slot.parent.parent,slot.parent,slot):
        ordinary(folder,True)
    return tag[1]


def canonical_path(root,rel):
    parts=rel.split("/")
    need(all(re.fullmatch(r"[a-zA-Z0-9@._-]+",p) and not p.endswith(".") for p in parts),"DATA_RELATIVE")
    current=root
    for part in parts[:-1]:
        current=current/part
        ordinary(current,True)
    return current/parts[-1]


def patch_copy(slot):
    slot_id(slot)
    controls=slot.parent
    source=slot/"source"
    ordinary(source,True)
    delta=import_reviewed(controls/"source-delta.py",BASE_DELTA)
    input_patch={}
    for name in delta.ORIGINAL:
        file=canonical_path(source,name)
        raw=read(file,8*1024*1024,delta.ORIGINAL[name])
        input_patch[file]=delta.adapt(name,raw)
    adapter=read(controls/"canonical-map.mjs",131072)
    added=canonical_path(source,"packages/typert/generator/src/compiler/canonical-map.mjs")
    need(not os.path.lexists(added),"DATA_ADAPTER_DUPLICATE")
    for file,new in input_patch.items():
        file.write_bytes(new)
        need(read(file,8*1024*1024)==new,"DATA_PATCH_READBACK")
    with added.open("xb") as target:
        target.write(adapter)
    need(read(added,131072)==adapter,"DATA_ADAPTER_READBACK")
    print("PUBLIC_TY_PATCH_V1:"+sha(adapter))


def verify_products(slot,temp,manifest_digest):
    tag=slot_id(slot)
    controls=slot.parent
    root=controls.parent
    allowed=root/"allowed"
    redirected=allowed/"Packages"/("public.acfixture."+tag)/"AC"
    need(temp==redirected/"Temp" and HEXDIGEST.fullmatch(manifest_digest),"PRODUCT_SCOPE")
    lane=temp/("typert-generation-"+tag)
    output=lane/"products"
    for folder in (allowed,allowed/"Packages",redirected.parent,redirected,temp,lane,output):
        ordinary(folder,True)
    rule=json.loads(read(controls/"layout.json",4*1024*1024,LAYOUT_SHA),object_pairs_hook=unique)
    paths=set(rule["expected_products"])
    need(len(paths)==280 and len(set(rule["typert_contributor_paths"]))==56,"PRODUCT_LAYOUT")
    index=json.loads(read(lane/"products.json",131072,manifest_digest),object_pairs_hook=unique)
    verify_product_tree(output,paths,index)
    print("PUBLIC_TY_PRODUCTS_V1:"+json.dumps({"outputs":len(paths),"manifestSha":manifest_digest},
                                                    separators=(",",":")))


def verify_product_tree(output,paths,index):
    ordinary(output,True)
    need(set(index)==paths,"PRODUCT_SET")
    directory_paths={p.as_posix() for file in paths for p in Path(file).parents}-{"."}
    pending=[output]
    observed=set()
    while pending:
        for entry in pending.pop().iterdir():
            rel=entry.relative_to(output).as_posix()
            if rel in directory_paths:
                ordinary(entry,True)
                pending.append(entry)
            else:
                need(rel in paths and rel not in observed,"PRODUCT_UNEXPECTED")
                row=index[rel]
                need(set(row)=={"bytes","sha256"} and type(row["bytes"]) is int
                     and 0<row["bytes"]<=8*1024*1024 and HEXDIGEST.fullmatch(row["sha256"]),"PRODUCT_ROW")
                data=read(entry,8*1024*1024,row["sha256"])
                need(len(data)==row["bytes"],"PRODUCT_SIZE")
                observed.add(rel)
    need(observed==paths,"PRODUCT_MISSING")


def refreshed_stage(staging,reviewed,download):
    # Old admission/provenance and member digest stay pinned. Only the authenticated
    # replacement ZIP digest changes. The workflow binds the renewed run/artifact ID.
    ordinary(staging.parent,True)
    sys.path.insert(0,str(staging.parent))
    old=import_reviewed(staging,BASE_STAGE)
    need(old.LOCK_ZIP_SHA=="8770364752d034ac160806f2f8aca56da3400f081a2d3ca47130970d5fc06aab"
         and old.LOCK_SHA=="d4c6ce449fbcf1b88a0911a92f3ffda57205d4e899993cae42807a67c42ec03b",
         "STAGE_LOCK_BASE")
    old.LOCK_ZIP_SHA=RENEWED_ZIP
    old.prepare_hosted_inputs(reviewed,download)


def main(args):
    need(os.name=="nt" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_REPOSITORY")=="lorp-boop/windows-runtime-public-smoke-tests","DATA_HOST")
    mode,*rest=args
    if mode=="refresh" and len(rest)==3:
        refreshed_stage(*map(Path,rest))
    elif mode=="patch" and len(rest)==1:
        need(os.environ.get("PUBLIC_CLI_HOST_DATA_PREP")=="VERIFIED","DATA_CONTEXT")
        patch_copy(Path(rest[0]))
    elif mode=="products" and len(rest)==3:
        need(os.environ.get("PUBLIC_CLI_HOST_DATA_PREP")=="VERIFIED","DATA_CONTEXT")
        verify_products(Path(rest[0]),Path(rest[1]),rest[2])
    else:
        raise ValueError("DATA_ARGUMENTS")


if __name__=="__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        code=str(error) if isinstance(error,ValueError) and re.fullmatch(r"[A-Z][A-Z_]{1,63}",str(error)) else "CHECK_FAILED"
        print("PUBLIC_TY_DATA_FAILURE_V1:"+code)
        sys.exit(1)
