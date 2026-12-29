"""Hosted-only patch and independent readback for the numeric Typert diagnostic."""
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

BASE_SHA="9bf2122a7da2b1ce676025f7c1c93abd0651a7638357976da303c863d4f5f058"
KINDS={"UNCLASSIFIED","TS_CONFIG_READ","TS_CONFIG_PARSE","TS_PROGRAM","WORKSPACE_IMPORT_UNRESOLVED",
       "WORKSPACE_BUILD_OUTPUT","WORKSPACE_BUILD_AND_UNRESOLVED","EXPORT_SOURCE_MISSING","REMOTE_ENDPOINT_CONFLICT",
       "REMOTE_ID_CONFLICT","PUBLIC_TYPE_RULE","UNSUPPORTED_LITERAL","EXPORT_BINDING_RECOVERY",
       "TYPERT_EXPORT_SHAPE","TYPERT_FILES","REMOTE_WITHOUT_METHODS","REMOTE_EXPORT_SHAPE","REMOTE_FILES"}
ROLES={"SITE","TS_DIAGNOSTIC","CONFIG","BUILD_OUTPUT","IMPORTER","UNRESOLVED_IMPORTER","SOURCE_SUGGESTION"}
CATEGORIES={"Warning","Error","Suggestion","Message"}
HEX=re.compile(r"[a-f0-9]{64}")


def need(ok,code):
    if not ok:
        raise ValueError(code)


def load(path):
    spec=importlib.util.spec_from_file_location("public_typert_diagnostic_data",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bounded(value,minimum,maximum):
    return type(value) is int and minimum<=value<=maximum


def public_path(key):
    # This value comes only from the sealed public source index, never from a guest field.
    if len(key)>320 or not (re.fullmatch(r"(?:packages|apps|vendor|scripts)/[A-Za-z0-9_.@/-]+",key)
        or re.fullmatch(r"(?:tsconfig(?:\.[a-z0-9.-]+)?|package)\.json",key)):
        return None
    if any(not item or item in (".","..") or item.endswith(".") for item in key.split("/")):
        return None
    return key


def sanitize(value,paths):
    need(type(value) is dict and set(value)=={"kind","face","samples","counts"},"DIAG_DETAIL")
    need(type(value["kind"]) is str and value["kind"] in KINDS and value["face"] in (None,"host","client"),"DIAG_KIND")
    counts=value["counts"]
    need(type(counts) is dict and set(counts)=={"diagnostics","loads","unresolved"}
         and all(bounded(n,0,500000) for n in counts.values()),"DIAG_COUNTS")
    rows=value["samples"]
    need(type(rows) is list and len(rows)<=9,"DIAG_SAMPLE_COUNT")
    kind=value["kind"]
    if kind=="UNCLASSIFIED":
        need(not rows and not any(counts.values()) and value["face"] is None,"DIAG_UNCLASSIFIED")
    elif kind.startswith("TS_"):
        need(counts["diagnostics"]>0 and counts["loads"]==counts["unresolved"]==0 and
             len(rows)==min(8,counts["diagnostics"]),"DIAG_TS_COUNTS")
    elif kind.startswith("WORKSPACE_"):
        want={"WORKSPACE_IMPORT_UNRESOLVED":(False,True),"WORKSPACE_BUILD_OUTPUT":(True,False),
              "WORKSPACE_BUILD_AND_UNRESOLVED":(True,True)}[kind]
        need(counts["diagnostics"]==0 and (bool(counts["loads"]),bool(counts["unresolved"]))==want
             and 2<=len(rows)<=9,"DIAG_BOUNDARY_COUNTS")
    else:
        need(len(rows)==1 and not any(counts.values()),"DIAG_SITE_COUNTS")
    sampled=[]
    for i,row in enumerate(rows):
        need(type(row) is dict and set(row)=={"role","ordinal","line","column","tsCode","tsCategory","nodeKind"},
             "DIAG_SAMPLE")
        role=row["role"]
        need(type(role) is str and role in ROLES,"DIAG_ROLE")
        if kind.startswith("TS_"):
            need(role=="TS_DIAGNOSTIC","DIAG_TS_ROLE")
        elif kind.startswith("WORKSPACE_"):
            need(role!="SITE" and role!="TS_DIAGNOSTIC" and (role=="CONFIG")== (i==0),"DIAG_BOUNDARY_ROLE")
        else:
            need(role=="SITE","DIAG_SITE_ROLE")
        ordinal=row["ordinal"]
        need(ordinal is None or bounded(ordinal,1,len(paths)),"DIAG_ORDINAL")
        for col,cap in (("line",10000000),("column",1000000)):
            need(row[col] is None or (ordinal is not None and bounded(row[col],1,cap)),"DIAG_POSITION")
        if role=="TS_DIAGNOSTIC":
            need(bounded(row["tsCode"],1,99999) and type(row["tsCategory"]) is str and row["tsCategory"] in CATEGORIES,
                 "DIAG_TS_FIELDS")
        else:
            need(row["tsCode"] is None and row["tsCategory"] is None,"DIAG_UNEXPECTED_TS")
        need(row["nodeKind"] is None or (role=="SITE" and bounded(row["nodeKind"],0,65535)),"DIAG_NODE_KIND")
        clean=dict(row)
        clean["publicPath"]=None if ordinal is None else public_path(paths[ordinal-1])
        sampled.append(clean)
    return {"kind":kind,"face":value["face"],"samples":sampled,"counts":counts}


def safe_load(base):
    expected=Path(__file__).with_name("host-data.py")
    need(expected==base and base.is_file() and not base.is_symlink(),"DIAG_BASE_PATH")
    import hashlib
    need(hashlib.sha256(base.read_bytes()).hexdigest()==BASE_SHA,"DIAG_BASE_PIN")
    return load(base)


def diagnostic_patch(base,slot):
    base.slot_id(slot)
    controls=slot.parent
    source=slot/"source"
    base.ordinary(source,True)
    delta=load(controls/"trace-delta.py")
    outputs={}
    for name in delta.INPUT:
        dst=base.canonical_path(source,name)
        raw=base.read(dst,8*1024*1024,delta.INPUT[name])
        outputs[dst]=delta.adapt(name,raw)
    extra=base.canonical_path(source,"packages/typert/generator/src/compiler/diagnostic-tap.mjs")
    tap=base.read(controls/"diagnostic-tap.mjs",131072)
    need(not os.path.lexists(extra),"DIAG_EXTRA_COLLISION")
    for dst,raw in outputs.items():
        dst.write_bytes(raw)
        need(base.read(dst,8*1024*1024)==raw,"DIAG_PATCH_READBACK")
    with extra.open("xb") as file:
        file.write(tap)
    need(base.read(extra,131072)==tap,"DIAG_EXTRA_READBACK")
    print("PUBLIC_TY_DIAG_PATCH_V1:PASS")


def read_diagnostic(base,slot,nonce,map_sha,manifest_sha):
    base.slot_id(slot)
    need(all(HEX.fullmatch(v) for v in (nonce,map_sha,manifest_sha)),"DIAG_BINDING")
    controls=slot.parent
    allowed=controls.parent/"allowed"
    base.ordinary(allowed,True)
    manifest=json.loads(base.read(controls/"manifest.json",8192,manifest_sha),object_pairs_hook=base.unique)
    index_sha=manifest.get("source-index.json")
    need(type(index_sha) is str and HEX.fullmatch(index_sha),"DIAG_INDEX_SHA")
    index=json.loads(base.read(controls/"source-index.json",8*1024*1024,index_sha),object_pairs_hook=base.unique)
    need(len(index)==26549,"DIAG_INDEX_SIZE")
    raw=base.read(allowed/"typert-analysis-diagnostic.json",8192)
    result=json.loads(raw,object_pairs_hook=base.unique)
    need(set(result)=={"nonce","mapSha","indexSha","phase","detail"}
         and (result["nonce"],result["mapSha"],result["indexSha"],result["phase"])==
         (nonce,map_sha,index_sha,"ANALYZE_GENERATE"),"DIAG_BINDING")
    paths=sorted(index,key=lambda name:name.encode("utf-8"))
    safe=sanitize(result["detail"],paths)
    print("PUBLIC_TY_ANALYSIS_DIAGNOSTIC_V1:"+json.dumps(
        {"phase":"ANALYZE_GENERATE","sourceIndexSha256":index_sha,"detail":safe},separators=(",",":")))


def main(args):
    need(os.name=="nt" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_REPOSITORY")=="lorp-boop/windows-runtime-public-smoke-tests"
         and os.environ.get("PUBLIC_CLI_HOST_DATA_PREP")=="VERIFIED","DIAG_HOST")
    base=safe_load(Path(__file__).with_name("host-data.py"))
    mode,*rest=args
    if mode=="patch" and len(rest)==1:
        diagnostic_patch(base,Path(rest[0]))
    elif mode=="readback" and len(rest)==4:
        read_diagnostic(base,Path(rest[0]),*rest[1:])
    else:
        raise ValueError("DIAG_ARGUMENTS")


if __name__=="__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        code=str(error) if isinstance(error,ValueError) and re.fullmatch(r"DIAG_[A-Z_]{1,63}",str(error)) else "DIAG_CHECK_FAILED"
        print("PUBLIC_TY_DIAGNOSTIC_FAILURE_V1:"+code)
        sys.exit(1)
