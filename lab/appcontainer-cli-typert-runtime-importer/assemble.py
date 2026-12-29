"""Assemble the one-importer Windows confirmation from the reviewed probe."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys

BASE_ASSEMBLER = "67c639c26c83dfefc3aee407d619e4f2306341a8f9124084955b19e3e7c3111e"
BASE_LAYOUT = "9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d"
LAYOUT = "03e56e0e6340ee08d2b3005cf2347873675a6032bc516c21bad99ce5a7b98966"
PLAN = "84207a8fa2546b5cc3e0f508607089bfcc8bfa3dd377542298795349de844197"
EXTENSION = "5833955e7a954ed0a92e47858071b7f1c14be997cfa32c8acfe804b3567e4088"
BASE = {
    "host.ps1": "549e3cda661f8b7ae389b4680c38ba686fc1f6c1d82b34315546333662da9f95",
    "prepare.ps1": "1ed8bc853c130bf986cb4a969b7cc712b503d40f13931f3b809a9c3a125a1844",
    "alias-plan.cjs": "c0dba89eea26d7f33aeea97f5c25fac7679a8d117d2853789f2e6d92ea5c5d90",
    "alias-plan.json": "636398c8ead4fd7f9b1c9c50043dd7c57e1fec51a1bbabb6d73c4e6b92ea4cb7",
    "alias-witness-host.cjs": "4c09519cb3a63eac9616d95416ae8b33bc28317356a64cea08e5add0ba7bf9f3",
    "canonical-map.mjs": "1d1e03470369128b7d2a93cf52232e8a1aa1341e93c8f60268a76aa5288552b4",
    "full-authority.cjs": "d538a2516944a3005daae803d91638235e3f6830376a79f2dfedd9fd23e8b079",
    "host-data.py": "9bf2122a7da2b1ce676025f7c1c93abd0651a7638357976da303c863d4f5f058",
    "host-layout.py": "cc1bdf62d8da8de563e068be158d661042c1a14dc8323578d804c13d06bf2c28",
    "diagnostic-host.py": "42060480bfbc045865183042aec0e155b4845b11892f84af106f2433c13a52c5",
    "typert-leaf.mjs": "52866a8cb46f75a2650253240efbcd1e792f2974599fd2bca86c13a799e345c4",
    "worker.ps1": "0d4fccb787aae64f0cac1665423adeb89d0c71a696f574d3a3e3f99eddeb1ce6",
    "verify-cleanup.ps1": "199fe9e3a39913b7b8811b489818079bcdf33cbdb217d5b0825fbe254f4ee41f",
}

STAGE = """
    # admission() has verified the original layout and lock. Derive a separate
    # diagnostic topology before the existing producer seals the payload.
    stock_prepare=old.prepare

    def prepare_with_runtime_importer(stage,layout,controls,receipt,lock,layout_data,inputs):
        need(layout==json.loads(layout_data,object_pairs_hook=unique),"RUNTIME_STAGE_LAYOUT")
        derived=extend_runtime_layout(layout_data,lock,LAYOUT_SHA)
        return stock_prepare(stage,json.loads(derived,object_pairs_hook=unique),controls,receipt,lock,derived,inputs)

    old.prepare=prepare_with_runtime_importer
    try:
        old.prepare_hosted_inputs(reviewed,download)
    finally:
        old.prepare=stock_prepare
    print("PUBLIC_TY_RUNTIME_IMPORTER_V1:PASS",flush=True)
"""

DECLARATION_ORACLE = """
 // Fixed confirmation oracle. No guest input or general filesystem query.
 const link='source/packages/boot/remote-config/node_modules/zod';
 const destination=expected.get(link);
 need(typeof destination==='string'&&destination.endsWith('/node_modules/zod'),'AUTH_DECLARATION_EDGE');
 const logical=at(link+'/index.d.cts'), physical=at(destination+'/index.d.cts');
 const lstat=fs.statSync(logical,{bigint:true}), pst=plain(physical,'file');
 need(lstat.isFile()&&same(tuple(lstat),tuple(pst))&&fs.realpathSync(logical)===physical&&
      fs.realpathSync.native(logical)===physical,'AUTH_DECLARATION_ID');
 read(physical,4096,'31506fd6e72c0d09e082b2f0b3741e6bbe90670361c9560ef998bdb1e56edc3e');
"""


def needs(condition, code):
    if not condition:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, digest):
    info=path.lstat()
    needs(stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400
          and 0<info.st_size<=262144,"RUNTIME_ASM_INPUT")
    raw=path.read_bytes()
    needs(len(raw)==info.st_size and sha(raw)==digest,"RUNTIME_ASM_DIGEST")
    return raw


def exact(text, former, revised, number=1):
    needs(text.count(former)==number,"RUNTIME_ASM_ANCHOR")
    return text.replace(former,revised)


def adapt(old, extension, plan):
    edits={}
    sites={
        "host.ps1": (1,5,0),
        "prepare.ps1": (3,6,0),
        "alias-plan.cjs": (1,1,1),
        "alias-witness-host.cjs": (1,1,1),
        "canonical-map.mjs": (0,1,0),
        "full-authority.cjs": (1,2,1),
        "host-layout.py": (2,3,0),
        "host-data.py": (0,0,1),
    }
    for file,(placements,edges,layout) in sites.items():
        text=old[file].decode("utf-8")
        text=exact(text,"873","874",placements)
        text=exact(text,"3908","3913",edges)
        text=exact(text,BASE_LAYOUT,LAYOUT,layout)
        edits[file]=text
    text=edits["host.ps1"]
    start="   $stage='compile-monitor'\n"
    end="   $stage='compile-exited'\n"
    base=old["host.ps1"].decode("utf-8")
    needs(text.split(start)[1].split(end)[0]==base.split(start)[1].split(end)[0],"RUNTIME_MONITOR_DELTA")
    edits["alias-witness-host.cjs"]=exact(edits["alias-witness-host.cjs"],BASE["alias-plan.json"],PLAN)
    edits["full-authority.cjs"]=exact(edits["full-authority.cjs"]," const byPath=(a,b)=>",
                                             DECLARATION_ORACLE+" const byPath=(a,b)=>")
    from_stage=edits["host-data.py"]
    from_stage=exact(from_stage,"import os\n","import os\nimport posixpath\n")
    core=extension.decode("utf-8").split("BASE_LAYOUT_SHA = ",1)
    needs(len(core)==2,"RUNTIME_EXTENSION_SHAPE")
    from_stage=exact(from_stage,"def refreshed_stage(staging,reviewed,download):",
                     "BASE_LAYOUT_SHA = "+core[1]+"\n\ndef refreshed_stage(staging,reviewed,download):")
    from_stage=exact(from_stage,"    old.prepare_hosted_inputs(reviewed,download)\n",STAGE)
    edits["host-data.py"]=from_stage
    edits["diagnostic-host.py"]=exact(old["diagnostic-host.py"].decode("utf-8"),
                                              BASE["host-data.py"],sha(from_stage.encode("utf-8")))
    edits["alias-plan.json"]=plan.decode("utf-8")
    return {name:text.encode("utf-8") for name,text in edits.items()}


def assemble(reference,alias,stock_delta,generation,diagnostic,probe,here,out):
    base_file=probe/"assemble.py"
    read(base_file,BASE_ASSEMBLER)
    spec=importlib.util.spec_from_file_location("public_rule_probe_base",base_file)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.main((reference,alias,stock_delta,generation,diagnostic,out))
    old={name:read(out/name,digest) for name,digest in BASE.items()}
    revised=adapt(old,read(here/"layout-extension.py",EXTENSION),read(here/"alias-plan.json",PLAN))
    for name,payload in revised.items():
        destination=out/name
        read(destination,BASE[name])
        destination.write_bytes(payload)
        needs(read(destination,sha(payload))==payload,"RUNTIME_ASM_READBACK")
    for name in BASE.keys()-revised.keys():
        read(out/name,BASE[name])
    print("PUBLIC_TY_RUNTIME_IMPORTER_ASSEMBLY_V1:"+sha(revised["host.ps1"]))


if __name__=="__main__":
    assemble(*(Path(arg) for arg in sys.argv[1:]))
