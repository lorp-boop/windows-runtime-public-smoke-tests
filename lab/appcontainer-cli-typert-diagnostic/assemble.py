"""Assemble the productive Windows candidate with diagnostic-only source wrappers."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys

BASE_ASSEMBLER="630eda1b8863a469e62f5caaf95d3dfd02f5c09181612fabf2589f60271e8601"
BASE={
 "host.ps1":"f67029c64a8c86bdbda37277b827d7574fdbef02a76af32c26a08a44f6ebe85d",
 "prepare.ps1":"84886cacdf6c8789549ad8b0c34fbd1d03663bfe04b07d0bf2ced0279f3acd92",
 "build-driver.cjs":"dfe91e1e9342c7ddc0a6b6c7eb337637be9348d3082adbcf4ae85b3c7988644c",
 "typert-leaf.mjs":"df3768292d82c47d53dc7217f8ca5940eef760cba63d5331116f8f9b79bc3574",
 "full-authority.cjs":"bac1284b52a68494b901d4cf6061dafeda6c6e38be6fbc4d34b6198723e5824e",
 "host-data.py":"9bf2122a7da2b1ce676025f7c1c93abd0651a7638357976da303c863d4f5f058",
}
TAP="packages/typert/generator/src/compiler/diagnostic-tap.mjs"

PREP=r"""
# Diagnostics only. Reuse the same host process launcher, ACLs and exact slot scope.
function Run-TypertDiagnosticPatch([string]$controls,[string]$slot,[string]$temp){
 $python=(Get-Command python.exe -ErrorAction Stop).Source
 $r=Invoke-VerifiedDataTool $python @('-I','-B','-S',(Join-Path $controls 'diagnostic-host.py'),'patch',$slot) $slot $temp $controls 60000
 if($r.exit -ne 0 -or $r.line -cne 'PUBLIC_TY_DIAG_PATCH_V1:PASS'){
  if($r.line -cmatch '^PUBLIC_TY_DIAGNOSTIC_FAILURE_V1:DIAG_[A-Z_]{1,63}$'){Write-Host $r.line}
  throw 'TYPERT_DIAGNOSTIC_PATCH'
 }
}
function Run-TypertDiagnosticReadback([string]$controls,[string]$slot,[string]$temp,[string]$nonce,[string]$mapSha,[string]$manifestSha){
 $python=(Get-Command python.exe -ErrorAction Stop).Source
 $r=Invoke-VerifiedDataTool $python @('-I','-B','-S',(Join-Path $controls 'diagnostic-host.py'),'readback',$slot,$nonce,$mapSha,$manifestSha) $slot $temp $controls 60000
 if($r.exit -ne 0 -or $r.line -cnotmatch '^PUBLIC_TY_ANALYSIS_DIAGNOSTIC_V1:\{'){
  if($r.line -cmatch '^PUBLIC_TY_DIAGNOSTIC_FAILURE_V1:DIAG_[A-Z_]{1,63}$'){Write-Host $r.line}
  throw 'TYPERT_DIAGNOSTIC_READBACK'
 }
 Write-Host $r.line
}
"""


def need(ok,code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def data(path,digest=None):
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400
         and 0<info.st_size<=131072,"DIAG_ASM_DATA")
    raw=path.read_bytes()
    need(len(raw)==info.st_size and (digest is None or sha(raw)==digest),"DIAG_ASM_DIGEST")
    return raw


def exact(text,old,new):
    need(text.count(old)==1,"DIAG_ASM_ANCHOR")
    return text.replace(old,new,1)


def load(path):
    spec=importlib.util.spec_from_file_location("public_diagnostic_assembly",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def edit_host(old):
    text=old.decode("utf-8")
    text=exact(text,"'canonical-map.mjs','typert-leaf.mjs'))",
         "'canonical-map.mjs','typert-leaf.mjs','diagnostic-host.py','diagnostic-tap.mjs','trace-delta.py'))")
    text=exact(text," $adapterSha=Run-TypertPatch $controls $compileSlot $redirectTemp\n",
      " $adapterSha=Run-TypertPatch $controls $compileSlot $redirectTemp\n"
      " Run-TypertDiagnosticPatch $controls $compileSlot $redirectTemp\n")
    text=exact(text,"  if(-not($checks.aliasReceiptReadback -and $checks.authorityPost)){throw 'TYPERT_AUTHORITY_DRIFT'}\n",
      """  if(-not($checks.aliasReceiptReadback -and $checks.authorityPost)){throw 'TYPERT_AUTHORITY_DRIFT'}
  if($buildResult.outcome -ceq 'STOPPED' -and $buildResult.phase -ceq 'ANALYZE_GENERATE' -and $buildResult.code -ceq 'TypertAnalysisError'){
   $stage='typert-diagnostic-readback'
   Run-TypertDiagnosticReadback $controls $compileSlot $redirectTemp $nonce $fullSeal.mapSha $compileManifest
  }
""")
    amended=text.encode("utf-8")
    start=b"   $stage='compile-monitor'\n";stop=b"   $stage='compile-exited'\n"
    need(old.split(start)[1].split(stop)[0]==amended.split(start)[1].split(stop)[0],"DIAG_MONITOR_DELTA")
    return amended


def edit_driver(raw):
    text=raw.decode("utf-8")
    text=exact(text,"[cfg.nonce,cfg.aliasMapSha,cfg.fullMapSha]","[cfg.nonce,cfg.aliasMapSha,cfg.fullMapSha,cfg.compileManifest]")
    text=exact(text,"executable,slot,cfg.fullMapSha,cfg.aliasMapSha,cfg.nonce,temp]",
               "executable,slot,cfg.fullMapSha,cfg.aliasMapSha,cfg.nonce,temp,cfg.compileManifest]")
    return text.encode("utf-8")


def edit_leaf(raw):
    text=raw.decode("utf-8")
    text=exact(text,"const [slot,sealedMap,witnessSha,nonce,temp]=", "const [slot,sealedMap,witnessSha,nonce,temp,compileManifestSha]=")
    text=exact(text,"process.argv.length===7","process.argv.length===8")
    text=exact(text,"[sealedMap,witnessSha,nonce].every","[sealedMap,witnessSha,nonce,compileManifestSha].every")
    text=exact(text," let phase='MAP';"," let phase='MAP', diagnosticTap, sourceIndexSha;")
    text=exact(text,"  begin('IMPORT');\n", """  begin('IMPORT');
  const payload=read(path.join(controls,'manifest.json'),8192,compileManifestSha);
  sourceIndexSha=payload['source-index.json'];
  need(typeof sourceIndexSha==='string'&&/^[a-f0-9]{64}$/.test(sourceIndexSha),'TY_DIAG_INDEX');
  diagnosticTap=await get('packages/typert/generator/src/compiler/diagnostic-tap.mjs');
  diagnosticTap.admitDiagnosticIndex(source,read(path.join(controls,'source-index.json'),8*1024*1024,sourceIndexSha));
""")
    text=exact(text,"  emit({outcome:'STOPPED',code:errorCode(error)});",
      """  const code=errorCode(error);
  if(phase==='ANALYZE_GENERATE'&&code==='TypertAnalysisError'){
   try{
    const diagnostic={nonce,mapSha:sealedMap,indexSha:sourceIndexSha,phase,detail:diagnosticTap.detailsOf(error)};
    const body=JSON.stringify(diagnostic);
    need(Buffer.byteLength(body)<=8192,'TY_DIAG_BOUND');
    fs.writeFileSync(path.join(allowed,'typert-analysis-diagnostic.json'),body,{flag:'wx'});
   }catch{}
  }
  emit({outcome:'STOPPED',code});""")
    return text.encode("utf-8")


def edit_authority(raw,delta,tap_bytes):
    text=raw.decode("utf-8")
    text=exact(text,delta.INPUT[delta.ANALYZER],delta.OUTPUT[delta.ANALYZER])
    text=exact(text,"const patched={\n","const patched={\n '"+delta.WORKSPACE+"':'"+delta.OUTPUT[delta.WORKSPACE]+"',\n")
    text=exact(text,"const added='packages/typert/generator/src/compiler/canonical-map.mjs';",
        "const added='packages/typert/generator/src/compiler/canonical-map.mjs';\n"+
        "const tap='"+TAP+"',tapSha='"+sha(tap_bytes)+"';")
    text=exact(text,"rel===added?adapterSha:patched[rel]||stock?.sha256",
               "rel===added?adapterSha:rel===tap?tapSha:patched[rel]||stock?.sha256")
    text=exact(text,"(stock||rel===added)","(stock||rel===added||rel===tap)")
    text=exact(text,"seenSource.size===26550","seenSource.size===26551")
    text=exact(text,"seenSource.has(added)&&edges.length","seenSource.has(added)&&seenSource.has(tap)&&edges.length")
    return text.encode("utf-8")


def assemble(reference,alias,stock_delta,generation,here,out):
    base_path=generation/"assemble.py"
    data(base_path,BASE_ASSEMBLER)
    base=load(base_path)
    base.assemble(reference,alias,stock_delta,generation,out)
    old={n:data(out/n,d) for n,d in BASE.items()}
    new={name:data(here/name) for name in ("diagnostic-host.py","diagnostic-tap.mjs","trace-delta.py")}
    for name,payload in new.items():
        with (out/name).open("xb") as target:
            target.write(payload)
        need(data(out/name)==payload,"DIAG_ASM_READBACK")
    delta=load(out/"trace-delta.py")
    updated={
      "host.ps1":edit_host(old["host.ps1"]),
      "prepare.ps1":old["prepare.ps1"]+PREP.encode("utf-8"),
      "build-driver.cjs":edit_driver(old["build-driver.cjs"]),
      "typert-leaf.mjs":edit_leaf(old["typert-leaf.mjs"]),
      "full-authority.cjs":edit_authority(old["full-authority.cjs"],delta,new["diagnostic-tap.mjs"]),
    }
    for name,payload in updated.items():
        (out/name).write_bytes(payload)
        need(data(out/name)==payload,"DIAG_ASM_READBACK")
    print("PUBLIC_TYPERT_DIAGNOSTIC_CONTROLLER_V1:"+sha(updated["host.ps1"]))


if __name__=="__main__":
    assemble(*(Path(arg) for arg in sys.argv[1:]))
