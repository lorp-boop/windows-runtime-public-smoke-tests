"""Assemble the proven alias controller with a Typert-only diagnostic payload."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys

BASE_ASSEMBLER = "2801b1dd6cab98874ef921b5999018ca4271ee1c1a705f16ecc7843b54dab89d"
HOST_SHA = "28f1829d8800f01f920ff80912ea8a31df12e140a151cae20810b5ed2cf902d9"
DELTA_SHA = "493bfe7e50a80783803d80d6c96497adff5763271048df15412fee6b3672be46"
ADAPTER = ("full-authority.cjs","host-data.py","canonical-map.mjs","typert-leaf.mjs","build-driver.cjs")


def need(ok,code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def data(path,digest=None):
    f=path.lstat()
    need(stat.S_ISREG(f.st_mode) and not getattr(f,"st_file_attributes",0)&0x400
         and 0<f.st_size<=131072,"TY_ASM_PATH")
    raw=path.read_bytes()
    need(len(raw)==f.st_size and (digest is None or sha(raw)==digest),"TY_ASM_DIGEST")
    return raw


def exact(text,old,new):
    need(text.count(old)==1,"TY_HOST_ANCHOR")
    return text.replace(old,new,1)


def edit_host(old):
    text=old.decode("utf-8")
    text=exact(text,"aliasSeal=$false;dynamicHost=", "aliasSeal=$false;authoritySeal=$false;authorityPost=$false;productReadback=$false;dynamicHost=")
    text=exact(text,"'alias-witness-host.cjs','alias-witness-leaf.cjs'))",
      "'alias-witness-host.cjs','alias-witness-leaf.cjs','host-data.py','source-delta.py','full-authority.cjs','canonical-map.mjs','typert-leaf.mjs'))")
    text=exact(text," Set-FixtureAcl $compileSlot 'ReadAndExecute' 'ReadAndExecute'\n",
      " $adapterSha=Run-TypertPatch $controls $compileSlot $redirectTemp\n Set-FixtureAcl $compileSlot 'ReadAndExecute' 'ReadAndExecute'\n")
    text=exact(text," $checks.aliasSeal=$true\n",
      " $checks.aliasSeal=$true\n $fullSeal=Run-TypertAuthority 'seal' $controls $compileSlot $redirectTemp $compileManifest $adapterSha\n $checks.authoritySeal=$true\n")
    text=exact(text,"aliasMapSha=$mapSeal.mapSha;environment=","aliasMapSha=$mapSeal.mapSha;fullMapSha=$fullSeal.mapSha;environment=")
    text=exact(text,"'aliasReceiptReadback','layoutCleanup')","'aliasReceiptReadback','layoutCleanup','authorityPost','productReadback')")
    text=text.replace("aliasResult","typertReceipt")
    text=exact(text," $stage='alias-result'\n",
      " $stage='typert-result'\n")
    text=text.replace("alias-witness-result.json","typert-generation-result.json")
    text=exact(text,"Test-AliasWitnessReceipt $buildResult $nonce $mapSeal.mapSha",
      "Test-TypertGenerationReceipt $buildResult $nonce $fullSeal.mapSha")
    text=exact(text,"  $checks.aliasReceiptReadback=$mapPost.mapSha -ceq $mapSeal.mapSha -and $mapPost.rows -eq $mapSeal.rows -and $mapPost.edges -eq $mapSeal.edges\n",
      """  $checks.aliasReceiptReadback=$mapPost.mapSha -ceq $mapSeal.mapSha -and $mapPost.rows -eq $mapSeal.rows -and $mapPost.edges -eq $mapSeal.edges
  $stage='typert-authority-post'
  $fullPost=Run-TypertAuthority 'verify' $controls $compileSlot $redirectTemp $compileManifest $adapterSha
  $checks.authorityPost=$fullPost.mapSha -ceq $fullSeal.mapSha -and $fullPost.rows -eq $fullSeal.rows -and $fullPost.edges -eq $fullSeal.edges
  if(-not($checks.aliasReceiptReadback -and $checks.authorityPost)){throw 'TYPERT_AUTHORITY_DRIFT'}
  if($buildResult.outcome -ceq 'GENERATED'){
   $stage='typert-products'
   Run-TypertProducts $controls $compileSlot $redirectTemp $buildResult.outputManifestSha
   $checks.productReadback=$true
  }
""")
    start=text.index(" try{if($cleanup.process -and $allowed -and (Fixed-OrdinaryDirectory $root $allowed) -and (Test-Path -LiteralPath (Join-Path $allowed 'alias-witness-error.json')))")
    end=text.index(" try{if($cleanup.process){if($ownedStation)",start)
    text=text[:start]+""" try{if($cleanup.process -and $allowed -and $fullSeal -and (Fixed-OrdinaryDirectory $root $allowed) -and (Test-Path -LiteralPath (Join-Path $allowed 'typert-generation-error.json'))){
  $leafError=Read-Json (Join-Path $allowed 'typert-generation-error.json')
  if($leafError.Count -eq 4 -and $leafError.nonce -ceq $nonce -and $leafError.mapSha -ceq $fullSeal.mapSha -and
   $leafError.phase -cin @('NONE','MAP','IMPORT','LOCATE','DISCOVER','ANALYZE_GENERATE','WRITE') -and
   ($leafError.code -cmatch '^(?:MAP|TY)_[A-Z_]{1,48}$' -or $leafError.code -cin @('ETIMEDOUT','EPERM','EACCES','ENOENT','MAX_BUFFER','TRANSPORT'))){
   Write-Host ('PUBLIC_AC_TYPERT_TRANSPORT_V1:'+([ordered]@{phase=$leafError.phase;code=$leafError.code}|ConvertTo-Json -Compress))
  }
 }}catch{}
"""+text[end:]
    start=text.index(" $safeAlias=[ordered]")
    end=text.index(" $checks.cleanup=",start)
    text=text[:start]+""" $safeGen=[ordered]@{scope='TYPERT_GENERATION_ONLY';runtimeAdmission=$false;productReadback=$checks.productReadback;layoutRemoved=$layoutRemoved;receipt=$null}
 if($checks.typertReceipt){
  $safeGen.receipt=[ordered]@{outcome=$buildResult.outcome;phase=$buildResult.phase;progress=$buildResult.progress;ms=$buildResult.ms}
  if($buildResult.outcome -ceq 'GENERATED'){
   $safeGen.receipt.contributors=$buildResult.contributors;$safeGen.receipt.products=$buildResult.products
   $safeGen.receipt.outputManifestSha=$buildResult.outputManifestSha
  }else{$safeGen.receipt.code=$buildResult.code}
 }
 Write-Host ('PUBLIC_AC_TYPERT_GENERATION_V1:'+($safeGen|ConvertTo-Json -Compress -Depth 6))
"""+text[end:]
    text=exact(text,"# Full trusted synthetic fixture only; no Harness, package or compile.","# Typert generation only. No TSC, bundling or Harness runtime.")
    text=exact(text,"PUBLIC_AC_ALIAS_RESULT_V1:COMPLETE","PUBLIC_AC_TYPERT_RESULT_V1:COMPLETE")
    start=b"   $stage='compile-monitor'\n"
    end=b"   $stage='compile-exited'\n"
    amended=text.encode("utf-8")
    need(old.split(start)[1].split(end)[0]==amended.split(start)[1].split(end)[0],"TY_MONITOR_CHANGED")
    return amended


def assemble(reference,alias,stock_delta,here,output):
    prior=alias/"assemble.py"
    data(prior,BASE_ASSEMBLER)
    spec=importlib.util.spec_from_file_location("public_alias_assembler",prior)
    base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
    base.main(reference,alias,output)
    original=data(output/"host.ps1",HOST_SHA)
    (output/"host.ps1").write_bytes(edit_host(original))
    p=output/"prepare.ps1"
    combined=data(p)+data(here/"prepare-addendum.ps1")
    p.write_bytes(combined)
    for name in ADAPTER:
        raw = data(here/name)
        mode="wb" if name=="build-driver.cjs" else "xb"
        if mode=="wb": data(output/name)
        with (output/name).open(mode) as target: target.write(raw)
        need(data(output/name)==raw,"TY_ASM_READBACK")
    source=data(stock_delta,DELTA_SHA)
    with (output/"source-delta.py").open("xb") as target:target.write(source)
    need(data(output/"source-delta.py")==source and data(p)==combined,"TY_ASM_READBACK")
    print("PUBLIC_TYPERT_CONTROLLER_V1:"+sha(data(output/"host.ps1")))


if __name__=="__main__":
    assemble(*(Path(arg) for arg in sys.argv[1:]))
