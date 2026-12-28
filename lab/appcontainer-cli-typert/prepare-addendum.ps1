
# Typert-only hosted data tools. The inherited launcher owns and sanitizes all processes.
function Run-TypertPatch([string]$controls,[string]$slot,[string]$temp){
 $python=(Get-Command python.exe -ErrorAction Stop).Source
 $r=Invoke-VerifiedDataTool $python @('-I','-B','-S',(Join-Path $controls 'host-data.py'),'patch',$slot) $slot $temp $controls 60000
 if($r.exit -ne 0 -or $r.line -cnotmatch '^PUBLIC_TY_PATCH_V1:[a-f0-9]{64}$'){
  if($r.line -cmatch '^PUBLIC_TY_DATA_FAILURE_V1:[A-Z_]{1,63}$'){Write-Host $r.line}
  throw 'TYPERT_PATCH'
 }
 return $r.line.Substring('PUBLIC_TY_PATCH_V1:'.Length)
}
function Run-TypertAuthority([string]$mode,[string]$controls,[string]$slot,[string]$temp,[string]$payload,[string]$adapter){
 if($mode -cnotin @('seal','verify') -or $payload -cnotmatch '^[a-f0-9]{64}$' -or $adapter -cnotmatch '^[a-f0-9]{64}$'){throw 'TYPERT_AUTHORITY_SCOPE'}
 $node=Join-Path $controls 'node.exe'
 if((Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant() -cne '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'){throw 'NODE_PIN'}
 $r=Invoke-VerifiedDataTool $node @((Join-Path $controls 'full-authority.cjs'),$mode,$slot,$payload,$adapter) $slot $temp $controls 300000
 if($r.exit -ne 0 -or $r.line -cnotmatch '^PUBLIC_TY_AUTHORITY_V1:\{'){
  if($r.line -cmatch '^PUBLIC_TY_AUTHORITY_FAILURE_V1:AUTH_[A-Z_]+$'){Write-Host $r.line}
  throw 'TYPERT_AUTHORITY'
 }
 $j=$r.line.Substring('PUBLIC_TY_AUTHORITY_V1:'.Length)|ConvertFrom-Json
 if($j.mode -cne $mode -or $j.mapSha -cnotmatch '^[a-f0-9]{64}$' -or $j.rows -lt 26550 -or $j.rows -gt 550000 -or $j.edges -ne 3908){throw 'TYPERT_AUTHORITY_ORACLE'}
 Write-Host $r.line
 return $j
}
function Test-TypertGenerationReceipt($r,[string]$nonce,[string]$mapSha){
 if(-not $r -or $r.scope -cne 'TYPERT_GENERATION_ONLY' -or $r.nonce -cne $nonce -or $r.mapSha -cne $mapSha -or
    $r.ms -isnot [ValueType] -or $r.ms -lt 0 -or $r.ms -gt 300000){return $false}
 $stages=@('MAP','IMPORT','LOCATE','DISCOVER','ANALYZE_GENERATE','WRITE')
 $done=@($r.progress)
 if($done.Count -gt $stages.Count){return $false}
 for($i=0;$i -lt $done.Count;$i++){if($done[$i] -cne $stages[$i]){return $false}}
 if($r.outcome -ceq 'GENERATED'){
  return ($r.Count -eq 10 -and $r.phase -ceq 'WRITE' -and $done.Count -eq 6 -and $r.contributors -eq 56 -and
          $r.products -eq 280 -and $r.outputManifestSha -cmatch '^[a-f0-9]{64}$')
 }
 return ($r.outcome -ceq 'STOPPED' -and $r.Count -eq 8 -and $done.Count -lt 6 -and $r.phase -ceq $stages[$done.Count] -and
   ($r.code -cmatch '^(?:TY|MAP)_[A-Z_]{1,48}$' -or $r.code -cin @('EPERM','EACCES','ENOENT','ENOTDIR','EISDIR','ERR_MODULE_NOT_FOUND',
    'MODULE_NOT_FOUND','ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX','ERR_UNKNOWN_FILE_EXTENSION','ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING',
    'ERR_INVALID_PACKAGE_CONFIG','TypertAnalysisError','TypertEmitError','OTHER')))
}
function Run-TypertProducts([string]$controls,[string]$slot,[string]$temp,[string]$digest){
 if($digest -cnotmatch '^[a-f0-9]{64}$'){throw 'TYPERT_PRODUCTS_SCOPE'}
 $python=(Get-Command python.exe -ErrorAction Stop).Source
 $r=Invoke-VerifiedDataTool $python @('-I','-B','-S',(Join-Path $controls 'host-data.py'),'products',$slot,$temp,$digest) $slot $temp $controls 120000
 $expected='PUBLIC_TY_PRODUCTS_V1:{"outputs":280,"manifestSha":"'+$digest+'"}'
 if($r.exit -ne 0 -or $r.line -cne $expected){
  if($r.line -cmatch '^PUBLIC_TY_DATA_FAILURE_V1:[A-Z_]{1,63}$'){Write-Host $r.line}
  throw 'TYPERT_PRODUCTS'
 }
 Write-Host $r.line
}
