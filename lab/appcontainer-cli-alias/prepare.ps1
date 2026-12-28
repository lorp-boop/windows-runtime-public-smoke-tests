# Host-side data-only preparation. No package or Harness code executed.
function Prepare-PublicCompilePayload([string]$controls,[string]$redirectTemp,[string]$tag) {
 $ErrorActionPreference='Stop'
 if($tag -cnotmatch '^[a-f0-9]{32}$'){throw 'COMPILE_TAG'}
 $stage=Join-Path $env:RUNNER_TEMP 'cli-public-compile-data'
 $payload=Join-Path $stage 'smoke'
 foreach($path in @($env:RUNNER_TEMP,$stage,$payload)){
  $f=Get-Item -LiteralPath $path -Force
  if(-not $f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.FullName -cne $path){throw 'PAYLOAD_ROOT'}
 }
 $root=$controls
 $requiredFiles=@('candidate-lock.yaml','compile.cjs','expected-output.json','hyperv-guest.ps1','layout.json','node.exe','placement.cjs','source-index.json','source.zip','template-index.json','templates.zip')
 $members=@(Get-ChildItem -LiteralPath $payload -Force)
 if($members.Count -ne $requiredFiles.Count+1 -or @($members|Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($_.Name -cne 'manifest.json' -and $_.Name -cnotin $requiredFiles)}).Count){throw 'PAYLOAD_INVENTORY'}
 $manifestPath=Join-Path $payload 'manifest.json';$mf=Get-Item -LiteralPath $manifestPath -Force
 if($mf.Length -le 0 -or $mf.Length -gt 8192){throw 'MANIFEST_SIZE'}
 $manifestHash=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
 $index=Get-Content -Raw -LiteralPath $manifestPath|ConvertFrom-Json
 if(@($index.PSObject.Properties).Count -ne $requiredFiles.Count){throw 'MANIFEST_COUNT'}
 foreach($name in $requiredFiles){
  $field=$index.PSObject.Properties[$name];$at=Join-Path $payload $name
  $file=Get-Item -LiteralPath $at -Force
  if(-not $field -or $field.Name -cne $name -or $field.Value -cnotmatch '^[a-f0-9]{64}$' -or
   $file.Length -le 0 -or $file.Length -gt 2GB -or (Get-FileHash -LiteralPath $at -Algorithm SHA256).Hash.ToLowerInvariant() -cne $field.Value){throw 'PAYLOAD_DIGEST'}
  $dest=Join-Path $controls $name
  [IO.File]::Copy($at,$dest,$false)
  if((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $field.Value){throw 'PAYLOAD_COPY'}
 }
 [IO.File]::Copy($manifestPath,(Join-Path $controls 'manifest.json'),$false)
 if((Get-FileHash -LiteralPath (Join-Path $controls 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $manifestHash -or
    $index.'candidate-lock.yaml' -cne 'd4c6ce449fbcf1b88a0911a92f3ffda57205d4e899993cae42807a67c42ec03b' -or
    $index.'node.exe' -cne '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'){throw 'PAYLOAD_PIN'}
 Add-Type -AssemblyName System.IO.Compression.FileSystem
function Get-Inventory([string]$name, [long]$limit) {
    $file = Get-Item -LiteralPath (Join-Path $root $name) -Force
    if ($file.Length -le 0 -or $file.Length -gt $limit -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid inventory file'
    }
    return Get-Content -Raw -Encoding UTF8 -LiteralPath $file.FullName | ConvertFrom-Json
}
function Add-Zip([string]$name, [string]$target, $expected, [long]$aggregate, [long]$entryLimit) {
    if ($expected.Count -lt 1 -or $expected.Count -gt 360000) { throw 'Archive inventory limit' }
    $archive = [IO.Compression.ZipFile]::OpenRead((Join-Path $root $name))
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $prefix = [IO.Path]::GetFullPath($target).TrimEnd('\') + '\'
    $total = 0L
    $buf = New-Object byte[] 1048576
    try {
        if ($archive.Entries.Count -ne $expected.Count) { throw 'Archive member count' }
        foreach ($entry in $archive.Entries) {
            $rel = $entry.FullName
            if ($rel.Length -gt 512 -or $rel -match '[:\\<>"|?*\x00-\x1f\x7f-\x9f]' -or
                -not $expected.ContainsKey($rel) -or -not $seen.Add($rel.Normalize([Text.NormalizationForm]::FormC))) {
                throw 'Unexpected archive member'
            }
            foreach ($part in $rel.Split('/')) {
                if (-not $part -or $part -eq '.' -or $part -eq '..' -or $part -match '[. ]$' -or
                    $part -match '^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00B9\u00B2\u00B3])(?:\s*\.|$)' -or
                    $part -in @('node_modules','.git')) { throw 'Invalid Windows member path' }
            }
            $meta = $expected[$rel]
            $dest = [IO.Path]::GetFullPath((Join-Path $target ($rel.Replace('/','\'))))
            if (-not $dest.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
                $entry.Length -ne [long]$meta.size -or $entry.Length -gt $entryLimit) { throw 'Archive member bounds' }
            $kind = ($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($kind -notin @(0,0x8000) -or ($entry.ExternalAttributes -band 0x410)) { throw 'Archive member type' }
            $total += $entry.Length
            if ($total -gt $aggregate) { throw 'Archive inflation limit' }
            # The root is newly created by this guest and entries can only create regular files.
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            $inputStream = $entry.Open()
            try {
                $outputStream = [IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $size = 0L
                try {
                    while (($count = $inputStream.Read($buf,0,$buf.Length)) -gt 0) {
                        $size += $count
                        if ($size -gt $entry.Length) { throw 'Archive member read limit' }
                        $outputStream.Write($buf,0,$count)
                    }
                } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
            if ($size -ne $entry.Length -or $meta.sha256 -cnotmatch '^[a-f0-9]{64}$' -or
                (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $meta.sha256) {
                throw 'Archive member readback'
            }
        }
        if ($seen.Count -ne $expected.Count) { throw 'Archive member inventory' }
    } finally { $archive.Dispose() }
    return $total
}

 $slot=Join-Path $controls ('cli-build-'+$tag)
 if(Test-Path -LiteralPath $slot){throw 'SLOT_COLLISION'}
 $null=New-Item -ItemType Directory -Path $slot
 $source=Join-Path $slot 'source';$templates=Join-Path $slot 'templates'
 $null=[IO.Directory]::CreateDirectory($source);$null=[IO.Directory]::CreateDirectory($templates)
 foreach($path in @($controls,$slot,$source,$templates)){
  $dir=Get-Item -LiteralPath $path -Force
  if(-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $dir.FullName -cne $path){throw 'SLOT_PATH'}
 }
 $sourceRaw=Get-Inventory 'source-index.json' 8MB
 $sourceIndex=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
 foreach($item in $sourceRaw.PSObject.Properties){$sourceIndex.Add($item.Name,$item.Value)}
 if($sourceIndex.Count -ne 26549 -or (Add-Zip 'source.zip' $source $sourceIndex 199272986 2MB) -ne 199272986){throw 'SOURCE_ORACLE'}
 $templateRaw=Get-Inventory 'template-index.json' 96MB
 $templateIndex=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
 $folders=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($group in $templateRaw.PSObject.Properties){
  if($group.Name -cnotmatch '^[a-f0-9]{64}$'){throw 'TEMPLATE_ID'}
  $folder=$group.Value.folder
  if($folder -cnotmatch '^t[0-9]{4}$' -or -not $folders.Add($folder)){throw 'TEMPLATE_FOLDER'}
  foreach($item in $group.Value.files.PSObject.Properties){$templateIndex.Add(($folder+'/'+$item.Name),$item.Value)}
 }
 if($folders.Count -ne 472){throw 'TEMPLATE_COUNT'}
 $null=Add-Zip 'templates.zip' $templates $templateIndex 2GB 185900032
 $lock=Join-Path $slot 'candidate-lock.yaml';[IO.File]::Copy((Join-Path $controls 'candidate-lock.yaml'),$lock,$false)
 if((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash.ToLowerInvariant() -cne $index.'candidate-lock.yaml'){throw 'LOCK_COPY'}
 foreach($name in $requiredFiles){if((Get-FileHash -LiteralPath (Join-Path $controls $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $index.PSObject.Properties[$name].Value){throw 'SEALED_READBACK'}}
 Write-Host ('PUBLIC_AC_COMPILE_PAYLOAD_V1:'+([ordered]@{sourceFiles=$sourceIndex.Count;templates=$folders.Count;templateFiles=$templateIndex.Count;manifest=$manifestHash}|ConvertTo-Json -Compress))
 return [pscustomobject]@{slot=$slot;manifest=$manifestHash;layoutSha=$index.'layout.json'}
}

function Invoke-VerifiedDataTool([string]$exe,[string[]]$arguments,[string]$slot,[string]$temp,[string]$controls,[int]$timeout=600000){
 $ErrorActionPreference='Stop'
 $psi=[Diagnostics.ProcessStartInfo]::new()
 $psi.FileName=$exe;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.WorkingDirectory=$slot
 $psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.RedirectStandardInput=$true
 $psi.Environment.Clear()
 $envPairs=[ordered]@{
  SystemRoot=$env:SystemRoot;WINDIR=$env:SystemRoot;SystemDrive=$env:SystemDrive;
  PATH=((Join-Path $env:SystemRoot 'System32')+';'+[IO.Path]::GetDirectoryName($exe))
  TEMP=$temp;TMP=$temp;USERPROFILE=$slot;LOCALAPPDATA=$temp;APPDATA=$temp;
  RUNNER_ENVIRONMENT='github-hosted';RUNNER_OS='Windows';GITHUB_REPOSITORY='lorp-boop/windows-runtime-public-smoke-tests';
  PUBLIC_CLI_HOST_DATA_PREP='VERIFIED';NODE_DISABLE_COMPILE_CACHE='1'
 }
 foreach($key in $envPairs.Keys){$psi.Environment[$key]=$envPairs[$key]}
 foreach($arg in $arguments){$psi.ArgumentList.Add($arg)}
 if($psi.Environment.Count -ne $envPairs.Count -or @($psi.Environment.Keys|Where-Object {$_ -match 'TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL'}).Count){throw 'DATA_TOOL_ENV'}
 $proc=[Diagnostics.Process]::Start($psi)
 if(-not $proc){throw 'DATA_TOOL_START'}
 try{
  $proc.StandardInput.Close()
  $output=$proc.StandardOutput.ReadToEndAsync();$errorText=$proc.StandardError.ReadToEndAsync()
  if(-not $proc.WaitForExit($timeout)){try{$proc.Kill($true);$null=$proc.WaitForExit(10000)}catch{};throw 'DATA_TOOL_TIMEOUT'}
  if(-not $output.Wait(5000) -or -not $errorText.Wait(5000)){throw 'DATA_TOOL_READBACK'}
  $out=$output.Result;$err=$errorText.Result
  if($out.Length -gt 16384 -or $err.Length -gt 16384 -or $err.Trim().Length -ne 0){throw 'DATA_TOOL_OUTPUT'}
  return [pscustomobject]@{exit=$proc.ExitCode;line=$out.Trim()}
 }finally{
  if(-not $proc.HasExited){try{$proc.Kill($true);$null=$proc.WaitForExit(10000)}catch{}}
  $proc.Dispose()
 }
}
function Run-PublicPlacement([string]$mode,[string]$controls,[string]$slot,[string]$redirectTemp){
 if($mode -cnotin @('create','verify')){throw 'PLACEMENT_MODE'}
 $node=Join-Path $controls 'node.exe'
 if((Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant() -cne '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'){throw 'NODE_PIN'}
 $r=Invoke-VerifiedDataTool $node @((Join-Path $controls 'placement-host.cjs'),$mode,$slot) $slot $redirectTemp $controls 600000
 if($r.exit -ne 0 -or $r.line -cnotmatch '^PUBLIC_CLI_PLACEMENT_V1:\{"mode":"(create|verify)","placements":873,"templates":472,"edges":3908\}$'){
  if($r.line -cmatch '^PUBLIC_CLI_PLACEMENT_FAILED_V1:[A-Z_]{1,32}$'){Write-Host $r.line}
  throw 'TRUSTED_DATA_PLACEMENT_FAILED'
 }
 $expected='PUBLIC_CLI_PLACEMENT_V1:{"mode":"'+$mode+'","placements":873,"templates":472,"edges":3908}'
 if($r.line -cne $expected){throw 'PLACEMENT_MODE_ORACLE'}
 Write-Host ('PUBLIC_AC_HOST_DATA_'+$mode.ToUpperInvariant()+':PASS')
}
function Run-LayoutCheck([string]$mode,[string]$controls,[string]$slot,[string]$redirectTemp,[string]$layoutSha,[string]$tag){
 if($mode -cnotin @('verify','cleanup') -or $layoutSha -cnotmatch '^[a-f0-9]{64}$' -or $tag -cnotmatch '^[a-f0-9]{32}$'){throw 'LAYOUT_MODE'}
 $python=(Get-Command python.exe -ErrorAction Stop).Source
 $r=Invoke-VerifiedDataTool $python @('-I','-B','-S',(Join-Path $controls 'host-layout.py'),$mode,$slot,(Join-Path $controls 'layout.json'),$layoutSha,$tag) $slot $redirectTemp $controls 600000
 if($r.exit -ne 0 -or $r.line -cnotmatch '^PUBLIC_AC_LAYOUT_V1:\{"mode":"(verify|cleanup)","placements":873,"expectedLinks":3908,"observedLinks":\d+,"removed":\d+\}$'){
  if($r.line -cmatch '^PUBLIC_AC_LAYOUT_FAILED_V1:[A-Z_]{1,32}$'){Write-Host $r.line}
  throw 'EXACT_LAYOUT_CHECK_FAILED'
 }
 $j=$r.line.Substring('PUBLIC_AC_LAYOUT_V1:'.Length)|ConvertFrom-Json
 if($j.mode -cne $mode -or $j.observedLinks -lt 0 -or $j.observedLinks -gt 3908 -or ($mode -eq 'verify' -and ($j.observedLinks -ne 3908 -or $j.removed -ne 0)) -or ($mode -eq 'cleanup' -and $j.removed -ne $j.observedLinks)){throw 'LAYOUT_ORACLE'}
 Write-Host $r.line
 return $j
}

function Run-AliasWitnessMap([string]$mode,[string]$controls,[string]$slot,[string]$redirectTemp){
 if($mode -cnotin @('seal','verify')){throw 'ALIAS_MODE'}
 $node=Join-Path $controls 'node.exe'
 if((Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant() -cne '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'){throw 'NODE_PIN'}
 $r=Invoke-VerifiedDataTool $node @((Join-Path $controls 'alias-witness-host.cjs'),$mode,$slot) $slot $redirectTemp $controls 30000
 if($r.exit -ne 0 -or $r.line -cnotmatch '^PUBLIC_ALIAS_MAP_V1:\{'){
  if($r.line -cmatch '^PUBLIC_ALIAS_MAP_FAILED_V1:HOST_[A-Z_]+$'){Write-Host $r.line};throw 'ALIAS_HOST_MAP'
 }
 $j=$r.line.Substring('PUBLIC_ALIAS_MAP_V1:'.Length)|ConvertFrom-Json
 if($j.mode -cne $mode -or $j.mapSha -cnotmatch '^[a-f0-9]{64}$' -or $j.rows -lt 1 -or $j.rows -gt 256 -or $j.edges -lt 1 -or $j.edges -gt 32 -or $j.witnesses -ne 7){throw 'ALIAS_HOST_SHAPE'}
 Write-Host ('PUBLIC_AC_ALIAS_MAP_'+$mode.ToUpperInvariant()+':PASS')
 return $j
}
function Test-AliasWitnessReceipt($r,[string]$nonce,[string]$digest){
 if(-not $r -or $r.Count -ne 6 -or $r.nonce -cne $nonce -or $r.mapSha -cne $digest -or $r.scope -cne 'ALIAS_EQUIVALENCE_ONLY' -or $r.runtimeAdmission -isnot [bool] -or $r.runtimeAdmission){return $false}
 $labels=@('direct-registry','same-registry-placement','scoped-workspace','same-workspace-placement','mixed-three-hops','mixed-four-hops','missing-leaf-three-hops')
 $depth=@(1,1,1,1,3,4,3)
 if(@($r.witnesses).Count -ne 7){return $false}
 for($i=0;$i -lt 7;$i++){
  $x=$r.witnesses[$i]
  $terminal=if($i -eq 6){'MISSING'}else{'FILE'}
  if($x.Count -ne 4 -or $x.label -cne $labels[$i] -or $x.hops -ne $depth[$i] -or $x.terminal -cne $terminal -or $x.pass -isnot [bool] -or -not $x.pass){return $false}
 }
 $negativeNames=@('readonlyCreate','readonlyFileOpen','outside','traversal','alias','unknown','staleIdentity','staleEdge','staleAbsence','conflict','unrelatedReparse')
 if($r.negatives -isnot [System.Collections.IDictionary] -or $r.negatives.Count -ne $negativeNames.Count){return $false}
 foreach($n in $negativeNames){if(-not $r.negatives.Contains($n) -or $r.negatives[$n] -isnot [bool] -or -not $r.negatives[$n]){return $false}}
 return $true
}
