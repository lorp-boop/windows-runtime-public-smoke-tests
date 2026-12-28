# Hosted diagnostic adapter. The inherited controller invokes these after staging.
$script:DiagnosticSliceSha='f1bd07c8e9e856040d70ad2ce187028df351e64e2adfc1fa4b7a3a602a99640d'
$script:DiagnosticPython=(Get-Command python.exe -ErrorAction Stop).Source
$script:StageScript=Join-Path $PSScriptRoot 'stage.py'
function Invoke-Diagnostic([string[]]$arguments){
 $out=@(& $script:DiagnosticPython -I -B -S $script:StageScript @arguments)
 if($LASTEXITCODE -ne 0 -or $out.Count -ne 1){throw 'NATIVE_IMPORT_HOST_CHECK'}
 return $out[0]
}
function Prepare-DiagnosticPayload([string]$controls,[string]$slot){
 if(-not(Fixed-OrdinaryDirectory $root $controls) -or $slot -cne (Join-Path $controls ('typert-import-'+$tag))){throw 'NATIVE_IMPORT_PATH'}
 return (Invoke-Diagnostic @('place',(Join-Path $controls 'manifest.json'),$controls,$slot))
}
function Test-DiagnosticPlacement([string]$slot){
 if($slot -cne (Join-Path $controls ('typert-import-'+$tag)) -or -not(Fixed-OrdinaryDirectory $root $slot)){return $false}
 return (@(Get-ChildItem -LiteralPath $slot -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count -eq 0)
}
function Test-DiagnosticLayout([string]$slot){
 if(-not(Test-DiagnosticPlacement $slot)){return $false}
 return ((Invoke-Diagnostic @('inventory',(Join-Path $controls 'manifest.json'),$slot)) -ceq $script:DiagnosticSliceSha)
}
function Read-DiagnosticReceipt([string]$allowed,[string]$temp,[string]$tag,[string]$nonce){
 return (Invoke-Diagnostic @('receipt',$allowed,$temp,$tag,$nonce)|ConvertFrom-Json -AsHashtable)
}
