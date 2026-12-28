# Only the GitHub-hosted synthetic controller calls these helpers.
$script:DiagnosticSliceSha='6d597d14b24379f5843e714dc112fe63de7069ede58b61842bcb528e0ca59ab2'
$script:DiagnosticLinkCreated=$false
$script:DiagnosticHelper=Join-Path $PSScriptRoot 'diagnostic-data.py'
$script:DiagnosticPython=(Get-Command python.exe -ErrorAction Stop).Source

function Invoke-DiagnosticData([string[]]$arguments){
 $out=@(& $script:DiagnosticPython -I -B -S $script:DiagnosticHelper @arguments)
 if($LASTEXITCODE -ne 0 -or $out.Count -ne 1){throw 'DIAGNOSTIC_HOST_CHECK'}
 return $out[0]
}
function Prepare-DiagnosticPayload([string]$controls,[string]$slot){
 if(-not(Fixed-OrdinaryDirectory $root $controls) -or $slot -cne (Join-Path $controls ('typert-tools-'+$tag))){throw 'DIAGNOSTIC_DESTINATION'}
 $manifest=Join-Path $controls 'slice.json'
 if((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $script:DiagnosticSliceSha){throw 'DIAGNOSTIC_MANIFEST'}
 return (Invoke-DiagnosticData @('place',$manifest,$controls,$slot))
}
function Test-DiagnosticJunction([string]$slot){
 if($slot -cne (Join-Path $controls ('typert-tools-'+$tag)) -or -not(Fixed-OrdinaryDirectory $root $slot)){return $false}
 $link=Join-Path $slot 'tsx\node_modules\esbuild';$target=Join-Path $slot 'esbuild'
 if(-not(Fixed-OrdinaryDirectory $root ([IO.Path]::GetDirectoryName($link))) -or -not(Fixed-OrdinaryDirectory $root $target)){return $false}
 $entry=Get-Item -LiteralPath $link -Force
 if($entry.Name -cne 'esbuild' -or $entry.LinkType -cne 'Junction' -or -not ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
 $dest=$entry.ResolveLinkTarget($false)
 return ($dest -and (ExactLocalPath $dest.FullName) -ieq (ExactLocalPath $target))
}
function New-DiagnosticJunction([string]$slot){
 if($slot -cne (Join-Path $controls ('typert-tools-'+$tag)) -or -not(Fixed-OrdinaryDirectory $root $slot)){throw 'DIAGNOSTIC_LINK_ROOT'}
 $parent=Join-Path $slot 'tsx';$target=Join-Path $slot 'esbuild';$linkDir=Join-Path $parent 'node_modules'
 if(-not(Fixed-OrdinaryDirectory $root $parent) -or -not(Fixed-OrdinaryDirectory $root $target) -or (Test-Path -LiteralPath $linkDir)){throw 'DIAGNOSTIC_LINK_DESTINATION'}
 $null=New-Item -ItemType Directory -Path $linkDir
 Set-FixtureAcl $linkDir 'ReadAndExecute' 'ReadAndExecute'
 $link=Join-Path $linkDir 'esbuild'
 $null=New-Item -ItemType Junction -Path $link -Target $target
 $script:DiagnosticLinkCreated=$true
 if(-not(Test-DiagnosticJunction $slot)){throw 'DIAGNOSTIC_LINK_READBACK'}
}
function Test-DiagnosticLayout([string]$slot){
 if(-not(Test-DiagnosticJunction $slot)){return $false}
 return ((Invoke-DiagnosticData @('inventory',(Join-Path $controls 'slice.json'),$slot)) -ceq $script:DiagnosticSliceSha)
}
function Remove-DiagnosticJunction([string]$slot){
 if($slot -cne (Join-Path $controls ('typert-tools-'+$tag))){throw 'DIAGNOSTIC_CLEAN_PATH'}
 if(-not(Test-Path -LiteralPath $slot)){
  if($script:DiagnosticLinkCreated){throw 'DIAGNOSTIC_CLEAN_MISSING'}
  return 0
 }
 if(-not(Fixed-OrdinaryDirectory $root $slot)){throw 'DIAGNOSTIC_CLEAN_ROOT'}
 $parent=Join-Path $slot 'tsx\node_modules'
 if(-not(Test-Path -LiteralPath $parent)){
  if($script:DiagnosticLinkCreated){throw 'DIAGNOSTIC_CLEAN_MISSING'}
  return 0
 }
 if(-not(Fixed-OrdinaryDirectory $root $parent)){throw 'DIAGNOSTIC_CLEAN_PARENT'}
 $items=@(Get-ChildItem -LiteralPath $parent -Force)
 if($items.Count -eq 0 -and -not $script:DiagnosticLinkCreated){return 0}
 if($items.Count -ne 1 -or -not(Test-DiagnosticJunction $slot)){throw 'DIAGNOSTIC_CLEAN_IDENTITY'}
 if(-not [PublicAcFixture]::RemoveOwnedDiagnosticJunction((Join-Path $parent 'esbuild'))){throw 'DIAGNOSTIC_CLEAN_REMOVE'}
 if(@(Get-ChildItem -LiteralPath $parent -Force).Count -or -not(Fixed-OrdinaryDirectory $root (Join-Path $slot 'esbuild'))){throw 'DIAGNOSTIC_CLEAN_READBACK'}
 return 1
}
function Read-DiagnosticReceipt([string]$allowed,[string]$temp,[string]$tag,[string]$nonce){
 return (Invoke-DiagnosticData @('receipt',$allowed,$temp,$tag,$nonce)|ConvertFrom-Json -AsHashtable)
}
