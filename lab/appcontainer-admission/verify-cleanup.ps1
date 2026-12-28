$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
   $env:GITHUB_REPOSITORY -cne 'lorp-boop/windows-runtime-public-smoke-tests' -or $env:GITHUB_REF -cne 'refs/heads/main' -or
   $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or $env:GITHUB_RUN_ID -cnotmatch '^\d+$'){throw 'Not owned hosted fixture'}
$base=(Get-Item -LiteralPath $env:RUNNER_TEMP).FullName
$path=Join-Path $base ('public-ac-receipt-'+$env:GITHUB_RUN_ID+'-1.json')
if(-not(Test-Path -LiteralPath $path)){throw 'CLEANUP_RECEIPT_MISSING'}
$f=Get-Item -LiteralPath $path -Force
if($f.Length -gt 8192 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'CLEANUP_RECEIPT_SHAPE'}
$r=Get-Content -Raw -LiteralPath $path|ConvertFrom-Json
if($r.tag -cnotmatch '^[a-f0-9]{32}$' -or $r.profile -cne ('public.acfixture.'+$r.tag) -or $r.sid -cnotmatch '^S-1-15-2(-\d+){7}$' -or
   $r.root -cne (Join-Path $base ('public-ac-'+$r.tag)) -or $r.outside -cne (Join-Path $base ('public-ac-outside-'+$r.tag)) -or
   $r.registry -cne ('HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$r.sid) -or
   @($r.rules).Count -ne 2 -or $r.rules[0] -cne ('public-ac-in-'+$r.tag) -or $r.rules[1] -cne ('public-ac-out-'+$r.tag)){throw 'CLEANUP_IDENTITY'}
Add-Type -Path (Join-Path $PSScriptRoot 'native.cs')
if([PublicAcFixture]::Derive($r.profile) -cne $r.sid){throw 'CLEANUP_PROFILE_IDENTITY'}
function Rule-Exists([string]$n,[string]$s) {
 try{return @(Get-NetFirewallRule -Name $n -PolicyStore $s -ErrorAction Stop).Count -ne 0}
 catch{if($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound_Name*'){return $false};throw 'CLEANUP_LOOKUP_UNKNOWN'}
}
foreach($n in $r.rules){if((Rule-Exists $n 'PersistentStore') -or (Rule-Exists $n 'ActiveStore')){throw 'FIREWALL_RULE_REMAINS'}}
if(-not $r.folder){throw 'CLEANUP_PROFILE_FOLDER_UNKNOWN'}
if((Test-Path -LiteralPath $r.registry) -or (Test-Path -LiteralPath $r.folder) -or (Test-Path -LiteralPath $r.root) -or (Test-Path -LiteralPath $r.outside)){throw 'OWNED_FIXTURE_REMAINS'}
Remove-Item -LiteralPath $path -Force
if(Test-Path -LiteralPath $path){throw 'RECEIPT_REMAINS'}
Write-Host 'PUBLIC_AC_CLEANUP_INDEPENDENT_V1:VERIFIED'
