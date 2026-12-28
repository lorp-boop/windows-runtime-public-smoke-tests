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
$shape=[ordered]@{
 tag=($r.tag -cmatch '^[a-f0-9]{32}$');profile=($r.profile -ceq ('public.acfixture.'+$r.tag))
 sid=($r.sid -cmatch '^S-1-15-2(?:-\d{1,10}){1,8}$')
 root=($r.root -ceq (Join-Path $base ('public-ac-'+$r.tag)));outside=($r.outside -ceq (Join-Path $base ('public-ac-outside-'+$r.tag)))
 registry=($r.registry -ceq ('HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$r.sid))
 rules=(@($r.rules).Count -eq 2 -and $r.rules[0] -ceq ('public-ac-in-'+$r.tag) -and $r.rules[1] -ceq ('public-ac-out-'+$r.tag))
 attempt=($r.profileAttempted -is [bool]);desktop=($r.desktopVerified -is [bool] -and (-not $r.station -or $r.station -cmatch '^PublicAc_[a-f0-9]{32}$') -and (-not $r.desktopVerified -or [bool]$r.station))
}
Write-Host ('PUBLIC_AC_CLEANUP_IDENTITY_V2:'+($shape|ConvertTo-Json -Compress))
if(@($shape.Values|Where-Object{$_ -ne $true}).Count){throw 'CLEANUP_IDENTITY'}
Add-Type -Path (Join-Path $PSScriptRoot 'native.cs')
if([PublicAcFixture]::Derive($r.profile) -cne $r.sid){throw 'CLEANUP_PROFILE_IDENTITY'}
if($r.station -and -not [PublicAcFixture]::StationAbsent($r.station)){throw 'CLEANUP_STATION_UNPROVEN'}
function Rule-Exists([string]$n,[string]$s) {
 try{return @(Get-NetFirewallRule -PolicyStore $s -ErrorAction Stop|Where-Object {$_.Name -ceq $n}).Count -ne 0}
 catch{throw 'CLEANUP_LOOKUP_UNKNOWN'}
}
foreach($n in $r.rules){if((Rule-Exists $n 'PersistentStore') -or (Rule-Exists $n 'ActiveStore')){throw 'FIREWALL_RULE_REMAINS'}}
if($r.profileAttempted -and -not $r.folder){throw 'CLEANUP_PROFILE_FOLDER_UNKNOWN'}
if((Test-Path -LiteralPath $r.registry) -or ($r.folder -and (Test-Path -LiteralPath $r.folder)) -or (Test-Path -LiteralPath $r.root) -or (Test-Path -LiteralPath $r.outside)){throw 'OWNED_FIXTURE_REMAINS'}
Remove-Item -LiteralPath $path -Force
if(Test-Path -LiteralPath $path){throw 'RECEIPT_REMAINS'}
Write-Host 'PUBLIC_AC_CLEANUP_INDEPENDENT_V1:VERIFIED'
