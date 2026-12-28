$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
   $env:GITHUB_REPOSITORY -cne 'lorp-boop/windows-runtime-public-smoke-tests' -or $env:GITHUB_REF -cne 'refs/heads/main' -or
   $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or $env:GITHUB_RUN_ID -cnotmatch '^\d+$'){throw 'HOST_SCOPE'}
$receipt=Join-Path $env:RUNNER_TEMP ('public-acstd-receipt-'+$env:GITHUB_RUN_ID+'-1.json')
if(-not(Test-Path -LiteralPath $receipt)){throw 'RECEIPT_ABSENT'}
$f=Get-Item -LiteralPath $receipt -Force
if($f.Length -gt 8192 -or $f.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RECEIPT_SHAPE'}
$r=Get-Content -Raw -LiteralPath $receipt|ConvertFrom-Json
$base=[IO.Path]::GetPathRoot($env:SystemRoot)
$profilesRoot=[Environment]::ExpandEnvironmentVariables((Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -Name ProfilesDirectory).ProfilesDirectory)
if($r.tag -cnotmatch '^[a-f0-9]{32}$' -or $r.username -cne ('acstd'+$r.tag.Substring(0,14)) -or
   $r.profile -cne ('public.acfixture.'+$r.tag) -or $r.stationName -cne ('PublicAc_'+$r.tag) -or $r.packageSid -cnotmatch '^S-1-15-2(-[0-9]+)+$' -or
   ($r.userSid -and $r.userSid -cnotmatch '^S-1-5-21(-[0-9]+){4}$') -or
   $r.root -cne (Join-Path $base ('public-acstd-'+$r.tag)) -or $r.outside -cne (Join-Path $base ('public-acstd-outside-'+$r.tag)) -or
   $r.expectedProfile -cne (Join-Path $profilesRoot $r.username) -or ($r.profilePath -and $r.profilePath -cne $r.expectedProfile) -or
   @($r.rules).Count -ne 2 -or $r.rules[0] -cne ('public-acstd-in-'+$r.tag) -or $r.rules[1] -cne ('public-acstd-out-'+$r.tag)){throw 'RECEIPT_IDENTITY'}
Add-Type -Path (Join-Path $PSScriptRoot 'native.cs')
$checks=[ordered]@{
 station=[PublicAcFixture]::StationAbsent([string]$r.stationName)
 accounts=@(Get-LocalUser|Where-Object {$_.Name -ceq $r.username -or ($r.userSid -and $_.SID.Value -ceq $r.userSid)}).Count -eq 0
 profilePath=-not(Test-Path -LiteralPath $r.expectedProfile)
 profileRecord=$true
 roots=(-not(Test-Path -LiteralPath $r.root) -and -not(Test-Path -LiteralPath $r.outside))
 rules=$true
}
if($r.userSid){$checks.profileRecord=@(Get-CimInstance -ClassName Win32_UserProfile -Filter ("SID='"+$r.userSid+"'") -ErrorAction Stop).Count -eq 0 -and
 -not(Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$r.userSid)) -and
 -not(Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$r.userSid)) -and -not(Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$r.userSid+'_Classes'))}
foreach($store in @('PersistentStore','ActiveStore')){
 $actual=@(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop | Where-Object {$_.Name -cin $r.rules});if($actual.Count){$checks.rules=$false}
}
Write-Host ('PUBLIC_ACSTD_CLEANUP_INDEPENDENT_FIELDS_V1:'+($checks|ConvertTo-Json -Compress))
if(@($checks.Values|Where-Object {$_ -ne $true}).Count){throw 'INDEPENDENT_CLEANUP_BLOCKED'}
Remove-Item -LiteralPath $receipt -Force -ErrorAction Stop
if(Test-Path -LiteralPath $receipt){throw 'RECEIPT_CLEANUP'}
Write-Host 'PUBLIC_ACSTD_CLEANUP_INDEPENDENT_V1:VERIFIED'
