param([Parameter(Mandatory)][string]$Root,[Parameter(Mandatory)][string]$StandardSid,[Parameter(Mandatory)][string]$Profile,[Parameter(Mandatory)][string]$PackageSid)
$ErrorActionPreference='Stop'
$rootFull=[IO.Path]::GetFullPath($Root)
if($rootFull -cne $Root -or $rootFull -cnotmatch '^[A-Za-z]:\\public-acstd-[a-f0-9]{32}$' -or
   $Profile -cnotmatch '^public\.acfixture\.[a-f0-9]{32}$' -or $PackageSid -cnotmatch '^S-1-15-2(-[0-9]+)+$' -or
   $StandardSid -cnotmatch '^S-1-5-21(-[0-9]+){4}$'){throw 'WORKER_SCOPE'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if($identity.User.Value -cne $StandardSid -or ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'WORKER_IDENTITY'}
if(@(Get-ChildItem Env: | Where-Object {$_.Name -match 'TOKEN|SECRET|GITHUB|ACTIONS|RUNNER|PASSWORD|API_KEY'}).Count){throw 'WORKER_ENV'}
$controls=Join-Path $Root 'controls';$allowed=Join-Path $Root 'allowed';$status=Join-Path $Root 'status'
$native=$null;$folder='';$mapping='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$PackageSid
$out=[ordered]@{success=$false;profile=$false;workerStandard=$true;profileMapping=$false;privateDesktop=$false;jobExact=$false;token=$false;caller=$false;exitCode=$null;exited=$false;jobEmpty=$false;cleanupProfile=$false;cleanupStation=$false;cleanupJob=$false;stage='initial'}
function Save-Json([string]$path,$data){
 [IO.File]::WriteAllText($path,($data|ConvertTo-Json -Compress -Depth 4),[Text.UTF8Encoding]::new($false))
}
try{
 $out.stage='native'
 Add-Type -Path (Join-Path $controls 'native.cs')
 if([PublicAcFixture]::Derive($Profile) -cne $PackageSid -or (Test-Path -LiteralPath $mapping)){throw 'PROFILE_COLLISION'}
 $out.stage='profile'
 $native=[PublicAcFixture]::new($Profile)
 if($native.Sid -cne $PackageSid){throw 'PROFILE_SID'}
 $folder=$native.ProfileFolder();$out.profile=$true;$out.profileMapping=Test-Path -LiteralPath $mapping
 if(-not $out.profileMapping){throw 'PROFILE_MAPPING'}
 $out.stage='launch'
 $exe=Join-Path $env:SystemRoot 'System32\cmd.exe'
 if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid'){throw 'SIGNED_SYSTEM_BINARY'}
 $envBlock=@(('SystemRoot='+$env:SystemRoot),('WINDIR='+$env:SystemRoot),('SystemDrive='+$env:SystemDrive),('PATH='+(Join-Path $env:SystemRoot 'System32')),
 ('TEMP='+$allowed),('TMP='+$allowed),('USERPROFILE='+$allowed),('LOCALAPPDATA='+$allowed),('APPDATA='+$allowed))
 if($envBlock.Count -ne 9){throw 'ENV_SHAPE'}
 $native.Launch($exe,(Join-Path $controls 'fixture.cjs'),$allowed,[string[]]@(),[string[]]$envBlock,'system')
 $out.privateDesktop=$native.PrivateDesktopVerified;$out.caller=$native.RestrictedCallerVerified
 $ids=@($native.JobIds());$out.jobExact=($ids.Count -eq 1 -and $ids[0] -eq $native.Pid)
 $out.token=$native.TokenConforms($native.Pid)
 if(-not($out.privateDesktop -and $out.caller -and $out.jobExact -and $out.token)){throw 'WORKER_PRE_ADMISSION'}
 $out.stage='suspended'
 Save-Json (Join-Path $status 'ready.json') ([ordered]@{workerPid=$PID;childPid=$native.Pid;token=$out.token;jobExact=$out.jobExact;privateDesktop=$out.privateDesktop;caller=$out.caller;profileMapping=$out.profileMapping;stage=$out.stage})
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while(-not(Test-Path -LiteralPath (Join-Path $controls 'admit'))){
   if($watch.Elapsed.TotalSeconds -gt 40){throw 'HOST_ADMISSION_TIMEOUT'};Start-Sleep -Milliseconds 100
 }
 if((Get-Content -Raw -LiteralPath (Join-Path $controls 'admit')) -cne 'admit-signed-system-only'){throw 'HOST_ADMISSION_TOKEN'}
 $out.stage='resumed';$native.Resume();$out.exited=$native.Wait(10000)
 if($out.exited){$out.exitCode=$native.ExitCode()}
 $out.jobEmpty=@($native.JobIds()).Count -eq 0
 $out.success=$out.exited -and $out.exitCode -eq 0 -and $out.jobEmpty
 $out.stage='observed'
} catch {
 # Fixed stage and known numeric error only; never emit paths, credentials, or raw exception messages.
 $m=$_.Exception.Message
 if($m -match 'CREATE_SUSPENDED_STANDARD:([0-9]+)'){$out.launchWin32=[int]$Matches[1]}
 if($m -match 'STANDARD_CALLER_NONCONFORMING:([0-9]+)'){$out.callerWin32=[int]$Matches[1]}
} finally {
 try{if($native){$out.cleanupJob=$native.StopJob();$out.cleanupStation=$native.ClosePrivateDesktop();$deleted=$native.DeleteProfile();$native.Dispose();$out.cleanupProfile=$deleted -and -not(Test-Path -LiteralPath $mapping) -and (-not $folder -or -not(Test-Path -LiteralPath $folder))}else{$out.cleanupJob=$true;$out.cleanupStation=$true;$out.cleanupProfile=-not(Test-Path -LiteralPath $mapping)}}catch{}
 Save-Json (Join-Path $status 'result.json') $out
}
if(-not($out.success -and $out.cleanupJob -and $out.cleanupStation -and $out.cleanupProfile)){exit 1}
exit 0
