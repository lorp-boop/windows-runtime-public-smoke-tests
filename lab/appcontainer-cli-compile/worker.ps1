param([Parameter(Mandatory)][string]$Root,[Parameter(Mandatory)][string]$StandardSid,[Parameter(Mandatory)][string]$Profile,[Parameter(Mandatory)][string]$PackageSid,[Parameter(Mandatory)][string]$HostStation,[Parameter(Mandatory)][string]$HostSid,[Parameter(Mandatory)][int]$HostSession)
$ErrorActionPreference='Stop'
$rootFull=[IO.Path]::GetFullPath($Root)
if($rootFull -cne $Root -or $rootFull -cnotmatch '^[A-Za-z]:\\public-acstd-[a-f0-9]{32}$' -or
   $Profile -cnotmatch '^public\.acfixture\.[a-f0-9]{32}$' -or $PackageSid -cnotmatch '^S-1-15-2(-[0-9]+)+$' -or
   $StandardSid -cnotmatch '^S-1-5-21(-[0-9]+){4}$' -or $HostSid -cnotmatch '^S-1-5-21(-[0-9]+){4}$' -or $HostStation -cnotmatch '^PublicAc_[a-f0-9]{32}$' -or
   $HostSid -ceq $StandardSid -or (Get-Process -Id $PID).SessionId -ne $HostSession){throw 'WORKER_SCOPE'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if($identity.User.Value -cne $StandardSid -or ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'WORKER_IDENTITY'}
if(@(Get-ChildItem Env: | Where-Object {$_.Name -match 'TOKEN|SECRET|GITHUB|ACTIONS|RUNNER|PASSWORD|API_KEY'}).Count){throw 'WORKER_ENV'}
$controls=Join-Path $Root 'controls';$allowed=Join-Path $Root 'allowed';$status=Join-Path $Root 'status'
$native=$null;$folder='';$mapping='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$PackageSid
$out=[ordered]@{success=$false;profile=$false;workerStandard=$true;profileMapping=$false;privateDesktop=$false;jobExact=$false;token=$false;caller=$false;exitCode=$null;exited=$false;jobEmpty=$false;cleanupProfile=$false;cleanupStation=$false;cleanupJob=$false;stage='initial'}
function Save-Json([string]$path,$data){
 $tmp=$path+'.tmp'
 if((Test-Path -LiteralPath $path) -or (Test-Path -LiteralPath $tmp)){throw 'STATUS_COLLISION'}
 [IO.File]::WriteAllText($tmp,($data|ConvertTo-Json -Compress -Depth 4),[Text.UTF8Encoding]::new($false))
 [IO.File]::Move($tmp,$path)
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
 $out.stage='node-digest'
 $exe=Join-Path $controls 'node.exe';$conf=Join-Path $controls 'config.json'
 if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'){throw 'NODE_EXE_DIGEST'}
 $config=Get-Content -Raw -LiteralPath $conf|ConvertFrom-Json
 if($config.nonce -cnotmatch '^[a-f0-9]{64}$' -or $config.controls -cne $controls -or $config.allowed -cne $allowed){throw 'CONFIG_SHAPE'}
 $out.stage='environment'
 $envBlock=@(('SystemRoot='+$env:SystemRoot),('WINDIR='+$env:SystemRoot),('SystemDrive='+$env:SystemDrive),('PATH='+(Join-Path $env:SystemRoot 'System32')),
 ('TEMP='+$allowed),('TMP='+$allowed),('USERPROFILE='+$allowed),('LOCALAPPDATA='+$allowed),('APPDATA='+$allowed))
 if($envBlock.Count -ne 9 -or ($envBlock -join '|') -cne ($config.environment -join '|')){throw 'ENV_SHAPE'}
 $out.stage='native-launch'
 $native.Launch($exe,(Join-Path $controls 'probe.cjs'),$allowed,[string[]]@($conf),[string[]]$envBlock,'normal',$HostStation,$HostSid)
 $out.stage='inspect'
 $out.privateDesktop=$native.PrivateDesktopVerified;$out.caller=$native.RestrictedCallerVerified
 $ids=@($native.JobIds());$out.jobExact=($ids.Count -eq 1 -and $ids[0] -eq $native.Pid)
 $out.token=$native.TokenConforms($native.Pid)
 if(-not($out.privateDesktop -and $out.caller -and $out.jobExact -and $out.token)){throw 'WORKER_PRE_ADMISSION'}
 $out.stage='suspended'
 Save-Json (Join-Path $status 'ready.json') ([ordered]@{workerPid=$PID;childPid=$native.Pid;token=$out.token;jobExact=$out.jobExact;privateDesktop=$out.privateDesktop;caller=$out.caller;profileMapping=$out.profileMapping;stage=$out.stage})
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while(-not(Test-Path -LiteralPath (Join-Path $controls 'admit'))){
   if((Test-Path -LiteralPath (Join-Path $controls 'abort')) -or $watch.Elapsed.TotalSeconds -gt 40){throw 'HOST_ADMISSION_TIMEOUT'};Start-Sleep -Milliseconds 100
 }
 if((Get-Content -Raw -LiteralPath (Join-Path $controls 'admit')) -cne 'admit-pinned-node-fixture-only'){throw 'HOST_ADMISSION_TOKEN'}
 $out.stage='resumed';$native.Resume()
 $parentResult=Join-Path $allowed 'parent.json';$childResult=Join-Path $allowed 'child.json'
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while(-not((Test-Path -LiteralPath $parentResult) -and (Test-Path -LiteralPath $childResult))){
  if($native.Wait(0)){$out.exited=$true;$out.exitCode=$native.ExitCode();throw 'HOLDER_EXIT'}
  if((Test-Path -LiteralPath (Join-Path $controls 'abort')) -or $watch.Elapsed.TotalSeconds -gt 45){throw 'HOLDER_TIMEOUT'}
  Start-Sleep -Milliseconds 150
 }
 foreach($path in @($parentResult,$childResult)){$f=Get-Item -LiteralPath $path -Force;if($f.Length -gt 16384 -or $f.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RESULT_SHAPE'}}
 $a=Get-Content -Raw -LiteralPath $parentResult|ConvertFrom-Json
 $b=Get-Content -Raw -LiteralPath $childResult|ConvertFrom-Json
 if($a.nonce -cne $config.nonce -or $b.nonce -cne $config.nonce -or $a.role -cne 'parent' -or $b.role -cne 'child' -or $a.pid -ne $native.Pid -or $b.pid -ne $a.childPid -or $b.pid -eq $native.Pid -or $b.pid -le 0){throw 'HOLDER_IDENTITY'}
 $ids=@($native.JobIds()|Sort-Object);$expected=@(@($native.Pid,[uint32]$b.pid)|Sort-Object)
 $out.holderJobCount=$ids.Count;$out.holderExpectedMembers=($native.Pid -in $ids -and [uint32]$b.pid -in $ids)
 $extra=@($ids|Where-Object {$_ -ne $native.Pid -and $_ -ne $b.pid})
 # Exactly two Node processes plus one expected console host, whose exact executable/signature
 # and token are independently verified by the administrative host before release.
 $out.holderJobExact=$ids.Count -eq 3 -and $out.holderExpectedMembers -and $extra.Count -eq 1
 $out.holderExtraToken=$false
 if($out.holderJobExact){$out.holderExtraToken=$native.TokenConforms([uint32]$extra[0])}

 $out.holderParentToken=$native.TokenConforms($native.Pid);$out.holderParentStage=$native.LastTokenStage;$out.holderParentPrivilege=$native.LastPrivilegeClass
 $out.holderChildToken=$native.TokenConforms([uint32]$b.pid);$out.holderChildStage=$native.LastTokenStage;$out.holderChildPrivilege=$native.LastPrivilegeClass
 $out.holderTokens=$out.holderParentToken -and $out.holderChildToken -and $out.holderExtraToken
 # Keep the trusted synthetic holders alive briefly for independent host readback.
 # A nonconforming worker check still prohibits host release and is never promoted.

 $out.stage='holder-ready'
 Save-Json (Join-Path $status 'holders.json') ([ordered]@{nonce=$config.nonce;parentPid=$native.Pid;childPid=$b.pid;exactJob=$out.holderJobExact;tokens=$out.holderTokens;jobCount=$out.holderJobCount;otherJobIds=$extra;extraToken=$out.holderExtraToken;expectedMembers=$out.holderExpectedMembers;parentToken=$out.holderParentToken;childToken=$out.holderChildToken;parentStage=$out.holderParentStage;childStage=$out.holderChildStage;parentPrivilege=$out.holderParentPrivilege;childPrivilege=$out.holderChildPrivilege})
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while(-not(Test-Path -LiteralPath (Join-Path $allowed 'release'))){
   if($native.Wait(0)){$out.exited=$true;$out.exitCode=$native.ExitCode();throw 'HOLDER_EXIT'}
   if((Test-Path -LiteralPath (Join-Path $controls 'abort')) -or $watch.Elapsed.TotalSeconds -gt 30){throw 'HOST_RELEASE_TIMEOUT'}
   Start-Sleep -Milliseconds 100
 }
 if(-not($out.holderJobExact -and $out.holderTokens)){throw 'HOLDER_TOKEN'}
 $out.monitorStep='start';$out.stage='compile-monitor';$out.dynamicSnapshots=0;$out.dynamicTransient=0;$out.maxJobCount=0;$out.dynamicTokenOk=$false
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while(-not $native.Wait(0)){
   $out.monitorStep='abort-check';if((Test-Path -LiteralPath (Join-Path $controls 'abort')) -or $watch.Elapsed.TotalSeconds -gt 1500){throw 'COMPILE_MONITOR_TIMEOUT'}
   $out.monitorStep='job-snapshot';$ids=@($native.JobIds());if($ids.Count -gt 64){throw 'DYNAMIC_JOB_SCOPE'};if($ids.Count -lt 1 -or $native.Pid -notin $ids){if($native.Wait(0)){break};throw 'DYNAMIC_JOB_SCOPE'}
   $out.maxJobCount=[Math]::Max($out.maxJobCount,$ids.Count)
   $live=[Collections.Generic.List[uint32]]::new()
   $out.monitorStep='token-readback';foreach($pidOwned in $ids){
    $ok=$false
    try{$ok=$native.TokenConforms([uint32]$pidOwned)}catch{}
    if(-not $ok){
     $now=@($native.JobIds())
     if($pidOwned -in $now){throw 'DYNAMIC_TOKEN'}
     $out.dynamicTransient++
    }else{$live.Add([uint32]$pidOwned)}
   }
   if($native.Pid -notin $live){if($native.Wait(0)){break};throw 'DYNAMIC_ROOT_TOKEN'}
   $out.dynamicSnapshots++
   $out.monitorStep='heartbeat-path';if($out.dynamicSnapshots -gt 6500){throw 'HEARTBEAT_LIMIT'}
   $heart=Join-Path $status ('compile-heartbeat-{0:D8}.json' -f [int]$out.dynamicSnapshots);$tmp=$heart+'.tmp'
   if((Test-Path -LiteralPath $tmp) -or (Test-Path -LiteralPath $heart)){throw 'HEARTBEAT_COLLISION'}
   $out.monitorStep='heartbeat-write'
   $payload=([ordered]@{sequence=$out.dynamicSnapshots;pids=@($live.ToArray());jobCount=$ids.Count;transient=$out.dynamicTransient}|ConvertTo-Json -Compress)
   $data=[Text.UTF8Encoding]::new($false).GetBytes($payload)
   if($data.Length -gt 16384){throw 'HEARTBEAT_LENGTH'}
   $stream=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$stream.Write($data,0,$data.Length)}finally{$stream.Dispose()}
   $out.monitorStep='heartbeat-publish'
   [IO.File]::Move($tmp,$heart)
   $out.monitorStep='wait-sample';Start-Sleep -Milliseconds 250
 }
 $out.monitorStep='root-exit';$out.exited=$native.Wait(0)
 $out.dynamicTokenOk=$out.exited -and $out.dynamicSnapshots -gt 0
 if($out.exited){$out.exitCode=$native.ExitCode()}
 $out.monitorStep='job-empty';$out.jobEmpty=$false
 for($i=0;$i -lt 50;$i++){if(@($native.JobIds()).Count -eq 0){$out.jobEmpty=$true;break};Start-Sleep -Milliseconds 100}
 $out.success=$out.exited -and $out.exitCode -eq 0 -and $out.jobEmpty -and $out.holderJobExact -and $out.holderTokens -and $out.dynamicTokenOk
 $out.monitorStep='complete';$out.stage='observed'
} catch {
 # Fixed stage and known numeric error only; never emit paths, credentials, or raw exception messages.
 $out.errorTag='UNCLASSIFIED';$out.errorCode=$null;$out.errorLine=$_.InvocationInfo.ScriptLineNumber;$out.errorCategory=[string]$_.CategoryInfo.Category;$out.errorTypes=@();$out.errorHResults=@()
 $known=@('NODE_EXE_DIGEST','CONFIG_SHAPE','HOLDER_EXIT','HOLDER_TIMEOUT','HOLDER_IDENTITY','HOLDER_TOKEN','HOST_RELEASE_TIMEOUT','COMPILE_MONITOR_TIMEOUT','DYNAMIC_JOB_SCOPE','DYNAMIC_TOKEN','DYNAMIC_ROOT_TOKEN','HEARTBEAT_COLLISION','RESULT_SHAPE','ENV_SHAPE','PATH','SYSTEM_PROBE','JOB_CREATE','JOB_LIMIT','JOB_LIMIT_READ','JOB_LIMIT_MATCH','FIXTURE_HANDLE_FLAGS','ATTR_SIZE','ATTR_INIT','ATTR_CAPS','ATTR_HANDLE_LIST','DESKTOP_SID','DESKTOP_DESCRIPTOR','STATION_CREATE','HOST_STATION_CREATE','WORKER_STATION_OPEN','WORKER_DESKTOP_OPEN','STATION_NAME','DESKTOP_SID_COLLISION','STATION_FLAGS','STATION_VISIBLE','STATION_PREVIOUS','STATION_SELECT','DESKTOP_CREATE','STATION_RESTORE','DESKTOP_ACL','STANDARD_CALLER_TOKEN','STANDARD_CALLER_NONCONFORMING','CREATE_SUSPENDED_STANDARD','JOB_ASSIGN','TOKEN_SIZE','TOKEN_QUERY','JOB_MEMBERSHIP','TOKEN_OPEN','WORKER_PRE_ADMISSION','HOST_ADMISSION_TIMEOUT','HOST_ADMISSION_TOKEN')
 $ex=$_.Exception
 for($i=0;$i -lt 5 -and $ex;$i++){
   $out.errorTypes+= $ex.GetType().Name;$out.errorHResults+= [int]$ex.HResult
   foreach($tag in $known){
    if($ex.Message -match ('^'+[regex]::Escape($tag)+'(?::([0-9]+))?$')){
     $out.errorTag=$tag;if($Matches[1]){$out.errorCode=[int]$Matches[1]};break
    }
   }
   if($out.errorTag -ne 'UNCLASSIFIED'){break}
   if($ex -is [UnauthorizedAccessException]){$out.errorTag='UNAUTHORIZED_ACCESS'}
   elseif($ex -is [IO.IOException]){$out.errorTag='IO_EXCEPTION'}
   elseif($ex -is [System.ComponentModel.Win32Exception]){$out.errorTag='WIN32_EXCEPTION';$out.errorCode=$ex.NativeErrorCode}
   $ex=$ex.InnerException
 }
 if($native){$out.privateDesktop=$native.PrivateDesktopVerified;$out.caller=$native.RestrictedCallerVerified}

} finally {
 try{if($native){$out.cleanupJob=$native.StopJob();$out.cleanupStation=$native.ClosePrivateDesktop();$deleted=$native.DeleteProfile();$native.Dispose();$out.cleanupProfile=$deleted -and -not(Test-Path -LiteralPath $mapping) -and (-not $folder -or -not(Test-Path -LiteralPath $folder))}else{$out.cleanupJob=$true;$out.cleanupStation=$true;$out.cleanupProfile=-not(Test-Path -LiteralPath $mapping)}}catch{}
 Save-Json (Join-Path $status 'result.json') $out
}
if(-not($out.success -and $out.cleanupJob -and $out.cleanupStation -and $out.cleanupProfile)){exit 1}
exit 0
