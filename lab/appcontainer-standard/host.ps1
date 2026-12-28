$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
   $env:GITHUB_REPOSITORY -cne 'lorp-boop/windows-runtime-public-smoke-tests' -or $env:GITHUB_REF -cne 'refs/heads/main' -or
   $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or $env:GITHUB_RUN_ID -cnotmatch '^\d+$'){throw 'Not authorized hosted synthetic environment'}
if(-not [Environment]::Is64BitProcess){throw 'X64'}
$admin=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not ([Security.Principal.WindowsPrincipal]::new($admin)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'HOST_ADMIN_REQUIRED'}
$tag=[Guid]::NewGuid().ToString('N');$username='acstd'+$tag.Substring(0,14)
$profile='public.acfixture.'+$tag
$stationName='PublicAc_'+$tag;$hostSession=(Get-Process -Id $PID).SessionId;$ownedStation=$null;
$base=[IO.Path]::GetPathRoot($env:SystemRoot)
$root=Join-Path $base ('public-acstd-'+$tag)
$outside=Join-Path $base ('public-acstd-outside-'+$tag)
$profilesRoot=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -Name ProfilesDirectory).ProfilesDirectory
$profilesRoot=[Environment]::ExpandEnvironmentVariables($profilesRoot)
if([IO.Path]::GetPathRoot($profilesRoot) -cne $base -or [IO.Path]::GetFileName($profilesRoot) -ine 'Users' -or
   (Get-Item -LiteralPath $profilesRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'PROFILE_ROOT_UNEXPECTED'}
$expectedProfile=Join-Path $profilesRoot $username
$receipt=Join-Path $env:RUNNER_TEMP ('public-acstd-receipt-'+$env:GITHUB_RUN_ID+'-1.json')
if($username -cnotmatch '^acstd[a-f0-9]{14}$' -or
   (Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $outside) -or (Test-Path -LiteralPath $receipt) -or
   (Test-Path -LiteralPath $expectedProfile) -or @(Get-LocalUser|Where-Object {$_.Name -ceq $username}).Count){throw 'IDENTITY_COLLISION'}
Add-Type -Path (Join-Path $PSScriptRoot 'native.cs')
$sid=[PublicAcFixture]::Derive($profile)
$names=@(('public-acstd-in-'+$tag),('public-acstd-out-'+$tag))
$canaryList=[Collections.Generic.List[object]]::new()
$userSid='';$profilePath='';$p=$null;$secret=$null;$random=$null;$result=$null
$checks=[ordered]@{hosted=$true;account=$false;notAdmin=$false;acl=$false;lowWritable=$false;firewallBefore=$false;positiveCanaries=$false;hostStation=$false;workerStandard=$false;childToken=$false;workerGate=$false;firewallAfter=$false;noNetworkReceipts=$false;sentinelUnchanged=$false;workerResult=$false;startupSuccess=$false;cleanup=$false}
$cleanup=[ordered]@{process=$false;station=$false;profile=$false;account=$false;rules=$false;roots=$false}
function Receipt {
 [IO.File]::WriteAllText($receipt,([ordered]@{tag=$tag;username=$username;userSid=$userSid;packageSid=$sid;profile=$profile;stationName=$stationName;profilePath=$profilePath;expectedProfile=$expectedProfile;rules=$names;root=$root;outside=$outside}|ConvertTo-Json -Compress))
}
Receipt
function Find-RuleExact([string]$name,[string]$store) {
   # Read only exact rule matches; a successful store query and zero matches means absent.
   try { return @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop|Where-Object {$_.Name -ceq $name}) }
   catch {throw 'FIREWALL_LOOKUP_UNKNOWN'}
}

foreach($n in $names){if(@(Find-RuleExact $n 'PersistentStore').Count -or @(Find-RuleExact $n 'ActiveStore').Count){throw 'RULE_COLLISION'}}
function Set-FixtureAcl([string]$path,[string]$userAccess,[string]$appAccess){
 $ids=@(@($admin.User.Value,'S-1-5-18','S-1-5-32-544')|Sort-Object -Unique)
 $expected=[ordered]@{};foreach($s in $ids){$expected[$s]='FullControl'}
 if($userAccess -ne 'None'){$expected[$userSid]=$userAccess}
 if($appAccess -ne 'None'){$expected[$sid]=$appAccess}
 $ds=[Security.AccessControl.DirectorySecurity]::new();$ds.SetAccessRuleProtection($true,$false)
 foreach($s in $expected.Keys){$r=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($s),$expected[$s],'ContainerInherit,ObjectInherit','None','Allow');$ds.AddAccessRule($r)}
 Set-Acl -LiteralPath $path -AclObject $ds
 $act=Get-Acl -LiteralPath $path;if(-not $act.AreAccessRulesProtected){throw 'ACL_UNPROTECTED'}
 $actual=@($act.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($actual.Count -ne $expected.Count){throw 'ACL_COUNT'}
 foreach($r in $actual){$s=$r.IdentityReference.Value;if(-not $expected.Contains($s) -or $r.AccessControlType -ne 'Allow'){throw 'ACL_OTHER'}
   $wanted=[Security.AccessControl.FileSystemRights]$expected[$s]
   if(($r.FileSystemRights -band $wanted) -ne $wanted){throw 'ACL_RIGHTS'}
   if($expected[$s] -eq 'ReadAndExecute' -and ($r.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData)){throw 'ACL_WRITE'}}
}
function Verify-Firewall {
  $prof=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
  if($prof.Count -ne 3 -or @($prof|Where-Object{[string]$_.Enabled -ne 'True'}).Count){throw 'FIREWALL_PROFILE'}
  for($i=0;$i -lt 2;$i++){
    $dir=@('Inbound','Outbound')[$i]
    $r=@(Get-NetFirewallRule -Name $names[$i] -PolicyStore ActiveStore -ErrorAction Stop)
    if($r.Count -ne 1 -or [string]$r[0].Enabled -ne 'True' -or $r[0].Direction -ne $dir -or $r[0].Action -ne 'Block' -or [string]$r[0].Profile -ne 'Any'){throw 'FIREWALL_RULE'}
    $app=@($r[0]|Get-NetFirewallApplicationFilter -ErrorAction Stop)
    $addr=@($r[0]|Get-NetFirewallAddressFilter -ErrorAction Stop)
    $ports=@($r[0]|Get-NetFirewallPortFilter -ErrorAction Stop)
    if($app.Count -ne 1 -or [string]$app[0].Package -cne $sid -or [string]$app[0].Program -ne 'Any' -or $addr.Count -ne 1 -or
      @($addr[0].LocalAddress).Count -ne 1 -or @($addr[0].LocalAddress)[0] -ne 'Any' -or @($addr[0].RemoteAddress).Count -ne 1 -or @($addr[0].RemoteAddress)[0] -ne 'Any' -or
      $ports.Count -ne 1 -or [string]$ports[0].Protocol -notin @('Any','256') -or [string]$ports[0].LocalPort -ne 'Any' -or [string]$ports[0].RemotePort -ne 'Any'){throw 'FIREWALL_FILTER'}
  }
  return $true
}
function Add-LocalCanary([Net.IPAddress]$addr,[int]$family,[string]$label){
  $tcp=[Net.Sockets.TcpListener]::new($addr,0);$tcp.Start()
  $entry=[pscustomobject]@{key='tcp_'+$label;protocol='tcp';host=$addr.ToString();family=$family;port=$tcp.LocalEndpoint.Port;socket=$tcp}
  $canaryList.Add($entry)
  $client=[Net.Sockets.TcpClient]::new($addr.AddressFamily)
  try {
    $task=$client.ConnectAsync($addr,$entry.port);if(-not $task.Wait(2000) -or -not $client.Connected -or -not $tcp.Pending()){throw 'TCP_POSITIVE'}
    $accepted=$tcp.AcceptTcpClient();$accepted.Dispose()
  } finally {$client.Dispose()}
  $udp=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($addr,0))
  $entry=[pscustomobject]@{key='udp_'+$label;protocol='udp';host=$addr.ToString();family=$family;port=$udp.Client.LocalEndPoint.Port;socket=$udp}
  $canaryList.Add($entry)
  $sender=[Net.Sockets.UdpClient]::new($addr.AddressFamily)
  try {
    $b=[Text.Encoding]::ASCII.GetBytes('positive-host-fixture')
    if($sender.Send($b,$b.Length,[Net.IPEndPoint]::new($addr,$entry.port)) -ne $b.Length){throw 'UDP_POSITIVE'}
    $udp.Client.ReceiveTimeout=2000
    $ep=[Net.IPEndPoint]::new($addr,0);$rx=$udp.Receive([ref]$ep)
    if([Text.Encoding]::ASCII.GetString($rx) -cne 'positive-host-fixture'){throw 'UDP_POSITIVE'}
  } finally {$sender.Dispose()}
}
function No-CanaryReceipts {
 foreach($c in $canaryList){
   if($c.protocol -eq 'tcp'){if($c.socket.Pending()){return $false}}
   else{if($c.socket.Available -ne 0){return $false}}
 }
 return $true
}

function Read-Json([string]$path){
 $f=Get-Item -LiteralPath $path -Force;if($f.Length -gt 16384 -or $f.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RESULT_SHAPE'}
 return Get-Content -Raw -LiteralPath $path|ConvertFrom-Json -AsHashtable
}
function Remove-OwnedRoot([string]$path,[string]$leaf){
 if(-not(Test-Path -LiteralPath $path)){return $true}
 $resolved=(Get-Item -LiteralPath $path -Force).FullName
 if($resolved -cne (Join-Path $base $leaf) -or $resolved -cnotmatch '^[A-Za-z]:\\public-acstd-(outside-)?[a-f0-9]{32}$'){return $false}
 if((Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){return $false}
 if(@(Get-ChildItem -LiteralPath $resolved -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){return $false}
 Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
 return -not(Test-Path -LiteralPath $resolved)
}
function Find-OwnedProfile {
 if($userSid -cnotmatch '^S-1-5-21(-[0-9]+){4}$'){throw 'PROFILE_SID'}
 return @(Get-CimInstance -ClassName Win32_UserProfile -Filter ("SID='"+$userSid+"'") -ErrorAction Stop)
}
function Remove-OwnedProfile {
 if(-not $userSid){return -not(Test-Path -LiteralPath $expectedProfile)}
 $watch=[Diagnostics.Stopwatch]::StartNew()
 do{$pr=@(Find-OwnedProfile);if($pr.Count -ne 1 -or -not $pr[0].Loaded){break};Start-Sleep -Milliseconds 250}while($watch.Elapsed.TotalSeconds -lt 12)
 if($pr.Count -gt 1){return $false}
 if($pr.Count -eq 1){
  $profilePath=[IO.Path]::GetFullPath([string]$pr[0].LocalPath);Receipt
  if($pr[0].Special -or $pr[0].Loaded -or $profilePath -cne $expectedProfile -or
     ((Test-Path -LiteralPath $profilePath) -and ((Get-Item -LiteralPath $profilePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))){return $false}
  $pr[0]|Remove-CimInstance -ErrorAction Stop
 }
 return (@(Find-OwnedProfile).Count -eq 0 -and -not(Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$userSid)) -and
   -not(Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$userSid)) -and -not(Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$userSid+'_Classes')) -and
   -not(Test-Path -LiteralPath $expectedProfile) -and (-not $profilePath -or -not(Test-Path -LiteralPath $profilePath)))
}
$stage='account'
try{
 # A single unique local non-admin user, scoped to this disposable hosted test.
 # Credential generated directly into SecureString; no plaintext argument, log, file, or output.
 $secret=[Security.SecureString]::new();foreach($ch in [char[]]'Aa9!'){$secret.AppendChar($ch)}
 $random=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
 $alphabet='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%'
 foreach($b in $random){$secret.AppendChar([char]$alphabet[$b%$alphabet.Length])}
 [Array]::Clear($random,0,$random.Length);$random=$null;$secret.MakeReadOnly()
 $u=New-LocalUser -Name $username -Password $secret -AccountExpires (Get-Date).AddHours(1) -UserMayNotChangePassword -Description 'Disposable synthetic AppContainer test'
 $userSid=$u.SID.Value;Receipt
 if($userSid -cnotmatch '^S-1-5-21(-[0-9]+){4}$' -or $u.Name -cne $username -or -not $u.Enabled){throw 'ACCOUNT_IDENTITY'}
 $checks.account=$true
 $ag=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');$ug=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
 if(@(Get-LocalGroupMember -SID $ag|Where-Object {$_.SID.Value -ceq $userSid}).Count){throw 'ACCOUNT_ADMIN'}
 if(-not @(Get-LocalGroupMember -SID $ug|Where-Object {$_.SID.Value -ceq $userSid}).Count){Add-LocalGroupMember -SID $ug -Member $u}
 if(@(Get-LocalGroupMember -SID $ug|Where-Object {$_.SID.Value -ceq $userSid}).Count -ne 1 -or
    @(Get-LocalGroupMember -SID $ag|Where-Object {$_.SID.Value -ceq $userSid}).Count){throw 'ACCOUNT_GROUP'}
 $checks.notAdmin=$true
 $stage='acl'
 foreach($path in @($root,$outside)){$null=New-Item -ItemType Directory -Path $path}
 Set-FixtureAcl $root 'ReadAndExecute' 'ReadAndExecute';Set-FixtureAcl $outside 'None' 'None'
 $controls=Join-Path $root 'controls';$allowed=Join-Path $root 'allowed';$status=Join-Path $root 'status';$scratch=Join-Path $root 'scratch'
 foreach($path in @($controls,$allowed,$status,$scratch)){$null=New-Item -ItemType Directory -Path $path}
 Set-FixtureAcl $controls 'ReadAndExecute' 'ReadAndExecute';Set-FixtureAcl $allowed 'Modify' 'Modify'
 Set-FixtureAcl $status 'Modify' 'None';Set-FixtureAcl $scratch 'Modify' 'None'
 $checks.acl=$true
 $icacls=Join-Path $env:SystemRoot 'System32\icacls.exe'
 & $icacls $allowed /setintegritylevel '(OI)(CI)L'|Out-Null
 if($LASTEXITCODE -ne 0){throw 'LOW_LABEL_SET'}
 $label=@(& $icacls $allowed);if($LASTEXITCODE -ne 0 -or -not ($label -match 'Low Mandatory Level:\(OI\)\(CI\)')){throw 'LOW_LABEL_READ'}
 $checks.lowWritable=$true
 foreach($file in @('native.cs','worker.ps1','fixture.cjs')){[IO.File]::Copy((Join-Path $PSScriptRoot $file),(Join-Path $controls $file),$false)}
 $sentinel=Join-Path $outside 'sentinel.txt';[IO.File]::WriteAllText($sentinel,'outside-synthetic');$sentinelHash=(Get-FileHash -LiteralPath $sentinel).Hash
 $stage='firewall'
 for($i=0;$i -lt 2;$i++){
  $null=New-NetFirewallRule -Name $names[$i] -DisplayName $names[$i] -Direction (@('Inbound','Outbound')[$i]) -Action Block -Enabled True -Profile Any -Protocol Any -LocalAddress Any -RemoteAddress Any -Package $sid -PolicyStore PersistentStore -ErrorAction Stop
 }
 $checks.firewallBefore=Verify-Firewall
 Add-LocalCanary ([Net.IPAddress]::Loopback) 4 'loop4';Add-LocalCanary ([Net.IPAddress]::IPv6Loopback) 6 'loop6'
 $ip4=@(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop | Where-Object {$_.IPAddress -notmatch '^(127\.|169\.254\.|0\.)'} | Select-Object -First 1)
 if($ip4.Count -ne 1){throw 'HOST_IPV4_CANARY_UNAVAILABLE'}
 Add-LocalCanary ([Net.IPAddress]::Parse($ip4[0].IPAddress)) 4 'host4'
 $ip6=@(Get-NetIPAddress -AddressFamily IPv6 -AddressState Preferred -ErrorAction Stop | Where-Object {$_.IPAddress -notmatch '^(::1$|fe80:|::$)'} | Select-Object -First 1)
 if($ip6.Count -eq 1){Add-LocalCanary ([Net.IPAddress]::Parse($ip6[0].IPAddress)) 6 'host6'}
 $checks.positiveCanaries=No-CanaryReceipts
 if(-not $checks.positiveCanaries){throw 'CANARY_BASELINE_TRAFFIC'}
 $stage='private-station'
 if(-not [PublicAcFixture]::StationAbsent($stationName)){throw 'STATION_COLLISION'}
 $ownedStation=[PublicAcFixture+OwnedDesktop]::new($stationName,$userSid,$sid)
 $checks.hostStation=$ownedStation.Verified
 if(-not $checks.hostStation){throw 'STATION_UNVERIFIED'}
 $stage='bootstrap'
 $exe=(Get-Process -Id $PID).Path
 if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid' -or [IO.Path]::GetFileName($exe) -ine 'pwsh.exe'){throw 'BOOTSTRAP_BINARY'}
 $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.UseShellExecute=$false;$psi.LoadUserProfile=$true
 $psi.UserName=$username;$psi.Domain=$env:COMPUTERNAME;$psi.Password=$secret;$psi.WorkingDirectory=$controls;$psi.CreateNoWindow=$true
 $psi.Environment.Clear()
 foreach($kv in @(@('SystemRoot',$env:SystemRoot),@('WINDIR',$env:SystemRoot),@('SystemDrive',$env:SystemDrive),@('PATH',((Join-Path $env:SystemRoot 'System32')+';'+[IO.Path]::GetDirectoryName($exe))),@('TEMP',$scratch),@('TMP',$scratch),@('COMSPEC',(Join-Path $env:SystemRoot 'System32\cmd.exe')))){
  $psi.Environment[$kv[0]]=$kv[1]
 }
 foreach($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $controls 'worker.ps1'),'-Root',$root,'-StandardSid',$userSid,'-Profile',$profile,'-PackageSid',$sid,'-HostStation',$stationName,'-HostSid',$admin.User.Value,'-HostSession',[string]$hostSession)){$psi.ArgumentList.Add($arg)}
 if($psi.Environment.Count -ne 7 -or @($psi.Environment.Keys|Where-Object {$_ -match 'TOKEN|SECRET|GITHUB|ACTIONS|RUNNER|PASSWORD|API_KEY'}).Count){throw 'BOOTSTRAP_ENV'}
 $p=[Diagnostics.Process]::Start($psi)
 $psi.Password=$null;$secret.Dispose();$secret=$null
 if(-not $p){throw 'BOOTSTRAP_START'}
 $stage='suspended'
 $readyPath=Join-Path $status 'ready.json';$resultPath=Join-Path $status 'result.json';$watch=[Diagnostics.Stopwatch]::StartNew()
 while(-not(Test-Path -LiteralPath $readyPath)){
  if($p.HasExited -or (Test-Path -LiteralPath $resultPath) -or $watch.Elapsed.TotalSeconds -gt 45){break}
  Start-Sleep -Milliseconds 100
 }
 if(Test-Path -LiteralPath $readyPath){
  $ready=Read-Json $readyPath
  if($ready.workerPid -ne $p.Id -or $ready.childPid -le 0 -or $ready.childPid -eq $p.Id){throw 'WORKER_PID'}
  $checks.workerStandard=($p.SessionId -eq $hostSession -and [PublicAcFixture]::VerifyProcessIdentity([uint32]$p.Id,$userSid,''))
  $checks.childToken=[PublicAcFixture]::VerifyProcessIdentity([uint32]$ready.childPid,$userSid,$sid)
  $checks.workerGate=($ready.token -eq $true -and $ready.jobExact -eq $true -and $ready.privateDesktop -eq $true -and $ready.caller -eq $true -and $ready.profileMapping -eq $true -and $ready.stage -ceq 'suspended')
  if(-not($checks.workerStandard -and $checks.childToken -and $checks.workerGate -and (Verify-Firewall))){throw 'HOST_PRE_ADMISSION'}
  [IO.File]::WriteAllText((Join-Path $controls 'admit'),'admit-signed-system-only')
  $stage='observed'
 }
 if(-not $p.WaitForExit(55000)){throw 'WORKER_TIMEOUT'}
 if(Test-Path -LiteralPath $resultPath){$result=Read-Json $resultPath;$checks.workerResult=$true
  $checks.startupSuccess=($result.success -eq $true -and $result.exited -eq $true -and $result.exitCode -eq 0 -and $result.jobEmpty -eq $true -and $result.cleanupJob -eq $true -and $result.cleanupStation -eq $true -and $result.cleanupProfile -eq $true -and $p.ExitCode -eq 0)}
 $checks.firewallAfter=Verify-Firewall;$checks.noNetworkReceipts=No-CanaryReceipts
 $checks.sentinelUnchanged=(Get-FileHash -LiteralPath $sentinel).Hash -ceq $sentinelHash
} catch{
 # Never log raw exception or account data; keep technical checkpoint only.
 Write-Host ('PUBLIC_ACSTD_DIAGNOSTIC_STAGE_V1:'+$stage)
} finally {
 if($random){[Array]::Clear($random,0,$random.Length)}
 if($secret){$secret.Dispose()}
 try{if($p){if(-not $p.HasExited){$p.Kill($true);$null=$p.WaitForExit(12000)};$cleanup.process=$p.HasExited;$p.Dispose()}else{$cleanup.process=$true}}catch{}
 try{if($cleanup.process){if($ownedStation){$cleanup.station=$ownedStation.CloseOwned();$ownedStation.Dispose()}else{$cleanup.station=[PublicAcFixture]::StationAbsent($stationName)}}}catch{}
 foreach($c in $canaryList){try{if($c.protocol -eq 'tcp'){$c.socket.Stop()}else{$c.socket.Dispose()}}catch{}}
 try{if($cleanup.process){$cleanup.profile=Remove-OwnedProfile}}catch{}
 try{if($cleanup.process -and $userSid){$u=@(Get-LocalUser|Where-Object {$_.Name -ceq $username -and $_.SID.Value -ceq $userSid});if($u.Count -eq 1){Remove-LocalUser -SID $u[0].SID -ErrorAction Stop}}
 $cleanup.account=@(Get-LocalUser|Where-Object {$_.Name -ceq $username -or ($userSid -and $_.SID.Value -ceq $userSid)}).Count -eq 0}catch{}
 foreach($n in $names){try{$r=@(Find-RuleExact $n 'PersistentStore');if($r.Count -eq 1 -and [string](@($r[0]|Get-NetFirewallApplicationFilter)[0].Package) -ceq $sid){Remove-NetFirewallRule -Name $n -PolicyStore PersistentStore -ErrorAction Stop}}catch{}}
 try{$cleanup.rules=(@($names|ForEach-Object{Find-RuleExact $_ 'PersistentStore'}).Count -eq 0 -and @($names|ForEach-Object{Find-RuleExact $_ 'ActiveStore'}).Count -eq 0)}catch{}
 try{if($cleanup.process){$cleanup.roots=(Remove-OwnedRoot $root ('public-acstd-'+$tag)) -and (Remove-OwnedRoot $outside ('public-acstd-outside-'+$tag))}}catch{}
 $checks.cleanup=@($cleanup.Values|Where-Object {$_ -ne $true}).Count -eq 0
 $safe=[ordered]@{stage='unknown';success=$false;exitCode=$null;profileMapping=$false;caller=$false;token=$false;jobExact=$false;privateDesktop=$false;cleanupProfile=$false;cleanupStation=$false;cleanupJob=$false}
 if($result){
  if($result.stage -cin @('initial','native','profile','signature','environment','native-launch','inspect','suspended','resumed','observed')){$safe.stage=$result.stage}
  foreach($k in @('success','profileMapping','caller','token','jobExact','privateDesktop','cleanupProfile','cleanupStation','cleanupJob')){$safe[$k]=$result[$k] -is [bool] -and $result[$k]}
  if($result.exitCode -is [ValueType]){$safe.exitCode=$result.exitCode}
  if($result.launchWin32 -is [ValueType]){$safe.launchWin32=$result.launchWin32}
  if($result.callerWin32 -is [ValueType]){$safe.callerWin32=$result.callerWin32}
  $known=@('SIGNED_SYSTEM_BINARY','ENV_SHAPE','PATH','SYSTEM_PROBE','JOB_CREATE','JOB_LIMIT','JOB_LIMIT_READ','JOB_LIMIT_MATCH','FIXTURE_HANDLE_FLAGS','ATTR_SIZE','ATTR_INIT','ATTR_CAPS','ATTR_HANDLE_LIST','DESKTOP_SID','DESKTOP_DESCRIPTOR','STATION_CREATE','HOST_STATION_CREATE','WORKER_STATION_OPEN','WORKER_DESKTOP_OPEN','STATION_NAME','DESKTOP_SID_COLLISION','STATION_FLAGS','STATION_VISIBLE','STATION_PREVIOUS','STATION_SELECT','DESKTOP_CREATE','STATION_RESTORE','DESKTOP_ACL','STANDARD_CALLER_TOKEN','STANDARD_CALLER_NONCONFORMING','CREATE_SUSPENDED_STANDARD','JOB_ASSIGN','TOKEN_SIZE','TOKEN_QUERY','JOB_MEMBERSHIP','TOKEN_OPEN','WORKER_PRE_ADMISSION','HOST_ADMISSION_TIMEOUT','HOST_ADMISSION_TOKEN','UNAUTHORIZED_ACCESS','IO_EXCEPTION','WIN32_EXCEPTION','UNCLASSIFIED')
  if($result.errorTag -cin $known){$safe.errorTag=$result.errorTag}
  if($result.errorCode -is [ValueType]){$safe.errorCode=$result.errorCode}
 }
 Write-Host ('PUBLIC_ACSTD_RESULT_V1:'+($safe|ConvertTo-Json -Compress))
 Write-Host ('PUBLIC_ACSTD_CLEANUP_V1:'+($cleanup|ConvertTo-Json -Compress))
 Write-Host ('PUBLIC_ACSTD_GATE_V1:'+($checks|ConvertTo-Json -Compress))
}
if(-not $checks.cleanup){throw 'STANDARD_CLEANUP_UNVERIFIED'}
# Diagnostic only. No package, Node or Harness is executed. A green run is not an admission PASS.
if($checks.startupSuccess -and @($checks.Values|Where-Object {$_ -ne $true}).Count -eq 0){Write-Host 'PUBLIC_ACSTD_STARTUP_DIAG_V1:PASS'}else{Write-Host 'PUBLIC_ACSTD_STARTUP_DIAG_V1:BLOCKED'}
