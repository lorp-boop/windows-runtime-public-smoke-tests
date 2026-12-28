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
. (Join-Path $PSScriptRoot 'prepare.ps1')
$sid=[PublicAcFixture]::Derive($profile)
$names=@(('public-acstd-in-'+$tag),('public-acstd-out-'+$tag))
$canaryList=[Collections.Generic.List[object]]::new()
$userSid='';$profilePath='';$p=$null;$secret=$null;$random=$null;$result=$null;$compileSlot='';$layoutSha='';$compileManifest='';$buildResult=$null;$hostDynamicSnapshots=0;$hostDynamicTransient=0;$lastHeartbeat=0;$layoutRemoved=0;
$junctionPlan=[Collections.Generic.List[object]]::new();$junctionBase='';
$checks=[ordered]@{hosted=$true;account=$false;notAdmin=$false;acl=$false;lowWritable=$false;firewallBefore=$false;positiveCanaries=$false;canariesStillLive=$false;nodeDigest=$false;redirectFixture=$false;hostJunctions=$false;hostJunctionPost=$false;hostJunctionCleanup=$false;payloadSeal=$false;placementHost=$false;layoutPre=$false;dynamicHost=$false;dynamicJob=$false;compileResult=$false;layoutPost=$false;placementPost=$false;bundleReadback=$false;layoutCleanup=$false;hostStation=$false;workerStandard=$false;childToken=$false;workerGate=$false;rootChildExact=$false;rootChildTokens=$false;syntheticChecks=$false;firewallAfter=$false;noNetworkReceipts=$false;sentinelUnchanged=$false;workerResult=$false;normalExit=$false;cleanup=$false}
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

function Confirm-CanariesStillLive {
 foreach($c in $canaryList){
   $address=[Net.IPAddress]::Parse($c.host)
   if($c.protocol -eq 'tcp'){
    if(-not $c.socket.Server.IsBound -or $c.socket.LocalEndpoint.Port -ne $c.port -or $c.socket.Pending()){return $false}
    $client=[Net.Sockets.TcpClient]::new($address.AddressFamily)
    try{$t=$client.ConnectAsync($address,$c.port);if(-not $t.Wait(2000) -or -not $client.Connected -or -not $c.socket.Pending()){return $false};$accepted=$c.socket.AcceptTcpClient();$accepted.Dispose()}finally{$client.Dispose()}
   }else{
    if($c.socket.Client.LocalEndPoint.Port -ne $c.port -or $c.socket.Available -ne 0){return $false}
    $sender=[Net.Sockets.UdpClient]::new($address.AddressFamily)
    try{$bytes=[Text.Encoding]::ASCII.GetBytes('positive-host-fixture-post');if($sender.Send($bytes,$bytes.Length,[Net.IPEndPoint]::new($address,$c.port)) -ne $bytes.Length){return $false}
       $c.socket.Client.ReceiveTimeout=2000;$ep=[Net.IPEndPoint]::new($address,0);$rx=$c.socket.Receive([ref]$ep)
       if([Text.Encoding]::ASCII.GetString($rx) -cne 'positive-host-fixture-post'){return $false}
    }finally{$sender.Dispose()}
   }
 }
 return (No-CanaryReceipts)
}
function ExactLocalPath([string]$value){
 if($value.StartsWith('\\?\') -or $value.StartsWith('\??\')){$value=$value.Substring(4)}
 if($value -cnotmatch '^[A-Za-z]:\\' -or $value.Substring(2).Contains(':')){throw 'JUNCTION_ABSOLUTE'}
 return [IO.Path]::GetFullPath($value)
}
function Check-HostJunction($entry){
 $parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($entry.link)) -Force
 $target=Get-Item -LiteralPath $entry.target -Force
 $link=Get-Item -LiteralPath $entry.link -Force
 if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint -or $target.Attributes -band [IO.FileAttributes]::ReparsePoint -or
  -not($link.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $link.LinkType -ne 'Junction'){return $false}
 $dest=$link.ResolveLinkTarget($false);if(-not $dest -or (ExactLocalPath $dest.FullName) -ine (ExactLocalPath $entry.target)){return $false}
 foreach($n in @('marker.txt','module.cjs','module.mjs')){
  $tf=Join-Path $entry.target $n;$lf=Join-Path $entry.link $n
  $t=Get-Item -LiteralPath $tf -Force;if($t.PSIsContainer -or ($t.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
  if((Get-FileHash -LiteralPath $tf -Algorithm SHA256).Hash -cne $entry.hashes[$n] -or (Get-FileHash -LiteralPath $lf -Algorithm SHA256).Hash -cne $entry.hashes[$n]){return $false}
 }
 return $true
}
function Prepare-HostJunctions([string]$temp){
 if($tag -cnotmatch '^[a-f0-9]{32}$'){throw 'TAG'}
 $script:junctionBase=Join-Path $temp ('host-junctions-'+$tag)
 if(Test-Path -LiteralPath $junctionBase){throw 'JUNCTION_COLLISION'}
 $null=New-Item -ItemType Directory -Path $junctionBase
 Set-FixtureAcl $junctionBase 'ReadAndExecute' 'ReadAndExecute'
 foreach($role in @('parent','child')){
  $roleDir=Join-Path $junctionBase $role;$null=New-Item -ItemType Directory -Path $roleDir;Set-FixtureAcl $roleDir 'ReadAndExecute' 'ReadAndExecute'
  foreach($label in @('a','b')){
   $target=Join-Path $roleDir ('target-'+$label);$link=Join-Path $roleDir ('link-'+$label)
   $null=New-Item -ItemType Directory -Path $target;Set-FixtureAcl $target 'ReadAndExecute' 'ReadAndExecute'
   $files=[ordered]@{'marker.txt'=('public-host-junction-'+$role+'-'+$label);'module.cjs'='module.exports=42';'module.mjs'='export const answer=42;'}
   $hashes=[ordered]@{}
   foreach($n in $files.Keys){$f=Join-Path $target $n;[IO.File]::WriteAllText($f,$files[$n],[Text.UTF8Encoding]::new($false));$hashes[$n]=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash}
   $entry=[pscustomobject]@{link=$link;target=$target;hashes=$hashes}
   $junctionPlan.Add($entry)
   $null=New-Item -ItemType Junction -Path $link -Target $target -ErrorAction Stop
   if(-not(Check-HostJunction $entry)){throw 'HOST_JUNCTION_READBACK'}
  }
 }
 return ($junctionPlan.Count -eq 4)
}
function Verify-HostJunctions {
 if($junctionPlan.Count -ne 4){return $false}
 foreach($entry in $junctionPlan){if(-not(Check-HostJunction $entry)){return $false}}
 return $true
}
function Remove-HostJunctions {
 # This is called after the exact Job and worker have ended. Only the four owned links,
 # with verified junction type/target and unchanged markers, may be removed.
 if($junctionPlan.Count -eq 0){return $true}
 $baseFull=(ExactLocalPath $junctionBase).TrimEnd('\')+'\'
 foreach($entry in $junctionPlan){
  if(-not (ExactLocalPath $entry.link).StartsWith($baseFull,[StringComparison]::OrdinalIgnoreCase) -or
     -not (ExactLocalPath $entry.target).StartsWith($baseFull,[StringComparison]::OrdinalIgnoreCase)){return $false}
  $roleDir=[IO.Path]::GetDirectoryName($entry.link)
  foreach($dir in @($junctionBase,$roleDir,$entry.target)){
   $d=Get-Item -LiteralPath $dir -Force;if(-not $d.PSIsContainer -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
  }
  $actual=@(Get-ChildItem -LiteralPath $roleDir -Force|Where-Object {$_.Name -ceq [IO.Path]::GetFileName($entry.link)})
  if($actual.Count -eq 0){continue}
  if($actual.Count -ne 1 -or -not(Check-HostJunction $entry)){return $false}
  if(-not [PublicAcFixture]::RemoveKnownJunction($entry.link)){return $false}
  if(@(Get-ChildItem -LiteralPath $roleDir -Force|Where-Object {$_.Name -ceq [IO.Path]::GetFileName($entry.link)}).Count){return $false}
  foreach($n in $entry.hashes.Keys){if((Get-FileHash -LiteralPath (Join-Path $entry.target $n) -Algorithm SHA256).Hash -cne $entry.hashes[$n]){return $false}}
 }
 return $true
}
function Read-Json([string]$path){
 $f=Get-Item -LiteralPath $path -Force;if($f.Length -gt 16384 -or $f.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RESULT_SHAPE'}
 return Get-Content -Raw -LiteralPath $path|ConvertFrom-Json -AsHashtable
}
function Read-Heartbeat([string]$at){
 $item=Get-Item -LiteralPath $at -Force -ErrorAction Stop
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 16384){throw 'HEARTBEAT_TYPE'}
 $stream=[IO.File]::Open($at,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
 try{
  if($stream.Length -lt 1 -or $stream.Length -gt 16384){throw 'HEARTBEAT_LENGTH'}
  $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false,1024,$true)
  try{return ($reader.ReadToEnd()|ConvertFrom-Json -AsHashtable)}finally{$reader.Dispose()}
 }finally{$stream.Dispose()}
}
function Next-Heartbeat([string]$status,[int]$after){
 if($after -lt 0 -or $after -gt 6500){throw 'HEARTBEAT_CURSOR'}
 $chosen=$null;$chosenSequence=$after
 for($i=$after+1;$i -le [Math]::Min(6500,$after+64);$i++){
  $at=Join-Path $status ('compile-heartbeat-{0:D8}.json' -f $i)
  if(-not(Test-Path -LiteralPath $at)){break}
  $chosen=$at;$chosenSequence=$i
 }
 if(-not $chosen){return $null}
 $value=Read-Heartbeat $chosen
 if($value.sequence -isnot [ValueType] -or $value.sequence -ne $chosenSequence){throw 'HEARTBEAT_SEQUENCE'}
 return $value
}
function Fixed-OrdinaryDirectory([string]$root,[string]$at){
 try{
  $canonical=[IO.Path]::GetFullPath($root);$target=[IO.Path]::GetFullPath($at)
  if($canonical -cne $root -or $target -cne $at -or $canonical -cnotmatch '^[A-Za-z]:\\public-acstd-[a-f0-9]{32}$'){return $false}
  $relative=[IO.Path]::GetRelativePath($canonical,$target)
  if($relative -eq '.' -or [IO.Path]::IsPathRooted($relative) -or $relative -eq '..' -or $relative.StartsWith('..\')){return $false}
  $item=Get-Item -LiteralPath $canonical -Force -ErrorAction Stop
  if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
  $current=$canonical
  foreach($name in $relative.Split('\')){
   if(-not $name -or $name -in @('.','..') -or $name.Contains(':')){return $false}
   $current=Join-Path $current $name
   $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
   if($item.FullName -cne $current -or -not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
  }
  return $current -ceq $at
 }catch{return $false}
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
 foreach($file in @('native.cs','worker.ps1','probe.cjs','fixture.cjs','fixture.mjs','fixture.json','compat.cjs','compile-ac.cjs','run-owned.cjs','path-guard.cjs','placement-host.cjs','host-layout.py','build-driver.cjs')){[IO.File]::Copy((Join-Path $PSScriptRoot $file),(Join-Path $controls $file),$false)}
 $utf=[Text.UTF8Encoding]::new($false)
 $sentinel=Join-Path $outside 'sentinel.txt';[IO.File]::WriteAllText($sentinel,'outside-synthetic',$utf);$sentinelHash=(Get-FileHash -LiteralPath $sentinel).Hash
 $readOnly=Join-Path $controls 'read.txt';[IO.File]::WriteAllText($readOnly,'public-fixture',$utf);$readHash=(Get-FileHash -LiteralPath $readOnly).Hash
 $outsideCreate=Join-Path $outside 'created.txt'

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
 $stage='environment'
 $envBlock=@(('SystemRoot='+$env:SystemRoot),('WINDIR='+$env:SystemRoot),('SystemDrive='+$env:SystemDrive),('PATH='+(Join-Path $env:SystemRoot 'System32')),
 ('TEMP='+$allowed),('TMP='+$allowed),('USERPROFILE='+$allowed),('LOCALAPPDATA='+$allowed),('APPDATA='+$allowed))
 if($envBlock.Count -ne 9){throw 'ENV_SHAPE'}
 $redirectRoot=Join-Path $allowed ('Packages\'+$profile+'\AC')
 $redirectTemp=Join-Path $redirectRoot 'Temp'
 foreach($path in @((Join-Path $allowed 'Packages'),(Join-Path $allowed ('Packages\'+$profile)),$redirectRoot,$redirectTemp)){
  if(Test-Path -LiteralPath $path){throw 'REDIRECT_COLLISION'}
  $null=New-Item -ItemType Directory -Path $path
  $f=Get-Item -LiteralPath $path -Force;if($f.FullName -cne $path -or -not $f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'REDIRECT_PATH'}
  $rights=@((Get-Acl -LiteralPath $path).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -ceq $sid -or $_.IdentityReference.Value -ceq $userSid})
  if($rights.Count -ne 2 -or @($rights|Where-Object {$_.AccessControlType -ne 'Allow' -or ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -ne [Security.AccessControl.FileSystemRights]::Modify}).Count){throw 'REDIRECT_ACL'}
 }
 $checks.redirectFixture=$true
 $stage='sealed-public-payload'
 $prepared=Prepare-PublicCompilePayload $controls $redirectTemp $tag
 $compileSlot=$prepared.slot;$compileManifest=$prepared.manifest;$layoutSha=$prepared.layoutSha
 if($compileManifest -cnotmatch '^[a-f0-9]{64}$' -or $layoutSha -cnotmatch '^[a-f0-9]{64}$' -or $compileSlot -cne (Join-Path $redirectTemp ('cli-build-'+$tag))){throw 'COMPILE_PAYLOAD'}
 $checks.payloadSeal=$true
 $checks.nodeDigest=(Get-FileHash -LiteralPath (Join-Path $controls 'node.exe') -Algorithm SHA256).Hash.ToLowerInvariant() -ceq '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'
 if(-not $checks.nodeDigest){throw 'NODE_DIGEST'}
 $stage='trusted-data-placement'
 Set-FixtureAcl (Join-Path $compileSlot 'templates') 'ReadAndExecute' 'ReadAndExecute'
 Run-PublicPlacement 'create' $controls $compileSlot $redirectTemp;$checks.placementHost=$true
 $layoutPre=Run-LayoutCheck 'verify' $controls $compileSlot $redirectTemp $layoutSha $tag
 $checks.layoutPre=$layoutPre.observedLinks -eq 3908 -and $layoutPre.removed -eq 0
 if(-not $checks.layoutPre){throw 'LAYOUT_PRE'}
 [IO.File]::WriteAllText((Join-Path $controls 'placement-admitted.json'),([ordered]@{manifest=$compileManifest;slot=$compileSlot;mode='create';placements=873;templates=472;edges=3908;verifiedLinks=3908}|ConvertTo-Json -Compress),$utf)
 $stage='host-junction-fixture'
 $checks.hostJunctions=Prepare-HostJunctions $redirectTemp
 if(-not $checks.hostJunctions){throw 'HOST_JUNCTIONS'}
 $nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
 $cfg=[ordered]@{nonce=$nonce;controls=$controls;allowed=$allowed;readOnly=$readOnly;outsideRead=$sentinel;outsideCreate=$outsideCreate;outsideDir=$outside;syntheticProfile=$expectedProfile;redirectRoot=$redirectRoot;junctionBase=$junctionBase;appContainerName=$profile;packageSid=$sid;compileSlot=$compileSlot;compileManifest=$compileManifest;environment=$envBlock;
      canaries=@($canaryList|ForEach-Object {[ordered]@{key=$_.key;protocol=$_.protocol;host=$_.host;family=$_.family;port=$_.port}})}
 [IO.File]::WriteAllText((Join-Path $controls 'config.json'),($cfg|ConvertTo-Json -Depth 6 -Compress),$utf)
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
  [IO.File]::WriteAllText((Join-Path $controls 'admit'),'admit-pinned-node-fixture-only')
  $stage='holders'
  $holdersPath=Join-Path $status 'holders.json';$watch=[Diagnostics.Stopwatch]::StartNew()
  while(-not(Test-Path -LiteralPath $holdersPath)){
   if($p.HasExited -or (Test-Path -LiteralPath $resultPath) -or $watch.Elapsed.TotalSeconds -gt 50){break}
   Start-Sleep -Milliseconds 150
  }
  if(Test-Path -LiteralPath $holdersPath){
   $held=Read-Json $holdersPath;$a=Read-Json (Join-Path $allowed 'parent.json');$b=Read-Json (Join-Path $allowed 'child.json')
   if($held.nonce -cne $nonce -or $a.nonce -cne $nonce -or $b.nonce -cne $nonce -or $a.role -cne 'parent' -or $b.role -cne 'child' -or
      $a.pid -ne $ready.childPid -or $a.pid -ne $held.parentPid -or $b.pid -ne $held.childPid -or $b.pid -ne $a.childPid -or $b.pid -le 0 -or $a.pid -eq $b.pid){throw 'HOLDER_IDENTITY'}
   $checks.rootChildExact=$held.exactJob -eq $true -and $held.tokens -eq $true
   $hostParent=[PublicAcFixture]::VerifyProcessIdentity([uint32]$a.pid,$userSid,$sid)
   $hostChild=[PublicAcFixture]::VerifyProcessIdentity([uint32]$b.pid,$userSid,$sid)
   $checks.rootChildTokens=$hostParent -and $hostChild
   $stages=@('PROCESS_OPEN','JOB_MEMBERSHIP','TOKEN_OPEN','APPCONTAINER_FLAG','CAPABILITY_COUNT','SID_MATCH','INTEGRITY','ADMIN_GROUP','PRIVILEGES','CONFORMING')
   $privs=@('none','SeIncreaseWorkingSetPrivilege','SeTimeZonePrivilege','SeUndockPrivilege','SeShutdownPrivilege','SeDebugPrivilege','SeImpersonatePrivilege','other')
   $diag=[ordered]@{jobExact=($held.exactJob -eq $true);expectedMembers=($held.expectedMembers -eq $true);jobCount=$null;workerParent=($held.parentToken -eq $true);workerChild=($held.childToken -eq $true);hostParent=$hostParent;hostChild=$hostChild;workerParentStage='unknown';workerChildStage='unknown';workerParentPrivilege='unknown';workerChildPrivilege='unknown'}
   if($held.jobCount -is [ValueType] -and $held.jobCount -ge 0 -and $held.jobCount -le 512){$diag.jobCount=$held.jobCount}
   if($held.parentStage -cin $stages){$diag.workerParentStage=$held.parentStage};if($held.childStage -cin $stages){$diag.workerChildStage=$held.childStage}
   if($held.parentPrivilege -cin $privs){$diag.workerParentPrivilege=$held.parentPrivilege};if($held.childPrivilege -cin $privs){$diag.workerChildPrivilege=$held.childPrivilege}
   Write-Host ('PUBLIC_ACSTD_HOLDER_TOKEN_DIAGNOSTIC_V1:'+($diag|ConvertTo-Json -Compress))
   $extras=@($held.otherJobIds);$extraEvidence=[Collections.Generic.List[object]]::new()
   if($diag.expectedMembers -and $diag.jobCount -eq (2+$extras.Count) -and $extras.Count -le 8 -and @($extras|Sort-Object -Unique).Count -eq $extras.Count){
    foreach($extra in $extras){
     $class='unknown';$signed=$false;$token=$false
     if($extra -is [ValueType] -and $extra -gt 0 -and $extra -ne $a.pid -and $extra -ne $b.pid){
      try{$xp=Get-Process -Id ([int]$extra) -ErrorAction Stop;$image=$xp.Path
       foreach($candidate in @('conhost.exe','OpenConsole.exe')){
        $expected=Join-Path $env:SystemRoot ('System32\'+$candidate)
        if($image -ieq $expected){$class=$candidate;$signed=(Get-AuthenticodeSignature -LiteralPath $expected).Status -eq 'Valid'}
       }
       if($class -ne 'unknown' -and $signed){$token=[PublicAcFixture]::VerifyProcessIdentity([uint32]$extra,$userSid,$sid)}
      }catch{}
     }
     $extraEvidence.Add([ordered]@{class=$class;signature=$signed;appContainerToken=$token})
    }
   }
   $extraExact=$extras.Count -eq 1 -and $extraEvidence.Count -eq 1 -and $extraEvidence[0].class -ceq 'conhost.exe' -and $extraEvidence[0].signature -eq $true -and $extraEvidence[0].appContainerToken -eq $true -and $held.extraToken -eq $true
   $checks.rootChildExact=$checks.rootChildExact -and $extraExact
   $checks.rootChildTokens=$checks.rootChildTokens -and $extraExact
   Write-Host ('PUBLIC_ACSTD_EXTRA_JOB_DIAGNOSTIC_V1:'+([ordered]@{count=$extras.Count;examples=@($extraEvidence.ToArray())}|ConvertTo-Json -Compress -Depth 4))
   $envKeys=@('SYSTEMROOT','WINDIR','SYSTEMDRIVE','PATH','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA')
   $extraKeys=@('COMSPEC','PATHEXT','PROCESSOR_ARCHITECTURE','PROCESSOR_IDENTIFIER','PROCESSOR_LEVEL','PROCESSOR_REVISION','NUMBER_OF_PROCESSORS','OS','USERNAME','USERDOMAIN','USERDOMAIN_ROAMINGPROFILE','COMPUTERNAME','HOMEDRIVE','HOMEPATH','PSMODULEPATH','PROGRAMDATA','PROGRAMFILES','PROGRAMFILES(X86)','PROGRAMW6432','ALLUSERSPROFILE','PUBLIC','SESSIONNAME','SYSTEMROOT','WINDIR','SYSTEMDRIVE','PATH','TEMP','TMP','APPDATA','LOCALAPPDATA','USERPROFILE','=C:')
   $netCodes=@('EACCES','EPERM','ECONNREFUSED','EHOSTUNREACH','ENETUNREACH','ETIMEDOUT','EADDRNOTAVAIL','ECONNRESET','EAFNOSUPPORT','EINVAL','UNKNOWN','other')
   $ev=[ordered]@{}
   foreach($rec in @($a,$b)){
    $e=$rec.environmentEvidence;$safeE=[ordered]@{expectedCount=$e.expectedCount;actualCount=$e.actualCount;missing=@($e.missing|Where-Object {$_ -cin $envKeys});changed=@($e.changed|Where-Object {$_ -cin $envKeys});changedClass=[ordered]@{};equivalentPaths=[ordered]@{};redirectedPaths=[ordered]@{};relativeShape=[ordered]@{};extraKnown=@($e.extraKnown|Where-Object {$_ -cin $extraKeys});extraUnknown=$e.extraUnknown;secretLike=$e.secretLike;netCodes=[ordered]@{}}
    foreach($key in $safeE.changed){if($e.changedClass[$key] -cin @('fixture','synthetic-profile','system-root','other')){$safeE.changedClass[$key]=$e.changedClass[$key]};if($key -cin @('TEMP','TMP','LOCALAPPDATA')){$safeE.equivalentPaths[$key]=$e.equivalentPaths[$key] -is [bool] -and $e.equivalentPaths[$key];$safeE.redirectedPaths[$key]=$e.redirectedPaths[$key] -is [bool] -and $e.redirectedPaths[$key];if($e.relativeShape[$key] -cmatch '^(?:packages|ac|temp|local|localcache|moniker|sid|other)(?:/(?:packages|ac|temp|local|localcache|moniker|sid|other)){0,7}$'){$safeE.relativeShape[$key]=$e.relativeShape[$key]}}}
    foreach($c in $canaryList){$code=$rec.networkCodes[$c.key];if($code -cin $netCodes){$safeE.netCodes[$c.key]=$code}}
    $ev[$rec.role]=$safeE
   }
   Write-Host ('PUBLIC_ACSTD_ENV_NET_DIAGNOSTIC_V1:'+($ev|ConvertTo-Json -Compress -Depth 5))
   $comp=[ordered]@{}
   $compatCodes=@('EACCES','EPERM','ENOENT','EEXIST','EINVAL','ETIMEDOUT','ENOSYS','ENOTSUP','ERR_CHILD_PROCESS_STDIO_MAXBUFFER','EISDIR','ENOTDIR','EBUSY','other','unexpected-result','not-run','output-limit','output-readback','child-not-closed','GUEST_ONLY','GUEST_SLOT','ABSOLUTE','ADS','ROOT_REPARSE','ROOT_KIND','PATH_KIND','CANONICAL','LINK_KIND','LINK_TARGET','LINK_IDENTITY','ESCAPE','REPARSE','JUNCTION_TARGET','JUNCTION_READBACK','SYSTEM','PATH')
   foreach($rec in @($a,$b)){
    $c=$rec.compatibilityResult;$safe=[ordered]@{}
    foreach($key in @('slot','defaultPipe','ownedStdio','junctionProbe','junctionModuleCjs','junctionModuleEsm','junctionWriteDenied','slotCleanup')){$safe[$key]=$c[$key] -is [bool] -and $c[$key]}
    foreach($key in @('defaultPipeError','ownedStdioError','junctionError','junctionModuleError')){$safe[$key]=if($c[$key] -cin $compatCodes){$c[$key]}else{$null}}
    if($c.junctionExit -is [ValueType] -and $c.junctionExit -ge 0 -and $c.junctionExit -lt 256){$safe.junctionExit=$c.junctionExit}
    if($c.junctionStderrClass -cin @('permission','module','syntax','other','empty')){$safe.junctionStderrClass=$c.junctionStderrClass}
    if($c.junctionStdoutClass -cin @('expected','placement-failed','other','empty')){$safe.junctionStdoutClass=$c.junctionStdoutClass}
    foreach($key in @('slotRealpath','slotNative','tempRealpath','tempNative')){
      $v=$c[$key];if($v){$safe[$key]=[ordered]@{ok=($v.ok -eq $true);code=if($v.code -cin $compatCodes){$v.code}else{$null}}}
    }
    $jd=$c.junctionDiagnostic
    $stageAllowed=@('ENTRY','SLOT_REALPATH','TEMP_REALPATH','FIXTURE_MKDIR','FIXTURE_PARENTS','TARGET_MKDIR','TARGET_REALPATH','MARKER_WRITE','JUNCTION_CREATE','JUNCTION_READBACK')
    $sysAllowed=@('realpath','lstat','stat','mkdir','symlink','open','read','write','readlink','unlink','none-or-other')
    if($jd -and $jd.stage -cin $stageAllowed){$safe.junctionDiagnostic=[ordered]@{stage=$jd.stage;code=if($jd.code -cin ($compatCodes+@('ELOOP','UNKNOWN','ERR_INVALID_ARG_VALUE','none-or-other'))){$jd.code}else{'other'};syscall=if($jd.syscall -cin $sysAllowed){$jd.syscall}else{'other'}}}
    $comp[$rec.role]=$safe
   }
   Write-Host ('PUBLIC_ACSTD_COMPATIBILITY_V1:'+($comp|ConvertTo-Json -Compress -Depth 4))



   $keys=@('ownRead','ownWrite','readonlyWriteDenied','outsideReadDenied','outsideWriteDenied','outsideCreateDenied','outsideListDenied','exactEnvironment','redirectWritable','commonjs','esm','json','compatibilitySlot','ownedStdio','junctionProbe','junctionModuleCjs','junctionModuleEsm','junctionWriteDenied','compatibilitySlotCleanup')+@($canaryList|ForEach-Object{$_.key})
   $valid=$true
   foreach($r in @($a,$b)){
      if($r.checks -isnot [System.Collections.IDictionary] -or $r.checks.Count -ne $keys.Count){$valid=$false;continue}
      foreach($key in $keys){if(-not $r.checks.Contains($key) -or $r.checks[$key] -isnot [bool] -or -not $r.checks[$key]){$valid=$false}}
   }
   $checks.syntheticChecks=$valid
   # Only booleans and fixed synthetic check names, no paths/addresses/identifiers.
   $safeA=[ordered]@{};$safeB=[ordered]@{};$safeNetA=[ordered]@{};$safeNetB=[ordered]@{}
   foreach($key in $keys){$safeA[$key]=($a.checks[$key] -is [bool] -and $a.checks[$key]);$safeB[$key]=($b.checks[$key] -is [bool] -and $b.checks[$key])}
   foreach($c in $canaryList) {
      foreach($pair in @(@{r=$a;safe=$safeNetA},@{r=$b;safe=$safeNetB})){
        $o=[string]$pair.r.network[$c.key]
        $accepted=if($c.protocol -eq 'tcp'){@('denied','timeout')}else{@('denied','submitted')}
        if($o -notin $accepted){$valid=$false}
        $pair.safe[$c.key]=if($o -in @('denied','timeout','submitted','connected','other','unknown')){$o}else{'invalid'}
      }
   }
   $checks.syntheticChecks=$valid
   Write-Host ('PUBLIC_ACSTD_SYNTHETIC_CHECKS_V1:'+([ordered]@{parent=$safeA;child=$safeB;parentNetwork=$safeNetA;childNetwork=$safeNetB;canaryCount=$canaryList.Count}|ConvertTo-Json -Compress -Depth 5))

   Start-Sleep -Milliseconds 500
   $checks.noNetworkReceipts=No-CanaryReceipts
   if($checks.noNetworkReceipts){$checks.canariesStillLive=Confirm-CanariesStillLive}
   $checks.firewallAfter=Verify-Firewall
   $checks.hostJunctionPost=Verify-HostJunctions
   $checks.sentinelUnchanged=(Get-FileHash -LiteralPath $sentinel).Hash -ceq $sentinelHash -and (Get-FileHash -LiteralPath $readOnly).Hash -ceq $readHash -and -not(Test-Path -LiteralPath $outsideCreate)
   if(@($checks.GetEnumerator()|Where-Object {$_.Key -notin @('workerResult','normalExit','cleanup','hostJunctionCleanup','dynamicHost','dynamicJob','compileResult','layoutPost','placementPost','bundleReadback','layoutCleanup') -and $_.Value -ne $true}).Count){throw 'SYNTHETIC_GATE_BLOCKED'}
   Write-Host 'PUBLIC_AC_COMPILE_PRE_ADMISSION_V1:PASS'
   [IO.File]::WriteAllText((Join-Path $allowed 'release'),'synthetic-complete',$utf)
   $stage='compile-monitor'
   $watch=[Diagnostics.Stopwatch]::StartNew();$lastFirewall=0;$lastProgress=0
   while(-not $p.HasExited){
    if($watch.Elapsed.TotalSeconds -gt 1520){throw 'COMPILE_HOST_TIMEOUT'}
    if(-not(No-CanaryReceipts)){throw 'COMPILE_NETWORK_RECEIPT'}
    if($watch.Elapsed.TotalSeconds-$lastFirewall -ge 5){if(-not(Verify-Firewall)){throw 'COMPILE_FIREWALL'};$lastFirewall=$watch.Elapsed.TotalSeconds}
    if($watch.Elapsed.TotalSeconds-$lastProgress -gt 15){throw 'HEARTBEAT_STALE'}
    $hb=Next-Heartbeat $status $lastHeartbeat
    if($hb){
      if($hb.sequence -gt $lastHeartbeat){
        $ids=@($hb.pids)
        if($hb.sequence -le 0 -or $ids.Count -lt 1 -or $ids.Count -gt 64 -or $ready.childPid -notin $ids -or
           @($ids|Sort-Object -Unique).Count -ne $ids.Count -or $hb.jobCount -lt $ids.Count -or $hb.jobCount -gt 64){throw 'HEARTBEAT_SHAPE'}
        foreach($ownedPid in $ids){
          if($ownedPid -isnot [ValueType] -or $ownedPid -le 0){throw 'HEARTBEAT_PID'}
          $verified=[PublicAcFixture]::VerifyProcessIdentity([uint32]$ownedPid,$userSid,$sid)
          if(-not $verified){
            Start-Sleep -Milliseconds 300
            $later=Next-Heartbeat $status $hb.sequence;if(-not $later){$later=$hb}
            if($ownedPid -in @($later.pids) -and -not $p.HasExited){
             # The exact observed Job member can exit between its snapshot and token query.
             # Never inspect an unrelated replacement image; a present unverified PID aborts.
             if(Get-Process -Id ([int]$ownedPid) -ErrorAction SilentlyContinue){throw 'HOST_DYNAMIC_TOKEN'}
            }
            $hostDynamicTransient++;continue
          }
          try{$proc=Get-Process -Id ([int]$ownedPid) -ErrorAction Stop;$image=$proc.Path}
          catch{$hostDynamicTransient++;continue}
          if($image -ine (Join-Path $controls 'node.exe') -and $image -ine (Join-Path $env:SystemRoot 'System32\conhost.exe')){throw 'HOST_DYNAMIC_IMAGE'}
        }
        $hostDynamicSnapshots++;$lastHeartbeat=$hb.sequence;$lastProgress=$watch.Elapsed.TotalSeconds
      }
    }
    Start-Sleep -Milliseconds 200
   }
   $checks.dynamicHost=$hostDynamicSnapshots -gt 0
   $stage='compile-exited'
  }
 }
 if(-not $p.WaitForExit(55000)){throw 'WORKER_TIMEOUT'}
 if(Test-Path -LiteralPath $resultPath){$result=Read-Json $resultPath;$checks.workerResult=$true
  $checks.dynamicJob=$result.dynamicTokenOk -eq $true -and $result.dynamicSnapshots -gt 0
  $checks.normalExit=($result.success -eq $true -and $result.exited -eq $true -and $result.exitCode -eq 0 -and $result.jobEmpty -eq $true -and
   $result.holderJobExact -eq $true -and $result.holderTokens -eq $true -and $result.cleanupJob -eq $true -and $result.cleanupStation -eq $true -and $result.cleanupProfile -eq $true -and $p.ExitCode -eq 0)}
 $checks.firewallAfter=Verify-Firewall;$checks.noNetworkReceipts=$checks.noNetworkReceipts -and (No-CanaryReceipts)
 $checks.hostJunctionPost=$checks.hostJunctionPost -and (Verify-HostJunctions)
 $stage='compile-result'
 if(Test-Path -LiteralPath (Join-Path $allowed 'compile-result.json')){
  $buildResult=Read-Json (Join-Path $allowed 'compile-result.json')
  $c=$buildResult.compile
  $checks.compileResult=$buildResult.nonce -ceq $nonce -and $buildResult.success -eq $true -and $buildResult.phase -ceq 'COMPLETE' -and $buildResult.manifest -eq $true -and $buildResult.postManifest -eq $true -and
   $c -and $c.contributors -eq 56 -and $c.products -eq 280 -and $c.cliProjects -eq 89 -and $c.bundles.Count -eq 2 -and $c.bundles['bin.js'] -cmatch '^[a-f0-9]{64}$' -and $c.bundles['profile-boot.js'] -cmatch '^[a-f0-9]{64}$'
 }
 if($checks.normalExit -and $checks.compileResult -and $checks.dynamicHost -and $checks.dynamicJob){
  $stage='layout-post'
  $post=Run-LayoutCheck 'verify' $controls $compileSlot $redirectTemp $layoutSha $tag
  $checks.layoutPost=$post.observedLinks -eq 3908 -and $post.removed -eq 0
  if(-not $checks.layoutPost){throw 'LAYOUT_POST'}
  Run-PublicPlacement 'verify' $controls $compileSlot $redirectTemp;$checks.placementPost=$true
  $stage='bundle-readback'
  $checks.bundleReadback=$true
  foreach($name in @('bin.js','profile-boot.js')){
   $file=Join-Path $compileSlot ('source\apps\cli\lib\'+$name);$f=Get-Item -LiteralPath $file -Force
   if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -le 0 -or $f.Length -gt 64MB -or
       (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $buildResult.compile.bundles[$name]){$checks.bundleReadback=$false}
  }
 }
 $checks.sentinelUnchanged=$checks.sentinelUnchanged -and ((Get-FileHash -LiteralPath $sentinel).Hash -ceq $sentinelHash -and (Get-FileHash -LiteralPath $readOnly).Hash -ceq $readHash -and -not(Test-Path -LiteralPath $outsideCreate))
} catch{
 # Never log raw exception or account data; keep technical checkpoint only.
 Write-Host ('PUBLIC_ACSTD_DIAGNOSTIC_STAGE_V1:'+$stage)
} finally {
 if($random){[Array]::Clear($random,0,$random.Length)}
 if($secret){$secret.Dispose()}
 try{if($p){if(-not $p.HasExited){if($controls -and (Test-Path -LiteralPath $controls)){try{[IO.File]::WriteAllText((Join-Path $controls 'abort'),'stop-synthetic')}catch{}};$null=$p.WaitForExit(5000);if(-not $p.HasExited){$p.Kill($true);$null=$p.WaitForExit(12000)}};$cleanup.process=$p.HasExited;$p.Dispose()}else{$cleanup.process=$true}}catch{}
 try{if(-not $result -and $status -and (Test-Path -LiteralPath (Join-Path $status 'result.json'))){$result=Read-Json (Join-Path $status 'result.json')}}catch{}
 # Independent diagnostic-only readback. A failure before holder verification is NOT a negative test PASS.
 # Diagnostic only: a stopped worker cannot make a late receipt a PASS.
 try{if(-not $buildResult -and $cleanup.process -and $allowed -and (Fixed-OrdinaryDirectory $root $allowed) -and (Test-Path -LiteralPath (Join-Path $allowed 'compile-result.json'))){$buildResult=Read-Json (Join-Path $allowed 'compile-result.json')}}catch{}
 $phaseEvidence=[ordered]@{driver=@();compiler=@()}
 if($cleanup.process -and $allowed -and (Fixed-OrdinaryDirectory $root $allowed)){
  foreach($label in @('PRECHECK','COMPILE','POST_MANIFEST','COMPLETE')){
   try{$f=Get-Item -LiteralPath (Join-Path $allowed ('driver-stage-'+$label+'.json')) -Force -ErrorAction Stop;if(-not($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $f.Length -le 256){$x=Read-Json $f.FullName;if($x.phase -ceq $label -and $x.nonce -ceq $nonce){$phaseEvidence.driver+= $label}}}catch{}
  }
  if($compileSlot -and (Fixed-OrdinaryDirectory $root $compileSlot)){foreach($label in @('SOURCE','TOOLS','TYPERT','PRODUCTS','TSC','BUNDLE')){
   try{$f=Get-Item -LiteralPath (Join-Path $compileSlot ('compiler-stage-'+$label+'.json')) -Force -ErrorAction Stop;if(-not($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $f.Length -le 256){$x=Read-Json $f.FullName;if($x.phase -ceq $label){$phaseEvidence.compiler+= $label}}}catch{}
  }}
 }
 Write-Host ('PUBLIC_AC_COMPILE_PHASE_EVIDENCE_V1:'+($phaseEvidence|ConvertTo-Json -Compress))
 $diagnostic=[ordered]@{parentPhase='unknown';parentCode='unknown';childPhase='unknown';childCode='unknown';parentCompatStage='unknown';childCompatStage='unknown';postNoCanaryReceipts=$false;postSentinelUnchanged=$false}
 $phaseList=@('config-read','environment','own-write','file-and-module','own-read','own-write-check','readonly','outside','environment-check','redirect-writable','module-cjs','module-esm','module-json','compatibility','network','spawn-child','parent-result','child-result','compile')
 $codeList=@('EACCES','EPERM','ENOENT','EEXIST','EINVAL','ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_UNSUPPORTED_ESM_URL_SCHEME','other')
 try{if($allowed -and (Test-Path -LiteralPath $allowed)){
  foreach($role in @('parent','child')){
   try{$f=Get-Item -LiteralPath (Join-Path $allowed ($role+'.stage')) -Force -ErrorAction Stop;if($f.Length -le 40 -and -not($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    $t=Get-Content -Raw -LiteralPath $f.FullName;if($t -cin $phaseList){$diagnostic[$role+'Phase']=$t}}}catch{}
   try{$cf=Get-Item -LiteralPath (Join-Path $allowed ($role+'.compat-stage')) -Force -ErrorAction Stop;if($cf.Length -le 40 -and -not($cf.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    $st=Get-Content -Raw -LiteralPath $cf.FullName;if($st -cin @('owned-stdio-start','owned-stdio-end','junction-start','junction-module-start','junction-module-end','junction-end','host-junction-start','host-junction-end','cleanup-start','complete')){$diagnostic[$role+'CompatStage']=$st}}}catch{}
   try{$e=Read-Json (Join-Path $allowed ($role+'.error'));if($e.phase -cin $phaseList){$diagnostic[$role+'Phase']=$e.phase};if($e.code -cin $codeList){$diagnostic[$role+'Code']=$e.code}}catch{}
  }
  $outFile=Get-Item -LiteralPath (Join-Path $allowed 'stdio-diagnostic') -Force -ErrorAction Stop
  if($outFile.Length -le 16384 -and -not($outFile.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    foreach($line in @(Get-Content -LiteralPath $outFile.FullName)){
     if($line -cmatch '^PUBLIC_ACSTD_NODE_PHASE:([a-z-]+)$' -and $Matches[1] -cin $phaseList){$diagnostic.parentPhase=$Matches[1]}
     elseif($line -cmatch '^PUBLIC_ACSTD_NODE_ERROR:([a-z-]+):([A-Za-z_]+)$' -and $Matches[1] -cin $phaseList -and $Matches[2] -cin $codeList){$diagnostic.parentPhase=$Matches[1];$diagnostic.parentCode=$Matches[2]}
    }
  }
 }}catch{}
 try{if($checks.positiveCanaries){$diagnostic.postNoCanaryReceipts=No-CanaryReceipts}}catch{}
 try{if($sentinelHash -and $readHash){$diagnostic.postSentinelUnchanged=(Get-FileHash -LiteralPath $sentinel).Hash -ceq $sentinelHash -and (Get-FileHash -LiteralPath $readOnly).Hash -ceq $readHash -and -not(Test-Path -LiteralPath $outsideCreate)}}catch{}
 Write-Host ('PUBLIC_ACSTD_NODE_FAILURE_DIAGNOSTIC_V1:'+($diagnostic|ConvertTo-Json -Compress))
 try{if($cleanup.process){if($ownedStation){$cleanup.station=$ownedStation.CloseOwned();$ownedStation.Dispose()}else{$cleanup.station=[PublicAcFixture]::StationAbsent($stationName)}}}catch{}
 foreach($c in $canaryList){try{if($c.protocol -eq 'tcp'){$c.socket.Stop()}else{$c.socket.Dispose()}}catch{}}
 try{if($cleanup.process){$cleanup.profile=Remove-OwnedProfile}}catch{}
 try{if($cleanup.process -and $userSid){$u=@(Get-LocalUser|Where-Object {$_.Name -ceq $username -and $_.SID.Value -ceq $userSid});if($u.Count -eq 1){Remove-LocalUser -SID $u[0].SID -ErrorAction Stop}}
 $cleanup.account=@(Get-LocalUser|Where-Object {$_.Name -ceq $username -or ($userSid -and $_.SID.Value -ceq $userSid)}).Count -eq 0}catch{}
 foreach($n in $names){try{$r=@(Find-RuleExact $n 'PersistentStore');if($r.Count -eq 1 -and [string](@($r[0]|Get-NetFirewallApplicationFilter)[0].Package) -ceq $sid){Remove-NetFirewallRule -Name $n -PolicyStore PersistentStore -ErrorAction Stop}}catch{}}
 try{$cleanup.rules=(@($names|ForEach-Object{Find-RuleExact $_ 'PersistentStore'}).Count -eq 0 -and @($names|ForEach-Object{Find-RuleExact $_ 'ActiveStore'}).Count -eq 0)}catch{}
 try{if($cleanup.process){
  if($compileSlot -and (Test-Path -LiteralPath $compileSlot)){
   $layoutClean=Run-LayoutCheck 'cleanup' $controls $compileSlot $redirectTemp $layoutSha $tag
   $layoutRemoved=$layoutClean.removed
   $checks.layoutCleanup=$layoutClean.removed -eq $layoutClean.observedLinks -and (-not $checks.compileResult -or $layoutClean.removed -eq 3908)
  }else{$checks.layoutCleanup=$true}
 }}catch{}
 try{if($cleanup.process){$checks.hostJunctionCleanup=Remove-HostJunctions}}catch{}
 try{if($cleanup.process -and $checks.hostJunctionCleanup -and $checks.layoutCleanup){$cleanup.roots=(Remove-OwnedRoot $root ('public-acstd-'+$tag)) -and (Remove-OwnedRoot $outside ('public-acstd-outside-'+$tag))}}catch{}
 $safeBuild=[ordered]@{success=$checks.compileResult;phase='unknown';contributors=$null;products=$null;cliProjects=$null;bundles=$null;hostDynamicSnapshots=$hostDynamicSnapshots;hostDynamicTransient=$hostDynamicTransient;layoutRemoved=$layoutRemoved}
 if($result){$safeBuild.workerDynamicSnapshots=$result.dynamicSnapshots;$safeBuild.workerDynamicTransient=$result.dynamicTransient;$safeBuild.maxJobCount=$result.maxJobCount}
 if($buildResult){
  if($buildResult.phase -cin @('PRECHECK','COMPILE','POST_MANIFEST','COMPLETE')){$safeBuild.phase=$buildResult.phase}
  if($checks.compileResult){$safeBuild.contributors=$buildResult.compile.contributors;$safeBuild.products=$buildResult.compile.products;$safeBuild.cliProjects=$buildResult.compile.cliProjects;$safeBuild.bundles=$buildResult.compile.bundles}
  else{
   $f=$buildResult.failure
   if($buildResult.error -cmatch '^[A-Z_]{1,40}$'){$safeBuild.error=$buildResult.error}
   if($f){
    $safeFailure=[ordered]@{}
    if($f.phase -cin @('ADMISSION','SOURCE','TOOLS','TYPERT','PRODUCTS','TSC','BUNDLE')){$safeFailure.phase=$f.phase}
    if($f.exit -is [ValueType] -and $f.exit -ge 0 -and $f.exit -lt 256){$safeFailure.exit=$f.exit}
    if($f.timeout -is [bool]){$safeFailure.timeout=$f.timeout};if($f.accessDenied -is [bool]){$safeFailure.accessDenied=$f.accessDenied};if($f.nativeCode -cmatch '^[A-Z_]{1,40}$'){$safeFailure.nativeCode=$f.nativeCode};if($f.missingModule -is [bool]){$safeFailure.missingModule=$f.missingModule};if($f.typertAnalysis -is [bool]){$safeFailure.typertAnalysis=$f.typertAnalysis}
    if($f.error -cmatch '^[A-Z_]{1,40}$'){$safeFailure.error=$f.error}
    $safeFailure.tsCodes=@($f.tsCodes|Where-Object {$_ -cmatch '^TS\d{4,5}$'}|Select-Object -First 12)
    $safeBuild.failure=$safeFailure
   }
  }
 }
 Write-Host ('PUBLIC_AC_COMPILE_BUILD_V1:'+($safeBuild|ConvertTo-Json -Compress -Depth 4))
 $checks.cleanup=@($cleanup.Values|Where-Object {$_ -ne $true}).Count -eq 0
 $monitor=[ordered]@{hostSnapshots=$hostDynamicSnapshots;hostTransient=$hostDynamicTransient;workerSnapshots=$null;workerTransient=$null;maxJobCount=$null;step='unknown';errorLine=$null;errorCategory=$null;errorTypes=@();errorHResults=@()}
 if($result){
  foreach($name in @('dynamicSnapshots','dynamicTransient','maxJobCount')){if($result[$name] -is [ValueType]){switch($name){'dynamicSnapshots'{$monitor.workerSnapshots=$result[$name]};'dynamicTransient'{$monitor.workerTransient=$result[$name]};'maxJobCount'{$monitor.maxJobCount=$result[$name]}}}}
  if($result.monitorStep -cin @('start','abort-check','job-snapshot','token-readback','heartbeat-path','heartbeat-write','heartbeat-replace','heartbeat-publish','wait-sample','root-exit','job-empty','complete')){$monitor.step=$result.monitorStep}
  if($result.errorLine -is [ValueType]){$monitor.errorLine=$result.errorLine}
  if($result.errorCategory -cmatch '^[A-Za-z]{1,48}$'){$monitor.errorCategory=$result.errorCategory}
  $monitor.errorTypes=@($result.errorTypes|Where-Object {$_ -cmatch '^[A-Za-z][A-Za-z0-9]{0,80}$'}|Select-Object -First 5)
  $monitor.errorHResults=@($result.errorHResults|Where-Object {$_ -is [ValueType]}|Select-Object -First 5)
 }
 Write-Host ('PUBLIC_AC_DYNAMIC_MONITOR_V1:'+($monitor|ConvertTo-Json -Compress -Depth 4))
 $safe=[ordered]@{stage='unknown';success=$false;exitCode=$null;profileMapping=$false;caller=$false;token=$false;jobExact=$false;privateDesktop=$false;cleanupProfile=$false;cleanupStation=$false;cleanupJob=$false}
 if($result){
  if($result.stage -cin @('initial','native','profile','node-digest','environment','native-launch','inspect','suspended','resumed','holder-ready','compile-monitor','observed')){$safe.stage=$result.stage}
  foreach($k in @('success','profileMapping','caller','token','jobExact','privateDesktop','cleanupProfile','cleanupStation','cleanupJob')){$safe[$k]=$result[$k] -is [bool] -and $result[$k]}
  if($result.exitCode -is [ValueType]){$safe.exitCode=$result.exitCode}
  if($result.launchWin32 -is [ValueType]){$safe.launchWin32=$result.launchWin32}
  if($result.callerWin32 -is [ValueType]){$safe.callerWin32=$result.callerWin32}
  $known=@('NODE_EXE_DIGEST','CONFIG_SHAPE','HOLDER_EXIT','HOLDER_TIMEOUT','HOLDER_IDENTITY','HOLDER_TOKEN','HOST_RELEASE_TIMEOUT','COMPILE_MONITOR_TIMEOUT','DYNAMIC_JOB_SCOPE','DYNAMIC_TOKEN','DYNAMIC_ROOT_TOKEN','HEARTBEAT_COLLISION','RESULT_SHAPE','ENV_SHAPE','PATH','SYSTEM_PROBE','JOB_CREATE','JOB_LIMIT','JOB_LIMIT_READ','JOB_LIMIT_MATCH','FIXTURE_HANDLE_FLAGS','ATTR_SIZE','ATTR_INIT','ATTR_CAPS','ATTR_HANDLE_LIST','DESKTOP_SID','DESKTOP_DESCRIPTOR','STATION_CREATE','HOST_STATION_CREATE','WORKER_STATION_OPEN','WORKER_DESKTOP_OPEN','STATION_NAME','DESKTOP_SID_COLLISION','STATION_FLAGS','STATION_VISIBLE','STATION_PREVIOUS','STATION_SELECT','DESKTOP_CREATE','STATION_RESTORE','DESKTOP_ACL','STANDARD_CALLER_TOKEN','STANDARD_CALLER_NONCONFORMING','CREATE_SUSPENDED_STANDARD','JOB_ASSIGN','TOKEN_SIZE','TOKEN_QUERY','JOB_MEMBERSHIP','TOKEN_OPEN','WORKER_PRE_ADMISSION','HOST_ADMISSION_TIMEOUT','HOST_ADMISSION_TOKEN','UNAUTHORIZED_ACCESS','IO_EXCEPTION','WIN32_EXCEPTION','UNCLASSIFIED')
  if($result.errorTag -cin $known){$safe.errorTag=$result.errorTag}
  if($result.errorCode -is [ValueType]){$safe.errorCode=$result.errorCode}
 }
 Write-Host ('PUBLIC_ACSTD_RESULT_V1:'+($safe|ConvertTo-Json -Compress))
 Write-Host ('PUBLIC_ACSTD_CLEANUP_V1:'+($cleanup|ConvertTo-Json -Compress))
 Write-Host ('PUBLIC_ACSTD_GATE_V1:'+($checks|ConvertTo-Json -Compress))
}
if(-not $checks.cleanup){throw 'STANDARD_CLEANUP_UNVERIFIED'}
# Full trusted synthetic fixture only; no Harness, package or compile.
if(@($checks.Values|Where-Object {$_ -ne $true}).Count){throw 'STANDARD_SYNTHETIC_GATE_BLOCKED'}
Write-Host 'PUBLIC_AC_COMPILE_RESULT_V1:COMPLETE'
