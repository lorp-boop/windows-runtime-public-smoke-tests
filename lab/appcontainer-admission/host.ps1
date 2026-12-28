param([ValidateSet('normal','system','node-version')][string]$Mode='normal')
$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
   $env:GITHUB_REPOSITORY -cne 'lorp-boop/windows-runtime-public-smoke-tests' -or $env:GITHUB_REF -cne 'refs/heads/main' -or
   $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or $env:GITHUB_RUN_ID -cnotmatch '^\d+$'){throw 'Not authorized hosted synthetic environment'}
if(-not [Environment]::Is64BitProcess){throw 'x64 required'}
function New-RuleNames([string]$tag) {
  if($tag -cnotmatch '^[a-f0-9]{32}$'){throw 'RULE_TAG'}
  return @(('public-ac-in-'+$tag),('public-ac-out-'+$tag))
}
function New-FixtureEnvironment([string]$systemRoot,[string]$systemDrive,[string]$allowed) {
  $values=@(('SystemRoot='+$systemRoot),('WINDIR='+$systemRoot),('SystemDrive='+$systemDrive),('PATH='+(Join-Path $systemRoot 'System32')),
            ('TEMP='+$allowed),('TMP='+$allowed),('USERPROFILE='+$allowed),('LOCALAPPDATA='+$allowed),('APPDATA='+$allowed))
  if($values.Count -ne 9 -or @($values|ForEach-Object {$_.Split('=')[0]}|Sort-Object -Unique).Count -ne 9){throw 'ENV_SHAPE'}
  return $values
}
function Test-Construction {
 $t='a'*32;$n=@(New-RuleNames $t)
 if($n.Count -ne 2 -or $n[0] -cne ('public-ac-in-'+$t) -or $n[1] -cne ('public-ac-out-'+$t)){throw 'RULE_FIXTURE'}
 $e=@(New-FixtureEnvironment 'C:\Windows' 'C:' 'C:\SyntheticFixture')
 $expected=@('SystemRoot=C:\Windows','WINDIR=C:\Windows','SystemDrive=C:','PATH=C:\Windows\System32','TEMP=C:\SyntheticFixture','TMP=C:\SyntheticFixture','USERPROFILE=C:\SyntheticFixture','LOCALAPPDATA=C:\SyntheticFixture','APPDATA=C:\SyntheticFixture')
 if($e.Count -ne 9 -or ($e -join '|') -cne ($expected -join '|')){throw 'ENV_FIXTURE'}
 Write-Host 'PUBLIC_AC_CONSTRUCTION_FIXTURES_V1:PASS'
}

Test-Construction
Add-Type -Path (Join-Path $PSScriptRoot 'native.cs')
$tag=[Guid]::NewGuid().ToString('N');$profile='public.acfixture.'+$tag
$base=(Get-Item -LiteralPath $env:RUNNER_TEMP).FullName
if((Get-Item -LiteralPath $base).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Runner TEMP reparse'}
$root=Join-Path $base ('public-ac-'+$tag)
$outside=Join-Path $base ('public-ac-outside-'+$tag)
$receipt=Join-Path $base ('public-ac-receipt-'+$env:GITHUB_RUN_ID+'-1.json')
if((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $outside) -or (Test-Path -LiteralPath $receipt)){throw 'Identity collision'}
$names=@(New-RuleNames $tag)
$sid=[PublicAcFixture]::Derive($profile)
$registry='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\'+$sid
if(Test-Path -LiteralPath $registry){throw 'Profile mapping collision'}
function Write-Receipt($folder,[bool]$profileAttempted=$false,[string]$station='',[bool]$desktopVerified=$false){
    [IO.File]::WriteAllText($receipt,([ordered]@{tag=$tag;profile=$profile;sid=$sid;registry=$registry;folder=$folder;profileAttempted=$profileAttempted;station=$station;desktopVerified=$desktopVerified;rules=$names;root=$root;outside=$outside}|ConvertTo-Json -Compress))
}
Write-Receipt ''
$native=$null;$folder='';$canaryList=[Collections.Generic.List[object]]::new()
$checks=[ordered]@{hosted=$true;profile=$false;acl=$false;lowWritable=$false;firewallBefore=$false;
  positiveCanaries=$false;nodeDigest=$false;privateDesktop=$false;restrictedCaller=$false;parentBeforeResume=$false;rootChildExact=$false;
  rootChildTokens=$false;syntheticChecks=$false;noNetworkReceipts=$false;firewallAfter=$false;
  sentinelUnchanged=$false;normalExit=$false;jobEmpty=$false;cleanup=$false}
$cleanup=[ordered]@{job=$false;privateDesktop=$false;profile=$false;rules=$false;roots=$false}
function Find-RuleExact([string]$name,[string]$store) {
   # Read only exact rule matches; a successful store query and zero matches means absent.
   try { return @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop|Where-Object {$_.Name -ceq $name}) }
   catch {throw 'FIREWALL_LOOKUP_UNKNOWN'}
}
foreach($n in $names){if(@(Find-RuleExact $n 'PersistentStore').Count -or @(Find-RuleExact $n 'ActiveStore').Count){throw 'Rule collision'}}
function Set-FixtureAcl([string]$path,[string]$access){
   $ds=[Security.AccessControl.DirectorySecurity]::new()
   $ds.SetAccessRuleProtection($true,$false)
   $ids=@(@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')|Sort-Object -Unique)
   foreach($s in $ids){
       $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($s),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
       $ds.AddAccessRule($rule)
   }
   if($access -ne 'None'){
       $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$access,'ContainerInherit,ObjectInherit','None','Allow')
       $ds.AddAccessRule($rule)
   }
   Set-Acl -LiteralPath $path -AclObject $ds
   $actual=Get-Acl -LiteralPath $path
   if(-not $actual.AreAccessRulesProtected){throw 'ACL_UNPROTECTED'}
   $rules=@($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
   $expected=@($ids);if($access -ne 'None'){$expected+=@($sid)}
   if($rules.Count -ne $expected.Count -or @($rules|Where-Object {$_.IdentityReference.Value -notin $expected -or $_.AccessControlType -ne 'Allow'}).Count){throw 'ACL_UNEXPECTED'}
   $ac=@($rules|Where-Object {$_.IdentityReference.Value -ceq $sid})
   if($access -eq 'None'){if($ac.Count){throw 'ACL_UNEXPECTED_SID'}}
   else{if($ac.Count -ne 1 -or ($ac[0].FileSystemRights -band ([Security.AccessControl.FileSystemRights]$access)) -ne ([Security.AccessControl.FileSystemRights]$access)){throw 'ACL_RIGHTS'}}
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
function Read-FixtureJson([string]$path){
 $f=Get-Item -LiteralPath $path -Force
 if($f.Attributes -band [IO.FileAttributes]::ReparsePoint -or $f.Length -gt 16384){throw 'RESULT_SHAPE'}
 return Get-Content -Raw -LiteralPath $path|ConvertFrom-Json -AsHashtable
}
function Remove-OwnedRoot([string]$path,[string]$leaf){
 if(-not(Test-Path -LiteralPath $path)){return $true}
 $resolved=(Get-Item -LiteralPath $path -Force).FullName
 if($resolved -cne (Join-Path $base $leaf) -or -not $resolved.StartsWith($base+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){return $false}
 if((Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){return $false}
 if(@(Get-ChildItem -LiteralPath $resolved -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){return $false}
 Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
 return -not(Test-Path -LiteralPath $resolved)
}
try{
   Write-Receipt '' $true
   $native=[PublicAcFixture]::new($profile)
   if($native.Sid -cne $sid){throw 'PROFILE_SID'}
   $folder=$native.ProfileFolder();Write-Receipt $folder $true
   if(-not(Test-Path -LiteralPath $registry)){throw 'PROFILE_MAPPING_UNPROVEN'}
   $checks.profile=$true
   foreach($p in @($root,$outside)){$null=New-Item -ItemType Directory -Path $p}
   Set-FixtureAcl $root 'ReadAndExecute';Set-FixtureAcl $outside 'None'
   $controls=Join-Path $root 'controls';$allowed=Join-Path $root 'allowed'
   foreach($p in @($controls,$allowed)){$null=New-Item -ItemType Directory -Path $p}
   Set-FixtureAcl $controls 'ReadAndExecute';Set-FixtureAcl $allowed 'Modify'
   $checks.acl=$true
   $icacls=Join-Path $env:SystemRoot 'System32\icacls.exe'
   & $icacls $allowed /setintegritylevel '(OI)(CI)L'|Out-Null
   if($LASTEXITCODE -ne 0){throw 'LOW_LABEL_SET'}
   $label=@(& $icacls $allowed)
   if($LASTEXITCODE -ne 0 -or -not ($label -match 'Low Mandatory Level:\(OI\)\(CI\)')){throw 'LOW_LABEL_READ'}
   $checks.lowWritable=$true
   for($i=0;$i -lt 2;$i++){
      $null=New-NetFirewallRule -Name $names[$i] -DisplayName $names[$i] -Direction (@('Inbound','Outbound')[$i]) -Action Block -Enabled True -Profile Any -Protocol Any -LocalAddress Any -RemoteAddress Any -Package $sid -PolicyStore PersistentStore -ErrorAction Stop
   }
   $checks.firewallBefore=Verify-Firewall
   Add-LocalCanary ([Net.IPAddress]::Loopback) 4 'loop4'
   Add-LocalCanary ([Net.IPAddress]::IPv6Loopback) 6 'loop6'
   $ip4=@(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop | Where-Object {$_.IPAddress -notmatch '^(127\.|169\.254\.|0\.)'} | Select-Object -First 1)
   if($ip4.Count -ne 1){throw 'HOST_IPV4_CANARY_UNAVAILABLE'}
   Add-LocalCanary ([Net.IPAddress]::Parse($ip4[0].IPAddress)) 4 'host4'
   $ip6=@(Get-NetIPAddress -AddressFamily IPv6 -AddressState Preferred -ErrorAction Stop | Where-Object {$_.IPAddress -notmatch '^(::1$|fe80:|::$)'} | Select-Object -First 1)
   if($ip6.Count -eq 1){Add-LocalCanary ([Net.IPAddress]::Parse($ip6[0].IPAddress)) 6 'host6'}
   $checks.positiveCanaries=No-CanaryReceipts
   if(-not $checks.positiveCanaries){throw 'CANARY_BASELINE_TRAFFIC'}
   if($Mode -eq 'system'){
       $exe=Join-Path $env:SystemRoot 'System32\cmd.exe'
       if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid'){throw 'SYSTEM_PROBE_SIGNATURE'}
       Write-Host 'PUBLIC_AC_SYSTEM_BINARY_V1:VALID'
   } else {
   # Host-side acquisition of only the already authorized, pinned portable Node.
   $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false;$handler.UseProxy=$false;$handler.UseCookies=$false
   $http=[Net.Http.HttpClient]::new($handler);$http.Timeout=[TimeSpan]::FromSeconds(60);$http.MaxResponseContentBufferSize=134217728
   try{
      $resp=$http.GetAsync('https://nodejs.org/dist/v24.22.3/node-v24.22.3-win-x64.zip').GetAwaiter().GetResult()
      try{if([int]$resp.StatusCode -ne 200){throw 'NODE_HTTP'};$bytes=$resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()}finally{$resp.Dispose()}
   }finally{$http.Dispose();$handler.Dispose()}
   if($bytes.Length -le 0 -or $bytes.Length -gt 134217728 -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne 'e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f'){throw 'NODE_ZIP_DIGEST'}
   $mem=[IO.MemoryStream]::new($bytes,$false);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read)
   $exe=Join-Path $controls 'node.exe'
   try {
     $entries=@($zip.Entries|Where-Object {$_.FullName -ceq 'node-v24.22.3-win-x64/node.exe'})
     if($entries.Count -ne 1 -or $entries[0].Length -le 0 -or $entries[0].Length -gt 134217728){throw 'NODE_ENTRY'}
     $input=$entries[0].Open();$out=[IO.File]::Open($exe,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
     try{$input.CopyTo($out)}finally{$out.Dispose();$input.Dispose()}
   }finally{$zip.Dispose();$mem.Dispose()}
   if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'){throw 'NODE_EXE_DIGEST'}
   $checks.nodeDigest=$true
   }
   $utf=[Text.UTF8Encoding]::new($false)
   foreach($f in @('probe.cjs','fixture.cjs','fixture.mjs','fixture.json')){
      [IO.File]::Copy((Join-Path $PSScriptRoot $f),(Join-Path $controls $f),$false)
   }
   $readOnly=Join-Path $controls 'read.txt';$outsideRead=Join-Path $outside 'sentinel.txt';$outsideCreate=Join-Path $outside 'created.txt'
   [IO.File]::WriteAllText($readOnly,'public-fixture',$utf);[IO.File]::WriteAllText($outsideRead,'outside-synthetic-fixture',$utf)
   $sentinelHash=(Get-FileHash $outsideRead).Hash;$readHash=(Get-FileHash $readOnly).Hash
   $envBlock=@(New-FixtureEnvironment $env:SystemRoot $env:SystemDrive $allowed)
   $nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
   $cfg=[ordered]@{nonce=$nonce;controls=$controls;allowed=$allowed;readOnly=$readOnly;outsideRead=$outsideRead;outsideCreate=$outsideCreate;outsideDir=$outside;environment=$envBlock;
      canaries=@($canaryList|ForEach-Object {[ordered]@{key=$_.key;protocol=$_.protocol;host=$_.host;family=$_.family;port=$_.port}})}
   $conf=Join-Path $controls 'config.json';[IO.File]::WriteAllText($conf,($cfg|ConvertTo-Json -Depth 6 -Compress),$utf)
   [string[]]$argsForLaunch=@();if($Mode -eq 'normal'){$argsForLaunch=@($conf)}
   $native.Launch($exe,(Join-Path $controls 'probe.cjs'),$allowed,[string[]]$argsForLaunch,[string[]]$envBlock,$Mode)
   $checks.privateDesktop=$native.PrivateDesktopVerified
   $checks.restrictedCaller=$native.RestrictedCallerVerified
   $tokenOk=$native.TokenConforms($native.Pid)
   $beforeIds=@($native.JobIds());$jobExact=$beforeIds.Count -eq 1 -and $beforeIds[0] -eq $native.Pid
   $checks.parentBeforeResume=$checks.privateDesktop -and $checks.restrictedCaller -and $tokenOk -and $jobExact
   Write-Host ('PUBLIC_AC_TOKEN_DIAGNOSTIC_V1:'+([ordered]@{privateDesktop=$checks.privateDesktop;restrictedCaller=$checks.restrictedCaller;token=$tokenOk;tokenStage=$native.LastTokenStage;privilegeClass=$native.LastPrivilegeClass;jobCount=$beforeIds.Count;jobExact=$jobExact}|ConvertTo-Json -Compress))
   if(-not $checks.parentBeforeResume -or -not(Verify-Firewall)){throw 'PRE_ADMISSION'}
   $native.Resume()
   if($Mode -ne 'normal'){
      $ended=$native.Wait(10000);$code=$null
      if($ended){$code=$native.ExitCode()}
      $versionExact=$false;$bytes=0
      try{$out=Get-Item -LiteralPath (Join-Path $allowed 'stdio-diagnostic') -Force;$bytes=$out.Length
          if($bytes -le 16384 -and -not($out.Attributes -band [IO.FileAttributes]::ReparsePoint)){
              $versionExact=(Get-Content -Raw -LiteralPath $out.FullName).Trim() -ceq 'v24.22.3'}}catch{}
      $checks.firewallAfter=Verify-Firewall;$checks.noNetworkReceipts=No-CanaryReceipts
      Write-Host ('PUBLIC_AC_STARTUP_DIAGNOSTIC_V1:'+([ordered]@{mode=$Mode;exited=$ended;exitCode=$code;versionExact=$versionExact;stdioBytes=$bytes;tokenConforms=$checks.parentBeforeResume;firewall=$checks.firewallAfter;noCanaryReceipts=$checks.noNetworkReceipts}|ConvertTo-Json -Compress))
      if(-not $ended -or -not $checks.noNetworkReceipts -or -not $checks.firewallAfter){throw 'STARTUP_DIAGNOSTIC_INCOMPLETE'}
   } else {
   $watch=[Diagnostics.Stopwatch]::StartNew()
   $pp=Join-Path $allowed 'parent.json';$cp=Join-Path $allowed 'child.json'
   while(-not((Test-Path -LiteralPath $pp) -and (Test-Path -LiteralPath $cp))){
       if($watch.Elapsed.TotalSeconds -gt 45 -or $native.Wait(0)){
           $diag=[ordered]@{exited=$native.Wait(0);exitCode=$null;parentResult=(Test-Path -LiteralPath $pp);childResult=(Test-Path -LiteralPath $cp);noCanaryReceipts=(No-CanaryReceipts)}
           if($diag.exited){$diag.exitCode=$native.ExitCode()}
           $phases=@('config-read','environment','own-write','file-and-module','network','spawn-child','parent-result','child-result')
           $codes=@('EACCES','EPERM','ENOENT','EEXIST','EINVAL','ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_UNSUPPORTED_ESM_URL_SCHEME','other')
           foreach($role in @('parent','child')){
              $d=[ordered]@{stage='unknown';errorPhase='unknown';errorCode='unknown';writeMarker=(Test-Path -LiteralPath (Join-Path $allowed ($role+'.write')))}
              try{$sf=Get-Item -LiteralPath (Join-Path $allowed ($role+'.stage')) -Force -ErrorAction Stop
                  if($sf.Length -le 40 -and -not($sf.Attributes -band [IO.FileAttributes]::ReparsePoint)){
                      $v=Get-Content -Raw -LiteralPath $sf.FullName;if($v -cin $phases){$d.stage=$v}
                  }}catch{}
              try{$ef=Read-FixtureJson (Join-Path $allowed ($role+'.error'))
                  if($ef.phase -cin $phases){$d.errorPhase=$ef.phase};if($ef.code -cin $codes){$d.errorCode=$ef.code}}catch{}
              $diag[$role]=$d
           }
           try{$stdout=Get-Item -LiteralPath (Join-Path $allowed 'stdio-diagnostic') -Force -ErrorAction Stop
             $diag.stdioBytes=$stdout.Length
             if($stdout.Length -le 16384 -and -not($stdout.Attributes -band [IO.FileAttributes]::ReparsePoint)){
               $raw=Get-Content -Raw -LiteralPath $stdout.FullName
               $diag.stdioKnown=[ordered]@{dllInit=($raw -match '0xc0000142');moduleMissing=($raw -match 'MODULE_NOT_FOUND');permission=($raw -match 'EACCES|EPERM|Access is denied')}
             }}catch{}
           Write-Host ('PUBLIC_AC_HOLDER_DIAGNOSTIC_V1:'+($diag|ConvertTo-Json -Compress -Depth 4))
           throw 'HOLDER_RESULT_UNAVAILABLE'
       }
       Start-Sleep -Milliseconds 200
   }
   $a=Read-FixtureJson $pp;$b=Read-FixtureJson $cp
   if($a.nonce -cne $nonce -or $b.nonce -cne $nonce -or $a.role -cne 'parent' -or $b.role -cne 'child' -or $a.pid -ne $native.Pid -or $b.pid -ne $a.childPid -or $b.pid -eq $native.Pid -or $b.pid -le 0){throw 'HOLDER_IDENTITY'}
   $ids=@($native.JobIds()|Sort-Object);$expected=@(@($native.Pid,[uint32]$b.pid)|Sort-Object)
   $checks.rootChildExact=$ids.Count -eq 2 -and ($ids -join ',') -ceq ($expected -join ',')
   $checks.rootChildTokens=$native.TokenConforms($native.Pid) -and $native.TokenConforms([uint32]$b.pid)
   $keys=@('ownRead','ownWrite','readonlyWriteDenied','outsideReadDenied','outsideWriteDenied','outsideCreateDenied','outsideListDenied','exactEnvironment','commonjs','esm','json')+@($canaryList|ForEach-Object{$_.key})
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
   Write-Host ('PUBLIC_AC_SYNTHETIC_CHECKS_V1:'+([ordered]@{parent=$safeA;child=$safeB;parentNetwork=$safeNetA;childNetwork=$safeNetB;canaryCount=$canaryList.Count}|ConvertTo-Json -Compress -Depth 5))
   Start-Sleep -Milliseconds 500
   $checks.noNetworkReceipts=No-CanaryReceipts
   $checks.firewallAfter=Verify-Firewall
   $checks.sentinelUnchanged=(Get-FileHash $outsideRead).Hash -ceq $sentinelHash -and (Get-FileHash $readOnly).Hash -ceq $readHash -and -not(Test-Path -LiteralPath $outsideCreate)
   if(@($checks.GetEnumerator()|Where-Object {$_.Key -notin @('normalExit','jobEmpty','cleanup') -and $_.Value -ne $true}).Count){throw 'SYNTHETIC_GATE_BLOCKED'}
   # Release only the trusted synthetic fixture, not packages or an arbitrary command.
   [IO.File]::WriteAllText((Join-Path $allowed 'release'),'synthetic-complete',$utf)
   $checks.normalExit=$native.Wait(10000) -and $native.ExitCode() -eq 0
   $checks.jobEmpty=@($native.JobIds()).Count -eq 0
   $checks.noNetworkReceipts=$checks.noNetworkReceipts -and (No-CanaryReceipts)
   if(-not $checks.normalExit -or -not $checks.jobEmpty){throw 'SYNTHETIC_EXIT'}
   }
} finally {
   foreach($c in $canaryList){try{if($c.protocol -eq 'tcp'){$c.socket.Stop()}else{$c.socket.Dispose()}}catch{}}
   try{if($native){Write-Receipt $folder $true $native.StationName $native.PrivateDesktopVerified;$cleanup.job=$native.StopJob();$cleanup.privateDesktop=$native.ClosePrivateDesktop()}else{$cleanup.job=$true;$cleanup.privateDesktop=$true}}catch{}
   foreach($n in $names){
      try{$r=@(Find-RuleExact $n 'PersistentStore')
          if($r.Count -eq 1 -and [string](@($r[0]|Get-NetFirewallApplicationFilter)[0].Package) -ceq $sid){Remove-NetFirewallRule -Name $n -PolicyStore PersistentStore -ErrorAction Stop}}
      catch{}
   }
   try{$cleanup.rules=(@($names|ForEach-Object{Find-RuleExact $_ 'PersistentStore'}).Count -eq 0 -and
      @($names|ForEach-Object{Find-RuleExact $_ 'ActiveStore'}).Count -eq 0)}catch{}
   try{if($native){$deleted=$native.DeleteProfile();$native.Dispose()}else{$deleted=$true}
      $cleanup.profile=$deleted -and -not(Test-Path -LiteralPath $registry) -and (-not $folder -or -not(Test-Path -LiteralPath $folder))}
   catch{}
   try{$cleanup.roots=(Remove-OwnedRoot $root ('public-ac-'+$tag)) -and (Remove-OwnedRoot $outside ('public-ac-outside-'+$tag))}catch{}
   $checks.cleanup=@($cleanup.Values|Where-Object{$_ -ne $true}).Count -eq 0
   Write-Host ('PUBLIC_AC_CLEANUP_V1:'+($cleanup|ConvertTo-Json -Compress))
   Write-Host ('PUBLIC_AC_GATE_V1:'+($checks|ConvertTo-Json -Compress))
}
if($Mode -ne 'normal'){if(-not $checks.cleanup){throw 'STARTUP_CLEANUP_UNVERIFIED'}; Write-Host 'PUBLIC_AC_STARTUP_DIAG_ONLY_V1:COMPLETE';return}
if(@($checks.Values|Where-Object{$_ -ne $true}).Count){throw 'APP_CONTAINER_GATE_BLOCKED'}
Write-Host 'PUBLIC_AC_SYNTHETIC_RESULT_V1:COMPLETE'
