$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'Not the authorized hosted Windows runner'}
$edition=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID).EditionID
$licensed=@(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND LicenseStatus = 1" | Where-Object {$_.Name -match 'Windows'})
if($edition -notmatch '^ServerDatacenter' -or $licensed.Count -eq 0){throw 'Datacenter activation prerequisite not verified; no image pull'}
$vmms=Get-Service vmms -ErrorAction Stop
if($vmms.Status -ne 'Running'){throw 'Hyper-V service unavailable; no image pull'}
$null=Get-VMHost -ErrorAction Stop
if((Get-Service docker -ErrorAction Stop).Status -ne 'Running'){throw 'Docker service unavailable; no pull'}
$docker=(Get-Command docker.exe -ErrorAction Stop).Source
$pipe='npipe:////./pipe/docker_engine'
$stage=Join-Path $env:RUNNER_TEMP ('public-hyperv-proof-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $stage
$common=@('--config',$stage,'--host',$pipe)
function Docker-Checked([string[]]$Arguments){
    $output=& $docker @common @Arguments
    if($LASTEXITCODE -ne 0){throw 'Docker command failed; no fallback to process isolation'}
    return $output
}
function Get-McrManifest([string]$ref) {
    if($ref -ne 'ltsc2025' -and $ref -notmatch '^sha256:[0-9a-f]{64}$'){throw 'Unexpected manifest ref'}
    $h=[Net.Http.HttpClientHandler]::new()
    $h.AllowAutoRedirect=$false;$h.UseProxy=$false;$h.UseCookies=$false
    $c=[Net.Http.HttpClient]::new($h)
    $c.Timeout=[TimeSpan]::FromSeconds(30)
    $c.MaxResponseContentBufferSize=4194304
    try{
        $req=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,('https://mcr.microsoft.com/v2/windows/servercore/manifests/'+$ref))
        foreach($type in @('application/vnd.docker.distribution.manifest.list.v2+json','application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.v2+json','application/vnd.oci.image.manifest.v1+json')){$req.Headers.Accept.ParseAdd($type)}
        $res=$c.SendAsync($req).GetAwaiter().GetResult()
        try {
            if([int]$res.StatusCode -ne 200){throw 'Official registry manifest request failed'}
            $bytes=$res.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            if($bytes.Length -eq 0 -or $bytes.Length -gt 4194304){throw 'Manifest size'}
            $actual='sha256:'+([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))).ToLowerInvariant()
            $declared=@($res.Headers.GetValues('Docker-Content-Digest'))
            if($declared.Count -ne 1 -or $declared[0] -cne $actual -or ($ref -ne 'ltsc2025' -and $actual -cne $ref)){throw 'MCR manifest digest mismatch'}
            $doc=[Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-Json
            return @{digest=$actual;doc=$doc}
        }finally{$res.Dispose();$req.Dispose()}
    }finally{$c.Dispose();$h.Dispose()}
}


# Public-only synthetic passive diagnostic. Unlike a build, this contains no payload,
# dependencies, user files, or credentials. A negative rule is never promoted to PASS.
$guestPath=Join-Path $PSScriptRoot 'guest.ps1'
if ((Get-FileHash -LiteralPath $guestPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne '4cb7f22a012d01de5c51ea5adcceeacdcfca92db6a08f78fbbc76cec172acb9f') {throw 'Guest diagnostic digest mismatch'}
$guest=[IO.File]::ReadAllText($guestPath,[Text.Encoding]::UTF8)
$enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($guest))
$top=Get-McrManifest 'sha256:cc15688f7b59064f06dbeeb79b065a5901bd995842606fd12c9ddf0a029f80ee'
if($top.doc.manifests){
    $matches=@($top.doc.manifests | Where-Object {$_.platform.os -eq 'windows' -and $_.platform.architecture -eq 'amd64' -and $_.platform.'os.version' -match '^10\.0\.26100\.'})
    if($matches.Count -ne 1){throw 'Official LTSC2025 platform candidate ambiguous; no pull'}
    $manifest=Get-McrManifest $matches[0].digest
}else{$manifest=$top}
if($manifest.doc.schemaVersion -ne 2 -or $manifest.doc.config.digest -notmatch '^sha256:[0-9a-f]{64}$' -or -not $manifest.doc.layers){throw 'Manifest shape invalid'}
foreach($layer in $manifest.doc.layers){if($layer.digest -notmatch '^sha256:[0-9a-f]{64}$' -or [long]$layer.size -le 0){throw 'Unexpected layer descriptor'}}
$layerBytes=($manifest.doc.layers|Measure-Object -Property size -Sum).Sum
if($layerBytes -gt 10GB){throw 'Image size exceeds bound'}
$free=(Get-PSDrive -Name C).Free
if($free -lt (3*$layerBytes+2GB)){throw 'Insufficient space for bounded download'}
$ref='mcr.microsoft.com/windows/servercore@'+$manifest.digest
[ordered]@{hostActivated=$true;hostEditionDatacenter=$true;imageDigest=$manifest.digest;compressedLayerBytes=$layerBytes;license='Microsoft Windows Container Base Image supplemental license';nestedSupport='not yet verified'}|ConvertTo-Json -Compress
Docker-Checked @('pull','--platform','windows/amd64',$ref)|Out-Null
$image=(Docker-Checked @('image','inspect',$ref)|ConvertFrom-Json)[0]
if($image.Id -cne $manifest.doc.config.digest -or $image.Os -ne 'windows' -or $image.Architecture -ne 'amd64' -or $image.OsVersion -notmatch '^10\.0\.26100\.' -or $image.RepoDigests -notcontains $ref){throw 'Image identity verification failed'}
function Test-EmptyCollection($value){
    if($null -eq $value){return $true}
    if($value -is [System.Collections.IDictionary]){return $value.Count -eq 0}
    if($value -is [System.Management.Automation.PSCustomObject]){return @($value.PSObject.Properties).Count -eq 0}
    if($value -is [System.Array]){return $value.Count -eq 0}
    return $false
}

$name='public-netdiag-'+[Guid]::NewGuid().ToString('N')
$ownership=$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT
if ($ownership -cnotmatch '^[0-9]+-[0-9]+$') {throw 'Hosted ownership marker unavailable'}
$receipt=Join-Path $env:RUNNER_TEMP 'public-netdiag-id.txt'
if(Test-Path -LiteralPath $receipt){throw 'Stale receipt'}
$id=$null
$observations=[Collections.Generic.List[object]]::new()
function Get-Owned {
    $record=(Docker-Checked @('container','inspect',$id)|ConvertFrom-Json)[0]
    if($record.Id -cne $id -or $record.Name -cne ('/'+$name) -or $record.Image -cne $image.Id -or $record.Config.Labels.'org.deepseek-public-lab.run' -cne $ownership){throw 'Ownership mismatch'}
    return $record
}
function Observe([object]$x,[string]$phase) {
    $checks=[ordered]@{
        name=($x.Name -ceq ('/'+$name));isolation=($x.HostConfig.Isolation -ceq 'hyperv')
        networkMode=($x.HostConfig.NetworkMode -ceq 'none');user=($x.Config.User -ceq 'ContainerUser')
        noMounts=(Test-EmptyCollection $x.Mounts)
        noBinds=((Test-EmptyCollection $x.HostConfig.Binds) -and (Test-EmptyCollection $x.HostConfig.VolumesFrom) -and (Test-EmptyCollection $x.HostConfig.Mounts) -and (Test-EmptyCollection $x.Config.Volumes))
        noPortBindings=(Test-EmptyCollection $x.HostConfig.PortBindings)
        privilegedOff=($x.HostConfig.Privileged -eq $false);publishAllPortsOff=($x.HostConfig.PublishAllPorts -eq $false)
        noCredentialEnv=(@($x.Config.Env | Where-Object {$_ -match '^(GITHUB_|ACTIONS_|RUNNER_|.*TOKEN=|.*PASSWORD=|.*SECRET=|.*PROXY=|.*AUTH=|.*CREDENTIAL=|.*API_KEY=)'}).Count -eq 0)
    }
    $fields=@()
    $networkOK=$true
    $addressOrGateway=$false
    $unexpectedNetwork=$false
    if(-not (Test-EmptyCollection $x.NetworkSettings.Networks)){
        foreach($p in $x.NetworkSettings.Networks.PSObject.Properties){
            $v=$p.Value
            $other=($p.Name -cne 'none')
            $ipv4=[bool]$v.IPAddress
            $ipv6=[bool]$v.GlobalIPv6Address
            $g4=[bool]$v.Gateway
            $g6=[bool]$v.IPv6Gateway
            $endpoint=[bool]$v.EndpointID
            $fields+= [ordered]@{nameClass=$(if($other){'unexpected'}else{'none'});ipv4Present=$ipv4;ipv6Present=$ipv6;gateway4Present=$g4;gateway6Present=$g6;endpointIdPresent=$endpoint;networkIdPresent=[bool]$v.NetworkID;macPresent=[bool]$v.MacAddress}
            if($other){$unexpectedNetwork=$true}
            if($ipv4 -or $ipv6 -or $g4 -or $g6){$addressOrGateway=$true}
            if($other -or $ipv4 -or $ipv6 -or $g4 -or $g6 -or $endpoint){$networkOK=$false}
        }
    }
    $checks['noAttachedEndpoints']=$networkOK
    $summary=[ordered]@{phase=$phase;state=$x.State.Status;checks=$checks;networkFields=$fields;unexpectedNetwork=$unexpectedNetwork;addressOrGateway=$addressOrGateway}
    $observations.Add($summary)
    Write-Host ('PUBLIC_SYNTHETIC_HOST_NETWORK_V1:'+($summary|ConvertTo-Json -Compress -Depth 7))
    $hard=@($checks.GetEnumerator()|Where-Object {$_.Key -cne 'noAttachedEndpoints' -and $_.Value -ne $true})
    if($hard.Count){throw 'Synthetic diagnostic boundary mismatch outside observed network rule'}
    return @{strict=$networkOK;stopImmediately=($unexpectedNetwork -or $addressOrGateway)}
}
try{
    $created=Docker-Checked @('create','--pull','never','--isolation','hyperv','--network','none','--user','ContainerUser','--name',$name,'--label',('org.deepseek-public-lab.run='+$ownership),'--entrypoint','powershell.exe',$ref,'-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$enc)
    $id=(@($created)|Select-Object -Last 1).Trim()
    if($id -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid owned ID'}
    [IO.File]::WriteAllText($receipt,$id)
    $before=Get-Owned
    $b=Observe $before 'created'
    if($before.State.Status -cne 'created' -or -not $b.strict){throw 'Network pre-start gate did not pass; no guest started'}
    Docker-Checked @('start',$id)|Out-Null
    $live=Get-Owned
    $o=Observe $live 'after-start'
    # Stop immediately on any attached network other than none or an address/gateway.
    # An ID-only mismatch remains a failing strict gate; passive synthetic topology
    # observation (no packets, no program payload) is the ONLY permitted diagnostic.
    $stopped=$false
    if($o.stopImmediately){Docker-Checked @('stop','-t','1',$id)|Out-Null;$stopped=$true}
    $deadline=[Diagnostics.Stopwatch]::StartNew()
    do{
        $x=Get-Owned
        if(-not $x.State.Running){break}
        if($deadline.Elapsed.TotalSeconds -gt 75){throw 'Synthetic guest deadline'}
        Start-Sleep -Seconds 2
    }while($true)
    $end=Observe $x 'after-exit'
    $raw=@(Docker-Checked @('logs',$id))
    $guestResult=@($raw|Where-Object { $_ -cmatch '^PUBLIC_SYNTHETIC_GUEST_NETWORK_V1:\{"identityOK":true,"nonLoopbackCount":\d+,"linkLocalCount":\d+,"nonLocalAddressCount":\d+,"defaultRouteCount":\d+,"nonLoopbackDnsCount":\d+\}$' })
    if($guestResult.Count -eq 1){Write-Output $guestResult[0]}
    else {Write-Output 'PUBLIC_SYNTHETIC_GUEST_NETWORK_UNKNOWN_V1'}
    $strict=$true
    foreach($ob in $observations){if(-not $ob.checks.noAttachedEndpoints){$strict=$false}}
    Write-Output ('PUBLIC_SYNTHETIC_DIAG_OUTCOME_V1:'+([ordered]@{strictNetwork=$strict;guestReceipt=($guestResult.Count -eq 1);externalTopologyStop=$stopped;guestExit=$x.State.ExitCode;compilationExecuted=$false}|ConvertTo-Json -Compress))
} finally {
    if($id -and $id -cmatch '^[0-9a-f]{64}$'){
        if($null -eq (Get-Owned)){throw 'Ownership not verified'}
            Docker-Checked @('container','rm','-f',$id)|Out-Null
            if(Docker-Checked @('container','ls','-a','--no-trunc','--filter',('id='+$id),'--format','{{.ID}}')){throw 'Exact ID remains'}
            Write-Output 'PUBLIC_SYNTHETIC_DIAG_CLEANUP_V1:PASS'
    }
}
