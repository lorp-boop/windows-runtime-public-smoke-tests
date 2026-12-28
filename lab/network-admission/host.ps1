$ErrorActionPreference='Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
    $env:GITHUB_REPOSITORY -cne 'lorp-boop/windows-runtime-public-smoke-tests' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_RUN_ATTEMPT -cne '1'){throw 'Not the authorized hosted Windows runner'}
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

. (Join-Path $PSScriptRoot 'observe.ps1')

function Now-Seconds { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Inspect-Own {
    $items = @(Docker-Checked @('container','inspect',$id) | ConvertFrom-Json)
    if ($items.Count -ne 1 -or $items[0].Id -cne $id -or $items[0].Name -cne ('/'+$name) -or
        $items[0].Image -cne $image.Id -or $items[0].Config.Labels.'org.deepseek-public-lab.netrun' -cne $owner -or
        $items[0].Config.Labels.'org.deepseek-public-lab.nonce' -cne $nonce) { throw 'OWNED_IDENTITY_MISMATCH' }
    return $items[0]
}
function Measure-Own([bool]$Physical) {
    $seen = Inspect-Own
    $s = $seen.NetworkSettings
    $netItems = @(Docker-Checked @('network','inspect','none') | ConvertFrom-Json)
    $keys=@($s.Networks.PSObject.Properties)
    if ($netItems.Count -ne 1 -or $keys.Count -ne 1 -or $keys[0].Name -cne 'none') {
        throw 'NETWORK_SHAPE_UNKNOWN'
    }
    $net=$netItems[0]
    $membership=$net.PSObject.Properties['Containers']
    if ($null -eq $membership -or ($null -ne $membership.Value -and
        $membership.Value -isnot [System.Management.Automation.PSCustomObject])) { throw 'MEMBERSHIP_UNKNOWN' }
    $members=@(
        if ($null -ne $membership.Value) {
            foreach ($binding in $membership.Value.PSObject.Properties) {
                if ($binding.Name -ceq $id) {
                    if ($binding.Value.Name -cne $name -or $binding.Value.MacAddress -or
                        $binding.Value.IPv4Address -or $binding.Value.IPv6Address) { throw 'MEMBERSHIP_ATTACHMENT' }
                    @{id=$id;endpointId=[string]$binding.Value.EndpointID}
                } else { @{id='foreign';endpointId=''} }
            }
        }
    )
    $entry=$keys[0].Value
    foreach ($field in @('NetworkID','EndpointID','IPAddress','Gateway','GlobalIPv6Address','IPv6Gateway','MacAddress')) {
        if (-not (Has-Property $entry $field)) { throw 'NETWORK_FIELDS_UNKNOWN' }
    }
    foreach ($field in @('Mounts','RestartCount')) {
        if (-not (Has-Property $seen $field)) { throw 'BOUNDARY_FIELDS_UNKNOWN' }
    }
    foreach ($field in @('Binds','PortBindings','Privileged','PublishAllPorts','VolumesFrom')) {
        if (-not (Has-Property $seen.HostConfig $field)) { throw 'BOUNDARY_FIELDS_UNKNOWN' }
    }
    $checks = [ordered]@{
        hyperv=($seen.HostConfig.Isolation -ceq 'hyperv')
        user=($seen.Config.User -ceq 'ContainerUser')
        none=($seen.HostConfig.NetworkMode -ceq 'none')
        mounts=(Test-EmptyCollection $seen.Mounts)
        bindings=((Test-EmptyCollection $seen.HostConfig.Binds) -and (Test-EmptyCollection $seen.HostConfig.VolumesFrom) -and
            (Test-EmptyCollection $seen.HostConfig.Mounts) -and (Test-EmptyCollection $seen.Config.Volumes))
        ports=((Test-EmptyCollection $seen.HostConfig.PortBindings) -and (Test-EmptyCollection $s.Ports) -and
            (Test-EmptyCollection $seen.Config.ExposedPorts) -and ($seen.HostConfig.PublishAllPorts -is [bool]) -and
            -not $seen.HostConfig.PublishAllPorts)
        privilege=(($seen.HostConfig.Privileged -is [bool]) -and -not $seen.HostConfig.Privileged)
        environment=(@($seen.Config.Env | Where-Object {
            $_ -notmatch '^(PATH|PATHEXT|COMSPEC|SYSTEMROOT|WINDIR|SYSTEMDRIVE|TEMP|TMP|USERNAME|USERDOMAIN|OS|PROCESSOR_ARCHITECTURE|NUMBER_OF_PROCESSORS)='
        }).Count -eq 0)
    }

    # Diagnostic instrumentation only: original Boolean checks and gate remain unchanged.
    $imageEnv=@($image.Config.Env | Where-Object {$null -ne $_})
    $containerEnv=@($seen.Config.Env | Where-Object {$null -ne $_})
    $imageMap=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $containerMap=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $validEnv=$true
    foreach($pair in @(@{values=$imageEnv;map=$imageMap},@{values=$containerEnv;map=$containerMap})){
        foreach($row in $pair.values){
            if($row -isnot [string] -or $row.IndexOf('=') -le 0){$validEnv=$false;continue}
            $cut=$row.IndexOf('=');$key=$row.Substring(0,$cut);$value=$row.Substring($cut+1)
            if($pair.map.ContainsKey($key)){$validEnv=$false;continue}
            $pair.map.Add($key,$value)
        }
    }
    $extra=@($containerMap.Keys | Where-Object {-not $imageMap.ContainsKey($_)})
    $missing=@($imageMap.Keys | Where-Object {-not $containerMap.ContainsKey($_)})
    $changed=@($containerMap.Keys | Where-Object {$imageMap.ContainsKey($_) -and $containerMap[$_] -cne $imageMap[$_]})
    $unexpected=@($containerMap.Keys | Where-Object {$_ -notmatch '^(PATH|PATHEXT|COMSPEC|SYSTEMROOT|WINDIR|SYSTEMDRIVE|TEMP|TMP|USERNAME|USERDOMAIN|OS|PROCESSOR_ARCHITECTURE|NUMBER_OF_PROCESSORS)$'})
    $sensitive=@($containerMap.Keys | Where-Object {$_ -match '(?i)(TOKEN|PASSWORD|SECRET|PROXY|AUTH|CREDENTIAL|API_KEY|PRIVATE_KEY|^(?:GITHUB_|ACTIONS_|RUNNER_))'})
    # Only names inherited exactly from the public pinned image may be named; never values,
    # never log names of injected or suspicious variables.
    $inheritedUnexpected=@($unexpected|Where-Object {$imageMap.ContainsKey($_) -and $containerMap[$_] -ceq $imageMap[$_] -and $_ -notin $sensitive -and $_ -match '^[A-Za-z0-9_]{1,80}$'}|Sort-Object)
    $diag=[ordered]@{
        phase=[string]$seen.State.Status;checks=$checks
        bindingDetails=[ordered]@{binds=(Test-EmptyCollection $seen.HostConfig.Binds);volumesFrom=(Test-EmptyCollection $seen.HostConfig.VolumesFrom);mounts=(Test-EmptyCollection $seen.HostConfig.Mounts);volumes=(Test-EmptyCollection $seen.Config.Volumes)}
        portDetails=[ordered]@{host=(Test-EmptyCollection $seen.HostConfig.PortBindings);observed=(Test-EmptyCollection $s.Ports);exposed=(Test-EmptyCollection $seen.Config.ExposedPorts);publishAllBoolean=($seen.HostConfig.PublishAllPorts -is [bool]);publishAllFalse=($seen.HostConfig.PublishAllPorts -eq $false)}
        env=[ordered]@{wellFormed=$validEnv;imageCount=$imageMap.Count;containerCount=$containerMap.Count;extraCount=$extra.Count;missingCount=$missing.Count;changedCount=$changed.Count;unexpectedCount=$unexpected.Count;sensitiveNameCount=$sensitive.Count;publicImageInheritedUnexpectedNames=$inheritedUnexpected}
    }
    Write-Host ('PUBLIC_NET_BOUNDARY_DIAGNOSTIC_V1:'+($diag|ConvertTo-Json -Compress -Depth 6))
    $stamp=$seen.State.StartedAt
    if ($stamp -is [DateTime]) {
        $stamp=$stamp.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",[Globalization.CultureInfo]::InvariantCulture)
    } elseif ($stamp -is [DateTimeOffset]) {
        $stamp=$stamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",[Globalization.CultureInfo]::InvariantCulture)
    }
    $observation=[ordered]@{
        id=$id;owner=$owner;imageId=[string]$seen.Image;nonce=$nonce;state=[string]$seen.State.Status
        restarts=[int]$seen.RestartCount;checks=$checks;startedAt=[string]$stamp
        observedAt=(Now-Seconds)
        net=[ordered]@{
            name=$net.Name;driver=$net.Driver;scope=$net.Scope;id=$net.Id;containerNetworkId=[string]$entry.NetworkID
            endpointId=[string]$entry.EndpointID;members=$members
            attachment=[ordered]@{
                ipv4=[bool]($entry.IPAddress -or $s.IPAddress)
                ipv6=[bool]($entry.GlobalIPv6Address -or $s.GlobalIPv6Address)
                gateway4=[bool]($entry.Gateway -or $s.Gateway)
                gateway6=[bool]($entry.IPv6Gateway -or $s.IPv6Gateway)
                mac=[bool]($entry.MacAddress -or $s.MacAddress)
                aliases=((-not (Test-EmptyCollection $entry.Aliases)) -or (-not (Test-EmptyCollection $entry.IPAMConfig)))
                prefixes=[bool]($entry.IPPrefixLen -or $entry.GlobalIPv6PrefixLen -or $s.IPPrefixLen -or $s.GlobalIPv6PrefixLen)
            }
        }
    }
    if ($Physical) {
        $observation.physical=Read-PhysicalBoundary $id
        if ($observation.physical.status -cne 'observed') {
            Write-Host ('PHYSICAL_BOUNDARY:'+ $observation.physical.status + ':' + $observation.physical.reason)
        }
    }
    return $observation
}

function Invoke-Oracle([string]$Mode,[string]$Expected) {
    $code = $record | ConvertTo-Json -Depth 12 -Compress | & $python -I -B -S $oracle $Mode
    if ($LASTEXITCODE -ne 0 -or $code -cne $Expected) {
        if ($code -cmatch '^BLOCKED:[A-Z_]{1,48}$') { Write-Host $code }
        throw 'SYNTHETIC_GATE_BLOCKED'
    }
}

function Guest-Command([string]$Mode,[string]$ManifestHash) {
    if ($Mode -cnotin @('Hold','Release') -or ($ManifestHash -and $ManifestHash -cnotmatch '^[a-f0-9]{64}$')) {
        throw 'UNEXPECTED_SYNTHETIC_COMMAND'
    }
    $callback = '$ErrorActionPreference=''Stop'';$file=''C:\admission\guest.ps1'';' +
        'if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne '''+$guestHash+''') { throw ''Control hash'' };' +
        '& $file -Mode '+$Mode+' -Nonce '+$nonce+' -Owner '+$owner
    if ($ManifestHash) { $callback+=' -ExpectedManifest '+$ManifestHash }
    return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($callback))
}
function Exact-Marker([object[]]$Lines,[string]$Prefix) {
    $markers=@($Lines|Where-Object {$_ -is [string] -and $_.StartsWith($Prefix,[StringComparison]::Ordinal)})
    if ($markers.Count -ne 1 -or $markers[0].Length -gt 4096) { throw 'MARKER_MISSING_OR_DUPLICATE' }
    # The pure oracle reads this JSON directly and rejects duplicate keys.
    return $markers[0].Substring($Prefix.Length)
}

$python=(Get-Command python.exe -ErrorAction Stop).Source
$oracle=Join-Path $PSScriptRoot 'oracle.py'
function Read-Engine {
    $raw=Docker-Checked @('version','--format','{{json .Server}}') | ConvertFrom-Json
    $snapshot=[ordered]@{os=$raw.Os;arch=$raw.Arch;version=$raw.Version;commit=$raw.GitCommit
        hostBuild=[Environment]::OSVersion.Version.ToString()}
    if ($snapshot.os -cne 'windows' -or $snapshot.arch -cne 'amd64' -or
        $snapshot.version -cnotmatch '^\d+\.\d+\.\d+(?:[-+][.a-zA-Z0-9-]+)?$' -or
        $snapshot.commit -cnotmatch '^[a-f0-9]{7,40}$' -or
        $snapshot.hostBuild -cnotmatch '^10\.0\.\d+\.\d+$') { throw 'ENGINE_PROVENANCE_UNKNOWN' }
    return $snapshot
}
$engine=Read-Engine
function Check-Engine {
    if (((Read-Engine)|ConvertTo-Json -Compress) -cne ($engine|ConvertTo-Json -Compress)) {
        throw 'ENGINE_CHANGED'
    }
}
Write-Host ('WINDOWS_ENGINE_V1:'+($engine|ConvertTo-Json -Compress))
$name='public-net-admission-'+[Guid]::NewGuid().ToString('N')
$owner=$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT
if ($owner -cnotmatch '^[0-9]+-1$') { throw 'BAD_OWNER' }
$nonce=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
$source=Join-Path $PSScriptRoot 'guest.ps1'
$guestHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
$inputs=Join-Path $stage 'admission'
$null=New-Item -ItemType Directory -Path $inputs
[IO.File]::Copy($source,(Join-Path $inputs 'guest.ps1'),$false)
if ((Get-FileHash -LiteralPath (Join-Path $inputs 'guest.ps1') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $guestHash) {
    throw 'GUEST_COPY_MISMATCH'
}
$null=New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'public-net-admission-v1')
$id=$null
$record=$null
$approved=$false
try {
    $start=Now-Seconds
    $made=Docker-Checked @('create','--pull','never','--isolation','hyperv','--network','none',
        '--user','ContainerUser','--name',$name,'--label',('org.deepseek-public-lab.netrun='+$owner),
        '--label',('org.deepseek-public-lab.nonce='+$nonce),'--entrypoint','powershell.exe',$ref,
        '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',(Guest-Command 'Hold' ''))
    $id=(@($made)|Select-Object -Last 1).Trim()
    if ($id -cnotmatch '^[a-f0-9]{64}$') { throw 'OWNED_ID_UNKNOWN' }
    [IO.File]::WriteAllText((Join-Path $env:RUNNER_TEMP 'public-net-admission-v1/id.txt'),$id)
    $claim=[ordered]@{policy='public-hyperv-none-two-phase-v1';id=$id;owner=$owner;imageId=$image.Id
        imageDigest=$top.digest;nonce=$nonce;action='synthetic-marker-only';expires=($start+100)}
    $manifestPath=Join-Path $inputs 'manifest.json'
    [IO.File]::WriteAllText($manifestPath,($claim|ConvertTo-Json -Compress))
    $claim.manifestSha=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $record=[ordered]@{claim=$claim;start=$start;engine=$engine;dispatchCount=0;created=(Measure-Own $false)}
    $record.now=Now-Seconds
    Invoke-Oracle 'created' 'CREATED_SYNTHETIC'
    $originalNetwork=$record.created.net.id
    Docker-Checked @('cp',$inputs,($id+':C:/')) | Out-Null
    $record.created=Measure-Own $false
    if ($record.created.net.id -cne $originalNetwork) { throw 'PRESTART_NETWORK_CHANGED' }
    $record.now=Now-Seconds
    Invoke-Oracle 'created' 'CREATED_SYNTHETIC'

    Docker-Checked @('start',$id) | Out-Null
    $wait=[Diagnostics.Stopwatch]::StartNew()
    do {
        if ((Inspect-Own).State.Status -cne 'running') { throw 'PASSIVE_HOLDER_NOT_RUNNING' }
        $log=@(Docker-Checked @('logs',$id))
        if (@($log|Where-Object {$_ -eq 'PUBLIC_NET_GUEST_BLOCKED_V1'}).Count) { throw 'PASSIVE_GUEST_BLOCKED' }
        if (@($log|Where-Object {$_ -like 'PUBLIC_NET_WAIT_V1:*'}).Count) { break }
        if ($wait.Elapsed.TotalSeconds -gt 25) { throw 'PASSIVE_GUEST_TIMEOUT' }
        Start-Sleep -Milliseconds 250
    } while ($true)
    $record.guest=@(Exact-Marker $log 'PUBLIC_NET_WAIT_V1:')
    Check-Engine
    $first=Measure-Own $true
    if ($first.physical.status -cne 'observed') { throw 'HNS_OR_VNIC_UNPROVEN' }
    $last=Measure-Own $true
    $record.running=@($first,$last)
    $record.now=Now-Seconds
    Invoke-Oracle 'authorize' 'AUTHORIZED_SYNTHETIC'

    # No package files, mounts, tokens, or arbitrary commands enter this path.
    $record.dispatchCount=1
    $record.dispatchAt=Now-Seconds
    if ($record.dispatchAt -gt $claim.expires -or $record.dispatchAt -gt ($record.now+1)) {
        throw 'DISPATCH_WINDOW_EXPIRED'
    }
    $dispatch=@(Docker-Checked @('exec','--user','ContainerUser',$id,'powershell.exe',
        '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',(Guest-Command 'Release' $claim.manifestSha)))
    $record.receipt=Exact-Marker $dispatch 'PUBLIC_NET_RELEASE_V1:'
    Check-Engine
    $record.after=Measure-Own $true
    $approved=$true
} finally {
    if ($id -and $id -cmatch '^[a-f0-9]{64}$') {
        $null=Inspect-Own
        Docker-Checked @('container','rm','-f',$id) | Out-Null
        $left=@(Docker-Checked @('container','ls','-a','--no-trunc','--filter',('id='+$id),'--format','{{.ID}}'))
        if ($left.Count -ne 0) { throw 'OWNED_CLEANUP_UNVERIFIED' }
        if ($record) { $record.cleanup=@{id=$id;verified=$true} }
        Write-Host 'PUBLIC_NET_CLEANUP_V1:VERIFIED'
    }
}
if (-not $approved) { throw 'SYNTHETIC_GUEST_REMAINED_BLOCKED' }
$record.now=Now-Seconds
Invoke-Oracle 'complete' 'SYNTHETIC_COMPLETE'
Write-Host 'PUBLIC_NET_SYNTHETIC_RESULT_V1:COMPLETE'
