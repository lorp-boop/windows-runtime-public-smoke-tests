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

$payload = Join-Path $env:RUNNER_TEMP 'cli-public-compile-data/smoke'
if ((Resolve-Path -LiteralPath $payload).Path -ine [IO.Path]::GetFullPath($payload) -or
    ((Get-Item -LiteralPath $payload).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid payload path'
}
$wanted = @('candidate-lock.yaml','compile.cjs','expected-output.json','hyperv-guest.ps1','layout.json',
    'manifest.json','node.exe','placement.cjs','source-index.json','source.zip','template-index.json','templates.zip')
$entries = @(Get-ChildItem -LiteralPath $payload -Force)
if ($entries.Count -ne $wanted.Count -or @($entries | Where-Object {
    $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin $wanted
}).Count) { throw 'Unexpected sealed payload member' }
$indexPath = Join-Path $payload 'manifest.json'
$hash = (Get-FileHash -LiteralPath $indexPath -Algorithm SHA256).Hash.ToLowerInvariant()
$index = Get-Content -Raw -LiteralPath $indexPath | ConvertFrom-Json
if (@($index.PSObject.Properties).Count -ne $wanted.Count - 1) { throw 'Host manifest member count' }
foreach ($name in $wanted) {
    if ($name -ceq 'manifest.json') { continue }
    $item = $index.PSObject.Properties[$name]
    if (-not $item -or $item.Name -cne $name -or $item.Value -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath (Join-Path $payload $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $item.Value) {
        throw 'Host sealed payload readback failed'
    }
}
$guestHash = $index.PSObject.Properties['hyperv-guest.ps1'].Value
$callback = '$ErrorActionPreference=''Stop'';$file=''C:\smoke\hyperv-guest.ps1'';' +
    'if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne '''+$guestHash+''') { throw ''Guest control hash'' };' +
    '& $file -ExpectedManifest '''+$hash+''';if(-not $?){exit 1}'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($callback))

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
function Verify-Container([object]$x){
    $check=[ordered]@{
        name=($x.Name -ceq ('/'+$name))
        isolation=($x.HostConfig.Isolation -ceq 'hyperv')
        networkMode=($x.HostConfig.NetworkMode -ceq 'none')
        user=($x.Config.User -ceq 'ContainerUser')
        noMounts=(Test-EmptyCollection $x.Mounts)
        noBinds=((Test-EmptyCollection $x.HostConfig.Binds) -and (Test-EmptyCollection $x.HostConfig.VolumesFrom) -and
            (Test-EmptyCollection $x.HostConfig.Mounts) -and (Test-EmptyCollection $x.Config.Volumes))
        noPortBindings=(Test-EmptyCollection $x.HostConfig.PortBindings)
        privilegedOff=($x.HostConfig.Privileged -eq $false)
        publishAllPortsOff=($x.HostConfig.PublishAllPorts -eq $false)
        noCredentialEnv=(@($x.Config.Env | Where-Object {$_ -match '^(GITHUB_|ACTIONS_|RUNNER_|.*TOKEN=|.*PASSWORD=|.*SECRET=|.*PROXY=|.*AUTH=|.*CREDENTIAL=|.*API_KEY=)'}).Count -eq 0)
    }
    $networkOK=$true
    if(-not (Test-EmptyCollection $x.NetworkSettings.Networks)){
        foreach($p in $x.NetworkSettings.Networks.PSObject.Properties){
            if($p.Name -cne 'none' -or $p.Value.IPAddress -or $p.Value.GlobalIPv6Address -or $p.Value.Gateway -or $p.Value.IPv6Gateway -or $p.Value.EndpointID){$networkOK=$false}
        }
    }
    $check['noAttachedEndpoints']=$networkOK
    Write-Host ('Boundary checks: '+($check|ConvertTo-Json -Compress))
    $failed=@($check.GetEnumerator()|Where-Object {$_.Value -ne $true}|ForEach-Object Key)
    if($failed.Count){throw ('Container boundary configuration mismatch: '+($failed -join ','))}
}

$name = 'public-cli-compile-'+[Guid]::NewGuid().ToString('N')
$ownership=$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT
if ($ownership -cnotmatch '^[0-9]+-[0-9]+$') { throw 'Hosted ownership marker unavailable' }
$id = $null
$receiptPath = Join-Path $env:RUNNER_TEMP 'cli-public-compile-data/container-id.txt'
if (Test-Path -LiteralPath $receiptPath) { throw 'Stale owned container receipt' }
function Get-OwnedContainer {
    $record = (Docker-Checked @('container','inspect',$id) | ConvertFrom-Json)[0]
    if ($record.Id -cne $id -or $record.Image -cne $image.Id -or $record.Name -cne ('/'+$name) -or $record.Config.Labels.'org.deepseek-public-lab.run' -cne $ownership) {
        throw 'Unexpected container identity'
    }
    return $record
}
$result = $null
try {
    $created = Docker-Checked @('create','--pull','never','--isolation','hyperv','--network','none',
        '--user','ContainerUser','--name',$name,'--label',('org.deepseek-public-lab.run='+$ownership),'--entrypoint','powershell.exe',$ref,
        '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$enc)
    $id = (@($created) | Select-Object -Last 1).Trim()
    if ($id -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid owned container identity' }
    [IO.File]::WriteAllText($receiptPath,$id)
    $before = Get-OwnedContainer
    Verify-Container $before
    if ($before.State.Status -cne 'created') { throw 'Container not stopped at copy time' }
    Docker-Checked @('cp',$payload,($id+':C:/')) | Out-Null
    $ready = Get-OwnedContainer
    Verify-Container $ready
    if ($ready.State.Status -cne 'created') { throw 'Container state changed during copy' }
    Docker-Checked @('start',$id) | Out-Null
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $live = Get-OwnedContainer
    Verify-Container $live
    do {
        $after = Get-OwnedContainer
        if (-not $after.State.Running) { break }
        if ($deadline.Elapsed.TotalSeconds -gt 1350) { throw 'Isolated build wall-time limit' }
        Start-Sleep -Seconds 2
    } while ($true)
    Verify-Container $after
    if ($after.State.Status -cne 'exited') { throw 'Public guest did not exit' }
    $logs = @(Docker-Checked @('logs',$id))
    if ($after.State.ExitCode -ne 0) {
        $tags = @($logs | Where-Object {
            $_.Length -le 350 -and ($_ -cmatch '^PUBLIC_CLI_(?:GUEST|PLACEMENT)_FAILED_V1:[A-Z_]{1,32}$' -or
                $_ -cmatch '^PUBLIC_CLI_COMPILE_FAILED_V1:\{"phase":"(?:ADMISSION|SOURCE|TOOLS|TYPERT|PRODUCTS|TSC|BUNDLE)"(?:,"exit":(?:\d+|null),"timeout":(?:true|false),"missingModule":(?:true|false),"typertAnalysis":(?:true|false),"tsCodes":\[(?:"TS\d{4,5}"(?:,"TS\d{4,5}")*)?\])?\}$')
        })
        foreach ($tag in $tags | Select-Object -First 3) { Write-Output $tag }
        throw 'Isolated compile failed'
    }
    $guestReady = @($logs | Where-Object {$_ -ceq 'HYPERV_GUEST_PREFLIGHT_OK_V1'})
    $junctions = @($logs | Where-Object {$_ -ceq 'PUBLIC_CLI_JUNCTIONS_V1:2/2'})
    $placement = @($logs | Where-Object {$_ -cmatch '^PUBLIC_CLI_PLACEMENT_V1:\{"mode":"create","placements":\d+,"templates":\d+,"edges":\d+\}$'})
    $readback = @($logs | Where-Object {$_ -cmatch '^PUBLIC_CLI_PLACEMENT_V1:\{"mode":"verify","placements":\d+,"templates":\d+,"edges":\d+\}$'})
    $outcome = @($logs | Where-Object {$_ -cmatch '^PUBLIC_CLI_COMPILE_RESULT_V1:\{"contributors":56,"products":280,"cliProjects":89,"bundles":\{"bin\.js":"[a-f0-9]{64}","profile-boot\.js":"[a-f0-9]{64}"\}\}$'})
    $layout = Get-Content -Raw -LiteralPath (Join-Path $payload 'layout.json') | ConvertFrom-Json
    $expectedPlacements = @($layout.placements.PSObject.Properties).Count
    $expectedEdges = 0
    foreach ($item in $layout.placements.PSObject.Properties) {
        $expectedEdges += @($item.Value.PSObject.Properties).Count
    }
    if ($guestReady.Count -ne 1 -or $junctions.Count -ne 1 -or $placement.Count -ne 1 -or $readback.Count -ne 1 -or $outcome.Count -ne 1 -or
        $placement[0].Replace('"mode":"create"','"mode":"verify"') -cne $readback[0]) { throw 'Guest outcome incomplete' }
    if ([Array]::IndexOf($logs,$guestReady[0]) -ge [Array]::IndexOf($logs,$junctions[0]) -or
        [Array]::IndexOf($logs,$junctions[0]) -ge [Array]::IndexOf($logs,$placement[0])) {
        throw 'Guest fixture did not precede placement'
    }
    $numbers = $readback[0].Substring('PUBLIC_CLI_PLACEMENT_V1:'.Length) | ConvertFrom-Json
    if ($numbers.placements -ne $expectedPlacements -or $numbers.edges -ne $expectedEdges) {
        throw 'Placement outcome differs from layout'
    }
    $result = $outcome[0]
} finally {
    if ($id -and $id -cmatch '^[0-9a-f]{64}$') {
        try {
            $last = Get-OwnedContainer
            Verify-Container $last
        } finally {
            Docker-Checked @('container','rm','-f',$id) | Out-Null
            if (Docker-Checked @('container','ls','-a','--no-trunc','--filter',('id='+$id),'--format','{{.ID}}')) {
                throw 'Owned container cleanup not verified'
            }
            Write-Output 'Owned container removal verified.'
        }
    }
}
if (-not $result) { throw 'No build receipt' }
Write-Output 'PUBLIC_CLI_JUNCTIONS_V1:2/2'
Write-Output $result
