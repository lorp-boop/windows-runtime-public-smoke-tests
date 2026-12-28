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
        noBinds=(Test-EmptyCollection $x.HostConfig.Binds)
        noPortBindings=(Test-EmptyCollection $x.HostConfig.PortBindings)
        privilegedOff=($x.HostConfig.Privileged -eq $false)
        publishAllPortsOff=($x.HostConfig.PublishAllPorts -eq $false)
        noCredentialEnv=(@($x.Config.Env | Where-Object {$_ -match '^(GITHUB_|ACTIONS_|RUNNER_|.*TOKEN=|.*PASSWORD=|.*SECRET=)'}).Count -eq 0)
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

$payload = Join-Path $env:RUNNER_TEMP 'cli-public-smoke-data/smoke'
$resolved = (Resolve-Path -LiteralPath $payload).Path
if ($resolved -ine [IO.Path]::GetFullPath($payload) -or
    ((Get-Item -LiteralPath $payload).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid payload path' }
$hash = (Get-FileHash -LiteralPath (Join-Path $payload 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($hash -notmatch '^[a-f0-9]{64}$') { throw 'Invalid payload hash' }
$guest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'hyperv-guest.ps1')
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(('$expectedManifest='''+$hash+''''+[Environment]::NewLine+$guest)))
$name = 'public-security-smoke-'+[Guid]::NewGuid().ToString('N')
$id = $null
$receiptPath = Join-Path $env:RUNNER_TEMP 'cli-public-smoke-data/container-id.txt'
if (Test-Path -LiteralPath $receiptPath) { throw 'Stale owned container receipt' }
function Get-OwnedContainer {
    return (Docker-Checked @('container','inspect',$id) | ConvertFrom-Json)[0]
}
try {
    $created = Docker-Checked @('create','--pull','never','--isolation','hyperv','--network','none',
        '--user','ContainerUser','--name',$name,'--entrypoint','powershell.exe',$ref,
        '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$enc)
    $id = (@($created) | Select-Object -Last 1).Trim()
    if ($id -notmatch '^[0-9a-f]{64}$') { throw 'Invalid owned container identity' }
    [IO.File]::WriteAllText($receiptPath,$id)
    $before = Get-OwnedContainer
    Verify-Container $before
    if ($before.Id -cne $id -or $before.Image -cne $image.Id -or $before.State.Status -cne 'created') {
        throw 'Container not stopped at copy time'
    }
    Docker-Checked @('cp',$payload,($id+':C:/')) | Out-Null
    $ready = Get-OwnedContainer
    Verify-Container $ready
    if ($ready.Id -cne $id -or $ready.Image -cne $image.Id -or $ready.State.Status -cne 'created') {
        throw 'Post-copy container identity or state mismatch'
    }
    Docker-Checked @('start',$id) | Out-Null
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $after = Get-OwnedContainer
        if (-not $after.State.Running) { break }
        if ($deadline.Elapsed.TotalSeconds -gt 180) { throw 'Public smoke wall-time limit' }
        Start-Sleep -Milliseconds 500
    } while ($true)
    Verify-Container $after
    if ($after.Id -cne $id -or $after.Image -cne $image.Id -or $after.State.Status -cne 'exited') {throw 'Public guest identity/state mismatch'}
    $logs = @(Docker-Checked @('logs',$id))
    if($after.State.ExitCode -ne 0){
        $tags=@($logs|Where-Object {$_ -match '^PUBLIC_RUNTIME_SECURITY_FAILED:(S0[1-9]|startup)$'})
        if($tags.Count -eq 1){Write-Output $tags[0]}
        throw 'Public security smoke stopped; no Harness admission'
    }
    $expectedIds = @(1..9 | ForEach-Object {'S{0:D2}' -f $_})
    $prefix = 'PUBLIC_RUNTIME_SECURITY_RESULT_V1:'
    $pre=@($logs|Where-Object {$_ -ceq 'HYPERV_GUEST_PREFLIGHT_OK_V1'})
    $result=@($logs|Where-Object { $_.StartsWith($prefix,[StringComparison]::Ordinal) })
    if($pre.Count -ne 1 -or $result.Count -ne 1 -or $result[0].Length -gt 384){throw 'Guest receipt missing'}
    $observed=$result[0].Substring($prefix.Length)|ConvertFrom-Json
    if(@($observed.PSObject.Properties).Count -ne 1 -or @($observed.passed).Count -ne 9 -or ($observed.passed -join ',') -cne ($expectedIds -join ',')){throw 'Vector coverage mismatch'}
    Write-Output 'PASS: exact 9 isolated public security compatibility vectors; no Harness admission.'
} finally {
    if ($id -and $id -match '^[0-9a-f]{64}$') {
        try {
            $last = Get-OwnedContainer
            Verify-Container $last
            if ($last.Id -cne $id -or $last.Image -cne $image.Id) { throw 'Post-inspect identity mismatch' }
        } finally {
            Docker-Checked @('container','rm','-f',$id) | Out-Null
            if (Docker-Checked @('container','ls','-a','--no-trunc','--filter',('id='+$id),'--format','{{.ID}}')) {
                throw 'Owned container cleanup not verified'
            }
            Write-Output 'Owned container removal verified.'
        }
    }
}
