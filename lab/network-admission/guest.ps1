param(
    [Parameter(Mandatory=$true)][ValidateSet('Hold','Release')][string]$Mode,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$Nonce,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]+-1$')][string]$Owner,
    [string]$ExpectedManifest = ''
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function Test-Loop([string]$ip) {
    $address=[System.Net.IPAddress]::Parse($ip)
    $payload=[byte[]](17,42,99)
    $listener=[System.Net.Sockets.TcpListener]::new($address,0)
    $client=$null;$peer=$null
    try {
        $listener.Start()
        $client=[System.Net.Sockets.TcpClient]::new($address.AddressFamily)
        $task=$client.ConnectAsync($address,([System.Net.IPEndPoint]$listener.LocalEndpoint).Port)
        if(-not $task.Wait(2000)){throw 'TCP loopback connect timed out'}
        [void]$task.GetAwaiter().GetResult()
        $accept=$listener.AcceptTcpClientAsync()
        if(-not $accept.Wait(2000)){throw 'TCP loopback accept timed out'}
        $peer=$accept.Result
        $peer.ReceiveTimeout=2000
        $client.GetStream().Write($payload,0,$payload.Length)
        $buf=New-Object byte[] 3
        $n=0
        while($n -lt 3){$read=$peer.GetStream().Read($buf,$n,3-$n);if($read -le 0){throw 'TCP EOF'};$n+=$read}
        if([Convert]::ToBase64String($buf) -ne [Convert]::ToBase64String($payload)){throw 'TCP marker mismatch'}
    } finally {if($peer){$peer.Dispose()};if($client){$client.Dispose()};$listener.Stop()}
    $udp=[System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new($address,0))
    $sender=[System.Net.Sockets.UdpClient]::new($address.AddressFamily)
    try{
        $udp.Client.ReceiveTimeout=2000
        $dest=[System.Net.IPEndPoint]$udp.Client.LocalEndPoint
        if($sender.Send($payload,$payload.Length,$dest) -ne $payload.Length){throw 'UDP send mismatch'}
        $remote=[System.Net.IPEndPoint]::new($address,0)
        $bytes=$udp.Receive([ref]$remote)
        if([Convert]::ToBase64String($bytes) -ne [Convert]::ToBase64String($payload) -or -not [Net.IPAddress]::IsLoopback($remote.Address)){throw 'UDP marker mismatch'}
    }finally{$sender.Dispose();$udp.Dispose()}
    return $true
}

try {
    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($who)
    if ($who.Name -notmatch '\\ContainerUser$' -or
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'IDENTITY' }
    $base = 'C:\admission'
    $file = Join-Path $base 'manifest.json'
    if ((Get-Item -LiteralPath $base -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ROOT' }
    $info = Get-Item -LiteralPath $file -Force
    if ($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $info.Length -lt 1 -or $info.Length -gt 4096) { throw 'MANIFEST' }
    $body = [IO.File]::ReadAllBytes($file)
    $hashAlg = [Security.Cryptography.SHA256]::Create()
    try {
        $manifestSha=([BitConverter]::ToString($hashAlg.ComputeHash($body))).Replace('-','').ToLowerInvariant()
    } finally { $hashAlg.Dispose() }
    $m = [Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if (@($m.PSObject.Properties).Count -ne 8 -or $m.policy -cne 'public-hyperv-none-two-phase-v1' -or
        $m.owner -cne $Owner -or $m.nonce -cne $Nonce -or $m.id -cnotmatch '^[a-f0-9]{64}$' -or
        $m.imageId -cnotmatch '^sha256:[a-f0-9]{64}$' -or
        $m.imageDigest -cne 'sha256:cc15688f7b59064f06dbeeb79b065a5901bd995842606fd12c9ddf0a029f80ee' -or
        $m.action -cne 'synthetic-marker-only' -or $m.expires -lt $now -or $m.expires -gt ($now+100)) {
        throw 'CLAIM'
    }
    $record = [ordered]@{
        policy=$m.policy;id=$m.id;owner=$m.owner;imageId=$m.imageId;imageDigest=$m.imageDigest;nonce=$m.nonce
        action=$m.action;expires=$m.expires;manifestSha=$manifestSha;identity=$true
    }
    if ($Mode -ceq 'Release') {
        if ($ExpectedManifest -cnotmatch '^[a-f0-9]{64}$' -or $ExpectedManifest -cne $manifestSha) {
            throw 'RELEASE_MANIFEST'
        }
        $temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
        if ((Get-Item -LiteralPath $temp -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'GUEST_TEMP' }
        $marker = Join-Path $temp ('public-admission-'+$Nonce+'.txt')
        $out = [IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $out.WriteByte(49) } finally { $out.Dispose() }
        $record.result='SYNTHETIC_ONLY'
        $record.observedAt=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        Write-Output ('PUBLIC_NET_RELEASE_V1:'+($record|ConvertTo-Json -Compress))
        exit 0
    }

    $addresses=@(Get-NetIPAddress -ErrorAction Stop)
    $local=@($addresses | Where-Object { [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_.IPAddress)) })
    if (@($local | Where-Object {$_.IPAddress -eq '127.0.0.1'}).Count -ne 1 -or
        @($local | Where-Object {$_.IPAddress -eq '::1'}).Count -ne 1) { throw 'LOOPBACK_SCHEMA' }
    $interfaces=@($local | ForEach-Object {$_.InterfaceIndex})
    $external=@($addresses | Where-Object { -not [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_.IPAddress)) })
    $routes=@(Get-NetRoute -ErrorAction Stop)
    $dns=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {$_.ServerAddresses} |
        Where-Object {$_ -and -not [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_))})
    $record.network=[ordered]@{
        nonloopback=$external.Count
        defaultRoutes=@($routes | Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')}).Count
        foreignRoutes=@($routes | Where-Object {$_.InterfaceIndex -notin $interfaces}).Count
        nonloopbackDns=$dns.Count
    }
    if (@($record.network.Values | Where-Object {$_ -ne 0}).Count) { throw 'GUEST_TOPOLOGY' }
    $record.loopback4=Test-Loop '127.0.0.1'
    $record.loopback6=Test-Loop '::1'
    $record.observedAt=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Write-Output ('PUBLIC_NET_WAIT_V1:'+($record|ConvertTo-Json -Depth 4 -Compress))
    # Nothing dispatches from the holder. Only a separate, host-approved
    # exact exec can produce the synthetic one-use marker in the same guest.
    while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $m.expires) { Start-Sleep -Milliseconds 250 }
} catch {
    Write-Output 'PUBLIC_NET_GUEST_BLOCKED_V1'
    exit 1
}
