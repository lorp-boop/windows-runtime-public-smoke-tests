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
$addresses=@(Get-NetIPAddress -ErrorAction Stop | Where-Object {
    $a=[Net.IPAddress]::Parse($_.IPAddress)
    -not [Net.IPAddress]::IsLoopback($a) -and -not $a.Equals([Net.IPAddress]::Any) -and -not $a.Equals([Net.IPAddress]::IPv6Any)
})
$defaults=@(Get-NetRoute -ErrorAction Stop | Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')})
$dns=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {$_.ServerAddresses} | Where-Object {$_ -and -not [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_))})
if($addresses.Count -ne 0 -or $defaults.Count -ne 0 -or $dns.Count -ne 0){throw 'Network-none topology not proven'}
$v4=Test-Loop '127.0.0.1'
$v6=Test-Loop '::1'

if (-not $v4 -or -not $v6) { throw 'Guest loopback oracle failed' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -notmatch '\\ContainerUser$') { throw 'Guest token is not ContainerUser' }
$root = 'C:\smoke'
$indexPath = Join-Path $root 'manifest.json'
if ((Get-FileHash -LiteralPath $indexPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedManifest) {
    throw 'Guest manifest digest mismatch'
}
$index = Get-Content -Raw -LiteralPath $indexPath | ConvertFrom-Json
$expectedCount = @($index.PSObject.Properties).Count
if ($expectedCount -lt 1 -or $expectedCount -gt 10000) { throw 'Guest manifest entry limit' }
$pending = [Collections.Generic.Stack[string]]::new()
$pending.Push($root)
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
while ($pending.Count) {
    $nearest = $pending.Pop()
    if ((Get-Item -LiteralPath $nearest -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Guest reparse point' }
    foreach ($item in Get-ChildItem -LiteralPath $nearest -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Guest reparse point' }
        if ($item.PSIsContainer) { $pending.Push($item.FullName); continue }
        $relative = $item.FullName.Substring($root.Length + 1).Replace('\','/')
        if ($relative -ceq 'manifest.json') { continue }
        if (-not $seen.Add($relative)) { throw 'Duplicate guest path' }
        $field = $index.PSObject.Properties[$relative]
        if (-not $field -or $field.Name -cne $relative) { throw 'Unexpected guest path' }
        $observed = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($field.Value -cne $observed) { throw 'Guest payload digest mismatch' }
    }
}
if ($seen.Count -ne $expectedCount -or -not $seen.Contains('node.exe') -or -not $seen.Contains('smoke.cjs')) {
    throw 'Guest inventory incomplete'
}
foreach ($var in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','NODE_OPTIONS','NODE_PATH','DEBUG','NPM_CONFIG_USERCONFIG','NPM_CONFIG_GLOBALCONFIG')) {
    Remove-Item -LiteralPath ('Env:'+$var) -ErrorAction SilentlyContinue
}
$env:NODE_DISABLE_COMPILE_CACHE = '1'
Write-Output 'HYPERV_GUEST_PREFLIGHT_OK_V1'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $work=Join-Path ([IO.Path]::GetTempPath()) ('typert-'+[Guid]::NewGuid().ToString('N'))
    if(Test-Path -LiteralPath $work){throw 'Temp path occupied'}
    $source=Join-Path $work 'source'
    $null=[IO.Directory]::CreateDirectory($source)
    $prefix=[IO.Path]::GetFullPath($source).TrimEnd('\')+'\'
    $raw=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root 'source-index.json') | ConvertFrom-Json
    $dict=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($p in $raw.PSObject.Properties){$dict.Add($p.Name,$p.Value)}
    if($dict.Count -ne 26549){throw 'Source index count'}
    $archive=[IO.Compression.ZipFile]::OpenRead((Join-Path $root 'source.zip'))
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $total=0L
    try {
        if($archive.Entries.Count -ne $dict.Count){throw 'Source ZIP count'}
        foreach($entry in $archive.Entries){
            $rel=$entry.FullName
            if(-not $dict.ContainsKey($rel) -or -not $seen.Add($rel) -or $rel -match '[:\\]' -or ($rel -split '/') -contains '..' -or ($rel -split '/') -contains '.' -or $rel.StartsWith('/')){throw 'Unexpected member'}
            $meta=$dict[$rel];$dest=[IO.Path]::GetFullPath((Join-Path $source ($rel.Replace('/','\'))))
            if(-not $dest.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or $entry.Length -ne [long]$meta.size -or $entry.Length -gt 2MB){throw 'Source member bound'}
            $total+=$entry.Length
            if($total -gt 199272986){throw 'Source aggregate'}
            $in=$entry.Open();$m=[IO.MemoryStream]::new()
            try {$in.CopyTo($m);$bytes=$m.ToArray()} finally{$in.Dispose();$m.Dispose()}
            $sha=[Security.Cryptography.SHA256]::Create()
            try {$hex=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()} finally{$sha.Dispose()}
            if($hex -cne $meta.sha256 -or $bytes.Length -ne $entry.Length){throw 'Source member hash'}
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            $out=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try {$out.Write($bytes,0,$bytes.Length)}finally{$out.Dispose()}
        }
        if($seen.Count -ne 26549 -or $total -ne 199272986){throw 'Source archive mismatch'}
    } finally {$archive.Dispose()}
    $env:TYPERT_SOURCE=$source
} catch {Write-Output 'PUBLIC_TYPERT_FAILED:SOURCE';exit 1}
$child=@(& (Join-Path $root 'node.exe') (Join-Path $root 'smoke.cjs') 2>&1)
$code=$LASTEXITCODE
if($code -ne 0){
    $tag=@($child | ForEach-Object {[string]$_} | Where-Object {$_ -match '^PUBLIC_TYPERT_FAILED:(startup|SOURCE|GEN|TIMEOUT|MEMORY|ANALYSIS|MISSING_EXEC_DEP|OUTPUT)$'})
    if($tag.Count -eq 1){Write-Output $tag[0]}
    exit $code
}
if($child.Count -ne 1 -or $child[0] -isnot [string] -or $child[0] -cne 'PUBLIC_TYPERT_RESULT_V1:{"packages":58,"files":287,"source_original":26549}'){throw 'Unexpected generator result'}
Write-Output $child[0]
