
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedManifest)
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
if ((Get-FileHash -LiteralPath $indexPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedManifest) {
    throw 'Guest manifest digest mismatch'
}
$index = Get-Content -Raw -LiteralPath $indexPath | ConvertFrom-Json
$requiredFiles = @('candidate-lock.yaml','compile.cjs','expected-output.json','hyperv-guest.ps1',
    'layout.json','node.exe','placement.cjs','source-index.json','source.zip','template-index.json','templates.zip')
if (@($index.PSObject.Properties).Count -ne $requiredFiles.Count) { throw 'Guest payload manifest count' }
$entries = @(Get-ChildItem -LiteralPath $root -Force)
if ($entries.Count -ne $requiredFiles.Count + 1 -or @($entries | Where-Object {
    $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ($_.Name -cne 'manifest.json' -and $_.Name -cnotin $requiredFiles)
}).Count) { throw 'Unexpected guest payload member' }
foreach ($name in $requiredFiles) {
    $field = $index.PSObject.Properties[$name]
    if (-not $field -or $field.Name -cne $name -or $field.Value -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $field.Value) {
        throw 'Guest sealed payload readback failed'
    }
}

function Get-Inventory([string]$name, [long]$limit) {
    $file = Get-Item -LiteralPath (Join-Path $root $name) -Force
    if ($file.Length -le 0 -or $file.Length -gt $limit -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid inventory file'
    }
    return Get-Content -Raw -Encoding UTF8 -LiteralPath $file.FullName | ConvertFrom-Json
}
function Add-Zip([string]$name, [string]$target, $expected, [long]$aggregate, [long]$entryLimit) {
    if ($expected.Count -lt 1 -or $expected.Count -gt 360000) { throw 'Archive inventory limit' }
    $archive = [IO.Compression.ZipFile]::OpenRead((Join-Path $root $name))
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $prefix = [IO.Path]::GetFullPath($target).TrimEnd('\') + '\'
    $total = 0L
    $buf = New-Object byte[] 1048576
    try {
        if ($archive.Entries.Count -ne $expected.Count) { throw 'Archive member count' }
        foreach ($entry in $archive.Entries) {
            $rel = $entry.FullName
            if ($rel.Length -gt 512 -or $rel -match '[:\\<>"|?*\x00-\x1f\x7f-\x9f]' -or
                -not $expected.ContainsKey($rel) -or -not $seen.Add($rel.Normalize([Text.NormalizationForm]::FormC))) {
                throw 'Unexpected archive member'
            }
            foreach ($part in $rel.Split('/')) {
                if (-not $part -or $part -eq '.' -or $part -eq '..' -or $part -match '[. ]$' -or
                    $part -match '^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00B9\u00B2\u00B3])(?:\s*\.|$)' -or
                    $part -in @('node_modules','.git')) { throw 'Invalid Windows member path' }
            }
            $meta = $expected[$rel]
            $dest = [IO.Path]::GetFullPath((Join-Path $target ($rel.Replace('/','\'))))
            if (-not $dest.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
                $entry.Length -ne [long]$meta.size -or $entry.Length -gt $entryLimit) { throw 'Archive member bounds' }
            $kind = ($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($kind -notin @(0,0x8000) -or ($entry.ExternalAttributes -band 0x410)) { throw 'Archive member type' }
            $total += $entry.Length
            if ($total -gt $aggregate) { throw 'Archive inflation limit' }
            # The root is newly created by this guest and entries can only create regular files.
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            $inputStream = $entry.Open()
            try {
                $outputStream = [IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $size = 0L
                try {
                    while (($count = $inputStream.Read($buf,0,$buf.Length)) -gt 0) {
                        $size += $count
                        if ($size -gt $entry.Length) { throw 'Archive member read limit' }
                        $outputStream.Write($buf,0,$count)
                    }
                } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
            if ($size -ne $entry.Length -or $meta.sha256 -cnotmatch '^[a-f0-9]{64}$' -or
                (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $meta.sha256) {
                throw 'Archive member readback'
            }
        }
        if ($seen.Count -ne $expected.Count) { throw 'Archive member inventory' }
    } finally { $archive.Dispose() }
    return $total
}
function Run-Node([string[]]$Arguments) {
    $text = @(& (Join-Path $root 'node.exe') @Arguments 2>&1 | ForEach-Object {[string]$_})
    return @{code=$LASTEXITCODE; text=$text}
}
$phase = 'EXTRACT'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $owner = Join-Path $temp ('cli-build-'+[Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $owner) { throw 'Unexpected work slot' }
    $null = New-Item -ItemType Directory -Path $owner
    if ((Get-Item -LiteralPath $owner -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid owner directory' }
    $phase = 'ENVIRONMENT'
    $allowed = @('SystemRoot','windir','ComSpec','PATHEXT','SystemDrive','USERNAME','USERDOMAIN','OS','PROCESSOR_ARCHITECTURE','NUMBER_OF_PROCESSORS')
    foreach ($name in @(Get-ChildItem Env: | ForEach-Object Name)) {
        if ($name -notin $allowed) { Remove-Item -LiteralPath ('Env:'+$name) -ErrorAction Stop }
    }
    $env:PATH = (Join-Path $env:SystemRoot 'System32') + ';' + $env:SystemRoot
    $env:TEMP = $temp
    $env:TMP = $temp
    $env:USERPROFILE = $owner
    $env:HOME = $owner
    $env:NODE_DISABLE_COMPILE_CACHE = '1'
    $env:PUBLIC_CLI_GUEST_PREFLIGHT = 'VERIFIED'
    Write-Output 'HYPERV_GUEST_PREFLIGHT_OK_V1'

    $phase = 'JUNCTION'
    $placeScript = Join-Path $root 'placement.cjs'
    $junctions = Run-Node @($placeScript,'probe',$owner)
    if ($junctions.code -ne 0 -or $junctions.text.Count -ne 1 -or
        $junctions.text[0] -cne 'PUBLIC_CLI_JUNCTIONS_V1:2/2') {
        throw 'Public junction fixture failed'
    }
    Write-Output $junctions.text[0]

    $phase = 'EXTRACT'
    $source = Join-Path $owner 'source'
    $templates = Join-Path $owner 'templates'
    $null = [IO.Directory]::CreateDirectory($source)
    $null = [IO.Directory]::CreateDirectory($templates)
    $sourceRaw = Get-Inventory 'source-index.json' 8MB
    $sourceIndex = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($item in $sourceRaw.PSObject.Properties) { $sourceIndex.Add($item.Name,$item.Value) }
    if ($sourceIndex.Count -ne 26549 -or (Add-Zip 'source.zip' $source $sourceIndex 199272986 2MB) -ne 199272986) {
        throw 'Source oracle'
    }
    $templateRaw = Get-Inventory 'template-index.json' 96MB
    $templateIndex = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $folders = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($group in $templateRaw.PSObject.Properties) {
        if ($group.Name -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid template name' }
        $folder = $group.Value.folder
        if ($folder -cnotmatch '^t[0-9]{4}$' -or -not $folders.Add($folder)) { throw 'Invalid template folder' }
        foreach ($item in $group.Value.files.PSObject.Properties) { $templateIndex.Add(($folder+'/'+$item.Name),$item.Value) }
    }
    $null = Add-Zip 'templates.zip' $templates $templateIndex 2GB 185900032
    $lock = Join-Path $owner 'candidate-lock.yaml'
    [IO.File]::Copy((Join-Path $root 'candidate-lock.yaml'),$lock,$false)

    $phase = 'PLACEMENT'
    $created = Run-Node @($placeScript,'create',$owner)
    if ($created.code -ne 0 -or $created.text.Count -ne 1 -or
        $created.text[0] -cnotmatch '^PUBLIC_CLI_PLACEMENT_V1:\{"mode":"create","placements":\d+,"templates":\d+,"edges":\d+\}$') {
        if ($created.text.Count -eq 1 -and $created.text[0] -cmatch '^PUBLIC_CLI_PLACEMENT_FAILED_V1:[A-Z_]{1,32}$') {
            Write-Output $created.text[0]
        }
        throw 'Placement rejected'
    }
    Write-Output $created.text[0]

    $phase = 'COMPILE'
    $compiled = Run-Node @((Join-Path $root 'compile.cjs'),$source,(Join-Path $root 'source-index.json'))
    if ($compiled.code -ne 0 -or $compiled.text.Count -ne 1 -or
        $compiled.text[0] -cnotmatch '^PUBLIC_CLI_COMPILE_RESULT_V1:\{"contributors":56,"products":280,"cliProjects":89,"bundles":\{"bin\.js":"[a-f0-9]{64}","profile-boot\.js":"[a-f0-9]{64}"\}\}$') {
        if ($compiled.text.Count -eq 1 -and $compiled.text[0].Length -le 350 -and
            $compiled.text[0] -cmatch '^PUBLIC_CLI_COMPILE_FAILED_V1:\{"phase":"(?:ADMISSION|SOURCE|TOOLS|TYPERT|PRODUCTS|TSC|BUNDLE)"(?:,"exit":(?:\d+|null),"timeout":(?:true|false),"missingModule":(?:true|false),"typertAnalysis":(?:true|false),"tsCodes":\[(?:"TS\d{4,5}"(?:,"TS\d{4,5}")*)?\])?\}$') {
            Write-Output $compiled.text[0]
        }
        throw 'Compile failed'
    }

    $phase = 'POST_READBACK'
    $verified = Run-Node @($placeScript,'verify',$owner)
    if ($verified.code -ne 0 -or $verified.text.Count -ne 1 -or
        $verified.text[0] -cne $created.text[0].Replace('"mode":"create"','"mode":"verify"')) {
        throw 'Post-build dependency verification failed'
    }
    foreach ($name in $requiredFiles) {
        if ((Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $index.PSObject.Properties[$name].Value) {
            throw 'Sealed payload changed'
        }
    }
    Write-Output $verified.text[0]
    Write-Output $compiled.text[0]
} catch {
    Write-Output ('PUBLIC_CLI_GUEST_FAILED_V1:'+$phase)
    exit 1
}
