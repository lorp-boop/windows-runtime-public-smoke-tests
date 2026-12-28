$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -notmatch '\\ContainerUser$') { throw 'Unexpected guest identity' }
    $ips=@(Get-NetIPAddress -ErrorAction Stop | ForEach-Object {[Net.IPAddress]::Parse($_.IPAddress)})
    $nonloop=@($ips | Where-Object {-not [Net.IPAddress]::IsLoopback($_) -and -not $_.Equals([Net.IPAddress]::Any) -and -not $_.Equals([Net.IPAddress]::IPv6Any)})
    $linklocal=@($nonloop | Where-Object {$_.IsIPv6LinkLocal -or $_.ToString().StartsWith('169.254.')})
    $defaults=@(Get-NetRoute -ErrorAction Stop | Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')})
    $dns=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {$_.ServerAddresses} | Where-Object {$_ -and -not [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_))})
    $verdict=[ordered]@{
        identityOK=$true;nonLoopbackCount=$nonloop.Count;linkLocalCount=$linklocal.Count
        nonLocalAddressCount=($nonloop.Count-$linklocal.Count);defaultRouteCount=$defaults.Count
        nonLoopbackDnsCount=$dns.Count
    }
    # No outbound sockets, DNS lookups, network configuration, or program imports.
    Write-Output ('PUBLIC_SYNTHETIC_GUEST_NETWORK_V1:'+($verdict|ConvertTo-Json -Compress))
    Start-Sleep -Seconds 15
    exit 0
} catch {
    Write-Output 'PUBLIC_SYNTHETIC_GUEST_NETWORK_UNKNOWN_V1'
    exit 1
}
