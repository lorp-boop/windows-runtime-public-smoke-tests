# Host-only read operations, invoked after the hosted workflow and owner checks.
function Initialize-ComputeQuery {
    if ('PublicComputeReadV1' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
public static class PublicComputeReadV1 {
    [DllImport("computecore.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int HcsOpenComputeSystem(string id, uint access, out IntPtr sys);
    [DllImport("computecore.dll", ExactSpelling=true)]
    private static extern void HcsCloseComputeSystem(IntPtr sys);
    [DllImport("computecore.dll", ExactSpelling=true)]
    private static extern IntPtr HcsCreateOperation(IntPtr context, IntPtr callback);
    [DllImport("computecore.dll", ExactSpelling=true)]
    private static extern void HcsCloseOperation(IntPtr operation);
    [DllImport("computecore.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int HcsGetComputeSystemProperties(IntPtr sys, IntPtr operation, string query);
    [DllImport("computecore.dll", ExactSpelling=true)]
    private static extern int HcsWaitForOperationResult(IntPtr operation, uint milliseconds, out IntPtr result);
    [DllImport("ole32.dll", ExactSpelling=true)]
    private static extern void CoTaskMemFree(IntPtr p);

    private static void Check(int hr) {
        if (hr != 0) throw new InvalidOperationException("HCS_READ_UNKNOWN");
    }
    public static string Read(string id) {
        IntPtr sys = IntPtr.Zero, op = IntPtr.Zero, result = IntPtr.Zero;
        try {
            // Access parameter is reserved by HCS and requires GENERIC_ALL.
            // This adapter exports only open, query and close operations.
            Check(HcsOpenComputeSystem(id, 0x10000000u, out sys));
            op = HcsCreateOperation(IntPtr.Zero, IntPtr.Zero);
            if (sys == IntPtr.Zero || op == IntPtr.Zero) throw new InvalidOperationException("HCS_READ_UNKNOWN");
            Check(HcsGetComputeSystemProperties(sys, op, null));
            Check(HcsWaitForOperationResult(op, 4000, out result));
            return Marshal.PtrToStringUni(result);
        } finally {
            if (result != IntPtr.Zero) CoTaskMemFree(result);
            if (op != IntPtr.Zero) HcsCloseOperation(op);
            if (sys != IntPtr.Zero) HcsCloseComputeSystem(sys);
        }
    }
}
'@ | Out-Null
}

function Exact-Guid([object]$Value) {
    $id = [Guid]::Empty
    if (-not [Guid]::TryParseExact([string]$Value,'D',[ref]$id) -or $id -eq [Guid]::Empty) {
        throw 'INVALID_GUID'
    }
    return $id
}

function Has-Property([object]$Object,[string]$Name) {
    return ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name])
}

function Read-PhysicalBoundary([string]$ContainerId) {
    $result = [ordered]@{status='unknown';source='HCS/HNS/HyperV';containerId=$ContainerId;reason='HCS_UNAVAILABLE'}
    try {
        if ($ContainerId -cnotmatch '^[a-f0-9]{64}$') { throw 'INVALID_ID' }
        Initialize-ComputeQuery
        $system = [PublicComputeReadV1]::Read($ContainerId) | ConvertFrom-Json
        if ($system.Id -cne $ContainerId -or $system.SystemType -cne 'Container' -or
            $system.HostingSystemId -cnotmatch '^[a-fA-F0-9][a-fA-F0-9_-]{7,95}$' -or
            $system.HostingSystemId -ceq $ContainerId) { throw 'HCS_OWNER_UNKNOWN' }
        $vmHost = [PublicComputeReadV1]::Read($system.HostingSystemId) | ConvertFrom-Json
        if ($vmHost.Id -cne $system.HostingSystemId -or $vmHost.SystemType -cne 'VirtualMachine') { throw 'HCS_VM_UNKNOWN' }
        $vmId = Exact-Guid $vmHost.RuntimeId

        # A local read of the namespace table supplies only exact Container resource
        # matches. There is no global endpoint or network query and no raw table output.
        $result.reason='HNS_ASSOCIATION_UNKNOWN'
        Import-Module HostNetworkingService -ErrorAction Stop -WarningAction SilentlyContinue -InformationAction SilentlyContinue | Out-Null
        $namespaces = @(HostNetworkingService\Get-HnsNamespace -ErrorAction Stop -WarningAction SilentlyContinue)
        if ($namespaces.Count -lt 1 -or $namespaces.Count -gt 4096) { throw 'HNS_TABLE_UNKNOWN' }
        $matches = @(
            foreach ($ns in $namespaces) {
                if (-not (Has-Property $ns 'Resources')) { throw 'HNS_SCHEMA_UNKNOWN' }
                foreach ($resource in @($ns.Resources | Where-Object { $_.Type -ceq 'Container' })) {
                    if (-not (Has-Property $resource.Data 'Id')) { throw 'HNS_SCHEMA_UNKNOWN' }
                    if ($resource.Data.Id -ceq $ContainerId) { $ns.Id }
                }
            }
        )
        if ($matches.Count -ne 1) { throw 'HNS_OWNER_NOT_UNIQUE' }
        $namespaceId = Exact-Guid $matches[0]
        $scoped = @(HostNetworkingService\Get-HnsNamespace -Id ($namespaceId.ToString('D')) -ErrorAction Stop -WarningAction SilentlyContinue)
        if ($scoped.Count -ne 1 -or (Exact-Guid $scoped[0].Id) -ne $namespaceId -or
            $scoped[0].Type -cnotin @('Guest','GuestDefault') -or -not (Has-Property $scoped[0] 'Resources') -or
            $scoped[0].Resources -isnot [Array]) { throw 'HNS_SCOPE_UNKNOWN' }
        $owned = @($scoped[0].Resources | Where-Object {$_.Type -ceq 'Container'})
        if ($owned.Count -ne 1 -or $owned[0].Data.Id -cne $ContainerId -or
            @($scoped[0].Resources | Where-Object {$_.Type -cnotin @('Container','Endpoint')}).Count) {
            throw 'HNS_SCOPE_UNKNOWN'
        }
        $endpoints = @($scoped[0].Resources | Where-Object {$_.Type -ceq 'Endpoint'})
        if ($endpoints.Count -gt 0) {
            $result.reason='HNS_ENDPOINT_PRESENT'
            # The existence of any endpoint blocks. No endpoint details are read.
            $result.status='attached'
            return $result
        }

        $result.reason='HOST_VNIC_QUERY_UNKNOWN'
        $virtual = @(Hyper-V\Get-VM -Id $vmId -ErrorAction Stop -WarningAction SilentlyContinue)
        if ($virtual.Count -ne 1 -or $virtual[0].Id -ne $vmId -or $virtual[0].State -ne 'Running') {
            throw 'HOST_VM_NOT_VISIBLE'
        }
        $adapters = @(Hyper-V\Get-VMNetworkAdapter -VM $virtual[0] -ErrorAction Stop -WarningAction SilentlyContinue)
        if ($adapters.Count -gt 0) {
            $result.reason='HOST_VNIC_PRESENT'
            $result.status='attached'
            return $result
        }
        $result.status='observed'
        $result.reason='EXACT'
        $result.namespace=$namespaceId.ToString('D')
        $result.vm=$vmId.ToString('D')
        $result.endpointCount=0
        $result.vnicCount=0
        $result.observedAt=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    } catch {
        # Only expose stable labels produced by this adapter, never provider text.
        $known=@('INVALID_ID','INVALID_GUID','HCS_OWNER_UNKNOWN','HCS_VM_UNKNOWN',
            'HNS_TABLE_UNKNOWN','HNS_SCHEMA_UNKNOWN','HNS_OWNER_NOT_UNIQUE',
            'HNS_SCOPE_UNKNOWN','HOST_VM_NOT_VISIBLE')
        if ($_.Exception.Message -cin $known) { $result.reason=$_.Exception.Message }
    }
    return $result
}
