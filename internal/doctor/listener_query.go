package doctor

// The query text is platform-neutral so tests on any OS can check that every
// field the Go decoder validates is actually emitted. Only Windows runs it.

// Keep the ActiveStore rule and its associated filters together. Fetch each
// filter collection once in bulk (per-rule filter cmdlets cost tens of
// milliseconds each and exceed the timeout on large rule sets) and join to
// rules by InstanceID. Return even disabled and outbound rows, but spare them
// the filter join. A missing or duplicated filter fails closed.
// Leave classification (including both actions and all statuses) to Go.
const firewallQuery = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$profiles = @(Get-NetConnectionProfile | ForEach-Object { [string]$_.NetworkCategory })
$profilePolicy = @{}
Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
    $profilePolicy[$_.Name] = @{
        Enabled = [string]$_.Enabled
        AllowInboundRules = [string]$_.AllowInboundRules
        AllowLocalFirewallRules = [string]$_.AllowLocalFirewallRules
    }
}
function New-FilterMap($filters) {
    $map = @{}
    foreach ($f in $filters) {
        $id = [string]$f.InstanceID
        if (!$id) { throw 'Firewall filter without InstanceID' }
        if ($map.ContainsKey($id)) { $map[$id] += $f } else { $map[$id] = @($f) }
    }
    return $map
}
function Get-FilterFor($map, $id) {
    if ($id -and $map.ContainsKey($id)) { return @($map[$id]) }
    return @()
}
$portMap = New-FilterMap (Get-NetFirewallPortFilter -PolicyStore ActiveStore)
$appMap = New-FilterMap (Get-NetFirewallApplicationFilter -PolicyStore ActiveStore)
$serviceMap = New-FilterMap (Get-NetFirewallServiceFilter -PolicyStore ActiveStore)
$addressMap = New-FilterMap (Get-NetFirewallAddressFilter -PolicyStore ActiveStore)
$ifaceMap = New-FilterMap (Get-NetFirewallInterfaceFilter -PolicyStore ActiveStore)
$typeMap = New-FilterMap (Get-NetFirewallInterfaceTypeFilter -PolicyStore ActiveStore)
$securityMap = New-FilterMap (Get-NetFirewallSecurityFilter -PolicyStore ActiveStore)
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore | ForEach-Object {
    $rule = $_
    $row = @{
        Enabled = [string]$rule.Enabled
        Direction = [string]$rule.Direction
        Action = [string]$rule.Action
        Profile = $rule.Profile -join ','
        PolicyStoreSourceType = [string]$rule.PolicyStoreSourceType
        PrimaryStatus = [string]$rule.PrimaryStatus
        EnforcementStatus = $rule.EnforcementStatus -join ','
    }
    if ($row.Enabled -ne 'False' -and $row.Direction -ne 'Outbound') {
        $id = [string]$rule.InstanceID
        $port = @(Get-FilterFor $portMap $id)
        $app = @(Get-FilterFor $appMap $id)
        $service = @(Get-FilterFor $serviceMap $id)
        $address = @(Get-FilterFor $addressMap $id)
        $iface = @(Get-FilterFor $ifaceMap $id)
        $type = @(Get-FilterFor $typeMap $id)
        $security = @(Get-FilterFor $securityMap $id)
        if ($security.Count -ne 1 -or $port.Count -ne 1 -or $app.Count -ne 1 -or $service.Count -ne 1 -or
            $address.Count -ne 1 -or $iface.Count -ne 1 -or $type.Count -ne 1) {
            throw 'Unexpected firewall filter count'
        }
        $row.Authentication = [string]$security[0].Authentication
        $row.Encryption = [string]$security[0].Encryption
        $row.LocalUser = [string]$security[0].LocalUser
        $row.RemoteUser = [string]$security[0].RemoteUser
        $row.RemoteMachine = [string]$security[0].RemoteMachine
        $row.Protocol = [string]$port[0].Protocol
        $row.LocalPort = $port[0].LocalPort -join ','
        $row.RemotePort = $port[0].RemotePort -join ','
        $row.DynamicTarget = [string]$port[0].DynamicTarget
        $row.PackageFamilyName = [string]$rule.PackageFamilyName
        $row.LocalAddress = $address[0].LocalAddress -join ','
        $row.RemoteAddress = $address[0].RemoteAddress -join ','
        $row.InterfaceAlias = $iface[0].InterfaceAlias -join ','
        $row.InterfaceType = $type[0].InterfaceType -join ','
        $row.Program = [Environment]::ExpandEnvironmentVariables([string]$app[0].Program)
        $row.Package = [string]$app[0].Package
        if (!$row.Package) { $row.Package = 'Any' }
        $row.Service = [string]$service[0].Service
    }
    [pscustomobject]$row
})
[pscustomobject]@{ Profiles = $profiles; ProfilePolicy = $profilePolicy; Rules = $rules } | ConvertTo-Json -Depth 4 -Compress
`
