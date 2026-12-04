[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Server,
    [Parameter(Mandatory)] [string] $Domain,
    [Parameter(Mandatory)] [string[]] $ApprovedOrganizationalUnit,
    [Parameter(Mandatory)] [string] $OutputFile,
    [switch] $Authorized,
    [switch] $IncludeDefaultPasswordPolicy
)

$ErrorActionPreference = 'Stop'
if (-not $Authorized) { throw 'Explicit authorization is required before querying a directory.' }
$fqdn = '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
if ($Domain -notmatch $fqdn -or $Server -notmatch $fqdn -or -not $Server.EndsWith(".$Domain", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Specify the approved DNS domain and a controller FQDN in that domain.'
}
$domainRoot = ($Domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
if ($ApprovedOrganizationalUnit.Count -gt 20 -or ($ApprovedOrganizationalUnit | Where-Object {
    $_ -notmatch '^OU=[a-z0-9 _-]+(?:,OU=[a-z0-9 _-]+)*,DC=' -or
    $_ -notmatch ('^(?:OU=[a-z0-9 _-]+,)+' + [regex]::Escape($domainRoot) + '$')
})) { throw 'Use up to 20 simple OU distinguished names in the approved domain.' }
$secret = $env:ADG_EXPORT_SALT
if (-not $secret -or $secret.Length -lt 32) { throw 'Set a private ADG_EXPORT_SALT of at least 32 characters.' }
$hasher = [System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($secret))

function Get-Pseudonym([string] $Value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Value.ToLowerInvariant())
    return ([BitConverter]::ToString($hasher.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant().Substring(0, 24)
}

function Get-Epoch($Value) {
    if ($Value -and [long]$Value -gt 116444736000000000 -and [long]$Value -lt 2650467744000000000) {
        return ([DateTimeOffset]::FromFileTime([long]$Value)).ToUnixTimeSeconds()
    }
    return $null
}

Import-Module ActiveDirectory
$rows = @{}
$nodes = [Collections.Generic.List[object]]::new()
$edges = [Collections.Generic.List[object]]::new()
$policies = [Collections.Generic.List[object]]::new()
$limits = [Collections.Generic.List[string]]::new()
$limits.Add('Windows AD module export. Object names, domain names and SIDs are pseudonymized.')
$limits.Add('Membership only includes links between observed objects. Host controls, ACLs and trusts are unobserved.')
$limits.Add('Replicated lastLogonTimestamp is approximate. An SPN is used as a service account indicator.')
$properties = @('objectSid', 'userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'accountExpires',
    'servicePrincipalName', 'member', 'primaryGroupID', 'groupType', 'operatingSystem', 'operatingSystemVersion')
try {
    foreach ($ou in $ApprovedOrganizationalUnit) {
        $query = @{
            Server = $Server
            SearchBase = $ou
            SearchScope = 'Subtree'
            LDAPFilter = '(|(objectClass=organizationalUnit)(objectClass=user)(objectClass=group))'
            Properties = $properties
            ResultPageSize = 250
            ResultSetSize = 5000
        }
        $result = @(Get-ADObject @query)
        if ($result.Count -ge 5000) { throw 'The object cap was reached. Use a narrower scope.' }
        foreach ($object in $result) {
            if ($object.DistinguishedName -ne $ou -and -not $object.DistinguishedName.EndsWith(",$ou", [StringComparison]::OrdinalIgnoreCase)) {
                throw 'The directory returned an object outside the requested OU.'
            }
            $rows[$object.DistinguishedName] = $object
        }
        if ($rows.Count -ge 5000) { throw 'The object cap was reached. Use a narrower scope.' }
    }
    $domainAlias = "lab-$(Get-Pseudonym $Domain).test"
    $nodes.Add(@{ id = $domainAlias; name = $domainAlias; kind = 'domain' })
    $byDn = @{}
    $bySid = @{}
    foreach ($object in $rows.Values) {
        $dn = $object.DistinguishedName
        $flags = [int]$object.userAccountControl
        $kind = switch ($object.ObjectClass) {
            'organizationalUnit' { 'ou' }
            'group' { 'group' }
            'computer' { if ($flags -band 8192) { 'controller' } else { 'computer' } }
            'user' { if ($object.servicePrincipalName) { 'service' } else { 'user' } }
            default { 'user' }
        }
        $id = Get-Pseudonym $dn
        $node = @{ id = $id; kind = $kind; name = "$kind-$($id.Substring(0, 8))" }
        if ($object.objectSid) {
            $sid = [string]$object.objectSid
            $bySid[$sid] = $node
            if ($sid -match '^S-1-5-21-(\d+-\d+-\d+)-(\d+)$') {
                $alias = Get-Pseudonym $Matches[1]
                $rid = $Matches[2]
                $parts = 0, 8, 16 | ForEach-Object { [Convert]::ToUInt32($alias.Substring($_, 8), 16) }
                $node.sid = "S-1-5-21-$($parts -join '-')-$rid"
            } elseif ($sid -match '^S-1-5-32-\d+$') {
                $node.sid = $sid
            }
        }
        if ($null -ne $object.userAccountControl) {
            $node.enabled = -not [bool]($flags -band 2)
            $node.password_never_expires = [bool]($flags -band 65536)
            $node.password_last_set = Get-Epoch $object.pwdLastSet
            $node.last_logon = Get-Epoch $object.lastLogonTimestamp
            $node.expires = Get-Epoch $object.accountExpires
        }
        if ($object.operatingSystem) { $node.os = [string]$object.operatingSystem }
        if ($object.operatingSystemVersion) { $node.os_version = [string]$object.operatingSystemVersion }
        if ($null -ne $object.groupType) { $node.security_group = [bool]([int]$object.groupType -band [int]::MinValue) }
        $byDn[$dn] = $node
        $nodes.Add($node)
    }
    $seenLinks = @{}
    function Add-Link([string] $From, [string] $To, [string] $Kind, [string] $Evidence) {
        $key = "$From/$To/$Kind"
        if (-not $seenLinks.ContainsKey($key)) {
            if ($edges.Count -ge 20000) { throw 'The relationship cap was reached. Use a narrower scope.' }
            $seenLinks[$key] = $true
            $edges.Add(@{ source = $From; target = $To; kind = $Kind; evidence = $Evidence })
        }
    }
    foreach ($dn in $rows.Keys) {
        $object = $rows[$dn]
        $node = $byDn[$dn]
        $parent = [regex]::Replace($dn, '^(?:\\.|[^,])+?,', '')
        if ($byDn.ContainsKey($parent)) { Add-Link $byDn[$parent].id $node.id 'contains' 'Direct DN parent' }
        elseif ($parent -eq $domainRoot) { Add-Link $domainAlias $node.id 'contains' 'Direct DN parent' }
        if ($node.kind -eq 'group') {
            foreach ($member in $object.member) {
                if ($byDn.ContainsKey($member)) { Add-Link $byDn[$member].id $node.id 'member' 'Group member attribute' }
            }
        }
        if ($object.primaryGroupID -and $object.objectSid) {
            $prefix = ([string]$object.objectSid) -replace '-\d+$', ''
            $group = $bySid["$prefix-$($object.primaryGroupID)"]
            if ($group -and $group.kind -eq 'group') { Add-Link $node.id $group.id 'member' 'primaryGroupID and group SID' }
        }
    }
    if ($IncludeDefaultPasswordPolicy) {
        $policy = Get-ADDefaultDomainPasswordPolicy -Identity $domainRoot -Server $Server
        $policies.Add(@{ name = 'Default domain policy'; min_length = $policy.MinPasswordLength
            complexity = $policy.ComplexityEnabled; history = $policy.PasswordHistoryCount
            min_age_days = $policy.MinPasswordAge.TotalDays; max_age_days = $policy.MaxPasswordAge.TotalDays
            lockout_threshold = $policy.LockoutThreshold; lockout_minutes = $policy.LockoutDuration.TotalMinutes })
    }
    $snapshot = @{ schema_version = 1; domain = $domainAlias; synthetic = $false
        nodes = @($nodes.ToArray()); edges = @($edges.ToArray()); policies = @($policies.ToArray())
        limitations = @($limits.ToArray()); membership_complete = $false }
    $json = $snapshot | ConvertTo-Json -Depth 8
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    Write-Output "Wrote a pseudonymized snapshot to $path"
} finally {
    $hasher.Dispose()
}
