#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Customer-side: takes away from the TenantKeep app, in this tenant, the delegated permissions its published
    manifest (TenantKeep.Posture/app.json) lists as retired, and nothing else. It lists every change first and asks
    before the first one; with -WhatIf it only lists them.
.DESCRIPTION
    Taking a permission off a registration does not take it away from an organisation that already approved it:
    the grant stays in that organisation's directory, and a refresh token for the app can still be redeemed for it.
    When a permission leaves the app, it goes on the manifest's retired list, with the API it is on and the date.
    This script removes the permissions on that list, organisation-wide and per account, so that what the app holds
    in this tenant no longer includes them. The list as of 2026-11-30: Exchange.Manage on Exchange Online and
    AllSites.FullControl on SharePoint (2026-11-20); Graph Sites.Read.All (2026-11-21); the permissions on Azure
    Service Management, the Teams admin API and the Power Platform admin API, which offer no read-only permission and
    are read through a second app (2026-11-23); Graph Group.Read.All and Organization.Read.All, which nothing Posture
    reads needs (2026-11-24); and Graph Reports.Read.All and ReportSettings.Read.All, on the app from 2026-11-29 and
    read by nothing (2026-11-30).

    It never removes a permission because this copy of the manifest does not name it. The app is shared with
    TenantKeep On-Call, and a newer release of either product may ask for a permission this copy has never heard of:
    every such permission is kept. A name the same manifest still names under resources or sharedWith is kept too,
    whatever the retired list says, and so is what signing in needs. A copy of this script from an older release
    therefore removes less than a newer one, never more. A name comes off the list only when the app asks for it
    again; a copy of this script from before then still removes it, so run the copy from the current release.

    A write to the tenant, run by the customer's own administrator, deliberately outside the module: the module
    itself never writes. What it does, in order, and only in the tenant the Graph session is in:
      1. Reads the manifest's retired list: per API, the permissions taken off the app.
      2. Reads the app's delegated permission grants in this tenant, organisation-wide and per account.
      3. Lists every change it would make: for each grant that holds a retired permission, what goes and whether
         the grant keeps its other permissions or, left with none, is deleted. With nothing to change it says so
         and stops there.
      4. Asks once, before the first change (ConfirmImpact is High, so PowerShell asks unless told not to).
         -WhatIf stops after the list. A script that has read the list passes -Confirm:$false.
      5. Makes the changes, reading each grant again just before it changes it, so a permission approved while the
         question waited is kept.
      6. Says what the app holds now. Where the registration itself lives in this tenant, it also says whether the
         registration still lists an API whose every permission was retired.

    It only removes. It never adds a permission, and running it again finds nothing to do. No read of the app is
    lost: every permission Posture and TenantKeep On-Call ask for is kept.

    Needs a delegated Graph session in the tenant, as Global Administrator, Privileged Role Administrator, Cloud
    Application Administrator or Application Administrator:
      Connect-MgGraph -TenantId <tenant id> -Scopes DelegatedPermissionGrant.ReadWrite.All, Application.Read.All -NoWelcome
.PARAMETER TenantId
    The tenant the Graph session must be in. The script refuses any other.
.PARAMETER AppJsonPath
    The manifest whose retired list says what to remove. Default: TenantKeep.Posture/app.json next to this
    repository's module.
.PARAMETER ClientId
    The app id. Default: the one the manifest records.
.EXAMPLE
    ./deploy/setup/Remove-PostureStaleGrant.ps1 -TenantId <tenant id> -WhatIf

    Lists what would be removed and changes nothing.
.EXAMPLE
    ./deploy/setup/Remove-PostureStaleGrant.ps1 -TenantId <tenant id>

    Lists what would be removed, asks, and removes it when the answer is Yes.
.EXAMPLE
    ./deploy/setup/Remove-PostureStaleGrant.ps1 -TenantId <tenant id> -Confirm:$false

    For a script that has already read the list: removes it without asking.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'One-time admin script output is for the console.')]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F-]{36}$')] [string] $TenantId,
    [string] $AppJsonPath = (Join-Path $PSScriptRoot '..' '..' 'TenantKeep.Posture' 'app.json'),
    [ValidatePattern('^[0-9a-fA-F-]{36}$')] [string] $ClientId
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$graph = 'https://graph.microsoft.com/v1.0'
$graphAppId = '00000003-0000-0000-c000-000000000000'
# What signing in needs. These carry no access to data and are never removed from Microsoft Graph, whatever a list says.
$signInBasics = 'openid', 'profile', 'offline_access', 'email', 'User.Read'
function Get-GraphList {
    param([string] $Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable
        if ($page -is [System.Collections.IDictionary] -and $page.Contains('value')) { foreach ($item in @($page['value'])) { if ($item) { $items.Add($item) } } }
        elseif ($page) { $items.Add($page) }
        $Uri = [string]$(if ($page -is [System.Collections.IDictionary] -and $page.Contains('@odata.nextLink')) { $page['@odata.nextLink'] })
    }
    return $items.ToArray()
}
$nameSet = { , [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }

$ctx = Get-MgContext
if (-not $ctx) { throw 'Connect-MgGraph first (see the help for the scopes).' }
if ([string]$ctx.TenantId -ne $TenantId) { throw "The Graph session is in tenant $($ctx.TenantId); this script only runs in $TenantId." }
if ('DelegatedPermissionGrant.ReadWrite.All' -notin @($ctx.Scopes)) { throw 'The Graph session needs DelegatedPermissionGrant.ReadWrite.All, which is what removes a grant.' }
# Reading the app and the APIs: any one of these will do, so a session opened for the registration script works too.
if (@('Application.Read.All', 'Application.ReadWrite.All', 'Directory.Read.All', 'Directory.ReadWrite.All' | Where-Object { $_ -in @($ctx.Scopes) }).Count -eq 0) { throw 'The Graph session needs Application.Read.All.' }

# 1. What the manifest retired, per API, less anything it still names there.
$manifestPath = (Resolve-Path -LiteralPath $AppJsonPath).Path
$manifestFile = Split-Path $manifestPath -Leaf
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
$name = [string]$manifest['displayName']
if (-not $ClientId) { $ClientId = [string]$manifest['clientId'] }
if (-not $ClientId) { throw "$manifestFile carries no clientId. Pass -ClientId." }
$named = @{}
$shared = @($(if ($manifest.ContainsKey('sharedWith')) { $manifest['sharedWith'] }) | Where-Object { $_ })
foreach ($resource in @($manifest['resources']) + @($shared | ForEach-Object { $_['resources'] })) {
    $key = ([string]$resource['appId']).ToLowerInvariant()
    if (-not $named.ContainsKey($key)) { $named[$key] = & $nameSet }
    foreach ($value in @($resource['scopes'])) { $null = $named[$key].Add([string]$value) }
}
if (-not $named.ContainsKey($graphAppId)) { $named[$graphAppId] = & $nameSet }
foreach ($value in $signInBasics) { $null = $named[$graphAppId].Add($value) }
$retired = @{}
foreach ($entry in @($(if ($manifest.ContainsKey('retired')) { $manifest['retired'] }) | Where-Object { $_ })) {
    $key = ([string]$entry['appId']).ToLowerInvariant()
    if (-not $key) { continue }
    if (-not $retired.ContainsKey($key)) { $retired[$key] = & $nameSet }
    foreach ($value in @($entry['scopes'])) { if ($value -and -not ($named.ContainsKey($key) -and $named[$key].Contains([string]$value))) { $null = $retired[$key].Add([string]$value) } }
}
if (@($retired.get_Values() | Where-Object { $_.Count -gt 0 }).Count -eq 0) { Write-Host "$manifestFile lists no permission as retired: there is nothing to remove."; return }
# The retired names a grant holds, on the API it is for. Call it inside @(): an empty answer comes back as nothing.
$retiredIn = {
    param([string] $AppId, [string] $Scope)
    @(([string]$Scope) -split '\s+' | Where-Object { $_ -and $AppId -and $retired.ContainsKey($AppId) -and $retired[$AppId].Contains($_) })
}

# 2. The app and its grants in this tenant.
$sp = @(Get-GraphList "$graph/servicePrincipals?`$filter=appId eq '$ClientId'&`$select=id,displayName")
if ($sp.Count -eq 0) { Write-Host "$name ($ClientId) is not in this tenant: there is nothing to remove."; return }
$spId = [string]$sp[0]['id']
$grants = @(Get-GraphList "$graph/oauth2PermissionGrants?`$filter=clientId eq '$spId'")
$apiOf = @{}
$api = {
    param([string] $ResourceId)
    if (-not $apiOf.ContainsKey($ResourceId)) {
        $r = @(Get-GraphList "$graph/servicePrincipals/$($ResourceId)?`$select=appId,displayName")
        $apiOf[$ResourceId] = $(if ($r.Count -gt 0) { @{ appId = ([string]$r[0]['appId']).ToLowerInvariant(); name = [string]$r[0]['displayName'] } } else { @{ appId = ''; name = "an API this tenant no longer has ($ResourceId)" } })
    }
    $apiOf[$ResourceId]
}

# 3. Every change, listed before any is made.
$plan = [System.Collections.Generic.List[hashtable]]::new()
$final = [ordered]@{}
foreach ($grant in $grants) {
    $on = & $api ([string]$grant['resourceId'])
    $have = @(([string]$grant['scope']) -split '\s+' | Where-Object { $_ })
    $final[[string]$grant['id']] = @{ api = $on.name; appId = $on.appId; scopes = $have }
    $drop = @(& $retiredIn $on.appId ([string]$grant['scope']))
    if ($drop.Count -eq 0) { continue }
    $whom = $(if ([string]$grant['consentType'] -eq 'AllPrincipals') { 'the organisation' } else { "one account (object id $([string]$grant['principalId']))" })
    $plan.Add(@{ id = [string]$grant['id']; on = $on; target = "$($on.name), granted for $whom"; drop = $drop; left = ($have.Count - $drop.Count) })
}
$total = [int](@($plan | ForEach-Object { $_.drop.Count }) + 0 | Measure-Object -Sum).Sum
$removed = 0
if ($total -gt 0) {
    Write-Host "In tenant $TenantId, $name holds $total $(if ($total -eq 1) { 'permission' } else { 'permissions' }) that $manifestFile lists as retired. The changes:"
    foreach ($p in $plan) {
        $then = $(if ($p.left -gt 0) { "the grant keeps its other $($p.left) $(if ($p.left -eq 1) { 'permission' } else { 'permissions' })" } else { 'the grant is then empty and is deleted' })
        Write-Host "  $($p.target): remove $($p.drop -join ', '); $then"
    }
    Write-Host 'Every other permission stays, including any this copy of the manifest does not know.'

    # 4. One question before the first change.
    if ($PSCmdlet.ShouldProcess("$name ($ClientId) in tenant $TenantId", "Remove the $total retired $(if ($total -eq 1) { 'permission' } else { 'permissions' }) listed above")) {
        # 5. Each grant is read again just before it is changed: what was approved while the question waited stays.
        foreach ($p in $plan) {
            $now = $null
            try { $now = Invoke-MgGraphRequest -Method GET -Uri "$graph/oauth2PermissionGrants/$($p.id)" -OutputType HashTable }
            catch { if ([string]$_.Exception.Message -notmatch '404|NotFound|ResourceNotFound') { throw } }
            if (-not $now) { $final.Remove($p.id); Write-Host "Already gone: $($p.target)"; continue }
            $have = @(([string]$now['scope']) -split '\s+' | Where-Object { $_ })
            $drop = @(& $retiredIn $p.on.appId ([string]$now['scope']))
            $keep = @($have | Where-Object { $_ -notin $drop })
            $final[$p.id] = @{ api = $p.on.name; appId = $p.on.appId; scopes = $have }
            if ($drop.Count -eq 0) { continue }
            if ($keep.Count -eq 0) { $null = Invoke-MgGraphRequest -Method DELETE -Uri "$graph/oauth2PermissionGrants/$($p.id)"; $final.Remove($p.id) }
            else { $null = Invoke-MgGraphRequest -Method PATCH -Uri "$graph/oauth2PermissionGrants/$($p.id)" -Body (@{ scope = ($keep -join ' ') } | ConvertTo-Json) -ContentType 'application/json'; $final[$p.id] = @{ api = $p.on.name; appId = $p.on.appId; scopes = $keep } }
            Write-Host "Removed from $($p.target): $($drop -join ', ')"
            $removed += $drop.Count
        }
    }
    else { Write-Host 'Nothing was changed.' }
}
# What is still granted of the retired names: all of them when the answer was No or under -WhatIf.
$pending = [int](@($final.get_Values() | ForEach-Object { @(& $retiredIn $_.appId ($_.scopes -join ' ')).Count }) + 0 | Measure-Object -Sum).Sum

# 6. What the app holds now, and the verdict.
$holds = [ordered]@{}
foreach ($g in $final.get_Values()) {
    if (-not $holds.Contains($g.api)) { $holds[$g.api] = & $nameSet }
    foreach ($value in $g.scopes) { $null = $holds[$g.api].Add($value) }
}
Write-Host ''
if ($holds.get_Count() -eq 0) { Write-Host "$name holds no delegated permission in this tenant." }
else {
    Write-Host "$name holds in this tenant:"
    foreach ($apiName in $holds.get_Keys()) {
        $values = @($holds[$apiName] | Sort-Object)
        Write-Host ("  {0}: {1}" -f $apiName, $(if ($values.Count -le 6) { $values -join ', ' } else { "$($values.Count) permissions" }))
    }
}
# The registration itself, where it lives in this tenant: an API it still lists whose every permission was retired.
# An API no list names is left alone, as a newer release may have added it.
$registration = @(Get-GraphList "$graph/applications?`$filter=appId eq '$ClientId'&`$select=id,requiredResourceAccess")
$listed = @($registration | ForEach-Object { $_['requiredResourceAccess'] } | Where-Object { $_ } | ForEach-Object { ([string]$_['resourceAppId']).ToLowerInvariant() })
$extra = @($listed | Where-Object { $retired.ContainsKey($_) -and -not $named.ContainsKey($_) })
if ($extra.Count -gt 0) { Write-Warning "The registration still lists $($extra.Count) $(if ($extra.Count -eq 1) { 'API' } else { 'APIs' }) whose every permission $manifestFile retired ($($extra -join ', ')). Run deploy/setup/New-PostureClientApp.ps1 to bring the registration in line." }

if ($pending -gt 0) { Write-Host "Not clean yet: $pending retired $(if ($pending -eq 1) { 'permission is' } else { 'permissions are' }) still granted. Run again $(if ($WhatIfPreference) { 'without -WhatIf' } else { 'and answer Yes' }) to remove $(if ($pending -eq 1) { 'it' } else { 'them' })." -ForegroundColor Yellow }
elseif ($extra.Count -gt 0) { Write-Host "The grants in this tenant are clean$(if ($removed -gt 0) { " ($removed $(if ($removed -eq 1) { 'permission' } else { 'permissions' }) removed)" }); the registration is not yet." -ForegroundColor Yellow }
else { Write-Host "Clean: in tenant $TenantId, $name holds no permission $manifestFile lists as retired$(if ($removed -gt 0) { " ($removed $(if ($removed -eq 1) { 'permission' } else { 'permissions' }) removed)" })." -ForegroundColor Green }
