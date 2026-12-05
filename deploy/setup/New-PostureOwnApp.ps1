#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Customer-side, once: registers in your own tenant the app TenantKeep Posture signs in through, in place of the
    shipped TenantKeep app, with the delegated permissions TenantKeep.Posture/app.json lists. With -Services, the
    second one, for Azure, Teams and Power Platform, from app-services.json.
.DESCRIPTION
    For an organisation whose policy allows no third-party multi-tenant app. The registration is single-tenant
    (signInAudience AzureADMyOrg), lives in your tenant only, and is yours to change or delete. It is a public
    client: no secret, no certificate, nothing to leak. Every permission on it is delegated, so a token is always
    the signed-in admin's, bounded by that admin's roles. Nothing about it involves a TenantKeep website: it has no
    web redirect, and admin consent is granted here, through Graph, or in your own Entra admin center.

    A write to the tenant, run by your own administrator, deliberately outside the module: the module itself never
    writes. The script imports the module only to use its rules, so the scopes it registers are held to the same
    definition every sign-in is held to.

    What it does, in order, and only in the tenant -TenantId names:
      1. Reads the manifest's resources: per API, the delegated permissions Posture asks for. app.json's sharedWith
         (what TenantKeep On-Call asks for) is left out: this registration is Posture's alone.
      2. Refuses, before anything is read from or written to the tenant, a permission the module would refuse on a
         token. For the main registration every permission must be a sign-in basic or read-only by its name
         (Test-PostureReadOnlyScope). For the second registration a permission may also be one the module's own
         app-services.json names for that API (user_impersonation for Azure and Teams, User for Power Platform).
      3. Checks the Graph session is in -TenantId and holds Application.ReadWrite.All.
      4. Resolves every permission to its id on the API's service principal in this tenant. One the API does not
         expose is reported and left out; nothing is guessed.
      5. Finds a registration with the same display name. None: creates it (single-tenant, public client with the
         loopback redirect sign-in needs and no web redirect, the resolved permissions, no credentials). One: brings
         its permissions and those settings in line with the manifest, and says which permissions it took off.
         Already in line: changes nothing. More than one: stops and names them. A registration an earlier version
         of this script made carries a web redirect to TenantKeep's consent page; it is taken off, and the script
         says so.
      6. With a Graph session that also holds DelegatedPermissionGrant.ReadWrite.All, grants admin consent through
         Graph (an AllPrincipals grant per API) for what the manifest names, adding to what is already granted.
         Otherwise it prints how to grant it in the Microsoft Entra admin center, and the commands to run it again
         with a session that can.
      7. With -ProfilePath, records the registration's client id in the profile: clientId, or servicesClientId with
         -Services. Start-PostureRun and Resume-PostureRun then sign in through it.

    Running it again after an upgrade brings the registration in line with the new release's manifest. A
    permission it takes off the registration stays granted in this tenant until it is removed. One the manifest
    lists as retired: run deploy/setup/Remove-PostureStaleGrant.ps1 -TenantId <tenant id> -ClientId <this
    registration's id>, or remove it on the enterprise application's Permissions page. Any other (one added by
    hand, say): the Permissions page only, since Remove-PostureStaleGrant.ps1 removes only what is retired.

    A permission step 4 left out (its API has no service principal in the tenant, or exposes no permission of that
    name) is neither registered nor granted; the closing lines name it, and a later run adds it.

    Needs a delegated Graph session in the tenant, as Global Administrator, Cloud Application Administrator or
    Application Administrator (and Privileged Role Administrator or Global Administrator for the consent):
      Connect-MgGraph -TenantId <tenant id> -Scopes Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All -NoWelcome
.PARAMETER TenantId
    The tenant the Graph session must be in. The script refuses any other.
.PARAMETER Services
    Register the second app, for Azure, Teams and Power Platform, from app-services.json.
.PARAMETER AppJsonPath
    The manifest to register from. Default: app.json, or app-services.json with -Services, in the module folder
    beside this script.
.PARAMETER DisplayName
    The registration's name, which is also how a later run of the script finds it. Default: "TenantKeep Posture
    (own registration)", or "TenantKeep Posture for Azure, Teams and Power Platform (own registration)" with
    -Services.
.PARAMETER ProfilePath
    The client's profile.json, to record the client id in. A profile for another tenant is refused.
.EXAMPLE
    Connect-MgGraph -TenantId 00000000-0000-0000-0000-000000000000 -Scopes Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All -NoWelcome
    ./deploy/setup/New-PostureOwnApp.ps1 -TenantId 00000000-0000-0000-0000-000000000000 -ProfilePath ~/tenantkeep/clients/contoso/profile.json

    Registers the main app, grants admin consent through Graph and records clientId in the profile.
.EXAMPLE
    ./deploy/setup/New-PostureOwnApp.ps1 -TenantId 00000000-0000-0000-0000-000000000000 -Services -ProfilePath ~/tenantkeep/clients/contoso/profile.json

    The second app, for Azure, Teams and Power Platform; records servicesClientId.
.EXAMPLE
    ./deploy/setup/New-PostureOwnApp.ps1 -TenantId 00000000-0000-0000-0000-000000000000 -WhatIf

    Shows the registration it would create or the changes it would make, and writes nothing.
#>
[CmdletBinding(SupportsShouldProcess)]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'One-time admin script output is for the console.')]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $TenantId,
    [switch] $Services,
    [string] $AppJsonPath,
    [ValidateLength(1, 120)] [string] $DisplayName,
    [string] $ProfilePath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$graph = 'https://graph.microsoft.com/v1.0'
$app = $(if ($Services) { 'services' } else { 'main' })
if (-not $AppJsonPath) { $AppJsonPath = Join-Path $PSScriptRoot '..' '..' 'TenantKeep.Posture' $(if ($Services) { 'app-services.json' } else { 'app.json' }) }
if (-not $DisplayName) { $DisplayName = $(if ($Services) { 'TenantKeep Posture for Azure, Teams and Power Platform (own registration)' } else { 'TenantKeep Posture (own registration)' }) }
$basics = 'openid', 'profile', 'offline_access', 'email'
function Get-GraphValue { param([string] $Uri) Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HashTable }
function Send-GraphWrite { param([string] $Method, [string] $Uri, [System.Collections.IDictionary] $Body) Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body ($Body | ConvertTo-Json -Depth 10) -ContentType 'application/json' -OutputType HashTable }

# The module's rules, from the module itself: one definition of what a sign-in may carry. A copy already loaded is
# used; otherwise the one beside this script, else the installed one.
$posture = Get-Module -Name TenantKeep.Posture | Select-Object -First 1
if (-not $posture) {
    $beside = Join-Path $PSScriptRoot '..' '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1'
    $posture = $(if (Test-Path -LiteralPath $beside) { Import-Module $beside -PassThru -ErrorAction Stop } else { Import-Module TenantKeep.Posture -PassThru -ErrorAction Stop }) | Select-Object -First 1
}

# 1. The manifest: Posture's own resources only.
$manifestPath = (Resolve-Path -LiteralPath $AppJsonPath).Path
$manifest = & $posture { param($n, $p) Get-PostureAppManifest -Name $n -Path $p } $app $manifestPath
$file = [string]$manifest['file']

# 2. Nothing the module would refuse on a token goes on the registration. Checked before the tenant is touched.
$refused = [System.Collections.Generic.List[string]]::new()
foreach ($resource in @($manifest['resources'])) {
    $scopes = @($resource['scopes'] | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -notin $basics })
    $bad = $(if ($app -eq 'main') { @($scopes | Where-Object { -not (& $posture { param($s) Test-PostureReadOnlyScope -Scope $s } $_) }) }
        else { @(& $posture { param($s, $a) Get-PostureWritePermission -App services -Scope $s -Audience $a } $scopes ([string]$resource['appId'])) })
    foreach ($b in @($bad | Where-Object { $_ })) { $refused.Add("$b on $([string]$resource['label'])") }
}
if ($refused.Count -gt 0) {
    $rule = $(if ($app -eq 'main') { 'The main registration holds only permissions that are read-only by their name.' } else { "The second registration holds only permissions that are read-only by their name, or that the module's app-services.json names for that API." })
    throw "$file asks for $(if ($refused.Count -eq 1) { 'a permission' } else { 'permissions' }) TenantKeep Posture would refuse on a token: $($refused -join ', '). $rule Nothing was read from or written to the tenant."
}

# 3. The session.
$ctx = Get-MgContext
if (-not $ctx) { throw 'Connect-MgGraph first, with Application.ReadWrite.All (see the help).' }
if ([string]$ctx.TenantId -ne $TenantId) { throw "The Graph session is in tenant $($ctx.TenantId); this script only runs in $TenantId. Nothing was changed." }
$held = @($ctx.Scopes)
$canRead = @('Application.ReadWrite.All', 'Application.Read.All', 'Directory.Read.All' | Where-Object { $_ -in $held }).Count -gt 0
if ('Application.ReadWrite.All' -notin $held -and -not ($WhatIfPreference -and $canRead)) { throw 'The Graph session needs Application.ReadWrite.All. Nothing was changed.' }

# 4. Permission names to ids, per API, from the service principals in this tenant.
$required = [System.Collections.Generic.List[hashtable]]::new()
$nameOf = @{}   # "<resourceAppId>/<scope id>" -> "<label> <value>", to say what a rerun takes off
$valueOf = @{}   # "<resourceAppId>/<scope id>" -> "<value>", to tell a permission the manifest retired from one it never named
$leftOut = [System.Collections.Generic.List[string]]::new()   # what step 4 could not register, for the closing lines
$wantedScopes = [ordered]@{}   # resourceAppId -> the values registered, for the consent grant
foreach ($resource in @($manifest['resources'])) {
    $resourceAppId = [string]$resource['appId']
    $label = [string]$resource['label']
    $sps = @((Get-GraphValue "$graph/servicePrincipals?`$filter=appId eq '$resourceAppId'&`$select=id,displayName,oauth2PermissionScopes").value)
    if ($sps.Count -eq 0) {
        Write-Warning "$label ($resourceAppId) has no service principal in this tenant, so its permissions are left out. A later run of the script adds them once it has one."
        $leftOut.Add("$label (every permission: no service principal in this tenant)")
        continue
    }
    $exposed = @{}
    foreach ($s in @($sps[0].oauth2PermissionScopes)) {
        $exposed[[string]$s.value] = [string]$s.id
        $nameOf["$resourceAppId/$([string]$s.id)"] = "$label $([string]$s.value)"
        $valueOf["$resourceAppId/$([string]$s.id)".ToLowerInvariant()] = [string]$s.value
    }
    $access = [System.Collections.Generic.List[hashtable]]::new()
    $values = [System.Collections.Generic.List[string]]::new()
    foreach ($value in @($resource['scopes'] | ForEach-Object { [string]$_ })) {
        if ($exposed.ContainsKey($value)) { $access.Add(@{ id = $exposed[$value]; type = 'Scope' }); $values.Add($value) }
        elseif ($value -notin $basics) { Write-Warning "$label exposes no delegated permission '$value' in this tenant; left out (verify the name)."; $leftOut.Add("$label $value") }
        else { Write-Warning "$label exposes no delegated permission '$value' in this tenant; left out (verify the name)." }
    }
    if ($access.Count -gt 0) { $required.Add(@{ resourceAppId = $resourceAppId; resourceAccess = @($access) }); $wantedScopes[$resourceAppId] = @{ label = $label; scopes = @($values) } }
}

$fields = [ordered]@{
    displayName            = $DisplayName
    signInAudience         = 'AzureADMyOrg'
    isFallbackPublicClient = $true
    publicClient           = @{ redirectUris = @([string]$manifest['redirectUri']) }
    # No web redirect: the shipped app's consent page is on TenantKeep's website, and an organisation that registers
    # its own app grants consent in its own tenant. An empty list also takes off one an earlier version added.
    web                    = @{ redirectUris = @(); implicitGrantSettings = @{ enableAccessTokenIssuance = $false; enableIdTokenIssuance = $false } }
    requiredResourceAccess = @($required)
    notes                  = "TenantKeep Posture's sign-in, registered by this organisation from $file with deploy/setup/New-PostureOwnApp.ps1. Single-tenant public client: delegated permissions only, no secret or certificate. Delete it to stop every sign-in through it."
}
Write-Host "Registration: $DisplayName"
Write-Host '  Single-tenant (this organisation only), public client, no secret or certificate.'
Write-Host "  Sign-in redirect $($fields.publicClient.redirectUris -join ', ') (this computer only); no web redirect, and no website in the approval."
foreach ($key in @($wantedScopes.Keys)) { Write-Host "  $($wantedScopes[$key].label), delegated: $($wantedScopes[$key].scopes -join ', ')" }

# 5. Create, update or leave as it is.
$escaped = $DisplayName -replace "'", "''"
$select = 'id,appId,displayName,signInAudience,isFallbackPublicClient,publicClient,web,requiredResourceAccess,notes,passwordCredentials,keyCredentials'
$found = @((Get-GraphValue "$graph/applications?`$filter=displayName eq '$escaped'&`$select=$select").value)
if ($found.Count -gt 1) { throw "$($found.Count) registrations in this tenant are named '$DisplayName' ($(@($found | ForEach-Object { $_.appId }) -join ', ')). Delete or rename all but one, or pass -DisplayName for another, and run again. Nothing was changed." }
$accessKey = { param($list) @(foreach ($entry in @($list)) { foreach ($a in @($entry.resourceAccess)) { "$([string]$entry.resourceAppId)/$([string]$a.id)/$([string]$a.type)".ToLowerInvariant() } }) | Sort-Object -Unique }
$clientId = ''
$objectId = ''
$patched = $false
if ($found.Count -eq 0) {
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Create the single-tenant public client registration')) {
        $created = Send-GraphWrite POST "$graph/applications" $fields
        $clientId = [string]$created.appId; $objectId = [string]$created.id
        Write-Host "Created: $DisplayName, client id $clientId."
    }
}
else {
    $existing = $found[0]
    $clientId = [string]$existing.appId; $objectId = [string]$existing.id
    $read = { param($o, [string] $k) if ($o -is [System.Collections.IDictionary] -and $o.Contains($k)) { $o[$k] } }
    if (@(& $read $existing 'passwordCredentials').Count -gt 0 -or @(& $read $existing 'keyCredentials').Count -gt 0) {
        Write-Warning "$DisplayName carries a secret or a certificate. TenantKeep Posture never uses one; delete it under Certificates & secrets."
    }
    $have = @(& $accessKey (& $read $existing 'requiredResourceAccess'))
    $want = @(& $accessKey $fields.requiredResourceAccess)
    $dropped = @($have | Where-Object { $_ -notin $want })
    $added = @($want | Where-Object { $_ -notin $have })
    $uris = { param($o) (@(& $read $o 'redirectUris') | Where-Object { $_ } | Sort-Object) -join ' ' }
    $checks = @(
        ($dropped.Count -eq 0 -and $added.Count -eq 0)
        ([string](& $read $existing 'signInAudience') -eq 'AzureADMyOrg')
        ([bool](& $read $existing 'isFallbackPublicClient'))
        ((& $uris (& $read $existing 'publicClient')) -eq (& $uris $fields.publicClient))
        ((& $uris (& $read $existing 'web')) -eq (& $uris $fields.web))
        ([string](& $read $existing 'notes') -eq $fields.notes)
    )
    $same = $checks -notcontains $false
    if ($same) { Write-Host "Found: $DisplayName, client id $clientId. It already matches $file; nothing changed." }
    elseif ($PSCmdlet.ShouldProcess("$DisplayName ($clientId)", "Bring the registration in line with $file")) {
        $null = Send-GraphWrite PATCH "$graph/applications/$objectId" $fields
        $patched = $true
        Write-Host "Updated: $DisplayName, client id $clientId, now matches $file."
        if ($added.Count -gt 0) { Write-Host "  Added: $(@($added | ForEach-Object { $k = ($_ -split '/')[0..1] -join '/'; if ($nameOf.ContainsKey($k)) { $nameOf[$k] } else { $_ } }) -join ', ')." }
    }
    # A web redirect is taken off with the rest: the one an earlier version of this script added pointed at
    # TenantKeep's consent page, which an organisation's own registration has no use for.
    if ($patched -or $WhatIfPreference) {
        foreach ($uri in @(& $read (& $read $existing 'web') 'redirectUris' | Where-Object { $_ })) {
            $why = $(if ([string]$uri -match '^https://tenantkeep\.app/') { ", TenantKeep's consent page, which an earlier version of this script added" } else { '' })
            Write-Host "  $(if ($patched) { 'Removed' } else { 'Would remove' }) the web redirect $uri$why. Your own registration needs no web page: admin consent is granted in this tenant."
        }
    }
    if ($dropped.Count -gt 0) {
        # Remove-PostureStaleGrant.ps1 removes only what the manifest's retired list names (on the same API). For any
        # other permission (one added by hand, an application permission) only the enterprise application's
        # Permissions page removes the grant.
        $retiredKeys = @(foreach ($entry in @($(if ($manifest.Contains('retired')) { $manifest['retired'] }) | Where-Object { $_ })) { foreach ($v in @($entry['scopes'])) { "$([string]$entry['appId'])/$([string]$v)".ToLowerInvariant() } })
        $onList = [System.Collections.Generic.List[string]]::new()
        $offList = [System.Collections.Generic.List[string]]::new()
        foreach ($d in $dropped) {
            $parts = $d -split '/'
            $k = "$($parts[0])/$($parts[1])"
            $name = $(if ($parts[2] -eq 'role') { "an application permission ($($parts[1])) on $($parts[0])" } elseif ($nameOf.ContainsKey($k)) { $nameOf[$k] } else { "permission $($parts[1]) on $($parts[0]), an API $file does not name" })
            $value = $(if ($parts[2] -ne 'role' -and $valueOf.ContainsKey($k.ToLowerInvariant())) { $valueOf[$k.ToLowerInvariant()] } else { '' })
            if ($value -and "$($parts[0])/$value".ToLowerInvariant() -in $retiredKeys) { $onList.Add($name) } else { $offList.Add($name) }
        }
        $verb = $(if ($WhatIfPreference) { 'Would take off' } else { 'Taken off' })
        $them = { param($n) $(if ($n -eq 1) { 'it' } else { 'them' }) }
        if ($onList.Count -gt 0) {
            $stale = "deploy/setup/Remove-PostureStaleGrant.ps1 -TenantId $TenantId -ClientId $clientId$(if ($PSBoundParameters.ContainsKey('AppJsonPath')) { " -AppJsonPath $(& $posture { param($x) ConvertTo-PostureQuotedText -Text $x } $AppJsonPath)" })"
            Write-Warning "$verb the registration, because $file retired $(& $them $onList.Count): $($onList -join ', '). Consent this tenant already granted stays until it is removed: run $stale, or remove $(& $them $onList.Count) on the enterprise application's Permissions page."
        }
        if ($offList.Count -gt 0) {
            Write-Warning "$verb the registration, because $file does not name $(& $them $offList.Count): $($offList -join ', '). Consent this tenant already granted stays until it is removed on the enterprise application's Permissions page; Remove-PostureStaleGrant.ps1 removes only what $file lists as retired."
        }
    }
}

# 6. Admin consent: through Graph when the session can, else the step to take.
$consentGranted = $false
if ($clientId -and 'DelegatedPermissionGrant.ReadWrite.All' -in $held) {
    $sp = @((Get-GraphValue "$graph/servicePrincipals?`$filter=appId eq '$clientId'&`$select=id").value)
    if ($sp.Count -eq 0 -and $PSCmdlet.ShouldProcess($clientId, 'Create the enterprise application (service principal)')) {
        $sp = @(Send-GraphWrite POST "$graph/servicePrincipals" @{ appId = $clientId })
    }
    if ($sp.Count -gt 0) {
        $consentGranted = $true
        foreach ($resourceAppId in @($wantedScopes.Keys)) {
            $resource = @((Get-GraphValue "$graph/servicePrincipals?`$filter=appId eq '$resourceAppId'&`$select=id,displayName").value)
            if ($resource.Count -eq 0) { continue }
            $wanted = @($wantedScopes[$resourceAppId].scopes)
            $grants = @((Get-GraphValue "$graph/oauth2PermissionGrants?`$filter=clientId eq '$($sp[0].id)' and resourceId eq '$($resource[0].id)'").value | Where-Object { $_ -and [string]$_.consentType -eq 'AllPrincipals' })
            $haveGrant = @($(if ($grants.Count -gt 0) { ([string]$grants[0].scope) -split '\s+' }) | Where-Object { $_ })
            $missing = @($wanted | Where-Object { $_ -notin $haveGrant })
            if ($missing.Count -eq 0) { Write-Host "Consent already covers $($wantedScopes[$resourceAppId].label)."; continue }
            $scope = (@($haveGrant) + @($missing) | Select-Object -Unique) -join ' '
            if ($PSCmdlet.ShouldProcess($wantedScopes[$resourceAppId].label, "Grant admin consent for $($missing -join ', ')")) {
                if ($grants.Count -gt 0) { $null = Send-GraphWrite PATCH "$graph/oauth2PermissionGrants/$($grants[0].id)" @{ scope = $scope } }
                else { $null = Send-GraphWrite POST "$graph/oauth2PermissionGrants" @{ clientId = $sp[0].id; consentType = 'AllPrincipals'; resourceId = $resource[0].id; scope = $scope } }
                Write-Host "Admin consent granted on $($wantedScopes[$resourceAppId].label) for $($missing -join ', ')."
            }
            else { $consentGranted = $false }
        }
    }
}

# 7. The profile.
$profileState = ''   # 'named' once the profile names the id, 'would' under -WhatIf
if ($ProfilePath -and $clientId) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProfilePath)   # expands ~ and relative paths
    $field = $(if ($Services) { 'servicesClientId' } else { 'clientId' })
    # Read as the module reads JSON it writes back: a text that looks like a date stays that text (ConvertFrom-Json
    # would turn it into a date and the save would write it in this computer's offset).
    $orgProfile = $(if (Test-Path -LiteralPath $full) { & $posture { param($t) ConvertFrom-PostureJson -Json $t -Depth 20 } (Get-Content -Raw -LiteralPath $full) } else { [ordered]@{ version = 1; tenantId = $TenantId } })
    $profileTenant = [string]$(if ($orgProfile.Contains('tenantId')) { $orgProfile['tenantId'] })
    if ($profileTenant -and $profileTenant -ne $TenantId) { throw "$full is the profile of tenant $profileTenant, not $TenantId; $field was not written. The registration is done: record $clientId in the right profile." }
    if ([string]$(if ($orgProfile.Contains($field)) { $orgProfile[$field] }) -eq $clientId) { Write-Host "$full already names $clientId as $field."; $profileState = 'named' }
    elseif ($PSCmdlet.ShouldProcess($full, "Record $field $clientId")) {
        $orgProfile[$field] = $clientId
        $orgProfile['updatedUtc'] = [datetime]::UtcNow.ToString('o')
        & $posture { param($p, $o) Save-PostureJsonFile -Path $p -InputObject $o -Confirm:$false } $full $orgProfile
        Write-Host "$field $clientId recorded in $full."
        $profileState = 'named'
    }
    elseif ($WhatIfPreference) { $profileState = 'would' }
}

# What is left.
if (-not $clientId) { Write-Host 'Nothing was written.'; return }
Write-Host ''
if ($consentGranted -and $leftOut.Count -eq 0) { Write-Host 'Admin consent: granted through Graph; nothing to do.' }
elseif ($consentGranted) {
    Write-Host 'Admin consent: granted through Graph for what the registration carries.'
    Write-Host "  Left out, so neither registered nor granted: $($leftOut -join ', '). Run this script again once this tenant has them (verify the names); the reads that need them are refused until then."
}
else {
    # In this tenant only: no consent address, and nothing of TenantKeep's in the path.
    $step = & $posture { param($a, $c, $t, $n) Get-PostureOwnConsentStep -App $a -ClientId $c -TenantId $t -DisplayName $n } $app $clientId $TenantId $DisplayName
    $quote = { param($v) & $posture { param($x) ConvertTo-PostureQuotedText -Text $x } $v }
    $rerun = [string]$step.rerun
    if ($PSBoundParameters.ContainsKey('AppJsonPath')) { $rerun += " -AppJsonPath $(& $quote $AppJsonPath)" }
    if ($PSBoundParameters.ContainsKey('DisplayName')) { $rerun += " -DisplayName $(& $quote $DisplayName)" }
    if ($ProfilePath) { $rerun += " -ProfilePath $(& $quote $ProfilePath)" }
    Write-Host 'Admin consent: still to grant, in this tenant. Either:'
    Write-Host '  Run this script again with a Graph session that can grant it, and it grants consent itself:'
    Write-Host "    $($step.connect)"
    Write-Host "    $rerun"
    Write-Host "  Or, $($step.portal)."
}
$flag = $(if ($Services) { '-ServicesClientId' } else { '-ClientId' })
if ($profileState -eq 'named') { Write-Host "Start-PostureRun signs in through it for the client whose profile is $ProfilePath." }
elseif ($profileState -eq 'would') { Write-Host "This run would record $(if ($Services) { 'servicesClientId' } else { 'clientId' }) $clientId in $ProfilePath; Start-PostureRun would then sign in through it for that client." }
elseif ($ProfilePath) { Write-Host "$ProfilePath does not name it. Record it there (New-PostureProfile $flag $clientId), or pass Start-PostureRun $flag $clientId." }
else { Write-Host "Record it in the client's profile (New-PostureProfile $flag $clientId, or run this script again with -ProfilePath), or pass Start-PostureRun $flag $clientId." }
Write-Host 'To remove it: delete the registration in Entra > App registrations. Nothing else is left behind.'
[pscustomobject]@{ ClientId = $clientId; DisplayName = $DisplayName; Manifest = $file; ConsentGranted = $consentGranted; LeftOut = @($leftOut) }
