# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureAppManifest {
    <#
    .SYNOPSIS
        Reads an app manifest: app.json, the multi-tenant public client every run signs in to; app-services.json
        (-Name services), the second app, for Azure, Teams and Power Platform; or app-sharepoint.json
        (-Name sharepoint), the optional app that alone asks for SharePoint full control.
    .DESCRIPTION
        The files ship inside the module (covered by the integrity manifest) and are also what
        deploy/setup/New-PostureClientApp.ps1 registers from, so the scopes an app asks for and the scopes the module
        requests at run time are one list.

        app.json is shared with TenantKeep On-Call and holds read-only permissions on every API. The three APIs that
        offer no read-only permission are in app-services.json, which Posture alone signs in to.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [ValidateSet('main', 'sharepoint', 'services')] [string] $Name = 'main',
        [string] $Path
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path) { $Path = Join-Path $script:ModuleRoot (@{ main = 'app.json'; sharepoint = 'app-sharepoint.json'; services = 'app-services.json' }[$Name]) }
    if (-not (Test-Path -LiteralPath $Path)) { throw "$(Split-Path $Path -Leaf) not found at $Path; the module folder is incomplete." }
    $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable
    foreach ($key in 'displayName', 'clientId', 'redirectUri', 'consentRedirectUri', 'resources') {
        if (-not $manifest.ContainsKey($key)) { throw "$(Split-Path $Path -Leaf) is missing '$key'." }
    }
    $byName = @{}
    foreach ($r in @($manifest['resources'])) { $byName[[string]$r['name']] = $r }
    $manifest['byName'] = $byName
    $manifest['file'] = Split-Path $Path -Leaf
    return $manifest
}

function Get-PostureResourceApp {
    <#
    .SYNOPSIS
        Which sign-in a resource's token comes from: main (app.json), services (app-services.json: Azure, Teams and
        Power Platform) or sharepoint (app-sharepoint.json).
    .DESCRIPTION
        Graph is always the main sign-in's: the second app names Graph only so that a person can sign in to it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Resource)

    $ErrorActionPreference = 'Stop'
    if ($Resource -eq 'graph') { return 'main' }
    if ($Resource -eq 'sharepoint') { return 'sharepoint' }
    if ((Get-PostureAppManifest -Name services)['byName'].ContainsKey($Resource)) { return 'services' }
    return 'main'
}

function Get-PostureRegistrationRecord {
    <#
    .SYNOPSIS
        Which app registration a sign-in went through, for the run record: @{ clientId; registration; name }, where
        registration is 'shipped' for the one the manifest names (TenantKeep, or TenantKeep Posture for Azure, Teams
        and Power Platform) and 'own' for the organisation's own registration. $null without a client id.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [ValidateSet('main', 'services')] [string] $App,
        [AllowEmptyString()] [string] $ClientId
    )

    $ErrorActionPreference = 'Stop'
    if (-not $ClientId) { return $null }
    $manifest = Get-PostureAppManifest -Name $App
    $shipped = [string]$manifest['clientId'] -and [string]::Equals([string]$manifest['clientId'], $ClientId, [System.StringComparison]::OrdinalIgnoreCase)
    return [ordered]@{ clientId = $ClientId; registration = $(if ($shipped) { 'shipped' } else { 'own' }); name = $(if ($shipped) { [string]$manifest['displayName'] } else { $null }) }
}

function Get-PostureRegistrationGap {
    <#
    .SYNOPSIS
        What a sign-in through the organisation's own registration lacks: each permission the governing manifest
        names for an API that the token the run holds for that API does not carry, with the steps that read with it.
    .DESCRIPTION
        For a run that signs in through a registration of the organisation's own (profile clientId or
        servicesClientId, or -ClientId and -ServicesClientId), which a newer release can outgrow: a permission the
        manifest names that the registration was never given comes back as a refused read, and this says which
        permission it is before then. The shipped apps are approved from the manifest itself and are not compared.
        Only the APIs whose token is in -Token are compared, and only a token whose permissions can be read
        (Get-PostureTokenScope): a token the run did not get, or cannot read, is not known to lack anything, so it
        names nothing. What signing in needs (the basics, and on the second app the resource marked signIn) is left
        out: the sign-in already worked.
    .PARAMETER App
        main (app.json) or services (app-services.json).
    .PARAMETER Token
        The run's tokens by resource name, as the session holds them: @{ graph = @{ accessToken; scope } }.
    .OUTPUTS
        One entry per missing permission: @{ app; resource; label; scope; neededBy }.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [ValidateSet('main', 'services')] [string] $App,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.IDictionary] $Token
    )

    $ErrorActionPreference = 'Stop'
    $basics = 'openid', 'profile', 'offline_access', 'email'
    $manifest = Get-PostureAppManifest -Name $App
    foreach ($resource in @($manifest['resources'])) {
        $name = [string]$resource['name']
        if ($resource.Contains('signIn') -and $resource['signIn']) { continue }
        if (-not $Token.Contains($name) -or -not ($Token[$name] -is [System.Collections.IDictionary])) { continue }
        $held = $Token[$name]
        $seen = Get-PostureTokenScope -AccessToken ([string]$(if ($held.Contains('accessToken')) { $held['accessToken'] })) -ResponseScope ([string]$(if ($held.Contains('scope')) { $held['scope'] }))
        if (-not $seen.read) { continue }
        foreach ($scope in @($resource['scopes'] | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -notin $basics })) {
            # -contains compares without regard to case, as Microsoft treats permission names.
            if ($seen.scopes -contains $scope) { continue }
            [ordered]@{ app = $App; resource = $name; label = [string]$resource['label']; scope = $scope; neededBy = (Get-PostureScopeConsumer -Scope $scope -Resource $name) }
        }
    }
}

function Test-PostureOwnRegistration {
    <#
    .SYNOPSIS
        Whether a client id is a registration of the organisation's own rather than the shipped app the manifest
        names. False for an empty id: a caller that does not know the registration speaks of the shipped one.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [ValidateSet('main', 'services')] [string] $App,
        [AllowEmptyString()] [string] $ClientId
    )

    $ErrorActionPreference = 'Stop'
    $record = Get-PostureRegistrationRecord -App $App -ClientId $ClientId
    return [bool]($record -and $record['registration'] -eq 'own')
}

function Get-PostureSessionClientId {
    <#
    .SYNOPSIS
        The client id the open session signed in through: the main sign-in's, or the second sign-in's with -App
        services. Empty when there is no such sign-in, which callers read as the shipped app.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([ValidateSet('main', 'services')] [string] $App = 'main')

    $session = $script:PostureSession
    if (-not ($session -is [System.Collections.IDictionary])) { return '' }
    $holder = $(if ($App -eq 'main') { $session } elseif ($session.Contains('services') -and $session['services'] -is [System.Collections.IDictionary]) { $session['services'] } else { $null })
    return [string]$(if ($holder -and $holder.Contains('clientId')) { $holder['clientId'] })
}
