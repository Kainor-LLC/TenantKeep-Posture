# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureConsentLink {
    <#
    .SYNOPSIS
        The address where an administrator approves what TenantKeep Posture reads, for the organisation, once.
    .DESCRIPTION
        The link names each permission in the manifest's resources: the ones Posture asks for and no others. The
        main registration (app.json) is shared with TenantKeep On-Call, whose permissions are registered on it too,
        so a link that asked for everything registered (.default, or the older adminconsent address) would have an
        administrator approve On-Call's reads, a LAPS password among them, for a customer who wanted a report.

        -App services gives the link for the second registration (app-services.json), through which Azure, Teams
        and Power Platform are read: those APIs have no read-only permission, so they are kept off the main one,
        which holds read-only permissions only. One link can name the permissions of several APIs; Microsoft's page
        does not say that is allowed, and it showed the approval screen for such links on 2026-11-22 and
        2026-11-23. -Resource gives the link for one API alone.

        A resource a manifest marks optional (Power BI on the main app, Power Platform on the second) is left out
        of that app's link, so a tenant that approved it earlier is not asked again and a customer who does not
        want those checks approves nothing for them. -Optional gives the link that names the optional resources
        and only them. On the second app every link also carries what signing in to it needs (the resource marked
        signIn), so each link is enough alone.

        Only for the shipped apps. An organisation that registered its own (deploy/setup/New-PostureOwnApp.ps1) is
        never sent through a TenantKeep website: its registration has no web redirect, and it grants consent in its
        own admin center (Get-PostureOwnConsentStep). A client id the manifest does not name is therefore refused.
    .PARAMETER TenantId
        The tenant's id or a domain of it. Anything else gives the address for any organisation.
    .PARAMETER App
        main (the default), or services for the second registration.
    .PARAMETER Optional
        The link for the app's optional resources, in place of its main one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string] $ClientId,
        [string] $TenantId,
        [ValidateSet('main', 'services')] [string] $App = 'main',
        [System.Collections.IDictionary] $Manifest,
        [string] $Resource,
        [switch] $Optional
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Manifest) { $Manifest = Get-PostureAppManifest -Name $App }
    $file = [string]$(if ($Manifest.Contains('file')) { $Manifest['file'] } else { 'The manifest' })
    if (-not $ClientId) { $ClientId = [string]$Manifest['clientId'] }
    if (-not $ClientId) { throw "$file carries no client id yet: the registration has not been created (deploy/setup/New-PostureClientApp.ps1)." }
    # The address sends the browser to the manifest's consent page, on TenantKeep's website: right for the shipped
    # app, never for a registration of the organisation's own.
    if (-not [string]::Equals([string]$Manifest['clientId'], $ClientId, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "$ClientId is not the app $file names: an organisation's own registration has no consent link. Its admin consent is granted in the Microsoft Entra admin center (Get-PostureOwnConsentStep)."
    }
    $basics = 'openid', 'profile', 'offline_access'
    $scopes = [System.Collections.Generic.List[string]]::new()
    $named = 0
    foreach ($r in @($Manifest['resources'])) {
        # What signing in to the app needs goes in every link of that app; the rest is chosen by -Resource and -Optional.
        $isSignIn = [bool]($r -is [System.Collections.IDictionary] -and $r.Contains('signIn') -and $r['signIn'])
        if (-not $isSignIn) {
            if ($Resource -and [string]$r['name'] -ne $Resource) { continue }
            $isOptional = [bool]($r -is [System.Collections.IDictionary] -and $r.Contains('optional') -and $r['optional'])
            if (-not $Resource -and $isOptional -ne [bool]$Optional) { continue }
            $named++
        }
        # A basic sign-in scope is written bare; every other one as the API's address, a slash, and the name. Azure's
        # address ends in a slash itself, which is how Microsoft writes that one.
        foreach ($s in @($r['scopes'])) { if ($s -in $basics) { if (-not $scopes.Contains([string]$s)) { $scopes.Add([string]$s) } } else { $scopes.Add("$($r['audience'])/$s") } }
    }
    if ($named -eq 0) { throw "$file names no permission$(if ($Resource) { " for '$Resource'" } elseif ($Optional) { ' that is optional' })." }
    $tenant = $(if ($TenantId -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or $TenantId -match '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') { $TenantId } else { 'organizations' })
    "https://login.microsoftonline.com/$tenant/v2.0/adminconsent?client_id=$ClientId&scope=$([uri]::EscapeDataString(($scopes -join ' ')))&redirect_uri=$([uri]::EscapeDataString([string]$Manifest['consentRedirectUri']))&state=posture"
}

function Get-PostureOwnConsentStep {
    <#
    .SYNOPSIS
        How an administrator grants admin consent on the organisation's own registration, in words: in the
        organisation's own Microsoft Entra admin center, or by running deploy/setup/New-PostureOwnApp.ps1 again with a
        Graph session that can grant it. No address of TenantKeep's, and no consent address at all.
    .DESCRIPTION
        Decided 2026-12-04: an organisation that registers its own app often does so because it allows no third
        party in the path, so approving it never goes through a TenantKeep website. The registration
        New-PostureOwnApp.ps1 makes has no web redirect, which a consent address would need to land anywhere.
    .PARAMETER App
        main (app.json) or services (app-services.json, whose registration is made with -Services).
    .PARAMETER ClientId
        The registration's client id, which is how the admin center finds it.
    .PARAMETER TenantId
        The tenant's id, for the commands. Anything else (a domain, organizations) is written as <tenant id>.
    .PARAMETER DisplayName
        The registration's name, said in place of the client id when the caller knows it.
    .OUTPUTS
        @{ portal; connect; rerun; text }: the admin center path, the Connect-MgGraph command, the script command,
        and all three as one paragraph.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [ValidateSet('main', 'services')] [string] $App = 'main',
        [AllowEmptyString()] [string] $ClientId,
        [AllowEmptyString()] [string] $TenantId,
        [AllowEmptyString()] [string] $DisplayName
    )

    $ErrorActionPreference = 'Stop'
    # New-PostureOwnApp.ps1 takes the tenant's id and nothing else (not a domain, not organizations).
    $tenant = $(if ($TenantId -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $TenantId } else { '<tenant id>' })
    $which = $(if ($DisplayName) { $DisplayName } elseif ($ClientId) { $ClientId } else { 'your registration' })
    # The menu names as the admin center showed them in 2025 (verify): Entra ID was called Identity before that.
    $portal = "in the Microsoft Entra admin center (entra.microsoft.com), as a Global Administrator or Privileged Role Administrator, open Entra ID > App registrations > All applications > $which > API permissions > Grant admin consent for <your organisation> (verify the menu names)"
    $connect = "Connect-MgGraph -TenantId $tenant -Scopes Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All -NoWelcome"
    $rerun = "./deploy/setup/New-PostureOwnApp.ps1 -TenantId $tenant$(if ($App -eq 'services') { ' -Services' })"
    $text = "Grant admin consent in your own tenant: $portal. Or run the setup script again with a Graph session that can grant it, and it grants consent itself: $connect, then $rerun (with -DisplayName if the registration has another name)."
    return [ordered]@{ portal = $portal; connect = $connect; rerun = $rerun; text = $text }
}

function Get-PostureMissingConsentWarning {
    <#
    .SYNOPSIS
        What the collection says when the sign-in lacks permissions the main manifest names: the tenant approved an
        earlier list. Through the shipped TenantKeep app, the link to approve it again; through the organisation's
        own registration, how to add them to it and grant consent in its own admin center. Empty when no link can be
        made for the shipped app.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string] $TenantId,
        [Parameter(Mandatory)] [int] $Count
    )

    $ErrorActionPreference = 'Stop'
    $clientId = Get-PostureSessionClientId -App main
    $those = $(if ($Count -eq 1) { 'that permission' } else { "those $Count permissions" })
    if (Test-PostureOwnRegistration -App main -ClientId $clientId) {
        return "Your own registration $clientId does not carry $those. Add $(if ($Count -eq 1) { 'it' } else { 'them' }) to the registration, then the next run reads the rest. $((Get-PostureOwnConsentStep -App main -ClientId $clientId -TenantId $TenantId).text) The script adds the permissions too."
    }
    $link = $(try { Get-PostureConsentLink -TenantId $TenantId -ClientId $clientId } catch { '' })
    if (-not $link) { return '' }
    return "This tenant approved the TenantKeep app before $(if ($Count -eq 1) { 'that permission was' } else { "those $Count permissions were" }) added. A Global Administrator approves the app again here, and the next run reads the rest: $link"
}
