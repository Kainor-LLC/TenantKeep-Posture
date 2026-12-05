# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Connect-PostureSession {
    <#
    .SYNOPSIS
        The sign-in a posture run reads with. Opens the browser, holds the session in memory.
    .DESCRIPTION
        Signs the admin in to the TenantKeep app (a multi-tenant public client with delegated, read-only
        permissions; see app.json and docs/plan-one-signin.md) with the authorization code flow and PKCE on a loopback
        port, in plain PowerShell. From that sign-in the module gets a token for Graph, and for Power BI where the
        organisation approved it (Get-PostureToken), and opens the Graph session right away. The refresh token lives in this process only and
        is never written to disk. Every token is the signed-in admin's, bounded by that admin's own roles.

        The browser step asks only to sign the admin in; what the organisation approved for Graph is then fetched
        with the refresh token. The app is shared with TenantKeep On-Call, and a browser request for everything the
        app holds would offer an unapproved tenant both products' permissions.

        A tenant that has not approved Posture's permissions yet is told so, with a link that names exactly those. A Conditional Access
        policy that blocks the sign-in is reported with the app id, so the admin can allow it; the module does not
        work around it. Pass -TenantId to refuse a sign-in to any other tenant.

        -Services adds the second sign-in, to TenantKeep Posture for Azure, Teams and Power Platform
        (app-services.json). Those three APIs offer no read-only permission, only one to act as the signed-in
        administrator, so they are kept off the TenantKeep app, which holds read-only permissions on every API. An
        organisation approves the second app separately, and one that wants none of the three never does. It signs
        in as the account already signed in, to the same tenant; the browser usually passes it without asking.
        Start-PostureRun does this on its own when the run reads one of the three.

        -SharePoint adds the optional sign-in for the SharePoint admin read: TenantKeep Posture for SharePoint
        (app-sharepoint.json), the only app that asks for SharePoint full control. It is never consented for the whole
        organisation; deploy/setup/Grant-PostureSharePointAccess.ps1 grants it to named admins and requires
        assignment, so anyone else is refused. It signs in as the account already signed in, to the same tenant.
        Start-PostureRun does this on its own when the app is granted to that account.

        Every sign-in, to the shipped apps or to a registration of the customer's own (-ClientId), refuses a token
        that carries a permission that can write: see -AllowPermission.
    .PARAMETER TenantId
        Tenant id or a verified domain. Default: organizations, which lets the admin pick the tenant in the browser.
        With a tenant id, the sign-in is refused if the account that signs in belongs to another tenant.
    .PARAMETER DeviceCode
        Use the device code flow: a code to type into a browser on another machine. For a box without a browser.
    .PARAMETER NoBrowser
        Print the sign-in URL instead of opening the browser.
    .PARAMETER ClientId
        A customer-owned app registration with the same delegated permissions, instead of the Kainor-owned one. With
        -Services, a registration with the permissions app-services.json lists. With -SharePoint, the customer-owned
        SharePoint registration (deploy/setup/New-PostureSharePointApp.ps1).
    .PARAMETER Services
        Sign in to TenantKeep Posture for Azure, Teams and Power Platform as well, after the main sign-in.
    .PARAMETER SharePoint
        Sign in to TenantKeep Posture for SharePoint as well, after the main sign-in, for the SharePoint admin read.
    .PARAMETER AllowPermission
        Permissions to accept on the sign-in's tokens although they can write, each named exactly (Mail.Send). Every
        token the session obtains is checked before anything is read with it: each permission on it must be a
        sign-in basic, one the app's manifest names for that API (app.json, app-services.json with -Services), or
        read-only by its name. A token with anything else is refused, the refresh token is dropped, and the message
        names the permission and the app id. Use this only for a registration that holds such a permission for a
        reason of its own; the better fix is to remove the permission and revoke its grant. No wildcard.
    .PARAMETER TimeoutSeconds
        How long to wait for the sign-in to come back. Default 300.
    .EXAMPLE
        Connect-PostureSession -TenantId contoso.onmicrosoft.com
        Invoke-PostureCollection -OutRoot ~/tenantkeep/evidence
    .EXAMPLE
        Connect-PostureSession -DeviceCode
    .EXAMPLE
        Connect-PostureSession -TenantId contoso.onmicrosoft.com
        Connect-PostureSession -Services
    .EXAMPLE
        Connect-PostureSession -TenantId contoso.onmicrosoft.com
        Connect-PostureSession -SharePoint
    .EXAMPLE
        Connect-PostureSession -TenantId contoso.onmicrosoft.com -ClientId 11111111-2222-3333-4444-555555555555

        Signs in through the organisation's own app registration, which holds the permissions app.json lists.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Browser')]
    [OutputType([hashtable])]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Sign-in instructions are for the console.')]
    param(
        [ValidatePattern('^([0-9a-fA-F-]{36}|[A-Za-z0-9.-]+\.[A-Za-z]{2,}|organizations)$')] [string] $TenantId = 'organizations',
        [Parameter(ParameterSetName = 'DeviceCode')] [switch] $DeviceCode,
        [Parameter(ParameterSetName = 'Browser')] [switch] $NoBrowser,
        [ValidatePattern('^[0-9a-fA-F-]{36}$')] [string] $ClientId,
        [ValidateRange(30, 1800)] [int] $TimeoutSeconds = 300,
        # A permission name, whole: letters, digits, dots, dashes and underscores, so a pattern cannot pass for one.
        [ValidatePattern('^[A-Za-z0-9._-]+$')] [string[]] $AllowPermission = @(),
        [switch] $SharePoint,
        [switch] $Services
    )

    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    if ($SharePoint -and $Services) { throw 'One at a time: -Services, then -SharePoint.' }
    if ($SharePoint) { return (Connect-PostureSharePointSession -ClientId $ClientId -DeviceCode:$DeviceCode -NoBrowser:$NoBrowser -TimeoutSeconds $TimeoutSeconds) }
    if ($Services) { return (Connect-PostureServicesSession -ClientId $ClientId -DeviceCode:$DeviceCode -NoBrowser:$NoBrowser -TimeoutSeconds $TimeoutSeconds -AllowPermission $AllowPermission) }

    $manifest = Get-PostureAppManifest
    $clientId = $(if ($ClientId) { $ClientId } else { [string]$manifest['clientId'] })
    if (-not $clientId) { throw 'app.json carries no clientId: this build has no app registration to sign in to. Pass -ClientId for a registration of your own.' }
    # The browser step asks only to sign the administrator in. Asking there for everything the app holds (.default)
    # would, in a tenant that has approved nothing yet, show a consent prompt for every permission registered on the
    # app, and the registration is shared with TenantKeep On-Call. What the organisation approved for Graph is then
    # fetched with the refresh token, a request that cannot show a prompt.
    $scope = 'openid profile offline_access https://graph.microsoft.com/User.Read'
    $appName = [string]$manifest['displayName']
    # What to do when the tenant has not approved the reads: the shipped app's link, or, for the organisation's own
    # registration, consent in its own admin center (no TenantKeep website in its path).
    $approve = $(if (Test-PostureOwnRegistration -App main -ClientId $clientId) { "This tenant has not granted admin consent on your own registration $clientId yet. $((Get-PostureOwnConsentStep -App main -ClientId $clientId -TenantId $TenantId).text) Then run the command again." }
        else { "This tenant has not approved what TenantKeep Posture reads yet. An admin approves it once, here: $(Get-PostureConsentLink -ClientId $clientId -TenantId $TenantId -Manifest $manifest)  Then run the command again." })

    $signIn = @{ ClientId = $clientId; Scope = $scope; TenantId = $TenantId; AppName = $appName; DeviceCode = $DeviceCode; NoBrowser = $NoBrowser; TimeoutSeconds = $TimeoutSeconds }
    try {
        $signedIn = Invoke-PostureSignIn @signIn
        if (-not $signedIn['refresh_token']) { throw 'The sign-in returned no refresh token (offline_access missing from consent?). Other services cannot be reached from it.' }
        $first = ConvertFrom-PostureJwt -Token ([string]$signedIn['access_token'])
        $tokenTenant = [string]$(if ($first.ContainsKey('tid') -and $first['tid']) { $first['tid'] } else { $TenantId })
        $tokens = Invoke-PostureTokenRequest -Endpoint token -TenantId $tokenTenant -Form @{ grant_type = 'refresh_token'; client_id = $clientId; refresh_token = [string]$signedIn['refresh_token']; scope = 'https://graph.microsoft.com/.default' }
        if (-not ($tokens.ContainsKey('refresh_token') -and $tokens['refresh_token'])) { $tokens['refresh_token'] = [string]$signedIn['refresh_token'] }
    }
    catch {
        $text = $_.Exception.Message
        if ($text -match 'AADSTS65001|consent_required|AADSTS650') {
            throw "$approve ($text)"
        }
        if ($text -match 'AADSTS5300\d|AADSTS530032') {
            throw "A Conditional Access policy in this tenant blocked this sign-in to $appName (app id $clientId). The policy says what it wants: a compliant device, an approved app, or an exclusion for the admin running the report. Nothing was read. ($text)"
        }
        throw
    }

    $claims = ConvertFrom-PostureJwt -Token ([string]$tokens['access_token'])
    $tid = [string]$claims['tid']
    $account = [string]$(foreach ($k in 'upn', 'preferred_username', 'unique_name') { if ($claims.ContainsKey($k) -and $claims[$k]) { $claims[$k]; break } })
    if ($TenantId -match '^[0-9a-fA-F-]{36}$' -and $tid -ne $TenantId) { throw "Signed in to tenant $tid, but -TenantId $TenantId was asked for. Nothing was read; sign in with an account in that tenant." }
    # A tenant where a person could sign in but no administrator has approved the reads: the token then carries the
    # sign-in basics and nothing a report can be built from.
    $granted = @(([string]$(if ($claims.ContainsKey('scp')) { $claims['scp'] })) -split ' ' | Where-Object { $_ })
    if ('Directory.Read.All' -notin $granted) { throw $approve }
    # A token that can write is refused before anything is read with it, and no session from this process is kept:
    # an earlier one would otherwise still hold a refresh token.
    try {
        $allowed = @(Assert-PostureTokenPermission -AccessToken ([string]$tokens['access_token']) -App main -ClientId $clientId -ResponseScope ([string]$(if ($tokens.ContainsKey('scope')) { $tokens['scope'] })) -Resource graph -AllowPermission $AllowPermission)
    }
    catch { $script:PostureSession = $null; throw }
    $now = [datetime]::UtcNow
    $script:PostureSession = @{
        clientId     = $clientId
        tenantId     = $tid
        tenantName   = $null
        account      = $account
        refreshToken = [string]$tokens['refresh_token']
        signedInUtc  = $now
        # For a sign-in that ends during a long run (Restore-PostureSignIn): whether someone can be asked to sign in
        # again and how, and how many times that has happened.
        interactive  = (Test-PostureInteractive)
        signInMode   = $(if ($DeviceCode) { 'device' } elseif ($NoBrowser) { 'nobrowser' } else { 'browser' })
        signInsRenewed = 0
        # Who the account is to Conditional Access, from its token: its id and the roles it holds now. Read only to
        # say beforehand which sign-in frequency applies to it (Get-PostureSignInFrequencyNotice).
        objectId     = [string]$(if ($claims.ContainsKey('oid')) { $claims['oid'] })
        roleTemplateIds = @($(if ($claims.ContainsKey('wids')) { $claims['wids'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        tokens       = @{ graph = @{ accessToken = [string]$tokens['access_token']; expiresUtc = $now.AddSeconds([int]$tokens['expires_in']); scope = [string]$(if ($tokens.ContainsKey('scope')) { $tokens['scope'] }) } }
        # What -AllowPermission let through; Get-PostureToken holds every later token of this sign-in to the same.
        allowPermission = @($AllowPermission)
    }
    if (-not $script:PostureSession['refreshToken']) { throw 'The sign-in returned no refresh token (offline_access missing from consent?). Other services cannot be reached from it.' }
    # A new sign-in: whatever was recorded about an earlier one having ended no longer holds.
    $script:PostureSessionEnded.Clear()

    Connect-PostureService -Name graph
    $null = Assert-PostureGraphScope -RequiredScope @('Directory.Read.All')
    $org = Invoke-PostureGraphRequest -ApiVersion v1.0 -Uri 'organization?$select=id,displayName,verifiedDomains' -Single
    $orgValue = $(if ($org -is [hashtable] -and $org.ContainsKey('value')) { @($org['value'])[0] } else { $org })
    $initial = @($orgValue['verifiedDomains'] | Where-Object { $_['isInitial'] -eq $true })
    if ($initial.Count -gt 0) { $script:PostureSession['tenantName'] = ([string]$initial[0]['name'] -replace '\.onmicrosoft\.com$', '') }
    $script:PostureSession['tenantDisplayName'] = [string]$orgValue['displayName']

    Write-Host "Signed in as $account to $($script:PostureSession['tenantDisplayName']) ($tid)." -ForegroundColor Green
    return @{
        tenantId          = $tid
        tenantName        = $script:PostureSession['tenantName']
        tenantDisplayName = $script:PostureSession['tenantDisplayName']
        account           = $account
        clientId          = $clientId
        allowedPermissions = @($allowed)
        scopes            = @(([string]$(if ($claims.ContainsKey('scp')) { $claims['scp'] })) -split ' ' | Where-Object { $_ } | Sort-Object)
        expiresUtc        = $script:PostureSession['tokens']['graph']['expiresUtc']
    }
}
