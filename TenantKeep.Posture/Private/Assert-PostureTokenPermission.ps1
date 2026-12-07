# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# What a sign-in may carry. Every token the module obtains, from the shipped registrations or from a customer's own,
# is held to one rule before anything is read with it: each permission on it is a sign-in basic, one the governing
# manifest names for that API (app.json for the main sign-in, app-services.json for Azure, Teams and Power Platform,
# app-sharepoint.json for the SharePoint admin read), or one that is read-only by its name. Anything else could
# write, and the sign-in is refused, unless the person running it named that exact permission with -AllowPermission.
# The shipped manifests pass by construction (tests/TokenPermission.Tests.ps1 runs every scope of each through it).

# Asked for by every sign-in and granting no access to data.
$script:PostureSignInBasics = @('openid', 'profile', 'offline_access', 'email')

# The Connect-MgGraph session last judged and let through (Assert-PostureGraphSessionPermission), so each Graph page
# does not judge it again.
$script:PostureGraphSessionCleared = $null

# The words Microsoft uses in the name of a permission that changes something.
$script:PostureWriteWords = @('Write', 'Manage', 'FullControl', 'PrivilegedOperations', 'Send', 'Create', 'Delete', 'Remove', 'Revoke', 'EnableDisable', 'Register', 'AsApp', 'Update')

function Test-PostureReadOnlyScope {
    <#
    .SYNOPSIS
        Whether a delegated permission is read-only by its name: Read, or a name with a Read or ReadBasic segment
        (User.Read, Directory.Read.All, BitlockerKey.ReadBasic.All), and none of the words Microsoft uses for a
        permission that changes something in any of its segments.
    .DESCRIPTION
        The one definition of "read-only by name" in the repository: tests/ClientAppSetup.Tests.ps1 holds the
        shipped manifests to it and the sign-ins hold every token to it. After the first dot a write word anywhere
        in a segment refuses the permission (User.Read.Update, Mail.Read.Send). The first segment names the API, and
        there a write word, in any case, counts unless a lowercase letter follows it and runs it on into a longer
        word: DeviceManagement, RoleManagement, ManagedTenants, WindowsUpdates and DeletedItems pass, while
        ReadWrite.Read, MailSend.Read, mailsend.Read, SendMail.Read and UserUpdate.Read.All do not. The one case
        this lets through is a write word run on in lowercase (devicemanagement); Microsoft writes permission names
        in Pascal case. user_impersonation, User and anything else with no Read segment is not read-only by
        name; a manifest has to name it for its API.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Scope)

    if ($Scope -eq 'Read') { return $true }
    if ($Scope -notmatch '(^|\.)Read(Basic)?(\.|$)') { return $false }
    if ($Scope -match 'application_access|user_impersonation') { return $false }
    $words = $script:PostureWriteWords -join '|'
    $segments = @($Scope -split '\.')
    # The word in any case; the letter after it compared with case, so only a lowercase one runs it on.
    if ($segments[0] -match "($words)(?-i:(?![a-z]))") { return $false }
    foreach ($segment in @($segments | Select-Object -Skip 1)) { if ($segment -match "($words)") { return $false } }
    return $true
}

function Get-PostureTokenScope {
    <#
    .SYNOPSIS
        What a token carries, as @{ audience; scopes; roles; jwt; read }: the aud, scp and roles claims of the
        access token, or, only when the token cannot be read as a JWT at all, the scope list the token endpoint
        returned beside it (each entry's last path segment, so
        https://management.core.windows.net//user_impersonation reads as user_impersonation). jwt says the token
        was readable. read is false when the token is a readable JWT with no scp claim, or when neither the token
        nor the list says anything: the list beside a readable token is not what the token carries.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $AccessToken,
        [AllowEmptyString()] [string] $ResponseScope
    )

    $claims = $(try { ConvertFrom-PostureJwt -Token $AccessToken } catch { $null })
    if ($claims -is [System.Collections.IDictionary]) {
        $audience = [string]$(if ($claims.Contains('aud')) { $claims['aud'] })
        $roles = @($(if ($claims.Contains('roles')) { $claims['roles'] }) | ForEach-Object { [string]$_ } | Where-Object { $_ })
        $scopes = @($(if ($claims.Contains('scp')) { ([string]$claims['scp']) -split '\s+' }) | Where-Object { $_ })
        return @{ audience = $audience; scopes = $scopes; roles = $roles; jwt = $true; read = ($scopes.Count -gt 0) }
    }
    $listed = @(([string]$ResponseScope) -split '\s+' | Where-Object { $_ } | ForEach-Object { @($_ -split '/')[-1] } | Where-Object { $_ })
    return @{ audience = ''; scopes = $listed; roles = @(); jwt = $false; read = ($listed.Count -gt 0) }
}

function Get-PostureWritePermission {
    <#
    .SYNOPSIS
        The permissions in a list that the governing manifest does not name for the token's API and that are not
        read-only by name: what the sign-in rule refuses. Empty when every one is allowed.
    .PARAMETER App
        The sign-in the token came from: main (app.json), services (app-services.json) or sharepoint
        (app-sharepoint.json). A scope one manifest names for an API is allowed on that sign-in only.
    .PARAMETER Audience
        The token's aud claim. Decides which of the manifest's APIs the scopes are checked against, by its app id or
        its audience address. An audience the manifest does not list gets no named permissions: only the sign-in
        basics and read-only names pass.
    .PARAMETER Resource
        The manifest's name for the API the token was asked for. Used only when the token says no audience.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [ValidateSet('main', 'services', 'sharepoint')] [string] $App,
        [AllowEmptyCollection()] [string[]] $Scope = @(),
        [AllowEmptyString()] [string] $Audience,
        [string] $Resource
    )

    $ErrorActionPreference = 'Stop'
    $manifest = Get-PostureAppManifest -Name $App
    $match = $null
    if ($Audience) {
        $want = $Audience.TrimEnd('/')
        foreach ($r in @($manifest['resources'])) {
            if ([string]$r['appId'] -and [string]::Equals([string]$r['appId'], $want, [System.StringComparison]::OrdinalIgnoreCase)) { $match = $r; break }
            $pattern = '^' + ([regex]::Escape(([string]$r['audience']).TrimEnd('/'))).Replace('\{tenant}', '[A-Za-z0-9-]+') + '$'
            if ([string]$r['audience'] -and $want -match $pattern) { $match = $r; break }
        }
    }
    elseif ($Resource -and $manifest['byName'].ContainsKey($Resource)) { $match = $manifest['byName'][$Resource] }
    $named = @($(if ($match) { $match['scopes'] }) | ForEach-Object { [string]$_ })
    return @($Scope | Where-Object { $_ } | Where-Object { $_ -notin $script:PostureSignInBasics -and $_ -notin $named -and -not (Test-PostureReadOnlyScope -Scope $_) } | Select-Object -Unique)
}

function Assert-PostureTokenPermission {
    <#
    .SYNOPSIS
        Refuses a token that carries a permission that can write, before anything is read with it. Returns the
        permissions on the token that only -AllowPermission let through.
    .DESCRIPTION
        Reads the token's audience and scopes (Get-PostureTokenScope) and throws, naming each permission and the app
        id, when one is neither a sign-in basic, nor named for that API by the governing manifest, nor read-only by
        name, nor named exactly in -AllowPermission. A token whose permissions cannot be read at all is refused too:
        the module cannot say it holds nothing that writes. A readable token with no scp claim is a token for the
        app itself, acting with no one signed in (its permissions, if any, in a roles claim), which none of the
        module's sign-ins asks for: every one signs in as a person, so it is refused as such. A token that has scp
        is judged on scp alone. A roles claim beside it is the signed-in user's own app roles on the API, the
        user's privilege as the wids claim is, which the module does not police and the registration was not
        granted. (verify) No live token the module obtained has been seen with roles. The caller drops the
        sign-in's refresh token when this throws.
    .PARAMETER AllowPermission
        Permission names let through as they are, compared whole and without regard to case. No wildcard.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $AccessToken,
        [Parameter(Mandatory)] [ValidateSet('main', 'services', 'sharepoint')] [string] $App,
        [AllowEmptyString()] [string] $ClientId,
        [AllowEmptyString()] [string] $ResponseScope,
        [string] $Resource,
        [AllowEmptyCollection()] [string[]] $AllowPermission = @()
    )

    $ErrorActionPreference = 'Stop'
    $appName = [string](Get-PostureAppManifest -Name $App)['displayName']
    $seen = Get-PostureTokenScope -AccessToken $AccessToken -ResponseScope $ResponseScope
    if ($seen.jwt -and -not $seen.read) {
        $roleText = $(if ($seen.roles.Count -gt 0) { " and carries permissions of the app itself ($($seen.roles -join ', '))" } else { '' })
        throw "The sign-in to $appName (app id $ClientId) returned a token for the app itself, not for the person who signed in: it names no delegated permission$roleText. TenantKeep Posture signs in only as a person and never asks for a token like that, so it refuses the sign-in. Nothing was read with it."
    }
    if (-not $seen.read) {
        throw "The sign-in to $appName (app id $ClientId) returned a token whose permissions could not be read, so TenantKeep Posture cannot tell that it holds nothing that can write. Nothing was read with it."
    }
    $writes = @(Get-PostureWritePermission -App $App -Scope $seen.scopes -Audience $seen.audience -Resource $Resource)
    $allowed = @($writes | Where-Object { $w = $_; @($AllowPermission | Where-Object { [string]::Equals([string]$_, $w, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 })
    $refused = @($writes | Where-Object { $_ -notin $allowed })
    if ($refused.Count -gt 0) {
        $list = $refused -join ', '
        throw "The sign-in to $appName (app id $ClientId) carries $(if ($refused.Count -eq 1) { 'a permission' } else { 'permissions' }) that can write: $list. TenantKeep Posture only reads, and refuses a sign-in that could change the tenant. Nothing was read. To fix it, remove $(if ($refused.Count -eq 1) { 'it' } else { 'them' }) from the app registration, revoke the consent the tenant granted for $(if ($refused.Count -eq 1) { 'it' } else { 'them' }) on the app's enterprise application, and sign in again. To go on anyway, name each one with -AllowPermission $list."
    }
    return $allowed
}

function Assert-PostureGraphSessionPermission {
    <#
    .SYNOPSIS
        Refuses a Graph session a person opened with Connect-MgGraph when it carries a permission that can write,
        before anything is read with it: the rule Assert-PostureTokenPermission holds the module's own sign-in to.
    .DESCRIPTION
        A Connect-MgGraph sign-in (AuthType Delegated) carries every delegated permission the tenant granted the app it
        signed in through, not only those named in -Scopes (verify per SDK version), so a session meant for reading
        can hold Directory.ReadWrite.All left over from a setup script. Each permission in the context's Scopes is
        judged as a Graph permission on the main sign-in (Get-PostureWritePermission): a sign-in basic, one app.json
        names for Graph, or one read-only by name passes, and anything else is refused, naming each permission and
        the app id. A session that lists no permissions is refused too: the module cannot say it holds nothing that
        writes.

        Not judged here:
        - The module's own sign-in (Connect-PostureSession). It hands its token to the SDK with Connect-MgGraph
          -AccessToken, which the SDK reports as UserProvidedAccessToken, and Assert-PostureTokenPermission judged that
          token when it was obtained. A Delegated context while a module session is open means someone ran
          Connect-MgGraph after it, so that session is the one in use and is judged.
        - An application's own session (Test-PostureAppOnlySignIn: AppOnly, ManagedIdentity, EnvironmentVariable).
          The scheduled run's managed identity may hold Mail.Send, granted by
          deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludeMailSend for the notification script, and its
          roles are what the customer granted it knowingly.
        - A token someone obtained elsewhere and handed over with Connect-MgGraph -AccessToken outside
          Connect-PostureSession (UserProvidedAccessToken with no module session). The context does not say whether
          it is a person's or an application's (the GitHub Action sample signs in that way as an application), and
          may list nothing (verify). With a module session open, a UserProvidedAccessToken context is taken to be the
          module's own token, so another token handed over after Connect-PostureSession is not judged either.
          docs/security-review.md tells the reader to check such a session's permissions before a run.
        A session that passed is remembered by its app id, account and permission list, so each Graph page does not
        judge it again; any change to those is judged afresh. The AuthType values are those Get-PostureGraphAuthType
        lists, which the weekly upkeep compares with the newest Graph SDK.
    .PARAMETER Context
        The Graph SDK's context (Get-MgContext). Nothing to judge when $null.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Context)

    $ErrorActionPreference = 'Stop'
    if ($null -eq $Context) { return }
    $read = { param([string] $Name) if ($Context -is [System.Collections.IDictionary]) { $Context[$Name] } elseif ($Context.PSObject.Properties[$Name]) { $Context.$Name } }
    if ([string](& $read 'AuthType') -ne 'Delegated') { return }
    $clientId = [string](& $read 'ClientId')
    $scopes = @(@(& $read 'Scopes') | ForEach-Object { [string]$_ } | Where-Object { $_ })
    $key = "$clientId|$([string](& $read 'Account'))|$($scopes -join ' ')"
    if ($scopes.Count -gt 0 -and [string]::Equals([string]$script:PostureGraphSessionCleared, $key, [System.StringComparison]::Ordinal)) { return }
    $app = $(if ($clientId) { "app id $clientId" } else { 'an app id the session does not name' })
    if ($scopes.Count -eq 0) {
        throw "The Microsoft Graph session opened with Connect-MgGraph ($app) lists no permissions, so TenantKeep Posture cannot tell that it holds nothing that can write. Nothing was read with it. Sign in with Connect-PostureSession instead."
    }
    $refused = @(Get-PostureWritePermission -App main -Scope $scopes -Audience 'https://graph.microsoft.com')
    if ($refused.Count -gt 0) {
        $one = $refused.Count -eq 1
        $list = $refused -join ', '
        throw "The Microsoft Graph session opened with Connect-MgGraph ($app) carries $(if ($one) { 'a permission' } else { 'permissions' }) that can write: $list. TenantKeep Posture only reads, and refuses a session that could change the tenant. Nothing was read with it. A Connect-MgGraph sign-in carries every permission the tenant granted the app, not only those named in -Scopes. To fix it, remove the consent for $(if ($one) { 'it' } else { 'them' }) from that app in the Microsoft Entra admin center (Enterprise applications, the app with $app, Permissions) and connect again. Or sign in with Connect-PostureSession, which takes -AllowPermission $list for a permission that is meant to be there."
    }
    $script:PostureGraphSessionCleared = $key
}
