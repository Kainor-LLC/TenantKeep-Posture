# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Test-PostureAppOnlySignIn {
    <#
    .SYNOPSIS
        Whether a Graph session is an application's own (the scheduled run's managed identity, an app with a
        certificate) and not a person's.
    .DESCRIPTION
        The Graph SDK names the kind of sign-in in AuthType. A person who signs in through the TenantKeep app is
        reported as UserProvidedAccessToken, since the module hands the SDK the token; a person who ran
        Connect-MgGraph is Delegated. Both are a person, and what they lack is fixed by the tenant approving the
        app again. An application's own sign-in is fixed by granting the identity a role. Seen live 2026-11-23:
        a local run was told to grant the identity a permission, because everything but Delegated was read as an
        application.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $AuthType)

    return ([string]$AuthType -in (Get-PostureGraphAuthType).application)
}

function Get-PostureGraphAuthType {
    <#
    .SYNOPSIS
        The kinds of sign-in the Graph SDK names in Get-MgContext's AuthType, as this module reads them: a person's, or
        an application's own.
    .DESCRIPTION
        The values of the AuthenticationType enum (Microsoft.Graph.PowerShell.Authentication) in
        Microsoft.Graph.Authentication 2.39.0, read from its assembly. Test-PostureAppOnlySignIn and
        Assert-PostureGraphSessionPermission rely on them. The one list: the weekly upkeep (build.ps1 -Task Upkeep)
        reads it from this file and compares it with the enum of the newest Microsoft.Graph.Authentication on the
        PowerShell Gallery, and reports a value added or removed, so a new kind of sign-in is placed here before a
        run meets it.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()

    [ordered]@{
        module      = 'Microsoft.Graph.Authentication'
        version     = '2.39.0'
        # A person: Connect-MgGraph (Delegated), or the module's own sign-in, whose token it hands the SDK.
        person      = @('Delegated', 'UserProvidedAccessToken')
        # An application's own: a certificate or secret, a managed identity, or the environment's credentials.
        application = @('AppOnly', 'ManagedIdentity', 'EnvironmentVariable')
    }
}
