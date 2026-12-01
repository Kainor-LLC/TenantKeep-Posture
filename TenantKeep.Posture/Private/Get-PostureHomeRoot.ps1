# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureHomeRoot {
    <#
    .SYNOPSIS
        The operator's home folder, the one place the module reads it.
    .DESCRIPTION
        The client folders (~/tenantkeep/clients), the run folders (~/tenantkeep/evidence), the licence beside them
        and the ~ the report writes in place of the home folder all start here. It is $HOME, read when called: on
        macOS and Linux the HOME environment variable, on Windows the user profile folder. Tests mock this function
        with a temporary folder, so that no test changes $HOME for the session or reads a real client folder
        (tests/HomeRoot.Tests.ps1 holds the module and the tests to that).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return $HOME
}
