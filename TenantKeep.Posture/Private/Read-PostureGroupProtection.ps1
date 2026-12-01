# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Read-PostureGroupProtection {
    <#
    .SYNOPSIS
        Reads, for a short list of groups, whether each is protected: role-assignable, or a member of a restricted
        management administrative unit.
    .DESCRIPTION
        Twenty groups to a request, v1.0, where Microsoft documents both properties (isManagementRestricted only when
        selected; null is its default and means no). A group that is gone (404) is a row with Exists false. A group whose
        read was refused has no row and is counted, so the caller can save the others and fail its step.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Id,
        [Parameter(Mandatory)] [string] $Label
    )

    $ErrorActionPreference = 'Stop'
    $answers = @(Invoke-PostureGraphBatch -Url @($Id | ForEach-Object { "groups/$($_)?`$select=id,displayName,isAssignableToRole,isManagementRestricted" }) -ApiVersion 'v1.0' -Label $Label)
    $rows = [System.Collections.Generic.List[object]]::new(); $refused = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Id.Count; $i++) {
        $a = $answers[$i]
        if ($a.status -eq 404) { $rows.Add([ordered]@{ Id = $Id[$i]; Exists = $false; DisplayName = $script:PostureNotReturned; IsAssignableToRole = $script:PostureNotReturned; IsManagementRestricted = $script:PostureNotReturned }); continue }
        if ($a.status -ge 400 -or $a.status -eq 0) { $refused.Add($a); continue }
        $rows.Add([ordered]@{
                Id = $Id[$i]; Exists = $true; DisplayName = (Get-PostureReturnedValue -Object $a.body -Path 'displayName')
                IsAssignableToRole = (Get-PostureReturnedValue -Object $a.body -Path 'isAssignableToRole'); IsManagementRestricted = (Get-PostureReturnedValue -Object $a.body -Path 'isManagementRestricted')
            })
    }
    return @{ rows = $rows.ToArray(); refused = $refused.ToArray() }
}
