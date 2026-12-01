# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureGroupProtection {
    <#
    .SYNOPSIS
        Whether one row Read-PostureGroupProtection wrote is a protected group: 'protected', 'open', 'gone' or 'unknown'.
    .DESCRIPTION
        Either property true protects the group. Open is said only when both were returned and neither is true: null is
        Microsoft's default for both and means no, and a property that is not there could be either. No row: unknown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter()] [AllowNull()] [object] $Row)

    if ($null -eq $Row) { return 'unknown' }
    $exists = Get-PostureValue $Row 'Exists'
    if ($exists -eq $false) { return 'gone' }
    if ($exists -ne $true) { return 'unknown' }
    if ((Get-PostureValue $Row 'IsAssignableToRole') -eq $true -or (Get-PostureValue $Row 'IsManagementRestricted') -eq $true) { return 'protected' }
    if ((Test-PostureValuePresent $Row 'IsAssignableToRole') -and (Test-PostureValuePresent $Row 'IsManagementRestricted')) { return 'open' }
    return 'unknown'
}
