# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureSiemAnswer {
    <#
    .SYNOPSIS
        What the profile says of a SIEM (thirdParty.siem), read one way by every check that asks.
    .DESCRIPTION
        Returns @{ state; name }. state is none ("none" or "no"), unanswered (no profile, empty, or words that name no
        product: n/a, unknown, not sure, tbd, a dash), sentinel (Microsoft Sentinel, here or in another tenant, as the
        question allows) or other (a product by name; SentinelOne is one). name is the answer as it was written.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $OrgProfile)

    $ErrorActionPreference = 'Stop'
    $third = $(if ($OrgProfile.Contains('thirdParty')) { $OrgProfile['thirdParty'] })
    $name = "$(if ($OrgProfile.Contains('present') -and $OrgProfile['present'] -and $third -is [System.Collections.IDictionary] -and $third.Contains('siem')) { $third['siem'] })".Trim()
    $state = $(if ($name -in 'none', 'no') { 'none' }
        elseif ($name -in '', 'n/a', 'na', 'unknown', 'not sure', '-', 'tbd') { 'unanswered' }
        elseif ($name -match '(?i)\bsentinel\b(?!\s*one\b)') { 'sentinel' }
        else { 'other' })
    @{ state = $state; name = $name }
}
