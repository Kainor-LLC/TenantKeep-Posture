# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

function Get-PostureAssignedPolicy {
    <#
    .SYNOPSIS
        Whether each policy of an Intune policy list is assigned, by id: $true when its row says Assignments above 0,
        $false when it says 0, $null when the row leaves Assignments out.
    .DESCRIPTION
        The Intune collector saves the settings of a policy whose count of assignments it does not know (Graph
        returned no assignments, or only ones whose target does not say its kind) with those of the assigned
        policies, and leaves Assignments out of that policy's row in the list. A fact that reads a settings file
        looks each row's policy up here: a setting of a policy that is $null, or not in the map at all, could be that
        of an assigned policy or of one assigned to nobody. A row without an id is left out of the map. A list that
        was not collected gives an empty map, so every policy is unlisted.
    .PARAMETER Policies
        The rows of the policy list (09-intune-compliance-policies, 09-intune-config-profiles-templates), or $null.
    .OUTPUTS
        A hashtable from policy id to $true, $false or $null. Read it with .ContainsKey(): the ids come from the tenant.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies
    )
    $ErrorActionPreference = 'Stop'
    $map = @{}
    foreach ($p in @($Policies | Where-Object { $_ })) {
        $policyId = [string](Get-PostureValue $p 'Id')
        if (-not $policyId) { continue }
        $map[$policyId] = $(if (Test-PostureRowValue @($p) 'Assignments') { [int](Get-PostureValue $p 'Assignments') -gt 0 } else { $null })
    }
    , $map
}
