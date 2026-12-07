# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureEligibleGap {
    <#
    .SYNOPSIS
        Whether who is eligible for a directory role went unread, in a sentence, or $null when it was read.
    .DESCRIPTION
        The identity checks and CA-033 read 04-role-assignments-pim-eligible beside the active assignments. The file
        not there is a gap. So is an empty eligible list the run does not say it read from PIM: the collection falls
        back to plain role assignments when PIM is refused (summary source roleAssignments) and writes the list empty,
        and a summary that is missing or does not say its source cannot tell. Such a list is the whole answer only when
        the tenant is known to have no PIM, which needs Entra ID P2 or Entra ID Governance (Microsoft's PIM licensing
        page, read 2026-11-28; verify that Entra Suite carries Governance). PIM is there when the profile's licences or
        the run's subscribed SKUs say so; it is known absent only when one of them lists licences without it and the
        other does not say it is there. The subscriptions list licences without it only when read whole, as the
        engine's licence gate reads them (Get-PostureSubscriptionLicence).

        A file read in part is not looked at here: a check that needs the file is held to it by the engine, and a
        caller that reads it as optional asks Get-PosturePartialEvidence itself.
    .PARAMETER Evidence
        The evidence folder.
    .PARAMETER OrgProfile
        The profile; its licences are read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{}
    )

    $ErrorActionPreference = 'Stop'
    $eligible = Read-PostureEvidenceFile -Folder $Evidence -Name '04-role-assignments-pim-eligible'
    if ($null -eq $eligible) { return '04-role-assignments-pim-eligible.json was not collected, so who is eligible for a role is not known' }
    $summarySource = [string](Get-PostureValue (Read-PostureEvidenceFile -Folder $Evidence -Name '04-role-assignments-summary') 'source')
    if (@($eligible | Where-Object { $_ }).Count -gt 0 -or $summarySource -eq 'pim') { return $null }
    # A suite name brings what its suite has (M365E5 or DefenderSuite brings P2; O365E5 does not).
    $lic = @(Expand-PostureLicenceToken -Token @($OrgProfile['licenses'] | Where-Object { $_ } | ForEach-Object { [string]$_ }))
    $skus = @((Read-PostureEvidenceFile -Folder $Evidence -Name '01-subscribed-skus') | Where-Object { $_ })
    $plans = @($skus | ForEach-Object { @(Get-PostureValue $_ 'servicePlans') } | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'servicePlanName') })
    # A licence the profile records as one its subscriptions could not show (licensesUnknown) is not known to be missing.
    # So is what a suite name whose features the report does not know could bring (Get-PostureUnresolvedLicence).
    $licUnknown = @(@($(if ($OrgProfile.Contains('licensesUnknown') -and $OrgProfile['licensesUnknown'] -is [System.Collections.IDictionary]) { $OrgProfile['licensesUnknown'].get_Keys() }) | ForEach-Object { [string]$_ }) +
        @((Get-PostureUnresolvedLicence -OrgProfile $OrgProfile -Held $lic).tokens))
    $licSays = $(if (@($lic | Where-Object { $_ -in 'P2', 'E5', 'Governance', 'EntraSuite' }).Count -gt 0) { $true } elseif (@($licUnknown | Where-Object { $_ -in 'P2', 'Governance', 'EntraSuite' }).Count -gt 0) { $null } elseif ($lic.Count -gt 0) { $false } else { $null })
    # Yes on any subscription that names the plan, whatever else the list leaves out: that only keeps an empty list from
    # being taken for the whole answer. No only from the subscriptions read whole, as the engine's licence gate reads
    # them (Get-PostureSubscriptionLicence): every row says its state and its plans, the list was not read in part, and
    # neither licence is one they cannot show (a plan under a suffixed name). P2 and Governance come from service plans,
    # so the suite tokens (E5, EntraSuite) are not asked of the subscriptions.
    $plansSay = $(if (@($plans | Where-Object { $_ -in 'AAD_PREMIUM_P2', 'Entra_Identity_Governance' }).Count -gt 0) { $true }
        else {
            $whole = Get-PostureSubscriptionLicence -Evidence $Evidence
            Test-PostureHeldToken -Held $(if ($whole) { @{ held = @($whole.held); cannotShow = @($whole.cannotShow); source = 'subscriptions' } }) -Token 'P2', 'Governance'
        })
    $pim = $(if ($licSays -eq $true -or $plansSay -eq $true) { $true } elseif ($licSays -eq $false -or $plansSay -eq $false) { $false } else { $null })
    $why = $(if ($summarySource -eq 'roleAssignments') { 'the collection read plain role assignments because PIM was refused, so nobody eligible for a role was read' } else { 'the eligible list is empty and 04-role-assignments-summary.json does not say it was read from PIM' })
    if ($pim -eq $true) { return "$why, and the tenant has Entra ID P2 or Entra ID Governance" }
    if ($null -eq $pim) { return "$why, and neither the profile's licences nor the run's subscriptions say whether the tenant has Entra ID P2 or Entra ID Governance, without which nobody is eligible" }
    return $null
}
