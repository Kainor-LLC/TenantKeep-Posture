# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureIntuneReach {
    <#
    .SYNOPSIS
        Whom an Intune settings catalog policy reaches, from its row in 09-intune-config-profiles-settings-catalog:
        reaches, cmOnly, none or unknown.
    .DESCRIPTION
        Read from the policy's count of assignments (Assignments, which counts a Configuration Manager collection as
        Maester 3.0.0 does) and the kind of each target (Targets):
          reaches  a group, all users or all devices, with a filter or without, or a kind the collector does not know
                   beside no collection (the collector counts such a kind, as Maester does);
          cmOnly   counted, but its targets are Configuration Manager collections and excluded groups alone;
          none     no assignment that reaches anybody;
          unknown  the row does not say its count, or not its targets, or names a collection beside a target whose
                   kind is not known, so whether it reaches somebody beyond the collection is not known.
        Maester's helpers count a collection as reaching somebody; Microsoft's Zero Trust test 41051 does not. The fact
        providers take the reading that is harder to pass: a policy counts toward a setting a check asks for only when
        it reaches (cmOnly does not), and a setting that turns a protection off or sets it lower counts from a policy
        that reaches or is cmOnly, because the devices of the collection get it. (verify) Microsoft uses a collection
        as the target of the endpoint security policies for devices Configuration Manager manages (tenant attach).
        A provider leaves an unknown policy out of its own facts and works them out again with it counted each way.

        -TargetsOnly reads the kinds of targets alone, for the checks that ask whether a policy reaches anybody whatever
        its count says (EP-048, EP-049, as Microsoft's tests 41051 and 41119 count): no target, or excluded groups
        alone, is none; and a kind the collector does not know is unknown, as there is no count to say it was counted.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Policy,
        [Parameter()] [switch] $TargetsOnly
    )

    $ErrorActionPreference = 'Stop'
    if ($null -eq $Policy) { return 'unknown' }
    if (-not $TargetsOnly) {
        if (-not (Test-PostureRowValue @($Policy) 'Assignments')) { return 'unknown' }
        $n = 0
        if (-not [int]::TryParse([string](Get-PostureValue $Policy 'Assignments'), [ref]$n) -or $n -lt 0) { return 'unknown' }
        if ($n -eq 0) { return 'none' }
    }
    if (-not (Test-PostureRowValue @($Policy) 'Targets')) { return 'unknown' }
    $kinds = @(@(Get-PostureValue $Policy 'Targets') | Where-Object { $_ } | ForEach-Object { ([string]$_) -replace '\+filter$', '' })
    if (@($kinds | Where-Object { $_ -in 'group', 'allUsers', 'allDevices' }).Count -gt 0) { return 'reaches' }
    $other = @($kinds | Where-Object { $_ -notin 'groupExcluded', 'configurationManagerCollection' })
    # A kind the collector does not know: beside a collection, whether it reaches somebody beyond the collection is
    # not known; alone, it reaches, as the collector counted it, but from the targets alone that is not known.
    if ($other.Count -gt 0) { return $(if ($TargetsOnly -or $kinds -contains 'configurationManagerCollection') { 'unknown' } else { 'reaches' }) }
    if ($kinds -contains 'configurationManagerCollection') { return 'cmOnly' }
    # No kind that reaches. From the targets alone that is nobody; counted, the count and the targets disagree.
    $(if ($TargetsOnly) { 'none' } else { 'unknown' })
}
