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

function Get-PostureIntuneReachCause {
    <#
    .SYNOPSIS
        Why Get-PostureIntuneReach answers unknown for a row: notReturned, older, noCount, disagree or unknownKind, and
        an empty string when it does not.
    .DESCRIPTION
        Read the same way as Get-PostureIntuneReach (without -TargetsOnly), from the collector's own rules
        (Invoke-PostureIntuneCollection, $reaching and $targetsOf):
          notReturned  no count and no kinds of targets: Graph did not return the assignments, and the collector left
                       both out;
          older        a count and no Targets at all: a collection made before the collector wrote the kinds of targets;
          noCount      no count beside targets of kinds the collector knows, or a count that is not a number;
          disagree     a count above 0 beside targets that reach nobody (none, or excluded groups alone), or a
                       count with Targets there and empty of a value;
          unknownKind  a target of a kind the collector does not know, with no count beside it (the collector counts
                       such an assignment for nobody) or beside a Configuration Manager collection.
        A new collection can change the first four: the assignments are read again, and noCount and disagree are rows
        this version of the collector does not write. It reads an unknownKind target the same way again, so only the
        policy's assignments in Intune say whom it reaches.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Policy
    )

    $ErrorActionPreference = 'Stop'
    if ($null -eq $Policy) { return 'notReturned' }
    if ((Get-PostureIntuneReach -Policy $Policy) -ne 'unknown') { return '' }
    $hasTargets = Test-PostureRowValue @($Policy) 'Targets'
    $kinds = $(if ($hasTargets) { @(@(Get-PostureValue $Policy 'Targets') | Where-Object { $_ } | ForEach-Object { ([string]$_) -replace '\+filter$', '' }) } else { @() })
    $strange = @($kinds | Where-Object { $_ -notin 'group', 'allUsers', 'allDevices', 'groupExcluded', 'configurationManagerCollection' }).Count -gt 0
    if (-not (Test-PostureRowValue @($Policy) 'Assignments')) {
        if (-not $hasTargets) { return 'notReturned' }
        return $(if ($strange) { 'unknownKind' } else { 'noCount' })
    }
    $n = 0
    if (-not [int]::TryParse([string](Get-PostureValue $Policy 'Assignments'), [ref]$n) -or $n -lt 0) { return 'noCount' }
    if (-not (Test-PostureValuePresent $Policy 'Targets')) { return 'older' }
    if (-not $hasTargets) { return 'disagree' }
    $(if ($strange) { 'unknownKind' } else { 'disagree' })
}
