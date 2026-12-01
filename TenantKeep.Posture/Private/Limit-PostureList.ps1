# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Every cap in a collector goes through this file. A collector that stops at a fixed number, or reads a fixed stretch
# of time, writes what it covered into the step's summary, so a check never judges what was kept as if it were all
# there is (the evidence contract). tests/Caps.Tests.ps1 fails on a cap written anywhere else in a collector, and
# lists every cap held here.

function Limit-PostureList {
    <#
    .SYNOPSIS
        Keeps the first -Limit items of a list in memory and says how much it kept.
    .DESCRIPTION
        For a list whose items each cost a request of their own (a Sentinel workspace's configuration, a private
        application's assignments): the list itself is whole, and only the first -Limit items are read further.
        Returns @{ Items = <the first -Limit>; Coverage = <Get-PostureCoverage> }, and the caller writes Coverage
        into the step's summary.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object[]] $InputObject,
        [Parameter(Mandatory)] [ValidateRange(1, [int]::MaxValue)] [int] $Limit
    )

    $ErrorActionPreference = 'Stop'
    # @($null) is one item; nothing to cut is no items.
    $all = @()
    if ($null -ne $InputObject) { $all = @($InputObject) }
    $kept = @($all | Select-Object -First $Limit)
    return @{ Items = $kept; Coverage = (Get-PostureCoverage -Read $kept.Count -Total $all.Count -Limit $Limit) }
}

function Get-PostureCoverage {
    <#
    .SYNOPSIS
        The record a summary carries of how much a capped read covered.
    .DESCRIPTION
        Read: how many were kept, read or counted. Total: how many there are, or null when the read cannot know (a
        tally that stops counting at its ceiling). Truncated: some were left out; given, or worked out from Total.
        Limit: the cap. WindowDays: for a read that covers a stretch of time, how many days back it reaches, and
        only then.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [long] $Read,
        [Nullable[long]] $Total,
        [Nullable[long]] $Limit,
        [Nullable[bool]] $Truncated,
        [ValidateRange(0, 3650)] [int] $WindowDays = 0
    )

    $ErrorActionPreference = 'Stop'
    $cut = $(if ($null -ne $Truncated) { [bool]$Truncated } elseif ($null -ne $Total) { $Total -gt $Read } else { $null })
    $record = [ordered]@{ Read = $Read; Total = $Total; Truncated = $cut; Limit = $Limit }
    if ($WindowDays -gt 0) { $record.WindowDays = $WindowDays }
    return $record
}
