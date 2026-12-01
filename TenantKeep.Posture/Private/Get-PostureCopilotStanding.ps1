# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureCopilotStanding {
    <#
    .SYNOPSIS
        The Copilot readiness gates of a run in one sentence, for a run that is not blocked: what passes, and apart
        from that what another product covers and what is an accepted risk. Both report formats print it.
    .PARAMETER Gate
        The gates (status, hard).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Gate)

    $ErrorActionPreference = 'Stop'
    $count = { param([string] $Status) @($Gate | Where-Object { $_.status -eq $Status }).Count }
    $pass = & $count 'pass'; $covered = & $count 'coveredBy'; $accepted = & $count 'acceptedRisk'
    $hardHeld = @($Gate | Where-Object { $_.hard -and $_.status -ne 'pass' }).Count -gt 0
    $text = "Every hard gate passes$(if ($hardHeld) { ', is an accepted risk or is covered by another product' }); $pass of $($pass + $covered + $accepted + (& $count 'fail')) evaluated gates pass"
    if ($covered) { $text += ", $covered covered by another product" }
    if ($accepted) { $text += ", $accepted accepted" }
    return "$text.$(if ($covered + $accepted) { ' Covered and accepted gates count as ready.' })"
}
