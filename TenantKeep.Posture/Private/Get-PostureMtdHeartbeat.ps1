# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureMtdHeartbeat {
    <#
    .SYNOPSIS
        When Intune last heard from a mobile threat defense connector, a row of 09-intune-mde-connector.json, judged
        against the smaller of the check's limit and the tenant's own: the one reading DEV-012, EP-061 and EP-065 share.
    .DESCRIPTION
        Returns @{ heard; recent; days; limit; limitFrom; detail; unsaid; collectAgain }:

        - heard 'days': LastHeartbeatDateTime is a date and DaysSinceLastHeartbeat, which the collector counts at the
          read, a whole number. recent is whether the days are within the limit.
        - heard 'never': LastHeartbeatDateTime is there and empty, or dated in year 1 (0001-01-01, .NET's empty date).
          Graph sent the property with no heartbeat in it, so the connector has never reported (decided 2026-12-08):
          recent is $false, whatever count of days an earlier collector worked out from year 1. An empty date counts
          only on a row that has DaysSinceLastHeartbeat, null or not, which the collector writes on every row from
          0.4.1: runs before it wrote the date empty whether or not Graph sent one, and no count.
        - heard 'unsaid': the row does not say. LastHeartbeatDateTime is not there (Graph did not send it, and the
          collectors leave out what Graph did not send), is not a date, is empty on a row with no count of days, or is
          a date with no count of days (runs before 0.4.1 did not count them). recent is $null, and unsaid says what is missing in a clause; collectAgain
          says whether a collection by this version would read it.

        The limit is the smaller of MaxDays (the check's threshold) and the connector's
        PartnerUnresponsivenessThresholdInDays: "the number of days without receiving a heartbeat from a Mobile Threat
        Defense partner before the partner is marked as unresponsive", after which Intune ignores the partner's data
        (Graph beta, mobileThreatDefenseConnector). Microsoft documents no default for it (verify). Where it is not
        there, or not a whole number of at least 1, MaxDays stands: 0 has no documented meaning (verify) and is not
        taken as a limit of its own. limitFrom is 'tenant' or 'check'.

        detail, for a connector that is not recent, is the text of an affected row. It starts "enabled", so a caller
        uses it only for a connector whose PartnerState is enabled.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter()] [AllowNull()] [object] $Row,
        [Parameter(Mandatory)] [int] $MaxDays
    )

    $ErrorActionPreference = 'Stop'
    $whole = { param($x) if ($x -is [int] -or $x -is [long]) { [long]$x } else { $null } }

    # The tenant's own limit is optional: without it the check's limit is the bar, so its absence is an answer.
    $limit = [long]$MaxDays; $limitFrom = 'check'
    $tenant = & $whole (Get-PostureValue $Row 'PartnerUnresponsivenessThresholdInDays' -AbsentIsAnswer)
    if ($null -ne $tenant -and $tenant -ge 1 -and $tenant -lt $limit) { $limit = $tenant; $limitFrom = 'tenant' }
    $limitText = $(if ($limitFrom -eq 'tenant') { "$limit days the tenant set before Intune marks a partner unresponsive" } else { "$limit days this check allows" })

    $out = @{ heard = 'unsaid'; recent = $null; days = $null; limit = $limit; limitFrom = $limitFrom; detail = $null; unsaid = $null; collectAgain = $false }

    # There and null is Graph's answer that there has been no heartbeat; not there is no answer (Test-PostureValuePresent).
    if (-not (Test-PostureValuePresent $Row 'LastHeartbeatDateTime')) {
        $out.unsaid = 'when Intune last heard from it (Graph sent no lastHeartbeatDateTime for it; the connector''s page in the Intune admin center shows its last heartbeat)'
        return $out
    }
    $raw = Get-PostureValue $Row 'LastHeartbeatDateTime'
    $at = $null
    if ($null -ne $raw -and "$raw" -ne '') {
        try { $at = ConvertTo-PostureUtcDateTime $raw } catch { $at = $null }
        if ($null -eq $at) {
            $out.unsaid = "when Intune last heard from it (its lastHeartbeatDateTime, $raw, is not a date)"
            return $out
        }
    }
    # An empty date from a run before 0.4.1 (no DaysSinceLastHeartbeat on the row) cannot tell "never reported" from
    # "Graph did not send it". Year 1 is a value Graph sent, whichever run wrote it.
    if ($null -eq $at -and -not (Test-PostureValuePresent $Row 'DaysSinceLastHeartbeat')) {
        $out.unsaid = 'when Intune last heard from it (a run before 0.4.1 wrote an empty date whether or not Graph sent one)'
        $out.collectAgain = $true
        return $out
    }
    if ($null -eq $at -or $at.Year -le 1) {
        $out.heard = 'never'; $out.recent = $false
        $out.detail = 'enabled, but has never reported a heartbeat'
        return $out
    }

    $days = & $whole (Get-PostureValue $Row 'DaysSinceLastHeartbeat')
    if ($null -eq $days -or $days -lt 0) {
        $out.unsaid = 'how many days before the read Intune last heard from it (runs before 0.4.1 did not count the days)'
        $out.collectAgain = $true
        return $out
    }
    $out.heard = 'days'; $out.days = $days; $out.recent = ($days -le $limit)
    if (-not $out.recent) { $out.detail = "enabled, last heard from $days days before the read, more than the $limitText" }
    return $out
}
