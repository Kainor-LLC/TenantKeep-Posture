# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# Below this share of checks judged, a score is labelled partial wherever it is shown (decided 2026-12-04).
$script:PostureScoreCoverageThreshold = 90

function Get-PostureScoreCoverage {
    <#
    .SYNOPSIS
        How much of a set of results a score rests on: the checks judged against the checks that could have been.
    .DESCRIPTION
        The score is a weighted pass rate over the checks judged (pass, fail and accepted risk), so a check that
        loses its answer leaves the score, and the score can rise. Coverage says how many were left out. Judged is
        pass, fail and accepted risk, the checks the score counts. The denominator is those plus the checks not
        evaluated: the ones that apply to the tenant and could have been judged with the evidence. Not applicable and
        covered by another product are left out of both, since no evidence would ever judge them.

        The percentage is rounded down, so a score shown at 90% or more rests on at least 90% of its checks. Below
        $script:PostureScoreCoverageThreshold the coverage is partial, and it names the checks not evaluated of
        critical or high severity, the first -Listed of them, critical first.

        Results are the engine's (objects or dictionaries with id, domain, title, status and severity).

        -Domain is the licensed domains when the tier is not full. A check outside them was left out by the tier, not
        for want of evidence, so it counts in neither number, like a check that does not apply. The test is the
        check's domain, never its reason text: a check outside the tier that was already not evaluated or not
        applicable keeps its own reason. A result with no domain is left out when -Domain is given.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result,
        [int] $Listed = 5,
        [AllowNull()] [string[]] $Domain
    )

    $ErrorActionPreference = 'Stop'
    # A result from the engine is an object; one read back from an earlier run's checks.json is a dictionary, and
    # the slim ones of the score history carry no id or title.
    $get = { param($x, [string] $Name) if ($x -is [System.Collections.IDictionary]) { $x[$Name] } elseif ($x.PSObject.Properties[$Name]) { $x.$Name } }
    $judged = 0
    $missing = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $Result) {
        if ($null -eq $r) { continue }
        if ($null -ne $Domain -and [string](& $get $r 'domain') -notin $Domain) { continue }
        $status = [string](& $get $r 'status')
        if ($status -in 'pass', 'fail', 'acceptedRisk') { $judged++ }
        elseif ($status -eq 'notEvaluated') { $missing.Add($r) }
    }
    $total = $judged + $missing.Count
    $threshold = $script:PostureScoreCoverageThreshold
    $pct = $(if ($total -gt 0) { [int][Math]::Floor(100.0 * $judged / $total) } else { $null })
    $partial = ($total -gt 0 -and 100 * $judged -lt $threshold * $total)
    $rank = @{ Critical = 0; High = 1 }
    $serious = @($missing | ForEach-Object { [ordered]@{ id = [string](& $get $_ 'id'); title = [string](& $get $_ 'title'); severity = [string](& $get $_ 'severity') } } | Where-Object { $rank.ContainsKey($_.severity) } | Sort-Object { $rank[$_.severity] }, { $_.id })
    $named = @($serious | Select-Object -First $Listed)
    [ordered]@{
        judged       = $judged
        notEvaluated = $missing.Count
        total        = $total
        pct          = $pct
        threshold    = $threshold
        partial      = $partial
        text         = $(if ($total -gt 0) { "$judged of $total checks judged ($pct%)" } else { 'no check to judge' })
        label        = $(if ($partial) { "Partial score: $pct% of checks could be judged." } else { $null })
        missing      = @($named)
        missingMore  = $serious.Count - $named.Count
        missingTotal = $serious.Count
    }
}

function Format-PostureScoreLine {
    <#
    .SYNOPSIS
        A score with its coverage, as every output writes it: "Score 68", a middle dot, "455 of 566 checks judged (80%)".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object] $Value,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Coverage,
        [string] $Name = 'Score'
    )
    "$Name $(if ($null -ne $Value) { $Value } else { 'n/a' }) $([char]0x00B7) $($Coverage['text'])"
}

function Format-PosturePartialScore {
    <#
    .SYNOPSIS
        The label of a partial score with the serious checks it is missing, or nothing when the score is not partial:
        "Partial score: 80% of checks could be judged. Not judged, of critical or high severity: AZ-001 (title), ...
        and 4 more."
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Coverage)
    if (-not $Coverage['partial']) { return $null }
    $names = @($Coverage['missing'] | ForEach-Object { "$($_.id) ($($_.title))" })
    $more = [int]$Coverage['missingMore']
    $list = $(if ($names.Count -eq 0) { '' } else {
            ' Not judged, of critical or high severity: ' + ($names -join ', ') + $(if ($more -gt 0) { ", and $more more" }) + '.'
        })
    "$($Coverage['label'])$list"
}
