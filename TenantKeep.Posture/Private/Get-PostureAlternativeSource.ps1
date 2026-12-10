# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureAlternativeSource {
    <#
    .SYNOPSIS
        Of the rows a fact provider does not know (alternatives.sources), the ones that bear on a check.
    .DESCRIPTION
        Each source is @{ name; results }: one row, or one group of rows, the provider does not know the kind or reach
        of, with the provider's results worked out with that source alone counted each way and every other unknown row
        left out, as the provider's own facts leave it out. A source bears on the check when one of its results differs
        from the provider's own: in a fact the check's pass expression reads, in the list the check names as affected,
        or in whether the check is ruled out (notEvaluated, notApplicable, available). Each source is returned as it
        was given.

        Should the results with every unknown row counted together (-Combined) change a fact, list or ruling in a way
        the sources alone do not account for, case by case (the best case, the worst), every source is returned: some
        bear on it only together (two policies that each set half of one fact), and which ones is not known, so naming
        fewer could leave one out. A line is accounted for when one source alone gives it the value it has together; a
        number also when its change together lies between the largest change one source makes alone and the sum of
        them, every change the same way (two policies that each add one to a count, or two that each add the same
        family to a count of families); and the affected list also when each entry it gains together is gained by
        some source alone and each entry it loses is lost by some source alone (two policies that each add a name).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Check,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Facts,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Sources,
        [Parameter()] [AllowEmptyCollection()] [object[]] $Combined = @()
    )

    $ErrorActionPreference = 'Stop'
    $id = [string]$Check['id']
    $reads = @([regex]::Matches([string]$Check['pass'], 'facts\.([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    $listKey = $(if ($Check.Contains('affected') -and $Check['affected']) { ([string]$Check['affected']) -replace '^facts\.', '' } else { '' })
    $part = { param($Of, [string] $Key) if ($Of -is [System.Collections.IDictionary] -and $Of.Contains($Key) -and $Of[$Key] -is [System.Collections.IDictionary]) { $Of[$Key] } else { @{} } }
    $value = { param([System.Collections.IDictionary] $Of, [string] $Key) if ($Of.Contains($Key)) { ConvertTo-Json -InputObject $Of[$Key] -Depth 8 -Compress } else { '(none)' } }
    # What the check sees of one set of results, a line of text for each fact, list and ruling it reads.
    $seen = {
        param($Of)
        $f = & $part $Of 'facts'
        $lines = @(foreach ($k in $reads) { "$k=$(& $value $f $k)" })
        if ($listKey) { $lines += "affected=$(& $value (& $part $Of 'affected') $listKey)" }
        $lines += "available=$($Of -isnot [System.Collections.IDictionary] -or $Of['available'] -ne $false)"
        foreach ($k in 'notEvaluated', 'notApplicable') { $lines += "$k=$((& $part $Of $k).Contains($id))" }
        $lines
    }
    $own = @(& $seen $Facts)
    $sourceList = @($Sources | Where-Object { $_ -is [System.Collections.IDictionary] })
    $seenOf = @(foreach ($s in $sourceList) { , @(foreach ($r in @($s['results'])) { , @(& $seen $r) }) })
    $bearing = [System.Collections.Generic.List[object]]::new()
    for ($n = 0; $n -lt $sourceList.Count; $n++) {
        $differs = @(foreach ($theirs in $seenOf[$n]) { for ($i = 0; $i -lt $own.Count; $i++) { if ($theirs[$i] -ne $own[$i]) { $i } } })
        if ($differs.Count -gt 0) { $bearing.Add($sourceList[$n]) }
    }
    # The affected list's entries, one line of text each; $null when the results carry no such list.
    $listAt = $(if ($listKey) { $reads.Count } else { -1 })
    $entriesOf = {
        param($Of)
        $a = & $part $Of 'affected'
        if (-not $a.Contains($listKey)) { return $null }
        , @(@($a[$listKey]) | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 8 -Compress })
    }
    # A fact's value as a number, or $null when it is not one.
    $numberOf = { param([string] $Line) $n = 0.0; if ($Line -match '^[^=]+=(-?[0-9][0-9.eE+-]*)$' -and [double]::TryParse($Matches[1], [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $n } else { $null } }
    $ownEntries = $(if ($listAt -ge 0) { & $entriesOf $Facts } else { $null })
    # Each line the results together change, checked against what the sources do alone in the same case.
    for ($j = 0; $j -lt $Combined.Count; $j++) {
        $together = @(& $seen $Combined[$j])
        $alone = @(for ($n = 0; $n -lt $sourceList.Count; $n++) { if ($seenOf[$n].Count -gt $j) { $n } })
        for ($i = 0; $i -lt $own.Count; $i++) {
            if ($together[$i] -eq $own[$i]) { continue }
            if (@($alone | Where-Object { $seenOf[$_][$j][$i] -eq $together[$i] }).Count -gt 0) { continue }
            if ($i -lt $reads.Count) {
                $was = & $numberOf $own[$i]; $now = & $numberOf $together[$i]
                $each = @($alone | ForEach-Object { & $numberOf $seenOf[$_][$j][$i] })
                if ($null -ne $was -and $null -ne $now -and @($each | Where-Object { $null -eq $_ }).Count -eq 0) {
                    # Between the largest change one source makes alone and the sum of them all, every change the
                    # same way: a count of distinct things (two firewall policies make one more family, not two)
                    # grows by less than the sum, never by less than the largest.
                    $change = $now - $was
                    $singles = @($each | ForEach-Object { $_ - $was } | Where-Object { $_ -ne 0 })
                    $sameWay = @($singles | Where-Object { [Math]::Sign($_) -ne [Math]::Sign($change) }).Count -eq 0
                    $sum = 0.0; $largest = 0.0; foreach ($x in $singles) { $sum += [Math]::Abs($x); $largest = [Math]::Max($largest, [Math]::Abs($x)) }
                    if ($singles.Count -gt 0 -and $sameWay -and [Math]::Abs($change) -ge $largest -and [Math]::Abs($change) -le $sum) { continue }
                }
            }
            elseif ($i -eq $listAt -and $null -ne $ownEntries) {
                $now = & $entriesOf $Combined[$j]
                $each = @($alone | ForEach-Object { , (& $entriesOf @($sourceList[$_]['results'])[$j]) })
                if ($null -ne $now -and @($each | Where-Object { $null -eq $_ }).Count -eq 0) {
                    $gained = @($now | Where-Object { $_ -notin $ownEntries })
                    $lost = @($ownEntries | Where-Object { $_ -notin $now })
                    $unexplained = @($gained | Where-Object { $e = $_; @($each | Where-Object { $e -in $_ }).Count -eq 0 }) + @($lost | Where-Object { $e = $_; @($each | Where-Object { $e -notin $_ }).Count -eq 0 })
                    if ($unexplained.Count -eq 0) { continue }
                }
            }
            return @($Sources)
        }
    }
    @($bearing)
}
