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

        Should the results with every unknown row counted together (-Combined) differ from the provider's own in a
        fact, list or ruling that no source changes alone (two policies that each set half of one fact), every source
        is returned: some bear on it only together, and which ones is not known, so naming fewer could leave one out.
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
    # The lines (by position) on which any of the results differs from the provider's own.
    $changed = { param([object[]] $Results) @(foreach ($r in $Results) { $theirs = @(& $seen $r); for ($i = 0; $i -lt $own.Count; $i++) { if ($theirs[$i] -ne $own[$i]) { $i } } }) | Select-Object -Unique }
    $bearing = [System.Collections.Generic.List[object]]::new()
    $explained = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($s in @($Sources | Where-Object { $_ -is [System.Collections.IDictionary] })) {
        $mine = @(& $changed @($s['results']))
        if ($mine.Count -gt 0) { $bearing.Add($s); foreach ($i in $mine) { $null = $explained.Add([int]$i) } }
    }
    if ($Combined.Count -gt 0 -and @(& $changed $Combined | Where-Object { -not $explained.Contains([int]$_) }).Count -gt 0) { return @($Sources) }
    @($bearing)
}
