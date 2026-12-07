# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Import-PostureControlChain {
    <#
    .SYNOPSIS
        Loads checks/chains.json: control chains, each an ordered list of checks that protect only together.
        Every link must name a check in the catalog, so a chain ships with its checks.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [string] $Path
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path) {
        if (-not $Catalog.Contains('path') -or -not $Catalog['path']) { return @() }
        $Path = Join-Path ([string]$Catalog['path']) 'chains.json'
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $doc = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 10
    $known = @{}; foreach ($c in $Catalog.checks) { $known[[string]$c['id']] = $true }
    $seen = @{}
    $chains = foreach ($ch in @($doc['chains'])) {
        $id = [string]$ch['id']
        if ($id -notmatch '^CH-\d{3}$') { throw "chains.json: chain id '$id' must look like CH-001" }
        if ($seen.ContainsKey($id)) { throw "chains.json: duplicate chain id '$id'" }
        $seen[$id] = $true
        foreach ($k in 'name', 'why') { if ([string]::IsNullOrWhiteSpace([string]$ch[$k])) { throw "chains.json: chain '$id' has no $k" } }
        $links = @($ch['links'])
        if ($links.Count -lt 2) { throw "chains.json: chain '$id' needs at least two links" }
        foreach ($l in $links) {
            if (-not $known.ContainsKey([string]$l['check'])) { throw "chains.json: chain '$id' links to '$($l['check'])', which is not in the catalog" }
            if ([string]::IsNullOrWhiteSpace([string]$l['role'])) { throw "chains.json: chain '$id' link '$($l['check'])' has no role" }
        }
        [ordered]@{ id = $id; name = [string]$ch['name']; why = [string]$ch['why']; links = @($links | ForEach-Object { [ordered]@{ check = [string]$_['check']; role = [string]$_['role'] } }) }
    }
    return @($chains)
}

function Get-PostureControlChainResult {
    <#
    .SYNOPSIS
        Judges each chain against a run's results: pass when every link holds (pass, accepted risk, covered by a
        third party), broken at the first failing link, not evaluated while a link could not be judged or was not
        in the run. A chain none of whose links applies to this run (not applicable, or outside the baseline) is
        left out.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Chain,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result
    )

    $ErrorActionPreference = 'Stop'
    $byId = @{}; foreach ($r in $Result) { $byId[[string]$r.id] = $r }
    $holds = 'pass', 'acceptedRisk', 'coveredBy'
    $out = foreach ($ch in $Chain) {
        $links = @($ch.links | ForEach-Object {
                $r = $byId[$_.check]
                [ordered]@{ check = $_.check; role = $_.role; title = $(if ($r) { [string]$r.title } else { $_.check }); status = $(if ($r) { [string]$r.status } else { 'notEvaluated' }); severity = $(if ($r) { [string]$r.severity } else { $null }) }
            })
        if (@($ch.links | Where-Object { $byId.ContainsKey($_.check) -and [string]$byId[$_.check].status -ne 'notApplicable' }).Count -eq 0) { continue }
        $broken = @($links | Where-Object { $_.status -eq 'fail' } | Select-Object -First 1)
        $open = @($links | Where-Object { $_.status -notin $holds -and $_.status -ne 'fail' })
        $status = $(if ($broken.Count) { 'broken' } elseif ($open.Count) { 'notEvaluated' } else { 'pass' })
        [ordered]@{
            id = $ch.id; name = $ch.name; why = $ch.why; status = $status; links = $links
            brokenAt = $(if ($broken.Count) { $broken[0].check } else { $null })
            held = @($links | Where-Object { $_.status -in $holds }).Count
        }
    }
    return @($out)
}

function Import-PostureLayerSet {
    <#
    .SYNOPSIS
        Loads checks/layers.json: defence-in-depth sets, each an ordered stack of layers made of catalog checks.
        Every check named must be in the catalog.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [string] $Path
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path) {
        if (-not $Catalog.Contains('path') -or -not $Catalog['path']) { return @() }
        $Path = Join-Path ([string]$Catalog['path']) 'layers.json'
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $doc = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 10
    $known = @{}; foreach ($c in $Catalog.checks) { $known[[string]$c['id']] = $true }
    $sets = foreach ($set in @($doc['sets'])) {
        $id = [string]$set['id']
        if ($id -notmatch '^LY-\d{3}$') { throw "layers.json: set id '$id' must look like LY-001" }
        if (@($set['layers']).Count -lt 2) { throw "layers.json: set '$id' needs at least two layers" }
        foreach ($l in @($set['layers'])) {
            if (@($l['checks']).Count -eq 0) { throw "layers.json: set '$id' layer '$($l['name'])' names no checks" }
            foreach ($c in @($l['checks'])) { if (-not $known.ContainsKey([string]$c)) { throw "layers.json: set '$id' names '$c', which is not in the catalog" } }
        }
        [ordered]@{ id = $id; name = [string]$set['name']; domain = [string]$set['domain']; layers = @($set['layers'] | ForEach-Object { [ordered]@{ name = [string]$_['name']; checks = @($_['checks'] | ForEach-Object { [string]$_ }) } }) }
    }
    return @($sets)
}

function Get-PostureLayerSetResult {
    <#
    .SYNOPSIS
        Judges each layer from a run's results: passed and total count the evaluated checks (pass, accepted or
        covered hold; fail does not); holds, partial, missing; unknown when none could be judged and one has no answer;
        or not applicable. notEvaluated counts the checks with no answer. A set
        with no layer that applies is left out.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $LayerSet,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result
    )

    $ErrorActionPreference = 'Stop'
    $byId = @{}; foreach ($r in $Result) { $byId[[string]$r.id] = $r }
    $holds = 'pass', 'acceptedRisk', 'coveredBy'
    $out = foreach ($set in $LayerSet) {
        $layers = @($set.layers | ForEach-Object {
                $judged = @($_.checks | Where-Object { $byId.ContainsKey($_) -and [string]$byId[$_].status -in @($holds + 'fail') })
                $passed = @($judged | Where-Object { [string]$byId[$_].status -in $holds }).Count
                $open = @($_.checks | Where-Object { $byId.ContainsKey($_) -and [string]$byId[$_].status -eq 'notEvaluated' }).Count
                $status = $(if ($judged.Count -eq 0) { if ($open) { 'unknown' } else { 'na' } } elseif ($passed -eq $judged.Count) { 'pass' } elseif ($passed -eq 0) { 'fail' } else { 'partial' })
                [ordered]@{ label = $_.name; passed = $passed; total = $judged.Count; status = $status; notEvaluated = $open; checks = @($_.checks) }
            })
        $live = @($layers | Where-Object { $_.status -notin 'na', 'unknown' })
        $blank = @($layers | Where-Object { $_.status -eq 'unknown' }).Count
        if ($live.Count -eq 0) { continue }
        $hold = @($live | Where-Object { $_.status -eq 'pass' }).Count
        $worst = @($live | Where-Object { $_.status -eq 'fail' } | Select-Object -First 1)
        [ordered]@{
            id = $set.id; name = $set.name; domain = $set.domain; layers = $layers
            takeaway = "$hold of $($live.Count) layers hold$(if ($worst.Count) { "; the $($worst[0].label.Split(':')[0].ToLowerInvariant()) layer is missing" })$(if ($blank) { "; $blank $(if ($blank -eq 1) { 'has' } else { 'have' }) no answer yet" })."
        }
    }
    return @($out)
}

function Get-PostureOutcomeResult {
    <#
    .SYNOPSIS
        checks/outcomes.json judged against a run: each outcome's weighted pass rate over its evaluated checks, the
        failing ones, and the same score for each earlier run in -History (Get-PostureScoreHistory) for a sparkline.
        Every check named must be in the catalog. An outcome with nothing evaluated is left out. Each carries its
        coverage (Get-PostureScoreCoverage), as every score does, over -Domain only when it is given. With -Domain an
        earlier run's score counts the checks of those domains only (the catalog's domain for each check): the
        current run is already scoped by the licence (Limit-PostureResultsToEntitlement), so the two compare like
        with like after the tier drops. Each outcome carries tiers, the licence tier of each point of its trend (the
        earlier run's, then -Tier for this one; $null where a run does not say), for the mark on a change of tier.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result,
        [object[]] $History = @(),
        # The licensed domains when the tier is not full; the coverage and the earlier runs count their checks only.
        [AllowNull()] [string[]] $Domain,
        # This run's licence tier, the last point's.
        [AllowNull()] [AllowEmptyString()] [string] $Tier
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Catalog.Contains('path') -or -not $Catalog['path']) { return @() }
    $path = Join-Path ([string]$Catalog['path']) 'outcomes.json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @() }
    $doc = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 10
    $known = @{}; $domainOf = @{}; foreach ($c in $Catalog.checks) { $known[[string]$c['id']] = $true; $domainOf[[string]$c['id']] = [string]$c['domain'] }
    $weight = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }
    $scoreOf = {
        param([string[]] $Ids, $Lookup)
        $e = 0; $p = 0
        foreach ($id in $Ids) { $x = $Lookup[$id]; if (-not $x -or [string]$x.status -notin 'pass', 'fail', 'acceptedRisk') { continue }; $w = $weight[[string]$x.severity]; if (-not $w) { $w = 1 }; $p += $w; if ([string]$x.status -ne 'fail') { $e += $w } }
        if ($p -gt 0) { [Math]::Round(100.0 * $e / $p) } else { $null }
    }
    $now = @{}; foreach ($r in $Result) { $now[[string]$r.id] = @{ status = [string]$r.status; severity = [string]$r.severity; title = [string]$r.title; domain = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['domain'] } elseif ($r.PSObject.Properties['domain']) { $r.domain }) } }
    $out = foreach ($o in @($doc['outcomes'])) {
        foreach ($c in @($o['checks'])) { if (-not $known.ContainsKey([string]$c)) { throw "outcomes.json: $($o['id']) names '$c', which is not in the catalog" } }
        $ids = @($o['checks'] | ForEach-Object { [string]$_ })
        $score = & $scoreOf $ids $now
        if ($null -eq $score) { continue }
        $pastIds = $(if ($null -eq $Domain) { $ids } else { @($ids | Where-Object { $domainOf[$_] -in $Domain }) })
        # A run with nothing judged in the outcome has no point, and its tier goes with it.
        $past = @(foreach ($run in @($History)) { if ($run.Contains('results')) { $s = & $scoreOf $pastIds $run.results; if ($null -ne $s) { , @($s, $(if ($run.Contains('tier') -and $run['tier']) { [string]$run['tier'] } else { $null })) } } })
        $trend = @($past | ForEach-Object { $_[0] }) + @($score)
        $tiers = @($past | ForEach-Object { $_[1] }) + @($(if ($Tier) { $Tier } else { $null }))
        [ordered]@{
            id = [string]$o['id']; name = [string]$o['name']; what = [string]$o['what']; score = $score; trend = @($trend); tiers = @($tiers)
            coverage = (Get-PostureScoreCoverage -Result @($ids | Where-Object { $now.ContainsKey($_) } | ForEach-Object { [ordered]@{ id = $_; domain = $now[$_].domain; title = $now[$_].title; status = $now[$_].status; severity = $now[$_].severity } }) -Domain $Domain)
            failing = @($ids | Where-Object { $now.ContainsKey($_) -and $now[$_].status -eq 'fail' } | ForEach-Object { [ordered]@{ id = $_; title = $now[$_].title } })
        }
    }
    return @($out)
}

function Get-PostureJourneyResult {
    <#
    .SYNOPSIS
        checks/journeys.json judged against a run: each journey's steps, in order, with the result of the check behind
        each. A step is on when its check passes (or is covered or accepted), off when it fails, and not known when it
        could not be evaluated or does not apply. Every check named must be in the catalog.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [Parameter()] [AllowEmptyCollection()] [object[]] $Result = @(),
        [string] $Path
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path) {
        if (-not $Catalog.Contains('path') -or -not $Catalog['path']) { return @() }
        $Path = Join-Path ([string]$Catalog['path']) 'journeys.json'
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $doc = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 10
    $known = @{}; foreach ($c in $Catalog.checks) { $known[[string]$c['id']] = $true }
    $status = @{}; foreach ($r in $Result) { $status[[string]$r.id] = [string]$r.status }
    $out = foreach ($j in @($doc['journeys'])) {
        $id = [string]$j['id']
        if ($id -notmatch '^JR-\d{3}$') { throw "journeys.json: journey id '$id' must look like JR-001" }
        foreach ($s in @($j['steps'])) { if (-not $known.ContainsKey([string]$s['check'])) { throw "journeys.json: $id names '$($s['check'])', which is not in the catalog" } }
        $steps = @(@($j['steps']) | ForEach-Object {
                $st = $(if ($status.ContainsKey([string]$_['check'])) { $status[[string]$_['check']] } else { 'notEvaluated' })
                [ordered]@{ check = [string]$_['check']; label = [string]$_['label']; status = $st; state = $(switch ($st) { { $_ -in 'pass', 'coveredBy', 'acceptedRisk' } { 'on' } 'fail' { 'off' } default { 'unknown' } }) }
            })
        [ordered]@{ id = $id; name = [string]$j['name']; domain = [string]$j['domain']; why = [string]$j['why']; steps = $steps; on = @($steps | Where-Object { $_.state -eq 'on' }).Count; known = @($steps | Where-Object { $_.state -ne 'unknown' }).Count }
    }
    return @($out)
}
