# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function ConvertTo-PostureReportModel {
    <#
    .SYNOPSIS
        Builds the report model every renderer reads (spec 3 and 7): score, headline numbers, domain scorecards,
        the admins table, recommendations in the four buckets, CA pages and the appendix.
    .DESCRIPTION
        Input is an engine run (Invoke-PostureCheckEvaluation output), the catalog, the evidence folder, the
        profile, exceptions and brand. Score method: weighted pass rate over evaluated checks, Critical 4, High 3,
        Medium 2, Low 1; accepted risk counts as pass and is marked. Grades: A 90+, B 80+, C 70+, D 60+, F below.
        Every score carries its coverage (Get-PostureScoreCoverage): the checks judged out of those plus the checks not
        evaluated, labelled partial below 90%. Overall it is score.coverage; on a domain, coverage beside score.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Run,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $OrgProfile,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Brand,
        [AllowEmptyCollection()] [object[]] $Exception = @(),
        [string] $Template = 'Full',
        [System.Collections.IDictionary] $Previous,
        [System.Collections.IDictionary] $BaselineModel,
        [System.Collections.IDictionary] $Entitlement,
        # The report owner's licence prices by SKU part number (Read-PosturePriceFile), for the advisor to choose with.
        # They go no further than the advisor: nothing of them is in the model this function returns.
        [System.Collections.IDictionary] $LicensePrice = @{},
        # Filled by the advisor with how it chose. For the console and the run's logs, never for the model.
        [System.Collections.IDictionary] $LicenseRecord,
        [datetime] $GeneratedUtc = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    # Second verification of the licence, independent of the engine's record (docs/licensing.md, Hardening).
    if (-not $Entitlement) { $Entitlement = Get-PostureEntitlement -Evidence $Evidence }
    $Entitlement = Confirm-PostureEntitlement -Entitlement $Entitlement
    $Run = [ordered]@{} + $Run
    $Run.results = Limit-PostureResultsToEntitlement -Results @($Run.results) -Entitlement $Entitlement
    $Run.entitlement = ConvertTo-PostureEntitlementRecord -Entitlement $Entitlement
    # Coverage below the full tier counts the licensed domains only: a check the tier leaves out was not missing
    # evidence, so it counts in neither number (Get-PostureScoreCoverage -Domain). $null means every domain.
    $coverageDomains = $(if ($Entitlement['domains'] -is [string] -and $Entitlement['domains'] -eq '*') { $null } else { [string[]]@($Entitlement['domains']) })
    $buildState = $(if (Get-Variable -Name PostureBuildState -Scope Script -ValueOnly -ErrorAction SilentlyContinue) { $script:PostureBuildState } else { @{ state = 'development'; detail = 'Development build: no signed release manifest.'; version = $script:ModuleVersion; changed = @() } })
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    # Parsed once per evaluation and shared with the other domains (Read-PostureEvidenceFile); a missing file is
    # $null, an empty one an empty array.
    $load = {
        param([string] $Name)
        $parsed = Read-PostureEvidenceFile -Folder $Evidence -Name $Name
        if ($null -eq $parsed) { return $null }
        if ($parsed -is [array] -and $parsed.Count -eq 0) { return , @() }
        return $parsed
    }
    $byId = @{}; foreach ($c in $Catalog.checks) { $byId[[string]$c['id']] = $c }
    $results = @($Run.results)

    # Score
    $weight = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }
    $scored = @($results | Where-Object { $_.status -in @('pass', 'fail', 'acceptedRisk') })
    $earned = 0; $possible = 0
    foreach ($r in $scored) { $w = $weight[[string]$r.severity]; if (-not $w) { $w = 1 }; $possible += $w; if ($r.status -ne 'fail') { $earned += $w } }
    $score = if ($possible -gt 0) { [Math]::Round(100.0 * $earned / $possible) } else { $null }
    $grade = if ($null -eq $score) { 'n/a' } elseif ($score -ge 90) { 'A' } elseif ($score -ge 80) { 'B' } elseif ($score -ge 70) { 'C' } elseif ($score -ge 60) { 'D' } else { 'F' }
    # What the score rests on: a check with no answer leaves the score, so the score can rise when evidence is lost.
    # Every output shows this beside the score, and below the threshold labels the score partial.
    $scoreCoverage = Get-PostureScoreCoverage -Result $results -Domain $coverageDomains

    # Domain labels in report order (spec 3), those present in the catalog first.
    # Domains in report order with their labels, from checks/catalog.json; a custom catalog without the list falls
    # back to the domains its checks name.
    $domainLabels = [ordered]@{}
    if ($Catalog.Contains('domains') -and $Catalog['domains'] -and @($Catalog['domains'].Keys).Count) { foreach ($k in $Catalog['domains'].Keys) { $domainLabels[$k] = $Catalog['domains'][$k] } }
    foreach ($c in $Catalog.checks) { $dk = [string]$c['domain']; if ($dk -and -not $domainLabels.Contains($dk)) { $domainLabels[$dk] = $dk } }
    $notCollected = [System.Collections.Generic.List[object]]::new()
    $domains = foreach ($d in $domainLabels.Keys) {
        $dr = @($results | Where-Object { $_.domain -eq $d })
        if ($dr.Count -eq 0) { continue }
        # Every check unevaluated means the evidence for the domain is not there; list it as not collected, with the reason.
        if (@($dr | Where-Object { $_.status -notin @('notEvaluated', 'notApplicable') }).Count -eq 0) {
            $notCollected.Add([ordered]@{ key = $d; label = $domainLabels[$d]; reason = [string](@($dr | ForEach-Object { $_.reason } | Where-Object { $_ })[0]) })
            continue
        }
        $counts = [ordered]@{}
        foreach ($st in 'pass', 'fail', 'notEvaluated', 'notApplicable', 'acceptedRisk', 'coveredBy') { $counts[$st] = @($dr | Where-Object { $_.status -eq $st }).Count }
        $ds = @($dr | Where-Object { $_.status -in @('pass', 'fail', 'acceptedRisk') })
        $de = 0; $dp = 0
        foreach ($r in $ds) { $w = $weight[[string]$r.severity]; if (-not $w) { $w = 1 }; $dp += $w; if ($r.status -ne 'fail') { $de += $w } }
        $dinfo = $Run.domains[$d]
        [ordered]@{
            key       = $d
            label     = $domainLabels[$d]
            score     = $(if ($dp -gt 0) { [Math]::Round(100.0 * $de / $dp) } else { $null })
            coverage  = (Get-PostureScoreCoverage -Result $dr -Domain $coverageDomains)
            counts    = $counts
            available = $(if ($dinfo) { [bool]$dinfo.available } else { $false })
            reason    = $(if ($dinfo) { $dinfo.reason } else { 'No results' })
            checks    = @($dr | Sort-Object { @{ fail = 0; acceptedRisk = 1; notEvaluated = 2; coveredBy = 3; notApplicable = 4; pass = 5 }[[string]$_.status] }, { @{ Critical = 0; High = 1; Medium = 2; Low = 3 }[[string]$_.severity] }, { $_.id })
            narrative = $(switch ($counts.fail) { 0 { 'Every evaluated check passes.' } 1 { 'One check fails; see the table.' } default { "$($counts.fail) checks fail, starting with the highest severity." } })
        }
    }
    $domainsNotCollected = @($domainLabels.Keys | Where-Object { $_ -notin @($domains | ForEach-Object { $_.key }) } | ForEach-Object { $k = $_; $hit = @($notCollected | Where-Object { $_.key -eq $k }); if ($hit.Count -gt 0) { $hit[0] } else { [ordered]@{ key = $k; label = $domainLabels[$k]; reason = 'Not in the catalog yet' } } })

    # Headline numbers (spec 3). Null means not collected yet.
    $authFacts = if ($Run.domains['auth']) { $Run.domains['auth'].facts } else { @{} }
    $idFacts = if ($Run.domains['identity']) { $Run.domains['identity'].facts } else { @{} }
    $devFacts = if ($Run.domains['devices']) { $Run.domains['devices'].facts } else { @{} }
    $admins = [double](& $v $authFacts 'admins'); $without = [double](& $v $authFacts 'adminsWithoutPhishingResistant')
    # A number the check itself could not stand behind (a group that holds a role was not opened, so the count is
    # a floor) is not a headline.
    $noAnswer = @{}; foreach ($x in @($results | Where-Object { $_.id -in 'AU-008', 'ID-001' -and $_.status -eq 'notEvaluated' })) { $noAnswer[[string]$x.id] = $true }
    $headline = [ordered]@{
        mfaRegisteredPct         = & $v $authFacts 'mfaRegisteredPct'
        adminsPhishingResistantPct = $(if ($admins -gt 0 -and -not $noAnswer.ContainsKey('AU-008')) { [Math]::Round(100.0 * ($admins - $without) / $admins, 1) } else { $null })
        permanentGlobalAdmins    = $(if ($noAnswer.ContainsKey('ID-001')) { $null } else { & $v $idFacts 'globalAdmins' })
        intuneCompliancePct      = & $v $devFacts 'intuneCompliancePct'
        externalExposure         = $null
        copilotReadinessPct      = $null
        copilotBlocked           = $false
    }

    # Copilot readiness (spec 4.7): hard gates must all pass before the page shows anything but Blocked; readiness is
    # the gates that pass, are covered or are accepted over the evaluated gates, with the not-evaluated rows listed. Statuses come from the engine; the gate
    # codes and hard flags from the catalog.
    $copilot = $null
    $cpResults = @($results | Where-Object { $_.domain -eq 'copilot' })
    if ($cpResults.Count -gt 0) {
        $gates = @($cpResults | ForEach-Object {
                $g = $byId[$_.id]['gate']
                [ordered]@{ id = $_.id; code = [string]$(if ($g) { $g['code'] }); hard = [bool]$(if ($g) { $g['hard'] }); title = $_.title; status = $_.status; reason = $_.reason; affectedCount = $_.affectedCount }
            } | Sort-Object { [int](($_.code -replace '\D', '') + 0) })
        $hard = @($gates | Where-Object { $_.hard })
        $hardNotPassed = @($hard | Where-Object { $_.status -notin @('pass', 'acceptedRisk', 'coveredBy') })
        $evaluated = @($gates | Where-Object { $_.status -in @('pass', 'fail', 'acceptedRisk', 'coveredBy') })
        # Ready: what did not fail. The report says apart how many pass, are covered and are accepted.
        $ready = @($evaluated | Where-Object { $_.status -ne 'fail' })
        $present = @($gates | Where-Object { $_.status -notin @('notEvaluated', 'notApplicable') }).Count -gt 0
        $copilot = [ordered]@{
            present      = $present
            blocked      = ($hardNotPassed.Count -gt 0)
            blockedBy    = @($hardNotPassed)
            readinessPct = $(if ($evaluated.Count -gt 0) { [Math]::Round(100.0 * $ready.Count / $evaluated.Count) } else { $null })
            evaluated    = $evaluated.Count
            passed       = @($evaluated | Where-Object { $_.status -eq 'pass' }).Count
            covered      = @($evaluated | Where-Object { $_.status -eq 'coveredBy' }).Count
            accepted     = @($evaluated | Where-Object { $_.status -eq 'acceptedRisk' }).Count
            standing     = $(if ($hardNotPassed.Count -eq 0) { Get-PostureCopilotStanding -Gate $gates } else { $null })
            notEvaluated = @($gates | Where-Object { $_.status -eq 'notEvaluated' })
            hardGates    = @($hard)
            gates        = @($gates)
            narrative    = 'Restricted access control, restricted content discovery and restricted SharePoint search are stopgaps: they let Copilot be turned on while site owners clean up. The end state is correct permissions, labels that encrypt the top tier, and reviews that keep both true.'
        }
    }

    if ($copilot -and $copilot.present) { $headline.copilotReadinessPct = $copilot.readinessPct; $headline.copilotBlocked = $copilot.blocked }

    # Trend since an earlier run (spec 3, 9): score and domain deltas, checks that started or stopped failing, affected counts that moved.
    $trend = $null
    if ($Previous -and $Previous.Contains('results')) {
        $prevResults = @($Previous['results'] | Where-Object { $_ })
        $prevById = @{}; foreach ($pr in $prevResults) { $prevById[[string]$pr['id']] = $pr }
        $prevJudged = @($prevResults | Where-Object { [string]$_['status'] -in @('pass', 'fail', 'acceptedRisk') })
        # Below the full tier the current score counts the licensed domains only (Limit-PostureResultsToEntitlement
        # leaves the others not evaluated), so the earlier score counts the same domains: an earlier run on a wider
        # tier would otherwise move the score because the scope changed, not the tenant.
        $prevScored = @($prevJudged | Where-Object { $null -eq $coverageDomains -or [string]$_['domain'] -in $coverageDomains })
        $tierNote = $null
        $tierLabel = { param([string] $t) Get-PostureTierLabel -Tier $t }
        $labelsOf = { param([string[]] $keys) (@($keys | ForEach-Object { if ($domainLabels.Contains($_)) { [string]$domainLabels[$_] } else { $_ } }) -join ', ') }
        $tierBefore = [string]$(if ($Previous.Contains('entitlement') -and $Previous['entitlement'] -is [System.Collections.IDictionary] -and $Previous['entitlement'].Contains('tier')) { $Previous['entitlement']['tier'] })
        $tierNow = [string]$Entitlement['tier']
        # The full tier now, a lower one before: the earlier run assessed Conditional Access alone (Get-PostureTierDomain
        # gives the CA tier and no licence that one domain, and Limit-PostureResultsToEntitlement left the rest not
        # evaluated). A check outside it was never judged then, so a failure there now is not a regression: it is not
        # compared, and the note says the earlier score counted fewer domains. Both scores stay as they are, because
        # the trend's score is the headline score and its change is what the headline card shows. An earlier record
        # with no tier, or one this module does not know, gets nothing new.
        $earlierDomains = $null
        if ($null -eq $coverageDomains -and $tierNow -eq 'full' -and $tierBefore -in @('ca', 'none')) {
            $earlierDomains = [string[]](Get-PostureTierDomain -Tier $tierBefore)
            $tierNote = "The licence tier changed since the earlier run, from $(& $tierLabel $tierBefore) to $(& $tierLabel $tierNow); the earlier score counted only the domains its tier assessed ($(& $labelsOf $earlierDomains)), so the change in score includes the domains assessed for the first time."
        }
        if ($null -ne $coverageDomains) {
            $licensedLabels = & $labelsOf $coverageDomains
            if ($tierBefore -and $tierNow -and $tierBefore -ne $tierNow) {
                $tierNote = "The licence tier changed since the earlier run, from $(& $tierLabel $tierBefore) to $(& $tierLabel $tierNow); both scores count only the domains the current tier assesses: $licensedLabels."
            }
            elseif ($prevScored.Count -lt $prevJudged.Count) {
                $tierNote = "The earlier score was recounted over the domains the current tier assesses ($licensedLabels), because the earlier run judged checks outside them."
            }
        }
        $pe = 0; $pp = 0
        foreach ($pr in $prevScored) { $w = $weight[[string]$pr['severity']]; if (-not $w) { $w = 1 }; $pp += $w; if ([string]$pr['status'] -ne 'fail') { $pe += $w } }
        $prevScore = $(if ($pp -gt 0) { [Math]::Round(100.0 * $pe / $pp) } else { $null })
        # The catalog each run was judged with. When they differ a result can move because the check changed and
        # the tenant did not: the catalog says which checks and why (catalog.json, changes), and those are listed
        # apart, never as a new failure or a fix.
        $catalogBefore = [string]$(if ($Previous.Contains('catalogVersion')) { $Previous['catalogVersion'] })
        $catalogAfter = [string]$(if ($Run.Contains('catalogVersion')) { $Run['catalogVersion'] })
        $catalogChanged = [bool]($catalogBefore -and $catalogAfter -and $catalogBefore -ne $catalogAfter)
        $changedWhy = @{}; $catalogNotes = @()
        if ($catalogChanged) {
            $after = { param([string] $a, [string] $b) $x = $null; $y = $null; if ([version]::TryParse($a, [ref]$x) -and [version]::TryParse($b, [ref]$y)) { $x -gt $y } else { $a -ne $b } }
            foreach ($entry in @($(if ($Catalog.Contains('changes')) { $Catalog['changes'] }) | Where-Object { $_ -and (& $after ([string]$_['version']) $catalogBefore) })) {
                $catalogNotes += [string]$entry['summary']
                foreach ($k in $entry['checks'].get_Keys()) { $changedWhy[[string]$k] = [string]$entry['checks'][$k] }
            }
        }
        $newFailures = @(); $resolved = @(); $moved = @(); $logicChanged = @(); $lostAnswer = @()
        foreach ($r in $results) {
            # Below the full tier a check outside the licensed domains is not assessed now (not evaluated, or not
            # applicable as it came). Whatever it was before, its move is the tier's and not the tenant's: it is
            # neither a fix, a new failure nor a lost answer, and the tier note says why it is not compared.
            if ($null -ne $coverageDomains -and [string]$r.domain -notin $coverageDomains) { continue }
            # After the tier went up, a check outside the domains the earlier tier assessed was not judged then: it is
            # not a new failure, and the tier note says why it is not compared.
            if ($null -ne $earlierDomains -and [string]$r.domain -notin $earlierDomains) { continue }
            $pr = $prevById[[string]$r.id]
            if (-not $pr) { if ($r.status -eq 'fail') { $newFailures += , [ordered]@{ id = $r.id; title = $r.title; severity = $r.severity; detail = 'new check, failing' } }; continue }
            $was = [string]$pr['status']
            $countMoved = $r.status -eq 'fail' -and $was -eq 'fail' -and [int]$r.affectedCount -ne [int]$pr['affectedCount']
            if ($r.status -eq $was -and -not $countMoved) { continue }
            if ($changedWhy.ContainsKey([string]$r.id)) {
                $say = { param([string] $status, $count) if ($status -eq 'fail') { "fail ($([int]$count) affected)" } else { $status } }
                $logicChanged += , [ordered]@{ id = $r.id; title = $r.title; severity = $r.severity; before = (& $say $was $pr['affectedCount']); after = (& $say ([string]$r.status) $r.affectedCount); detail = $changedWhy[[string]$r.id] }
            }
            # An answer that is gone is not a fix, and not a failure either.
            elseif ($r.status -eq 'notEvaluated' -and $was -in 'pass', 'fail') { $lostAnswer += , [ordered]@{ id = $r.id; title = $r.title; severity = $r.severity; was = $was; detail = [string]$r.reason } }
            elseif ($r.status -eq 'fail' -and $was -ne 'fail') { $newFailures += , [ordered]@{ id = $r.id; title = $r.title; severity = $r.severity; detail = "was $was" } }
            elseif ($r.status -ne 'fail' -and $was -eq 'fail') { $resolved += , [ordered]@{ id = $r.id; title = $r.title; severity = $r.severity; detail = "now $($r.status)" } }
            elseif ($countMoved) { $moved += , [ordered]@{ id = $r.id; title = $r.title; severity = $r.severity; before = [int]$pr['affectedCount']; after = [int]$r.affectedCount } }
        }
        $domainDeltas = foreach ($d in $domains) {
            $pd = @($prevScored | Where-Object { [string]$_['domain'] -eq $d.key })
            $de2 = 0; $dp2 = 0
            foreach ($pr in $pd) { $w = $weight[[string]$pr['severity']]; if (-not $w) { $w = 1 }; $dp2 += $w; if ([string]$pr['status'] -ne 'fail') { $de2 += $w } }
            $before = $(if ($dp2 -gt 0) { [Math]::Round(100.0 * $de2 / $dp2) } else { $null })
            [ordered]@{ key = $d.key; label = $d.label; before = $before; after = $d.score; delta = $(if ($null -ne $before -and $null -ne $d.score) { $d.score - $before } else { $null }); coverageBefore = (Get-PostureScoreCoverage -Result @($prevResults | Where-Object { [string]$_['domain'] -eq $d.key }) -Domain $coverageDomains); coverageAfter = $d.coverage }
        }
        $trend = [ordered]@{
            # Since when: the day the earlier evidence was collected. A record written before that was kept says
            # when it was evaluated, which is the same day unless the report was built again later.
            previousCheckedUtc = [string]$(
                $since = $null
                foreach ($k in 'checkedUtc', 'collectedUtc', 'evaluatedUtc') { if ($Previous.Contains($k) -and $Previous[$k]) { $since = $Previous[$k]; break } }
                if (-not $since -and $prevResults.Count -gt 0) { $since = $prevResults[0]['checkedUtc'] }
                $since)
            previousEvidence   = [string]$(if ($Previous.Contains('evidence')) { $Previous['evidence'] })
            scoreBefore        = $prevScore
            scoreAfter         = $score
            scoreDelta         = $(if ($null -ne $prevScore -and $null -ne $score) { $score - $prevScore } else { $null })
            # A score that rose because checks lost their answers shows it here: fewer judged now than before.
            coverageBefore     = (Get-PostureScoreCoverage -Result $prevResults -Domain $coverageDomains)
            coverageAfter      = $scoreCoverage
            newFailures        = @($newFailures | Sort-Object { -$weight[[string]$_.severity] }, { $_.id })
            resolved           = @($resolved | Sort-Object { -$weight[[string]$_.severity] }, { $_.id })
            affectedMoved      = @($moved | Sort-Object { -[Math]::Abs($_.after - $_.before) }, { $_.id })
            catalogBefore      = $catalogBefore
            catalogAfter       = $catalogAfter
            catalogChanged     = $catalogChanged
            catalogNotes       = @($catalogNotes)
            # Below the full tier: the tier changed, or the earlier score was recounted over the current tier's domains.
            # On the full tier after a lower one: the earlier score counted fewer domains. $null otherwise.
            tierNote           = $tierNote
            # The tier itself changed between the two runs, both of which say theirs, and the note says what that does:
            # the headline score card says so beside the change. Not when the earlier score was only recounted.
            tierChanged        = [bool]($tierNote -and $tierBefore -and $tierNow -and $tierBefore -ne $tierNow)
            logicChanged       = @($logicChanged | Sort-Object { -$weight[[string]$_.severity] }, { $_.id })
            lostAnswer         = @($lostAnswer | Sort-Object { -$weight[[string]$_.severity] }, { $_.id })
            domains            = @($domainDeltas)
        }
    }

    # Framework crosswalk (spec 10.6): the baseline's groups or the customer's control names, each with the checks that map there.
    $crosswalk = $null
    if ($BaselineModel -and $BaselineModel.Contains('crosswalk') -and $BaselineModel['crosswalk']) {
        $cw = $BaselineModel['crosswalk']
        $key = [string]$cw['framework']
        $refOf = { param($r) $c = $byId[[string]$r.id]; if ($c -and $c['frameworks'] -and $c['frameworks'].Contains($key)) { [string]$c['frameworks'][$key] } else { '' } }
        $rowsOf = { param([string[]] $refs, [bool] $prefix) @($results | Where-Object { $ref = & $refOf $_; $ref -and (@($refs | Where-Object { if ($prefix) { $ref -like "$_*" } else { $ref -eq $_ } }).Count -gt 0) } | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title; status = $_.status; severity = $_.severity; reference = (& $refOf $_) } } | Sort-Object { $_.reference }, { $_.id }) }
        # The four answers counted apart: a check another product covers, or one accepted, is not a pass.
        $countOf = { param($Rows, [string] $Status) @($Rows | Where-Object { $_.status -eq $Status }).Count }
        $entries = [System.Collections.Generic.List[object]]::new()
        if ($cw.Contains('controls') -and $cw['controls']) {
            foreach ($control in @($cw['controls'].Keys)) { $rowsC = & $rowsOf @($cw['controls'][$control] | ForEach-Object { [string]$_ }) $false; $entries.Add([ordered]@{ name = [string]$control; references = @($cw['controls'][$control]); checks = @($rowsC); pass = (& $countOf $rowsC 'pass'); covered = (& $countOf $rowsC 'coveredBy'); accepted = (& $countOf $rowsC 'acceptedRisk'); fail = (& $countOf $rowsC 'fail') }) }
        }
        elseif ($cw.Contains('groups') -and $cw['groups']) {
            foreach ($g in @($cw['groups'].Keys)) { $rowsG = & $rowsOf @([string]$g) $true; $entries.Add([ordered]@{ name = "$g $($cw['groups'][$g])"; references = @($g); checks = @($rowsG); pass = (& $countOf $rowsG 'pass'); covered = (& $countOf $rowsG 'coveredBy'); accepted = (& $countOf $rowsG 'acceptedRisk'); fail = (& $countOf $rowsG 'fail') }) }
        }
        $crosswalk = [ordered]@{ framework = $key; baseline = [string]$BaselineModel['name']; entries = @($entries) }
    }

    # Top risks: failed checks by severity weight, five of them.
    $topRisks = @($results | Where-Object { $_.status -eq 'fail' } | Sort-Object { -$weight[[string]$_.severity] }, { $_.id } | Select-Object -First 5 | ForEach-Object {
            [ordered]@{ id = $_.id; title = $_.title; severity = $_.severity; domain = $_.domain; affectedCount = $_.affectedCount; narrative = [string]$byId[$_.id]['narrative'] }
        })

    # Recommendations in the audit plan's buckets (section 5), a card each: within a bucket the quick fixes first
    # (effort S, M, L, then unrated), then the one that affects most. Passing checks are listed per domain.
    $bucketOf = @{ Critical = 'Stop the bleeding'; High = 'Foundations'; Medium = 'Program workstreams'; Low = 'Later' }
    $effortRank = @{ S = 1; M = 2; L = 3 }
    $recommendations = [ordered]@{}
    foreach ($b in 'Stop the bleeding', 'Foundations', 'Program workstreams', 'Later') { $recommendations[$b] = @() }
    $failed = @($results | Where-Object { $_.status -eq 'fail' } | Sort-Object { -$weight[[string]$_.severity] }, { $e = [string]$byId[$_.id]['effort']; if ($effortRank.ContainsKey($e)) { $effortRank[$e] } else { 4 } }, { - [int]$_.affectedCount }, { $_.id })
    foreach ($r in $failed) {
        $c = $byId[$r.id]
        $recommendations[$bucketOf[[string]$r.severity]] += , [ordered]@{
            id = $r.id; title = $r.title; severity = $r.severity; domain = $r.domain; affectedCount = $r.affectedCount
            # How many of them the run holds (and affected/<id>.csv with it): fewer than affectedCount when the check's own list is cut.
            affectedListed = $(if ($r.Contains('affectedListed')) { [int]$r.affectedListed } else { @($r.affected).Count })
            reason = [string]$r.reason; affected = @(@($r.affected) | Select-Object -First 25)
            observed = $(if ($r.Contains('observed') -and $r.observed) { $r.observed } else { [ordered]@{} }); thresholds = $r.thresholds
            why = [string]$c['narrative']
            userImpact = $(if ($c.Contains('userImpact')) { $c['userImpact'] } else { $null })
            steps = @($c['steps']); remediation = [string]$c['remediation']; code = @($(if ($c.Contains('code')) { $c['code'] }))
            effort = $(if ($c.Contains('effort')) { [string]$c['effort'] } else { $null }); category = [string]$c['category']
            learn = [string]$c['learn']; deepLink = [string]$c['deepLink']; license = @($c['license'])
            frameworks = $(if ($c['frameworks']) { $c['frameworks'] } else { [ordered]@{} })
            attack = @(Get-PostureAttackTechnique -Catalog $Catalog -Check $c)
        }
    }
    # Do today: failing quick fixes (effort S) that users will not notice or will barely notice.
    $doToday = @($recommendations.Values | ForEach-Object { $_ } | Where-Object { $_.effort -eq 'S' -and $_.userImpact -and [string]$_.userImpact['level'] -in 'none', 'low' } | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title; severity = $_.severity; userImpact = $_.userImpact } })
    $chains = @(Get-PostureControlChainResult -Chain @(Import-PostureControlChain -Catalog $Catalog) -Result @($results))
    $alreadyGood = [ordered]@{}
    foreach ($r in @($results | Where-Object { $_.status -eq 'pass' } | Sort-Object { $_.domain }, { $_.id })) {
        if (-not $alreadyGood.Contains([string]$r.domain)) { $alreadyGood[[string]$r.domain] = @() }
        $alreadyGood[[string]$r.domain] += , [ordered]@{ id = $r.id; title = $r.title }
    }

    # Who are your admins (spec 7.2): roles joined to registration and users.
    $active = & $load '04-role-assignments-active'
    $eligible = & $load '04-role-assignments-pim-eligible'
    # The administrators' rows: the collector's admin-only files, or for a run made before them the same rows read
    # out of the full lists a row at a time (Get-PostureAdminRow).
    $reg = Get-PostureAdminRow -Folder $Evidence -List Registration
    $users = Get-PostureAdminRow -Folder $Evidence -List Users
    # Every row property through $v: the collectors leave out of a row what Microsoft did not return, and member
    # access on a property that is not there throws under strict mode.
    $regByUpn = @{}; foreach ($r in @($reg | Where-Object { $_ })) { $regByUpn[[string](& $v $r 'UserPrincipalName')] = $r }
    $userByUpn = @{}; foreach ($u in @($users | Where-Object { $_ })) { $userByUpn[[string](& $v $u 'UserPrincipalName')] = $u }
    $strongest = {
        param([string] $methods)
        $m = @($methods -split ';' | Where-Object { $_ })
        # The same device-bound list AU-008 uses, so the table, the chart and the check agree.
        if ($m -contains 'windowsHelloForBusiness' -and @($m | Where-Object { $_ -in $script:PostureDeviceBoundMethods -and $_ -ne 'windowsHelloForBusiness' }).Count -eq 0) { return 'Windows Hello for Business' }
        if ($m | Where-Object { $_ -in $script:PostureDeviceBoundMethods }) { return 'Phishing-resistant' }
        if ($m -contains 'passKeySynced') { return 'Synced passkey' }
        if ($m | Where-Object { $_ -match 'microsoftAuthenticator' }) { return 'Authenticator' }
        if ($m | Where-Object { $_ -match 'softwareOath|hardwareOath' }) { return 'OATH token' }
        if ($m -contains 'mobilePhone' -or $m -contains 'alternateMobilePhone' -or $m -contains 'officePhone') { return 'Phone' }
        return 'None'
    }
    $adminRows = @{}
    foreach ($a in @(@($active | Where-Object { $_ }) + @($eligible | Where-Object { $_ }))) {
        $type = & $v $a 'PrincipalType'
        $key = "$type|$(& $v $a 'PrincipalId')"
        if (-not $adminRows.ContainsKey($key)) {
            $upn = [string](& $v $a 'PrincipalUpn')
            $u = $userByUpn[$upn]; $rg = $regByUpn[$upn]
            $adminRows[$key] = [ordered]@{
                name = (& $v $a 'PrincipalName'); upn = $upn; type = $type; roles = @(); permanent = @(); eligible = @()
                strongestMethod = $(if ($rg) { & $strongest ([string](& $v $rg 'MethodsRegistered')) } elseif ($type -eq 'user') { 'Unknown' } else { 'n/a' })
                lastSignIn = $(if ($u -and (& $v $u 'LastInteractiveSignIn')) { (ConvertTo-PostureUtcDateTime (& $v $u 'LastInteractiveSignIn')).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null })
                synced = [bool]((& $v $a 'PrincipalSynced') -eq $true)
                licenses = $(if ($u -and $null -ne (& $v $u 'LicenseCount')) { [int](& $v $u 'LicenseCount') } else { $null })
            }
        }
        $row = $adminRows[$key]
        $role = & $v $a 'Role'
        $row.roles = @($row.roles + $role | Select-Object -Unique)
        if ((& $v $a 'AssignmentType') -eq 'Eligible') { $row.eligible = @($row.eligible + $role | Select-Object -Unique) } else { $row.permanent = @($row.permanent + $role | Select-Object -Unique) }
    }
    # People who hold a role through a group get a row of their own beside the group's: the group's row says what
    # was assigned, theirs says who can use it. "Role (through Group)" keeps the two apart in the same columns.
    $roleHolders = Get-PostureRoleHolder -Folder $Evidence
    foreach ($person in $roleHolders.people.get_Values()) {
        foreach ($hr in @($person.roles | Where-Object { $_.held -in 'Group', 'EligibleGroup' })) {
            $key = "user|$($person.id)"
            if (-not $adminRows.ContainsKey($key)) {
                $u = $userByUpn[[string]$person.upn]; $rg = $regByUpn[[string]$person.upn]
                $adminRows[$key] = [ordered]@{
                    name = $person.name; upn = [string]$person.upn; type = 'user'; roles = @(); permanent = @(); eligible = @()
                    strongestMethod = $(if ($rg) { & $strongest ([string]$rg.MethodsRegistered) } else { 'Unknown' })
                    lastSignIn = $(if ($u -and (& $v $u 'LastInteractiveSignIn')) { (ConvertTo-PostureUtcDateTime (& $v $u 'LastInteractiveSignIn')).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null })
                    synced = [bool]($person.synced -eq $true)
                    licenses = $(if ($u -and $null -ne (& $v $u 'LicenseCount')) { [int](& $v $u 'LicenseCount') } else { $null })
                }
            }
            $row = $adminRows[$key]
            $label = "$($hr.role) (through $($hr.groupName))"
            $row.roles = @($row.roles + $hr.role | Select-Object -Unique)
            if ($hr.held -eq 'Group') { $row.permanent = @($row.permanent + $label | Select-Object -Unique) } else { $row.eligible = @($row.eligible + $label | Select-Object -Unique) }
        }
    }
    $adminsTable = @($adminRows.Values | Sort-Object { -(@($_.permanent | Where-Object { $_ -like 'Global Administrator*' }).Count -gt 0) }, { $_.name })

    # Conditional Access pages from the snapshot in the same folder, when it is whole. Export-PostureCaSnapshot writes
    # no file for a read that failed; the CA checks then say which is missing, and the pages are left out.
    # A snapshot with some of its files is incomplete, and the page names what is missing.
    $ca = $null
    $caFiles = 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata'
    $caAbsent = @($caFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Evidence "$_.json")) })
    $caMissing = @($(if ($caAbsent.Count -gt 0 -and $caAbsent.Count -lt $caFiles.Count) { $caAbsent | ForEach-Object { "$_.json" } }))
    if ($caAbsent.Count -eq 0) {
        $snap = Import-PostureCaSnapshot -Path $Evidence
        $thr = $OrgProfile.thresholds
        $mp = @{ Snapshot = $snap }
        if ($thr -and $thr.Contains('maxExclusionGroupMembers')) { $mp.ExclusionGroupThreshold = [int]$thr.maxExclusionGroupMembers }
        if ($thr -and $thr.Contains('reportOnlyMaxDays')) { $mp.ReportOnlyDays = [int]$thr.reportOnlyMaxDays }
        if ($thr -and $thr.Contains('namePattern') -and $thr.namePattern) { $mp.NamePattern = [string]$thr.namePattern }
        $policies = @(ConvertTo-PostureCaPolicyModel @mp)
        $ca = [ordered]@{
            policies = @($policies | ForEach-Object { [ordered]@{ id = $_.id; name = $_.name; state = $_.state; stateLabel = $_.stateLabel; summary = $_.summary; healthFlags = @($_.healthFlags) } })
            matrix   = Get-PostureCaMatrix -Policy $policies
            flagCount = @($policies | ForEach-Object { @($_.healthFlags) }).Count
        }
    }

    # The story of the run: projected score if the top five fixes land, score history, quick wins (effort against
    # user impact), roadmap lanes, the attack path funnel and the accepted-risk ledger.
    $effortRank = @{ S = 1; M = 2; L = 3 }
    $topFive = @($recommendations.Values | ForEach-Object { $_ } | Select-Object -First 5)
    $projected = $(if ($possible -gt 0) { [Math]::Round(100.0 * ($earned + [double](@($topFive | ForEach-Object { $w = $weight[[string]$_.severity]; if ($w) { $w } else { 1 } }) + 0 | Measure-Object -Sum).Sum) / $possible) } else { $null })
    $earlierRuns = @($(try { Get-PostureScoreHistory -Run $Evidence -Domain $coverageDomains } catch { @() }))
    # Each point keeps the tier its run recorded, so a change of tier is marked on the chart (Get-PostureScoreMark);
    # no point is recounted for it.
    $tierOfRun = $(if ($Entitlement['tier']) { [string]$Entitlement['tier'] } else { $null })
    $history = @(Get-PostureScoreMark -Point @(@($earlierRuns | ForEach-Object { [ordered]@{ label = $_.label; value = $_.value; catalog = $_.catalog; tier = $(if ($_.Contains('tier')) { $_.tier }); coverage = $(if ($_.Contains('results') -and $_.results) { Get-PostureScoreCoverage -Result @($_.results.get_Values()) -Domain $coverageDomains } else { $null }) } }) + @($(if ($null -ne $score) { [ordered]@{ label = 'now'; value = $score; coverage = $scoreCoverage; catalog = $(if ($Run.Contains('catalogVersion')) { [string]$Run['catalogVersion'] }); tier = $tierOfRun } }))))
    $outcomes = @(Get-PostureOutcomeResult -Catalog $Catalog -Result @($results) -History $earlierRuns -Domain $coverageDomains -Tier $tierOfRun)
    $impactOf = { param($x) if ($x.userImpact) { [string]$x.userImpact['level'] } else { 'unknown' } }
    $failingRecs = @($recommendations.Values | ForEach-Object { $_ })
    $quickWins = [ordered]@{}
    foreach ($imp in 'none', 'low', 'medium', 'high') { foreach ($ef in 'S', 'M', 'L') { $quickWins["$imp|$ef"] = @($failingRecs | Where-Object { [string]$_.effort -eq $ef -and (& $impactOf $_) -eq $imp } | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title; severity = $_.severity } }) } }
    $laneOf = { param($x) $e = $(if ($effortRank.ContainsKey([string]$x.effort)) { $effortRank[[string]$x.effort] } else { 2 }); switch ([string]$x.severity) { 'Critical' { 'now' } 'High' { if ($e -eq 1) { 'now' } else { 'next' } } 'Medium' { if ($e -eq 1) { 'next' } else { 'later' } } default { 'later' } } }
    $roadmap = [ordered]@{ now = @(); next = @(); later = @() }
    foreach ($x in $failingRecs) { $roadmap[(& $laneOf $x)] += , [ordered]@{ id = $x.id; title = $x.title; severity = $x.severity; effort = $x.effort } }
    # Nested by construction: one per-user source and the device-bound list AU-008 uses, so every phishable
    # administrator is also counted among the phishable members.
    # Counted by the collector in its own pass over the registration report, or a row at a time for an older run:
    # the report has a row per user and is never loaded here (Get-PostureRegistrationTally).
    $regTally = Get-PostureRegistrationTally -Folder $Evidence
    $funnel = $null
    if ($null -ne $regTally) {
        $memberCount = $regTally.Users; $phishable = $regTally.Phishable; $adminPhishable = $regTally.PhishableAdmins
        # Without the role files the administrators are not known, and their step is left out rather than shown as 0.
        # A summary that does not carry a count has not said, and the sentence has no number to give.
        $funnel = $(if ($null -eq $memberCount -or $null -eq $phishable) {
                [ordered]@{ steps = @(@([ordered]@{ label = 'Members'; value = $memberCount }, [ordered]@{ label = 'Phishable members'; value = $phishable }) + @(if ($null -ne $adminPhishable) { [ordered]@{ label = 'Phishable admins'; value = $adminPhishable } })); takeaway = 'How many members have no device-bound phishing-resistant method was not read.' }
            }
            elseif ($null -ne $adminPhishable) {
                [ordered]@{ steps = @([ordered]@{ label = 'Members'; value = $memberCount }, [ordered]@{ label = 'Phishable members'; value = $phishable }, [ordered]@{ label = 'Phishable admins'; value = $adminPhishable }); takeaway = "$phishable of $memberCount members have no device-bound phishing-resistant method; $adminPhishable of them $(if ($adminPhishable -eq 1) { 'is an administrator' } else { 'are administrators' }), the shortest path from a stolen password to the tenant." }
            }
            else {
                [ordered]@{ steps = @([ordered]@{ label = 'Members'; value = $memberCount }, [ordered]@{ label = 'Phishable members'; value = $phishable }); takeaway = "$phishable of $memberCount members have no device-bound phishing-resistant method. How many of them are administrators is not known: the role assignments were not collected." }
            })
    }
    $now = [datetime]::UtcNow
    $ledger = $null
    if (@($Exception).Count) {
        $bucket = [ordered]@{ 'Expired' = 0; 'Within 30 days' = 0; 'Within 90 days' = 0; 'Later' = 0; 'No expiry' = 0 }
        foreach ($e in @($Exception)) { $k = $(if (-not $e.expires) { 'No expiry' } elseif ($e.expired -or $e.expires -lt $now) { 'Expired' } elseif ($e.expires -lt $now.AddDays(30)) { 'Within 30 days' } elseif ($e.expires -lt $now.AddDays(90)) { 'Within 90 days' } else { 'Later' }); $bucket[$k]++ }
        $ledger = [ordered]@{ buckets = $bucket; total = @($Exception).Count }
    }
    $story = [ordered]@{ projected = $projected; history = $history; outcomes = $outcomes; quickWins = $quickWins; roadmap = $roadmap; funnel = $funnel; ledger = $ledger }

    $catalogText = [ordered]@{}
    foreach ($c in $Catalog.checks) { $catalogText[[string]$c['id']] = [ordered]@{ narrative = [string]$c['narrative']; remediation = [string]$c['remediation']; steps = @($c['steps']); effort = $(if ($c.Contains('effort')) { [string]$c['effort'] } else { $null }); category = [string]$c['category']; userImpact = $(if ($c.Contains('userImpact')) { $c['userImpact'] } else { $null }); learn = [string]$c['learn']; deepLink = [string]$c['deepLink']; license = @($c['license']); frameworks = $c['frameworks']; attack = @(Get-PostureAttackTechnique -Catalog $Catalog -Check $c); evidence = @($c['evidence']); input = $(if ($c.Contains('input')) { $c['input'] } else { $null }) } }

    $collection = & $load 'collection'
    $tenantId = $(if ($collection) { & $v $collection 'tenantId' } else { & $v (& $load 'metadata') 'tenantId' })
    $org = & $load '01-organization'
    $tenantName = $(if ($org) { [string](& $v @($org)[0] 'displayName') } else { $null })
    $clientName = $(if ($Brand.client.name) { [string]$Brand.client.name } elseif ($OrgProfile.clientName) { [string]$OrgProfile.clientName } elseif ($tenantName) { $tenantName } else { [string]$tenantId })

    # Licences the tenant holds, from the SKUs the Entra collector read: purchased, assigned, free.
    $skus = & $load '01-subscribed-skus'
    $licensing = $null
    if ($null -ne $skus) {
        # A free licence is not a seat anyone paid for: most tenants hold a million free Fabric seats,
        # and counted with the rest they made "paid seats not assigned" a million. Such a licence is one named in
        # licensing/free-licences.json, or any holding a million seats or more. Names come from the licensing data.
        $licenceName = @{}; $freeSku = @{}
        $licenceData = $(try { Get-PostureLicensingData } catch { $null })
        if ($licenceData) {
            foreach ($b in @($licenceData.bundles)) { $licenceName[[string]$b.sku] = [string]$b.name }
            foreach ($f in @($licenceData.free)) { $freeSku[[string]$f.sku] = $true; $licenceName[[string]$f.sku] = [string]$f.name }
        }
        $licensing = @(@($skus) | Where-Object { $_ } | ForEach-Object {
                $bought = [int](Get-PostureValue $_ 'prepaidUnits.enabled'); $used = [int](Get-PostureValue $_ 'consumedUnits'); $part = [string]$_['skuPartNumber']
                [ordered]@{ sku = $part; name = $(if ($licenceName.ContainsKey($part)) { $licenceName[$part] } else { $null }); purchased = $bought; assigned = $used; available = [Math]::Max(0, $bought - $used); status = [string]$_['capabilityStatus']; free = [bool]($freeSku.ContainsKey($part) -or $bought -ge 1000000) }
            } | Sort-Object { [int][bool]$_.free }, { - $_.purchased }, { $_.sku })
    }
    # The licensing advisor: features owned, partly assigned or missing, goals, and what to add for the profile's
    # goals; and the checks that could not be judged for lack of a licence, by what they need.
    $licenseAdvice = $null
    if ($null -ne $skus) {
        $planUse = & $load '06-users-license-plans'
        $byPlan = $(if ($planUse -and (& $v $planUse 'UsersByServicePlan')) { & $v $planUse 'UsersByServicePlan' } else { @{} })
        $licensedUsers = $(if ($planUse) { [int](& $v $planUse 'LicensedEnabledUsers') } else { 0 })
        $members = [int](& $v (& $load '06-users-summary') 'Members')
        $goalIds = @($(if ($OrgProfile -and $OrgProfile.Contains('goals')) { $OrgProfile['goals'] }) | Where-Object { $_ })
        $ownedFeatures = @(Get-PostureOwnedFeature -Sku @($skus | Where-Object { $_ }))
        $thirdPartyMap = $(if ($OrgProfile -and $OrgProfile.Contains('thirdParty') -and $OrgProfile['thirdParty']) { $OrgProfile['thirdParty'] } else { @{} })
        $seatCount = $(if ($licensedUsers) { $licensedUsers } else { $members })
        $choice = $(if ($null -ne $LicenseRecord) { $LicenseRecord } else { @{} })
        $licenseAdvice = Get-PostureLicenseAdvice -Owned $ownedFeatures -Goal $goalIds -Seats $seatCount -UsersByPlan $byPlan -LicensedUsers $licensedUsers -ThirdParty $thirdPartyMap -OwnedSku @($skus | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'skuPartNumber') } | Where-Object { $_ }) -Price $LicensePrice -Record $choice
        # What the page needs to run the same advisor again when goals or vendors change (templates/licensing.js).
        $licenseAdvice.page = Get-PostureLicensePageData -Owned $ownedFeatures -ThirdParty $thirdPartyMap -Seats $seatCount -Goal $goalIds -OwnedSku @($skus | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'skuPartNumber') } | Where-Object { $_ }) -Record $choice
        $licenseAdvice.notEvaluated = @($results | Where-Object { $_.status -in 'notApplicable', 'notEvaluated' -and [string]$_.reason -match '^Requires (.+)\.$' } | Group-Object { [string]$_.reason } | Sort-Object Name | ForEach-Object { [ordered]@{ needs = ($_.Name -replace '^Requires |\.$', ''); checks = @($_.Group | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title } }) } })
    }

    # Who ran it, with which roles, from run.json (Start-PostureRun records them after the sign-in).
    $runLayout = Get-PostureRunLayout -Folder $Evidence
    $planFile = Join-Path $runLayout.logs 'run.json'
    $plan = $(if (Test-Path -LiteralPath $planFile) { try { Get-Content -Raw -LiteralPath $planFile | ConvertFrom-Json -AsHashtable -Depth 10 } catch { $null } } else { $null })
    $runAs = $(if ($plan -and (Get-PostureValue $plan 'runAs')) { Get-PostureValue $plan 'runAs' } else { $null })
    # Which app registrations the run, and each resume of it, signed in through, and the permissions named with
    # -AllowPermission (runAs.signIn, from Start-PostureRun): the names given, not what a token carried. Nothing when
    # no attempt recorded it.
    $signInRecords = @(@($runAs) + @($(if ($plan) { @(Get-PostureValue $plan 'resumes') | ForEach-Object { Get-PostureValue $_ 'runAs' } })) | ForEach-Object { Get-PostureValue $_ 'signIn' } | Where-Object { $_ -is [System.Collections.IDictionary] })
    $registrationText = {
        param($Entry)
        if (-not ($Entry -is [System.Collections.IDictionary]) -or -not (Get-PostureValue $Entry 'clientId')) { return }
        if ([string](Get-PostureValue $Entry 'registration') -eq 'shipped') { "$([string](Get-PostureValue $Entry 'name')) (shipped)" } else { "your own registration $([string](Get-PostureValue $Entry 'clientId'))" }
    }
    $signIn = $(if ($signInRecords.Count -gt 0) {
            [ordered]@{
                main     = @($signInRecords | ForEach-Object { & $registrationText (Get-PostureValue $_ 'main') } | Where-Object { $_ } | Select-Object -Unique)
                services = @($signInRecords | ForEach-Object { & $registrationText (Get-PostureValue $_ 'services') } | Where-Object { $_ } | Select-Object -Unique)
                named    = @($signInRecords | ForEach-Object { @(Get-PostureValue $_ 'namedPermissions') } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique)
            }
        }
        else { $null })
    # The newest attempt's record of each sign-in. Through the organisation's own registration, the run compared its
    # tokens with what the manifest names (Start-PostureRun, Get-PostureRegistrationGap): each permission missing is
    # listed in Run Health with what needs it. The shipped apps are not compared and list nothing.
    $latestSignIn = {
        param([string] $Key)
        $entries = @($signInRecords | ForEach-Object { Get-PostureValue $_ $Key } | Where-Object { $_ -is [System.Collections.IDictionary] -and (Get-PostureValue $_ 'clientId') })
        if ($entries.Count -gt 0) { $entries[-1] }
    }
    $ownMainClientId = ''
    $registrationGaps = [System.Collections.Generic.List[object]]::new()
    foreach ($signInApp in 'main', 'services') {
        $entry = & $latestSignIn $signInApp
        if (-not $entry -or [string](Get-PostureValue $entry 'registration') -ne 'own') { continue }
        $ownId = [string](Get-PostureValue $entry 'clientId')
        if ($signInApp -eq 'main') { $ownMainClientId = $ownId }
        foreach ($gap in @(Get-PostureValue $entry 'missing' | Where-Object { $_ -is [System.Collections.IDictionary] })) {
            $registrationGaps.Add([ordered]@{ app = $signInApp; registration = "your own registration $ownId"; clientId = $ownId; label = [string](Get-PostureValue $gap 'label'); scope = [string](Get-PostureValue $gap 'scope'); neededBy = [string](Get-PostureValue $gap 'neededBy') })
        }
    }

    # Run health: every failed step with its cause and what to grant, worst cause first (errors.jsonl, or errors.txt
    # for runs made before it existed).
    $causeOrder = @{ permission = 0; unavailable = 1; licence = 2; token = 3; module = 4; throttled = 5; network = 6; notProvisioned = 7; notReadable = 8; unknown = 9 }
    $causeLabel = @{ permission = 'Needs a role'; unavailable = 'Needs a role or licence'; licence = 'Needs a licence'; token = 'Sign-in ran out'; module = 'Module missing'; throttled = 'Throttled'; network = 'Network or service error'; notProvisioned = 'Not set up in this tenant'; notReadable = 'Not readable with this sign-in'; unknown = 'Not recognised' }
    $failures = @($(try { Read-PostureRunFailure -Folder $Evidence } catch { @() }))
    # A step refused because the sign-in lacked one of its permissions (the run records which) waits for a permission,
    # not for a role. Where a person signed in through the TenantKeep app, the row carries the address at which a
    # Global Administrator approves the app again: the same one the run printed when collecting started.
    $lacksPermission = { param($f) [string]$f['cause'] -eq 'permission' -and $f.Contains('scopesMissing') -and @($f['scopesMissing'] | Where-Object { $_ }).Count -gt 0 }
    # A failure that recorded a registration other than the shipped app (Get-PostureFailureOtherApp) gets no link.
    $approveAt = { param($f) (& $lacksPermission $f) -and [string]$f['signIn'] -eq 'app' -and -not (Get-PostureFailureOtherApp -Failure $f) }
    # Only the shipped app has a link. Through the organisation's own registration, the advice says how to grant
    # consent in its own admin center, and no address of TenantKeep's is in the report.
    $approveLink = [string]$(if ($tenantId -and -not $ownMainClientId -and @($failures | Where-Object { & $approveAt $_ }).Count -gt 0) { try { Get-PostureConsentLink -TenantId ([string]$tenantId) } catch { '' } })
    # The block made to be sent holds none of the names the run knows (the first time a run has a failure to show).
    $supportIndex = $(if ($failures.Count) { try { Get-PostureSupportNameIndex -Evidence $runLayout.evidence -Text @($failures | ForEach-Object { "$($_['message']) $($_['request']) $($_['step'])" }) } catch { Write-Verbose "The run's names were not read for the support blocks: $($_.Exception.Message)"; $null } })
    # The client folder the run plan names, written <the client folder> in the blocks, with the folders above it.
    $supportClient = $(if ($plan) { [string](Get-PostureValue $plan 'client') } else { '' })
    $fullTierForHealth = ($Entitlement['domains'] -is [string] -and $Entitlement['domains'] -eq '*')
    $runHealth = [ordered]@{
        failures = @($failures | Sort-Object { $causeOrder[[string]$_['cause']] }, { [string]$_['collector'] }, { [string]$_['step'] } | ForEach-Object {
                [ordered]@{ collector = [string]$_['collector']; step = [string]$_['step']; cause = [string]$_['cause']; causeLabel = $(if (& $lacksPermission $_) { 'Needs a permission' } elseif (Test-PostureTeamsSignInOffer -Failure $_) { 'Needs the Teams sign-in' } else { $causeLabel[[string]$_['cause']] }); otherWay = (Test-PostureTeamsSignInOffer -Failure $_); advice = (Get-PostureFailureAdvice -Failure $_ -Folder $Evidence -OwnClientId $ownMainClientId -TenantId ([string]$tenantId)); approve = $(if (& $approveAt $_) { $approveLink } else { '' }); roles = @($_['roles']); licence = [string]$_['licence']; message = (Resolve-PostureResumeCommand -Text ([string]$_['message']) -Folder $Evidence -Stored)
                    # Made to be pasted to support from the private report as from the copy made to share, so the same
                    # in both: the run's folder written <run folder> and those above it by what they are, as the
                    # diagnostics zip writes them. Support has no use for the path, and a folder above it can name the
                    # account.
                    support = (Get-PostureSupportDetail -Failure $_ -RunName (Split-Path $runLayout.root -Leaf) -Build ([string]$buildState.detail) -Name @($tenantName, $clientName, $(if ($runAs) { [string](Get-PostureValue $runAs 'account') })) -Index $supportIndex -RunFolder $runLayout.root -ClientFolder $supportClient)
                }
            })
        byCause  = [ordered]@{}
        # Each permission the organisation's own registration lacks of what the manifest names, and how to grant
        # consent on it in the organisation's own admin center (one step per registration).
        registrationGaps = @($registrationGaps)
        registrationConsent = @(@($registrationGaps | ForEach-Object { "$($_.app)|$($_.clientId)" } | Select-Object -Unique) | ForEach-Object {
                $parts = $_ -split '\|', 2
                [ordered]@{ registration = "your own registration $($parts[1])"; step = (Get-PostureOwnConsentStep -App $parts[0] -ClientId $parts[1] -TenantId ([string]$tenantId)).text }
            })
        resume   = (Get-PostureResumeCommand -Folder $Evidence)
        diagnostics = "Export-PostureDiagnostics -Run $(ConvertTo-PostureQuotedText -Text ([string](Get-PostureRunLayout -Folder $Evidence).root))"
        # Every request the run sent, counted (logs/calls.json), and anything that was not a read.
        calls    = $(try { Get-PostureCallSummary -Folder $Evidence } catch { $null })
        # Evidence brought in from another machine (Import-PostureEvidence): what, from where, and how it was checked.
        imports  = @($(try { $il = Join-Path $runLayout.logs 'imports.json'; if (Test-Path -LiteralPath $il) { @(Get-Content -Raw -LiteralPath $il | ConvertFrom-Json -AsHashtable -Depth 6) } } catch { @() }) | Where-Object { $_ } | ForEach-Object {
                [ordered]@{ kind = [string]$_['kind']; label = [string]$_['label']; collector = [string]$_['collector']; collectedUtc = [string](Format-PostureUtcTime $_['collectedUtc']); importedUtc = [string](Format-PostureUtcTime $_['importedUtc']); account = [string]$_['account']; checked = [string]$_['checked']; files = @($_['files']).Count; tenantCheck = [string]$(if ($_.Contains('tenantCheck')) { $_['tenantCheck'] }) }
            })
    }
    # What Microsoft had open for the tenant when the run was made (12-service-health): incidents first. It is not a
    # finding; it is here because an incident on the day explains a read that failed or a number that looks wrong.
    $serviceIssues = & $load '12-service-health'
    $runHealth.serviceHealth = $(if ($null -eq $serviceIssues -or -not $fullTierForHealth) { $null } else {
            @(@($serviceIssues) | Where-Object { $_ } | Sort-Object { $(if ([string](& $v $_ 'Classification') -eq 'incident') { 0 } else { 1 }) }, { [string](& $v $_ 'Service') } | ForEach-Object { [ordered]@{ id = [string](& $v $_ 'Id'); service = [string](& $v $_ 'Service'); title = [string](& $v $_ 'Title'); kind = [string](& $v $_ 'Classification'); status = [string](& $v $_ 'Status') } })
        })
    # The Active Directory read is made apart from the run, sometimes long before it: the hybrid scorecard says when.
    $adImport = @($runHealth.imports | Where-Object { $_.kind -eq 'ad' -and $_.collectedUtc } | Select-Object -Last 1)
    if ($adImport.Count -gt 0) {
        $adWhen = ConvertTo-PostureUtcDateTime $adImport[0].collectedUtc
        $runWhen = $(if ($collection -and (& $v $collection 'timestampUtc')) { ConvertTo-PostureUtcDateTime (& $v $collection 'timestampUtc') } else { $null })
        if ($adWhen) {
            $days = $(if ($runWhen) { [int][Math]::Floor(($runWhen - $adWhen).TotalDays) } else { $null })
            $note = "Active Directory was read on $($adWhen.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))$(if ($null -ne $days -and $days -ge 1) { ", $days day$(if ($days -ne 1) { 's' }) before the rest of this run" })."
            foreach ($d in @($domains)) { if ($d.key -eq 'hybrid') { $d.evidenceNote = $note } }
        }
    }
    # Checks that have an answer from part of the data (a sample, a capped list, some subscriptions): each with the
    # sentence that says how much was read.
    $runHealth.judgedOnPart = @($results | Where-Object { $_.status -in 'pass', 'fail' -and $_.Contains('judgedOnPart') -and $_.judgedOnPart } | ForEach-Object { [ordered]@{ id = [string]$_.id; title = [string]$_.title; status = [string]$_.status; note = [string]$_.judgedOnPart } })
    # Passes that carry a reason of their own (an older run judged on another file, a tier that leaves less to
    # judge): the static page and report.md list a pass by its title only, so the reason is listed here, where every
    # reader sees it. A pass whose reason is only how much was read is in judgedOnPart already.
    $runHealth.passReasons = @($results | Where-Object { $_.status -eq 'pass' -and $_.reason -and [string]$_.reason -ne [string]$(if ($_.Contains('judgedOnPart')) { $_.judgedOnPart }) } | ForEach-Object { [ordered]@{ id = [string]$_.id; title = [string]$_.title; reason = [string]$_.reason } })
    # Licences the profile lists that no enabled subscription carries. The profile's list is the licence gate of every
    # check (Invoke-PostureCheckEvaluation), so a licence listed in error has checks judged that the tenant cannot act
    # on. Said only when the subscriptions were read whole, each row with its state and its service plans; a licence a
    # suite carries counts, and a suspended subscription beside an enabled one that carries the plan is no reason.
    $runHealth.profileLicences = $null
    $profileTokens = @($(if ($OrgProfile.Contains('licenses')) { $OrgProfile['licenses'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $fromSubscriptions = $(if ($OrgProfile.present -and $profileTokens.Count -gt 0) { Get-PostureSubscriptionLicence -Evidence $Evidence })
    if ($fromSubscriptions) {
        $tokenData = Get-PostureLicensingData
        # The suite names (suite-tokens.json) too: a profile's M365E5 on a tenant that holds only Office 365 E5 is told.
        $tokensKnown = @(@($tokenData.features.get_Values() | ForEach-Object { [string](Get-PostureValue $_ 'token') }) + @($tokenData.bundles | ForEach-Object { [string](Get-PostureValue $_ 'token') }) + @($tokenData.suiteTokens | ForEach-Object { [string](Get-PostureValue $_ 'token') }) | Where-Object { $_ } | Select-Object -Unique)
        $carried = @($fromSubscriptions.held)
        # A licence the subscriptions cannot show either way (SAM, a suite token beside a suite the report does not
        # know) is never one to remove.
        $notCarried = @($profileTokens | Where-Object { $_ -in $tokensKnown -and $_ -notin $carried -and $_ -notin @($fromSubscriptions.cannotShow) } | Select-Object -Unique)
        if ($notCarried.Count -gt 0) {
            $runHealth.profileLicences = [ordered]@{
                notCarried = $notCarried; carried = $carried
                say = "The profile lists $($notCarried -join ', '), which no enabled subscription in 01-subscribed-skus.json carries. The subscriptions carry: $(if ($carried.Count) { $carried -join ', ' } else { 'none of the licences the checks name' }). Update the licences in the profile, or run New-PostureProfile again to read them from the subscriptions: the checks that need a licence are judged by the profile's list."
            }
        }
    }
    # The licences not known (Invoke-PostureCheckEvaluation): every check that needs one has no answer, for the same
    # cause. Said here once, with the count, so the reader sees the one fix rather than the same sentence on each check.
    $runHealth.licencesUnknown = $null
    $unknownLicence = @($results | Where-Object { $_.status -eq 'notEvaluated' -and [string]$_.reason -like 'Licences not known: *' })
    if ($unknownLicence.Count -gt 0) {
        $cause = ([string]$unknownLicence[0].reason) -replace '^Licences not known: this check needs .+?, and ', ''
        $runHealth.licencesUnknown = [ordered]@{
            count = $unknownLicence.Count
            say = "The tenant's licences are not known, so $($unknownLicence.Count) check$(if ($unknownLicence.Count -ne 1) { 's' }) that need a licence $(if ($unknownLicence.Count -ne 1) { 'were' } else { 'was' }) not evaluated: $cause"
        }
    }
    # Where a collection stopped. From the journal (logs/journal.jsonl; a run made before it has none): the steps
    # the collection started and never finished, and the files left from an earlier attempt, which are not read.
    # From the plan and the manifest: the collectors the run set out to collect that did not finish (the same
    # answer Resume-PostureRun gives). From the folder: writes that were cut short (.part files, never read).
    $journal = $(try { Get-PostureJournalState -Folder $Evidence } catch { @{ present = $false; steps = @{}; collectors = @{}; files = @{} } })
    $runHealth.stoppedIn = @($journal.steps.get_Values() | Where-Object { $_.state -eq 'started' } | Sort-Object { $_.started } | ForEach-Object { [ordered]@{ collector = [string]$_.collector; step = [string]$_.step } })
    $finished = @($(try { Get-PostureFinishedCollector -Folder $Evidence -Manifest @($(if ($collection) { & $v $collection 'collectors' })) } catch { @($(if ($collection) { & $v $collection 'collectors' })) }))
    # Steps that were not attempted because the sign-in they depend on had ended.
    $runHealth.notAttempted = @($journal.steps.get_Values() | Where-Object { $_.state -eq 'skipped' -and [string]$_.cause -ne 'dependency' } | Sort-Object { [string]$_.collector }, { [string]$_.step } | ForEach-Object { [ordered]@{ collector = [string]$_.collector; step = [string]$_.step } })
    # Steps that were not attempted because a step they read from failed (Invoke-PostureStep -DependsOn), each with
    # what was missing. The failure of that step is in the list above; these are read when it is.
    $runHealth.notAttemptedAfterFailure = @($journal.steps.get_Values() | Where-Object { $_.state -eq 'skipped' -and [string]$_.cause -eq 'dependency' } | Sort-Object { [string]$_.collector }, { [string]$_.step } | ForEach-Object { [ordered]@{ collector = [string]$_.collector; step = [string]$_.step; reason = [string]$_.message } })
    # Steps a later attempt could not reach with its sign-in (the Teams app reads without -TeamsAppSignIn), whose read
    # made earlier in the run is kept: when each was read and when it was tried again (ISO 8601 in UTC; the renderers
    # write them as the rest of Run Health does), and the step's own message, which says how a run reads it. Not
    # failures: the evidence the run holds is whole.
    $atIso = { param($t) $d = $(try { ConvertTo-PostureUtcDateTime $t } catch { $null }); Format-PostureUtcTime $d }
    $runHealth.keptEarlier = @($journal.steps.get_Values() | Where-Object { $_.Contains('unreached') -and $_.unreached } | Sort-Object { [string]$_.collector }, { [string]$_.step } | ForEach-Object {
            [ordered]@{ collector = [string]$_.collector; step = [string]$_.step; readUtc = (& $atIso $_.unreached.readUtc); triedUtc = (& $atIso $_.unreached.timeUtc); message = (Resolve-PostureResumeCommand -Text ([string]$_.unreached.message) -Folder $Evidence -Stored) }
        })
    $expected = @(@($(if ($plan) { Get-PostureValue $plan 'planned' })) + @($journal.collectors.get_Keys()) | Where-Object { $_ } | Select-Object -Unique)
    # A collector the journal last says failed ran to its end with part of it unread: no process stopped, and its
    # failed reads are in the failures above, each with whether collecting again can fix it. Only the Conditional
    # Access snapshot ends that way (Invoke-PostureCollection). One the process stopped in still says started.
    $ranToEnd = @($journal.collectors.get_Keys() | Where-Object { [string]$journal.collectors[$_].state -eq 'failed' })
    $runHealth.notFinished = @($expected | Where-Object { $_ -notin $finished -and $_ -notin $ranToEnd })
    $staleNames = @($(try { Get-PostureStaleEvidence -Folder $Evidence } catch { @() }))
    $runHealth.stale = @($staleNames | ForEach-Object { $n = $_; $rec = @($journal.files.get_Keys() | Where-Object { ($_ -replace '\.(json|csv)$', '') -eq $n } | ForEach-Object { $journal.files[$_] })[0]; [ordered]@{ file = $n; collector = [string]$(if ($rec) { $rec.collector }); step = [string]$(if ($rec) { $rec.step }) } })
    $runHealth.cutShort = @(Get-ChildItem -LiteralPath $runLayout.evidence -File -Filter '*.part' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object)
    foreach ($f in $runHealth.failures) { $runHealth.byCause[$f.causeLabel] = 1 + $(if ($runHealth.byCause.Contains($f.causeLabel)) { $runHealth.byCause[$f.causeLabel] } else { 0 }) }
    $runHealth.retryable = @($runHealth.failures | Where-Object { $_.cause -in 'permission', 'token', 'throttled', 'network', 'unknown', 'module' }).Count

    # The tiers (docs/licensing.md): without the full tier only the Conditional Access domain is assessed, so nothing
    # drawn straight from the evidence (charts, the inventory beyond CA, administrators, headline figures, Copilot,
    # licensing) appears either; the checks are limited the same way above.
    $fullTier = ($Entitlement['domains'] -is [string] -and $Entitlement['domains'] -eq '*')
    $allowedDomains = @($Entitlement['domains'])
    if (-not $fullTier) { foreach ($k in @($headline.Keys)) { $headline[$k] = $null } }
    # What the assessment still lacks, as rows someone can act on (the completion block of checks/catalog.json).
    # Only where every domain is assessed: in the Conditional Access tier the other domains are not waiting for evidence.
    $completion = @()
    if ($fullTier) {
        $completionArgs = @{ Catalog = $Catalog; Result = @($results); Evidence = $Evidence; Failure = @($failures) }
        if ($plan -is [System.Collections.IDictionary]) { $completionArgs.Plan = $plan }
        if ($collection -is [System.Collections.IDictionary]) { $completionArgs.Collection = $collection }
        $completion = @($(try { Get-PostureCompletion @completionArgs } catch { Write-Verbose "What the assessment lacks was not worked out: $($_.Exception.Message)"; @() }))
        # Every source with where this run stands, for Run Health: the list above is silent when nothing is missing,
        # and a reader cannot tell "not needed for this tenant" from "nobody told me".
        $runHealth['sources'] = @($(try { Get-PostureSourceStatus -Catalog $Catalog -Evidence $Evidence -Completion @($completion) -Failure @($failures) } catch { Write-Verbose "The sources were not listed: $($_.Exception.Message)"; @() }))
    }

    # The organisation's own logo and icon from its Entra company branding, for the top of the page and the browser
    # tab. In any paid tier. A redacted copy leaves it out (ConvertTo-PostureRedactedReport): a logo names the customer.
    $tenantLogo = $null
    if ($Entitlement['licensed']) {
        $logoDoc = $(try { Read-PostureEvidenceFile -Folder $Evidence -Name '01-company-branding-logos' } catch { $null })
        if ($logoDoc -is [System.Collections.IDictionary]) {
            $asUri = {
                param([string] $Name, [string[]] $Allowed)
                $x = $logoDoc[$Name]
                if (-not ($x -is [System.Collections.IDictionary])) { return $null }
                $type = [string]$x['ContentType']; $data = [string]$x['Base64']
                # The evidence is a file anyone could have edited: only the image kinds the collector keeps, only base64, and no more than it would have kept.
                if ($type -notin $Allowed -or $data.Length -eq 0 -or $data.Length -gt 720000 -or $data -notmatch '^[A-Za-z0-9+/]+={0,2}$') { return $null }
                "data:$type;base64,$data"
            }
            $picture = @('image/png', 'image/jpeg', 'image/gif')
            $banner = & $asUri 'BannerLogo' $picture; if (-not $banner) { $banner = & $asUri 'SquareLogo' $picture }
            $icon = & $asUri 'Favicon' ($picture + 'image/x-icon'); if (-not $icon) { $icon = & $asUri 'SquareLogo' $picture }
            if ($banner -or $icon) { $tenantLogo = [ordered]@{ banner = $banner; icon = $icon } }
        }
    }

    # The limits the checks judged by, the profile's and the baseline's included, so a chart's colour and the check agree.
    $chartLimits = @{}
    foreach ($x in @($results | Where-Object { $_.id -in 'HY-014', 'HY-028', 'ID-027', 'ID-061' -and $_.Contains('thresholds') -and $_['thresholds'] })) { foreach ($k in @($x['thresholds'].get_Keys())) { $chartLimits[$k] = $x['thresholds'][$k] } }
    # Each check's answer, for the charts whose cells are each one check's answer.
    $checkStatus = @{}
    foreach ($x in @($results | Where-Object { $_ })) { $checkStatus[[string]$x.id] = [string]$x.status }
    $charts = $(if (-not $fullTier) { [ordered]@{} } else { Get-PostureChartData -CheckStatus $checkStatus -Threshold $chartLimits -OrgProfile $OrgProfile -Evidence $Evidence -Admin @($adminsTable) -DomainFacts $(if ($Run.Contains('domains')) { $f = [ordered]@{}; foreach ($k in $Run.domains.Keys) { $f[$k] = $Run.domains[$k].facts }; $f } else { @{} }) })
    if ($fullTier) { $standing = @(Get-PostureReferenceStanding -Catalog $Catalog -Result @($results)); if ($standing.Count) { $charts['references'] = $standing } }
    Set-PostureChartCovered -Chart $charts -Result @($results)
    if ($charts.Contains('secureScoreActions') -and $charts['secureScoreActions'].Contains('all')) {
        # Which of Microsoft's open actions a check here also judges, with this run's answer. The ten on the card are
        # the same rows as the first ten of the full list, so both carry it.
        $covering = Get-PostureSecureScoreCheck -Catalog $Catalog -Result @($results)
        foreach ($action in @($charts['secureScoreActions']['all'])) { $action['checks'] = @($(if ($covering.ContainsKey([string]$action['id'])) { $covering[[string]$action['id']] })) }
    }

    # The sites that allow Anyone links: a number where every site was read, words where some were not.
    if ($charts.Contains('siteSharing')) { $headline.externalExposure = $charts['siteSharing']['anyone'] }

    return [ordered]@{
        title        = "Microsoft Security Posture Report: $clientName"
        tenantLogo   = $tenantLogo
        clientName   = $clientName
        tenantId     = $tenantId
        tenantName   = $tenantName
        template     = $Template
        brand        = $Brand
        generatedUtc = $GeneratedUtc
        collectedUtc = $(if ($collection) { & $v $collection 'timestampUtc' } else { $null })
        collectors   = @($(if ($collection) { & $v $collection 'collectors' } else { @() }))
        licence      = $Run.entitlement
        attestations = $(if ($OrgProfile.attestations) { $OrgProfile.attestations } else { [ordered]@{} })
        exceptions   = @($Exception | ForEach-Object { [ordered]@{ check = $_.check; object = $_.object; justification = $_.justification; owner = $_.owner; approver = $_.approver; expires = $(if ($_.expires) { $_.expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null }) } })
        build        = [ordered]@{ state = [string]$buildState.state; detail = [string]$buildState.detail; version = [string]$buildState.version }
        score        = [ordered]@{ value = $score; grade = $grade; method = "Weighted pass rate over evaluated checks: Critical 4, High 3, Medium 2, Low 1. Accepted risk counts as a pass and is marked. Not evaluated and not applicable checks are excluded. Coverage is the checks judged (pass, fail, accepted risk) out of those plus the checks not evaluated; not applicable and covered checks count in neither, and nor do checks outside the licensed tier. A check with no answer leaves the score, so read every score with its coverage: below $($scoreCoverage.threshold)% the score is labelled partial."; evaluated = $scored.Count; earned = $earned; possible = $possible; coverage = $scoreCoverage }
        headline     = $headline
        counts       = $Run.counts
        topRisks     = $topRisks
        domains      = @($domains)
        domainsNotCollected = $domainsNotCollected
        recommendations = $recommendations
        alreadyGood     = $alreadyGood
        chains          = $chains
        layers          = @(Get-PostureLayerSetResult -LayerSet @(Import-PostureLayerSet -Catalog $Catalog) -Result @($results))
        journeys        = @(Get-PostureJourneyResult -Catalog $Catalog -Result @($results))
        plan            = $(if ($fullTier) { Get-PosturePlan -Catalog $Catalog -Result @($results) } else { $null })
        doToday         = $doToday
        story           = $story
        inventory       = @(Get-PostureInventory -Evidence $Evidence | Where-Object { $fullTier -or [string]$_.domain -in $allowedDomains })
        charts          = $charts
        admins       = @(if ($fullTier) { $adminsTable })
        ca           = $ca
        caMissing    = $caMissing
        # The command that takes the snapshot again into this run, for the sentence that says it is incomplete.
        caResume     = (Get-PostureResumeCommand -Collector Entra -Folder $Evidence)
        copilot      = $(if ($fullTier) { $copilot } else { $null })
        trend        = $trend
        crosswalk    = $crosswalk
        attack       = (Get-PostureAttackCoverage -Catalog $Catalog -Result @($results))
        results      = $results
        catalogText  = $catalogText
        labels       = $(if ($Catalog.Contains('labels') -and $Catalog['labels']) { $Catalog['labels'] } else { @{ facts = @{}; thresholds = @{} } })
        runHealth    = $runHealth
        completion   = $completion
        licensing    = $(if ($fullTier) { $licensing } else { $null })
        licenseAdvice = $(if ($fullTier) { $licenseAdvice } else { $null })
        runAs        = $runAs
        signIn       = $signIn
        appendix     = [ordered]@{
            catalogVersion = $Run.catalogVersion; baseline = $Run.baseline; profile = $Run.profile; profilePresent = [bool]$OrgProfile.present
            profileAnswers = $(if ($OrgProfile.present) { [ordered]@{ licenses = @($OrgProfile.licenses); platforms = @($OrgProfile.platforms); identityModel = $OrgProfile.identityModel; byod = $OrgProfile.byod; externalCollaboration = $OrgProfile.externalCollaboration; copilot = $OrgProfile.copilot; azure = $OrgProfile.azure; thirdParty = $OrgProfile.thirdParty; frameworks = @($OrgProfile.frameworks); thresholds = $OrgProfile.thresholds; breakGlass = @($OrgProfile.breakGlass); partnerDomains = @($OrgProfile.partnerDomains | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().TrimStart('@').ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique) } } else { $null })
            exceptions = @($Exception)
            evidence = $Evidence
            scopes = @($(if ($collection) { & $v $collection 'scopes' } else { @() }))
            graphApiVersions = @($(if ($collection) { & $v $collection 'graphApiVersions' } else { @() }))
            evidenceFiles = @(Get-ChildItem -LiteralPath $Evidence -File | Where-Object { $_.Extension -in '.json', '.csv' -and $_.Name -notin 'run.json', 'calls.json', 'imports.json' } | ForEach-Object { $_.Name } | Sort-Object)
            errors = @($(if ($collection) { & $v $collection 'errors' } else { @() }) | Where-Object { $_ } | ForEach-Object { if ($_ -is [string]) { Resolve-PostureResumeCommand -Text $_ -Folder $Evidence -Stored } else { $_ } })
            notEvaluated = @($results | Where-Object { $_.status -in @('notEvaluated', 'notApplicable') } | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title; status = $_.status; reason = $_.reason } })
            moduleVersion = $script:ModuleVersion
            build = [string]$buildState.detail
            licence = $(if ($Run.entitlement.licensed) { "$(if ($Run.entitlement.Contains('trial') -and $Run.entitlement.trial) { 'trial, ' })$($Run.entitlement.tier) tier, licence $($Run.entitlement.licenceId), $($Run.entitlement.customer), expires $(Format-PostureUtcTime $Run.entitlement.expiresUtc)" } else { "none: $($Run.entitlement.reason)" })
        }
    }
}
