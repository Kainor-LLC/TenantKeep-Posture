# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Every score carries its coverage. The score is a weighted pass rate over the checks judged, so a check that loses its
# answer leaves the score and the score can rise (EvidenceDegradation.Tests.ps1). Decided 2026-12-04: the formula
# stays, and every score, overall and on every domain's scorecard, in every output, is shown with how many checks it
# rests on: judged (pass, fail, accepted risk) of judged plus not evaluated. Below 90% the score is labelled partial
# and names the serious checks not evaluated.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:Made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
    $script:Out = Join-Path $TestDrive 'out'
    $script:R = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html, Markdown, Brief -OutputPath $script:Out -PassThru 6>$null 3>$null
    $script:Model = $script:R.Report
    $script:Html = [System.IO.File]::ReadAllText((Join-Path $script:Out 'report.html'))
    $script:Md = [System.IO.File]::ReadAllText((Join-Path $script:Out 'report.md'))
    $script:Brief = [System.IO.File]::ReadAllText((Join-Path $script:Out 'ai-brief.md'))
    $script:Findings = Get-Content -Raw -LiteralPath (Join-Path $script:Out 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30

    $script:Coverage = { param([object[]] $Result) InModuleScope TenantKeep.Posture -Parameters @{ Result = $Result } { param($Result) Get-PostureScoreCoverage -Result $Result } }
    $script:Made1 = { param([string] $Status, [string] $Severity = 'Medium', [string] $Id = 'XX-001') [pscustomobject]@{ id = $Id; title = "Title of $Id"; status = $Status; severity = $Severity } }
    $script:Many = { param([int] $Count, [string] $Status, [string] $Severity = 'Medium', [string] $Prefix = 'XX') @(1..$Count | ForEach-Object { & $script:Made1 $Status $Severity ('{0}-{1:000}' -f $Prefix, $_) }) }
    # The visible text of a page: tags gone, entities decoded, white space as one space.
    $script:Text = { param([string] $Html) [System.Net.WebUtility]::HtmlDecode(([regex]::Replace(([regex]::Replace(([regex]::Replace($Html, '(?s)<!--.*?-->', ' ')), '(?s)<(script|style)\b.*?</\1>', ' ')), '<[^>]+>', ' '))) -replace '\s+', ' ' }
    # A posture score written as text: "Score 68", "score 68", "68 of 100", "Posture score n/a". Microsoft's Secure
    # Score is not ours and is left out.
    $script:ScorePattern = '(?i)(?<!secure )(?<!exposure )\bscore:? (\d{1,3}|n/a)\b(?! ?%)|\b\d{1,3} of 100\b'
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Coverage of a score' {
    It 'counts pass, fail and accepted risk as judged against those and the checks not evaluated; not applicable and covered by count in neither' {
        $c = & $script:Coverage @((& $script:Many 3 'pass') + (& $script:Many 2 'fail' -Prefix 'YY') + (& $script:Many 1 'acceptedRisk' -Prefix 'ZZ') + (& $script:Many 2 'notEvaluated' -Prefix 'NE') + (& $script:Many 5 'notApplicable' -Prefix 'NA') + (& $script:Many 4 'coveredBy' -Prefix 'CB'))
        $c.judged | Should -Be 6
        $c.notEvaluated | Should -Be 2
        $c.total | Should -Be 8
        $c.pct | Should -Be 75
        $c.text | Should -Be '6 of 8 checks judged (75%)'
    }

    It 'holds the threshold in one named constant, 90' {
        InModuleScope TenantKeep.Posture { $script:PostureScoreCoverageThreshold } | Should -Be 90
    }

    It 'is not partial at exactly 90%, and is partial just below it' {
        $at = & $script:Coverage @((& $script:Many 9 'pass') + (& $script:Many 1 'notEvaluated' -Severity 'High' -Prefix 'NE'))
        $at.pct | Should -Be 90
        $at.partial | Should -BeFalse
        $at.label | Should -BeNullOrEmpty
        InModuleScope TenantKeep.Posture -Parameters @{ C = $at } { param($C) Format-PosturePartialScore -Coverage $C } | Should -BeNullOrEmpty

        # 899 of 1000 is 89.9%: shown as 89%, rounded down, so a score shown at 90% never rests on less.
        $below = & $script:Coverage @((& $script:Many 899 'pass') + (& $script:Many 101 'notEvaluated' -Prefix 'NE'))
        $below.pct | Should -Be 89
        $below.partial | Should -BeTrue
        $below.label | Should -Be 'Partial score: 89% of checks could be judged.'
    }

    It 'names the checks not evaluated of critical or high severity, critical first, the first five, then how many more' {
        $c = & $script:Coverage @((& $script:Many 2 'pass') + (& $script:Many 4 'notEvaluated' -Severity 'High' -Prefix 'HI') + (& $script:Many 3 'notEvaluated' -Severity 'Critical' -Prefix 'CR') + (& $script:Many 2 'notEvaluated' -Severity 'Low' -Prefix 'LO'))
        $c.partial | Should -BeTrue
        @($c.missing | ForEach-Object { $_.id }) | Should -Be @('CR-001', 'CR-002', 'CR-003', 'HI-001', 'HI-002')
        $c.missingMore | Should -Be 2
        $label = InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) Format-PosturePartialScore -Coverage $C }
        $label | Should -Be 'Partial score: 18% of checks could be judged. Not judged, of critical or high severity: CR-001 (Title of CR-001), CR-002 (Title of CR-002), CR-003 (Title of CR-003), HI-001 (Title of HI-001), HI-002 (Title of HI-002), and 2 more.'
        $label | Should -Not -Match ([string][char]0x2014) -Because 'report text has no em dashes'
    }

    It 'has nothing to judge, and is not partial, when every check is not applicable or covered' {
        $c = & $script:Coverage @((& $script:Many 2 'notApplicable') + (& $script:Many 1 'coveredBy' -Prefix 'CB'))
        $c.total | Should -Be 0
        $c.partial | Should -BeFalse
        $c.pct | Should -BeNullOrEmpty
    }

    It 'writes a score and its coverage in one line' {
        $c = & $script:Coverage @((& $script:Many 455 'pass') + (& $script:Many 111 'notEvaluated' -Prefix 'NE'))
        InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) Format-PostureScoreLine -Value 68 -Coverage $C } | Should -Be "Score 68 $([char]0x00B7) 455 of 566 checks judged (80%)"
    }
}

Describe 'The demo report' {
    It 'gives the score and every domain scorecard the coverage of its own results' {
        $results = @($script:Model.results)
        $all = & $script:Coverage $results
        $script:Model.score.coverage.text | Should -Be $all.text
        $script:Model.score.coverage.judged | Should -Be $script:Model.score.evaluated -Because 'judged is what the score counts'
        foreach ($d in $script:Model.domains) {
            $d.coverage.text | Should -Be (& $script:Coverage @($results | Where-Object { $_.domain -eq $d.key })).text -Because "the $($d.key) scorecard"
        }
    }

    It 'states the coverage and the partial label in the method sentence' {
        $script:Model.score.method | Should -Match 'Coverage is the checks judged \(pass, fail, accepted risk\) out of those plus the checks not evaluated'
        $script:Model.score.method | Should -Match 'below 90% the score is labelled partial'
    }

    It 'is at or above 90% overall, so the score is not labelled partial; the Copilot scorecard is below it and is' {
        # What the demo gives: 411 of 418 checks judged overall. Its Copilot gates that wait on an attestation or a
        # report nobody can collect leave the Copilot scorecard at 13 of 18.
        $script:Model.score.coverage.pct | Should -BeGreaterOrEqual 90
        $script:Model.score.coverage.partial | Should -BeFalse
        $script:Html | Should -Not -Match 'data-partial-for="overall"'
        $cp = @($script:Model.domains | Where-Object { $_.key -eq 'copilot' })[0]
        $cp.coverage.partial | Should -BeTrue
        @($script:Model.domains | Where-Object { $_.coverage.partial } | ForEach-Object { $_.key }) | Should -Be @('copilot') -Because 'every other domain of the demo is judged at 90% or more'
    }

    It 'shows the coverage beside the posture score in the HTML report' {
        $card = [regex]::Match($script:Html, '(?s)<figure class="chart-card[^"]*"><figcaption><h4>Posture Score</h4>.*?</figure>').Value
        $card | Should -Not -BeNullOrEmpty
        $card | Should -Match ([regex]::Escape("data-coverage-for=`"overall`">$($script:Model.score.coverage.text)<"))
        (& $script:Text $card) | Should -Match ([regex]::Escape("$($script:Model.score.value) of 100, grade $($script:Model.score.grade); $($script:Model.score.coverage.text)"))
    }

    It 'shows the coverage beside every domain score in the HTML report, and the partial label on the Copilot card with its serious checks' {
        foreach ($d in $script:Model.domains) {
            $script:Html | Should -Match ("<strong data-domain-score=`"$($d.key)`">[^<]*</strong> <span class=`"coverage`" data-coverage-for=`"$($d.key)`">" + [regex]::Escape($d.coverage.text) + '</span>') -Because "the $($d.key) card"
        }
        $cp = @($script:Model.domains | Where-Object { $_.key -eq 'copilot' })[0]
        $label = [regex]::Match($script:Html, '<p class="banner warn partial-score" data-partial-for="copilot">([^<]*)</p>').Groups[1].Value
        [System.Net.WebUtility]::HtmlDecode($label) | Should -BeLike "Partial score: $($cp.coverage.pct)% of checks could be judged.*"
        foreach ($m in @($cp.coverage.missing)) { [System.Net.WebUtility]::HtmlDecode($label) | Should -Match ([regex]::Escape("$($m.id) ($($m.title))")) }
    }

    It 'writes no score in the HTML report without its coverage' {
        $cards = [regex]::Matches($script:Html, 'data-domain-score="([^"]+)"')
        $cards.Count | Should -Be @($script:Model.domains).Count
        $covered = [regex]::Matches($script:Html, 'class="coverage" data-coverage-for="([^"]+)"')
        foreach ($c in $cards) { @($covered | ForEach-Object { $_.Groups[1].Value }) | Should -Contain $c.Groups[1].Value }
        # Every score written as text has the coverage after it, in the same card or sentence.
        $text = & $script:Text $script:Html
        $hits = [regex]::Matches($text, $script:ScorePattern)
        $hits.Count | Should -BeGreaterThan 0
        @(foreach ($m in $hits) { $after = $text.Substring($m.Index, [Math]::Min(400, $text.Length - $m.Index)); if ($after -notmatch 'checks judged') { "'$($m.Value)' in: $($text.Substring([Math]::Max(0, $m.Index - 60), [Math]::Min(160, $text.Length - [Math]::Max(0, $m.Index - 60))))" } }) | Should -BeNullOrEmpty
    }

    It 'keeps the partial label on paper: no print rule hides it' {
        $css = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' 'templates' 'report.css'))
        $print = @([regex]::Matches($css, '(?s)@media print\s*\{(.*?)\}\s*\}') | ForEach-Object { $_.Value }) -join "`n"
        $print | Should -Not -Match 'partial-score|\.coverage|\.banner[^{]*\{[^}]*display:\s*none'
        $script:Html | Should -Match '\.partial-score' -Because 'the stylesheet is inline in the page'
    }

    It 'writes every score in report.md with its coverage' {
        $lines = @($script:Md -split "`n" | Where-Object { $_ -match $script:ScorePattern })
        $lines.Count | Should -BeGreaterThan @($script:Model.domains).Count
        @($lines | Where-Object { $_ -notmatch 'checks judged' }) | Should -BeNullOrEmpty
        $script:Md | Should -Match ([regex]::Escape($script:Model.score.coverage.text))
        $cp = @($script:Model.domains | Where-Object { $_.key -eq 'copilot' })[0]
        $script:Md | Should -Match ([regex]::Escape("Partial score: $($cp.coverage.pct)% of checks could be judged."))
        @($script:Md -split "`n" | Where-Object { $_ -match '^\*\*Partial score' }).Count | Should -Be 1 -Because 'the Copilot scorecard is partial in the demo and the overall score is not'
    }

    It 'writes the score and every domain score in the AI brief with its coverage' {
        $script:Brief | Should -Match ([regex]::Escape("| Score | $($script:Model.score.value) of 100, grade $($script:Model.score.grade); $($script:Model.score.coverage.text) |"))
        $script:Brief | Should -Match '\| Domain \| Score \| Checks judged \| Pass \| Fail \| No answer \|'
        foreach ($d in $script:Model.domains) { $script:Brief | Should -Match ([regex]::Escape("| $($d.label) | $($d.score)$(if ($d.coverage.partial) { ' (partial)' }) | $($d.coverage.text) |")) }
    }

    It 'carries the coverage with every score in findings.json' {
        $s = $script:Findings.summary
        $s.score | Should -Be $script:Model.score.value
        $s.scoreCoverage.judged | Should -Be $script:Model.score.coverage.judged
        $s.scoreCoverage.total | Should -Be $script:Model.score.coverage.total
        $s.scoreCoverage.pct | Should -Be $script:Model.score.coverage.pct
        $s.scoreCoverage.partial | Should -Be $false
        foreach ($d in @($s.domains)) {
            $m = @($script:Model.domains | Where-Object { $_.label -eq $d.domain })[0]
            $d.coverage.pct | Should -Be $m.coverage.pct
            $d.coverage.partial | Should -Be $m.coverage.partial
        }
        $script:Findings.about | Should -Match 'scoreCoverage'
    }

    It 'shows the coverage of both runs in the trend, and with each outcome and each point of the score history' {
        # An earlier run: the demo's own results with three judged checks turned not evaluated.
        $prev = Get-Content -Raw -LiteralPath (Join-Path $script:Made.Path 'logs' 'checks.json') -ErrorAction SilentlyContinue
        if (-not $prev) { $prev = ConvertTo-Json -InputObject ([ordered]@{ results = @($script:Model.results); checkedUtc = '2026-11-01T00:00:00Z' }) -Depth 20 }
        $doc = $prev | ConvertFrom-Json -AsHashtable -Depth 30
        $n = 0; foreach ($x in @($doc.results)) { if ($n -lt 3 -and [string]$x.status -eq 'pass') { $x.status = 'notEvaluated'; $n++ } }
        $prevPath = Join-Path $TestDrive 'previous-checks.json'
        ConvertTo-Json -InputObject $doc -Depth 30 | Set-Content -LiteralPath $prevPath
        $slim = @{}; foreach ($x in @($doc.results)) { $slim[[string]$x.id] = @{ status = [string]$x.status; severity = [string]$x.severity; domain = [string]$x.domain } }
        Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { @([ordered]@{ label = '2026-11-01'; value = 60; catalog = $null; results = $slim }) }.GetNewClosure()
        $out = Join-Path $TestDrive 'trend'
        $r = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Previous $prevPath -Format Html, Markdown -OutputPath $out -PassThru 6>$null 3>$null
        $tr = $r.Report.trend
        $tr.coverageBefore.judged | Should -Be ($r.Report.score.coverage.judged - 3)
        $tr.coverageAfter.text | Should -Be $r.Report.score.coverage.text
        foreach ($d in @($tr.domains)) { $d.coverageAfter | Should -Not -BeNullOrEmpty }
        $html = [System.IO.File]::ReadAllText((Join-Path $out 'report.html'))
        $md = [System.IO.File]::ReadAllText((Join-Path $out 'report.md'))
        (& $script:Text $html) | Should -Match ([regex]::Escape("checks judged: $($tr.coverageBefore.text) before, $($tr.coverageAfter.text) now"))
        $html | Should -Match ([regex]::Escape("data-coverage-for=`"trend`">$($tr.coverageAfter.text)<"))
        $md | Should -Match ([regex]::Escape("checks judged: $($tr.coverageBefore.text) before, $($tr.coverageAfter.text) now"))
        @($r.Report.story.history)[0].coverage.judged | Should -Be ($r.Report.score.coverage.judged - 3)
        @($r.Report.story.history)[-1].coverage.text | Should -Be $r.Report.score.coverage.text
        # The Score Over Time card says where the score went and what each end rests on, as one sentence.
        $h = @($r.Report.story.history)
        (& $script:Text $html) | Should -Match ([regex]::Escape("From $($h[0].value) to $($h[-1].value) over $($h.Count) runs; checks judged: $($h[0].coverage.text) in the first, $($r.Report.score.coverage.text) now. "))
        @($r.Report.story.outcomes).Count | Should -BeGreaterThan 0
        foreach ($o in @($r.Report.story.outcomes)) {
            $o.coverage.text | Should -Not -BeNullOrEmpty
            $html | Should -Match ([regex]::Escape("data-coverage-for=`"outcome:$($o.id)`">$($o.coverage.text)<"))
        }
        foreach ($page in @(@('html', (& $script:Text $html)), @('md', $md))) {
            $text = $page[1]
            @(foreach ($m in [regex]::Matches($text, $script:ScorePattern)) { $after = $text.Substring($m.Index, [Math]::Min(400, $text.Length - $m.Index)); if ($after -notmatch 'checks judged') { "$($page[0]): '$($m.Value)' in: $($text.Substring([Math]::Max(0, $m.Index - 60), [Math]::Min(160, $text.Length - [Math]::Max(0, $m.Index - 60))))" } }) | Should -BeNullOrEmpty
        }
    }

    It 'keeps the coverage in the share copy' {
        $out = Join-Path $TestDrive 'shared'
        $null = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html, Markdown -Redact -OutputPath $out 6>$null 3>$null
        $html = [System.IO.File]::ReadAllText((Join-Path $out 'share' 'report.html'))
        $html | Should -Match ([regex]::Escape("data-coverage-for=`"overall`">$($script:Model.score.coverage.text)<"))
        $html | Should -Match 'data-partial-for="copilot"'
    }
}

Describe 'The demo report with no licence' {
    # Without the full tier only the Conditional Access domain is assessed (docs/licensing.md), and every other check
    # comes back not evaluated with the licence reason. Those checks were left out by the tier, not for want of
    # evidence, so they count in neither number: the coverage is the Conditional Access domain's, and no partial label
    # names a check outside it.
    BeforeAll {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        $script:SavedLicence = $env:TENANTKEEP_LICENSE
        $env:TENANTKEEP_LICENSE = $null
        $noHome = Join-Path $TestDrive 'no-licence-home'
        New-Item -ItemType Directory -Path $noHome -Force | Out-Null
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $noHome }.GetNewClosure()
        $out = Join-Path $TestDrive 'no-licence'
        $script:Free = (New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html, Markdown, Brief -OutputPath $out -PassThru 6>$null 3>$null).Report
        $script:FreeHtml = [System.IO.File]::ReadAllText((Join-Path $out 'report.html'))
        $script:FreeMd = [System.IO.File]::ReadAllText((Join-Path $out 'report.md'))
        $script:FreeFindings = Get-Content -Raw -LiteralPath (Join-Path $out 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $script:DomainOf = @{}; foreach ($x in @($script:Free.results)) { $script:DomainOf[[string]$x.id] = [string]$x.domain }
    }

    AfterAll {
        $env:TENANTKEEP_LICENSE = $script:SavedLicence
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    }

    It 'is rendered in the Conditional Access tier, with the other domains not evaluated for the licence' {
        $script:Free.licence.licensed | Should -BeFalse
        @($script:Free.results | Where-Object { [string]$_.domain -ne 'ca' -and $_.status -eq 'notEvaluated' -and [string]$_.reason -like 'Not licensed.*' }).Count | Should -BeGreaterThan 100
    }

    It 'gives the overall score the coverage of the Conditional Access domain alone' {
        $ca = @($script:Free.domains | Where-Object { $_.key -eq 'ca' })[0]
        $script:Free.score.coverage.judged | Should -Be $ca.coverage.judged
        $script:Free.score.coverage.total | Should -Be $ca.coverage.total
        $script:Free.score.coverage.partial | Should -Be $ca.coverage.partial
        $script:FreeFindings.summary.scoreCoverage.total | Should -Be $ca.coverage.total
    }

    It 'names no check outside Conditional Access in a partial label or a missing list, in HTML, report.md and findings.json' {
        $named = [System.Collections.Generic.List[string]]::new()
        foreach ($m in [regex]::Matches((& $script:Text $script:FreeHtml) + "`n" + $script:FreeMd, 'Partial score: [^\n]*?(?=Partial score:|$)', 'Multiline')) { foreach ($id in [regex]::Matches($m.Value, '\b[A-Z]{2,4}-\d{3}\b')) { $named.Add($id.Value) } }
        foreach ($c in @($script:FreeFindings.summary.scoreCoverage) + @($script:FreeFindings.summary.domains | ForEach-Object { $_.coverage })) { foreach ($x in @($c.missing)) { $named.Add([string]$x.id) } }
        foreach ($o in @($script:Free.story.outcomes)) { foreach ($x in @($o.coverage.missing)) { $named.Add([string]$x.id) } }
        @($named | Where-Object { $script:DomainOf[$_] -ne 'ca' } | Sort-Object -Unique) | Should -BeNullOrEmpty
        $script:FreeHtml | Should -Not -Match 'data-partial-for="overall"' -Because 'the Conditional Access checks were all judged in the demo'
        $script:FreeMd | Should -Not -Match '\*\*Partial score'
    }

    It 'has a scorecard for Conditional Access only, so no domain outside the tier shows a coverage at all' {
        @($script:Free.domains | ForEach-Object { $_.key }) | Should -Be @('ca')
    }

    It 'says in the method sentence and in findings.json that checks outside the licensed tier count in neither' {
        $script:Free.score.method | Should -Match 'checks outside the licensed tier'
        $script:FreeFindings.about | Should -Match 'checks outside the licensed tier'
    }
}

Describe 'The demo report with the tenant''s licences not known' {
    # Decided 2026-12-04: when the profile names no licences and 01-subscribed-skus is not there, every check that
    # names a licence is not evaluated (Invoke-PostureCheckEvaluation). Those checks were not judged for want of
    # evidence, so they count against the coverage, and Run Health says the one cause once rather than on each check.
    BeforeAll {
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'unknown-licences')
        $profilePath = Join-Path $made.Client 'profile.json'
        $doc = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable
        $doc['licenses'] = @()
        [System.IO.File]::WriteAllText($profilePath, (ConvertTo-Json -InputObject $doc -Depth 10))
        foreach ($x in '.json', '.csv') { $f = Join-Path $made.Evidence "01-subscribed-skus$x"; if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f } }
        $out = Join-Path $TestDrive 'unknown-licences-out'
        $script:Unknown = (New-PostureReport -Evidence $made.Evidence -Client $made.Client -Format Html, Markdown -OutputPath $out -PassThru 6>$null 3>$null).Report
        $script:UnknownHtml = [System.IO.File]::ReadAllText((Join-Path $out 'report.html'))
        $script:UnknownMd = [System.IO.File]::ReadAllText((Join-Path $out 'report.md'))
        $script:UnknownChecks = @($script:Unknown.results | Where-Object { $_.status -eq 'notEvaluated' -and [string]$_.reason -like 'Licences not known: *' })
    }

    It 'leaves the checks that name a licence not evaluated, and the score partial' {
        $script:UnknownChecks.Count | Should -BeGreaterThan 100
        $script:Unknown.score.coverage.notEvaluated | Should -BeGreaterOrEqual $script:UnknownChecks.Count
        $script:Unknown.score.coverage.partial | Should -BeTrue
    }

    It 'says the cause once in Run Health, with the number of checks, in the model, the page and report.md' {
        $rh = $script:Unknown.runHealth.licencesUnknown
        $rh.count | Should -Be $script:UnknownChecks.Count
        $rh.say | Should -BeLike "The tenant's licences are not known, so $($script:UnknownChecks.Count) checks that need a licence were not evaluated: 01-subscribed-skus.json was not collected, and the profile names none. Name the tenant's licences in the profile (New-PostureProfile -Licenses), or collect again: *"
        [regex]::Matches($script:UnknownHtml, '<h3>Licences Not Known</h3>').Count | Should -Be 1
        # report.md ends its lines with the platform's line ending (CRLF on Windows), and in multiline mode $ does not
        # match before a carriage return; the same text with CRLF must give the same answer.
        $heading = '(?m)^### Licences not known\r?$'
        [regex]::Matches($script:UnknownMd, $heading).Count | Should -Be 1
        [regex]::Matches(($script:UnknownMd -replace '\r?\n', "`r`n"), $heading).Count | Should -Be 1 -Because 'the heading is found in report.md as Windows writes it'
    }

    It 'does not say there is nothing to collect again beside the banner that says to collect again' {
        $script:UnknownHtml | Should -Not -Match 'nothing to collect again'
        $script:UnknownHtml | Should -Match 'Every collection step ran\.</strong> Nothing to grant\. The licences above are what is left to settle\.'
        $script:UnknownMd | Should -Not -Match 'nothing to collect again'
        $script:Html | Should -Match 'Nothing to grant and nothing to collect again' -Because 'with the licences known, every step ran and the sentence holds'
    }

    It 'says nothing of it when the licences are known' {
        $script:Model.runHealth.licencesUnknown | Should -BeNullOrEmpty
        $script:Html | Should -Not -Match 'Licences Not Known'
    }
}
