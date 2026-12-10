# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-ai-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'run')
    $script:R = New-PostureReport -Evidence $script:Ev -Redact -PassThru 6>$null
    $script:Doc = Get-Content -Raw (Join-Path $script:Ev 'findings.json') | ConvertFrom-Json -AsHashtable
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Output for tools and AI' {
    It 'writes findings.json: explained, summarised, every failing check ranked by severity then reach' {
        $script:Doc.about | Should -Match 'most important first'
        # 4: generatedUtc, collectedUtc and findings.csv's Checked column became ISO 8601 UTC (M146, M147).
        $script:Doc.schemaVersion | Should -Be 4
        # ConvertFrom-Json turns the ISO text into a DateTime, so the file's own text is what is matched.
        Get-Content -Raw (Join-Path $script:Ev 'findings.json') | Should -Match '"generatedUtc": "\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z"'
        $f = @($script:Doc.findings)
        $f.Count | Should -Be @($script:R.Run.results | Where-Object { $_.status -eq 'fail' }).Count
        @($f | ForEach-Object { $_.rank }) | Should -Be @(1..$f.Count)
        $w = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }
        @($f | ForEach-Object { $w[$_.severity] }) | Should -Be @($f | ForEach-Object { $w[$_.severity] } | Sort-Object -Descending)
        $first = $f[0]
        foreach ($k in 'id', 'title', 'whyItMatters', 'howToFix', 'learn', 'priority') { $first[$k] | Should -Not -BeNullOrEmpty -Because "$k is what a reader acts on" }
        @($f | Where-Object { $_.affectedCount -gt 0 })[0].affectedFile | Should -Match '^affected/[A-Z]+-\d{3}\.csv$'
        $script:Doc.summary.counts.fail | Should -Be $f.Count
    }

    It 'puts the quick fix first within a severity, and carries steps, effort, category and what was found' {
        InModuleScope TenantKeep.Posture {
            $report = @{
                results     = @(
                    [ordered]@{ id = 'XX-001'; title = 'Project'; domain = 'x'; severity = 'High'; status = 'fail'; reason = $null; affected = @(); affectedCount = 10; observed = [ordered]@{ coveragePct = 40 }; thresholds = @{ minPct = 90 } }
                    [ordered]@{ id = 'XX-002'; title = 'Quick'; domain = 'x'; severity = 'High'; status = 'fail'; reason = $null; affected = @(); affectedCount = 1; observed = [ordered]@{ enabled = $false }; thresholds = @{} }
                    [ordered]@{ id = 'XX-003'; title = 'Worse'; domain = 'x'; severity = 'Critical'; status = 'fail'; reason = $null; affected = @(); affectedCount = 0 }
                )
                catalogText = @{
                    'XX-001' = @{ effort = 'L'; category = 'fix'; steps = @('Buy it.', 'Roll it out.'); remediation = 'Buy it. Roll it out.'; narrative = 'n' }
                    'XX-002' = @{ effort = 'S'; category = 'improve'; steps = @('Turn it on.'); remediation = 'Turn it on.'; narrative = 'n'; userImpact = @{ level = 'none'; text = 'Nothing users see.' } }
                    'XX-003' = @{ category = 'fix'; steps = @('Fix.'); remediation = 'Fix.'; narrative = 'n' }
                }
                domains = @(); domainsNotCollected = @(); score = @{ value = 50; grade = 'C'; method = 'm'; coverage = (Get-PostureScoreCoverage -Result @()) }; appendix = @{ moduleVersion = '0'; baseline = 'standard' }; counts = @{}; runHealth = $null; tenantId = 't'; tenantName = 'T'; generatedUtc = ''; collectedUtc = ''
            }
            $f = @((ConvertTo-PostureFindingsDocument -Report $report).findings)
            @($f | ForEach-Object { $_.id }) | Should -Be @('XX-003', 'XX-002', 'XX-001') -Because 'severity first, then the quick fix before the project, whatever it affects'
            $f[1].category | Should -Be 'improve'
            $f[1].userImpact.level | Should -Be 'none'
            $f[1].userImpact.whatUsersNotice | Should -Be 'Nothing users see.'
            $f[1].observed.enabled | Should -BeFalse
            $f[2].steps | Should -Be @('Buy it.', 'Roll it out.')
            $f[2].thresholds.minPct | Should -Be 90
        }
    }

    It 'lists the passes that carry a reason, and nothing else' {
        InModuleScope TenantKeep.Posture {
            $row = { param($Id, $Status, $Reason) [ordered]@{ id = $Id; title = "Title $Id"; domain = 'x'; severity = 'High'; status = $Status; reason = $Reason; affected = @(); affectedCount = 0 } }
            $report = @{
                results     = @((& $row 'XX-001' 'pass' 'Heads-up: one account.'), (& $row 'XX-002' 'pass' $null), (& $row 'XX-003' 'pass' ''), (& $row 'XX-004' 'fail' 'A fail.'), (& $row 'XX-005' 'notEvaluated' 'Not read.'), (& $row 'XX-006' 'acceptedRisk' 'Accepted.'))
                catalogText = @{}; domains = @(); domainsNotCollected = @(); score = @{ value = 50; grade = 'C'; method = 'm'; coverage = (Get-PostureScoreCoverage -Result @()) }; appendix = @{ moduleVersion = '0'; baseline = 'standard' }; counts = @{ pass = 3 }; runHealth = $null; tenantId = 't'; tenantName = 'T'; generatedUtc = ''; collectedUtc = ''
            }
            $doc = ConvertTo-PostureFindingsDocument -Report $report
            @($doc.passedWithReason).Count | Should -Be 1
            @($doc.passedWithReason[0].get_Keys()) | Should -Be @('id', 'title', 'reason')
            $doc.passedWithReason[0].id | Should -Be 'XX-001'
            $doc.passedWithReason[0].title | Should -Be 'Title XX-001'
            $doc.passedWithReason[0].reason | Should -Be 'Heads-up: one account.'
            $doc.about | Should -Match '"passedWithReason"'
            @($doc.findings.id) | Should -Be @('XX-004')
            @($doc.notEvaluated.id) | Should -Be @('XX-005')
            @($doc.acceptedRisks.id) | Should -Be @('XX-006')
            $doc.summary.counts.pass | Should -Be 3
            $report.results = @(& $row 'XX-002' 'pass' $null)
            ConvertTo-Json -InputObject (ConvertTo-PostureFindingsDocument -Report $report) -Depth 20 -Compress | Should -Match '"passedWithReason":\[\]' -Because 'none is an empty list, not a key left out'
        }
    }

    It 'carries those passes in findings.json and the share copy, names replaced and the home folder as ~' {
        $homeFolder = Join-Path $script:Root 'operator'
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $homeFolder }
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'reasons')
        Mock -ModuleName TenantKeep.Posture Invoke-PostureCheckEvaluation {
            [ordered]@{
                catalogVersion = $Catalog.version; baseline = 'standard'; profile = 'none'; evidence = $Evidence; evaluatedUtc = '2026-11-30T00:00:00Z'
                counts = [ordered]@{ pass = 2; fail = 0; notEvaluated = 0; notApplicable = 0; acceptedRisk = 0; coveredBy = 0 }; domains = [ordered]@{}
                results = @('ID-002', 'ID-001' | ForEach-Object {
                        [ordered]@{ id = $_; domain = 'identity'; title = "Title $_"; status = 'pass'; severity = 'High'; reason = $(if ($_ -eq 'ID-002') { "Heads-up: reader@contoso.example, read from $(Join-Path $homeFolder 'run')." } else { $null }); judgedOnPart = $null; coveredBy = $null; thresholds = @{}; observed = $null; affected = @(); affectedCount = 0; affectedListed = 0; evidence = @(); exception = $null }
                    })
            }
        }.GetNewClosure()
        $out = Join-Path $script:Root 'reasons-out'
        $null = New-PostureReport -Evidence $ev -Redact -OutputPath $out 6>$null
        $own = Get-Content -Raw (Join-Path $out 'findings.json') | ConvertFrom-Json -AsHashtable
        $share = Get-Content -Raw (Join-Path $out 'share' 'findings.json') | ConvertFrom-Json -AsHashtable
        foreach ($d in $own, $share) {
            @($d.passedWithReason | ForEach-Object { $_.id }) | Should -Be @('ID-002')
            $d.passedWithReason[0].reason | Should -BeLike "*read from $(Join-Path '~' 'run')*"
        }
        $own.passedWithReason[0].reason | Should -Match 'reader@contoso\.example'
        $share.passedWithReason[0].reason | Should -Match 'user-\d{3}'
        $share.passedWithReason[0].reason | Should -Not -Match 'contoso'
    }

    It 'builds the trend against an earlier run whose findings.json is schemaVersion 3, and leaves that file as it was' {
        # Nothing reads findings.json back: the trend and the score history read the earlier run's checks.json. An
        # earlier run written before version 4 (dates in the invariant culture's US order) still serves as one.
        $prev = Join-Path $script:Root 'previous-v3'
        Copy-Item -LiteralPath $script:Ev -Destination $prev -Recurse
        $old = Get-Content -Raw (Join-Path $prev 'findings.json') | ConvertFrom-Json -AsHashtable
        $old.schemaVersion = 3; $old.generatedUtc = '11/20/2026 15:00:00'; $old.collectedUtc = '11/20/2026 14:00:00'
        $oldText = ConvertTo-Json -InputObject $old -Depth 20
        Set-Content -LiteralPath (Join-Path $prev 'findings.json') -Value $oldText -NoNewline
        $out = Join-Path $script:Root 'after-v3'
        $r = New-PostureReport -Evidence $script:Ev -Previous $prev -Format Markdown -OutputPath $out -PassThru 6>$null
        $r.Report.trend | Should -Not -BeNullOrEmpty -Because 'the earlier run is read from its checks.json'
        (Get-Content -Raw (Join-Path $out 'findings.json') | ConvertFrom-Json -AsHashtable).schemaVersion | Should -Be 4
        Get-Content -Raw (Join-Path $prev 'findings.json') | Should -BeExactly $oldText -Because 'an earlier run is read, never rewritten'
    }

    It 'embeds the same findings in report.html and leads report.md with the ranked list' {
        $html = Get-Content -Raw (Join-Path $script:Ev 'report.html')
        $html | Should -Match '<script type="application/json" id="tenantkeep-findings">'
        $html | Should -Match 'For tools and AI'
        $md = Get-Content -Raw (Join-Path $script:Ev 'report.md')
        $md.IndexOf('## What to fix first') | Should -BeLessThan $md.IndexOf('## Executive summary')
        $md | Should -Match ([regex]::Escape("1. **$($script:Doc.findings[0].id)"))
    }

    It 'with -Redact, writes share/ copies with no address, sign-in name or affected name left, and a key to map them back' {
        $share = Join-Path $script:Ev 'share'
        foreach ($f in 'report.html', 'report.md', 'ai-brief.md', 'findings.json') { Join-Path $share $f | Should -Exist }
        $key = @(Import-Csv (Join-Path $script:Ev 'redaction-key.csv'))
        $key.Count | Should -BeGreaterThan 3
        @($key | Where-Object Kind -eq 'user').Count | Should -BeGreaterThan 0
        $all = (Get-Content -Raw (Join-Path $share 'report.md')) + (Get-Content -Raw (Join-Path $share 'findings.json')) + (Get-Content -Raw (Join-Path $share 'report.html')) + (Get-Content -Raw (Join-Path $share 'ai-brief.md'))
        $all | Should -Not -Match '@contoso\.example' -Because 'every sign-in name is replaced'
        foreach ($k in $key | Where-Object { $_.Kind -in 'user', 'object' }) { $all.Contains($k.Value) | Should -BeFalse -Because "$($k.Value) is in the key" }
        $all | Should -Match 'user-001'
        (Get-Content -Raw (Join-Path $script:Ev 'findings.json')) | Should -Match '@contoso\.example' -Because 'the private copy is untouched'
    }
}
