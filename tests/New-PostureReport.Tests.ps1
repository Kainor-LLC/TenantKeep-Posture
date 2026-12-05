# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it.
    Set-StrictMode -Version Latest
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-report-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'evidence')
    # The CA snapshot sits in the same folder, as Invoke-PostureCollection writes it.
    Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' '*.json') -Destination $script:Ev
    @{ tenantId = 'tenant-guid'; account = 'reader@contoso.example'; collectors = @('ConditionalAccess', 'Entra'); timestampUtc = '2026-10-14T01:00:00Z'; scopes = @('Directory.Read.All'); graphApiVersions = @('v1.0'); errors = @('Hybrid sync features :: Forbidden') } | ConvertTo-Json | Set-Content (Join-Path $script:Ev 'collection.json')
    @(@{ id = 'tenant-guid'; displayName = 'Contoso' }) | ConvertTo-Json | Set-Content (Join-Path $script:Ev '01-organization.json')
    $script:Client = Join-Path $script:Root 'client'
    New-Item -ItemType Directory -Path $script:Client | Out-Null
    @{ preparedBy = @{ name = 'Example MSP' }; client = @{ name = 'Contoso Ltd' }; footer = 'Prepared by Example MSP' } | ConvertTo-Json | Set-Content (Join-Path $script:Client 'brand.json')
    $null = New-PostureProfile -Path (Join-Path $script:Client 'profile.json') -NonInteractive -Licenses P1, P2 -Platforms windows, macOS -BreakGlass 'breakglass01@contoso.example' -Thresholds @{ namePattern = '^CA-\d{3}-' }
    @(@{ check = 'ID-013'; justification = 'Open collaboration by policy'; owner = 'CISO'; approver = 'CISO'; expires = '2027-12-31' }) | ConvertTo-Json | Set-Content (Join-Path $script:Client 'exceptions.json')
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'New-PostureReport' {
    Context 'full template with a client folder' {
        BeforeAll {
            $script:R = New-PostureReport -Evidence $script:Ev -Client $script:Client -OutputPath (Join-Path $script:Root 'out') -PassThru
            $script:Md = Get-Content -Raw -LiteralPath ($script:R.Files | Where-Object { $_ -like '*report.md' })
            $script:Rep = $script:R.Report
        }

        It 'writes checks.json, report.html and report.md' {
            @($script:R.Files | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object) | Should -Be @('ai-brief.md', 'checks.json', 'findings.json', 'report.html', 'report.md')
            (Get-Content -Raw (Join-Path $script:Root 'out' 'checks.json') | ConvertFrom-Json).results.Count | Should -Be @(Get-PostureCheckCatalog).Count -Because 'every catalog check has a result'
        }

        It 'scores with the stated method and grades it' {
            $s = $script:Rep.score
            $s.possible | Should -BeGreaterThan 0
            $s.value | Should -Be ([Math]::Round(100.0 * $s.earned / $s.possible))
            $s.grade | Should -BeIn @('A', 'B', 'C', 'D', 'F')
            $s.method | Should -Match 'Critical 4, High 3, Medium 2, Low 1'
            $script:Md | Should -Match "\*\*Posture score $($s.value) \($($s.grade)\) $([char]0x00B7) $([regex]::Escape($s.coverage.text))\.\*\*"
        }

        It 'computes headline numbers from the same run and marks the rest not collected' {
            $h = $script:Rep.headline
            $h.mfaRegisteredPct | Should -Be 75
            $h.adminsPhishingResistantPct | Should -Be 40
            $h.permanentGlobalAdmins | Should -Be 4
            $h.intuneCompliancePct | Should -BeNullOrEmpty
            $script:Md | Should -Match '\| 75% \| 40% \| 4 \| not collected yet \| not collected yet \| not collected yet \|'
        }

        It 'has one scorecard per collected domain and names the rest' {
            @($script:Rep.domains | ForEach-Object { $_.key }) | Should -Be @('identity', 'auth', 'ca', 'governance', 'operations', 'experience') -Because 'governance, operations and experience evaluate partly from the identity evidence'
            ($script:Rep.domains | Where-Object key -eq 'ca').checks[0].status | Should -Be 'fail' -Because 'failures sort first'
            $script:Rep.domainsNotCollected.label | Should -Contain 'Devices'
            $script:Md | Should -Match '### Identity and privileged access'
            $script:Md | Should -Match 'Not collected yet: Devices, Endpoint security'
        }

        It 'lists top risks by severity and buckets recommendations' {
            $script:Rep.topRisks.Count | Should -Be 5
            $script:Rep.topRisks[0].severity | Should -Be 'Critical'
            $script:Rep.recommendations['Stop the bleeding'].id | Should -Contain 'CA-002'
            $script:Rep.recommendations['Later'].id | Should -Contain 'CA-014'
            $script:Md | Should -Match '### Stop the bleeding'
            $script:Md | Should -Match '#### CA-002 MFA required for all users\s+Critical, planned change, ca, needs P1'
        }

        It 'gives the first row of the appendix its two cells' {
            # \r? because the report's lines end the way the platform's do.
            $script:Md | Should -Match '(?m)^\| Catalog version \| \d{4}\.\d+\.\d+ \|\r?$' -Because 'the row used to run its cells together'
        }

        It 'applies the client folder: brand, profile and exceptions' {
            $script:Rep.title | Should -Be 'Microsoft security posture report: Contoso Ltd'
            $script:Md | Should -Match 'Prepared by Example MSP for Contoso Ltd\.'
            ($script:Rep.results | Where-Object id -eq 'ID-013').status | Should -Be 'acceptedRisk'
            ($script:Rep.results | Where-Object id -eq 'CA-015').status | Should -Be 'fail' -Because 'the profile name pattern reached the CA facts'
            $script:Rep.appendix.profileAnswers.licenses | Should -Be @('P1', 'P2')
            $script:Md | Should -Match '\| ID-013 \|  \| Open collaboration by policy \| CISO \| CISO \| 2027-12-31 \| no \|'
        }

        It 'builds the admins table from roles, registration and users' {
            $a = $script:Rep.admins
            $a.Count | Should -Be 6
            $ga = $a | Where-Object upn -eq 'admin2@contoso.example'
            $ga.permanent | Should -Be @('Global Administrator')
            $ga.strongestMethod | Should -Be 'Phishing-resistant'
            $ga.synced | Should -BeTrue
            ($a | Where-Object upn -eq 'admin3@contoso.example').eligible | Should -Be @('Security Administrator')
            ($a | Where-Object type -eq 'servicePrincipal').strongestMethod | Should -Be 'n/a'
            $script:Md | Should -Match '\| Admin Two \| user \| Global Administrator \|  \| Phishing-resistant \| 2026-10-01 \| yes \| 0 \|'
        }

        It 'includes the CA matrix and the appendix with evidence index and errors' {
            $script:Rep.ca.policies.Count | Should -Be 8
            $script:Md | Should -Match '\| Policy \| All users \| Admin roles \|'
            $script:Md | Should -Match '### Evidence index'
            $script:Md | Should -Match '`04-role-assignments-active.json`'
            $script:Md | Should -Match '- Hybrid sync features :: Forbidden'
            $script:Rep.appendix.notEvaluated.id | Should -Contain 'ID-014'
        }
    }

    Context 'Html' {
        BeforeAll { $script:Html = Get-Content -Raw -LiteralPath ($script:R.Files | Where-Object { $_ -like '*report.html' }) }

        It 'is one self-contained file: inline CSS and JS, no remote resources, data embedded as JSON' {
            $script:Html | Should -Match '^<!DOCTYPE html>'
            $script:Html | Should -Match '<style>'
            $script:Html | Should -Match '<script>'
            $script:Html | Should -Not -Match '(src|<link[^>]*href)="https?://'
            $script:Html | Should -Not -Match '<script[^>]*src='
            $script:Html | Should -Match "default-src 'none'"
            $results = [regex]::Match($script:Html, '<script type="application/json" id="data-results">(.*?)</script>').Groups[1].Value | ConvertFrom-Json
            $results.Count | Should -Be @(Get-PostureCheckCatalog).Count -Because 'every catalog check has a result'
            $catalog = [regex]::Match($script:Html, '<script type="application/json" id="data-catalog">(.*?)</script>').Groups[1].Value | ConvertFrom-Json
            $catalog.'CA-002'.remediation | Should -Not -BeNullOrEmpty
        }

        It 'renders every view server-side with the navigation' {
            foreach ($id in 'overview', 'domains', 'checks', 'admins', 'exposure', 'copilot', 'ca', 'recommendations', 'inventory', 'attack', 'trend', 'licensing', 'appendix') {
                $script:Html | Should -Match "<section class=`"view( active)?`" id=`"$id`""
                $script:Html | Should -Match "<a href=`"#$id`""
            }
            $script:Html | Should -Match '<section class="view active" id="overview">'
            $script:Html | Should -Match 'id="inv-ca-policies"' -Because 'the fixture has a CA snapshot'
            $script:Html | Should -Match '<a href="#overview"[^>]*>Overview</a>\s*<a href="#recommendations"' -Because 'what to fix sits next to the overview'
            $script:Html | Should -Match 'Not collected yet\.'
            ([regex]::Matches($script:Html, '<tr data-check="')).Count | Should -BeGreaterThan 39 -Because 'rows appear in the scorecards and the explorer'
            $script:Html | Should -Match '<button type="button" id="toggle-exec"'
            $script:Html | Should -Match 'class="tech"'
            $script:Html | Should -Match '@media print'
            $script:Html | Should -Match '<aside id="drawer"'
            foreach ($block in 'data-exceptions', 'data-attestations', 'data-meta', 'data-labels') { $script:Html | Should -Match "<script type=`"application/json`" id=`"$block`">" }
            foreach ($cmd in 'Add-PostureException', 'Remove-PostureException', 'Set-PostureAttestation') { $script:Html | Should -Match $cmd -Because 'the drawer copies the command that records the decision' }
            foreach ($gone in 'id="register"', 'id="settings"', 'data-register', 'data-profile', 'data-save', 'savedock', 'showDirectoryPicker', 'createWritable') { $script:Html | Should -Not -Match ([regex]::Escape($gone)) -Because 'the page writes no files (risk register retired 2026-11-20)' }
            $script:Html | Should -Match 'Microsoft Security Posture Report'
            $script:Html | Should -Not -CMatch '>Checks explorer<' -Because 'view names are Title Case'
        }

        It 'shows a finding card per failed check, with what was found, and what already passes' {
            $fails = @($script:Rep.results | Where-Object status -eq 'fail').Count
            ([regex]::Matches($script:Html, '<article class="finding')).Count | Should -Be $fails
            $script:Html | Should -Match 'id="rec-CA-002"'
            foreach ($part in 'What We Found', 'Why It Matters', 'How To Fix', 'Details and Accept Risk') { $script:Html | Should -Match $part }
            $script:Html | Should -Match '<ul class="observed"><li>' -Because 'the values the check judged are on the card'
            $script:Html | Should -Match "What's Already Good"
            foreach ($ch in @($script:Rep.chains)) { $script:Html | Should -Match "id=`"chain-$($ch.id)`"" }
            @($script:Rep.chains).Count | Should -BeGreaterThan 0 -Because 'the CA checks in the fixture belong to a chain'
            @($script:Rep.alreadyGood.Keys).Count | Should -BeGreaterThan 0
        }

        It 'maps the run onto ATT&CK: chips on the cards, a column per tactic, MITRE''s notice' {
            $a = $script:Rep.attack
            $a.version | Should -Match '^\d+\.\d+$'
            [int]$a.totals.gap | Should -BeGreaterThan 0 -Because 'the fixture fails CA-002, which names T1110.003'
            $script:Html | Should -Match 'class="chip attack" href="https://attack\.mitre\.org/techniques/T1110/003/"'
            foreach ($t in $a.tactics) { $script:Html | Should -Match "id=`"attack-$($t.key)`"" }
            $script:Html | Should -Match 'This work is reproduced and distributed with the permission of The MITRE Corporation'
            $script:Md | Should -Match 'MITRE ATT&CK: \[T1078\.004\]\(https://attack\.mitre\.org/techniques/T1078/004/\)'
            $doc = Get-Content -Raw -LiteralPath ($script:R.Files | Where-Object { $_ -like '*findings.json' }) | ConvertFrom-Json
            @($doc.findings | Where-Object id -eq 'CA-002')[0].attack.id | Should -Contain 'T1110.003'
        }

        It 'encodes brand text and keeps the executive template flag on the body' {
            $script:Html | Should -Match '<body data-template="Full">'
            $script:Html | Should -Match 'Prepared by Example MSP for Contoso Ltd\.'
            $script:Html | Should -Match '<footer class="doc">Prepared by Example MSP</footer>'
            $script:Html | Should -Match '<td class="on">Phishing-resistant MFA</td>'
        }
    }

    Context 'Pdf' {
        It 'prints the HTML through a headless browser' {
            Mock -ModuleName TenantKeep.Posture Find-PostureHeadlessBrowser { '/fake/msedge' }
            Mock -ModuleName TenantKeep.Posture Start-Process {
                $pdf = ($ArgumentList | Where-Object { $_ -like '--print-to-pdf=*' }) -replace '^--print-to-pdf=', ''
                Set-Content -LiteralPath $pdf -Value '%PDF-1.7 fake'
                [pscustomobject]@{ ExitCode = 0 }
            }
            $r = New-PostureReport -Evidence $script:Ev -Format Pdf -OutputPath (Join-Path $script:Root 'pdf') -PassThru
            @($r.Files | ForEach-Object { [System.IO.Path]::GetExtension($_) } | Sort-Object) | Should -Be @('.html', '.json', '.json', '.pdf')
        }
    }

    Context 'executive template and edge cases' {
        It 'hides technical columns in the executive template' {
            $r = New-PostureReport -Evidence $script:Ev -Template Executive -OutputPath (Join-Path $script:Root 'exec') -PassThru
            $md = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.md' })
            (Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' })) | Should -Match '<body data-template="Executive">'
            $md | Should -Match '\| Check \| Title \| Status \| Severity \|\r?\n'
            $md | Should -Not -Match '\| Check \| Title \| Status \| Severity \| License \| Detail \|'
            $md | Should -Match 'Executive template'
            $r.Report.clientName | Should -Be 'Contoso' -Because 'without a brand or profile the organization display name is used'
        }

        It 'works on a bare CA snapshot folder' {
            $snap = Join-Path $script:Root 'snap'
            Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $snap -Recurse
            $r = New-PostureReport -Evidence $snap -PassThru
            @($r.Report.domains | ForEach-Object { $_.key }) | Should -Be @('ca')
            $r.Report.headline.mfaRegisteredPct | Should -BeNullOrEmpty
            $r.Report.admins.Count | Should -Be 0
            Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.md' }) | Should -Match 'Role assignments were not collected'
        }

        It 'leaves out the Conditional Access pages when a snapshot file is missing, and the CA checks say which' {
            # Export-PostureCaSnapshot writes no file for a read that failed: here the named locations read was refused.
            $snap = Join-Path $script:Root 'snap-incomplete'
            Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $snap -Recurse
            Remove-Item -LiteralPath (Join-Path $snap 'named-locations.json')
            $r = New-PostureReport -Evidence $snap -OutputPath (Join-Path $script:Root 'snap-incomplete-out') -PassThru
            $null -eq $r.Report.ca | Should -BeTrue
            # The page says the snapshot is incomplete and names the file, never that there is no snapshot.
            $page = 'The Conditional Access snapshot in this run is incomplete: named-locations\.json is missing, so its pages are left out\.'
            Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' }) | Should -Match $page
            Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.md' }) | Should -Match $page
            Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' }) | Should -Not -Match 'No Conditional Access snapshot in the evidence folder'
            $caResults = @($r.Report.results | Where-Object { $_.domain -eq 'ca' })
            $caResults.Count | Should -BeGreaterThan 0
            # Not one is judged on the incomplete snapshot. The sample's subscription list says which licences the
            # tenant holds, so a check whose licence it does not hold is not applicable for that, as in any run.
            $judged = @($caResults | Where-Object { $_.status -notin 'notEvaluated', 'notApplicable' })
            $judged.Count | Should -Be 0
            foreach ($na in @($caResults | Where-Object { $_.status -eq 'notApplicable' })) { $na.reason | Should -BeLike 'Requires *' -Because $na.id }
            @($caResults | Where-Object { $_.status -eq 'notEvaluated' }).Count | Should -BeGreaterThan 30
            $caResults[0].reason | Should -Match 'named-locations\.json missing'
        }

        It 'says how many a check lists when it counted more, and promises no more than the CSV holds' {
            # 620 members whose sign-in name is not their email: the check counts all and lists 500.
            $ev = Join-Path $script:Root 'capped'
            New-Item -ItemType Directory -Path $ev | Out-Null
            @(1..620 | ForEach-Object { @{ UserPrincipalName = "u$_@contoso.onmicrosoft.com"; Mail = "user.$_@contoso.example"; DisplayName = "Number$_ Person"; GivenName = "Number$_"; Surname = 'Person'; UserType = 'Member'; AccountEnabled = $true } }) | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ev '06-users.json')
            $out = Join-Path $script:Root 'capped-out'
            $r = New-PostureReport -Evidence $ev -OutputPath $out -PassThru
            $x = @($r.Report.results | Where-Object { $_.id -eq 'UX-009' })[0]
            $x.affectedCount | Should -Be 620
            $x.affectedListed | Should -Be 500
            @(Import-Csv -LiteralPath (Join-Path $out 'affected' 'UX-009.csv')).Count | Should -Be 500
            $html = Get-Content -Raw -LiteralPath (Join-Path $out 'report.html')
            $html | Should -Match 'Affected \(620\)'
            $html | Should -Match 'of 620\. The run lists 500 at most for this check; those are in affected/UX-009\.csv\.'
            $html | Should -Not -Match 'of 620\. All of them are in affected/UX-009\.csv'
            @($r.Report.findings.findings | Where-Object { $_.id -eq 'UX-009' })[0].affectedListed | Should -Be 500
        }

        It 'honours -WhatIf and rejects a missing folder' {
            New-PostureReport -Evidence $script:Ev -OutputPath (Join-Path $script:Root 'whatif') -WhatIf
            Join-Path $script:Root 'whatif' 'report.md' | Should -Not -Exist
            { New-PostureReport -Evidence (Join-Path $script:Root 'nope') } | Should -Throw '*Evidence folder not found*'
        }
    }
}

Describe 'Trend since a previous run' {
    It 'computes score deltas, new failures, resolved checks and moved affected counts from an earlier checks.json' {
        $prevPath = Join-Path $script:Root 'previous-checks.json'
        $current = Get-Content -Raw (Join-Path $script:Root 'out' 'checks.json') | ConvertFrom-Json -AsHashtable -Depth 20
        # Rewrite history: one failing check used to pass, one passing check used to fail, one failing check had fewer affected.
        $prev = $current
        $failing = @($prev.results | Where-Object { $_.status -eq 'fail' })
        $passing = @($prev.results | Where-Object { $_.status -eq 'pass' })
        $failing[0].status = 'pass'; $failing[0].affectedCount = 0
        $passing[0].status = 'fail'
        $failing[1].affectedCount = [int]$failing[1].affectedCount + 3
        $prev.checkedUtc = '2026-09-01T00:00:00Z'
        ConvertTo-Json -InputObject $prev -Depth 20 | Set-Content -LiteralPath $prevPath
        $r = New-PostureReport -Evidence $script:Ev -Previous $prevPath -Format Markdown, Html -OutputPath (Join-Path $script:Root 'trend') -PassThru
        $tr = $r.Report.trend
        $tr | Should -Not -BeNullOrEmpty
        @($tr.newFailures | ForEach-Object { $_.id }) | Should -Contain $failing[0].id
        @($tr.resolved | ForEach-Object { $_.id }) | Should -Contain $passing[0].id
        @($tr.affectedMoved | ForEach-Object { $_.id }) | Should -Contain $failing[1].id
        @($tr.domains).Count | Should -Be @($r.Report.domains).Count
        $tr.scoreBefore | Should -Not -BeNullOrEmpty
        $md = Get-Content -Raw (Join-Path $script:Root 'trend' 'report.md')
        $md | Should -Match '## Trend since 2026-09-01'
        # A real record carries no such stamp: it says when its evidence was collected, and that is the day the
        # trend is counted from, however much later the earlier report was built again.
        $record = Get-Content -Raw (Join-Path $script:Root 'out' 'checks.json') | ConvertFrom-Json -AsHashtable -Depth 20
        $record.Contains('collectedUtc') | Should -BeTrue -Because 'New-PostureReport writes the collection time into the run record'
        $record.collectedUtc = '2026-08-17T09:00:00Z'; $record.evaluatedUtc = '2026-11-20T10:00:00Z'
        $collectedPath = Join-Path $script:Root 'previous-collected.json'
        ConvertTo-Json -InputObject $record -Depth 20 | Set-Content -LiteralPath $collectedPath
        $again = New-PostureReport -Evidence $script:Ev -Previous $collectedPath -Format Markdown -OutputPath (Join-Path $script:Root 'trend-collected') -PassThru
        (Get-Content -Raw (Join-Path $script:Root 'trend-collected' 'report.md')) | Should -Match '## Trend since 2026-08-17' -Because 'the report was built again in November; the evidence is from August'
        $again.Report.trend | Should -Not -BeNullOrEmpty
        $md | Should -Match 'Started failing'
        $html = Get-Content -Raw (Join-Path $script:Root 'trend' 'report.html')
        $html | Should -Match '<section class="view" id="trend"><h2>Trend since'
        $html | Should -Not -Match 'na-panel">Trend'
    }

    It 'lists a result that moved with the catalog apart from failures and fixes, and does not call a lost answer a fix' {
        $prevPath = Join-Path $script:Root 'previous-catalog.json'
        $prev = Get-Content -Raw (Join-Path $script:Root 'out' 'checks.json') | ConvertFrom-Json -AsHashtable -Depth 20
        # Every catalog version since 2026.10.0 has an entry in changes, and each names the checks it moved.
        $entries = @((Get-Content -Raw (Join-Path $PSScriptRoot '..' 'checks' 'catalog.json') | ConvertFrom-Json -AsHashtable -Depth 10)['changes'])
        $changed = @($entries | ForEach-Object { $_['checks'].get_Keys() } | Sort-Object -Unique)
        # The earlier run was judged with the catalog before: a check that changed since had the opposite answer,
        # and two checks with no answer now had one then.
        $prev.catalogVersion = '2026.10.0'
        $candidates = @($prev.results | Where-Object { $_.id -in $changed -and $_.status -in 'pass', 'fail' })
        $candidates.Count | Should -BeGreaterThan 0 -Because 'the fixture evaluates at least one check a catalog change names'
        $moved = $candidates[0]
        $nowStatus = [string]$moved.status
        $moved.status = $(if ($nowStatus -eq 'fail') { 'pass' } else { 'fail' })
        $silent = @($prev.results | Where-Object { $_.status -eq 'notEvaluated' -and $_.id -notin $changed })
        $silent[0].status = 'fail'; $silent[1].status = 'pass'
        ConvertTo-Json -InputObject $prev -Depth 20 | Set-Content -LiteralPath $prevPath
        # The same client folder as the earlier run, so nothing moves but what this test rewrote.
        $r = New-PostureReport -Evidence $script:Ev -Client $script:Client -Previous $prevPath -Format Markdown, Html -OutputPath (Join-Path $script:Root 'trend-catalog') -PassThru
        $tr = $r.Report.trend
        $tr.catalogChanged | Should -BeTrue
        $tr.catalogBefore | Should -Be '2026.10.0'
        $tr.catalogAfter | Should -Be $r.Report.appendix.catalogVersion
        @($tr.catalogNotes).Count | Should -Be $entries.Count -Because 'one note for each catalog version between the two runs'
        @($tr.logicChanged | ForEach-Object { $_.id }) | Should -Be @($moved.id)
        $tr.logicChanged[0].detail | Should -Match '\.$'
        @($tr.newFailures | ForEach-Object { $_.id }) | Should -Not -Contain $moved.id -Because 'the check changed, the tenant did not'
        @($tr.resolved | ForEach-Object { $_.id }) | Should -Not -Contain $moved.id
        @($tr.lostAnswer | ForEach-Object { $_.id } | Sort-Object) | Should -Be @($silent[0].id, $silent[1].id | Sort-Object)
        @($tr.resolved | ForEach-Object { $_.id }) | Should -Not -Contain $silent[0].id -Because 'a check that could not be judged this time was not fixed'
        $html = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'trend-catalog' 'report.html')
        $html | Should -Match "The check catalog changed between these runs \(2026\.10\.0 to $([regex]::Escape($r.Report.appendix.catalogVersion))\)"
        $html | Should -Match 'Changed with the catalog'
        $html | Should -Match 'No answer in this run'
        $md = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'trend-catalog' 'report.md')
        $md | Should -Match 'Changed with the catalog, not in the tenant'
    }

    It 'says nothing about the catalog when both runs used the same one' {
        $prevPath = Join-Path $script:Root 'previous-same.json'
        Copy-Item -LiteralPath (Join-Path $script:Root 'out' 'checks.json') -Destination $prevPath
        $tr = (New-PostureReport -Evidence $script:Ev -Client $script:Client -Previous $prevPath -Format Markdown -OutputPath (Join-Path $script:Root 'trend-same') -PassThru).Report.trend
        $tr.catalogChanged | Should -BeFalse
        @($tr.logicChanged).Count | Should -Be 0
        @($tr.lostAnswer).Count | Should -Be 0
    }

    It 'refuses a missing previous run' {
        { New-PostureReport -Evidence $script:Ev -Previous (Join-Path $script:Root 'nope') -OutputPath (Join-Path $script:Root 'trend2') } | Should -Throw '*Previous checks.json not found*'
    }
}

Describe 'Framework baselines and the crosswalk' {
    It 'selects by framework reference and renders the crosswalk grouped by CSF function' {
        $r = New-PostureReport -Evidence $script:Ev -Baseline nist-csf-2 -Format Markdown, Html -OutputPath (Join-Path $script:Root 'csf') -PassThru
        $r.Report.crosswalk.framework | Should -Be 'nist-csf-2'
        @($r.Report.crosswalk.entries | ForEach-Object { $_.name }) | Should -Contain 'PR Protect'
        @($r.Report.crosswalk.entries | Where-Object { $_.name -eq 'PR Protect' })[0].checks.Count | Should -BeGreaterThan 5
        $md = Get-Content -Raw (Join-Path $script:Root 'csf' 'report.md')
        $md | Should -Match '## Framework crosswalk: nist-csf-2'
        $html = Get-Content -Raw (Join-Path $script:Root 'csf' 'report.html')
        $html | Should -Match '<section class="view" id="crosswalk">'
        # A crosswalk is not the framework's own assessment, and some checks hold a lighter bar than the control
        # (the second pre-release review, F2: at least fifteen SCuBA policies). Both formats say so.
        $md | Should -Match 'not the result of the framework.s own assessment, and some checks hold a lighter bar than the control'
        $html | Should -Match 'not the result of the framework.s own assessment, and some checks hold a lighter bar than the control'
    }

    It 'counts pass, covered, accepted and fail apart, and never counts a covered check as a pass' {
        # One exception for a failing check, so that each of the four has something to count.
        $run = { param([string] $Name, [hashtable] $ThirdParty)
            $dir = Join-Path $script:Root "cw-$Name"
            New-Item -ItemType Directory -Path $dir | Out-Null
            $null = New-PostureProfile -Path (Join-Path $dir 'profile.json') -NonInteractive -Licenses P1, P2, E5, Intune -Platforms windows, macOS -BreakGlass 'breakglass01@contoso.example' -ThirdParty $ThirdParty
            @(@{ check = 'ID-013'; justification = 'Open collaboration by policy'; owner = 'CISO'; approver = 'CISO'; expires = '2027-12-31' }) | ConvertTo-Json -AsArray | Set-Content (Join-Path $dir 'exceptions.json')
            New-PostureReport -Evidence $script:Ev -ProfilePath (Join-Path $dir 'profile.json') -Exceptions (Join-Path $dir 'exceptions.json') -Baseline nist-csf-2 -Format Markdown, Html -OutputPath (Join-Path $dir 'out') -PassThru
        }
        $without = & $run 'without' @{}
        $with = & $run 'with' @{ email = 'Mimecast'; edr = 'CrowdStrike'; mfa = 'Duo'; mdm = 'Workspace ONE'; siem = 'Splunk'; cspm = 'Wiz' }
        $share = { param($e) $n = $e.pass + $e.covered + $e.accepted + $e.fail; if ($n) { $e.pass / $n } else { 0 } }
        $covered = 0; $accepted = 0
        for ($i = 0; $i -lt @($with.Report.crosswalk.entries).Count; $i++) {
            $a = $without.Report.crosswalk.entries[$i]; $b = $with.Report.crosswalk.entries[$i]
            $b.name | Should -Be $a.name
            foreach ($e in $a, $b) {
                $by = { param([string] $s) @($e.checks | Where-Object { $_.status -eq $s }).Count }
                "$($e.pass) $($e.covered) $($e.accepted) $($e.fail)" | Should -Be "$(& $by 'pass') $(& $by 'coveredBy') $(& $by 'acceptedRisk') $(& $by 'fail')"
            }
            (& $share $b) | Should -BeLessOrEqual (& $share $a) -Because "in this run the vendors turn no check into a pass ($($b.name))"
            $covered += $b.covered; $accepted += $b.accepted
        }
        $covered | Should -BeGreaterThan 0
        $accepted | Should -BeGreaterThan 0
        $with.Report.crosswalk.entries | Where-Object { $_.covered } | ForEach-Object {
            $said = "$($_.pass) pass, $($_.covered) covered by another product, $($_.accepted) accepted, $($_.fail) fail"
            (Get-Content -Raw (Join-Path $script:Root 'cw-with' 'out' 'report.md')) | Should -Match ([regex]::Escape($said))
            (Get-Content -Raw (Join-Path $script:Root 'cw-with' 'out' 'report.html')) | Should -Match ([regex]::Escape($said))
        }
        $html = Get-Content -Raw (Join-Path $script:Root 'cw-with' 'out' 'report.html')
        $html | Should -Match '<h4>Answered Checks by Group</h4>'
        $html | Should -Not -Match 'Share of Answered Checks'
        $html | Should -Match 'Covered by another product and accepted count as answered, not as passing\.'
        $html | Should -Not -Match 'Share of mapped checks that pass'
        $e = @($with.Report.crosswalk.entries | Where-Object { $_.covered -and $_.pass })[0]
        $e | Should -Not -BeNullOrEmpty
        $bars = [regex]::Match($html, '(?s)<h4>Answered Checks by Group</h4>.*?</figure>').Value
        $bars | Should -Match ([regex]::Escape([System.Net.WebUtility]::HtmlEncode($e.name)) + '</span><span class="seat-frac">' + $e.pass + ' of ' + ($e.pass + $e.covered + $e.accepted + $e.fail) + ' pass')
    }

    It 'maps the HIPAA safeguards through the CSF references' {
        $r = New-PostureReport -Evidence $script:Ev -Baseline hipaa -Format Markdown -OutputPath (Join-Path $script:Root 'hipaa') -PassThru
        $entry = @($r.Report.crosswalk.entries | Where-Object { $_.name -like '164.312(a)*' })
        $entry.Count | Should -Be 1
        $entry[0].checks.Count | Should -BeGreaterThan 0
        @($entry[0].checks | ForEach-Object { $_.reference } | Sort-Object -Unique) | Should -BeIn @('PR.AA-01', 'PR.AA-03', 'PR.AA-05')
    }

    It 'narrows the catalog to the Copilot gates and their feeders' {
        $run = Invoke-PostureChecks -Evidence $script:Ev -Baseline copilot-readiness -PassThru
        @($run.results | ForEach-Object { $_.domain } | Sort-Object -Unique) | Should -Contain 'copilot'
        @($run.results | Where-Object { $_.id -eq 'EM-001' }).Count | Should -Be 0
        $run.results.Count | Should -BeLessThan 60
    }
}


Describe 'A threshold the organisation has not set, in the printed report' {
    It 'says "not set" in report.html and report.md, as the drawer does' {
        # No profile: CA-015 is judged with no naming pattern, and fails on the sample snapshot's free text names.
        $out = Join-Path $script:Root 'unset'
        $r = New-PostureReport -Evidence $script:Ev -OutputPath $out -PassThru
        $ca015 = @($r.Report.results | Where-Object id -eq 'CA-015')[0]
        $ca015.status | Should -Be 'fail' -Because ($ca015.reason)
        $ca015.thresholds.Contains('namePattern') | Should -BeTrue
        $ca015.thresholds['namePattern'] | Should -BeNullOrEmpty
        $html = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' })
        $md = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.md' })
        $html | Should -Match 'Policy name pattern: not set'
        $html | Should -Not -Match 'Policy name pattern: none'
        $md | Should -Match 'Policy name pattern: not set'
    }
}

Describe 'Which app registration the run signed in through, in the report' {
    BeforeAll {
        # A run folder laid out as Start-PostureRun makes it: evidence/ beside logs/, where run.json records the sign-ins.
        $script:SignInRun = Join-Path $script:Root 'signin-run'
        foreach ($part in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $script:SignInRun $part) -Force | Out-Null }
        Copy-Item -Path (Join-Path $script:Ev '*') -Destination (Join-Path $script:SignInRun 'evidence') -Recurse
        $script:WritePlan = {
            param($RunAs, $Resumes = @())
            @{ tenantId = 'tenant-guid'; client = $script:Client; planned = @('Entra'); skipped = @{}; runAs = $RunAs; resumes = @($Resumes) } | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $script:SignInRun 'logs' 'run.json')
        }
        $script:SignInHtml = { $r = New-PostureReport -Evidence (Join-Path $script:SignInRun 'evidence') -OutputPath (Join-Path $script:Root "signin-out-$([guid]::NewGuid().ToString('n'))") -PassThru; Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' }) }
    }

    It 'names the shipped app, the organisation''s own registration, and every permission named with -AllowPermission' {
        & $script:WritePlan @{ account = 'reader@contoso.example'; roles = @('Global Reader'); checkedUtc = '2026-12-04T09:00:00Z'; coverage = @(); signIn = @{ main = @{ clientId = 'e5b148e7-9689-40b2-9b09-9d0bef133049'; registration = 'shipped'; name = 'TenantKeep' }; services = @{ clientId = '11111111-aaaa-bbbb-cccc-000000000002'; registration = 'own' }; namedPermissions = @() } } @(
            @{ startedUtc = '2026-12-04T10:00:00Z'; collectors = @('Azure'); runAs = @{ account = 'reader@contoso.example'; signIn = @{ main = @{ clientId = 'e5b148e7-9689-40b2-9b09-9d0bef133049'; registration = 'shipped'; name = 'TenantKeep' }; services = $null; namedPermissions = @('Mail.Send') } } }
        )
        $html = & $script:SignInHtml
        $html | Should -Match '<tr><th>Signed in through</th><td>TenantKeep \(shipped\)</td></tr>'
        $html | Should -Match '<tr><th>Azure, Teams and Power Platform signed in through</th><td>your own registration 11111111-aaaa-bbbb-cccc-000000000002</td></tr>'
        $html | Should -Match '<tr><th>Permissions named with -AllowPermission</th><td>Mail\.Send</td></tr>' -Because 'a resume that named one is part of the same run'
        $html | Should -Not -Match 'allowed with -AllowPermission' -Because 'a name given is not a permission a token was found to carry'
    }

    It 'lists in Run Health each permission its own registration lacks, with what needs it and the fix' {
        $own = '11111111-aaaa-bbbb-cccc-000000000001'
        $missing = @(@{ app = 'main'; resource = 'graph'; label = 'Microsoft Graph'; scope = 'IdentityRiskyUser.Read.All'; neededBy = 'Entra: Risky users, Risk detections' })
        $signIn = @{ main = @{ clientId = $own; registration = 'own'; missing = $missing }; services = $null; namedPermissions = @() }
        & $script:WritePlan @{ account = 'reader@contoso.example'; roles = @('Global Reader'); checkedUtc = '2026-12-04T09:00:00Z'; coverage = @(); signIn = $signIn }
        $r = New-PostureReport -Evidence (Join-Path $script:SignInRun 'evidence') -OutputPath (Join-Path $script:Root "signin-out-$([guid]::NewGuid().ToString('n'))") -PassThru
        $html = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' })
        $md = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.md' })
        $html | Should -Match '<h3>Permissions Your Registration Lacks</h3>'
        $html | Should -Match "<tr><td>your own registration $own</td><td>Microsoft Graph</td><td><code>IdentityRiskyUser\.Read\.All</code></td><td>Entra: Risky users, Risk detections</td></tr>"
        $html | Should -Match 'grant admin consent, or run deploy/setup/New-PostureOwnApp\.ps1 again'
        $html | Should -Match 'Microsoft Entra admin center'
        $html | Should -Not -Match 'v2\.0/adminconsent'
        $md | Should -Match 'Microsoft Entra admin center'
        $md | Should -Match '### Permissions your registration lacks'
        $md | Should -Match 'IdentityRiskyUser\.Read\.All'
    }

    It 'shows no such list for the shipped app' {
        & $script:WritePlan @{ account = 'reader@contoso.example'; roles = @(); checkedUtc = '2026-12-04T09:00:00Z'; coverage = @(); signIn = @{ main = @{ clientId = 'e5b148e7-9689-40b2-9b09-9d0bef133049'; registration = 'shipped'; name = 'TenantKeep' }; services = $null; namedPermissions = @() } }
        $html = & $script:SignInHtml
        $html | Should -Not -Match 'Permissions Your Registration Lacks'
    }

    It 'gives a refused read the Entra admin center step for its own registration, and nothing in the report points at a TenantKeep website for consent' {
        $own = '11111111-aaaa-bbbb-cccc-000000000001'
        $missing = @(@{ app = 'main'; resource = 'graph'; label = 'Microsoft Graph'; scope = 'IdentityRiskyUser.Read.All'; neededBy = 'Entra: Risky users, Risk detections' })
        & $script:WritePlan @{ account = 'reader@contoso.example'; roles = @(); checkedUtc = '2026-12-04T09:00:00Z'; coverage = @(); signIn = @{ main = @{ clientId = $own; registration = 'own'; missing = $missing }; services = @{ clientId = '11111111-aaaa-bbbb-cccc-000000000002'; registration = 'own'; missing = @() }; namedPermissions = @() } }
        $errors = Join-Path $script:SignInRun 'errors' 'errors.jsonl'
        @(
            (@{ collector = 'Entra'; step = 'Risky users'; message = 'Forbidden'; roles = @('Security Reader'); scopes = @('IdentityRiskyUser.Read.All'); signIn = 'app'; scopesMissing = @('IdentityRiskyUser.Read.All') } | ConvertTo-Json -Compress)
            (@{ collector = 'Entra'; step = 'Users'; message = 'Forbidden'; roles = @('Global Reader'); scopes = @('User.Read.All'); signIn = 'app' } | ConvertTo-Json -Compress)
        ) | Set-Content -LiteralPath $errors
        try {
            $r = New-PostureReport -Evidence (Join-Path $script:SignInRun 'evidence') -OutputPath (Join-Path $script:Root "signin-out-$([guid]::NewGuid().ToString('n'))") -PassThru
            $html = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.html' })
            $md = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*report.md' })
            $html | Should -Match "Your own registration $own does not include the permission IdentityRiskyUser\.Read\.All"
            $html | Should -Match ([regex]::Escape("App registrations &gt; All applications &gt; $own &gt; API permissions &gt; Grant admin consent for"))
            $html | Should -Match 'New-PostureOwnApp\.ps1 -TenantId &lt;tenant id&gt;' -Because 'the fixture''s tenant is not an id, and the script takes nothing else'
            $html | Should -Not -Match 'v2\.0/adminconsent' -Because 'an organisation''s own registration is granted in its own admin center, never through a consent address'
            $html | Should -Not -Match 'Approve the (app|registration) again'
            $md | Should -Not -Match 'v2\.0/adminconsent'
            $md | Should -Not -Match 'approves (the TenantKeep app|your own registration) again here'
            # The whole report, both forms: the only TenantKeep addresses it may hold are the licence's (trial and
            # pricing), which have nothing to do with consent.
            ($html -replace 'https://tenantkeep\.app/(trial/\?tenant=[^"]*|#pricing)', '') | Should -Not -Match 'tenantkeep\.app'
            ($md -replace 'https://tenantkeep\.app/(trial/\?tenant=\S*|#pricing)', '') | Should -Not -Match 'tenantkeep\.app'
        }
        finally { Remove-Item -LiteralPath $errors -Force }
    }

    It 'keeps the shipped app''s link to approve it again' {
        & $script:WritePlan @{ account = 'reader@contoso.example'; roles = @(); checkedUtc = '2026-12-04T09:00:00Z'; coverage = @(); signIn = @{ main = @{ clientId = 'e5b148e7-9689-40b2-9b09-9d0bef133049'; registration = 'shipped'; name = 'TenantKeep' }; services = $null; namedPermissions = @() } }
        $errors = Join-Path $script:SignInRun 'errors' 'errors.jsonl'
        (@{ collector = 'Entra'; step = 'Risky users'; message = 'Forbidden'; roles = @('Security Reader'); scopes = @('IdentityRiskyUser.Read.All'); signIn = 'app'; scopesMissing = @('IdentityRiskyUser.Read.All') } | ConvertTo-Json -Compress) | Set-Content -LiteralPath $errors
        try {
            $html = & $script:SignInHtml
            $html | Should -Match 'adminconsent\?client_id=e5b148e7-9689-40b2-9b09-9d0bef133049&amp;'
            $html | Should -Match 'redirect_uri=https%3A%2F%2Ftenantkeep\.app%2Fconsent%2F&amp;state=posture" target="_blank" rel="noopener">Approve the app again</a>'
        }
        finally { Remove-Item -LiteralPath $errors -Force }
    }

    It 'says nothing of a sign-in a run from before this record did not write down' {
        & $script:WritePlan @{ account = 'reader@contoso.example'; roles = @(); checkedUtc = '2026-12-04T09:00:00Z'; coverage = @() }
        $html = & $script:SignInHtml
        $html | Should -Match '<h3>Who Ran It</h3>'
        $html | Should -Not -Match 'Signed in through' -Because 'a registration the run did not record is not guessed'
        $html | Should -Not -Match 'with -AllowPermission'
    }
}
