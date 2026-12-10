# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:Out = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-doc-$([guid]::NewGuid().ToString('n'))"
    $script:Pattern = '^CA-\d{3}-(Admins|Users|Guests|WorkloadIDs)-.+$'
}

AfterAll {
    if (Test-Path $script:Out) { Remove-Item -LiteralPath $script:Out -Recurse -Force }
}

Describe 'New-PostureCaDocument' {
    Context 'default Markdown run with a name pattern' {
        BeforeAll {
            $script:Result = New-PostureCaDocument -Snapshot $script:Sample -OutputPath $script:Out -NamePattern $script:Pattern -PassThru
            $script:Md = Get-Content -Raw -LiteralPath $script:Result.Files[0]
        }

        It 'writes ca-document.md and ca-document.html into OutputPath by default' {
            $script:Result.Files.Count | Should -Be 2
            $script:Result.Files[0] | Should -Be (Join-Path $script:Out 'ca-document.md')
            $script:Result.Files[1] | Should -Be (Join-Path $script:Out 'ca-document.html')
            $script:Result.Files | Should -Exist
        }

        It 'renders the Coverage findings page from the engine with statuses and remediation' {
            $cov = $script:Result.Document.coverage
            $cov.run.results.Count | Should -Be 40
            ($cov.run.results | Where-Object id -eq 'CA-007').status | Should -Be 'fail'
            $script:Md | Should -Match '\| CA-007 \| Exclusion groups under the size threshold \| Fail \| High \| CA-Exclude-MFA-Legacy \|'
            $script:Md | Should -Match '\| CA-001 \| Legacy authentication blocked \| Pass \| Critical \|'
            $script:Md | Should -Match '### What to fix'
            $script:Md | Should -Match '\*\*CA-002 MFA required for all users\*\* \(Critical\)'
            $script:Md | Should -Match 'Remediation: .*\[Learn\]\(https://learn\.microsoft\.com/'
            ($cov.run.results | Where-Object id -eq 'CA-015').status | Should -Be 'fail' -Because 'the document name pattern flows into the checks and two sample policies break it'
            ($cov.run.results | Where-Object id -eq 'CA-015').affectedCount | Should -Be 2
        }

        It 'draws a table with one row as one row' {
            # A tenant with exactly one named location, the common case: the row used to come apart into its cells.
            $one = Join-Path $script:Out 'one-location-snapshot'
            Copy-Item -Path $script:Sample -Destination $one -Recurse
            $file = Join-Path $one 'named-locations.json'
            $locations = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 20)
            ConvertTo-Json -InputObject @($locations[0]) -Depth 20 | Set-Content -LiteralPath $file
            $r = New-PostureCaDocument -Snapshot $one -OutputPath (Join-Path $script:Out 'one-location') -Format Markdown -SkipChecks -PassThru -WarningAction SilentlyContinue
            $md = Get-Content -Raw -LiteralPath ($r.Files | Where-Object { $_ -like '*.md' })
            $md | Should -Match '(?m)^\| HQ egress \| ipNamedLocation \| yes \| \d+\.\d+\.\d+\.\d+/\d+[^|]* \| [0-9a-f-]{36} \|\r?$' -Because 'one row, with the type of the location and its ranges'
        }

        It 'shows what kind of location each named location is, and its ranges or countries' {
            $script:Md | Should -Match '(?m)^\| HQ egress \| ipNamedLocation \| yes \| \d+\.\d+\.\d+\.\d+/\d+'
            $script:Md | Should -Match '(?m)^\| Allowed countries \| countryNamedLocation \| no \| [A-Z]{2}'
        }

        It 'leaves the page out with -SkipChecks' {
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'skip') -Format Markdown -SkipChecks -PassThru
            $r.Document.coverage | Should -BeNullOrEmpty
            Get-Content -Raw -LiteralPath $r.Files[0] | Should -Match 'Checks were skipped'
        }

        It 'passes exceptions through to the coverage page' {
            $ex = Join-Path $script:Out 'doc-exceptions.json'
            @(@{ check = 'CA-007'; object = 'CA-Exclude-MFA-Legacy'; justification = 'Legacy app'; owner = 'J. Smith'; approver = 'CISO'; expires = '2027-03-31' }) | ConvertTo-Json | Set-Content $ex
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'exc') -Format Markdown -Exceptions $ex -PassThru
            ($r.Document.coverage.run.results | Where-Object id -eq 'CA-007').status | Should -Be 'acceptedRisk'
            Get-Content -Raw -LiteralPath $r.Files[0] | Should -Match '\| CA-007 \| .* \| Accepted risk \| High \| Accepted risk for 1 object'
        }

        It 'has every tenant-level section and one section per policy' -ForEach @(
            '## Summary', '## Health flags', '## Policy matrix', '## Naming convention', '## Coverage findings', '## Policies',
            '## Named locations', '## Authentication strengths', '## Authentication context', '## Appendix: snapshot',
            '### CA-001-Admins-Require phishing-resistant MFA', '### Block legacy authentication', '### Sign-in risk: require MFA (report-only pilot)'
        ) {
            $script:Md | Should -Match ([regex]::Escape($_))
        }

        It 'puts the plain-English summary under each policy' {
            $script:Md | Should -Match ([regex]::Escape('**Require Phishing-resistant MFA for users in Global Administrator and 2 other roles, all cloud apps, any platform. Excludes BreakGlass-01, BreakGlass-02.**'))
        }

        It 'renders names, never raw ids, in assignments' {
            $script:Md | Should -Match 'Exclude groups: CA-Exclude-ServiceAccounts \(12 members\), CA-Exclude-MFA-Legacy \(341 members\)'
            $script:Md | Should -Match 'Include roles: Global Administrator, Security Administrator, Exchange Administrator'
            $script:Md | Should -Match 'Allowed methods: fido2; windowsHelloForBusiness; x509CertificateMultiFactor'
        }

        It 'fills the matrix with the control applied per column' {
            $m = $script:Result.Document.matrix
            $m.columns.Count | Should -Be 8
            $row = $m.rows | Where-Object id -eq 'p-001'
            $row.cells.adminRoles | Should -Be 'Phishing-resistant MFA'
            $row.cells.allUsers | Should -Be ''
            $row.cells.guests | Should -Be ''
            $row.cells.allApps | Should -Be 'Phishing-resistant MFA'
            $row.cells.office365 | Should -Be 'Phishing-resistant MFA'
            $legacy = $m.rows | Where-Object id -eq 'p-003'
            $legacy.cells.allUsers | Should -Be 'Block'
            $legacy.cells.guests | Should -Be 'Block'
            $guests = $m.rows | Where-Object id -eq 'p-004'
            $guests.cells.guests | Should -Be 'MFA (report-only)'
            $guests.cells.allUsers | Should -Be ''
            $guests.cells.allApps | Should -Be ''
            $guests.cells.office365 | Should -Be 'MFA (report-only)'
            $wl = $m.rows | Where-Object id -eq 'p-006'
            $wl.cells.workloadIdentities | Should -Be 'Block (disabled)'
            $reg = $m.rows | Where-Object id -eq 'p-007'
            $reg.cells.registerSecurityInfo | Should -Be 'Block'
            $reg.cells.allApps | Should -Be ''
            $script:Md | Should -Match '\| Policy \| All users \| Admin roles \| Guests \| Workload identities \| All apps \| Office 365 \| Admin portals \| Register security info \|'
        }

        It 'lists non-conforming names with a proposed name' {
            $n = $script:Result.Document.naming
            $n.conforming.Count | Should -Be 6
            $n.nonConforming.Count | Should -Be 2
            ($n.nonConforming | Where-Object id -eq 'p-003').proposedName | Should -Be 'CA-008-Users-Block'
            ($n.nonConforming | Where-Object id -eq 'p-008').proposedName | Should -Be 'CA-009-Users-MFA'
            ($n.nonConforming | Where-Object id -eq 'p-008').matchesAfterRename | Should -BeTrue
            $script:Md | Should -Match '\| Block legacy authentication \| CA-008-Users-Block \|'
        }

        It 'reports health flag counts in the summary and the flag table' {
            $s = $script:Result.Document.stats
            $s.total | Should -Be 8
            $s.enabled | Should -Be 5
            $s.reportOnly | Should -Be 2
            $s.disabled | Should -Be 1
            $s.flagsError | Should -Be 2
            $script:Md | Should -Match '\| CA-005-Users-Require compliant device for Windows and macOS \| deletedReference \| error \|'
        }

        It 'uses the free-tier branding by default' {
            $script:Md | Should -Match '^# Conditional Access documentation: 00000000-aaaa-bbbb-cccc-000000000000'
            $script:Md | Should -Match 'Prepared by TenantKeep Posture\.'
            $script:Md | Should -Match 'Prepared with TenantKeep Posture'
        }

        It 'renders the device filter rule' {
            $script:Md | Should -Match 'Device filter \(exclude\): `device\.deviceOwnership -eq "Company" -and device\.trustType -eq "AzureAD"`'
        }

        It 'escapes pipes inside table cells' {
            $copy = Join-Path $script:Out 'piped-snapshot'
            Copy-Item -Path $script:Sample -Destination $copy -Recurse
            $policiesPath = Join-Path $copy 'policies.json'
            (Get-Content -Raw -LiteralPath $policiesPath).Replace('Block legacy authentication', 'Block | legacy authentication') | Set-Content -LiteralPath $policiesPath
            $r = New-PostureCaDocument -Snapshot $copy -OutputPath (Join-Path $script:Out 'piped') -NamePattern $script:Pattern -PassThru
            $md = Get-Content -Raw -LiteralPath $r.Files[0]
            $md | Should -Match '\| Block \\\| legacy authentication \| CA-008-Users-Block \|'
            $md | Should -Match '### Block \\\| legacy authentication'
            $matrixSection = ($md -split '## Policy matrix')[1].Split('## Naming convention')[0]
            $matrixRow = ($matrixSection -split "`n") | Where-Object { $_ -like '| Block \| legacy*' } | Select-Object -First 1
            ($matrixRow -split '(?<!\\)\|').Count | Should -Be 11 -Because 'one policy column plus eight matrix columns, with leading and trailing separators'
        }
    }

    Context 'Markdown in the tenant''s names, and a snapshot under the home folder' {
        # A policy name is the tenant's text: anyone who can name a policy chooses it. Rendered through Markdig, the
        # renderer PowerShell carries (ConvertFrom-Markdown), which makes links, images, struck-through text and code
        # of it when it is not escaped. The snapshot sits under a made-up home folder, which the file names as ~.
        BeforeAll {
            $script:HostileName = 'Pwn [click](https://evil.example/a) ![t](https://tracker.example/p.png) <https://auto.example/b> https://bare.example/c www.wwwbare.example ~~struck~~ `tick` **loud** \[x]'
            $script:FakeHome = Join-Path $script:Out 'operator'
            $snap = Join-Path $script:FakeHome 'snapshots' 'hostile'
            New-Item -ItemType Directory -Path (Split-Path $snap) -Force | Out-Null
            Copy-Item -Path $script:Sample -Destination $snap -Recurse
            $policiesPath = Join-Path $snap 'policies.json'
            $policies = @(Get-Content -Raw -LiteralPath $policiesPath | ConvertFrom-Json -AsHashtable -Depth 30)
            @($policies | Where-Object { $_['displayName'] -eq 'Block legacy authentication' })[0]['displayName'] = $script:HostileName
            ConvertTo-Json -InputObject $policies -Depth 30 | Set-Content -LiteralPath $policiesPath
            Mock Get-PostureHomeRoot -ModuleName TenantKeep.Posture { $script:FakeHome }
            $r = New-PostureCaDocument -Snapshot $snap -OutputPath (Join-Path $script:Out 'hostile') -NamePattern $script:Pattern -Format Markdown -PassThru
            $script:HostileMd = Get-Content -Raw -LiteralPath $r.Files[0]
            $script:HostileHtml = (ConvertFrom-Markdown -InputObject $script:HostileMd).Html
            $script:SnapPath = $snap
        }

        It 'makes no link, image, struck-through text or code out of the policy name' {
            ([regex]::Matches($script:HostileHtml, '<img')).Count | Should -Be 0 -Because 'an image would be fetched when the file is opened'
            ([regex]::Matches($script:HostileHtml, '<del>')).Count | Should -Be 0
            ([regex]::Matches($script:HostileHtml, '<strong>loud')).Count | Should -Be 0
            ([regex]::Matches($script:HostileHtml, '<code>tick')).Count | Should -Be 0
            $hrefs = @([regex]::Matches($script:HostileHtml, '<a href="([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
            @($hrefs | Where-Object { $_ -match 'evil\.example|tracker\.example|auto\.example|bare\.example' }) | Should -BeNullOrEmpty
            @($hrefs | Where-Object { $_ -like 'https://learn.microsoft.com/*' }).Count | Should -BeGreaterThan 0 -Because 'the Learn links the module writes stay links'
        }

        It 'shows the name as the text it is in the heading, the tables and the naming report' {
            $shown = [regex]::Escape([System.Net.WebUtility]::HtmlEncode($script:HostileName))
            $script:HostileHtml | Should -Match "<h3[^>]*>$shown</h3>"
            $script:HostileHtml | Should -Match "<td>$shown</td>\s*<td>CA-008-Users-Block</td>" -Because 'the naming report proposes a name for it'
            ([regex]::Matches($script:HostileHtml, "<td>$shown</td>")).Count | Should -BeGreaterThan 2
        }

        It 'writes a reference to a deleted object as text, not as a tag' {
            $script:HostileMd | Should -Not -Match '<deleted'
            $script:HostileMd | Should -Match '&lt;deleted group [0-9a-f-]+&gt;'
        }

        It 'shows the snapshot folder as ~, not the home folder' {
            $sep = [System.IO.Path]::DirectorySeparatorChar
            $script:HostileMd | Should -Not -Match ([regex]::Escape($script:FakeHome))
            $script:HostileHtml | Should -Match ('<td>Snapshot folder</td>\s*<td>' + [regex]::Escape("~$($sep)snapshots$($sep)hostile") + '</td>')
        }

        It 'shows the snapshot folder as ~ in the HTML file too' {
            $sep = [System.IO.Path]::DirectorySeparatorChar
            $r = New-PostureCaDocument -Snapshot $script:SnapPath -OutputPath (Join-Path $script:Out 'hostile-html') -NamePattern $script:Pattern -Format Html -PassThru
            $page = Get-Content -Raw -LiteralPath $r.Files[0]
            $page | Should -Not -Match ([regex]::Escape($script:FakeHome))
            $page | Should -Match ('<th>Snapshot folder</th><td>' + [regex]::Escape([System.Net.WebUtility]::HtmlEncode("~$($sep)snapshots$($sep)hostile")) + '</td>')
        }
    }

    Context 'a check''s reason that gives a command with the snapshot''s folder' {
        # CA-036 and others say how to collect again what is missing, with the folder in the command: in a
        # document that is handed on the home folder is ~, also with a quote in it, which the command doubles.
        It 'shows the home folder as ~ in the HTML and the Markdown when it is called <Name>' -ForEach @(
            @{ Name = 'operator' }, @{ Name = "o'operator" }, @{ Name = "o$([char]0x2019)operator" }
        ) {
            $homeFolder = Join-Path $script:Out "home-$([guid]::NewGuid().ToString('n'))" $Name
            $snap = Join-Path $homeFolder 'snapshots' 'plain'
            New-Item -ItemType Directory -Path $snap -Force | Out-Null
            Copy-Item -Path (Join-Path $script:Sample '*') -Destination $snap -Recurse
            # A run's folder: a snapshot alone has no command to collect again (the context below).
            '{ "tenantId": "00000000-0000-0000-0000-000000000000" }' | Set-Content -LiteralPath (Join-Path $snap 'collection.json')
            Mock Get-PostureHomeRoot -ModuleName TenantKeep.Posture { $homeFolder }
            $r = New-PostureCaDocument -Snapshot $snap -OutputPath (Join-Path $script:Out "home-out-$([guid]::NewGuid().ToString('n'))") -Format Markdown, Html -PassThru
            @($r.Document.coverage.run.results | Where-Object { [string]$_.reason -match 'Resume-PostureRun -Path ' -and $_.affectedCount -eq 0 }).Count | Should -BeGreaterThan 0 -Because 'the sample lacks files the command collects'
            foreach ($f in $r.Files) {
                # As it is, as the command doubles it, and both as the page writes a quote.
                $text = Get-Content -Raw -LiteralPath $f
                foreach ($page in $text, [System.Net.WebUtility]::HtmlDecode($text)) {
                    $page.Contains($homeFolder) | Should -BeFalse -Because $f
                    $page.Contains($homeFolder.Replace("'", "''").Replace([string][char]0x2019, "$([char]0x2019)$([char]0x2019)")) | Should -BeFalse -Because $f
                }
                # Some command is there, with ~ in it (the Markdown writes it \~).
                [System.Net.WebUtility]::HtmlDecode($text) | Should -Match ("Resume-PostureRun -Path '\\?~" + [regex]::Escape([System.IO.Path]::DirectorySeparatorChar) + 'snapshots') -Because $f
            }
        }
    }

    Context 'the licences, read from the snapshot' {
        # Export-PostureCaSnapshot writes the subscription list beside the policies (since 2026-12-05). With no
        # profile, the licences come from it; a snapshot taken before has none, so a check that needs a licence has
        # no answer, and the reason says how to get one.
        It 'judges the checks on a snapshot with its subscription list, and has no answer on one taken before it was added' {
            $with = @((New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'licences-with') -Format Markdown -PassThru).Document.coverage.run.results)
            @($with | Where-Object { [string]$_.reason -like 'Licences not known: *' }).Count | Should -Be 0
            @($with | Where-Object { $_.id -eq 'CA-002' })[0].status | Should -Be 'fail'
            @($with | Where-Object { $_.id -eq 'CA-004' })[0].status | Should -Be 'fail' -Because 'the subscriptions carry Entra ID P2'

            $old = Join-Path $script:Out "before-skus-$([guid]::NewGuid().ToString('n'))"
            Copy-Item -LiteralPath $script:Sample -Destination $old -Recurse
            Remove-Item -LiteralPath (Join-Path $old '01-subscribed-skus.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $without = @((New-PostureCaDocument -Snapshot $old -OutputPath (Join-Path $old 'out') -Format Markdown -PassThru).Document.coverage.run.results)
            $without.Count | Should -Be $with.Count
            foreach ($r in $without) {
                $r.status | Should -Be 'notEvaluated' -Because "$($r.id) needs a licence, and the licences are not known"
                $r.reason | Should -BeLike "Licences not known: this check needs *, and 01-subscribed-skus.json was not collected, and there is no profile to name them. Name the tenant's licences in the profile (New-PostureProfile -Licenses), or take the snapshot again (Export-PostureCaSnapshot), which reads the subscription list too." -Because $r.id
            }
        }
    }

    Context 'a check whose file a collection writes' {
        # A snapshot alone is not a run: Resume-PostureRun refuses its folder, so it is not what the document advises.
        It 'says that <_> needs a collection run when the folder is a snapshot alone, and how to collect again in a run' -ForEach 'CA-036', 'CA-039' {
            $id = $_
            $snap = Join-Path $script:Out "alone-$([guid]::NewGuid().ToString('n'))"
            New-Item -ItemType Directory -Path $snap -Force | Out-Null
            Copy-Item -Path (Join-Path $script:Sample '*') -Destination $snap -Recurse
            $judge = { @((New-PostureCaDocument -Snapshot $snap -OutputPath (Join-Path $snap 'out') -PassThru).Document.coverage.run.results | Where-Object { $_.id -eq $id })[0] }
            $r = & $judge
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match '\.json was not collected'
            $r.reason | Should -Match 'snapshot alone.*Start-PostureRun'
            $r.reason | Should -Not -Match 'Resume-PostureRun|Run Health'
            '{ "tenantId": "00000000-0000-0000-0000-000000000000" }' | Set-Content -LiteralPath (Join-Path $snap 'collection.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            (& $judge).reason | Should -Match 'Resume-PostureRun -Path '
        }
    }

    Context 'brand.json' {
        It 'takes client name, confidentiality, footer and the name pattern from brand.json' {
            $brandPath = Join-Path $script:Out 'brand.json'
            New-Item -ItemType Directory -Path $script:Out -Force | Out-Null
            @{
                preparedBy = @{ name = 'Example MSP'; contact = 'security@msp.example' }
                client = @{ name = 'Contoso Ltd' }
                confidentiality = 'Confidential. Prepared for Contoso Ltd.'
                footer = 'Prepared by Example MSP'
                caNamePattern = $script:Pattern
            } | ConvertTo-Json | Set-Content -LiteralPath $brandPath
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'branded') -Brand $brandPath -PassThru
            $md = Get-Content -Raw -LiteralPath $r.Files[0]
            $md | Should -Match '^# Conditional Access documentation: Contoso Ltd'
            $md | Should -Match 'Prepared by Example MSP for Contoso Ltd\.'
            $md | Should -Match '\*Confidential\. Prepared for Contoso Ltd\.\*'
            $md | Should -Match 'Prepared by Example MSP\s*$'
            $r.Document.naming.pattern | Should -Be $script:Pattern
            $md | Should -Not -Match 'Prepared with TenantKeep Posture'
        }
    }

    Context 'options' {
        It 'skips the naming report without a pattern' {
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'nopattern') -PassThru
            $r.Document.naming | Should -BeNullOrEmpty
            Get-Content -Raw -LiteralPath $r.Files[0] | Should -Match 'No naming pattern configured'
        }

        It 'limits the matrix to the requested columns' {
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'cols') -MatrixColumn allUsers, adminRoles -PassThru
            @($r.Document.matrix.columns | ForEach-Object { $_.key }) | Should -Be @('allUsers', 'adminRoles')
        }

        It 'rejects an unknown matrix column' {
            { New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'bad') -MatrixColumn nope } | Should -Throw '*Unknown matrix column*'
        }

        It 'passes thresholds through to the health flags' {
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'thr') -ExclusionGroupThreshold 1000 -ReportOnlyDays 3650 -DisabledDays 3650 -PassThru
            $r.Document.stats.flagsWarning | Should -Be 0
        }

        It 'defaults OutputPath to the snapshot folder and honours -WhatIf' {
            New-PostureCaDocument -Snapshot $script:Sample -Format Markdown, Html, Pdf -WhatIf
            Join-Path $script:Sample 'ca-document.md' | Should -Not -Exist
            Join-Path $script:Sample 'ca-document.html' | Should -Not -Exist
            Join-Path $script:Sample 'ca-document.pdf' | Should -Not -Exist
        }

        It 'rejects a folder that is not a snapshot' {
            { New-PostureCaDocument -Snapshot $script:Out } | Should -Throw '*Not a CA snapshot folder*'
        }
    }
}

Describe 'New-PostureCaDocument HTML and PDF' {
    Context 'Html' {
        BeforeAll {
            $script:HtmlResult = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'html') -Format Markdown, Html -NamePattern $script:Pattern -PassThru
            $script:Html = Get-Content -Raw -LiteralPath ($script:HtmlResult.Files | Where-Object { $_ -like '*.html' })
        }

        It 'writes both files' {
            $script:HtmlResult.Files.Count | Should -Be 2
            @($script:HtmlResult.Files | ForEach-Object { [System.IO.Path]::GetExtension($_) } | Sort-Object) | Should -Be @('.html', '.md')
        }

        It 'is self-contained: inline CSS, no scripts, no remote resources' {
            $script:Html | Should -Match '^<!DOCTYPE html>'
            $script:Html | Should -Match '<style>'
            $script:Html | Should -Not -Match '<script'
            $script:Html | Should -Not -Match '(src|<link[^>]*href)="https?://'
            $script:Html | Should -Not -Match '@import'
            $script:Html | Should -Match "default-src 'none'"
        }

        It 'carries light and dark themes and a print stylesheet' {
            $script:Html | Should -Match 'prefers-color-scheme: dark'
            $script:Html | Should -Match '@media print'
        }

        It 'has every section, one article per policy, and the coverage table' {
            foreach ($id in 'summary', 'health', 'matrix', 'naming', 'coverage', 'policies', 'locations', 'strengths', 'contexts', 'appendix') {
                $script:Html | Should -Match "<section id=`"$id`""
            }
            ([regex]::Matches($script:Html, '<article class="policy" id=')).Count | Should -Be 8
            $script:Html | Should -Match '<td><code>CA-007</code></td><td>Exclusion groups under the size threshold</td><td><span class="status fail">Fail</span></td>'
            $script:Html | Should -Match '<h3>What to fix</h3>'
        }

        It 'encodes names and marks deleted references' {
            $script:Html | Should -Match '<span class="deleted">&lt;deleted group 22222222-2222-2222-2222-222222222299&gt;</span>'
            $script:Html | Should -Match 'device\.deviceOwnership -eq &quot;Company&quot;'
            $script:Html | Should -Not -Match '<deleted group'
        }

        It 'fills matrix cells and links them to the policy' {
            $script:Html | Should -Match '<td class="on">Phishing-resistant MFA</td>'
            $script:Html | Should -Match '<a href="#p-ca-001-admins-require-phishing-resistant-mfa">'
            $script:Html | Should -Match '<article class="policy" id="p-ca-001-admins-require-phishing-resistant-mfa">'
        }

        It 'applies brand colors, font and an inlined logo' {
            $dir = Join-Path $script:Out 'html-brand'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $logo = Join-Path $dir 'logo.svg'
            Set-Content -LiteralPath $logo -Value '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>'
            $brand = Join-Path $dir 'brand.json'
            @{ preparedBy = @{ name = 'Example MSP'; logo = $logo }; client = @{ name = 'Contoso Ltd' }; colors = @{ primary = '#123456'; accent = '#abcdef' }; font = 'Georgia, serif' } | ConvertTo-Json | Set-Content -LiteralPath $brand
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath $dir -Format Html -Brand $brand -PassThru
            $html = Get-Content -Raw -LiteralPath $r.Files[0]
            $html | Should -Match '--primary: #123456; --accent: #abcdef; --font: Georgia, serif;'
            $html | Should -Match '<img class="logo" alt="logo" src="data:image/svg\+xml;base64,'
            $html | Should -Match '<title>Conditional Access documentation: Contoso Ltd</title>'
            $html | Should -Not -Match '(src|<link[^>]*href)="https?://'
        }

        It 'rejects an unsafe brand color instead of injecting it' {
            $dir = Join-Path $script:Out 'html-badcolor'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $brand = Join-Path $dir 'brand.json'
            @{ colors = @{ primary = 'red; } </style><script>alert(1)</script>' } } | ConvertTo-Json | Set-Content -LiteralPath $brand
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath $dir -Format Html -Brand $brand -PassThru
            $html = Get-Content -Raw -LiteralPath $r.Files[0]
            $html | Should -Not -Match '<script'
            $html | Should -Match '--primary: #1F3A5F;'
        }
    }

    Context 'Pdf' {
        It 'prints the HTML through a headless browser and returns all three files' {
            Mock -ModuleName TenantKeep.Posture Find-PostureHeadlessBrowser { '/fake/msedge' }
            Mock -ModuleName TenantKeep.Posture Start-Process {
                $pdf = ($ArgumentList | Where-Object { $_ -like '--print-to-pdf=*' }) -replace '^--print-to-pdf=', ''
                Set-Content -LiteralPath $pdf -Value '%PDF-1.7 fake'
                [pscustomobject]@{ ExitCode = 0 }
            }
            $r = New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'pdf') -Format Markdown, Pdf -PassThru
            @($r.Files | ForEach-Object { [System.IO.Path]::GetExtension($_) } | Sort-Object) | Should -Be @('.html', '.md', '.pdf')
            Should -Invoke -ModuleName TenantKeep.Posture Start-Process -Times 1 -Exactly -ParameterFilter {
                $FilePath -eq '/fake/msedge' -and $ArgumentList -contains '--headless=new' -and $ArgumentList -contains '--no-pdf-header-footer' -and ($ArgumentList -join ' ') -match 'file:///.*ca-document\.html'
            }
        }

        It 'fails plainly when no browser is installed, after writing the HTML' {
            Mock -ModuleName TenantKeep.Posture Find-PostureHeadlessBrowser { $null }
            $dir = Join-Path $script:Out 'pdf-nobrowser'
            { New-PostureCaDocument -Snapshot $script:Sample -OutputPath $dir -Format Pdf } | Should -Throw '*No headless browser found*'
            Join-Path $dir 'ca-document.html' | Should -Exist
        }

        It 'surfaces a non-zero browser exit code' {
            Mock -ModuleName TenantKeep.Posture Find-PostureHeadlessBrowser { '/fake/chrome' }
            Mock -ModuleName TenantKeep.Posture Start-Process { [pscustomobject]@{ ExitCode = 21 } }
            { New-PostureCaDocument -Snapshot $script:Sample -OutputPath (Join-Path $script:Out 'pdf-fail') -Format Pdf } | Should -Throw '*exited with code 21*'
        }
    }
}

Describe 'New-PostureCaDocument on a snapshot with errors' {
    It 'says the sections that depend on one failed step depend on it, and on two on them' {
        # Before 2026-12-09 one failed step read "Sections that depend on them may be incomplete."
        foreach ($case in @(@{ Lines = @('Named locations :: Forbidden'); Says = '1 collection step failed; see errors\.txt in the snapshot folder\. Sections that depend on it may be incomplete\.' }, @{ Lines = @('Named locations :: Forbidden', 'Authentication strengths :: Forbidden'); Says = '2 collection steps failed; see errors\.txt in the snapshot folder\. Sections that depend on them may be incomplete\.' })) {
            $snap = Join-Path $script:Out "errors-$($case.Lines.Count)"
            Copy-Item -LiteralPath $script:Sample -Destination $snap -Recurse
            Set-Content -LiteralPath (Join-Path $snap 'errors.txt') -Value $case.Lines
            $r = New-PostureCaDocument -Snapshot $snap -OutputPath (Join-Path $snap 'doc') -PassThru
            Get-Content -Raw -LiteralPath $r.Files[0] | Should -Match $case.Says
            Get-Content -Raw -LiteralPath $r.Files[1] | Should -Match $case.Says
        }
    }
}
