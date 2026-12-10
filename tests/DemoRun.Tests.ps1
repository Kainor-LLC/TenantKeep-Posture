# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The made-up tenant behind the sample report and the website's screenshots. It doubles as an end-to-end test: every
# fact provider reads it, so a provider that stops on a missing field, or a check the demo no longer reaches, shows here.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:Checks = Invoke-PostureChecks -Evidence $script:Made.Evidence -ProfilePath (Join-Path $script:Made.Client 'profile.json') -Exceptions (Join-Path $script:Made.Client 'exceptions.json') -OutputPath (Join-Path $script:Made.Path 'logs') -PassThru
    $script:Results = @($script:Checks.results)
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Demo tenant' {
    It 'writes a run folder with a client folder beside it' {
        $script:Made.Files | Should -BeGreaterThan 140
        Test-Path (Join-Path $script:Made.Path 'logs' 'run.json') | Should -BeTrue
        Test-Path (Join-Path $script:Made.Client 'profile.json') | Should -BeTrue
    }

    It 'says of every settings catalog row whether it is a secret, as the collector does' {
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Made.Evidence '09-intune-policy-settings.json') | ConvertFrom-Json -AsHashtable)
        $rows.Count | Should -BeGreaterThan 0
        @($rows | Where-Object { -not $_.Contains('Secret') }).Count | Should -Be 0 -Because 'the collector writes Secret on every row of 09-intune-policy-settings'
    }

    It "writes only risky users the collector's filter lets through" {
        # The collector asks Graph for the open cases only, so a row in any other state cannot come from a live run.
        $collector = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'Invoke-PostureEntraCollection.ps1')
        $request = [regex]::Match($collector, 'identityProtection/riskyUsers\?[^"]*')
        $request.Success | Should -BeTrue -Because 'the collector reads the risky users through one request'
        $admitted = @([regex]::Matches($request.Value, "riskState eq '(\w+)'") | ForEach-Object { $_.Groups[1].Value })
        $admitted.Count | Should -BeGreaterThan 0 -Because 'the request filters on riskState'
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Made.Evidence '11-risky-users.json') | ConvertFrom-Json -AsHashtable)
        $rows.Count | Should -BeGreaterThan 0
        @($rows | Where-Object { [string]$_['RiskState'] -cnotin $admitted } | ForEach-Object { "$($_['UserPrincipalName']): $($_['RiskState'])" }) | Should -BeNullOrEmpty -Because "the collector admits only $($admitted -join ' and ')"
    }

    It 'runs every fact provider without stopping' {
        $crashed = @($script:Results | Where-Object { [string]$_['reason'] -match 'Fact provider for' })
        $crashed | ForEach-Object { "$($_['id']): $($_['reason'])" } | Should -BeNullOrEmpty
    }

    It 'leaves unevaluated only what the demo leaves out on purpose' {
        # Azure and Active Directory are not part of it, Global Secure Access is unlicensed, the organisation holds no
        # Workload Identities licence (CA-026, CA-027, ID-087), a few Copilot gates wait on an attestation or a report
        # nobody can collect, and a settings catalog policy whose reach is not known leaves EP-009 with no answer (so the
        # AI brief shows a cause, since 2026-12-09).
        $expected = 'AZ-*', 'HY-*', 'NET-*', 'CP-*', 'GV-005', 'ID-014', 'ID-073', 'OP-007', 'CA-026', 'CA-027', 'ID-087', 'DEV-048', 'EP-009'
        $left = @($script:Results | Where-Object { $r = $_; $r['status'] -eq 'notEvaluated' -and -not @($expected | Where-Object { $r['id'] -like $_ }).Count })
        $left | ForEach-Object { "$($_['id']): $($_['reason'])" } | Should -BeNullOrEmpty
        @($script:Results | Where-Object { [string]$_['reason'] -match '^No target set' }) | Should -BeNullOrEmpty -Because 'the profile sets the targets the organisation chooses'
    }

    It 'answers the email checks as the demo sets them up' {
        $em043 = @($script:Results | Where-Object { $_['id'] -eq 'EM-043' })[0]
        $em043['status'] | Should -Be 'notApplicable' -Because 'delicensing resiliency applies above 5,000 Exchange licences and the demo holds 400'
        [string]$em043['reason'] | Should -Match '\b400\b'
        $em044 = @($script:Results | Where-Object { $_['id'] -eq 'EM-044' })[0]
        $em044['status'] | Should -Be 'pass' -Because 'the E5 subscription holds Defender for Office 365 Plan 2 and no onmicrosoft.com domain had a heavy day'
        [string]$em044['reason'] | Should -Match 'advanced hunting' -Because 'with Plan 2 held, EM-044 reads the outbound mail, not the mailboxes'
        # The demo's anti-malware policy is shaped as Exchange Online returns it, with no EnableInternalSenderNotifications.
        $em041 = @($script:Results | Where-Object { $_['id'] -eq 'EM-041' })[0]
        $em041['status'] | Should -Be 'notApplicable' -Because "Exchange Online does not return the notice to internal senders ($($em041['reason']))"
        @((Get-Content -Raw -LiteralPath (Join-Path $script:Made.Evidence 'exo-04-eop-malware.json') | ConvertFrom-Json -AsHashtable) | Where-Object { $_.Contains('EnableInternalSenderNotifications') }) | Should -BeNullOrEmpty
    }

    It 'dates the run from the day it is built, so the findings it shows do not age' {
        # The checks count days from the clock. A demo dated from a fixed day lost OP-011's finding three weeks later, and
        # would lose more as sign-ins, test dates and the accepted risk's expiry drifted out of their windows.
        $run = Get-Content -Raw -LiteralPath (Join-Path $script:Made.Path 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
        $started = [datetime]::Parse([string]$run['startedUtc'], [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
        ([datetime]::UtcNow - $started).TotalHours | Should -BeLessThan 2 -Because 'the demo is dated from the moment it is built'
        $op011 = @($script:Results | Where-Object { $_['id'] -eq 'OP-011' })[0]
        $op011['status'] | Should -Be 'fail' -Because 'the demo has a Message Center post due twenty days after it is built, inside the warning window'
        @($op011['affected']).Count | Should -Be 1
    }

    It 'starts every incident week on a Monday no later than the day the demo is dated, a Sunday included' {
        # The newest week was dated the Monday after a Sunday, a day in the future, as the Defender collector never writes.
        $sunday = [datetime]::new(2026, 12, 6, 15, 30, 0, [System.DateTimeKind]::Utc)
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill-sunday') -AsOf $sunday
        $weeks = @((Get-Content -Raw -LiteralPath (Join-Path $made.Evidence 'def-05-incidents-weekly.json') | ConvertFrom-Json -AsHashtable)['Weeks'])
        $weeks.Count | Should -Be 12
        $starts = @($weeks | ForEach-Object { [datetime]::ParseExact([string]$_['WeekStart'], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture) })
        @($starts | Where-Object { $_ -gt $sunday.Date }) | Should -BeNullOrEmpty -Because 'no week starts after the day the demo is dated'
        @($starts | Where-Object { $_.DayOfWeek -ne 'Monday' }) | Should -BeNullOrEmpty -Because 'the Defender collector starts a week on Monday'
        $starts[-1] | Should -Be ([datetime]::new(2026, 11, 30)) -Because 'the newest week is the one holding that Sunday'
    }

    It 'shows a believable mix: mostly passing, real gaps, an accepted risk' {
        @($script:Results | Where-Object { $_['status'] -eq 'pass' }).Count | Should -BeGreaterThan 100
        @($script:Results | Where-Object { $_['status'] -eq 'fail' }).Count | Should -BeGreaterThan 20
        @($script:Results | Where-Object { $_['status'] -eq 'acceptedRisk' }).Count | Should -Be 1
    }

    It 'names only the made-up organisation' {
        $text = (Get-ChildItem -LiteralPath $script:Made.Evidence -Filter '*.json' | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $domains = @([regex]::Matches($text, '[A-Za-z0-9._%+#-]+@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
        $domains | Should -Not -BeNullOrEmpty
        foreach ($d in $domains) { $d | Should -Match '(\.example|^fernquilldemo\.onmicrosoft\.com)$' -Because 'the demo tenant uses reserved example domains only' }
    }
}

Describe 'Demo tenant, hybrid half' {
    # -Hybrid writes the same tenant synced from an Active Directory domain: the files the Windows AD collector writes,
    # brought in as Import-PostureEvidence brings them, and a profile that says the tenant syncs. The reference
    # violation fixtures start from it for the items that read Active Directory, so it is the cloud demo with a domain
    # beside it and nothing else changed.
    BeforeAll {
        $script:Hy = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill-hybrid') -Hybrid
        $script:HyChecks = Invoke-PostureChecks -Evidence $script:Hy.Evidence -ProfilePath (Join-Path $script:Hy.Client 'profile.json') -Exceptions (Join-Path $script:Hy.Client 'exceptions.json') -OutputPath (Join-Path $script:Hy.Path 'logs') -PassThru
        $script:HyResults = @($script:HyChecks.results)
        $script:HyBy = @{}; foreach ($r in $script:HyResults) { $script:HyBy[[string]$r['id']] = $r }
        $script:Read = { param([string] $Name) Get-Content -Raw -LiteralPath (Join-Path $script:Hy.Evidence "$Name.json") | ConvertFrom-Json -AsHashtable -Depth 20 }
    }

    It 'writes every file the Windows AD collector writes, a profile that syncs, and the import record' {
        foreach ($name in 'ad-01-forest-domain', 'ad-01-trusts', 'ad-02-domain-controllers', 'ad-03-privileged-groups', 'ad-03-nested-privileged-groups', 'ad-03-admin-accounts', 'ad-04-builtin-accounts', 'ad-05-delegation', 'ad-05-kerberoastable', 'ad-05-asrep-roastable', 'ad-05-service-accounts-summary', 'ad-06-computers', 'ad-06-computers-summary', 'ad-07-users-summary', 'ad-07-password-never-expires', 'ad-07-stale-users', 'ad-08-gpos', 'ad-08-gpos-summary', 'ad-09-adcs', 'ad-09-adcs-templates', 'ad-10-entra-accounts') {
            Test-Path -LiteralPath (Join-Path $script:Hy.Evidence "$name.json") | Should -BeTrue -Because "Get-ADBaseline.ps1 writes $name.json"
        }
        (Get-Content -Raw (Join-Path $script:Hy.Client 'profile.json') | ConvertFrom-Json).identityModel | Should -Be 'hybrid-connect'
        $run = Get-Content -Raw (Join-Path $script:Hy.Path 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
        $run['skipped'].Contains('ActiveDirectory') | Should -BeFalse
        $imports = @(Get-Content -Raw (Join-Path $script:Hy.Path 'logs' 'imports.json') | ConvertFrom-Json -AsHashtable)
        $imports.Count | Should -Be 1
        $imports[0]['kind'] | Should -Be 'ad'
        @($imports[0]['files']) | Should -Contain 'ad-01-forest-domain.json'
        (& $script:Read '01-organization')['onPremisesSyncEnabled'] | Should -BeTrue
        @(& $script:Read '06-users' | Where-Object { $_['OnPremisesSyncEnabled'] }).Count | Should -Be (& $script:Read '06-users-summary')['Synced']
    }

    It 'reads onPremisesObjectIdentifier updates as blocked, in both halves' {
        foreach ($folder in $script:Hy.Evidence, $script:Made.Evidence) {
            $features = (Get-Content -Raw (Join-Path $folder '01-onprem-sync-features.json') | ConvertFrom-Json -AsHashtable)['features']
            $features.Contains('allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled') | Should -BeTrue -Because 'Microsoft''s v1.0 onPremisesDirectorySynchronizationFeature lists it, and the Entra collector saves the object whole'
            $features['allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled'] | Should -BeFalse
        }
    }

    It 'judges every hybrid check but the two it leaves out on purpose, with no provider stopping' {
        # HY-004 reads Entra Connect Health through the Azure collector, which the demo does not run; HY-028 rotates
        # the Seamless SSO key, and the demo domain has no Seamless SSO.
        @($script:HyResults | Where-Object { [string]$_['reason'] -match 'Fact provider for' } | ForEach-Object { "$($_['id']): $($_['reason'])" }) | Should -BeNullOrEmpty
        $hy = @($script:HyResults | Where-Object { $_['id'] -like 'HY-*' })
        $hy.Count | Should -Be @($script:Results | Where-Object { $_['id'] -like 'HY-*' }).Count
        @($hy | Where-Object { $_['status'] -notin 'pass', 'fail' -and $_['id'] -notin 'HY-004', 'HY-028' } | ForEach-Object { "$($_['id']) $($_['status']): $($_['reason'])" }) | Should -BeNullOrEmpty
        $script:HyBy['HY-028']['reason'] | Should -Match 'Seamless SSO is not deployed'
        @($hy | Where-Object { $_['status'] -eq 'pass' }).Count | Should -BeGreaterThan 15 -Because 'a domain looked after, mostly'
        @($hy | Where-Object { $_['status'] -eq 'fail' }).Count | Should -BeGreaterThan 2 -Because 'with a few real gaps, as the cloud half has'
        $script:HyBy['HY-002']['status'] | Should -Be 'pass' -Because 'the fixtures for the sync takeover items start from it'
    }

    It 'leaves every other check as the cloud-only demo has it, but the few the identity model turns on' {
        $gated = 'EP-013', 'ID-019', 'CL-018', 'DEV-018', 'DEV-020', 'OP-007'
        $cloud = @{}; foreach ($r in $script:Results) { $cloud[[string]$r['id']] = $r }
        $moved = @($script:HyResults | Where-Object { $id = [string]$_['id']; $id -notlike 'HY-*' -and $id -notin $gated -and ($cloud.ContainsKey($id) -and [string]$cloud[$id]['status'] -ne [string]$_['status']) } | ForEach-Object { "$($_['id']): $($cloud[[string]$_['id']]['status']) to $($_['status']) ($($_['reason']))" })
        $moved | Should -BeNullOrEmpty
    }

    It 'names only the made-up organisation in the hybrid half too' {
        $text = (Get-ChildItem -LiteralPath $script:Hy.Evidence -Filter 'ad-*.json' | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $text | Should -Match 'fernquill\.example'
        $names = @([regex]::Matches($text, '\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b') | ForEach-Object { $_.Value.ToLowerInvariant() } | Where-Object { $_ -match '\.' -and $_ -notmatch '^\d' } | Sort-Object -Unique)
        foreach ($n in $names) { $n | Should -Match '(\.example)$' -Because "a host or domain in the AD files is under the reserved example domain ($n)" }
    }
}

Describe 'The page a reader opens' {
    # How the charts are placed. Cards used to be pinned to the top of rows as tall as their tallest card, so a short
    # card beside a tall one left a hole under it, and the ring cards stood twice as tall as their neighbours.
    BeforeAll {
        $report = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html -OutputPath (Join-Path $TestDrive 'page') -PassThru 6>$null
        $script:Page = Get-Content -Raw (@($report.Files) -like '*.html')[0]
        $script:Css = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'templates' 'report.css')
    }

    It 'gives the cards of a row one height, and keeps a donut''s legend beside it' {
        $rule = [regex]::Match($script:Css, '(?m)^\.charts \{[^}]*\}').Value
        $rule | Should -Match 'align-items: stretch' -Because 'a row then has one bottom edge, and "View the checks" sits on it'
        $rule | Should -Not -Match 'align-items: start'
        [regex]::Match($script:Css, '(?m)^\.donut-wrap \{[^}]*\}').Value | Should -Not -Match 'flex-wrap: wrap' -Because 'a long label wraps its own words; it does not push the legend under the donut'
        [regex]::Match($script:Css, '(?m)^\.rings-wrap \{[^}]*\}').Value | Should -Match 'flex-direction: column' -Because 'the list under the rings has the card''s whole width'
    }

    It 'lets a wide table scroll inside its own box on a narrow screen, and leaves print alone' {
        $rule = [regex]::Match($script:Css, '(?m)^@media screen and \(max-width: 760px\) \{ table \{[^}]*\} \}').Value
        $rule | Should -Not -BeNullOrEmpty -Because 'at 390 pixels the administrators table was 1,033 wide and the whole page scrolled sideways'
        $rule | Should -Match 'display: block; overflow-x: auto'
        $script:Page | Should -Match '@media screen and \(max-width: 760px\)' -Because 'the report carries its stylesheet inline'
    }

    It 'shows no empty chip under a role holder that has no sign-in name, and keeps a sign-in date on one line' {
        $admins = [regex]::Match($script:Page, '<section class="view" id="admins">(.*?)</section>', 'Singleline').Groups[1].Value
        $admins | Should -Match '<td>Admins-Privileged</td><td>group</td>' -Because 'a group that holds a role has a name and nothing under it'
        $admins | Should -Not -Match '<code></code>'
        $admins | Should -Match '<code>avery\.holloway@fernquill\.example</code>' -Because 'a person still has theirs'
        $admins | Should -Match '<td class="nw">2026-\d\d-\d\d</td>'
        $script:Css | Should -Match '(?m)^td\.nw \{ white-space: nowrap; \}'
    }

    It 'counts the seats someone paid for, names each licence, and keeps the pill beside a wrapped title its own height' {
        $seats = [regex]::Match($script:Page, '<h4>Seats Assigned</h4>.{0,9000}?</figure>', 'Singleline').Value
        $seats | Should -Match '<p class="takeaway">25 paid seats are not assigned to anyone\. One free licence is left out of the count\.</p>' -Because 'the demo tenant, like most real ones, holds a million free Fabric seats, and they used to be counted as paid'
        $seats | Should -Match '<span class="seat-name">Microsoft 365 E5 <code>SPE_E5</code></span>'
        $seats | Should -Not -Match '<span class="seat-frac">22 of 1000000</span>' -Because 'a licence nobody paid for has no bar'
        $seats | Should -Match '<td>Microsoft Fabric \(Free\) \(POWER_BI_STANDARD\)</td><td>1000000</td><td>22</td><td>999978</td><td>free</td>' -Because 'it is still in the table'
        $script:Css | Should -Match '(?m)^\.do-today li \.sev \{ align-self: start; \}'
        $script:Css | Should -Match '(?m)^@media screen and \(max-width: 760px\) \{ th, td \{ min-width: 8\.5em; \} td:has\(\.cmd\) \{ min-width: 20em; \} \}'
    }

    It 'opens a view at the top of the page at once' {
        $script:Page | Should -Match "window\.scrollTo\(\{ top: 0, left: 0, behavior: 'instant' \}\)" -Because 'a report opened at a view link started at that section and slid up, and a screenshot taken then cut the header off'
    }

    It 'lets the opening cards fill their rows and gives the layered rings a row of their own' {
        $script:Page | Should -Match '<div class="charts story"><figure class="chart-card'
        $depth = [regex]::Match($script:Page, '<h3>Defence in Depth</h3><div class="charts">(.*?)</div>\s*<h3>', 'Singleline').Groups[1].Value
        $depth | Should -Not -BeNullOrEmpty
        [regex]::Matches($depth, '<figure class="chart-card').Count | Should -Be ([regex]::Matches($depth, 'class="rings-wrap"').Count) -Because 'every card in that row is a ring card'
        [regex]::Matches($depth, 'class="rings-wrap"').Count | Should -BeGreaterThan 1
        [regex]::Matches($script:Page, 'class="rings-wrap"').Count | Should -Be ([regex]::Matches($depth, 'class="rings-wrap"').Count) -Because 'no ring card is left among the shorter ones'
    }

    It 'opens the Domains tab on the scorecards and folds the charts of each domain under them' {
        $domains = [regex]::Match($script:Page, '<section class="view" id="domains">(.*?)</section>', 'Singleline').Groups[1].Value
        $domains.IndexOf('<div class="cards">') | Should -BeLessThan $domains.IndexOf('<h3>Charts by Domain</h3>') -Because 'the scores come first'
        $domains | Should -Match '<button type="button" class="fold-toggle" data-fold="details\.area" aria-expanded="false">Open all</button>'
        $areas = [regex]::Matches($domains, '<details class="area"><summary><span class="area-name">([^<]+)</span><span class="hint">(\d+) charts?</span></summary><div class="charts">')
        $areas.Count | Should -BeGreaterThan 4
        $domains | Should -Not -Match '<details class="area" open' -Because 'a section opens when it is asked for'
        foreach ($a in $areas) { [int]$a.Groups[2].Value | Should -BeGreaterThan 0 }
        $script:Page | Should -Match 'beforeprint' -Because 'a printed report has every section open'
    }

    It 'keeps three views in Executive Mode and sends a link to any other to the Overview' {
        # It used to hide two tabs and the technical detail, and looked the same as the full report.
        $script:Css | Should -Match 'body\.executive nav\.views a:not\(\[href="#overview"\]\):not\(\[href="#recommendations"\]\):not\(\[href="#domains"\]\) \{ display: none !important; \}'
        $script:Css | Should -Match 'body\.executive section\.view:not\(#overview\):not\(#recommendations\):not\(#domains\) \{ display: none !important; \}'
        $script:Css | Should -Match 'body\.executive #domains > h3, body\.executive #domains > table, body\.executive #domains \.area-head, body\.executive #domains details\.area \{ display: none !important; \}' -Because 'the scorecards stay; the charts and the tables of checks are detail'
        $script:Page | Should -Match "var execViews = \['overview', 'recommendations', 'domains'\];"
        $script:Page | Should -Match "classList\.contains\('executive'\) && execViews\.indexOf\(view\.id\) < 0\) \{ show\('overview'\); return; \}"
        foreach ($view in 'overview', 'recommendations', 'domains') { $script:Page | Should -Match "<section class=`"view[^`"]*`" id=`"$view`"" }
    }

    It 'folds each ATT&CK tactic into a section with its standing, and opens one from the bars above it' {
        # A column for each tactic left the short tactics standing beside the long ones with holes under them.
        $attack = [regex]::Match($script:Page, '<section class="view" id="attack">(.*?)</section>', 'Singleline').Groups[1].Value
        $attack | Should -Match '<button type="button" class="fold-toggle" data-fold="details\.attack-tactic" aria-expanded="false">Open all</button>'
        $tactics = [regex]::Matches($attack, '<details class="attack-tactic" id="attack-([a-z-]+)"><summary><span class="area-name">[^<]+</span><span class="muted tech">TA\d{4}</span><span class="hint">(\d+) of (\d+) done or covered[^<]*</span></summary><ul>')
        $tactics.Count | Should -BeGreaterThan 8
        $attack | Should -Match 'Done or covered means' -Because 'a technique another product covers is in the same group as one whose checks pass'
        $attack | Should -Not -Match '>\d+ of \d+ covered<'
        foreach ($t in $tactics) { $attack | Should -Match ('<a class="pillar" href="#attack-' + $t.Groups[1].Value + '">') -Because 'each bar leads to its section' }
        $attack | Should -Not -Match '<details class="attack-tactic"[^>]* open'
        $script:Page | Should -Match "el\.tagName === 'DETAILS'" -Because 'a link to a folded section opens it'
    }

    It 'lists every check under each ATT&CK technique it names, the first eight in sight and the rest in a fold' {
        # The ninth and later were a count alone, so a check added to a technique with many was not in the section at all.
        $attack = [regex]::Match($script:Page, '<section class="view" id="attack">(.*?)</section>', 'Singleline').Groups[1].Value
        $listed = @{}
        foreach ($li in [regex]::Matches($attack, '<li class="attack-tech">.*?<code>(T[\d.]+)</code>.*?(\d+) of (\d+) checks? done or covered(.*?)</li>')) {
            $technique = $li.Groups[1].Value
            $ids = @([regex]::Matches($li.Groups[4].Value, 'data-check="([A-Z]+-\d{3})"') | ForEach-Object { $_.Groups[1].Value })
            $ids.Count | Should -Be ([int]$li.Groups[3].Value) -Because "$technique lists the checks it counts"
            $inSight = [regex]::Match($li.Groups[4].Value, '<p class="attack-checks">(.*?)</p>').Groups[1].Value
            [regex]::Matches($inSight, 'data-check=').Count | Should -Be ([Math]::Min(8, $ids.Count))
            if ($ids.Count -gt 8) { $li.Groups[4].Value | Should -Match ('<details class="attack-more"><summary>' + ($ids.Count - 8) + ' more</summary>') }
            else { $li.Groups[4].Value | Should -Not -Match 'attack-more' }
            $listed[$technique] = $ids
        }
        $listed.Count | Should -BeGreaterThan 40
        $catalog = InModuleScope TenantKeep.Posture { Import-PostureCheckCatalog }
        $judged = @($script:Results | Where-Object { $_['status'] -ne 'notApplicable' } | ForEach-Object { [string]$_['id'] })
        foreach ($c in @($catalog.checks | Where-Object { $_.Contains('attack') -and $_.id -in $judged })) {
            foreach ($t in @($c.attack)) { $listed[$t] | Should -Contain $c.id -Because "$($c.id) names $t" }
        }
        # Of the checks mapped on 2026-12-01, the ones the demo judges.
        foreach ($pair in @(@('T1078.004', 'DEV-017'), @('T1098.005', 'DEV-036'), @('T1078.004', 'GV-021'), @('T1556.009', 'CA-013'), @('T1567', 'PV-019'), @('T1219.002', 'CL-030'))) { $listed[$pair[0]] | Should -Contain $pair[1] }
        foreach ($c in @($catalog.checks | Where-Object { $_.Contains('noAttack') })) { $attack | Should -Not -Match ('data-check="' + $c.id + '"') -Because "$($c.id) names no technique" }
    }
}
