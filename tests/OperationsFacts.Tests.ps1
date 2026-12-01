# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-ops-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'evidence')
    $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $script:Ev "$Name.json") }
    & $w '09-apple-push-cert' @{ Present = $true; AppleIdentifier = 'apple@contoso.example'; ExpirationDateTime = '2026-10-20T00:00:00Z' }
    & $w '09-apple-vpp-tokens' @(@{ OrganizationName = 'Contoso'; ExpirationDateTime = '2027-06-01T00:00:00Z' })
    & $w '10-service-principals' @(@{ DisplayName = 'Payroll SAML'; PreferredSingleSignOnMode = 'saml'; SamlCertExpiry = '2026-10-24T00:00:00Z'; IsEnterpriseAppListed = $true; AccountEnabled = $true }, @{ DisplayName = 'Gallery app'; PreferredSingleSignOnMode = 'oidc'; SamlCertExpiry = '2026-10-20T00:00:00Z'; IsEnterpriseAppListed = $true; AccountEnabled = $true })
    & $w 'def-06-secure-score' @{ Present = $true; CurrentScore = 412.5; MaxScore = 900; AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 40 }, @{ Basis = 'TotalSeats'; AverageScore = 44 }) }
    $script:AsOf = [datetime]::new(2026, 10, 14, 0, 0, 0, [System.DateTimeKind]::Utc)
    $script:ProfilePath = Join-Path $script:Root 'profile.json'
    $null = New-PostureProfile -Path $script:ProfilePath -NonInteractive -ClientName 'Contoso' -ThirdParty @{ siem = 'Sentinel'; backup = 'none' } -BreakGlassTestedUtc ([datetime]::new(2026, 9, 1, 0, 0, 0, [System.DateTimeKind]::Utc)) -MessageCenterOwner 'IT ops'
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Get-PostureOperationsFact' {
    It 'reads the operations answers, compares Secure Score and builds the expiry calendar soonest first' {
        InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev; P = $script:ProfilePath; AsOf = $script:AsOf } {
            $r = Get-PostureOperationsFact -Evidence $E -OrgProfile (Import-PostureProfile -Path $P) -Thresholds @{} -AsOf $AsOf
            $r.facts.siemInPlace | Should -BeTrue
            $r.facts.backupDecisionRecorded | Should -BeFalse
            $r.facts.breakGlassTestAgeDays | Should -Be 43
            $r.facts.breakGlassTestedRecently | Should -BeTrue
            $r.facts.messageCenterOwnerNamed | Should -BeTrue
            $r.facts.secureScoreAtOrAboveAverage | Should -BeTrue
            $r.facts.secureScoreAllTenantsAverage | Should -Be 40
            $r.facts.secureScorePct | Should -Be 45.8 -Because 'the tenant compares as a percentage of its maximum'
            $r.facts.expiryCalendarSources | Should -Be 4
            @($r.facts.expiryCalendar)[0].kind | Should -Be 'Apple push certificate' -Because 'the secret Old App let lapse in 2024 is beside one valid until 2030, which dates it'
            @($r.facts.expiryCalendar | Where-Object { $_.kind -eq 'Apple push certificate' })[0].days | Should -Be 6
            $r.facts.expiringWithinWarning | Should -Be 3 -Because 'Soon App on 2026-10-25, the Apple certificate and the SAML certificate; the OIDC app does not count'
            $r.notEvaluated.ContainsKey('OP-007') | Should -BeTrue
        }
    }

    It 'asks for a test of the break-glass accounts within 90 days, as ID-005 and CA-012 advise (OP-003)' {
        InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev; P = $script:ProfilePath } {
            $recently = { param([datetime] $At) (Get-PostureOperationsFact -Evidence $E -OrgProfile (Import-PostureProfile -Path $P) -Thresholds @{} -AsOf ([datetime]::SpecifyKind($At, 'Utc'))).facts.breakGlassTestedRecently }
            & $recently '2026-11-30' | Should -BeTrue -Because 'the test of 2026-09-01 is 90 days old'
            & $recently '2026-12-01' | Should -BeFalse -Because '91 days is past the window'
            $by = @{}; foreach ($c in (Import-PostureCheckCatalog).checks) { $by[[string]$c['id']] = $c }
            $by['OP-003']['thresholds']['breakGlassTestMaxDays'] | Should -Be 90
            foreach ($id in 'ID-005', 'CA-012') { @($by[$id]['remediation']) -join ' ' | Should -Match 'at least every 90 days' -Because $id }
        }
    }

    It 'says a SAML application whose certificate date is not a date does not say when it ends, and keeps the rest of the calendar (OP-006)' {
        $d = Join-Path $script:Root 'odd-saml'
        New-Item -ItemType Directory -Path $d | Out-Null
        ConvertTo-Json -InputObject @(@{ Id = 'a'; DisplayName = 'Odd SAML'; PreferredSingleSignOnMode = 'saml'; SamlCertExpiry = 'not a date' }, @{ Id = 'b'; DisplayName = 'Payroll SAML'; PreferredSingleSignOnMode = 'saml'; SamlCertExpiry = '2026-10-24T00:00:00Z' }) | Set-Content -LiteralPath (Join-Path $d '10-service-principals.json')
        InModuleScope TenantKeep.Posture -Parameters @{ E = $d; P = $script:ProfilePath; AsOf = $script:AsOf } {
            $r = Get-PostureOperationsFact -Evidence $E -OrgProfile (Import-PostureProfile -Path $P) -Thresholds @{} -AsOf $AsOf
            @($r.facts.expiryCalendar | ForEach-Object { $_.name }) | Should -Be @('Payroll SAML')
            $r.partial['OP-006'].note | Should -Match '1 SAML application\(s\) do not say when their signing certificate ends'
        }
    }

    It 'has no answer on a break-glass test dated in the future (OP-003)' {
        InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev; P = $script:ProfilePath } {
            $at = { param([datetime] $When) Get-PostureOperationsFact -Evidence $E -OrgProfile (Import-PostureProfile -Path $P) -Thresholds @{} -AsOf ([datetime]::SpecifyKind($When, 'Utc')) }
            $ahead = & $at '2026-08-31T23:00:00'
            $ahead.facts.breakGlassTestedRecently | Should -BeNullOrEmpty
            $ahead.notEvaluated['OP-003'] | Should -Match '2026-09-01, which is in the future'
            foreach ($id in 'OP-001', 'OP-002', 'OP-004') { $ahead.notEvaluated.ContainsKey($id) | Should -BeFalse -Because $id }
            $sameDay = & $at '2026-09-01T00:00:00'
            $sameDay.facts.breakGlassTestedRecently | Should -BeTrue -Because 'a test of today is not in the future'
            $sameDay.notEvaluated.ContainsKey('OP-003') | Should -BeFalse
        }
    }

    It 'takes a test date of today for a sign-in later the same day (OP-003)' {
        InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev } {
            $late = @{ present = $true; operations = @{ breakGlassTestedUtc = '2026-09-01T18:00:00Z' } }
            $r = Get-PostureOperationsFact -Evidence $E -OrgProfile $late -Thresholds @{} -AsOf ([datetime]::new(2026, 9, 1, 12, 0, 0, [System.DateTimeKind]::Utc))
            $r.facts.breakGlassTestAgeDays | Should -Be 0
            $r.facts.breakGlassTestedRecently | Should -BeTrue
        }
    }

    It 'takes "<Answer>" in the SIEM question for <Want> (OP-001)' -ForEach @(
        @{ Answer = 'Splunk'; Want = 'pass' }, @{ Answer = 'Microsoft Sentinel'; Want = 'pass' }, @{ Answer = 'none'; Want = 'fail' }, @{ Answer = 'No'; Want = 'fail' }
        @{ Answer = 'n/a'; Want = 'notEvaluated' }, @{ Answer = 'na'; Want = 'notEvaluated' }, @{ Answer = 'unknown'; Want = 'notEvaluated' }, @{ Answer = 'not sure'; Want = 'notEvaluated' }, @{ Answer = '-'; Want = 'notEvaluated' }, @{ Answer = 'tbd'; Want = 'notEvaluated' }, @{ Answer = ''; Want = 'notEvaluated' }
    ) {
        $doc = Get-Content -Raw -LiteralPath $script:ProfilePath | ConvertFrom-Json -AsHashtable
        $doc['thirdParty']['siem'] = $Answer
        $pf = Join-Path $script:Root 'profile-siem.json'
        ConvertTo-Json -InputObject $doc -Depth 10 | Set-Content -LiteralPath $pf
        $r = @((Invoke-PostureChecks -Evidence $script:Ev -ProfilePath $pf -Domain operations -PassThru).results | Where-Object id -eq 'OP-001')[0]
        $r.status | Should -Be $Want -Because $r.reason
        if ($Want -eq 'notEvaluated') { $r.reason | Should -Match 'SIEM' }
    }

    It 'leaves the answered checks not evaluated without a profile' {
        InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev; AsOf = $script:AsOf } {
            $r = Get-PostureOperationsFact -Evidence $E -OrgProfile (Import-PostureProfile) -Thresholds @{} -AsOf $AsOf
            $r.notEvaluated.Keys | Should -Contain 'OP-003'
            $r.facts.expiringWithinWarning | Should -Be 3
        }
    }
}

Describe 'Invoke-PostureChecks for operations' {
    It 'gives the expected statuses' {
        # Judged against today, so the day of the test is counted back from today.
        $statuses = {
            param([int] $TestedDaysAgo)
            $path = Join-Path $script:Root "profile-$TestedDaysAgo.json"
            $null = New-PostureProfile -Path $path -NonInteractive -ClientName 'Contoso' -ThirdParty @{ siem = 'Sentinel'; backup = 'none' } -BreakGlassTestedUtc ([datetime]::UtcNow.AddDays(-[Math]::Max($TestedDaysAgo, 0))) -MessageCenterOwner 'IT ops'
            # New-PostureProfile refuses a date in the future, so a profile that holds one was edited by hand.
            if ($TestedDaysAgo -lt 0) {
                $doc = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 20
                $doc.operations.breakGlassTestedUtc = [datetime]::UtcNow.AddDays(-$TestedDaysAgo).ToString('o')
                $doc | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $path
            }
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $script:Ev -ProfilePath $path -Domain operations -PassThru).results) { $by[$x.id] = $x }
            $by
        }
        (& $statuses 100)['OP-003'].status | Should -Be 'fail' -Because 'the catalog asks for a test within 90 days'
        (& $statuses -3)['OP-003'].status | Should -Be 'notEvaluated' -Because 'a test that has not happened is neither a pass nor a fail'
        $by = & $statuses 43
        $by['OP-001'].status | Should -Be 'pass'
        $by['OP-002'].status | Should -Be 'fail'
        $by['OP-003'].status | Should -Be 'pass'
        $by['OP-004'].status | Should -Be 'pass'
        $by['OP-005'].status | Should -Be 'pass'
        $by['OP-006'].status | Should -Be 'fail'
        $by['OP-006'].affectedCount | Should -Be 3
        $by['OP-007'].status | Should -Be 'notApplicable' -Because 'the fixture profile is cloud-only'
    }
}
