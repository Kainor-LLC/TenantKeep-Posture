# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeDiscovery {
    # Every item a violation fixture is owed or has: each covered CISA SCuBA policy, each covered Zero Trust
    # Assessment test but those on the written list below, and each Maester test with a fixture (Maester's are added
    # over the next releases; tests/Fixtures/ReferenceViolationFixture.ps1 says how).
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $fixtures = Join-Path $PSScriptRoot 'Fixtures' 'reference-violations'
    $coverage = & (Get-Module TenantKeep.Posture) { Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) }
    # The covered Zero Trust Assessment tests still owed a fixture. Each reads evidence the demo tenant does not have:
    # Azure (AZ-012, ID-073, the firewall, WAF, Sentinel and Defender plan checks), Global Secure Access (NET-*), Defender for Identity
    # (HY-034, HY-036) and a Workload ID licence (CA-026). A fixture for one takes its id off this list; the cases below fail
    # on an id here that has a fixture, or that no check covers.
    $zeroTrustPending = @('21788', '21860', '21883', '25370', '25380', '25382', '25405', '25410', '25412', '25422', '25537', '25539', '26879', '26880', '26881', '26882', '26884', '26885', '26887',
        '26888', '26889', '27001', '27002', '27015', '27016', '27017', '27018', '27019', '27020', '27024', '41002', '41003', '41018', '41020', '41204', '41205', '41206', '41207', '41208', '41209', '41210', '41211', '41212', '41213', '41217', '61004', '61022')
    $zeroTrust = @($coverage | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
    $script:ZeroTrustPendingCases = foreach ($id in $zeroTrustPending) {
        @{ Id = $id; Covered = [bool]@($zeroTrust.items | Where-Object { $_.id -eq $id -and $_.checks.Count -gt 0 }); File = (Join-Path $fixtures 'zero-trust-assessment' "$id.json") }
    }
    # The cases, by the rule docs/accuracy.md counts fixtures with (tests/Fixtures/AccuracyCoverage.ps1).
    . (Join-Path $PSScriptRoot 'Fixtures' 'AccuracyCoverage.ps1')
    $owed = { param([string] $Reference, [string] $Id) $Reference -eq 'cisa-scuba' -or ($Reference -eq 'zero-trust-assessment' -and $Id -notin $zeroTrustPending) }.GetNewClosure()
    $script:ViolationCases = @(Get-ViolationFixtureCase -Coverage @($coverage) -FixtureRoot $fixtures -Owed $owed)
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
}

Describe 'Public references the catalog is measured against' {
    It 'accounts for every item of every reference: a check names it, or it has a reason' {
        InModuleScope TenantKeep.Posture {
            $coverage = Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog)
            @($coverage).Count | Should -BeGreaterThan 0
            foreach ($reference in $coverage) {
                $reference.problems | Should -BeNullOrEmpty -Because "$($reference.name) $($reference.version): an item needs a check or a reason, and a check may only name an id the reference has"
                $reference.counts.covered + $reference.counts.planned + $reference.counts.noReadApi + $reference.counts.outOfScope + $reference.counts.passThrough | Should -Be $reference.counts.total
            }
        }
    }

    It 'covers CISA SCuBA v2.0.0 as far as the changelog says' {
        InModuleScope TenantKeep.Posture {
            $scuba = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'cisa-scuba' })[0]
            $scuba.version | Should -Be 'v2.0.0'
            $scuba.counts.total | Should -Be 109
            $scuba.counts.covered | Should -Be 100 -Because 'a covered policy is one whose checks fail when it fails (the violation fixtures below); change this number and the changelog says why'
            @($scuba.items | Where-Object { $_.id -eq 'MS.AAD.1.1v1' })[0].checks | Should -Be @('CA-001') -Because 'ID-016 (no legacy sign-ins in the log) passes a tenant that does not block legacy authentication'
            @($scuba.items | Where-Object { $_.id -eq 'MS.SECURITYSUITE.5.1v1' })[0].checks | Should -Be @('EM-019', 'PV-001')
            @($scuba.items | Where-Object { $_.id -eq 'MS.SECURITYSUITE.3.1v1' })[0].checks | Should -Be @('PV-014') -Because 'the sensitive information types of a DLP rule are collected, and PV-014 judges them'
            @($scuba.items | Where-Object { $_.id -eq 'MS.EXO.4.3v1' })[0].reason | Should -Be 'outOfScope'
            # MS.TEAMS.5.1: ScubaGear's code and CISA's instructions disagree, and which to hold a tenant to is not
            # decided. The reason and the note say the same: out of scope until that decision.
            $teams51 = @($scuba.items | Where-Object { $_.id -eq 'MS.TEAMS.5.1v2' })[0]
            $teams51.reason | Should -Be 'outOfScope'
            $teams51.note | Should -Match '^Out of scope until the publisher decides which reading of the policy to hold a tenant to' -Because 'a note that says a check could be filed, under a reason that says the report does not judge it, contradicts itself'
            $teams51.note | Should -Not -Match 'could become a check|the other way' -Because 'the note takes neither side: it says what the code does and what the text says'
            # MS.AAD.7.1: ScubaGear counts eligible Global Administrators, as ID-001 does.
            @($scuba.items | Where-Object { $_.id -eq 'MS.AAD.7.1v1' })[0].checks | Should -Be @('ID-001')
        }
    }

    It 'keeps planned an item a check passes where the reference fails a tenant, and says in what tenant' {
        InModuleScope TenantKeep.Posture {
            $all = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog))
            $of = { param([string] $Reference, [string] $Id) @(@($all | Where-Object { $_.name -eq $Reference })[0].items | Where-Object { $_.id -eq $Id })[0] }
            $gap = & $of 'maester' 'MT.1036'
            $gap.reason | Should -Be 'planned'
            $gap.note | Should -Match 'CA-034.*directory synchronization roles.*Test-MtCaGap \(3\.0\.0\).*compares the policy object, not the role' -Because 'Maester 3.0.0 still compares the policy object with the role id (Test.MT.1036.ps1)'
            (& $of 'zero-trust-assessment' '21829').checks | Should -Be @('HY-003')
            (& $of 'zero-trust-assessment' '21816').note | Should -Match 'Directory Synchronization Accounts'
            (& $of 'zero-trust-assessment' '21771').note | Should -Match 'missing record'
            (& $of 'maester' 'MT.1028').note | Should -Match 'Exchange Foundation'
            $stale = & $of 'maester' 'MT.1029'
            $stale.checks.Count | Should -Be 0 -Because 'ID-084 leaves out break-glass accounts of its own reckoning'
            $stale.reason | Should -Be 'planned'
            $stale.note | Should -Match 'emergency accounts.*ID-084'
            $apps = & $of 'zero-trust-assessment' '21836'
            $apps.reason | Should -Be 'planned'
            $apps.note | Should -Match 'ID-080.*eligible'
            foreach ($id in 'MT.1022', 'MT.1023', 'MT.1076') { (& $of 'maester' $id).note | Should -Match 'Reports\.Read\.All' -Because "$id waits on a read the app does not ask for" }
            (& $of 'maester' 'MT.1024').note | Should -Match 'DirectoryRecommendations\.Read\.All, which the app holds'
        }
    }

    It 'accounts for every Maester test in the families compared so far' {
        InModuleScope TenantKeep.Posture {
            $catalog = Import-PostureCheckCatalog
            $maester = @(Get-PostureReferenceCoverage -Catalog $catalog | Where-Object { $_.name -eq 'maester' })[0]
            $maester.version | Should -Be '3.0.0'
            foreach ($family in 'eidsca', 'orca', 'maester', 'xspm', 'ad') { @($catalog.references['maester']['families']) | Should -Contain $family }
            $maester.counts.total | Should -Be 653 -Because 'every family of Maester 3.0.0 except its CIS, CISA, ASD and DISA tests: the 617 of 2.3.0 and the 36 that 3.0.0 adds'
            $maester.counts.covered | Should -Be 218 -Because 'change this number and the changelog says why'
            @($maester.items | Where-Object { $_.reason -eq 'outOfScope' -and $_.id -like 'AZDO.*' }).Count | Should -Be 46 -Because 'Azure DevOps is the one product in Maester this report does not cover'
            @($maester.items | Where-Object { $_.id -eq 'AD-KRBTGT-01' })[0].checks | Should -Be @('HY-014')
            @($maester.items | Where-Object { $_.id -like 'AD-*' -and $_.reason -eq 'outOfScope' }).Count | Should -BeGreaterThan 200 -Because 'most of the Active Directory tests read a figure for a person to look at and judge nothing'
            @($maester.items | Where-Object { $_.id -eq 'MT.1005' })[0].reason | Should -Be 'planned' -Because 'CA-012 judges the enabled policies known to apply to the emergency accounts, and Maester asks for one left out of every policy, one that is off included'
            @($maester.items | Where-Object { $_.id -eq 'EIDSCA.AT01' })[0].checks | Should -Be @('AU-005')
            @($maester.items | Where-Object { $_.id -eq 'ORCA.120.1' })[0].checks | Should -Be @('EM-006')
            @($maester.items | Where-Object { $_.id -eq 'ORCA.239' })[0].checks | Should -Be @('EM-045') -Because 'the Exchange collector reads the built-in protection rule, and EM-045 fails on any exception to it'
            @($maester.items | Where-Object { $_.id -like 'CIS.*' }).Count | Should -Be 0 -Because 'CIS benchmark content is licensed and is not reproduced'
        }
    }

    It 'decides each test Maester 3.0.0 added: covered where a check holds it, otherwise a reason that names the gap' {
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            $item['EIDSCA.AP12'].checks | Should -Be @('ID-030') -Because 'Maester fails a tenant where default users may create tenants, and so does ID-030'
            # Judged on Android device administrator policies only, a mode Microsoft ended; the drift files and the
            # report-only stage of Microsoft-managed policies hold no setting to judge.
            foreach ($id in @(1232..1237 | ForEach-Object { "MT.$_" })) {
                $item[$id].reason | Should -Be 'outOfScope'
                $item[$id].note | Should -Match 'device administrator' -Because "the note on $id says which policy type Maester reads"
            }
            foreach ($id in 'MT.1060', 'MT.1224') { $item[$id].reason | Should -Be 'outOfScope' }
            $item['MT.1224'].note | Should -Match 'CA-011'
            # A real gap no check judges yet: planned, and the note says it is a candidate and what is not read.
            $candidates = @('EIDSCA.AP15', 'MT.1225', 'MT.1226', 'MT.1227', 'MT.1229', 'MT.1230', 'MT.1252', 'MT.1259', 'MT.1265') + @(1238..1250 | ForEach-Object { "MT.$_" })
            foreach ($id in $candidates) {
                $item[$id].checks.Count | Should -Be 0
                $item[$id].reason | Should -Be 'planned'
                $item[$id].note | Should -Match 'candidate' -Because "the note on $id says a check could judge it"
            }
            # Near a check that holds a different bar: planned, and the note names the check.
            foreach ($pair in @('EIDSCA.CR05', 'ID-009'), @('MT.1228', 'EP-018'), @('MT.1231', 'DEV-015'), @('MT.1251', 'EP-051'), @('MT.1260', 'ID-015')) {
                $item[$pair[0]].checks.Count | Should -Be 0 -Because "$($pair[1]) does not fail every tenant $($pair[0]) fails"
                $item[$pair[0]].reason | Should -Be 'planned'
                $item[$pair[0]].note | Should -Match $pair[1]
            }
        }
    }

    It 'reads the Defender Antivirus tests as Maester 3.0.0 does by default, and says why each stays planned' {
        # From 3.0.0 the default ComplianceLogic is EffectivePolicy, the checks' own reading. What still differs is the
        # set of policies: Maester's are made from the Defender Antivirus template and reach an included group.
        InModuleScope TenantKeep.Posture {
            $doc = (Import-PostureCheckCatalog).references['maester']
            $planned = @(1148..1171 | ForEach-Object { "MT.$_" } | Where-Object { $doc['notCovered'][$_]['reason'] -eq 'planned' })
            $planned.Count | Should -Be 19
            foreach ($id in $planned) {
                $doc['notCovered'][$id]['note'] | Should -Match 'EffectivePolicy'
                $doc['notCovered'][$id]['note'] | Should -Match 'Microsoft Defender Antivirus template'
                $doc['notCovered'][$id]['note'] | Should -Not -Match 'AllPolicies' -Because "Maester 3.0.0 no longer reads $id that way by default"
            }
        }
    }

    It 'lists the four Maester tests that run once for each thing found, and judges the one a check holds' {
        # MT.1024, MT.1033, MT.1034 and MT.1059 name one test for each recommendation, user or health issue Maester finds.
        # Up to 2.3.0 they built their ids at run time and -Task MaesterData added them from a hand list; from 3.0.0 each
        # carries a MaesterTest attribute, and the task reads them like every other test.
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            foreach ($id in 'MT.1024', 'MT.1033', 'MT.1034', 'MT.1059') { $item.ContainsKey($id) | Should -BeTrue -Because "$id is a Maester 3.0.0 test" }
            $item['MT.1059'].checks | Should -Be @('HY-034') -Because 'Maester fails a Defender for Identity health issue that is open, and so does HY-034'
            $item['MT.1033'].reason | Should -Be 'planned' -Because 'CA-038 allows the break-glass accounts, and Maester can pick one it does not work out as an emergency account'
            $item['MT.1033'].note | Should -Match 'CA-038'
            $item['MT.1034'].reason | Should -Be 'planned' -Because 'CA-012 judges the accounts the profile names, and Maester the ones it finds left out of the most policies'
            $item['MT.1024'].reason | Should -Be 'planned'
            $item['MT.1088'].reason | Should -Be 'planned' -Because 'EP-057 passes a Mac Maester fails'
            $item['MT.1111'].reason | Should -Be 'planned' -Because 'Maester fails the only account of its owner, which has nothing to be linked to'
        }
    }

    It 'leaves MT.1072 planned: Maester fails the migration step CA-019 passes, and the note names CA-029' {
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @($maester.items | Where-Object { $_.id -eq 'MT.1072' })[0]
            @($item.checks).Count | Should -Be 0
            $item.reason | Should -Be 'planned'
            $item.note | Should -Match 'CA-019'
            $item.note | Should -Match 'CA-029'
            $item.note | Should -Match '2026-05-29'
            $item.note | Should -Match 'collected \(policies\.json\)'
        }
    }

    It 'names, for an Active Directory figure Maester only shows, the check that judges it, and does not call a test that fails a figure' {
        # A Maester Active Directory test that reads a figure passes whenever the figure can be read, so no check fails
        # with it and it cannot be covered. Where a hybrid check judges that figure, the note says which.
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            $judged = @{ 'AD-DOM-02' = 'HY-016'; 'AD-DOM-01' = 'HY-021'; 'AD-FOR-01' = 'HY-021'; 'AD-DOM-03' = 'HY-022'; 'AD-DC-07' = 'HY-022'; 'AD-DC-08' = 'HY-022'; 'AD-FOR-04' = 'HY-023'; 'AD-CFG-05' = 'HY-023'; 'AD-PWDPOL-02' = 'HY-031'; 'AD-PWDPOL-03' = 'HY-025'; 'AD-PWDPOL-07' = 'HY-025'; 'AD-USER-02' = 'HY-024'; 'AD-USER-03' = 'HY-026'; 'AD-USER-07' = 'HY-019'; 'AD-USER-14' = 'HY-018'; 'AD-USER-23' = 'HY-015' }
            foreach ($id in @($judged.get_Keys())) {
                $item[$id].reason | Should -Be 'outOfScope' -Because "Maester's $id passes whenever its figure can be read"
                $item[$id].note | Should -Match "passes whenever the figure can be read.*\b$($judged[$id]) judges the figure" -Because "the note on $id says which check judges the figure"
            }
            # From 3.0.0 AD-PWDPOL-05 fails reversible encryption on instead of reading the figure, and HY-025 fails it too.
            $item['AD-PWDPOL-05'].checks | Should -Be @('HY-025') -Because 'Maester 3.0.0 fails a domain that stores passwords with reversible encryption, and so does HY-025'
            $item['AD-GPOL-04'].reason | Should -Be 'outOfScope'
            $item['AD-GPOL-04'].note | Should -Match '^Maester fails the test on any enforced Group Policy link'
            foreach ($n in 1113..1122) { $item["MT.$n"].note | Should -Match 'Dataverse' -Because "MT.$n, a Copilot Studio test, waits on the agents' records in each environment, not on a permission" }
        }
    }

    It 'holds each Maester test found weak in the second review to a check that fails with it, or marks it planned' {
        # The second pre-release review (F4, B4) found these filed under a check with a lower bar than the test. Each
        # is now either covered with a violation fixture below, so its checks are shown to fail with it, or planned
        # with a note saying what the check does not judge.
        $fixtures = Join-Path $PSScriptRoot 'Fixtures' 'reference-violations' 'maester'
        InModuleScope TenantKeep.Posture -Parameters @{ Fixtures = $fixtures } {
            param($Fixtures)
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $weak = 'MT.1011', 'MT.1005', 'MT.1009', 'MT.1010', 'MT.1014', 'MT.1002', 'MT.1027', 'MT.1028', 'MT.1050', 'MT.1051', 'EIDSCA.AP04', 'EIDSCA.AP07', 'EIDSCA.AS04', 'EIDSCA.AV01', 'ORCA.104', 'ORCA.107', 'ORCA.124'
            foreach ($id in $weak) {
                $item = @($maester.items | Where-Object { $_.id -eq $id })[0]
                $fixture = Test-Path -LiteralPath (Join-Path $Fixtures "$id.json")
                ($item.reason -eq 'planned' -or ($item.checks.Count -gt 0 -and $fixture)) | Should -BeTrue -Because "$id is covered only with a violation fixture, and otherwise planned with a note"
            }
            @($maester.items | Where-Object { $_.id -eq 'ORCA.124' })[0].checks | Should -Be @('EM-037') -Because 'ORCA passes Dynamic Delivery, which EM-037 fails, and both fail an action such as Allow'
        }
    }

    It 'says, for each Maester test the second review took for collected and that is not, the read it would need' {
        # The second pre-release review (F4) listed these as planned with the data already collected. Read against
        # Maester 2.3.0's code, each needs a request no collector makes or a property no request selects, so each
        # stays planned (decision D5: no new request, no new permission), and its note names that read instead of
        # saying the data is there.
        $needs = [ordered]@{
            'ORCA.226' = 'Get-SafeLinksRule'; 'ORCA.227' = 'Get-SafeAttachmentRule'
            'MT.1099' = 'dataProcessorServiceForWindowsFeaturesOnboarding'
            'MT.1080' = 'does not make this query'
            'MT.1058' = 'Get-ApplicationAccessPolicy'
        }
        InModuleScope TenantKeep.Posture -Parameters @{ Needs = $needs } {
            param($Needs)
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            foreach ($id in @($Needs.get_Keys())) {
                $item = @($maester.items | Where-Object { $_.id -eq $id })[0]
                $item.reason | Should -Be 'planned' -Because "$id needs a read no collector makes"
                $item.note | Should -Not -Match 'already collected' -Because "the data $id needs is not collected"
                $item.note | Should -Match ([regex]::Escape($Needs[$id])) -Because "the note for $id names what is not read"
            }
        }
        # Nothing the notes name is read today: if a collector starts to, the item is due a check.
        $collectors = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'
        $read = @(Get-ChildItem -LiteralPath $collectors -Filter 'Invoke-Posture*Collection.ps1')
        $read.Count | Should -BeGreaterThan 5
        foreach ($name in 'Get-SafeLinksRule', 'Get-SafeAttachmentRule', 'Get-ApplicationAccessPolicy', 'dataProcessorServiceForWindowsFeaturesOnboarding') {
            @($read | Select-String -SimpleMatch $name).Count | Should -Be 0 -Because "a collector that reads $name makes its Maester test due a check"
        }
    }

    It 'covers the device registration tests the Entra collector now reads for' {
        # Maester 2.3.0 reads policies/deviceRegistrationPolicy for four tests, each covered with a fixture of its own.
        # MT.1091 passes only None, and so does DEV-043: Selected fails both.
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            $item['MT.1061'].checks | Should -Be @('CA-036')
            $item['MT.1070'].checks | Should -Be @('DEV-041')
            $item['MT.1090'].checks | Should -Be @('DEV-042')
            $item['MT.1091'].checks | Should -Be @('DEV-043')
        }
    }

    It 'covers the Maester tests on administrators'' devices, application permissions and protected groups, and leaves MT.1197 planned' {
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            foreach ($pair in @('MT.1014', 'CA-037'), @('MT.1027', 'ID-043'), @('MT.1035', 'CA-039'), @('MT.1050', 'ID-078'), @('MT.1051', 'ID-079'), @('MT.1103', 'DEV-047'), @('MT.1185', 'ID-040')) { $item[$pair[0]].checks | Should -Be @($pair[1]) }
            $item['MT.1197'].checks.Count | Should -Be 0 -Because 'GV-014 passes a group moved to MemberOf Next, and Maester fails it'
            $item['MT.1197'].reason | Should -Be 'planned'
            $item['MT.1197'].note | Should -Match 'GV-014'
        }
    }

    It 'covers the Maester tests on access packages, nested groups, exposure management, unused roles and linked accounts, one check each' {
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            foreach ($pair in @('MT.1025', 'ID-062'), @('MT.1030', 'ID-081'), @('MT.1031', 'ID-085'), @('MT.1081', 'ID-003'), @('MT.1085', 'EP-043'), @('MT.1086', 'EP-056'), @('MT.1087', 'EP-041'), @('MT.1089', 'EP-042'), @('MT.1107', 'GV-015'), @('MT.1109', 'GV-016'), @('MT.1110', 'GV-017'), @('MT.1112', 'ID-082'), @('MT.1189', 'NET-026'), @('MT.1192', 'NET-027')) { $item[$pair[0]].checks | Should -Be @($pair[1]) }
        }
    }

    It 'files each Maester test that never fails, is broken, or fails a tenant for the safer setting, as judging nothing' {
        # Read against Maester 3.0.0's code. A check filed under one of these would promise nothing: the test passes
        # whatever the tenant does, fails on a scoring error whatever the policies say, or asks for the open value.
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            $never = 'AD-CFG-22', 'AD-DCOMP-06', 'AD-GPOREP-07', 'AD-GPOREP-08', 'MT.1196'
            foreach ($id in $never) {
                $item[$id].checks.Count | Should -Be 0 -Because "$id never fails"
                $item[$id].reason | Should -Be 'outOfScope' -Because "$id never fails, so no check can be planned for it"
                $item[$id].note | Should -Match '^Maester''s test never fails' -Because "the note on $id says so"
            }
            # 07 and 08 still look for the reports as a property and miss the key GPOReports, so they never fail.
            foreach ($id in 'AD-GPOREP-07', 'AD-GPOREP-08') { $item[$id].note | Should -Match 'GPOReports' -Because "the note on $id names the key the test misses" }
            # Up to 2.3.0 these missed the reports too and never failed. From 3.0.0 they read the key and fail on a
            # missing entry, which grants nobody more access: upkeep, judged by no check.
            foreach ($id in 'AD-GPOREP-01', 'AD-GPOREP-02', 'AD-GPOREP-03', 'AD-GPOREP-04', 'AD-GPOREP-05', 'AD-GPOREP-06', 'AD-GPOREP-09') {
                $item[$id].checks.Count | Should -Be 0
                $item[$id].reason | Should -Be 'outOfScope'
                $item[$id].note | Should -Match '^From Maester 3\.0 the test fails' -Because "the note on $id says what 3.0.0 fails, not what 2.3.0 missed"
                $item[$id].note | Should -Not -Match 'never fails'
            }
            # These fail any domain that two or more rules name, through a scoring error, and pass the rest.
            foreach ($id in 'ORCA.230', 'ORCA.231', 'ORCA.232') {
                $item[$id].checks.Count | Should -Be 0 -Because "$id judges nothing a check could hold"
                $item[$id].reason | Should -Be 'outOfScope'
                $item[$id].note | Should -Match '^Maester''s test is broken' -Because "the note on $id says so"
                $item[$id].note | Should -Match 'Informational' -Because "the note on $id names the level the enum lacks"
            }
            foreach ($id in 'ORCA.226', 'ORCA.227') { $item[$id].note | Should -Match 'two or more enabled rules' -Because "$id fails on the same scoring error, which a check covering it would have to match" }
            $item['EIDSCA.ST09'].reason | Should -Be 'outOfScope'
            $item['EIDSCA.ST09'].note | Should -Match 'AllowGuestsToAccessGroups'
            $item['MT.1190'].reason | Should -Be 'noReadApi' -Because 'Microsoft lists only Directory.ReadWrite.All for reading a connector group'
            $item['MT.1190'].note | Should -Match 'Directory\.ReadWrite\.All'
        }
    }

    It 'says once in the <_> notice that a covered or not applicable answer is not a pass' -ForEach 'maester', 'zero-trust-assessment' {
        InModuleScope TenantKeep.Posture -Parameters @{ Name = $_ } {
            param($Name)
            $notice = [string](Import-PostureCheckCatalog).references[$Name]['notice']
            [regex]::Matches($notice, 'Covered by <vendor>').Count | Should -Be 1
            $notice | Should -Match 'neither is a pass'
            $notice | Should -Not -Match ([char]0x2014)
        }
    }

    It 'says in the Maester notice which tests of a platform or licence the tenant lacks are out of scope, and that others count as covered' {
        InModuleScope TenantKeep.Posture {
            $catalog = Import-PostureCheckCatalog
            $doc = $catalog.references['maester']
            $doc['notice'] | Should -Match ([regex]::Escape('By decision, four tests that Maester fails whether or not the tenant has the platform or the licence they are about are out of scope (MT.1176, MT.1179, MT.1180 and MT.1217).'))
            $doc['notice'] | Should -Match ([regex]::Escape('Other tests of the same shape count as covered, with the check not applicable, or giving no answer, where the platform or the licence is absent.'))
            $byDesign = @($doc['notCovered'].get_Keys() | Where-Object { $doc['notCovered'][$_]['note'] -match 'not applicable, by design' } | Sort-Object)
            $byDesign | Should -Be @('MT.1176', 'MT.1179', 'MT.1180', 'MT.1217') -Because 'the notice names all of them'
            foreach ($id in $byDesign) { $doc['notCovered'][$id]['reason'] | Should -Be 'outOfScope' }
            $items = @{}
            foreach ($i in @((Get-PostureReferenceCoverage -Catalog $catalog | Where-Object { $_.name -eq 'maester' }).items)) { $items[$i.id] = $i }
            foreach ($pair in @('MT.1123', 'EP-002'), @('MT.1177', 'EP-004')) {
                $items[$pair[0]].checks | Should -Be @($pair[1]) -Because "$($pair[0]) is one of the same shape that counts as covered"
                @($catalog.checks | Where-Object { $_['id'] -eq $pair[1] })[0]['applicableWhen']['platforms'] | Should -Not -BeNullOrEmpty -Because "$($pair[1]) is not applicable without its platform"
            }
            # From 3.0.0 Maester stops counting a macOS policy whose only assignment excludes a group, and EP-016 still
            # counts one, so EP-016 can pass a tenant MT.1214 and MT.1215 fail: both are planned, not covered.
            foreach ($id in 'MT.1214', 'MT.1215') {
                $items[$id].checks.Count | Should -Be 0 -Because "EP-016 counts a policy assigned only to an excluded group, which $id does not"
                $items[$id].reason | Should -Be 'planned'
                $items[$id].note | Should -Match 'EP-016' -Because "the note on $id names the check and the difference"
                $items[$id].note | Should -Match 'excludes a group'
            }
        }
    }

    It 'says in the Zero Trust notice that tests of a platform the tenant lacks count as covered' {
        InModuleScope TenantKeep.Posture {
            $doc = (Import-PostureCheckCatalog).references['zero-trust-assessment']
            $doc['notice'] | Should -Match ([regex]::Escape("Some of Microsoft's tests fail a tenant that has no device of the platform, where the check is not applicable; such tests count as covered."))
            $doc['notCovered'].get_Keys() | Should -Not -Contain '24784' -Because 'EP-035 covers it, gated on Macs'
            @($doc['notCovered'].get_Keys() | Where-Object { $doc['notCovered'][$_]['note'] -match 'not applicable, by design' }).Count | Should -Be 0
        }
    }

    It 'files the Maester tests that fail a tenant without the platform or licence as out of scope, and keeps the readings that differ planned' {
        # Decision M6: these checks are not applicable, by design, on a tenant without Windows devices, Mac enrolment or
        # Copilot, where Maester still fails the test, so a check filed under one could not fail every tenant it fails.
        # Decisions M7 and M8: the checks planned for MT.1058, ORCA.226 and ORCA.227 accept more than Maester does,
        # so the tests stay planned and their notes say what.
        InModuleScope TenantKeep.Posture {
            $maester = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0]
            $item = @{}
            foreach ($i in @($maester.items)) { $item[$i.id] = $i }
            $gate = [ordered]@{ 'MT.1179' = 'Windows devices'; 'MT.1180' = 'Windows devices'; 'MT.1217' = 'Mac enrolment'; 'MT.1176' = 'Copilot licence' }
            foreach ($id in @($gate.get_Keys())) {
                $item[$id].reason | Should -Be 'outOfScope' -Because "$id fails a tenant without $($gate[$id])"
                $item[$id].note | Should -Match ([regex]::Escape($gate[$id])) -Because "the note on $id names what the check needs"
                $item[$id].note | Should -Match 'not applicable'
            }
            $item['MT.1058'].reason | Should -Be 'planned'
            $item['MT.1058'].note | Should -Match 'RBAC for Applications'
            foreach ($id in 'ORCA.226', 'ORCA.227') {
                $item[$id].reason | Should -Be 'planned'
                $item[$id].note | Should -Match 'built-in protection policy' -Because "EM-002's reading counts it, and Maester's does not ($id)"
                $item[$id].note | Should -Match 'no domains' -Because "EM-002 reads a preset rule with no domains as everyone ($id)"
            }
        }
    }

    It 'names, in a Maester note that says something is collected, evidence a collector writes' {
        # The second review found Maester notes saying "already collected" of data no collector read (D26). Each of these
        # was checked against the collectors: the note names the files by name, and each is one a collector or the
        # Conditional Access snapshot writes.
        $writers = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private') -Filter 'Invoke-Posture*Collection.ps1') + @(Get-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Public' 'Export-PostureCaSnapshot.ps1')) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'collectors') -Recurse -Filter '*.ps1')
        $sources = @($writers | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $maester = InModuleScope TenantKeep.Posture { @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'maester' })[0] }
        # EIDSCA.AP07, AS04 and AV01 left the list when ID-021 and AU-015 came to cover them, each with a violation fixture.
        # MT.1014, MT.1027, MT.1050 and MT.1051 left it too, for CA-037, ID-043, ID-078 and ID-079.
        $checked = 'MT.1033', 'MT.1034', 'MT.1011', 'MT.1005', 'MT.1028'
        foreach ($id in $checked) {
            $item = @($maester.items | Where-Object { $_.id -eq $id })[0]
            $item.reason | Should -Be 'planned' -Because 'this step changes no mapping'
            $item.note | Should -Match 'collected \(' -Because "the note on $id says what is collected by its file name"
        }
        $claims = @($maester.items | Where-Object { $_.note -match 'already collected' -or ($_.note -match '\b(is|are) collected\b' -and $_.note -notmatch 'collected \(') })
        $claims | ForEach-Object { $_.id } | Should -BeNullOrEmpty -Because 'a Maester note that says something is collected names the files'
        foreach ($item in @($maester.items | Where-Object { $_.note -match 'collected \(' })) {
            $named = @([regex]::Matches($item.note, 'collected \(([^)]*)\)') | ForEach-Object { [regex]::Matches($_.Groups[1].Value, '([a-z0-9][a-z0-9-]*)\.json') } | ForEach-Object { $_.Groups[1].Value })
            $named.Count | Should -BeGreaterThan 0 -Because "the note on $($item.id) names each collected file"
            foreach ($n in $named) { $sources | Should -Match "['""]$([regex]::Escape($n))['""]" -Because "$($item.id) names $n.json as collected, so a collector writes it" }
        }
    }

    It 'accounts for every test of Microsoft''s Zero Trust Assessment' {
        InModuleScope TenantKeep.Posture {
            $zta = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
            $zta.version | Should -Be '3.1.0'
            $zta.counts.total | Should -Be 364
            $zta.counts.covered | Should -Be 190 -Because 'a covered test is one whose checks fail when it fails (the violation fixtures below); read against release 3.1.0, the rest of the 202 once named are weak, placeholders or never fail. Change this number and the changelog says why'
            $item = @{}
            foreach ($i in @($zta.items)) { $item[$i.id] = $i }
            $item['21808'].checks | Should -Be @('CA-016')
            foreach ($pair in @('41019', 'EP-052'), @('41022', 'EP-053'), @('41041', 'EP-054')) { $item[$pair[0]].checks | Should -Be @($pair[1]) }
            $item['41045'].reason | Should -Be 'planned' -Because 'EP-055 leaves out the excluded and transient devices Microsoft counts'
            $item['41045'].note | Should -Match 'EP-055'
            $item['41061'].reason | Should -Be 'planned' -Because 'it fails an incident minutes old, and one automation resolved'
            $item['41061'].note | Should -Match 'EP-025.*EP-038'
            foreach ($pair in @('21777', 'ID-074'), @('21823', 'ID-075'), @('21837', 'DEV-044'), @('21858', 'ID-012'), @('21868', 'ID-076'), @('21929', 'GV-013'), @('21953', 'DEV-045'), @('24546', 'DEV-046'), @('25401', 'ID-077')) { $item[$pair[0]].checks | Should -Be @($pair[1]) }
            $item['21796'].reason | Should -Be 'planned' -Because 'CA-001 passes the two legacy client types blocked by two policies, and Microsoft asks for one policy that blocks both'
            $item['21796'].note | Should -Match 'one enabled policy for all users that blocks both'
            $item['41033'].reason | Should -Be 'planned' -Because 'EM-003 and EM-004 judge a few of the anti-phishing settings Microsoft judges'
            foreach ($pair in @('41031', 'EM-037.*custom quarantine policy'), @('41034', 'EM-034.*preset covers everyone'), @('35026', 'sensitivity labels'), @('35029', 'DLP|auto-labelling')) {
                $item[$pair[0]].reason | Should -Be 'planned' -Because "covering $($pair[0]) would fail a sound setup"
                $item[$pair[0]].note | Should -Match $pair[1]
            }
            foreach ($pair in @('21814', 'ID-003'), @('21817', 'ID-006'), @('21818', 'ID-083'), @('61014', 'ID-047')) { $item[$pair[0]].checks | Should -Be @($pair[1]) }
        }
    }

    It 'covers the Microsoft Sentinel tests a check fails with, and leaves the ones that fail a sound tenant planned' {
        InModuleScope TenantKeep.Posture {
            $zta = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
            $item = @{}
            foreach ($i in @($zta.items)) { $item[$i.id] = $i }
            foreach ($pair in @('61002', 'AZ-057'), @('61016', 'AZ-058'), @('61018', 'AZ-059'), @('61024', 'AZ-027')) { $item[$pair[0]].checks | Should -Be @($pair[1]) }
            foreach ($id in '25419', '25420', '41201', '41203', '41214', '61017', '61021', '61023') { $item[$id].reason | Should -Be 'planned' -Because $id }
            $item['25419'].note | Should -Match 'two settings to the same workspace'
            $item['41214'].note | Should -Match 'generated playbook'
        }
    }

    It 'files each Zero Trust Assessment placeholder as judging nothing, with no check naming it' {
        # In release 3.1.0 these tests are always skipped as under construction (Add-ZtTestResultDetail -SkippedBecause
        # UnderConstruction, with nothing before it that reads the tenant), so no tenant fails one and none can be covered.
        $placeholders = '21778', '21779', '21781', '21789', '21795', '21798', '21800', '21821', '21831', '21832', '21833', '21834', '21843', '21851', '21854',
        '21855', '21857', '21859', '21864', '21870', '21876', '21881', '21882', '21887', '21890', '21891', '21893', '21894', '21895', '21897', '21898', '21899',
        '21912', '21983', '21984', '21985', '22072'
        InModuleScope TenantKeep.Posture -Parameters @{ Placeholders = $placeholders } {
            param($Placeholders)
            $zta = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
            @($Placeholders).Count | Should -Be 37
            foreach ($id in $Placeholders) {
                $item = @($zta.items | Where-Object { $_.id -eq $id })[0]
                $item.checks.Count | Should -Be 0 -Because "$id judges nothing"
                $item.reason | Should -Be 'outOfScope' -Because "$id is a placeholder, not a test a check is planned for"
                $item.note | Should -Match '^Microsoft''s test is a placeholder in release 3\.1\.0' -Because "the note on $id says so"
            }
            @($zta.items | Where-Object { $_.note -match 'placeholder' -and $_.id -notin $Placeholders }) | Should -BeNullOrEmpty -Because 'only the tests that are placeholders upstream are called one'
        }
    }

    It 'files each Zero Trust Assessment test that never fails as judging nothing' {
        # These four report Investigate wherever they do not pass (Add-ZtTestResultDetail gets CustomStatus Investigate
        # whenever Status is false), so no tenant fails one, and a check filed under one would promise nothing.
        InModuleScope TenantKeep.Posture {
            $zta = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
            foreach ($id in '21774', '21896', '21964', '41202') {
                $item = @($zta.items | Where-Object { $_.id -eq $id })[0]
                $item.checks.Count | Should -Be 0 -Because "$id never fails"
                $item.reason | Should -Be 'outOfScope'
                $item.note | Should -Match '^Microsoft''s test never fails: where it does not pass it reports Investigate'
            }
        }
    }

    It 'leaves 21879 planned, since it reads from v1.0 what only beta has and so fails nobody, and says what GV-020 judges' {
        InModuleScope TenantKeep.Posture {
            $zta = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
            $item = @($zta.items | Where-Object { $_.id -eq '21879' })[0]
            $item.checks.Count | Should -Be 0
            $item.reason | Should -Be 'planned'
            $item.note | Should -Match 'fails nobody \(verify\)'
            $item.note | Should -Match 'GV-020 judges'
        }
    }

    It 'names, in a Zero Trust Assessment note that says something is collected, evidence a collector writes' {
        # The second review found Maester notes saying "already collected" of data no collector read. Here every file a
        # note names as collected is one a collector, or the Conditional Access snapshot, writes: its name is quoted in
        # one of them (a name with * is a family of files whose name the collector builds, matched up to the *).
        $writers = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private') -Filter 'Invoke-Posture*Collection.ps1') + @(Get-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Public' 'Export-PostureCaSnapshot.ps1')) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'collectors') -Recurse -Filter '*.ps1')
        $sources = @($writers | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $zta = InModuleScope TenantKeep.Posture { @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0] }
        $claims = @($zta.items | Where-Object { $_.note -match 'collected \(' })
        $claims.Count | Should -BeGreaterThan 20 -Because 'a sanity floor: the count falls as planned tests with such a note become covered'
        foreach ($item in $claims) {
            $named = @([regex]::Matches($item.note, 'collected \(([^)]*)\)') | ForEach-Object { [regex]::Matches($_.Groups[1].Value, '([a-z0-9][a-z0-9-]*)(\*)?\.json') } | ForEach-Object { @{ name = $_.Groups[1].Value; family = $_.Groups[2].Success } })
            $named.Count | Should -BeGreaterThan 0 -Because "the note on $($item.id) says what is collected by its file name"
            foreach ($n in $named) {
                $quoted = $(if ($n.family) { "['""]$([regex]::Escape($n.name))" } else { "['""]$([regex]::Escape($n.name))['""]" })
                $sources | Should -Match $quoted -Because "$($item.id) names $($n.name).json as collected, so a collector writes it"
            }
        }
    }

    It 'says, for each Zero Trust Assessment test whose data no collector reads, that it is not read' {
        # Each of these needs a request no collector makes (decision D5: no new request, no new permission), so it stays
        # planned, its note says no collector reads it, and none does. A collector that starts to makes the test due a check.
        $needs = [ordered]@{
            '21780' = 'directory/recommendations'; '21866' = 'directory/recommendations'; '22124' = 'directory/recommendations'
            '21810' = 'RscConfiguration'
            '21862' = 'servicePrincipalRiskDetections'; '22659' = 'servicePrincipalRiskDetections'
            '21822' = 'B2BManagementPolicy'; '21874' = 'B2BManagementPolicy'; '21886' = 'synchronization/templates'
            '24794' = 'termsAndConditions'; '35007' = 'IrmEnabled'
            '35009' = 'Get-PolicyConfig'; '35011' = 'Get-AipService'; '35022' = 'Get-SensitiveInformationScan'; '35023' = 'Get-OcrConfiguration'
            '35026' = 'SimplifiedClientAccessEnabled'; '35027' = 'Get-OMEConfiguration'
            '35033' = 'Get-DlpSensitiveInformationType'; '35034' = 'Get-DlpEdmSchema'; '35040' = 'Get-FeatureConfiguration'
            '41203' = 'dataConnectorDefinitions'
        }
        InModuleScope TenantKeep.Posture -Parameters @{ Needs = $needs } {
            param($Needs)
            $zta = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
            foreach ($id in @($Needs.get_Keys())) {
                $item = @($zta.items | Where-Object { $_.id -eq $id })[0]
                $item.reason | Should -Be 'planned' -Because "$id needs a read no collector makes"
                $item.note | Should -Not -Match 'already collected' -Because "the data $id needs is not collected"
                $item.note | Should -Match 'no collector reads' -Because "the note on $id says the read is not made"
            }
        }
        # Every file a run reads the tenant from: the collectors, the Conditional Access snapshot (which also reads the
        # authentication contexts) and the two Windows collectors.
        $collectors = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private') -Filter 'Invoke-Posture*Collection.ps1') + @(Get-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Public' 'Export-PostureCaSnapshot.ps1')) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'collectors') -Recurse -Filter '*.ps1')
        $collectors.Count | Should -BeGreaterThan 5
        foreach ($name in @($needs.get_Values() | Sort-Object -Unique)) {
            @($collectors | Select-String -SimpleMatch $name).Count | Should -Be 0 -Because "a collector that reads $name makes its Zero Trust Assessment test due a check"
        }
    }

    It 'knows every Secure Score action a check names, and counts the rest as shown from Microsoft''s own evaluation' {
        InModuleScope TenantKeep.Posture {
            $score = @(Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) | Where-Object { $_.name -eq 'secure-score' })[0]
            $score.counts.total | Should -BeGreaterOrEqual 461 -Because 'the list only grows: a tenant adds the actions for its products'
            $score.counts.covered | Should -BeGreaterOrEqual 103
            $score.counts.covered + $score.counts.passThrough | Should -Be $score.counts.total -Because 'an action with no check still reaches the report, so it needs no reason'
            @($score.items | Where-Object { $_.id -eq 'BlockLegacyAuthentication' })[0].checks | Should -Be @('CA-001')
            $catalog = @{
                checks     = @([ordered]@{ id = 'AA-001'; frameworks = @{}; references = @{ secureScore = @('RealAction', 'DLPEnabled') } })
                references = [ordered]@{ 'secure-score' = @{ name = 'secure-score'; title = 't'; version = '1'; source = ''; passThrough = $true; checkKeys = @{ reference = 'secureScore' }; items = [ordered]@{ RealAction = 'one'; OtherAction = 'two' }; notCovered = @{} } }
            }
            $r = @(Get-PostureReferenceCoverage -Catalog $catalog)[0]
            $r.counts.covered | Should -Be 1
            $r.counts.passThrough | Should -Be 1
            @($r.problems) | Should -Be @('AA-001 names DLPEnabled, which secure-score 1 does not have') -Because 'an id written from memory that Microsoft does not have is the mistake this catches'
        }
    }

    It 'reports each kind of problem by name' {
        InModuleScope TenantKeep.Posture {
            $catalog = @{
                checks     = @(
                    [ordered]@{ id = 'AA-001'; frameworks = @{ 'made-up' = 'R.1' } }
                    [ordered]@{ id = 'AA-002'; frameworks = @{ 'made-up' = '' }; references = @{ madeUp = @('R.2', 'R.9') } }
                    [ordered]@{ id = 'AA-003'; frameworks = @{}; references = @{ madeUp = @('R.3') } }
                    [ordered]@{ id = 'ZZ-900'; custom = $true; frameworks = @{ 'made-up' = 'R.5' } }
                )
                references = [ordered]@{
                    'made-up' = @{
                        name = 'made-up'; title = 'A made-up reference'; version = '1'; source = ''; checkKeys = @{ framework = 'made-up'; reference = 'madeUp' }
                        items = [ordered]@{ 'R.1' = 'one'; 'R.2' = 'two'; 'R.3' = 'three'; 'R.4' = 'four'; 'R.5' = 'five'; 'R.6' = 'six'; 'R.7' = 'seven'; 'R.8' = 'eight' }
                        notCovered = [ordered]@{
                            'R.3' = @{ reason = 'planned'; note = 'Also named by a check.' }
                            'R.4' = @{ reason = 'noReadApi'; note = 'Portal only.' }
                            'R.6' = @{ reason = 'someday'; note = 'x' }
                            'R.7' = @{ reason = 'planned'; note = ' ' }
                            'R.8' = @{ reason = 'outOfScope'; note = 'Not for these tenants.' }
                            'R.0' = @{ reason = 'planned'; note = 'Not in the reference.' }
                        }
                    }
                }
            }
            $r = @(Get-PostureReferenceCoverage -Catalog $catalog)[0]
            $r.counts.total | Should -Be 8
            $r.counts.covered | Should -Be 2 -Because 'R.1 and R.2; R.3 is in dispute and a custom check does not count'
            $r.counts.noReadApi | Should -Be 1
            $r.counts.outOfScope | Should -Be 1
            $r.counts.planned | Should -Be 0
            $text = $r.problems -join "`n"
            $text | Should -Match 'AA-002 names R\.9, which made-up 1 does not have'
            $text | Should -Match 'R\.3 is named by AA-003 and also listed as not covered'
            $text | Should -Match 'R\.5 has no check and no reason'
            $text | Should -Match "R\.6 has the reason 'someday'"
            $text | Should -Match 'R\.7 is not covered and its note is empty'
            $text | Should -Match 'notCovered lists R\.0'
            @($r.problems).Count | Should -Be 6
            @(Get-PostureReferenceCoverage -Catalog @{ checks = @() }).Count | Should -Be 0
        }
    }

    It 'refuses a reference file without its name, items or check keys' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'bad-reference'
            New-Item -ItemType Directory -Path (Join-Path $dir 'references') -Force | Out-Null
            '{ "domain": "identity", "checks": [] }' | Set-Content (Join-Path $dir 'identity.json')
            '{ "name": "x", "items": [] }' | Set-Content (Join-Path $dir 'references' 'x.json')
            { Import-PostureCheckCatalog -Path $dir } | Should -Throw '*needs name, items and checkKeys*'
        }
    }
}

Describe 'A covered reference item fails its checks when it fails' {
    # "Covered" means more than a check naming the item: break the item on purpose in the demo tenant's evidence and
    # every check that names it fails. Each covered CISA SCuBA policy has a violation fixture, so does each covered
    # Zero Trust Assessment test but those on the written list in BeforeDiscovery, and so does each Maester test that
    # has one so far. A Zero Trust Assessment test is covered only when no tenant fails it and passes its checks, as
    # the test reads the tenant in release 3.1.0; where the check's licence or the profile leaves the tenant out, or
    # its evidence is missing, it gives no answer, never a pass. A fixture is the smallest change that breaks the item, made to a base that
    # first brings the demo tenant up to every item (tests/Fixtures/ReferenceViolationFixture.ps1).
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Fixtures' 'ReferenceViolationFixture.ps1')
        $script:FixtureRoot = Join-Path $PSScriptRoot 'Fixtures' 'reference-violations'
        $script:FixtureBaseline = @{ 'cisa-scuba' = 'cisa-scuba'; maester = 'standard'; 'zero-trust-assessment' = 'standard' }
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
        . (Join-Path $PSScriptRoot 'Fixtures' 'SharedCatalog.ps1')
        $catalog = $script:SharedCatalog
        $script:CheckDomain = @{}
        foreach ($c in @($catalog.checks)) { $script:CheckDomain[[string]$c['id']] = [string]$c['domain'] }
        $script:Coverage = InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $catalog } { param($Catalog) Get-PostureReferenceCoverage -Catalog $Catalog }

        # One base run folder per reference: the demo tenant, then the reference's base.json.
        $script:BaseRun = @{}
        foreach ($name in @($script:FixtureBaseline.get_Keys())) {
            $basePath = Join-Path $script:FixtureRoot $name 'base.json'
            if (-not (Test-Path -LiteralPath $basePath)) { continue }
            # A base says which half of the demo it starts from: the cloud-only tenant, or with "demo": "hybrid" the same
            # tenant synced from an Active Directory domain, for the items that read Active Directory.
            $base = Read-ReferenceViolationFixture -Path $basePath
            $demo = $(if ($base.Contains('demo')) { [string]$base['demo'] } else { 'cloud' })
            if ($demo -notin 'cloud', 'hybrid') { throw "$name/base.json names demo '$demo'; expected cloud or hybrid." }
            $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive "base-$name") -Hybrid:($demo -eq 'hybrid')
            Set-ReferenceViolationEdit -RunFolder $made.Path -Fixture $base -Name "$name/base.json" -Confirm:$false
            $script:BaseRun[$name] = $made.Path
        }
        # A copy of a base run for one fixture. Copy-Item takes seconds for the same two hundred files.
        $script:CopyRun = {
            param([string] $From, [string] $To)
            foreach ($d in @($From) + @([System.IO.Directory]::EnumerateDirectories($From, '*', 'AllDirectories'))) { $null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::Combine($To, [System.IO.Path]::GetRelativePath($From, $d))) }
            foreach ($f in [System.IO.Directory]::EnumerateFiles($From, '*', 'AllDirectories')) { [System.IO.File]::Copy($f, [System.IO.Path]::Combine($To, [System.IO.Path]::GetRelativePath($From, $f))) }
        }
        $script:Evaluate = {
            param([string] $Run, [string] $Reference, [string[]] $Checks)
            $domains = @($Checks | ForEach-Object { $script:CheckDomain[$_] } | Sort-Object -Unique)
            $out = Invoke-PostureChecks -Evidence (Join-Path $Run 'evidence') -ProfilePath (Join-Path $Run 'client' 'profile.json') -Baseline $script:FixtureBaseline[$Reference] -Domain $domains -OutputPath (Join-Path $Run 'logs') -PassThru
            $status = @{}
            foreach ($r in @($out.results)) { $status[[string]$r['id']] = $r }
            $status
        }
    }

    AfterAll {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        & $script:AssertCatalogUnchanged
    }

    It 'has a fixture only for an item a check covers' {
        $known = @{}
        foreach ($reference in @($script:Coverage)) { foreach ($item in @($reference.items | Where-Object { $_.checks.Count -gt 0 })) { $known["$($reference.name)/$($item.id)"] = $true } }
        # A second case of an item is named <item id>__<case>.json.
        $stray = @(Get-ChildItem -LiteralPath $script:FixtureRoot -Recurse -Filter '*.json' | Where-Object { $_.Name -ne 'base.json' } | ForEach-Object { "$($_.Directory.Name)/$(($_.BaseName -split '__', 2)[0])" } | Where-Object { -not $known.ContainsKey($_) })
        $stray | Should -BeNullOrEmpty -Because 'a fixture for an item no check names any more, or for a reference this test does not run, tests nothing'
    }

    It 'starts the Maester fixtures from the demo''s hybrid half, so an Active Directory item can have one' {
        $script:BaseRun.ContainsKey('maester') | Should -BeTrue
        $run = $script:BaseRun['maester']
        (Get-Content -Raw (Join-Path $run 'client' 'profile.json') | ConvertFrom-Json).identityModel | Should -BeLike 'hybrid-*'
        Test-Path -LiteralPath (Join-Path $run 'evidence' 'ad-01-forest-domain.json') | Should -BeTrue -Because 'the Windows AD collector''s files are in the hybrid half'
        (Get-Content -Raw (Join-Path $run 'evidence' '01-onprem-sync-features.json') | ConvertFrom-Json -AsHashtable)['features'].Contains('allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled') | Should -BeTrue
    }

    It 'starts from a base where every check a fixture judges passes' {
        foreach ($name in @($script:BaseRun.get_Keys())) {
            $judged = @(Get-ChildItem -LiteralPath (Join-Path $script:FixtureRoot $name) -Filter '*.json' | Where-Object { $_.Name -ne 'base.json' } | ForEach-Object {
                    $id = ($_.BaseName -split '__', 2)[0]
                    @(@($script:Coverage | Where-Object { $_.name -eq $name })[0].items | Where-Object { $_.id -eq $id })[0].checks
                } | Sort-Object -Unique)
            $status = & $script:Evaluate $script:BaseRun[$name] $name $judged
            $notPassing = @($judged | Where-Object { -not $status.ContainsKey($_) -or $status[$_]['status'] -ne 'pass' } | ForEach-Object { "$_ is $(if ($status.ContainsKey($_)) { "$($status[$_]['status']): $($status[$_]['reason'])" } else { 'not in the baseline' })" })
            $notPassing | Should -BeNullOrEmpty -Because "$name/base.json brings the demo tenant up to every item, so that a fixture's fail is its own doing"
        }
    }

    It 'fails <CheckList> when <Reference> <Id> is broken<Case>' -ForEach $script:ViolationCases {
        Test-Path -LiteralPath $File | Should -BeTrue -Because "a covered item has a violation fixture: tests/Fixtures/reference-violations/$Reference/$Id.json"
        $script:BaseRun.ContainsKey($Reference) | Should -BeTrue -Because "the fixtures of $Reference start from tests/Fixtures/reference-violations/$Reference/base.json"
        $fixture = Read-ReferenceViolationFixture -Path $File
        [string]$fixture['item'] | Should -Be $Id
        $run = Join-Path $TestDrive "$Reference-$([System.IO.Path]::GetFileNameWithoutExtension($File))"
        & $script:CopyRun $script:BaseRun[$Reference] $run
        Set-ReferenceViolationEdit -RunFolder $run -Fixture $fixture -Name "$Reference/$(Split-Path -Leaf $File)" -Confirm:$false
        $status = & $script:Evaluate $run $Reference $Checks
        $notFailing = @($Checks | Where-Object { -not $status.ContainsKey($_) -or $status[$_]['status'] -ne 'fail' } | ForEach-Object { "$_ is $(if ($status.ContainsKey($_)) { "$($status[$_]['status']) $($status[$_]['reason'])".Trim() } else { 'not in the baseline' })" })
        $notFailing | Should -BeNullOrEmpty -Because "$($fixture['breaks']) A check that names $Id and still passes holds a lower bar than the item"
    }

    It 'breaks MS.SECURITYSUITE.3.1 where ScubaGear looks, so ScubaGear fails the fixture too' {
        # ScubaGear v2.0.0 (SecuritySuiteConfig.rego, MS.SECURITYSUITE.3.1v1) counts every rule that is not disabled
        # in a policy that is on with Mode Enable, whether or not it blocks, and fails the policy only for a type no
        # such rule names. A fixture that leaves a type in a rule that only reports breaks PV-014's bar, not
        # ScubaGear's, so it would not show that PV-014 fails where the item fails.
        $run = Join-Path $TestDrive 'cisa-scuba-ss31-scubagear'
        & $script:CopyRun $script:BaseRun['cisa-scuba'] $run
        Set-ReferenceViolationEdit -RunFolder $run -Fixture (Read-ReferenceViolationFixture -Path (Join-Path $script:FixtureRoot 'cisa-scuba' 'MS.SECURITYSUITE.3.1v1.json')) -Name 'cisa-scuba/MS.SECURITYSUITE.3.1v1.json' -Confirm:$false
        $policies = @(Get-Content -Raw (Join-Path $run 'evidence' 'pv-02-dlp-policies.json') | ConvertFrom-Json -AsHashtable)
        $enforced = @($policies | Where-Object { $_['Enabled'] -eq $true -and $_['Mode'] -eq 'Enable' } | ForEach-Object { [string]$_['Name'] })
        $counted = @(Get-Content -Raw (Join-Path $run 'evidence' 'pv-02-dlp-rules.json') | ConvertFrom-Json -AsHashtable | Where-Object { $_['Disabled'] -eq $false -and [string]$_['ParentPolicyName'] -in $enforced })
        $counted.Count | Should -BeGreaterThan 0 -Because 'with no rule counted, every type would be missing and the test would pass without showing anything'
        $named = @($counted | ForEach-Object { @($_['SensitiveInformationTypes']) | ForEach-Object { [string]$_['Name'] } } | Sort-Object -Unique)
        $named.Count | Should -BeGreaterThan 0 -Because 'a counted rule that names no type would leave every type missing as well'
        $missing = @('U.S. Social Security Number (SSN)', 'U.S. Individual Taxpayer Identification Number (ITIN)', 'Credit Card Number' | Where-Object { $_ -notin $named })
        $missing | Should -Not -BeNullOrEmpty -Because 'ScubaGear passes 3.1 when every type is named by some rule of an enforced policy, blocking or not'
    }

    It 'owes Zero Trust Assessment <Id> a fixture: it is covered and has none yet' -ForEach $script:ZeroTrustPendingCases {
        $Covered | Should -BeTrue -Because "an id on the list of tests owed a fixture is one a check covers ($Id)"
        Test-Path -LiteralPath $File | Should -BeFalse -Because "$Id has its fixture now, so it comes off the list in BeforeDiscovery"
    }

    It 'keeps the Maester tests with a fixture at or above the floor' {
        @(Get-ChildItem -LiteralPath (Join-Path $script:FixtureRoot 'maester') -Filter '*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'base.json' }).Count | Should -BeGreaterOrEqual 95 -Because 'the number only rises while a test stays covered (MT.1036 left when it was refiled, MT.1078 when ID-071 took the reading of Microsoft''s owners page, AD-DCOMP-06 and its two when Maester 3.0.0 stopped failing it): AD-DC-02, AD-DC-04, AD-KRBTGT-03, AD-PWDPOL-05, AD-TRUST-04 (two readings), EIDSCA.AP04, EIDSCA.AP07, EIDSCA.AP12, EIDSCA.AS04, EIDSCA.AV01, MT.1002, MT.1006, MT.1007, MT.1008 (two readings), MT.1009, MT.1010, MT.1014 (five readings), MT.1016, MT.1017 (two readings), MT.1020, MT.1021, MT.1025, MT.1027, MT.1030, MT.1031, MT.1035 (two readings), MT.1037, MT.1041, MT.1044, MT.1050 (two readings), MT.1051 (two readings), MT.1052 (two readings), MT.1061, MT.1063, MT.1064, MT.1067, MT.1070, MT.1074 (two readings), MT.1081, MT.1083, MT.1084, MT.1085, MT.1086, MT.1087, MT.1089, MT.1090, MT.1091, MT.1094, MT.1095 (two readings), MT.1100, MT.1101, MT.1102, MT.1103, MT.1105, MT.1107 (three readings), MT.1109 (seven readings), MT.1110, MT.1112, MT.1147, MT.1183, MT.1185, MT.1189, MT.1192, MT.1193, ORCA.104, ORCA.107 (two readings), ORCA.110, ORCA.118.4, ORCA.124, ORCA.239, ORCA.242 and ORCA.243 (two readings) have theirs, the rest follow over the next releases'
    }
}

Describe 'The violation fixture helper' {
    # An edit that changes nothing would let a fixture pass without breaking what it says it breaks, so the helper
    # refuses every edit that does not find what it changes.
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Fixtures' 'ReferenceViolationFixture.ps1')
        $script:Run = Join-Path $TestDrive 'helper'
        $script:Reset = {
            New-Item -ItemType Directory -Path (Join-Path $script:Run 'evidence') -Force | Out-Null
            '{ "policy": { "state": "on" }, "rows": [ { "name": "a", "on": true }, { "name": "b", "on": false } ] }' | Set-Content (Join-Path $script:Run 'evidence' 'x.json')
        }
        $script:Edit = { param([hashtable] $Edit) Set-ReferenceViolationEdit -RunFolder $script:Run -Fixture @{ edits = @($Edit) } -Name 'test' -Confirm:$false }
        $script:Read = { Get-Content -Raw (Join-Path $script:Run 'evidence' 'x.json') | ConvertFrom-Json -AsHashtable }
    }

    It 'refuses to set a key that is not there unless the edit says add, and to remove one that is not there' {
        & $script:Reset
        { & $script:Edit @{ file = 'evidence/x.json'; path = @('policy', 'stat'); set = 'off' } } | Should -Throw "*'stat' is not there to set*"
        { & $script:Edit @{ file = 'evidence/x.json'; path = @('policy', 'gone'); remove = $true } } | Should -Throw "*'gone' is not there to change*"
        { & $script:Edit @{ file = 'evidence/x.json'; path = @('policy', 'stat'); append = 1 } } | Should -Throw "*'stat' is not there*"
        (& $script:Read).policy.Contains('stat') | Should -BeFalse
        & $script:Edit @{ file = 'evidence/x.json'; path = @('policy', 'mode'); set = 'strict'; add = $true }
        (& $script:Read).policy.mode | Should -Be 'strict'
    }

    It 'refuses a path that matches nothing, and a file the run does not have' {
        & $script:Reset
        { & $script:Edit @{ file = 'evidence/x.json'; path = @('rows', @{ name = 'c' }, 'on'); set = $true } } | Should -Throw '*nothing matches*'
        { & $script:Edit @{ file = 'evidence/x.json'; path = @('rows', 5, 'on'); set = $true } } | Should -Throw '*no element 5*'
        { & $script:Edit @{ file = 'evidence/y.json'; path = @('a'); set = 1 } } | Should -Throw '*not in the run folder*'
    }

    It 'sets, appends and removes what it finds' {
        & $script:Reset
        & $script:Edit @{ file = 'evidence/x.json'; path = @('rows', '*', 'on'); set = $false }
        & $script:Edit @{ file = 'evidence/x.json'; path = @('rows'); append = @{ name = 'c'; on = $true } }
        & $script:Edit @{ file = 'evidence/x.json'; path = @('rows', @{ name = 'a' }); remove = $true }
        $x = & $script:Read
        @($x.rows | ForEach-Object { $_.name }) | Should -Be @('b', 'c')
        @($x.rows | ForEach-Object { $_.on }) | Should -Be @($false, $true)
    }
}

Describe 'build.ps1 -Task MaesterData' {
    # Maester 3.0 moved the exposure management tests (xspm) from a folder of their own under tests into
    # tests/maester/xspm, and gave the tests that run once for each user, recommendation or health issue (MT.1024,
    # MT.1033, MT.1034, MT.1059) a MaesterTest attribute like every other test. The task reads that layout from a
    # copy of build.ps1 and a made-up tests folder, so the reference in the repository is never touched.
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
        $script:Root = Join-Path $TestDrive 'maester-data'
        $script:Tests = Join-Path $TestDrive 'maester-release' 'tests'
        New-Item -ItemType Directory -Path (Join-Path $script:Root 'checks' 'references') -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'build.ps1') -Destination $script:Root
        $test = {
            param([string] $Folder, [string] $Id, [string] $Title, [string] $Extra = '')
            New-Item -ItemType Directory -Path (Join-Path $script:Tests $Folder) -Force | Out-Null
            $body = "function Test-Made$($Id -replace '\W', '') {`n    [MaesterTest(`n        Id = '$Id',`n        Title = '$Title',`n$Extra        Severity = 'High'`n    )]`n    [CmdletBinding()]`n    param()`n    `$true`n}`n"
            Set-Content -LiteralPath (Join-Path $script:Tests $Folder "Test.$Id.ps1") -Value $body
        }
        & $test 'maester/entra' 'MT.9001' 'Made-up Entra test.'
        & $test 'maester/xspm' 'MT.9002' 'Made-up exposure management test.'
        & $test 'maester/entra' 'MT.1024' 'Entra recommendations should be completed.' "        InstanceSource = 'Get-MtEntraRecommendationInstance',`n"
        & $test 'orca' 'ORCA.9003' 'Made-up ORCA test.'
        $script:Reference = [ordered]@{
            name = 'maester'; title = 'Maester tests'; source = 'https://github.com/maester365/maester/tree/3.0.0/tests'; version = '3.0.0'; notice = 'Made up.'
            families = @('maester', 'xspm'); checkKeys = @{ reference = 'maester' }; items = @{ 'MT.0001' = 'Gone' }
            notCovered = [ordered]@{ 'MT.9001' = @{ reason = 'outOfScope'; note = 'Kept as it was.' } }
        }
        $script:File = Join-Path $script:Root 'checks' 'references' 'maester.json'
        $script:Run = {
            $command = "try { & '$((Join-Path $script:Root 'build.ps1') -replace "'", "''")' -Task MaesterData -SkipInstall -MaesterTests '$($script:Tests -replace "'", "''")' *> `$null } catch { `$_.Exception.Message; exit 1 }"
            & pwsh -NoProfile -Command $command 2>&1 | Out-String | ConvertTo-PlainText
        }
    }

    It 'reads a family from its folder under tests or one level below, and every test from its MaesterTest attribute' {
        $script:Reference | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:File
        $out = & $script:Run
        $LASTEXITCODE | Should -Be 0 -Because $out
        $doc = Get-Content -Raw -LiteralPath $script:File | ConvertFrom-Json -AsHashtable
        @($doc.items.get_Keys()) | Should -Be @('MT.1024', 'MT.9001', 'MT.9002') -Because 'xspm is read from tests/maester/xspm, orca is not a family of this file, and items is written afresh'
        $doc.items['MT.9002'] | Should -Be 'Made-up exposure management test'
        $doc.items['MT.1024'] | Should -Be 'Entra recommendations should be completed' -Because 'a test that runs once for each recommendation carries its own attribute from Maester 3.0'
        $doc.notCovered['MT.9001'].note | Should -Be 'Kept as it was.'
        @($doc.families) | Should -Be @('maester', 'xspm')
    }

    It 'stops on a family it finds no folder for, and on one it finds in two places' {
        $script:Reference.families = @('maester', 'asd')
        $script:Reference | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:File
        $out = & $script:Run
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match "No folder 'asd' under"

        # Under tests and one folder down at once is two places too: the task does not quietly take the top one.
        New-Item -ItemType Directory -Path (Join-Path $script:Tests 'xspm') -Force | Out-Null
        $script:Reference.families = @('maester', 'xspm')
        $script:Reference | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:File
        $out = & $script:Run
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match "Two or more folders named 'xspm' under"
        Remove-Item -LiteralPath (Join-Path $script:Tests 'xspm') -Recurse -Force

        New-Item -ItemType Directory -Path (Join-Path $script:Tests 'orca' 'xspm') -Force | Out-Null
        $out = & $script:Run
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match "Two or more folders named 'xspm' under"
    }
}
