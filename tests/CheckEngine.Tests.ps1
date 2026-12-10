# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CheckEngineFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-engine-$([guid]::NewGuid().ToString('n'))"
    $script:Fx = Initialize-CheckEngineFixture -Root $script:Root
    $script:Evidence = Join-Path $script:Root 'evidence'
    New-Item -ItemType Directory -Path $script:Evidence | Out-Null
    # TS-001 names e.json as its evidence: the engine judges it only when the file is in the folder.
    Set-Content -LiteralPath (Join-Path $script:Evidence 'e.json') -Value '[]'
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Import-PostureCheckCatalog' {
    It 'loads the fixture catalog with its version' {
        InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Fx.Checks } {
            $c = Import-PostureCheckCatalog -Path $P
            $c.version | Should -Be 'test.1'
            $c.checks.Count | Should -Be 7
            $c.checks[0].id | Should -Be 'OT-001'
        }
    }

    It 'rejects a check with a missing field, a bad severity or a duplicate id' {
        $bad = Join-Path $script:Root 'bad'
        New-Item -ItemType Directory -Path $bad -Force | Out-Null
        '{ "domain": "x", "checks": [ { "id": "XX-001", "title": "t" } ] }' | Set-Content (Join-Path $bad 'x.json')
        InModuleScope TenantKeep.Posture -Parameters @{ P = $bad } { { Import-PostureCheckCatalog -Path $P } | Should -Throw "*XX-001*missing: domain, severityDefault*" }
        '{ "domain": "x", "checks": [ { "id": "XX-001", "domain": "x", "title": "t", "severityDefault": "Urgent", "license": [], "applicableWhen": {}, "coveredBy": [], "thresholds": {}, "evidence": [], "pass": "true", "remediation": "", "learn": "", "deepLink": null, "narrative": "", "frameworks": {} } ] }' | Set-Content (Join-Path $bad 'x.json')
        InModuleScope TenantKeep.Posture -Parameters @{ P = $bad } { { Import-PostureCheckCatalog -Path $P } | Should -Throw "*severityDefault 'Urgent'*" }
        Copy-Item (Join-Path $script:Fx.Checks 'test.json') (Join-Path $bad 'x.json') -Force
        Copy-Item (Join-Path $script:Fx.Checks 'test.json') (Join-Path $bad 'y.json') -Force
        InModuleScope TenantKeep.Posture -Parameters @{ P = $bad } { { Import-PostureCheckCatalog -Path $P } | Should -Throw '*Duplicate check id*' }
    }

    It 'takes remediation as a string or as steps, and checks effort and category' {
        $dir = Join-Path $script:Root 'shapes'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $base = '"domain": "x", "title": "t", "severityDefault": "High", "license": [], "applicableWhen": {}, "coveredBy": [], "thresholds": {}, "evidence": [], "pass": "true", "learn": "", "deepLink": null, "narrative": "", "frameworks": {}'
        "{ ""domain"": ""x"", ""checks"": [ { ""id"": ""XX-001"", $base, ""remediation"": ""Turn it on."" }, { ""id"": ""XX-002"", $base, ""remediation"": [""Open the policy."", "" Set it to On. ""], ""effort"": ""S"", ""category"": ""improve"", ""userImpact"": { ""level"": ""low"", ""text"": ""t"" } } ] }" | Set-Content (Join-Path $dir 'x.json')
        '{ "name": "not a domain file" }' | Set-Content (Join-Path $dir 'chains.json')
        InModuleScope TenantKeep.Posture -Parameters @{ P = $dir } {
            $c = @((Import-PostureCheckCatalog -Path $P).checks)
            $c.Count | Should -Be 2 -Because 'chains.json is not a domain file'
            $c[0].steps | Should -Be @('Turn it on.')
            $c[0].category | Should -Be 'fix'
            $c[1].steps | Should -Be @('Open the policy.', 'Set it to On.')
            $c[1].remediation | Should -Be 'Open the policy. Set it to On.' -Because 'text readers get one string'
            $c[1].effort | Should -Be 'S'
            $c[1].category | Should -Be 'improve'
        }
        foreach ($case in @(@('"remediation": [], ', '*no remediation*'), @('"remediation": "r", "effort": "XL", ', "*effort 'XL'*"), @('"remediation": "r", "category": "nice", ', "*category 'nice'*"), @('"remediation": "r", "impact": "i", ', '*became userImpact*'), @('"remediation": "r", "userImpact": { "level": "some" }, ', '*userImpact needs a level*'))) {
            "{ ""domain"": ""x"", ""checks"": [ { ""id"": ""XX-001"", $($case[0])$base } ] }" | Set-Content (Join-Path $dir 'x.json')
            InModuleScope TenantKeep.Posture -Parameters @{ P = $dir; E = $case[1] } { { Import-PostureCheckCatalog -Path $P } | Should -Throw $E }
        }
    }
}

Describe 'Invoke-PostureCheckEvaluation' {
    BeforeAll {
        InModuleScope TenantKeep.Posture -Parameters @{ Fx = $script:Fx; Ev = $script:Evidence } {
            $script:Catalog = Import-PostureCheckCatalog -Path $Fx.Checks
            $script:Std = Import-PostureBaseline -Baseline (Join-Path $Fx.Baselines 'standard.json')
            $script:Strict = Import-PostureBaseline -Baseline (Join-Path $Fx.Baselines 'strict.json')
            $script:NoProfile = Import-PostureProfile
            # A profile that names P2 alone, for the tests that judge TS-002 on what a provider says rather than on
            # the licence: with no profile and no subscription list, the licences are not known and TS-002 has no answer.
            $script:HoldsP2 = Import-PostureProfile; $script:HoldsP2.present = $true; $script:HoldsP2.licenses = @('P2')
            $script:Profile = Import-PostureProfile -Path $Fx.Profile
            $script:Exceptions = @(Import-PostureException -Path $Fx.Exceptions)
            $script:Provider = @{ test = $Fx.Provider }
            $script:Run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $script:Provider
            $script:ById = @{}; foreach ($r in $script:Run.results) { $script:ById[$r.id] = $r }
        }
    }

    It 'evaluates pass and fail from facts and thresholds' {
        InModuleScope TenantKeep.Posture {
            $script:ById['TS-001'].status | Should -Be 'fail'   # count 3 > max 2
            $script:ById['TS-001'].affectedCount | Should -Be 3
            $script:ById['TS-001'].evidence | Should -Contain 'provider.json'
            $script:ById['TS-001'].observed['count'] | Should -Be 3 -Because 'the report says what was found, not only that it failed'
            # No profile and no subscription list: the licences are not known, so a check that needs one has no answer.
            $script:ById['TS-002'].status | Should -Be 'notEvaluated'
            $script:ById['TS-006'].status | Should -Be 'fail'
            $script:ById['TS-006'].severity | Should -Be 'Critical'
        }
    }

    It 'marks a missing fact and a missing provider as not evaluated with the reason' {
        InModuleScope TenantKeep.Posture {
            $script:ById['TS-005'].status | Should -Be 'notEvaluated'
            $script:ById['TS-005'].reason | Should -Match "Data missing: Unknown reference 'facts.nope'"
            $script:ById['OT-001'].status | Should -Be 'notEvaluated'
            $script:ById['OT-001'].reason | Should -Match "No fact provider for domain 'other'"
        }
    }

    It 'reads the licences from the subscriptions, read whole, when the profile lists none: <Case>' -ForEach @(
        @{ Case = 'P2 held'; Expect = 'pass'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }) }
        @{ Case = 'P1 alone'; Expect = 'notApplicable'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }) }
        # Read-PostureEvidenceFile hands a list back whole: two rows or more must be read as rows (R1-1).
        @{ Case = 'P1 and Exchange, two subscriptions'; Expect = 'notApplicable'; Skus = @((@{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'EXCHANGESTANDARD'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_STANDARD'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) })) }
        @{ Case = 'P2 in the second of two subscriptions'; Expect = 'pass'; Skus = @((@{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) })) }
        @{ Case = 'P2 suspended'; Expect = 'notApplicable'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }) }
        @{ Case = 'a subscription that does not list its plans'; Expect = 'notEvaluated'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }, @{ skuPartNumber = 'X'; capabilityStatus = 'Enabled' }) }
        @{ Case = 'a subscription that does not say its state'; Expect = 'notEvaluated'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }) }
        @{ Case = 'no subscription list'; Expect = 'notEvaluated'; Skus = $null }
    ) {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        Set-Content -LiteralPath (Join-Path $ev 'e.json') -Value '[]'
        if ($null -ne $Skus) { ConvertTo-Json -InputObject @($Skus) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json') }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            Clear-PostureEvidenceCache -Confirm:$false
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $script:Provider
            @($run.results | Where-Object { $_.id -eq 'TS-002' })[0]
        }
        $r.status | Should -Be $Expect -Because $r.reason
        if ($Expect -eq 'notApplicable') { $r.reason | Should -Be 'Requires P2.' }
        # Since 2026-12-04 (decided that day: "Missing licence data gives notEvaluated for licence-gated checks"): a list that
        # was not read whole leaves the licences unknown, and a check that needs one has no answer.
        if ($Expect -eq 'notEvaluated') { $r.reason | Should -BeLike 'Licences not known:*' }
    }

    # The licences not known: the profile names none, and 01-subscribed-skus is not there or was not read whole. A
    # check that needs a licence is not judged, whatever its facts say (TS-002 would pass on them); a check that needs
    # none (TS-001, TS-006) is judged as before.
    It 'leaves a check that needs a licence unjudged when the licences are not known: <Case>' -ForEach @(
        @{ Case = 'no profile, no subscription list'; Skus = $null; Partial = $false; ProfileLicences = $null; Cause = '01-subscribed-skus.json was not collected, and there is no profile to name them' }
        @{ Case = 'a profile that names none, no subscription list'; Skus = $null; Partial = $false; ProfileLicences = @(); Cause = '01-subscribed-skus.json was not collected, and the profile names none' }
        @{ Case = 'the subscription list read in part'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }); Partial = $true; ProfileLicences = $null; Cause = "01-subscribed-skus was written by the step 'Made-up step', which then failed: Plans of 1 of 2 subscriptions not read, and there is no profile to name them" }
        @{ Case = 'a subscription that does not say its state'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }); Partial = $false; ProfileLicences = $null; Cause = '01-subscribed-skus.json does not say the state and service plans of every subscription, and there is no profile to name them' }
    ) {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        Set-Content -LiteralPath (Join-Path $ev 'e.json') -Value '[]'
        if ($null -ne $Skus) { ConvertTo-Json -InputObject @($Skus) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json') }
        if ($Partial) {
            # The journal says the step wrote the file and then failed (Get-PosturePartialEvidence).
            $lines = @(
                @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'file'; name = '01-subscribed-skus.json'; rows = 1; bytes = 100; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = 'Made-up step'; cause = 'permission'; message = 'Plans of 1 of 2 subscriptions not read.' }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }
            Set-Content -LiteralPath (Join-Path $ev 'journal.jsonl') -Value $lines
        }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Licences = $ProfileLicences } {
            param($Ev, $Licences)
            Clear-PostureEvidenceCache -Confirm:$false
            foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } }
            $p = Import-PostureProfile
            if ($null -ne $Licences) { $p.present = $true; $p.licenses = @($Licences) }
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $p -Evidence $Ev -FactProvider $script:Provider
            $by = @{}; foreach ($x in $run.results) { $by[$x.id] = $x }
            $by
        }
        $r['TS-002'].status | Should -Be 'notEvaluated' -Because 'its facts would pass it, and the tenant may not hold P2'
        $r['TS-002'].reason | Should -BeLike "Licences not known: this check needs P2, and $Cause.*"
        $r['TS-002'].reason | Should -BeLike '*Name the tenant''s licences in the profile (New-PostureProfile -Licenses), or collect again: Resume-PostureRun -Path*'
        $r['TS-001'].status | Should -Be 'fail' -Because 'a check that needs no licence is judged on its facts'
        $r['TS-006'].status | Should -Be 'fail'
    }

    # A tenant with no subscription: Graph answered and the list is empty. Still not known, since the checks could read
    # empty for want of a licence the profile could name; collecting again would read the same empty list.
    It 'says the subscription list was read and lists no subscription, and does not send the admin to collect again' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        Set-Content -LiteralPath (Join-Path $ev 'e.json') -Value '[]'
        Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json') -Value '[]'
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            Clear-PostureEvidenceCache -Confirm:$false
            foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } }
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $script:Provider
            $by = @{}; foreach ($x in $run.results) { $by[$x.id] = $x }
            $by
        }
        $r['TS-002'].status | Should -Be 'notEvaluated' -Because 'an empty list does not show the tenant holds no licence the profile could name'
        $r['TS-002'].reason | Should -Be 'Licences not known: this check needs P2, and 01-subscribed-skus.json was read and lists no subscription, and there is no profile to name them. Name the tenant''s licences in the profile (New-PostureProfile -Licenses).'
        $r['TS-002'].reason | Should -Not -Match 'collect again|does not say the state'
        $r['TS-001'].status | Should -Be 'fail'
    }

    It 'judges a check that needs a licence when the profile names it, with no subscription list' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            Clear-PostureEvidenceCache -Confirm:$false
            $p = Import-PostureProfile; $p.present = $true; $p.licenses = @('P2')
            @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $p -Evidence $Ev -FactProvider $script:Provider).results | Where-Object { $_.id -eq 'TS-002' })[0]
        }
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'keeps a provider''s word that the feature is not held, when the licences are not known' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Fx = $script:Fx } {
            param($Ev, $Fx)
            Clear-PostureEvidenceCache -Confirm:$false
            $inner = $Fx.Provider
            $provider = @{ test = { param($Evidence, $OrgProfile, $Thresholds) $f = & $inner -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds; $f['notLicensed'] = @{ 'TS-002' = 'Requires P2: no enabled subscription carries it.' }; $f }.GetNewClosure() }
            @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile (Import-PostureProfile) -Evidence $Ev -FactProvider $provider).results | Where-Object { $_.id -eq 'TS-002' })[0]
        }
        $r.status | Should -Be 'notApplicable'
        $r.reason | Should -Be 'Requires P2: no enabled subscription carries it.'
    }

    # R1-2: the subscriptions cannot show SAM (no service plan is known for it), nor a suite token while an enabled
    # subscription's part number is one the report does not know. No check is gated on those. M148: except an add-on
    # (Entra Suite) every licence of which needs a feature whose service plan no subscription carries: an add-on is
    # sold under its own part number, never without those plans (verify: bundle-list.json marks Entra Suite's plans
    # verify). A suite stays not known.
    It 'says which licences the subscriptions cannot show: <Case>' -ForEach @(
        @{ Case = 'SAM, always, and no suite token for known part numbers'; Skus = @((@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'O365_BUSINESS_ESSENTIALS'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_STANDARD'; provisioningStatus = 'Success' }) })); Cannot = @('SAM'); Can = @('E3', 'E5', 'EntraSuite') }
        @{ Case = 'the suite tokens beside an education suite the report does not know, whose plans could make them'; Skus = @(@{ skuPartNumber = 'M365EDU_A5_FACULTY_UNLISTED'; capabilityStatus = 'Enabled'; servicePlans = @('EXCHANGE_S_ENTERPRISE', 'AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_EDU', 'MDE_LITE', 'MDE_SMB', 'ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'MIP_S_CLP1', 'MIP_S_CLP2', 'COMMUNICATIONS_DLP', 'M365_ADVANCED_AUDITING', 'EQUIVIO_ANALYTICS', 'MICROSOFT_COMMUNICATION_COMPLIANCE', 'INFORMATION_BARRIERS' | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }); Cannot = @('SAM', 'E3', 'E5', 'BusinessPremium'); Can = @('P2', 'Intune', 'EntraSuite') }
        @{ Case = 'the suite tokens beside an education suite the report does not know, whatever its plans, and no add-on whose plans none carries'; Skus = @(@{ skuPartNumber = 'M365EDU_A3_FACULTY'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) }); Cannot = @('SAM', 'E3', 'E5', 'BusinessPremium'); Can = @('P2', 'Intune', 'EntraSuite') }
        @{ Case = 'an add-on the report does not know beside Business Premium'; Skus = @((@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @('AAD_PREMIUM', 'INTUNE_A', 'MDE_SMB', 'ATP_ENTERPRISE', 'MIP_S_CLP1' | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }), (@{ skuPartNumber = 'UNLISTED_SERVER_ADDON'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'UNLISTED_SERVER_PLAN'; provisioningStatus = 'Success' }) })); Cannot = @('SAM', 'E3', 'E5', 'M365E5', 'O365E5'); Can = @('EntraSuite', 'BusinessPremium') }
        @{ Case = 'no suite token for an unknown part number that is suspended'; Skus = @((@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'M365EDU_A3_FACULTY'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) })); Cannot = @('SAM'); Can = @('E3', 'E5') }
    ) {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        ConvertTo-Json -InputObject @($Skus) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
        $l = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureSubscriptionLicence -Evidence $Ev }
        foreach ($t in $Cannot) { @($l.cannotShow) | Should -Contain $t }
        foreach ($t in $Can) { @($l.cannotShow) | Should -Not -Contain $t }
    }

    # R2-1: a government tenant's service plans carry names of their own (INTUNE_A_GOV, ATP_ENTERPRISE_GOV). Those
    # Microsoft lists are read as the feature; any other plan named as a feature's plan with a suffix leaves that
    # feature unknown, never not held.
    It 'reads a government tenant''s service plans as their features, and leaves one with a suffix it does not know unknown' {
        $gcc = @((@{ skuPartNumber = 'M365_G5_GCC'; capabilityStatus = 'Enabled'; servicePlans = @('ATP_ENTERPRISE_GOV', 'THREAT_INTELLIGENCE_GOV', 'RMS_S_PREMIUM_GOV', 'EQUIVIO_ANALYTICS_GOV', 'AAD_PREMIUM_P2' | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }), (@{ skuPartNumber = 'INTUNE_A_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'INTUNE_A_GOV'; provisioningStatus = 'Success' }) }))
        $other = @(@{ skuPartNumber = 'SOMETHING_NEW'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'INTUNE_A_SOVEREIGN'; provisioningStatus = 'Success' }, @{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) })
        $off = @(@{ skuPartNumber = 'SOMETHING_NEW'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'INTUNE_A_SOVEREIGN'; provisioningStatus = 'Success' }) }, @{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) })
        $read = {
            param([object[]] $Skus)
            $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $ev | Out-Null
            ConvertTo-Json -InputObject @($Skus) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureSubscriptionLicence -Evidence $Ev }
        }
        $g = & $read $gcc
        foreach ($t in 'Intune', 'MDO1', 'MDO2', 'IP1', 'eDiscoveryPremium', 'P2') { @($g.held) | Should -Contain $t -Because 'Microsoft lists the government plan of each' }
        $o = & $read $other
        @($o.held) | Should -Not -Contain 'Intune'
        @($o.cannotShow) | Should -Contain 'Intune' -Because 'INTUNE_A_SOVEREIGN is INTUNE_A with a suffix this report does not know'
        @($o.cannotShow) | Should -Not -Contain 'MDO1'
        @((& $read $off).cannotShow) | Should -Not -Contain 'Intune' -Because 'the subscription that carries it is suspended'
    }

    It 'gates no check on Intune or Defender for Office 365 for a government tenant that holds them' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        ConvertTo-Json -InputObject @((@{ skuPartNumber = 'M365_G5_GCC'; capabilityStatus = 'Enabled'; servicePlans = @('ATP_ENTERPRISE_GOV', 'THREAT_INTELLIGENCE_GOV', 'RMS_S_PREMIUM_GOV', 'EQUIVIO_ANALYTICS_GOV', 'AAD_PREMIUM_P2' | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }), (@{ skuPartNumber = 'INTUNE_A_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'INTUNE_A_GOV'; provisioningStatus = 'Success' }) })) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $results = @((Invoke-PostureChecks -Evidence $ev -Domain devices, email -OutputPath (Join-Path $ev 'out') -PassThru 6>$null 3>$null).results)
        foreach ($id in 'DEV-001', 'EM-002') { [string]@($results | Where-Object { $_.id -eq $id })[0].reason | Should -Not -Match '^Requires ' -Because $id }
        @($results | Where-Object { [string]$_.reason -match '^Requires (Intune|MDO)' }) | Should -BeNullOrEmpty
    }

    It 'gates no check on SAM or on a suite token the subscriptions cannot show, and still gates the rest' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        ConvertTo-Json -InputObject @(@{ skuPartNumber = 'M365EDU_A3_FACULTY'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) }) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $ev -Domain collaboration, copilot, experience, identity -OutputPath (Join-Path $ev 'out') -PassThru 6>$null 3>$null).results) { $by[[string]$r.id] = $r }
        foreach ($id in 'CL-008', 'CP-003', 'CP-007', 'CP-008', 'CP-010', 'UX-024') { [string]$by[$id].reason | Should -Not -Match '^Requires ' -Because "$id needs a licence the subscriptions cannot show" }
        $by['ID-002'].status | Should -Be 'notApplicable' -Because 'Entra ID P2 comes from a service plan, which the subscriptions do show'
    }

    # M148: an add-on the report does not know beside Business Premium left Entra Suite unknown, so the Global Secure
    # Access checks, which need Internet Access or Entra Suite, had no answer instead of not applying. The plans say
    # no subscription carries Internet Access, so no licence there can be Entra Suite. A profile made from those
    # subscriptions recorded Entra Suite as not known; the subscriptions read whole now settle it.
    It 'gates the Global Secure Access checks out beside an add-on the report does not know, from the subscriptions or a profile made from them' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        $plans = { param([string[]] $Names) @($Names | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }
        ConvertTo-Json -InputObject @((@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(& $plans 'AAD_PREMIUM', 'INTUNE_A', 'MDE_SMB', 'ATP_ENTERPRISE', 'MIP_S_CLP1') }), (@{ skuPartNumber = 'UNLISTED_SERVER_ADDON'; capabilityStatus = 'Enabled'; servicePlans = @(& $plans 'UNLISTED_SERVER_PLAN') })) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
        $judge = {
            param([string] $Folder, [string] $ProfilePath)
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $splat = @{ Evidence = $Folder; Domain = 'network'; OutputPath = (Join-Path $Folder 'out'); PassThru = $true }
            if ($ProfilePath) { $splat.ProfilePath = $ProfilePath }
            $by = @{}; foreach ($r in (Invoke-PostureChecks @splat 6>$null 3>$null).results) { $by[[string]$r.id] = $r }
            $by
        }
        $plain = & $judge $ev ''
        $plain['NET-001'].status | Should -Be 'notApplicable' -Because "no subscription carries Internet Access, so none is Entra Suite ($($plain['NET-001'].reason))"
        $plain['NET-001'].reason | Should -Be 'Requires InternetAccess or EntraSuite.'
        $made = Join-Path $ev 'profile-detected.json'
        '{ "version": 1, "licenses": ["BusinessPremium", "P1", "Intune", "MDE1", "MDEBusiness", "MDO1", "IP1"], "licensesUnknown": { "SAM": [], "E3": ["UNLISTED_SERVER_ADDON"], "E5": ["UNLISTED_SERVER_ADDON"], "EntraSuite": ["UNLISTED_SERVER_ADDON"] } }' | Set-Content -LiteralPath $made
        $byProfile = & $judge $ev $made
        $byProfile['NET-001'].status | Should -Be 'notApplicable' -Because "the subscriptions read whole show Entra Suite is not held ($($byProfile['NET-001'].reason))"
        # Without the subscriptions the profile's record stands: not known, so not gated.
        $bare = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $bare | Out-Null
        (& $judge $bare $made)['NET-001'].status | Should -Not -Be 'notApplicable' -Because 'nothing settles what the profile records as not known'
        # A token the subscriptions show is held stays not known: the profile does not list it, and the profile is not read as saying it is missing.
        $held = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            Clear-PostureEvidenceCache -Confirm:$false
            Get-PostureHeldLicence -Evidence $Ev -OrgProfile @{ present = $true; licenses = @('P1'); licensesUnknown = @{ BusinessPremium = @('UNLISTED_SERVER_ADDON'); EntraSuite = @('UNLISTED_SERVER_ADDON'); E3 = @('UNLISTED_SERVER_ADDON') } }
        }
        @($held.cannotShow) | Should -Contain 'BusinessPremium'
        @($held.cannotShow) | Should -Contain 'E3' -Because 'the subscriptions cannot show E3 either'
        @($held.cannotShow) | Should -Not -Contain 'EntraSuite'
    }

    # M149: the rule above rules Entra Suite out only where no subscription could carry the plans it brings. A part
    # number the report does not know that carries them under a name with a suffix (a government cloud's), or carries
    # the plans of the step-up add-on without P2, leaves Entra Suite not known, and the Global Secure Access checks
    # still apply. That an add-on is never sold without those plans is not confirmed by Microsoft (verify).
    It 'leaves Entra Suite not known beside an unknown part number that may carry its plans: <Case>' -ForEach @(
        @{ Case = 'the plans under a government suffix'; Plans = @('Entra_Identity_Governance_GOV', 'Entra_Premium_Internet_Access_GOV', 'Entra_Premium_Private_Access_GOV', 'AAD_PREMIUM_P2_GOV') }
        @{ Case = 'the step-up add-on''s plans without P2'; Plans = @('Entra_Identity_Governance', 'Entra_Premium_Internet_Access', 'Entra_Premium_Private_Access') }
    ) {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        $toPlans = { param([string[]] $Names) @($Names | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }
        ConvertTo-Json -InputObject @((@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(& $toPlans 'AAD_PREMIUM', 'INTUNE_A', 'MDE_SMB', 'ATP_ENTERPRISE', 'MIP_S_CLP1') }), (@{ skuPartNumber = 'UNLISTED_ENTRA_PART'; capabilityStatus = 'Enabled'; servicePlans = @(& $toPlans $Plans) })) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
        $l = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureSubscriptionLicence -Evidence $Ev }
        @($l.cannotShow) | Should -Contain 'EntraSuite' -Because 'the unknown part number may be Entra Suite'
        # The cannotShow assertion above carries the test: in both cases NET-001 would apply anyway, since the
        # Internet Access plan is carried or under a suffix. This shows the end a customer sees.
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $net = @((Invoke-PostureChecks -Evidence $ev -Domain network -OutputPath (Join-Path $ev 'out') -PassThru 6>$null 3>$null).results | Where-Object { $_.id -eq 'NET-001' })[0]
        $net.status | Should -Not -Be 'notApplicable' -Because "a licence that may be held does not gate a check out ($($net.reason))"
    }

    # M152: a live tenant's subscriptions held Defender_for_Business_servers, which Microsoft's licensing CSV of
    # 2026-12-10 does not list. As a part number the report did not know, it left E3, E5 and the E5 suite names not
    # known, and Business Premium only where the tenant did not hold it, so PV-001 and others had no answer. It is a
    # known add-on now, and its plans (seen on that tenant) bring no feature token: Defender for Business server
    # onboarding is nothing E5 or Entra Suite brings.
    It 'knows Defender for Business servers beside Business Premium, and takes no licence token from it' {
        $toPlans = { param([string[]] $Names) @($Names | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }
        $spb = @{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(& $toPlans 'AAD_PREMIUM', 'INTUNE_A', 'MDE_SMB', 'ATP_ENTERPRISE', 'MIP_S_CLP1') }
        $servers = @{ skuPartNumber = 'Defender_for_Business_servers'; skuId = 'd26c9494-887c-4de2-96be-37a71243e6f8'; capabilityStatus = 'Enabled'; servicePlans = @(& $toPlans 'MDE_SMB_CO', 'M365_LIGHTHOUSE_PARTNER_PLAN1', 'M365_LIGHTHOUSE_CUSTOMER_PLAN1', 'Intune_Defender') }
        $read = {
            param([object[]] $Skus)
            $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $ev | Out-Null
            ConvertTo-Json -InputObject @($Skus) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureSubscriptionLicence -Evidence $Ev }
        }
        $both = & $read @($spb, $servers)
        foreach ($t in 'E3', 'E5', 'M365E5', 'O365E5', 'M365A5', 'M365G5', 'BusinessPremium', 'EntraSuite', 'IntuneSuite', 'Copilot') { @($both.cannotShow) | Should -Not -Contain $t -Because "Defender_for_Business_servers is a part number the report knows, so it leaves $t settled" }
        @($both.cannotShow) | Should -Be @('SAM')
        @($both.held | Sort-Object) | Should -Be @((& $read @($spb)).held | Sort-Object) -Because 'the add-on brings no licence token beside Business Premium'
        @((& $read @($servers)).held) | Should -BeNullOrEmpty -Because 'its plans are server onboarding, Lighthouse and Intune for Defender, none a feature the catalog gates on'
        InModuleScope TenantKeep.Posture {
            $b = @((Get-PostureLicensingData).bundles | Where-Object { [string]$_.sku -eq 'Defender_for_Business_servers' })
            $b.Count | Should -Be 1
            $b[0].kind | Should -Be 'addon'
            @($b[0].features) | Should -BeNullOrEmpty
            $b[0].Contains('token') | Should -BeFalse
        }
    }

    It 'takes the profile''s licences over the subscriptions, and counts a check gated on a licence as not applicable' {
        $ev = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        Set-Content -LiteralPath (Join-Path $ev 'e.json') -Value '[]'
        ConvertTo-Json -InputObject @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }) -Depth 6 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json')
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            Clear-PostureEvidenceCache -Confirm:$false
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:Profile -Evidence $Ev -FactProvider $script:Provider
            @{ result = @($run.results | Where-Object { $_.id -eq 'TS-002' })[0]; counts = $run.counts }
        }
        $r.result.status | Should -Be 'notApplicable' -Because 'the profile lists no P2, and the profile is the answer where it gives one'
        $r.counts['notApplicable'] | Should -BeGreaterThan 0
    }

    It 'applies the profile: license gate, applicability, third-party coverage, global thresholds' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:Profile -Evidence $Ev -FactProvider $script:Provider
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            # Not applicable since 2026-12-01, as decided that day: the tenant does not hold what it needs.
            $by['TS-002'].status | Should -Be 'notApplicable'
            $by['TS-002'].reason | Should -Be 'Requires P2.'
            $by['TS-003'].status | Should -Be 'notApplicable'
            $by['TS-003'].reason | Should -Match 'platforms is windows'
            $by['TS-004'].status | Should -Be 'coveredBy'
            $by['TS-004'].coveredBy | Should -Be 'mfa:duo'
            $by['TS-001'].status | Should -Be 'pass' -Because 'the profile raises max to 3'
            $by['TS-001'].thresholds.max | Should -Be 3
        }
    }

    It 'treats a third-party category set to none as not covered' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $p = Import-PostureProfile
            $p.present = $true; $p.thirdParty = @{ mfa = 'none' }
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $p -Evidence $Ev -FactProvider $script:Provider
            ($run.results | Where-Object id -eq 'TS-004').status | Should -Be 'pass'
        }
    }

    It 'reads "<Answer>" as <Say> for the checks a SIEM covers (ID-014, EP-025, EP-038, EP-053, EP-054)' -ForEach @(
        @{ Answer = 'Splunk'; Covered = $true; Say = 'a SIEM' }, @{ Answer = 'Microsoft Sentinel'; Covered = $true; Say = 'a SIEM' }, @{ Answer = 'SentinelOne'; Covered = $true; Say = 'a SIEM' }
        @{ Answer = 'none'; Covered = $false; Say = 'no SIEM' }, @{ Answer = 'no'; Covered = $false; Say = 'no SIEM' }
        @{ Answer = 'n/a'; Covered = $false; Say = 'no product' }, @{ Answer = 'unknown'; Covered = $false; Say = 'no product' }, @{ Answer = 'Not sure'; Covered = $false; Say = 'no product' }
        @{ Answer = '-'; Covered = $false; Say = 'no product' }, @{ Answer = 'tbd'; Covered = $false; Say = 'no product' }, @{ Answer = ''; Covered = $false; Say = 'no product' }
    ) {
        $dir = Join-Path $script:Evidence "siem-$([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($n in 'az-09-entra-diagnostic-settings', 'def-05-incidents-summary', 'def-05-incidents', 'def-08-alerts-summary', 'def-12-identity-alerts', 'def-13-mail-incidents') { '[]' | Set-Content (Join-Path $dir "$n.json") }
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $dir; A = $Answer; C = $Covered } {
            param($Ev, $A, $C)
            $p = Import-PostureProfile
            $p.present = $true; $p.thirdParty = @{ siem = $A }; $p.licenses = @('E5', 'P1', 'MDE2', 'MDI', 'MDO2')
            $provider = @{
                identity = { @{ available = $true; facts = @{ logExportConfigured = $false }; affected = @{}; notEvaluated = @{}; evidence = @() } }
                endpoint = { @{ available = $true; facts = @{ incidentsOpenOver7DaysUnassigned = 2; defenderHighAlertsNotTriaged = 1; identityAlertsStale = 1; identityAlertsClassifiedPct = 0; mailIncidentsStale = 1 }; affected = @{}; notEvaluated = @{}; evidence = @() } }
            }
            $run = Invoke-PostureCheckEvaluation -Catalog (Import-PostureCheckCatalog) -Baseline (Import-PostureBaseline -Baseline standard) -OrgProfile $p -Evidence $Ev -Domain identity, endpoint -FactProvider $provider
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            foreach ($id in 'ID-014', 'EP-025', 'EP-038', 'EP-053', 'EP-054') {
                $by[$id].status | Should -Be $(if ($C) { 'coveredBy' } else { 'fail' }) -Because "$id $($by[$id].reason)"
                $by[$id].coveredBy | Should -Be $(if ($C) { "siem:$A" } else { $null })
            }
        }
    }

    It 'applies the baseline: selection, per-check thresholds, severity override' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Strict -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $script:Provider
            @($run.results | ForEach-Object { $_.id }) | Should -Be @('TS-001', 'TS-006')
            ($run.results | Where-Object id -eq 'TS-001').status | Should -Be 'pass'
            ($run.results | Where-Object id -eq 'TS-001').thresholds.max | Should -Be 5
            ($run.results | Where-Object id -eq 'TS-006').severity | Should -Be 'Low'
            $run.baseline | Should -Be 'strict'
        }
    }

    It 'passes merged domain thresholds to the provider' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $spy = @{ test = { param($Evidence, $OrgProfile, $Thresholds) $script:SeenThresholds = $Thresholds; @{ facts = @{ count = 0; enabled = $true } } } }
            $null = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Strict -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $spy
            $script:SeenThresholds.max | Should -Be 5
        }
    }

    It 'turns a failing check into accepted risk through a check-level exception' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Exception $script:Exceptions -Evidence $Ev -FactProvider $script:Provider
            $r = $run.results | Where-Object id -eq 'TS-006'
            $r.status | Should -Be 'acceptedRisk'
            $r.reason | Should -Match 'Accepted risk: Known, scheduled \(owner J\. Smith, approver CISO, until 2099-01-01\)'
        }
    }

    It 'removes excepted objects from the affected list and ignores expired exceptions' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Exception $script:Exceptions -Evidence $Ev -FactProvider $script:Provider
            $r = $run.results | Where-Object id -eq 'TS-001'
            $r.status | Should -Be 'fail'
            @($r.affected | ForEach-Object { $_.name }) | Should -Be @('alpha', 'gamma') -Because 'beta is excepted and the gamma exception expired'
            $r.reason | Should -Match '1 object accepted by exception; 2 remain\. 1 expired exception ignored\.'
        }
    }

    It 'becomes accepted risk when every affected object is excepted' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $all = @('alpha', 'beta', 'gamma' | ForEach-Object { [ordered]@{ check = 'TS-001'; object = $_; justification = 'ok'; owner = 'o'; approver = 'a'; expires = [datetime]'2099-01-01'; expired = $false } })
            $run = Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Exception $all -Evidence $Ev -FactProvider $script:Provider
            ($run.results | Where-Object id -eq 'TS-001').status | Should -Be 'acceptedRisk'
        }
    }

    It 'takes the true number of affected objects from the provider when its list is cut short' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            # The provider lists three and says there are 1,200.
            $capped = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 1200; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }, @{ name = 'beta' }, @{ name = 'gamma' }) }; affectedCounts = @{ items = 1200 }; evidence = @('provider.json') } } }
            $r = (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $capped).results | Where-Object id -eq 'TS-001'
            $r.status | Should -Be 'fail'
            $r.affectedCount | Should -Be 1200
            $r.affectedListed | Should -Be 3
            @($r.affected).Count | Should -Be 3

            # One listed object accepted by exception leaves the list and the count alike.
            $one = @([ordered]@{ check = 'TS-001'; object = 'beta'; justification = 'ok'; owner = 'o'; approver = 'a'; expires = [datetime]'2099-01-01'; expired = $false })
            $r = (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Exception $one -Evidence $Ev -FactProvider $capped).results | Where-Object id -eq 'TS-001'
            $r.affectedCount | Should -Be 1199
            $r.affectedListed | Should -Be 2
            $r.reason | Should -Match '1 object accepted by exception; 1199 remain'

            # Every listed object accepted is not every object accepted: 1,197 were never listed.
            $all = @('alpha', 'beta', 'gamma' | ForEach-Object { [ordered]@{ check = 'TS-001'; object = $_; justification = 'ok'; owner = 'o'; approver = 'a'; expires = [datetime]'2099-01-01'; expired = $false } })
            $r = (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Exception $all -Evidence $Ev -FactProvider $capped).results | Where-Object id -eq 'TS-001'
            $r.status | Should -Be 'fail' -Because 'the exceptions name three objects and 1,197 more are affected'
            $r.affectedCount | Should -Be 1197
            $r.affectedListed | Should -Be 0
        }
    }

    It 'keeps the listed count as the count when the provider declares none' {
        InModuleScope TenantKeep.Posture {
            $script:ById['TS-001'].affectedListed | Should -Be 3
            $script:ById['TS-001'].affectedCount | Should -Be 3
        }
    }

    It 'carries the provider''s note as the reason of a pass or a fail judged on part of the data' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $noted = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; notes = @{ 'TS-001' = 'Judged on 200 of 260 subscriptions; the other 60 were not read.'; 'TS-002' = 'Judged on part.' }; evidence = @('provider.json') } } }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $noted).results) { $by[$r.id] = $r }
            $by['TS-001'].status | Should -Be 'fail'
            $by['TS-001'].reason | Should -Be 'Judged on 200 of 260 subscriptions; the other 60 were not read.'
            $by['TS-002'].status | Should -Be 'pass'
            $by['TS-002'].reason | Should -Be 'Judged on part.'
            $by['TS-001'].judgedOnPart | Should -Be 'Judged on 200 of 260 subscriptions; the other 60 were not read.' -Because 'Run Health lists every answer that came from part of the data'
            $by['TS-002'].judgedOnPart | Should -Be 'Judged on part.'
        }
    }

    It 'carries a provider''s plain reason on a pass or a fail without listing it as judged on part of the data' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            # reasons[<id>] says why a result is what it is; notes[<id>] says how much of the data it was judged on.
            # TS-001 fails (count 3 over the limit of 2) and TS-002 passes.
            $said = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; reasons = @{ 'TS-001' = 'One policy says Automatic.'; 'TS-002' = 'Passed on the setting alone.' }; notes = @{ 'TS-001' = 'Judged on 2 of 3 policies.' }; evidence = @('provider.json') } } }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $said).results) { $by[$r.id] = $r }
            $by['TS-002'].status | Should -Be 'pass'
            $by['TS-002'].reason | Should -Be 'Passed on the setting alone.'
            $by['TS-002'].judgedOnPart | Should -BeNullOrEmpty -Because 'a plain reason is not an answer on part of the data'
            $by['TS-001'].status | Should -Be 'fail'
            $by['TS-001'].reason | Should -Be 'One policy says Automatic. Judged on 2 of 3 policies.'
            $by['TS-001'].judgedOnPart | Should -Be 'Judged on 2 of 3 policies.' -Because 'Run Health lists the note, and only the note'
        }
    }

    It 'keeps a plain reason beside the note of a check declared partial, and drops it when the pass becomes no answer' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $part = @{ note = 'Judged on one domain of three.'; noAnswer = 'Nothing wrong in one domain; the other two were not read.' }
            $both = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; reasons = @{ 'TS-001' = 'Said plainly.'; 'TS-002' = 'Said plainly.' }; partial = @{ 'TS-001' = $part; 'TS-002' = $part }; evidence = @('provider.json') } }.GetNewClosure() }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $both).results) { $by[$r.id] = $r }
            $by['TS-001'].reason | Should -Be 'Said plainly. Judged on one domain of three.'
            $by['TS-001'].judgedOnPart | Should -Be 'Judged on one domain of three.'
            $by['TS-002'].status | Should -Be 'notEvaluated'
            $by['TS-002'].reason | Should -Be 'Nothing wrong in one domain; the other two were not read.'
        }
    }

    It 'turns a pass on part of the data into no answer, and keeps a fail with what it was judged on' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $part = @{ note = 'Judged on one domain of three.'; noAnswer = 'Nothing wrong in one domain; the other two were not read.' }
            # TS-001 fails (count 3 over the limit of 2) and TS-002 passes; both were judged on part of the data.
            $partial = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; partial = @{ 'TS-001' = $part; 'TS-002' = $part }; evidence = @('provider.json') } }.GetNewClosure() }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $partial).results) { $by[$r.id] = $r }
            $by['TS-001'].status | Should -Be 'fail' -Because 'a gap that was seen is a finding however much was left unread'
            $by['TS-001'].reason | Should -Be 'Judged on one domain of three.'
            $by['TS-001'].affectedCount | Should -Be 1
            $by['TS-002'].status | Should -Be 'notEvaluated' -Because 'the part that was not read could hold the gap'
            $by['TS-002'].reason | Should -Be 'Nothing wrong in one domain; the other two were not read.'
            $by['TS-002'].affectedCount | Should -Be 0
            $by['TS-001'].judgedOnPart | Should -Be 'Judged on one domain of three.'
            $by['TS-002'].judgedOnPart | Should -BeNullOrEmpty -Because 'it has no answer, so it is listed as not evaluated and nowhere else'
        }
    }

    It 'keeps an answer that holds whatever a row it does not know is, and gives none where it turns on the row' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            # TS-001 fails (count 3 over the limit of 2) and TS-002 passes. The provider met a row whose state it does
            # not know: with the row as one state, TS-001 still fails and TS-002 fails too.
            $why = 'Policy p-9 is in a state TenantKeep does not know (newState).'
            $odd = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; alternatives = @{ reason = $why; results = @(@{ facts = @{ count = 4; enabled = $true } }, @{ facts = @{ count = 5; enabled = $false } }) }; evidence = @('provider.json') } }.GetNewClosure() }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $odd).results) { $by[$r.id] = $r }
            $by['TS-001'].status | Should -Be 'fail' -Because 'it fails whatever the row is'
            $by['TS-001'].affectedCount | Should -Be 1
            $by['TS-002'].status | Should -Be 'notEvaluated' -Because 'it passes only if the row is in one of the states'
            $by['TS-002'].reason | Should -Be $why
            # A fail that the row could turn into a pass has no answer either, and a pass the row cannot change stays.
            $other = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; alternatives = @{ reason = $why; results = @(@{ facts = @{ count = 1; enabled = $true } }) }; evidence = @('provider.json') } }.GetNewClosure() }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $other).results) { $by[$r.id] = $r }
            $by['TS-001'].status | Should -Be 'notEvaluated'
            $by['TS-001'].reason | Should -Be $why
            $by['TS-002'].status | Should -Be 'pass'
            # An alternative with no answer of its own (ruled out, or a fact with no value) is not the same answer.
            foreach ($no in @(@{ facts = @{ count = 3; enabled = $true }; notEvaluated = @{ 'TS-002' = 'x' } }, @{ facts = @{ count = 3; enabled = $null } }, @{ facts = @{ count = 3; enabled = $true }; partial = @{ 'TS-002' = @{ note = 'n'; noAnswer = 'a' } } })) {
                $unsure = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @() }; alternatives = @{ reason = $why; results = @($no) }; evidence = @('provider.json') } }.GetNewClosure() }
                $r = @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $unsure).results | Where-Object { $_.id -eq 'TS-002' })[0]
                $r.status | Should -Be 'notEvaluated'
            }
        }
    }

    It 'gives no answer for "none found" when a row it does not know is the one left out' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            # The only row is in a state the provider does not know, so without it there is nothing to judge.
            $why = 'Subscription s-1 is in a state TenantKeep does not know (Paused).'
            $none = @{ 'TS-002' = 'No enabled subscription.' }
            $judge = { param($Results) $why = $why; $none = $none; @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 1; enabled = $true }; affected = @{ items = @() }; notApplicable = $none; alternatives = @{ reason = $why; results = $Results }; evidence = @('provider.json') } }.GetNewClosure() }).results | Where-Object { $_.id -eq 'TS-002' })[0] }
            $r = & $judge @(@{ facts = @{ count = 1; enabled = $false } })
            $r.status | Should -Be 'notEvaluated' -Because 'with the row in use there is something to judge, and it could fail'
            $r.reason | Should -Be $why
            $r = & $judge @(@{ facts = @{ count = 1; enabled = $true }; notApplicable = $none })
            $r.status | Should -Be 'notApplicable' -Because 'every state the row could be in leaves nothing to judge'
            $r.reason | Should -Be 'No enabled subscription.'
        }
    }

    It 'says which rows were not judged on a fail that stands, and an exception for the rows it judged does not accept it' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $why = 'Policy p-9 is in a state TenantKeep does not know (newState), and the answer turns on it.'
            $left = 'Not judged: policy p-9, in a state TenantKeep does not know (newState).'
            $odd = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; alternatives = @{ reason = $why; notJudged = $left; results = @(@{ facts = @{ count = 4; enabled = $true } }) }; evidence = @('provider.json') } }.GetNewClosure() }
            $r = @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $odd).results | Where-Object { $_.id -eq 'TS-001' })[0]
            $r.status | Should -Be 'fail'
            $r.reason | Should -Match ([regex]::Escape($left))
            # The exception covers every row the provider listed, and not the row it could not judge.
            $alpha = @([ordered]@{ check = 'TS-001'; object = 'alpha'; justification = 'ok'; owner = 'o'; approver = 'a'; expires = [datetime]'2099-01-01'; expired = $false })
            $r = @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Exception $alpha -Evidence $Ev -FactProvider $odd).results | Where-Object { $_.id -eq 'TS-001' })[0]
            $r.status | Should -Be 'fail' -Because 'the row that was not judged could be affected, and no exception names it'
            $r.reason | Should -Match ([regex]::Escape($left))
            # A provider that gives no sentence of its own still gets one.
            $plain = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @() }; alternatives = @{ reason = $why; results = @(@{ facts = @{ count = 4; enabled = $true } }) }; evidence = @('provider.json') } }.GetNewClosure() }
            $r = @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $plain).results | Where-Object { $_.id -eq 'TS-001' })[0]
            $r.reason | Should -Match 'not judged'
        }
    }

    It 'carries the Not judged sentence and the cause of a no answer as fields of their own, for the AI brief' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Evidence } {
            $left = 'Not judged: policy p-9, whom it reaches is not known.'
            # A fail that stands: the sentence is in the reason, as before, and in notJudged alone.
            $odd = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @(@{ name = 'alpha' }) }; alternatives = @{ reason = 'r'; notJudged = $left; cause = 'unknownReach'; results = @(@{ facts = @{ count = 4; enabled = $true } }) }; evidence = @('provider.json') } }.GetNewClosure() }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $odd).results) { $by[$r.id] = $r }
            $by['TS-001'].status | Should -Be 'fail'
            $by['TS-001'].notJudged | Should -Be $left
            $by['TS-001'].reason | Should -Match ([regex]::Escape($left))
            $by['TS-001'].cause | Should -BeNullOrEmpty -Because 'a fail has an answer'
            # The answer turns on the row: no answer, with the provider's cause.
            $turns = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 3; enabled = $true }; affected = @{ items = @() }; alternatives = @{ reason = 'r'; cause = 'unknownReach'; results = @(@{ facts = @{ count = 1; enabled = $true } }) }; evidence = @('provider.json') } } }
            $r = @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $turns).results | Where-Object { $_.id -eq 'TS-001' })[0]
            $r.status | Should -Be 'notEvaluated'
            $r.cause | Should -Be 'unknownReach'
            # A provider's own no answer, with the cause it names in causes; one it names no cause for has none.
            $own = @{ test = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 1; enabled = $true }; affected = @{ items = @() }; notEvaluated = @{ 'TS-001' = 'Rules disagree.'; 'TS-006' = 'Not read.' }; causes = @{ 'TS-001' = 'asrSettings' }; partial = @{ 'TS-002' = @{ note = 'n'; noAnswer = 'a'; cause = 'unknownReach' } }; evidence = @('provider.json') } } }
            $by = @{}; foreach ($r in (Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:HoldsP2 -Evidence $Ev -FactProvider $own).results) { $by[$r.id] = $r }
            $by['TS-001'].cause | Should -Be 'asrSettings'
            $by['TS-006'].status | Should -Be 'notEvaluated'
            $by['TS-006'].cause | Should -BeNullOrEmpty
            $by['TS-002'].status | Should -Be 'notEvaluated' -Because 'a pass judged on part of the data is no answer'
            $by['TS-002'].cause | Should -Be 'unknownReach'
            # Licences not known: one cause, whichever licence the check needs.
            $r = @((Invoke-PostureCheckEvaluation -Catalog $script:Catalog -Baseline $script:Std -OrgProfile $script:NoProfile -Evidence $Ev -FactProvider $own).results | Where-Object { $_.id -eq 'TS-002' })[0]
            $r.reason | Should -BeLike 'Licences not known: *'
            $r.cause | Should -Be 'licencesUnknown'
            # The sentences that name policies whose reach is not known say which cause they are.
            (Get-PostureUnknownReachText -Sources @(@{ name = 'Policy a'; kind = 'policy' })).cause | Should -Be 'unknownReach'
        }
    }

    It 'counts statuses and records the catalog version' {
        InModuleScope TenantKeep.Posture {
            $script:Run.catalogVersion | Should -Be 'test.1'
            $script:Run.counts.fail | Should -Be 2
            # TS-002 needs P2, and with no profile and no subscription list the licences are not known: it has no answer.
            $script:Run.counts.pass | Should -Be 2
            $script:Run.counts.notEvaluated | Should -Be 3
            $script:Run.profile | Should -Match 'none'
        }
    }
}

Describe 'The evidence contract' {
    BeforeAll {
        # Five checks over the same facts, differing only in what they say they need. The provider answers the same
        # whatever is in the folder, as a provider that defaults a missing file to "nothing found" would.
        $script:Contract = Join-Path $script:Root 'contract'
        $checks = Join-Path $script:Contract 'checks'
        New-Item -ItemType Directory -Path $checks -Force | Out-Null
        $base = @{ domain = 'test'; severityDefault = 'High'; license = @(); applicableWhen = @{}; coveredBy = @(); thresholds = @{}; remediation = 'r'; learn = 'https://learn.microsoft.com/'; deepLink = $null; narrative = 'n'; frameworks = @{} }
        $make = { param([hashtable] $Own) $c = @{}; foreach ($k in $base.Keys) { $c[$k] = $base[$k] }; foreach ($k in $Own.Keys) { $c[$k] = $Own[$k] }; $c }
        @{ domain = 'test'; checks = @(
                (& $make @{ id = 'EC-001'; title = 'Needs both files'; evidence = @('list.json', 'settings.json'); pass = 'facts.count == 0' })
                (& $make @{ id = 'EC-002'; title = 'Can do without the detail'; evidence = @('list.json', 'detail.json'); evidenceOptional = @('detail.json'); pass = 'facts.count == 0' })
                (& $make @{ id = 'EC-003'; title = 'Either source'; evidence = @('list.json', 'from-admin.json', 'from-graph.json'); evidenceAnyOf = @(, @('from-admin.json', 'from-graph.json')); pass = 'facts.count == 0' })
                (& $make @{ id = 'EC-004'; title = 'Left side decides'; evidence = @('list.json', 'rule.json'); evidenceOptional = @('rule.json'); pass = 'facts.count == 0 || facts.ruleOn' })
                (& $make @{ id = 'EC-005'; title = 'Needs the unknown fact'; evidence = @('list.json', 'rule.json'); evidenceOptional = @('rule.json'); pass = 'facts.count == 0 && facts.ruleOn' })
            )
        } | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $checks 'test.json')
        $script:ContractProvider = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ count = 0; ruleOn = $null } } }
        $script:Evaluate = {
            param([string[]] $Files, [string[]] $Unfinished = @())
            $ev = Join-Path $script:Contract "ev-$([guid]::NewGuid().ToString('n'))"
            New-Item -ItemType Directory -Path $ev | Out-Null
            foreach ($f in $Files) { Set-Content -LiteralPath (Join-Path $ev $f) -Value '[]' }
            foreach ($f in $Unfinished) { Set-Content -LiteralPath (Join-Path $ev "$f.part") -Value '[' }
            InModuleScope TenantKeep.Posture -Parameters @{ P = (Join-Path $script:Contract 'checks'); B = (Join-Path $script:Fx.Baselines 'standard.json'); Ev = $ev; Provider = $script:ContractProvider } {
                $run = Invoke-PostureCheckEvaluation -Catalog (Import-PostureCheckCatalog -Path $P) -Baseline (Import-PostureBaseline -Baseline $B) -OrgProfile (Import-PostureProfile) -Evidence $Ev -FactProvider @{ test = $Provider }
                $by = @{}; foreach ($r in $run.results) { $by[[string]$r.id] = $r }; $by
            }
        }
    }

    It 'does not judge a check whose evidence file is not in the folder, and names the file' {
        $by = & $script:Evaluate @('list.json')
        $by['EC-001'].status | Should -Be 'notEvaluated' -Because 'the provider says nothing was found, but settings.json was never read'
        $by['EC-001'].reason | Should -Match 'settings\.json was not collected'
        $by['EC-001'].reason | Should -Not -Match 'list\.json'
        (& $script:Evaluate @('list.json', 'settings.csv'))['EC-001'].status | Should -Be 'pass' -Because 'a list is there as its CSV or its JSON'
    }

    It 'judges a check without a file it lists as optional' {
        (& $script:Evaluate @('list.json'))['EC-002'].status | Should -Be 'pass'
    }

    It 'takes one file of an any-of group as enough, and names the group when none is there' {
        (& $script:Evaluate @('list.json', 'from-graph.json'))['EC-003'].status | Should -Be 'pass'
        (& $script:Evaluate @('list.json', 'from-admin.json'))['EC-003'].status | Should -Be 'pass'
        $none = (& $script:Evaluate @('list.json'))['EC-003']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'none of from-admin\.json, from-graph\.json was collected'
    }

    It 'says when the file was still being written when the run stopped' {
        $r = (& $script:Evaluate @('list.json') @('settings.json'))['EC-001']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'settings was still being written when the run stopped'
    }

    It 'passes on the side that decides, and is not evaluated when the answer needs a fact with no value' {
        $by = & $script:Evaluate @('list.json')
        $by['EC-004'].status | Should -Be 'pass' -Because 'count is 0, so the rule does not matter'
        $by['EC-005'].status | Should -Be 'notEvaluated' -Because 'count is 0 and the rule is unknown'
        $by['EC-005'].reason | Should -Match 'Data missing: facts\.ruleOn has no value in the evidence\. Not collected: rule\.json\.'
    }

    It 'refuses a catalog whose optional or any-of names are not in the evidence list, or whose evidencePartial is not findingsStand' {
        $bad = Join-Path $script:Contract 'bad'
        New-Item -ItemType Directory -Path $bad -Force | Out-Null
        foreach ($case in @(@('"evidence": ["a.json"], "evidenceOptional": ["b.json"]', "*'b.json' in evidenceOptional but not in evidence*"), @('"evidence": ["a.json", "b.json"], "evidenceAnyOf": [["a.json", "c.json"]]', "*'c.json' in evidenceAnyOf but not in evidence*"), @('"evidence": ["a.json"], "evidenceAnyOf": [["a.json"]]', '*fewer than two files*'), @('"evidence": ["a.json"], "evidencePartial": "findingsstand"', "*evidencePartial 'findingsstand'; the one value is findingsStand*"), @('"evidence": ["a.json"], "evidencePartial": true', "*evidencePartial 'True'; the one value is findingsStand*"))) {
            "{ ""domain"": ""x"", ""checks"": [ { ""id"": ""XX-001"", ""domain"": ""x"", ""title"": ""t"", ""severityDefault"": ""High"", ""license"": [], ""applicableWhen"": {}, ""coveredBy"": [], ""thresholds"": {}, $($case[0]), ""pass"": ""true"", ""remediation"": ""r"", ""learn"": , deepLink: null, narrative: , ""frameworks"": {} } ] }" | Set-Content (Join-Path $bad 'x.json')
            InModuleScope TenantKeep.Posture -Parameters @{ P = $bad; E = $case[1] } { { Import-PostureCheckCatalog -Path $P } | Should -Throw $E }
        }
    }
}


Describe 'Targets the organisation chooses, and checks with nothing to judge' {
    BeforeAll {
        # TG-001 compares with a target the catalog leaves unset: a default of 0 or 100 would pass every tenant.
        # TG-002 is judged on something the tenant may not have at all.
        $script:Targets = Join-Path $script:Root 'targets'
        $checks = Join-Path $script:Targets 'checks'
        New-Item -ItemType Directory -Path $checks -Force | Out-Null
        '{ "version": "test.1" }' | Set-Content (Join-Path $checks 'catalog.json')
        '{ "thresholds": { "minSharePct": "Minimum share (%)" } }' | Set-Content (Join-Path $checks 'facts.json')
        $base = @{ domain = 'test'; severityDefault = 'Low'; license = @(); applicableWhen = @{}; coveredBy = @(); evidence = @(); remediation = 'r'; learn = 'https://learn.microsoft.com/'; deepLink = $null; narrative = 'n'; frameworks = @{} }
        $make = { param([hashtable] $Own) $c = @{}; foreach ($k in $base.Keys) { $c[$k] = $base[$k] }; foreach ($k in $Own.Keys) { $c[$k] = $Own[$k] }; $c }
        @{ domain = 'test'; checks = @(
                (& $make @{ id = 'TG-001'; title = 'Share at target'; thresholds = @{ minSharePct = $null }; pass = 'facts.sharePct >= thresholds.minSharePct' })
                (& $make @{ id = 'TG-002'; title = 'Every ring has grace'; thresholds = @{}; pass = 'facts.ringsWithoutGrace == 0' })
            )
        } | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $checks 'test.json')
        $script:TargetsEvaluate = {
            param([hashtable] $ProfileThresholds, [hashtable] $BaselineThresholds, [hashtable] $Facts, [hashtable] $NotApplicable)
            $dir = Join-Path $script:Targets "run-$([guid]::NewGuid().ToString('n'))"
            New-Item -ItemType Directory -Path $dir | Out-Null
            $baseline = Join-Path $dir 'baseline.json'
            @{ name = 'b'; checks = @('*'); thresholds = $(if ($BaselineThresholds) { @{ 'TG-001' = $BaselineThresholds } } else { @{} }) } | ConvertTo-Json -Depth 5 | Set-Content $baseline
            $profilePath = Join-Path $dir 'profile.json'
            @{ version = 1; thresholds = $(if ($ProfileThresholds) { $ProfileThresholds } else { @{} }) } | ConvertTo-Json -Depth 5 | Set-Content $profilePath
            $provider = { param($Evidence, $OrgProfile, $Thresholds) $r = @{ facts = $Facts }; if ($NotApplicable) { $r['notApplicable'] = $NotApplicable }; $r }.GetNewClosure()
            InModuleScope TenantKeep.Posture -Parameters @{ P = (Join-Path $script:Targets 'checks'); B = $baseline; Pr = $profilePath; Ev = $dir; Provider = $provider } {
                $run = Invoke-PostureCheckEvaluation -Catalog (Import-PostureCheckCatalog -Path $P) -Baseline (Import-PostureBaseline -Baseline $B) -OrgProfile (Import-PostureProfile -Path $Pr) -Evidence $Ev -FactProvider @{ test = $Provider }
                $by = @{}; foreach ($r in $run.results) { $by[[string]$r.id] = $r }; $by
            }
        }
    }

    It 'gives no answer while no target is set, and says what to set and where' {
        $r = (& $script:TargetsEvaluate $null $null @{ sharePct = 40; ringsWithoutGrace = 0 } $null)['TG-001']
        $r.status | Should -Be 'notEvaluated' -Because 'a target nobody chose cannot be met or missed'
        $r.reason | Should -Match '^No target set'
        $r.reason | Should -Match 'Minimum share \(%\)'
        $r.reason | Should -Match '"minSharePct"'
        $r.reason | Should -Match 'profile\.json'
        $r.reason | Should -Match 'TG-001'
        $r.reason | Should -Not -Match 'Data missing|in the evidence' -Because 'nothing is missing from the evidence'
    }

    It 'judges against a target the profile or the baseline sets' {
        (& $script:TargetsEvaluate @{ minSharePct = 50 } $null @{ sharePct = 40; ringsWithoutGrace = 0 } $null)['TG-001'].status | Should -Be 'fail'
        (& $script:TargetsEvaluate @{ minSharePct = 30 } $null @{ sharePct = 40; ringsWithoutGrace = 0 } $null)['TG-001'].status | Should -Be 'pass'
        (& $script:TargetsEvaluate $null @{ minSharePct = 50 } @{ sharePct = 40; ringsWithoutGrace = 0 } $null)['TG-001'].status | Should -Be 'fail'
    }

    It 'says the data is missing, not the target, when the fact has no value and a target is set' {
        $r = (& $script:TargetsEvaluate @{ minSharePct = 50 } $null @{ sharePct = $null; ringsWithoutGrace = 0 } $null)['TG-001']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '^Data missing: facts\.sharePct'
    }

    It 'marks a check the provider finds nothing to judge as not applicable, with its reason' {
        $by = & $script:TargetsEvaluate $null $null @{ sharePct = 40; ringsWithoutGrace = 0 } @{ 'TG-002' = 'No update ring, so there is no grace period to judge.' }
        $by['TG-002'].status | Should -Be 'notApplicable' -Because 'none of something is not a pass'
        $by['TG-002'].reason | Should -Be 'No update ring, so there is no grace period to judge.'
        (& $script:TargetsEvaluate $null $null @{ sharePct = 40; ringsWithoutGrace = 0 } $null)['TG-002'].status | Should -Be 'pass'
    }
}
