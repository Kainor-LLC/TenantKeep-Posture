# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The Purview provider weighs two licences: Audit (Premium), which makes a retention policy expected (PV-001), and
# Endpoint DLP, which adds devices to the workloads a DLP policy must cover (PV-005). It reads them where the engine's
# licence gate reads them (Get-PostureHeldLicence): the profile when it names some, else the subscriptions read whole.
# Every value is made up.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-purview-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Folder = {
        param([string] $Name, [hashtable] $Files)
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($k in $Files.Keys) { ConvertTo-Json -InputObject $Files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $dir
    }
    $script:Purview = { param([string] $Dir, [hashtable] $OrgProfile = @{ present = $true; licenses = @() }) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; P = $OrgProfile } { Get-PosturePurviewFact -Evidence $D -OrgProfile $P -Thresholds @{} } }
    $script:Sku = { param([string] $Part, [string[]] $Plans) [ordered]@{ skuPartNumber = $Part; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 10 }; servicePlans = @(foreach ($n in $Plans) { [ordered]@{ servicePlanId = [guid]::NewGuid().ToString(); servicePlanName = $n; provisioningStatus = 'Success' } }) } }
    $script:E5 = & $script:Sku 'SPE_E5' @('AAD_PREMIUM_P2', 'M365_ADVANCED_AUDITING', 'MICROSOFTENDPOINTDLP', 'MIP_S_CLP2')
    $script:Spb = & $script:Sku 'SPB' @('AAD_PREMIUM', 'INTUNE_A', 'ATP_ENTERPRISE', 'MIP_S_CLP1')
    $script:Audit = @{ UnifiedAuditLogIngestionEnabled = $true; AdminAuditLogEnabled = $true }
    # One enforced DLP policy on the four Microsoft 365 workloads, none on devices.
    $script:Dlp = @(@{ Name = 'Four workloads'; Enabled = $true; Mode = 'Enable'; Workload = 'Exchange, SharePoint, OneDriveForBusiness, Teams'; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsLocation = @('All'); EndpointDlpLocation = @() })
    $script:NoLicences = Join-Path $script:Root 'profile-nolicences.json'
    '{ "version": 1, "licenses": [] }' | Set-Content -LiteralPath $script:NoLicences
    $script:Judge = {
        param([string] $Dir, [string] $Id)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        @((Invoke-PostureChecks -Evidence $Dir -Domain purview -ProfilePath $script:NoLicences -PassThru).results | Where-Object { $_.id -eq $Id })[0]
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Audit retention where the licence allows a policy (PV-001)' {
    It 'fails with no retention policy when the profile names no licence and the subscriptions carry Audit (Premium)' {
        $dir = & $script:Folder 'pv001-e5' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @(); '01-subscribed-skus' = @($script:E5) }
        $f = & $script:Purview $dir
        $f.facts.premiumAuditExpected | Should -BeTrue
        $f.facts.auditRetentionOk | Should -BeFalse
        $r = & $script:Judge $dir 'PV-001'
        $r.status | Should -Be 'fail' -Because "the subscriptions carry Audit (Premium) and no retention policy exists ($($r.reason))"
    }

    It 'passes with no retention policy on subscriptions without Audit (Premium)' {
        $dir = & $script:Folder 'pv001-spb' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @(); '01-subscribed-skus' = @($script:Spb) }
        (& $script:Purview $dir).facts.premiumAuditExpected | Should -BeFalse
        (& $script:Judge $dir 'PV-001').status | Should -Be 'pass'
    }

    It 'has no answer with no retention policy when nothing says whether Audit (Premium) is held' {
        $dir = & $script:Folder 'pv001-unknown' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @() }
        $f = & $script:Purview $dir
        $f.facts.premiumAuditExpected | Should -BeNullOrEmpty
        $f.facts.auditRetentionOk | Should -BeNullOrEmpty
        $r = & $script:Judge $dir 'PV-001'
        $r.status | Should -Be 'notEvaluated' -Because 'not knowing the licence is not "no policy expected"'
        # The reason says what is not known and what settles it, not that the evidence is from an older version.
        $r.reason | Should -Match 'Audit \(Premium\)'
        $r.reason | Should -Match 'New-PostureProfile -Licenses'
        $r.reason | Should -Not -Match 'older version'
        # A plan carried under a suffixed name (a government cloud's) is one the subscriptions cannot show.
        $dir = & $script:Folder 'pv001-suffixed' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @(); '01-subscribed-skus' = @(& $script:Sku 'SPB' @('AAD_PREMIUM', 'M365_ADVANCED_AUDITING_GOV')) }
        (& $script:Purview $dir).facts.auditRetentionOk | Should -BeNullOrEmpty
        # A retention policy that exists passes whatever the licence.
        $dir = & $script:Folder 'pv001-policy' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @(@{ Name = 'Year'; RetentionDuration = 'TwelveMonths' }) }
        (& $script:Purview $dir).facts.auditRetentionOk | Should -BeTrue
    }
}

Describe 'Audit retention beside an add-on the report does not know (PV-001, M148)' {
    # Business Premium with an add-on whose part number the report does not know. From the subscriptions the
    # provider asks for Audit (Premium)'s own plan, which none carries, so no retention policy is expected. A profile
    # made from them records E5 as not known, which an unknown part number leaves not known, so there is no answer,
    # and the reason says which licence and how to settle it.
    BeforeAll {
        $script:AddOn = & $script:Sku 'UNLISTED_SERVER_ADDON' @('UNLISTED_SERVER_PLAN')
        $script:Detected = @{ present = $true; licenses = @('BusinessPremium', 'P1', 'Intune', 'MDO1', 'IP1'); licensesUnknown = @{ SAM = @(); E3 = @('UNLISTED_SERVER_ADDON'); E5 = @('UNLISTED_SERVER_ADDON'); EntraSuite = @('UNLISTED_SERVER_ADDON') } }
    }

    It 'expects no retention policy from the subscriptions, and says what the profile cannot tell' {
        $dir = & $script:Folder 'pv001-addon' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @(); '01-subscribed-skus' = @($script:Spb, $script:AddOn) }
        (& $script:Purview $dir).facts.premiumAuditExpected | Should -BeFalse
        (& $script:Judge $dir 'PV-001').status | Should -Be 'pass'
        $f = & $script:Purview $dir $script:Detected
        $f.facts.auditRetentionOk | Should -BeNullOrEmpty -Because 'a suite the report does not know may be E5 under a name of its own'
        $f.notEvaluated['PV-001'] | Should -Match 'the profile records E5'
        $f.notEvaluated['PV-001'] | Should -Not -Match 'older version'
    }

    It 'says the profile cannot tell when the subscriptions were not read, and never that the evidence is old' {
        $dir = & $script:Folder 'pv001-profile-only' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @() }
        $f = & $script:Purview $dir $script:Detected
        $f.facts.auditRetentionOk | Should -BeNullOrEmpty
        $f.notEvaluated['PV-001'] | Should -Match 'E5'
        $f.notEvaluated['PV-001'] | Should -Match 'New-PostureProfile'
        # The audit log off fails whatever the licence: no reason takes that answer away.
        $dir = & $script:Folder 'pv001-off' @{ 'exo-01-audit-config' = @{ UnifiedAuditLogIngestionEnabled = $false; AdminAuditLogEnabled = $true }; 'pv-05-audit-retention-policies' = @() }
        (& $script:Purview $dir $script:Detected).notEvaluated.ContainsKey('PV-001') | Should -BeFalse
    }

    # M149: a profile written by hand records nothing as not known (no licensesUnknown). Where it lists a suite whose
    # licences the report cannot resolve (M365A5), the reason names that suite, and never says the profile records
    # licences the subscriptions could not show. The tokens it names are joined once ("A, B and C").
    It 'names the suite a hand-written profile lists, and joins a recorded list once' {
        $dir = & $script:Folder 'pv001-handwritten' @{ 'exo-01-audit-config' = $script:Audit; 'pv-05-audit-retention-policies' = @() }
        $f = & $script:Purview $dir @{ present = $true; licenses = @('M365A5') }
        $f.facts.auditRetentionOk | Should -BeNullOrEmpty -Because 'what M365A5 brings is not known'
        $f.notEvaluated['PV-001'] | Should -Match 'the profile lists M365A5, a suite whose features this report cannot resolve'
        $f.notEvaluated['PV-001'] | Should -Not -Match 'records|could not show'
        $f.notEvaluated['PV-001'] | Should -Match 'Replace M365A5 in the profile with the licences the tenant holds' -Because 'beside the suite name, what the tenant does not hold stays not known'
        $f.notEvaluated['PV-001'] | Should -Not -Match 'List AuditPremium in the profile'
        $f = & $script:Purview $dir @{ present = $true; licenses = @('M365A5', 'M365G5') }
        $f.notEvaluated['PV-001'] | Should -Match 'the profile lists M365A5 and M365G5, suites whose features this report cannot resolve'
        # A detected profile that records three of the tokens as not known names them in one list.
        $f = & $script:Purview $dir @{ present = $true; licenses = @('BusinessPremium'); licensesUnknown = @{ AuditPremium = @('X'); E5 = @('X'); Purview = @('X') } }
        $f.notEvaluated['PV-001'] | Should -Match 'the profile records AuditPremium, E5 and Purview as licences the subscriptions it was made from could not show'
        $f.notEvaluated['PV-001'] | Should -Match 'List AuditPremium in the profile if the tenant holds it'
    }
}

Describe 'DLP on every workload, devices where Endpoint DLP is held (PV-005)' {
    It 'asks for devices when the profile names no licence and the subscriptions carry Endpoint DLP' {
        $dir = & $script:Folder 'pv005-e5' @{ 'pv-02-dlp-policies' = $script:Dlp; 'pv-02-dlp-rules' = @(); '01-subscribed-skus' = @($script:E5) }
        $f = & $script:Purview $dir
        $f.facts.dlpWorkloadsMissing | Should -Be 1
        @($f.affected.dlpWorkloadsMissing | ForEach-Object { $_.name }) | Should -Be @('EndpointDevices')
        $r = & $script:Judge $dir 'PV-005'
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'does not ask for devices on subscriptions without Endpoint DLP, and has no answer when nothing says' {
        $dir = & $script:Folder 'pv005-spb' @{ 'pv-02-dlp-policies' = $script:Dlp; 'pv-02-dlp-rules' = @(); '01-subscribed-skus' = @($script:Spb) }
        (& $script:Purview $dir).facts.dlpWorkloadsMissing | Should -Be 0
        $dir = & $script:Folder 'pv005-unknown' @{ 'pv-02-dlp-policies' = $script:Dlp; 'pv-02-dlp-rules' = @() }
        (& $script:Purview $dir).facts.dlpWorkloadsMissing | Should -BeNullOrEmpty -Because 'whether devices are owed is not known'
        # Endpoint DLP's plan carried under a suffixed name (a government cloud's) is one the subscriptions cannot
        # show: devices are neither owed nor excused, so all four workloads covered is no answer, never a pass.
        $dir = & $script:Folder 'pv005-suffixed' @{ 'pv-02-dlp-policies' = $script:Dlp; 'pv-02-dlp-rules' = @(); '01-subscribed-skus' = @(& $script:Sku 'SPB' @('AAD_PREMIUM', 'MICROSOFTENDPOINTDLP_GOV')) }
        $f = & $script:Purview $dir
        $f.facts.dlpWorkloadsMissing | Should -BeNullOrEmpty -Because 'the subscriptions cannot show whether Endpoint DLP is held'
        (& $script:Judge $dir 'PV-005').status | Should -Be 'notEvaluated'
        # A workload missing whatever the licence is a gap that stands.
        $teamsOff = @(@{ Name = 'Three'; Enabled = $true; Mode = 'Enable'; Workload = 'Exchange, SharePoint, OneDriveForBusiness'; ExchangeLocation = @('All'); SharePointLocation = @('All'); OneDriveLocation = @('All'); TeamsLocation = @(); EndpointDlpLocation = @() })
        $dir = & $script:Folder 'pv005-unknown-teams' @{ 'pv-02-dlp-policies' = $teamsOff; 'pv-02-dlp-rules' = @() }
        $f = & $script:Purview $dir
        $f.facts.dlpWorkloadsMissing | Should -BeGreaterOrEqual 1
        @($f.affected.dlpWorkloadsMissing | ForEach-Object { $_.name }) | Should -Contain 'Teams'
    }

    It 'reads the profile first when it names licences, as the engine does' {
        $dir = & $script:Folder 'pv005-profile' @{ 'pv-02-dlp-policies' = $script:Dlp; 'pv-02-dlp-rules' = @(); '01-subscribed-skus' = @($script:Spb) }
        (& $script:Purview $dir @{ present = $true; licenses = @('E5') }).facts.dlpWorkloadsMissing | Should -Be 1
    }
}
