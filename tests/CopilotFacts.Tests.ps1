# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-copilot-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Join-Path $script:Root 'evidence'
    New-Item -ItemType Directory -Path $script:Ev -Force | Out-Null
    $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $script:Ev "$Name.json") }
    & $w 'exo-01-audit-config' @{ UnifiedAuditLogIngestionEnabled = $true }
    & $w 'spo-tenant-settings' @{ DefaultSharingLinkType = 'Direct'; SharingCapability = 'ExternalUserAndGuestSharing'; RequireAnonymousLinksExpireInDays = -1 }
    & $w 'spo-restricted-search' @{ Mode = 'Enabled'; AllowedSites = 0 }
    & $w 'pv-01-sensitivity-labels' @(@{ DisplayName = 'Highly Confidential'; Guid = 'hc'; Priority = 3; EncryptionEnabled = $true; SiteAndGroupProtectionEnabled = $true; Disabled = $false }, @{ DisplayName = 'General'; Guid = 'g'; Priority = 1; EncryptionEnabled = $false; SiteAndGroupProtectionEnabled = $false; Disabled = $false })
    & $w 'pv-01-label-policies' @(@{ Name = 'Global'; Enabled = $true })
    & $w 'spo-sites' @(@{ Url = 'https://contoso.sharepoint.example/sites/Board'; SensitivityLabel = 'hc'; RestrictedAccessControl = $false; IsOneDrive = $false }, @{ Url = 'https://contoso.sharepoint.example/sites/Legal'; SensitivityLabel = 'hc'; RestrictedAccessControl = $true; IsOneDrive = $false }, @{ Url = 'https://contoso.sharepoint.example/sites/Social'; SensitivityLabel = 'g'; RestrictedAccessControl = $false; IsOneDrive = $false })
    & $w 'spo-sites-summary' @{ Ownerless = 2 }
    & $w 'gov-01-access-reviews' @(@{ Recurring = $true; Status = 'InProgress'; ScopeQuery = "/users?`$filter=(userType eq 'Guest')" })
    & $w 'gov-02-access-packages-summary' @{ Packages = 0 }
    & $w 'pv-02-dlp-policies' @(@{ Name = 'Copilot sensitive'; Enabled = $true; Mode = 'Enable'; Workload = 'Applications'; ApplicationLocation = 'Microsoft 365 Copilot' })
    $script:ProfilePath = Join-Path $script:Root 'profile.json'
    '{ "version": 1, "licenses": ["E5", "Copilot", "SAM", "P2"], "copilot": "deployed", "operations": { "copilotLabelInheritanceTestedUtc": "2026-10-01T00:00:00Z" } }' | Set-Content -LiteralPath $script:ProfilePath
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Copilot readiness gates' {
    BeforeAll {
        $script:Run = Invoke-PostureChecks -Evidence $script:Ev -ProfilePath $script:ProfilePath -Domain copilot -PassThru
        $script:By = @{}; foreach ($r in $script:Run.results) { $script:By[$r.id] = $r }
    }

    It 'evaluates 18 gates' { $script:Run.results.Count | Should -Be 18 }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'CP-001'; Status = 'pass' }
        @{ Id = 'CP-002'; Status = 'pass' }
        @{ Id = 'CP-003'; Status = 'notEvaluated' }
        @{ Id = 'CP-004'; Status = 'pass' }
        @{ Id = 'CP-005'; Status = 'fail' }
        @{ Id = 'CP-006'; Status = 'pass' }
        @{ Id = 'CP-007'; Status = 'fail' }
        @{ Id = 'CP-009'; Status = 'fail' }
        @{ Id = 'CP-011'; Status = 'fail' }
        @{ Id = 'CP-012'; Status = 'fail' }
        @{ Id = 'CP-013'; Status = 'pass' }
        @{ Id = 'CP-014'; Status = 'notEvaluated' }
        @{ Id = 'CP-016'; Status = 'pass' }
        @{ Id = 'CP-017'; Status = 'notEvaluated' }
        @{ Id = 'CP-018'; Status = 'fail' }
    ) { $script:By[$Id].status | Should -Be $Status -Because ($script:By[$Id].reason) }

    It 'names in CP-017''s reason the check that says how to add the baseline, rather than a step of a planning document' {
        $script:By['CP-017'].reason | Should -Match 'CP-003 says how to add it'
        $script:By['CP-017'].reason | Should -Not -Match '\(see C3\)'
    }

    It 'names the top-tier site without restricted access control' {
        $script:By['CP-007'].affectedCount | Should -Be 1
        $script:By['CP-007'].affected[0].name | Should -Match 'Board'
    }

    It 'carries the gate codes and hard flags in the catalog' {
        $cat = @(Get-PostureCheckCatalog -Domain copilot -Full)
        @($cat | Where-Object { $_.Gate.hard }).Id | Should -Be @('CP-001', 'CP-002', 'CP-003', 'CP-004', 'CP-006')
    }
}

Describe 'SharePoint Advanced Management and Copilot licences, read where the engine''s licence gate reads them (CP-002)' {
    BeforeAll {
        $script:LicEv = {
            param([string] $Name, $Skus)
            $ev = Join-Path $script:Root "ev-lic-$Name"
            Copy-Item -LiteralPath $script:Ev -Destination $ev -Recurse
            if ($null -ne $Skus) { ConvertTo-Json -InputObject @($Skus) -Depth 8 | Set-Content -LiteralPath (Join-Path $ev '01-subscribed-skus.json') }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $ev
        }
        $script:LicSku = { param([string] $Part, [string[]] $Plans) [ordered]@{ skuPartNumber = $Part; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 10 }; servicePlans = @(foreach ($n in $Plans) { [ordered]@{ servicePlanId = [guid]::NewGuid().ToString(); servicePlanName = $n; provisioningStatus = 'Success' } }) } }
        $script:CopilotFacts = { param([string] $Dir, [hashtable] $OrgProfile) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; P = $OrgProfile } { Get-PostureCopilotFact -Evidence $D -OrgProfile $P -Thresholds @{} } }
    }

    It 'takes SharePoint Advanced Management and Copilot from the subscriptions when the profile names no licence' {
        # Microsoft 365 Copilot brings SharePoint Advanced Management (licensing/features.json, sam impliedBy copilot).
        $ev = & $script:LicEv 'copilot' @(& $script:LicSku 'Microsoft_365_Copilot' @('M365_COPILOT_APPS', 'M365_COPILOT_TEAMS'))
        $f = & $script:CopilotFacts $ev @{ present = $true; licenses = @() }
        $f.facts.samLicensed | Should -BeTrue
        $f.facts.copilotLicensed | Should -BeTrue
        $f.notEvaluated.Contains('CP-002') | Should -BeFalse -Because 'the subscriptions say, read whole'
        $profilePath = Join-Path $script:Root 'profile-nolicences.json'
        '{ "version": 1, "licenses": [] }' | Set-Content -LiteralPath $profilePath
        $r = @((Invoke-PostureChecks -Evidence $ev -ProfilePath $profilePath -Domain copilot -PassThru).results | Where-Object { $_.id -eq 'CP-002' })[0]
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'has no answer on SharePoint Advanced Management when the subscriptions cannot show it, or nothing says' {
        # SharePoint Advanced Management has no service plan of its own, so subscriptions without Copilot cannot show it.
        $ev = & $script:LicEv 'spb' @(& $script:LicSku 'SPB' @('AAD_PREMIUM', 'INTUNE_A', 'ATP_ENTERPRISE'))
        $f = & $script:CopilotFacts $ev @{ present = $true; licenses = @() }
        $f.facts.samLicensed | Should -BeNullOrEmpty
        $f.facts.copilotLicensed | Should -BeFalse -Because 'Copilot has service plans, and none of these is one'
        $f.notEvaluated['CP-002'] | Should -Match 'cannot show'
        $ev = & $script:LicEv 'nothing' $null
        $f = & $script:CopilotFacts $ev @{ present = $true; licenses = @() }
        $f.facts.samLicensed | Should -BeNullOrEmpty
        $f.facts.copilotLicensed | Should -BeNullOrEmpty
        $f.notEvaluated['CP-002'] | Should -Match 'neither the profile nor the subscription list'
        # A profile that names licences is read first, as the engine reads it.
        $f = & $script:CopilotFacts $ev @{ present = $true; licenses = @('E5') }
        $f.facts.samLicensed | Should -BeFalse
        $f.notEvaluated.Contains('CP-002') | Should -BeFalse
        (& $script:CopilotFacts $ev @{ present = $true; licenses = @('SAM') }).facts.samLicensed | Should -BeTrue
    }
}

Describe 'Restricted SharePoint Search (CP-009)' {
    It 'gives <Status> for mode "<Mode>" with <Allowed> allowed sites' -ForEach @(
        @{ Mode = 'Restricted search mode is currently not set.'; Allowed = 0; Status = 'pass' }
        @{ Mode = 'Disabled'; Allowed = 0; Status = 'pass' }
        @{ Mode = 'Enabled'; Allowed = 0; Status = 'fail' }
        @{ Mode = 'Enabled'; Allowed = 3; Status = 'pass' }
        @{ Mode = ''; Allowed = 0; Status = 'notEvaluated' }
    ) {
        $ev = Join-Path $script:Root "ev-search-$([guid]::NewGuid().ToString('n'))"
        Copy-Item -LiteralPath $script:Ev -Destination $ev -Recurse
        ConvertTo-Json -InputObject @{ Mode = $Mode; AllowedSites = $Allowed } | Set-Content -LiteralPath (Join-Path $ev 'spo-restricted-search.json')
        $run = Invoke-PostureChecks -Evidence $ev -ProfilePath $script:ProfilePath -Domain copilot -PassThru
        @($run.results | Where-Object { $_.id -eq 'CP-009' })[0].status | Should -Be $Status
    }
}

Describe 'DLP for the Copilot location (CP-013)' {
    It 'gives <Status> for <Case>' -ForEach @(
        @{ Case = 'the Copilot location id'; Row = @{ Name = 'Copilot'; Enabled = $true; Mode = 'Enable'; Workload = 'Applications'; Locations = '[{"Workload":"Applications","Location":"470f2276-e011-4e9d-a6ec-20768be3a4b0"}]' }; Status = 'pass' }
        @{ Case = 'the CopilotExperiences plane'; Row = @{ Name = 'Copilot'; Enabled = $true; Mode = 'Enable'; Workload = 'Applications'; EnforcementPlanes = @('CopilotExperiences') }; Status = 'pass' }
        @{ Case = 'another app location'; Row = @{ Name = 'Apps'; Enabled = $true; Mode = 'Enable'; Workload = 'Applications'; Locations = '[{"Workload":"Applications","Location":"11111111-2222-3333-4444-555555555555"}]' }; Status = 'fail' }
        @{ Case = 'older evidence with the Applications workload only'; Row = @{ Name = 'Copilot'; Enabled = $true; Mode = 'Enable'; Workload = 'Applications' }; Status = 'pass' }
        @{ Case = 'a policy in simulation'; Row = @{ Name = 'Copilot'; Enabled = $true; Mode = 'TestWithNotifications'; Workload = 'Applications'; EnforcementPlanes = @('CopilotExperiences') }; Status = 'fail' }
    ) {
        $ev = Join-Path $script:Root "ev-dlp-$([guid]::NewGuid().ToString('n'))"
        Copy-Item -LiteralPath $script:Ev -Destination $ev -Recurse
        ConvertTo-Json -InputObject @($Row) -Depth 5 | Set-Content -LiteralPath (Join-Path $ev 'pv-02-dlp-policies.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $run = Invoke-PostureChecks -Evidence $ev -ProfilePath $script:ProfilePath -Domain copilot -PassThru
        @($run.results | Where-Object { $_.id -eq 'CP-013' })[0].status | Should -Be $Status
    }
}

Describe 'Copilot readiness page' {
    It 'leads with Blocked while a hard gate is not evaluated, lists the gates and the stopgap narrative' {
        $r = New-PostureReport -Evidence $script:Ev -ProfilePath $script:ProfilePath -Format Html, Markdown -OutputPath (Join-Path $script:Root 'out') -PassThru
        $r.Report.copilot.present | Should -BeTrue
        $r.Report.copilot.blocked | Should -BeTrue -Because 'C3 is not evaluated'
        @($r.Report.copilot.blockedBy | ForEach-Object { $_.code }) | Should -Be @('C3')
        $r.Report.copilot.readinessPct | Should -Be 50 -Because 'six of twelve evaluated gates pass'
        $r.Report.headline.copilotBlocked | Should -BeTrue
        $md = Get-Content -Raw (Join-Path $script:Root 'out' 'report.md')
        $md | Should -Match '### Copilot readiness'
        $md | Should -Match '\*\*Blocked\.\*\*'
        $md | Should -Match 'stopgaps'
        $html = Get-Content -Raw (Join-Path $script:Root 'out' 'report.html')
        $html | Should -Match '<section class="view" id="copilot"><h2>Copilot readiness</h2>'
        $html | Should -Match 'banner blocked'
        $html | Should -Not -Match 'na-panel">The 18 gates'
    }

    It 'counts an accepted gate apart from the ones that pass, with the readiness it always had' {
        $file = Join-Path $script:Root 'cp-exceptions.json'
        $plain = New-PostureReport -Evidence $script:Ev -ProfilePath $script:ProfilePath -Format Markdown -OutputPath (Join-Path $script:Root 'cp-plain') -PassThru
        $failing = @($plain.Report.copilot.gates | Where-Object { $_.status -eq 'fail' -and -not $_.hard })[0].id
        @(@{ check = $failing; justification = 'Decided'; owner = 'CISO'; approver = 'CISO'; expires = '2027-12-31' }) | ConvertTo-Json -AsArray | Set-Content $file
        $r = New-PostureReport -Evidence $script:Ev -ProfilePath $script:ProfilePath -Exceptions $file -Format Markdown -OutputPath (Join-Path $script:Root 'cp-accepted') -PassThru
        "$($r.Report.copilot.passed) $($r.Report.copilot.accepted) $($r.Report.copilot.covered) of $($r.Report.copilot.evaluated)" | Should -Be '6 1 0 of 12'
        $r.Report.copilot.readinessPct | Should -Be 58 -Because 'an accepted gate counts as ready, as before'
    }

    It 'says what passes and what is accepted or covered, in both formats, and nothing of it where there is none' {
        InModuleScope TenantKeep.Posture {
            $gate = { param([string] $Status, [bool] $Hard) [ordered]@{ id = 'CP-001'; code = 'C1'; hard = $Hard; title = 't'; status = $Status; reason = ''; affectedCount = 0 } }
            $say = { param($Gates) Get-PostureCopilotStanding -Gate @($Gates) }
            & $say @((& $gate 'pass' $true), (& $gate 'pass' $false), (& $gate 'fail' $false)) | Should -Be 'Every hard gate passes; 2 of 3 evaluated gates pass.'
            & $say @((& $gate 'acceptedRisk' $true), (& $gate 'coveredBy' $false), (& $gate 'pass' $false), (& $gate 'fail' $false), (& $gate 'notEvaluated' $false)) | Should -Be 'Every hard gate passes, is an accepted risk or is covered by another product; 1 of 4 evaluated gates pass, 1 covered by another product, 1 accepted. Covered and accepted gates count as ready.'
        }
    }
}

Describe 'Reports and reviews the admin provides' {
    It 'dates the oversharing baseline from the newest site permissions report beside profile.json, and reads attestation dates' {
        $root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cp-input-$([guid]::NewGuid().ToString('n'))"
        $client = Join-Path $root 'client'; $imports = Join-Path $client 'imports' 'sam-dag'
        New-Item -ItemType Directory -Path $imports -Force | Out-Null
        Copy-Item -Path (Join-Path $script:Ev '*') -Destination $root -Recurse -Force
        Set-Content -LiteralPath (Join-Path $imports 'Sharing links_2020-01-05.csv') -Value 'SiteUrl,Links'
        Set-Content -LiteralPath (Join-Path $imports 'site-permissions-sharepoint.csv') -Value @('Site URL,Anyone link count,People In Your Org link count,EEEU permission count,Everyone permission count,Report Date', "https://contoso.sharepoint.example/sites/a,0,0,0,0,$([datetime]::UtcNow.ToString('yyyy-MM-dd'))")
        $today = [datetime]::UtcNow.ToString('yyyy-MM-dd')
        @{ version = 1; licenses = @('E5', 'SAM', 'Copilot'); copilot = 'deployed'; attestations = @{ dspmReviewedUtc = "$($today)T00:00:00Z"; copilotSettingsReviewedUtc = '2020-01-01T00:00:00Z' } } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $client 'profile.json')
        $run = Invoke-PostureChecks -Evidence $root -ProfilePath (Join-Path $client 'profile.json') -Domain copilot -PassThru
        $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
        $by['CP-003'].status | Should -Be 'pass' -Because 'the report says it was made today'
        $by['CP-017'].status | Should -Be 'pass'
        $by['CP-014'].status | Should -Be 'pass'
        $by['CP-015'].status | Should -Be 'fail' -Because 'the review is years old'
        $by['CP-010'].status | Should -Be 'notEvaluated'
        $by['CP-010'].reason | Should -Match 'Record the date'
        Remove-Item -LiteralPath $root -Recurse -Force
    }
    It 'says where the report goes when none is on file' {
        $r = @($script:Run.results | Where-Object { $_.id -eq 'CP-003' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'imports'
        $r.reason | Should -Match 'SharePoint admin center'
    }
}

