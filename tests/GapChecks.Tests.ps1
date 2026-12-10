# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-gaps-$([guid]::NewGuid().ToString('n'))"
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Checks = {
        param([string] $Dir, [string[]] $Domain, [string] $ProfileJson)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $p = @{ ProfilePath = $script:Licensed }
        if ($ProfileJson) {
            # A profile that names no licences is given every licence, as the default above.
            $doc = $ProfileJson | ConvertFrom-Json -AsHashtable
            if (-not $doc.Contains('licenses')) { $doc['licenses'] = @(Get-TestLicenceToken) }
            $pf = Join-Path $Dir 'profile.json'; $doc | ConvertTo-Json -Depth 10 | Set-Content $pf; $p.ProfilePath = $pf
        }
        $r = Invoke-PostureChecks -Evidence $Dir -Domain $Domain -PassThru @p; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Gap checks from existing evidence' {
    It 'judges outbound spam action, the attachment filter and partner connectors' {
        $d = Join-Path $script:Root 'mail'
        & $script:Write $d 'exo-04-outbound-spam' @(@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Off'; ActionWhenThresholdReached = 'Alert' }, @{ Name = 'Strict'; AutoForwardingMode = 'Off'; ActionWhenThresholdReached = 'BlockUser' })
        & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; ZapEnabled = $true; EnableFileFilter = $true }, @{ Name = 'Legacy'; ZapEnabled = $true; EnableFileFilter = $false })
        & $script:Write $d 'exo-03-inbound-connectors' @(@{ Name = 'Partner A'; Enabled = $true; ConnectorType = 'Partner'; RestrictDomainsToCertificate = $true; RestrictDomainsToIPAddresses = $false }, @{ Name = 'Partner B'; Enabled = $true; ConnectorType = 'Partner'; RestrictDomainsToCertificate = $false; RestrictDomainsToIPAddresses = $false }, @{ Name = 'OnPrem'; Enabled = $true; ConnectorType = 'OnPremises' })
        $by = & $script:Checks $d 'email'
        $by['EM-022'].affected.name | Should -Be @('Default')
        $by['EM-023'].affected.name | Should -Be @('Legacy')
        $by['EM-024'].affected.name | Should -Be @('Partner B') -Because 'only partner connectors are judged, and Partner A requires a certificate'
    }

    It 'fails OneDrive Anyone links even when the tenant allows them for sites' {
        $d = Join-Path $script:Root 'spo'
        & $script:Write $d 'spo-tenant-settings' @{ SharingCapability = 'ExternalUserAndGuestSharing'; OneDriveSharingCapability = 'ExternalUserAndGuestSharing' }
        (& $script:Checks $d 'collaboration')['CL-016'].status | Should -Be 'fail'
    }

    It 'reads personal enrollment against the BYOD stance, and the no-policy compliance default' {
        $d = Join-Path $script:Root 'dev'
        & $script:Write $d '09-intune-enrollment-restrictions' @(@{ Type = 'deviceEnrollmentPlatformRestrictionsConfiguration'; Assignments = 1; windowsPersonalBlocked = $true; iosPersonalBlocked = $true; androidPlatformBlocked = $false; androidPersonalBlocked = $false; androidForWorkPlatformBlocked = $false; androidForWorkPersonalBlocked = $true; macOSPersonalBlocked = $false })
        & $script:Write $d '09-intune-settings' @{ SecureByDefault = $true }
        $mam = & $script:Checks $d 'devices' '{ "version": 1, "byod": "mam", "platforms": ["windows", "iOS", "android"] }'
        $mam['DEV-016'].affected.name | Should -Be @('android') -Because 'macOS is not in the profile''s platforms'
        $mam['DEV-017'].status | Should -Be 'pass'
        $mdm = & $script:Checks $d 'devices' '{ "version": 1, "byod": "mdm", "platforms": ["windows", "iOS", "android"] }'
        $mdm['DEV-016'].status | Should -Be 'pass' -Because 'a full-management stance means personal enrollment is intended'
    }

    It 'has no answer on the no-policy compliance default when Microsoft sent no Intune settings, and says so' {
        # The file the collector writes when the deviceManagement answer carries no settings: every property left out.
        $d = Join-Path $script:Root 'dev-nosettings'
        & $script:Write $d '09-intune-settings' @{}
        $r = (& $script:Checks $d 'devices')['DEV-017']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Microsoft sent no Intune compliance settings'
        $r.reason | Should -Not -Match 'older version'
        # The collector reads the whole deviceManagement object, the one documented place for the setting, and a live
        # tenant sent no settings with it (M148): another collection reads the same, so the reason does not promise it.
        $r.reason | Should -Not -Match 'Collect Intune again'
        $r.reason | Should -Match 'Intune admin center'
    }

    # M148: the enrollment configurations that are not platform restrictions (the device limit, the Enrollment Status
    # Page, Windows Hello for Business, Windows restore) carry a count of assignments and no Targets on a live tenant,
    # by design: the collector writes Targets on platform restrictions alone. None of them is read as a row from a run
    # before 0.4.1, and none leaves a check without an answer.
    It 'reads the enrollment configurations that are not restrictions without taking them for an older collection' {
        $d = Join-Path $script:Root 'enroll-kinds'
        & $script:Write $d '09-intune-enrollment-restrictions' @(
            [ordered]@{ Id = 'limit'; DisplayName = 'All users and all devices'; Type = 'deviceEnrollmentLimitConfiguration'; Priority = 0; Assignments = 1 }
            [ordered]@{ Id = 'default'; DisplayName = 'All users and all devices'; Type = 'deviceEnrollmentPlatformRestrictionsConfiguration'; Priority = 0; Assignments = 1; ConfigurationType = 'defaultPlatformRestrictions'; Targets = @('allUsers'); windowsPlatformBlocked = $false; windowsPersonalBlocked = $true; macOSPlatformBlocked = $false; macOSPersonalBlocked = $true; iosPlatformBlocked = $false; iosPersonalBlocked = $true; androidPlatformBlocked = $true; androidPersonalBlocked = $true; androidForWorkPlatformBlocked = $false; androidForWorkPersonalBlocked = $true }
            [ordered]@{ Id = 'hello'; DisplayName = 'All users and all devices'; Type = 'deviceEnrollmentWindowsHelloForBusinessConfiguration'; Priority = 0; Assignments = 1; State = 'notConfigured' }
            [ordered]@{ Id = 'esp'; DisplayName = 'All users and all devices'; Type = 'windows10EnrollmentCompletionPageConfiguration'; Priority = 0; Assignments = 1; ShowInstallationProgress = $true; AllowDeviceUseOnInstallFailure = $false }
            [ordered]@{ Id = 'restore'; DisplayName = 'All users and all devices'; Type = 'windowsRestoreDeviceEnrollmentConfiguration'; Priority = 0; Assignments = 1; State = 'enabled' }
        )
        # The experience domain reads a folder that has some Intune settings evidence.
        & $script:Write $d '09-intune-policy-settings' @()
        $by = & $script:Checks $d @('devices', 'experience') '{ "version": 1, "byod": "mam", "platforms": ["windows", "iOS", "android", "macOS"] }'
        $by['DEV-009'].status | Should -Be 'pass' -Because "the default restriction blocks personal Windows devices ($($by['DEV-009'].reason))"
        $by['DEV-016'].status | Should -Be 'pass' -Because $by['DEV-016'].reason
        $by['DEV-036'].status | Should -Be 'fail' -Because 'no enrollment notification is assigned'
        $by['UX-003'].status | Should -Be 'pass' -Because $by['UX-003'].reason
        $by['UX-004'].status | Should -Be 'pass' -Because $by['UX-004'].reason
        foreach ($id in 'DEV-009', 'DEV-016', 'DEV-036', 'UX-003', 'UX-004') { [string]$by[$id].reason | Should -Not -Match '0\.4\.1|older|before' -Because $id }
    }

    It 'passes DEV-018 for a hybrid tenant once GPOs are analysed, and lists them in the inventory lowest support first' {
        $d = Join-Path $script:Root 'gpo'
        & $script:Write $d '09-intune-gpo-analytics' @(@{ DisplayName = 'Browser'; MigrationReadiness = 'complete'; TotalSettings = 10; SupportedSettings = 10; SupportedPercent = 100; TargetedInActiveDirectory = $true }, @{ DisplayName = 'Legacy drive maps'; MigrationReadiness = 'none'; TotalSettings = 8; SupportedSettings = 0; SupportedPercent = 0; TargetedInActiveDirectory = $true })
        $by = & $script:Checks $d 'devices' '{ "version": 1, "identityModel": "hybrid-connect" }'
        $by['DEV-018'].status | Should -Be 'pass'
        $inv = InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { param($D) Clear-PostureEvidenceCache; @(Get-PostureInventory -Evidence $D) | Where-Object key -EQ 'gpo-analytics' }
        $inv.rows[0].GPO | Should -Be 'Legacy drive maps'
        $inv.rows[0].Readiness | Should -Be 'None'
    }

    It 'judges Microsoft 365 Backup coverage and pay-as-you-go budgets, and lets a backup vendor cover OP-008' {
        $d = Join-Path $script:Root 'payg'
        & $script:Write $d 'az-11-m365-backup' @{ ServiceStatus = 'enabled'; SharePointPolicies = 1; OneDrivePolicies = 1; ExchangePolicies = 0 }
        & $script:Write $d 'az-10-m365-payg' @(@{ SubscriptionId = 'sub-1'; Services = @(@{ Name = 'Microsoft 365 Backup'; Cost = 12.5; Currency = 'USD' }); Budgets = 0 })
        & $script:Write $d 'az-01-subscriptions' @(@{ SubscriptionId = 'sub-1'; Name = 'Billing'; State = 'Enabled'; AtTenantRoot = $false; ManagementGroupChain = 'Tenant Root / Platform' })
        $by = & $script:Checks $d @('operations', 'azure') '{ "version": 1, "azure": "platform", "thirdParty": { "backup": "none" } }'
        $by['OP-008'].status | Should -Be 'fail' -Because 'Exchange has no active policy'
        $by['AZ-023'].affected.name | Should -Be @('sub-1')
        $vendor = & $script:Checks $d @('operations') '{ "version": 1, "thirdParty": { "backup": "Veeam" } }'
        $vendor['OP-008'].status | Should -Be 'coveredBy'
    }

    It 'fails OP-008 from the bill when no subscription pays for Backup, and says what that rests on' {
        $d = Join-Path $script:Root 'backup-not-billed'
        & $script:Write $d 'az-11-m365-backup' @{ ServiceStatus = $null; ServiceStatusRead = $false; Billed = $false; SubscriptionsRead = 2; SharePointPolicies = $null; OneDrivePolicies = $null; ExchangePolicies = $null }
        $r = (& $script:Checks $d @('operations') '{ "version": 1, "thirdParty": { "backup": "none" } }')['OP-008']
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match '^None of the 2 Azure subscriptions this run read was billed for Microsoft 365 Backup'
    }

    It 'judges OP-008 on the policies when the service status could not be read, and has no answer when they would pass it' {
        $plain = '{ "version": 1, "thirdParty": { "backup": "none" } }'
        $gap = Join-Path $script:Root 'backup-status-unknown-gap'
        & $script:Write $gap 'az-11-m365-backup' @{ ServiceStatus = $null; ServiceStatusRead = $false; SharePointPolicies = 1; OneDrivePolicies = 0; ExchangePolicies = 0 }
        (& $script:Checks $gap @('operations') $plain)['OP-008'].status | Should -Be 'fail' -Because 'two workloads have no active policy, whatever the service status is'
        $all = Join-Path $script:Root 'backup-status-unknown-all'
        & $script:Write $all 'az-11-m365-backup' @{ ServiceStatus = $null; ServiceStatusRead = $false; SharePointPolicies = 1; OneDrivePolicies = 1; ExchangePolicies = 1 }
        $r = (& $script:Checks $all @('operations') $plain)['OP-008']
        $r.status | Should -Be 'notEvaluated' -Because 'three active policies do not say the service is not locked'
        $r.reason | Should -Match 'm365BackupEnabled'
    }
}

