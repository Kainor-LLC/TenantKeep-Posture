# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The kinds of compliance policy and configuration profile Microsoft documents on Graph beta only: fully managed
# Android compliance (DEV-031), Enterprise Wi-Fi for iOS, Android and macOS (DEV-033 to DEV-035) and the macOS update
# profile (EP-034). The Intune collector reads both lists on beta and says so in a summary beside each; a list read on
# v1.0 before that may leave these kinds out, so finding none there is no answer, never a fail.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-intune-beta-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Judge = {
        param([System.Collections.IDictionary] $Files, [string[]] $Domain = @('devices', 'endpoint'))
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($name in $Files.Keys) { ConvertTo-Json -InputObject $Files[$name] -Depth 8 -AsArray:($Files[$name] -is [array]) | Set-Content (Join-Path $dir "$name.json") }
        '{ "version": 1, "platforms": ["windows", "macOS", "iOS", "android"], "licenses": ["Intune", "P1", "MDEBusiness"] }' | Set-Content (Join-Path $dir 'profile.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $run = Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath (Join-Path $dir 'profile.json') -PassThru
        $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
        $by
    }
    $script:Policy = { param([string] $Id, [string] $Type, [int] $Assignments = 1) [ordered]@{ Id = $Id; DisplayName = $Id; Type = $Type; CreatedDateTime = '2026-01-01T00:00:00Z'; LastModifiedDateTime = '2026-06-01T00:00:00Z'; Version = 1; Assignments = $Assignments; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable' } }
    $script:Profile = { param([string] $Id, [string] $Type, [int] $Assignments = 1) [ordered]@{ Id = $Id; DisplayName = $Id; Type = $Type; CreatedDateTime = '2026-01-01T00:00:00Z'; LastModifiedDateTime = '2026-06-01T00:00:00Z'; Assignments = $Assignments } }
    $script:Security = { param([string] $Id, [string] $Type, $Value) [ordered]@{ PolicyId = $Id; PolicyName = $Id; Type = $Type; Setting = 'wiFiSecurityType'; Value = $Value } }
    $script:OnBeta = { param([int] $Count) [ordered]@{ ApiVersion = 'beta'; Rows = $Count } }
    # A tenant that meets all five: each kind assigned, the Wi-Fi profiles on an enterprise security type.
    $script:Good = {
        [ordered]@{
            '09-intune-compliance-policies'                 = @((& $script:Policy 'cp-win' 'windows10CompliancePolicy'), (& $script:Policy 'cp-and' 'androidDeviceOwnerCompliancePolicy'))
            '09-intune-compliance-policies-summary'         = (& $script:OnBeta 2)
            '09-intune-config-profiles-templates'           = @((& $script:Profile 'wifi-ios' 'iosEnterpriseWiFiConfiguration'), (& $script:Profile 'wifi-and' 'androidDeviceOwnerEnterpriseWiFiConfiguration'), (& $script:Profile 'wifi-mac' 'macOSWiFiConfiguration'), (& $script:Profile 'upd-mac' 'macOSSoftwareUpdateConfiguration'))
            '09-intune-config-profiles-templates-summary'   = (& $script:OnBeta 4)
            '09-intune-config-profile-settings'             = @((& $script:Security 'wifi-ios' 'iosEnterpriseWiFiConfiguration' 'wpa2Enterprise'), (& $script:Security 'wifi-and' 'androidDeviceOwnerEnterpriseWiFiConfiguration' 'wpaEnterprise'), (& $script:Security 'wifi-mac' 'macOSWiFiConfiguration' 'wpaEnterprise'))
            '09-intune-config-profiles-settings-catalog'    = @()
            '09-intune-policy-settings'                     = @()
        }
    }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Kinds Microsoft lists on Graph beta only' {
    It 'passes DEV-031, DEV-033 to DEV-035 and EP-034 when each kind is assigned' {
        $by = & $script:Judge (& $script:Good)
        foreach ($id in 'DEV-031', 'DEV-033', 'DEV-034', 'DEV-035', 'EP-034') { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
    }

    It 'fails <Id> when <Why>' -ForEach @(
        @{ Id = 'DEV-031'; Why = 'the fully managed Android policy is assigned to nobody'; Edit = { param($f) $f['09-intune-compliance-policies'][1].Assignments = 0 } }
        @{ Id = 'DEV-031'; Why = 'the only Android policy is for personal work profiles'; Edit = { param($f) $f['09-intune-compliance-policies'][1].Type = 'androidWorkProfileCompliancePolicy' } }
        @{ Id = 'DEV-033'; Why = 'the iOS Wi-Fi profile uses a shared key'; Edit = { param($f) $f['09-intune-config-profile-settings'][0].Value = 'wpa2Personal' } }
        @{ Id = 'DEV-033'; Why = 'the iOS Wi-Fi profile is assigned to nobody'; Edit = { param($f) $f['09-intune-config-profiles-templates'][0].Assignments = 0; $f['09-intune-config-profile-settings'] = @($f['09-intune-config-profile-settings'] | Select-Object -Skip 1) } }
        @{ Id = 'DEV-034'; Why = 'the Android profile is not the Enterprise kind'; Edit = { param($f) $f['09-intune-config-profiles-templates'][1].Type = 'androidDeviceOwnerWiFiConfiguration'; $f['09-intune-config-profile-settings'][1].Type = 'androidDeviceOwnerWiFiConfiguration' } }
        @{ Id = 'DEV-035'; Why = 'the macOS Wi-Fi profile is on WPA2 Enterprise, which Microsoft''s test does not count for macOS'; Edit = { param($f) $f['09-intune-config-profile-settings'][2].Value = 'wpa2Enterprise' } }
        @{ Id = 'EP-034'; Why = 'the macOS update profile is assigned to nobody and no declarative update policy is assigned'; Edit = { param($f) $f['09-intune-config-profiles-templates'][3].Assignments = 0 } }
    ) {
        $files = & $script:Good
        & $Edit $files
        $by = & $script:Judge $files
        $by[$Id].status | Should -Be 'fail' -Because $by[$Id].reason
    }

    It 'passes EP-034 on an assigned declarative software update policy for macOS alone' {
        $files = & $script:Good
        $files['09-intune-config-profiles-templates'][3].Assignments = 0
        $files['09-intune-config-profiles-settings-catalog'] = @([ordered]@{ Id = 'sc-ddm'; Name = 'macOS updates'; Platforms = 'macOS'; Technologies = 'mdm,appleRemoteManagement'; TemplateFamily = 'none'; TemplateDisplayName = $null; SettingCount = 2; Assignments = 1; Targets = @('group') })
        $files['09-intune-policy-settings'] = @([ordered]@{ PolicyId = 'sc-ddm'; PolicyName = 'macOS updates'; TemplateFamily = 'none'; TemplateDisplayName = $null; Platforms = 'macOS'; SettingDefinitionId = 'enforcement_targetosversion'; Value = '15.2' })
        (& $script:Judge $files)['EP-034'].status | Should -Be 'pass'
    }

    It 'has no answer where a Wi-Fi profile of the kind does not say its security type' {
        $files = & $script:Good
        $files['09-intune-config-profile-settings'][0].Value = $null
        $by = & $script:Judge $files
        $by['DEV-033'].status | Should -Be 'notEvaluated'
        $files['09-intune-config-profile-settings'] = @($files['09-intune-config-profile-settings'] | Select-Object -Skip 1)
        (& $script:Judge $files)['DEV-033'].status | Should -Be 'notEvaluated' -Because 'a profile with no security type saved could be the enterprise one'
    }

    It 'has no answer on a beta list where a row that could be the one asked for does not say its kind or its assignments' {
        $files = & $script:Good
        $files['09-intune-compliance-policies'][1].Assignments = 0
        $files['09-intune-compliance-policies'][0].Remove('Type')
        $files['09-intune-config-profiles-templates'][0].Assignments = 0
        $files['09-intune-config-profiles-templates'][1].Remove('Assignments')
        $by = & $script:Judge $files
        $by['DEV-031'].status | Should -Be 'notEvaluated' -Because 'a policy that does not say its kind could be for fully managed Android'
        $by['DEV-033'].status | Should -Be 'notEvaluated' -Because 'a profile that does not say how often it is assigned could be the one'
    }

    It 'passes EP-034 on an assigned update profile when the settings catalog values were not collected' {
        $files = & $script:Good
        $files.Remove('09-intune-policy-settings')
        (& $script:Judge $files)['EP-034'].status | Should -Be 'pass'
    }

    It 'has no answer for EP-034 when no update profile is assigned and the declarative route cannot tell' {
        $files = & $script:Good
        $files['09-intune-config-profiles-templates'][3].Assignments = 0
        $files['09-intune-config-profiles-settings-catalog'] = @([ordered]@{ Id = 'sc-mac'; Name = 'macOS restrictions'; Platforms = 'macOS'; TemplateFamily = 'none'; TemplateDisplayName = $null; SettingCount = 1; Assignments = 1; Targets = @('group') })
        $files['09-intune-policy-settings'] = @([ordered]@{ PolicyId = 'sc-mac'; PolicyName = 'macOS restrictions'; TemplateFamily = 'none'; TemplateDisplayName = $null; Platforms = 'macOS'; SettingDefinitionId = 'com.apple.applicationaccess_allowairdrop'; Value = 'com.apple.applicationaccess_allowairdrop_false' })
        $r = (& $script:Judge $files)['EP-034']
        $r.status | Should -Be 'notEvaluated' -Because 'a policy that does not say its technologies could deliver the update settings'
        $files['09-intune-config-profiles-settings-catalog'][0].Technologies = 'mdm,appleRemoteManagement'
        (& $script:Judge $files)['EP-034'].status | Should -Be 'fail' -Because 'once every policy says its technologies, both routes were read whole'
        $files.Remove('09-intune-policy-settings')
        (& $script:Judge $files)['EP-034'].status | Should -Be 'notEvaluated' -Because 'without the settings catalog values the declarative route cannot tell'
    }

    It 'reads lists collected on Graph v1.0: a kind found passes, none found has no answer and says why' {
        $files = & $script:Good
        $files.Remove('09-intune-compliance-policies-summary'); $files.Remove('09-intune-config-profiles-templates-summary')
        $by = & $script:Judge $files
        foreach ($id in 'DEV-031', 'DEV-033', 'DEV-034', 'DEV-035', 'EP-034') { $by[$id].status | Should -Be 'pass' -Because 'what the list holds is there, whichever version read it' }
        $files['09-intune-compliance-policies'][1].Assignments = 0
        $files['09-intune-config-profiles-templates'][0].Assignments = 0
        $files['09-intune-config-profiles-templates'][3].Assignments = 0
        $by = & $script:Judge $files
        foreach ($id in 'DEV-031', 'DEV-033', 'EP-034') {
            $by[$id].status | Should -Be 'notEvaluated' -Because 'a list read on v1.0 may leave out a kind documented on beta only'
            $by[$id].reason | Should -Match 'v1\.0'
        }
        $by['DEV-015'].status | Should -Not -Be 'notEvaluated' -Because 'the checks that read the lists before still judge a v1.0 file'
    }
}
