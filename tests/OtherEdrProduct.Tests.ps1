# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A tenant that names its own endpoint detection product (thirdParty.edr): DEV-010 and EP-001 stop asking for the
# policies that only configure Microsoft Defender, say so, and keep asking for the rest.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Policy = { param([string] $Family, [string] $Template = '') [ordered]@{ Id = [guid]::NewGuid().ToString(); Name = $Family; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = $Family; TemplateDisplayName = $Template; Assignments = 1; Targets = @('group') } }
    $script:Windows = & $script:Policy 'baseline' 'Security Baseline for Windows 10 and later'
    $script:Edge = & $script:Policy 'baseline' 'Security Baseline for Microsoft Edge'
    $script:Defender = & $script:Policy 'baseline' 'Microsoft Defender for Endpoint Security Baseline'
    $script:Disk = & $script:Policy 'endpointSecurityDiskEncryption'
    $script:Firewall = & $script:Policy 'endpointSecurityFirewall'
    $script:Judge = {
        param([object[]] $Catalog, $Edr)
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        ConvertTo-Json -InputObject @($Catalog) -Depth 8 | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
        $org = [ordered]@{ version = 1; licenses = @('E5', 'Intune'); platforms = @('windows') }
        if ($null -ne $Edr) { $org.thirdParty = @{ edr = $Edr } }
        ConvertTo-Json -InputObject $org -Depth 8 | Set-Content (Join-Path $dir 'profile.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $by = @{}
        foreach ($r in (Invoke-PostureChecks -Evidence $dir -Domain devices, endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru).results) { $by[$r.id] = $r }
        $by
    }
}

Describe 'DEV-010 and EP-001 where the profile names another endpoint detection product' {
    It 'asks for disk encryption and the firewall only, and the two baselines that are not Defender''s, and says what was left out' {
        $by = & $script:Judge @($script:Disk, $script:Firewall, $script:Windows, $script:Edge) 'CrowdStrike'
        $by['DEV-010'].status | Should -Be 'pass'
        $by['DEV-010'].observed.endpointSecurityFamiliesRequired | Should -Be 2
        $by['DEV-010'].reason | Should -Be 'The antivirus, attack surface reduction and endpoint detection and response policies were left out, because the profile names CrowdStrike for endpoint detection; verify that protection there.'
        $by['DEV-010'].judgedOnPart | Should -BeNullOrEmpty
        $by['EP-001'].status | Should -Be 'pass'
        $by['EP-001'].reason | Should -Be 'The Defender for Endpoint baseline was left out, because the profile names CrowdStrike for endpoint detection; verify that protection there.'
        $by['EP-001'].observed.baselineDefender | Should -Be 'not required (CrowdStrike)'
    }

    It 'still fails what the product does not do' {
        $by = & $script:Judge @($script:Disk, $script:Windows, $script:Defender, (& $script:Policy 'endpointSecurityAntivirus'), (& $script:Policy 'endpointSecurityAttackSurfaceReductionRules'), (& $script:Policy 'endpointSecurityEndpointDetectionAndResponse')) 'SentinelOne'
        $by['DEV-010'].status | Should -Be 'fail' -Because 'the left-out types do not make up for the firewall'
        @($by['DEV-010'].affected.name) | Should -Be @('firewall')
        $by['DEV-010'].reason | Should -Match 'SentinelOne'
        $by['EP-001'].status | Should -Be 'fail'
        @($by['EP-001'].affected.name) | Should -Be @('Edge baseline')
        $by['EP-001'].observed.baselineDefender | Should -BeTrue -Because 'it is assigned'
        $by['EP-001'].reason | Should -Match 'SentinelOne'
    }

    It 'has no answer, and no fail, where a policy does not say its type' {
        $vague = & $script:Policy 'endpointSecurityFirewall'; $vague.Remove('TemplateFamily')
        $by = & $script:Judge @($script:Disk, $script:Firewall, $script:Windows, $vague) 'CrowdStrike'
        $by['DEV-010'].status | Should -Be 'notEvaluated'
        $by['EP-001'].status | Should -Be 'notEvaluated'
    }

    It 'asks for all of them, with no word of another product, where the profile says <_>' -ForEach @('none', '', $null) {
        $by = & $script:Judge @($script:Disk, $script:Firewall, $script:Windows, $script:Edge) $_
        $by['DEV-010'].status | Should -Be 'fail'
        $by['DEV-010'].observed.endpointSecurityFamiliesRequired | Should -Be 5
        @($by['DEV-010'].affected.name) | Should -Be @('antivirus', 'attackSurfaceReduction', 'endpointDetectionAndResponse')
        $by['DEV-010'].reason | Should -BeNullOrEmpty
        $by['EP-001'].status | Should -Be 'fail'
        @($by['EP-001'].affected.name) | Should -Be @('Defender for Endpoint baseline')
        $by['EP-001'].observed.baselineDefender | Should -BeFalse
        $by['EP-001'].reason | Should -BeNullOrEmpty
    }
}
