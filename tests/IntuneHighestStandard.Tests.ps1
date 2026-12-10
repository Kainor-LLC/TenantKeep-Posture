# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The Intune checks of the second look at Microsoft's Zero Trust Assessment: DEV-025 (51015), EP-047
# (24560), EP-048 (41051), EP-049 (41119), EP-050 (51001), EP-051 (51014) and UX-025 (24823). Evidence as
# the Intune collector writes it; every value is made up.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'pester' } }
    # A row with some properties changed; 'gone' takes one out.
    $script:With = { param([System.Collections.IDictionary] $Row, [hashtable] $Set = @{}) $r = [ordered]@{}; foreach ($k in @($Row.get_Keys())) { $r[$k] = $Row[$k] }; foreach ($k in @($Set.get_Keys())) { if ("$($Set[$k])" -eq 'gone') { $r.Remove($k) } else { $r[$k] = $Set[$k] } }; $r }
    # One evidence folder from a table of files (null leaves a file out), judged in one domain.
    $script:Judge = {
        param([string] $Domain, [hashtable] $Files, [string[]] $Platforms = @('windows'), [string[]] $Licenses = @('Intune', 'P1'))
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($n in @($Files.get_Keys())) { if ($null -ne $Files[$n]) { ConvertTo-Json -InputObject $Files[$n] -Depth 8 | Set-Content (Join-Path $dir "$n.json") } }
        @{ version = 1; licenses = $Licenses; platforms = $Platforms } | ConvertTo-Json | Set-Content (Join-Path $dir 'profile.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath (Join-Path $dir 'profile.json') -PassThru).results) { $by[$r.id] = $r }
        $by
    }
    $script:Catalog = { param([string] $Id, [hashtable] $Set = @{}) & $script:With ([ordered]@{ Id = $Id; Name = "Policy $Id"; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; SettingCount = 1; Assignments = 1; Targets = @('group') }) $Set }
    $script:Setting = { param([string] $Policy, [string] $Definition, $Value, [hashtable] $Set = @{}) & $script:With ([ordered]@{ PolicyId = $Policy; PolicyName = "Policy $Policy"; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; Platforms = 'windows10'; SettingDefinitionId = $Definition; Value = $Value; Secret = $false }) $Set }
    $script:Plan = { param([string] $Name, [hashtable] $Set = @{}) & $script:With ([ordered]@{ skuPartNumber = 'SKU'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = $Name; provisioningStatus = 'Success' }) }) $Set }
}
AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null; Clear-PostureEvidenceCache } }

Describe 'Multi-admin approval names an approver group (DEV-025)' {
    It 'is <Want> with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'a policy that names a group'; Policies = @(@{ DisplayName = 'Wipe'; PolicyType = 'deviceWipe'; ApproverGroupCount = 1 }) }
        @{ Want = 'pass'; What = 'one policy that names a group beside one that does not say'; Policies = @(@{ DisplayName = 'Wipe'; PolicyType = 'deviceWipe'; ApproverGroupCount = 2 }, @{ DisplayName = 'Scripts'; PolicyType = 'script' }) }
        @{ Want = 'fail'; What = 'policies that name none'; Policies = @(@{ DisplayName = 'Wipe'; PolicyType = 'deviceWipe'; ApproverGroupCount = 0 }) }
        @{ Want = 'fail'; What = 'no policy'; Policies = @() }
        @{ Want = 'notEvaluated'; What = 'evidence from before each policy was read'; Policies = @(@{ DisplayName = 'Wipe'; PolicyType = 'deviceWipe'; ApproverGroups = 0 }) }
        @{ Want = 'notEvaluated'; What = 'one policy that names none beside one that does not say'; Policies = @(@{ DisplayName = 'Wipe'; PolicyType = 'deviceWipe'; ApproverGroupCount = 0 }, @{ DisplayName = 'Scripts'; PolicyType = 'script' }) }
    ) {
        $r = (& $script:Judge 'devices' @{ '08-entra-devices' = @(); '09-intune-approval-policies' = $Policies })['DEV-025']
        $r.status | Should -Be $Want -Because $r.reason
    }
}

Describe 'Windows LAPS manages the local administrator account itself (EP-047)' {
    BeforeAll {
        $script:Laps = {
            param([hashtable] $Policy = @{}, [string] $Directory = '_1', [string] $Automatic = '_true', $Builds = @(@{ Name = '10.0.26100.4349'; Count = 3 }), [hashtable] $Row = @{})
            $family = @{ TemplateFamily = 'endpointSecurityAccountProtection'; TemplateDisplayName = 'Local admin password solution (Windows LAPS)'; Technologies = 'mdm' }
            foreach ($k in @($Policy.get_Keys())) { $family[$k] = $Policy[$k] }
            $prefix = 'device_vendor_msft_laps_policies_'
            & $script:Judge 'endpoint' @{
                '09-intune-config-profiles-settings-catalog' = @(, (& $script:Catalog 'laps' $family))
                '09-intune-policy-settings'                  = @((& $script:Setting 'laps' "$($prefix)backupdirectory" "$($prefix)backupdirectory$Directory"), $(if ($Automatic) { & $script:Setting 'laps' "$($prefix)automaticaccountmanagementenabled" "$($prefix)automaticaccountmanagementenabled$Automatic" $Row }) | Where-Object { $_ })
                '09-intune-summary-windows-builds'           = $Builds
            }
        }
    }
    It 'is <Want> with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'automatic management and backup to Entra'; Call = @{} }
        @{ Want = 'pass'; What = 'automatic management and backup to Active Directory'; Call = @{ Directory = '_2' } }
        @{ Want = 'fail'; What = 'backup turned off'; Call = @{ Directory = '_0' } }
        @{ Want = 'fail'; What = 'automatic management off'; Call = @{ Automatic = '_false' } }
        @{ Want = 'fail'; What = 'automatic management not set'; Call = @{ Automatic = '' } }
        @{ Want = 'fail'; What = 'a policy assigned to nobody'; Call = @{ Policy = @{ Assignments = 0 } } }
        @{ Want = 'fail'; What = 'a policy of another kind, which Microsoft''s test does not count'; Call = @{ Policy = @{ TemplateFamily = 'none' } } }
        @{ Want = 'notApplicable'; What = 'no Windows device on 24H2 or later'; Call = @{ Builds = @(@{ Name = '10.0.22631.5472'; Count = 4 }) } }
        @{ Want = 'notApplicable'; What = 'no Windows device'; Call = @{ Builds = @() } }
        @{ Want = 'notEvaluated'; What = 'devices that do not say their build'; Call = @{ Builds = @(@{ Name = ''; Count = 4 }) } }
        @{ Want = 'notEvaluated'; What = 'builds not collected'; Call = @{ Builds = $null } }
        @{ Want = 'notEvaluated'; What = 'a setting that does not say its policy'; Call = @{ Row = @{ PolicyId = 'gone' } } }
        @{ Want = 'notEvaluated'; What = 'a setting with no value'; Call = @{ Row = @{ Value = $null } } }
    ) {
        $call = $Call; $r = (& $script:Laps @call)['EP-047']
        $r.status | Should -Be $Want -Because $r.reason
    }
}

Describe 'Policies that reach somebody (EP-048, EP-049)' {
    BeforeAll {
        $script:Merge = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'
        $script:Storage = 'device_vendor_msft_policy_config_storage_removablediskdenywriteaccess'
        # Policies by id, each with what it is assigned to; a policy with Assignments 0 has its rows in the unassigned file.
        $script:Reach = {
            param([string] $Check, [string] $Definition, [object[]] $Policies, [hashtable] $Row = @{}, $Unassigned = 'as the policies say')
            $catalog = @($Policies | ForEach-Object { & $script:Catalog $_.id $_.set })
            $rows = @($Policies | Where-Object { $_.value } | ForEach-Object { @{ id = $_.id; unassigned = ($_.set.ContainsKey('Assignments') -and $_.set.Assignments -eq 0); row = (& $script:Setting $_.id $Definition "$Definition$($_.value)" $Row) } })
            (& $script:Judge 'endpoint' @{
                '09-intune-config-profiles-settings-catalog' = $catalog
                '09-intune-policy-settings'                  = @($rows | Where-Object { -not $_.unassigned } | ForEach-Object { $_.row })
                '09-intune-unassigned-policy-settings'       = $(if ($null -eq $Unassigned) { $null } else { , @($rows | Where-Object { $_.unassigned } | ForEach-Object { $_.row }) })
            })[$Check]
        }
        $script:P = { param([string] $Id, [string] $Value, [hashtable] $Set = @{}) @{ id = $Id; value = $Value; set = $Set } }
    }

    It 'EP-048 is <Want> with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'a policy assigned to a group'; List = @(, @('a', @{})) }
        @{ Want = 'pass'; What = 'a policy assigned to all devices with a filter'; List = @(, @('a', @{ Targets = @('allDevices+filter') })) }
        @{ Want = 'pass'; What = 'one that reaches somebody beside one that does not'; List = @(@('a', @{}), @('b', @{ Assignments = 0; Targets = @() })) }
        @{ Want = 'fail'; What = 'a policy assigned to nobody'; List = @(, @('a', @{ Assignments = 0; Targets = @() })) }
        @{ Want = 'fail'; What = 'a policy assigned only to an excluded group'; List = @(, @('a', @{ Targets = @('groupExcluded') })) }
        @{ Want = 'fail'; What = 'a policy assigned only to a Configuration Manager collection'; List = @(, @('a', @{ Targets = @('configurationManagerCollection') })) }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say whom it reaches'; List = @(, @('a', @{ Targets = 'gone' })) }
        @{ Want = 'notEvaluated'; What = 'a target of a kind nobody knows'; List = @(, @('a', @{ Targets = @('unknown') })) }
        @{ Want = 'notApplicable'; What = 'no such policy'; List = @() }
    ) {
        $r = & $script:Reach 'EP-048' $script:Storage @($List | ForEach-Object { & $script:P $_[0] '_1' $_[1] })
        $r.status | Should -Be $Want -Because $r.reason
        if ($Want -eq 'fail') { @($r.affected.name) | Should -Be @('Policy a') }
    }

    It 'EP-049 is <Want> with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'a policy that sets Yes and reaches a group'; List = @(, @('a', '_1', @{})) }
        @{ Want = 'fail'; What = 'a policy that sets No'; List = @(@('a', '_1', @{}), @('b', '_0', @{})) ; Names = @('Policy b') }
        @{ Want = 'fail'; What = 'an unassigned policy that sets Yes beside an assigned one'; List = @(@('a', '_1', @{}), @('b', '_1', @{ Assignments = 0; Targets = @() })); Names = @('Policy b') }
        @{ Want = 'fail'; What = 'an unassigned policy that sets No'; List = @(@('a', '_1', @{}), @('b', '_0', @{ Assignments = 0; Targets = @() })); Names = @('Policy b') }
        @{ Want = 'notEvaluated'; What = 'a policy that sets Yes and does not say whom it reaches'; List = @(, @('a', '_1', @{ Targets = 'gone' })) }
        @{ Want = 'notEvaluated'; What = 'a value Microsoft does not use'; List = @(, @('a', '_7', @{})) }
        @{ Want = 'notApplicable'; What = 'no policy that carries the setting'; List = @() }
    ) {
        $r = & $script:Reach 'EP-049' $script:Merge @($List | ForEach-Object { & $script:P $_[0] $_[1] $_[2] })
        $r.status | Should -Be $Want -Because $r.reason
        if ($Want -eq 'fail') { @($r.affected.name) | Should -Be $Names; $r.severity | Should -Be 'Low' }
    }

    It 'has no answer when the unassigned policies were not read, or a row does not say its policy or its setting' {
        foreach ($case in @(@('EP-048', $script:Storage), @('EP-049', $script:Merge))) {
            (& $script:Reach $case[0] $case[1] @(, (& $script:P 'a' '_1' @{})) @{} $null).status | Should -Be 'notEvaluated' -Because "$($case[0]) needs the settings of unassigned policies"
            foreach ($gone in 'PolicyId', 'SettingDefinitionId') { (& $script:Reach $case[0] $case[1] @(, (& $script:P 'a' '_1' @{})) @{ $gone = 'gone' }).status | Should -Be 'notEvaluated' -Because "$($case[0]) without $gone" }
        }
        # What both read of a policy, in the list of policies. Whom it reaches they read from Targets alone (above), so a
        # policy that leaves its count of assignments out is still judged by them; the other settings catalog checks
        # judge each policy by itself (IntuneAssignmentReach.Tests.ps1).
        foreach ($case in @(@('EP-048', $script:Storage), @('EP-049', $script:Merge))) {
            foreach ($gone in 'Id', 'Platforms', 'TemplateFamily', 'TemplateDisplayName') { (& $script:Reach $case[0] $case[1] @(, (& $script:P 'a' '_1' @{ $gone = 'gone' }))).status | Should -Be 'notEvaluated' -Because "$($case[0]) on a policy without $gone" }
            (& $script:Reach $case[0] $case[1] @(, (& $script:P 'a' '_1' @{ Assignments = 'gone' }))).status | Should -Be 'pass' -Because "$($case[0]) reads Targets, which says a group"
        }
        (& $script:Reach 'EP-049' $script:Merge @(, (& $script:P 'a' '_1' @{})) @{ Value = 'gone' }).status | Should -Be 'notEvaluated'
    }
}

Describe 'Endpoint Privilege Management, where the tenant holds it (EP-050)' {
    BeforeAll {
        $script:Epm = {
            param([object[]] $Policies, $Skus = @(, (& $script:Plan 'Intune-EPM')))
            (& $script:Judge 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @($Policies); '01-subscribed-skus' = $Skus })['EP-050']
        }
        $script:EpmPolicy = { param([string] $Name, [hashtable] $Set = @{}) $s = @{ TemplateFamily = 'endpointSecurityEndpointPrivilegeManagement'; TemplateDisplayName = $Name }; foreach ($k in @($Set.get_Keys())) { $s[$k] = $Set[$k] }; & $script:Catalog $Name $s }
        $script:S = 'Elevation settings policy'; $script:R = 'Elevation rules policy'
    }
    It 'passes with both policies assigned, and fails without either' {
        (& $script:Epm @((& $script:EpmPolicy $script:S), (& $script:EpmPolicy $script:R))).status | Should -Be 'pass'
        foreach ($list in @(, (& $script:EpmPolicy $script:S)), @(, (& $script:EpmPolicy $script:R)), @(), @((& $script:EpmPolicy $script:S), (& $script:EpmPolicy $script:R @{ Assignments = 0 }))) {
            $r = & $script:Epm $list
            $r.status | Should -Be 'fail' -Because $r.reason
            $r.severity | Should -Be 'Low'
        }
    }
    It 'is not applicable without the licence, and has no answer when the licence is not known' {
        foreach ($skus in @(, (& $script:Plan 'INTUNE_A')), @(, (& $script:Plan 'Intune-EPM' @{ capabilityStatus = 'Suspended' })), @(, (& $script:Plan 'Intune-EPM' @{ servicePlans = @(@{ servicePlanName = 'Intune-EPM'; provisioningStatus = 'Disabled' }) }))) { (& $script:Epm @() $skus).status | Should -Be 'notApplicable' }
        foreach ($skus in $null, @(), @(, (& $script:Plan 'Intune-EPM' @{ capabilityStatus = 'gone' })), @(, (& $script:Plan 'Intune-EPM' @{ servicePlans = 'gone' })), @(, (& $script:Plan 'x' @{ servicePlans = @(@{ servicePlanName = 'Intune-EPM' }) }))) { $r = & $script:Epm @() $skus; $r.status | Should -Be 'notEvaluated' -Because $r.reason }
    }
    It 'says a subscription list read whole and empty was read, points to the profile, and keeps collect-again for a list that does not say' {
        # Collecting again reads the same empty list: only the profile can say, and only the Intune Suite token names a
        # licence that includes Endpoint Privilege Management.
        $r = & $script:Epm @() @()
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '01-subscribed-skus\.json was read and lists no subscription'
        $r.reason | Should -Match 'IntuneSuite'
        $r.reason | Should -Not -Match 'Collect Entra again'
        $suite = (& $script:Judge 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @(); '01-subscribed-skus' = @() } -Licenses @('Intune', 'IntuneSuite'))['EP-050']
        $suite.status | Should -Be 'fail' -Because "the profile names the Intune Suite, which includes Endpoint Privilege Management, and no policy is assigned ($($suite.reason))"
        # A subscription that does not say its plans: collecting again is the answer, and the sentence says only that.
        $r = & $script:Epm @() @(, (& $script:Plan 'Intune-EPM' @{ servicePlans = 'gone' }))
        $r.reason | Should -Match 'does not say'
        $r.reason | Should -Match 'Collect Entra again'
        $r.reason | Should -Not -Match 'lists no subscription|not collected'
    }

    It 'has no answer when a policy does not say its template or its assignments' {
        foreach ($gone in 'TemplateFamily', 'TemplateDisplayName', 'Assignments') { (& $script:Epm @((& $script:EpmPolicy $script:S), (& $script:EpmPolicy $script:R @{ $gone = 'gone' }))).status | Should -Be 'notEvaluated' -Because $gone }
    }
}

Describe 'Work apps on phones refuse jailbroken and rooted devices (EP-051)' {
    BeforeAll {
        $script:Ios = { param([hashtable] $Set = @{}) & $script:With ([ordered]@{ Id = 'i'; DisplayName = 'iOS apps'; Platform = 'ios'; IsAssigned = $true; DeviceComplianceRequired = $true; AppActionIfDeviceComplianceRequired = 'block' }) $Set }
        $script:Android = { param([hashtable] $Set = @{}) & $script:With ([ordered]@{ Id = 'a'; DisplayName = 'Android apps'; Platform = 'android'; IsAssigned = $true; DeviceComplianceRequired = $true; AppActionIfDeviceComplianceRequired = 'block'; RequiredAndroidSafetyNetDeviceAttestationType = 'basicIntegrityAndDeviceCertification'; AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'block' }) $Set }
        $script:Apps = { param([object[]] $Policies, [string[]] $Platforms) (& $script:Judge 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @(); '09-intune-app-protection-device-conditions' = @($Policies) } $Platforms)['EP-051'] }
    }
    It 'is <Want> on iOS with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'a block'; Set = @{} }
        @{ Want = 'pass'; What = 'a wipe'; Set = @{ AppActionIfDeviceComplianceRequired = 'wipe' } }
        @{ Want = 'fail'; What = 'a warning'; Set = @{ AppActionIfDeviceComplianceRequired = 'warn' } }
        @{ Want = 'fail'; What = 'the condition off'; Set = @{ DeviceComplianceRequired = $false } }
        @{ Want = 'fail'; What = 'a policy assigned to nobody'; Set = @{ IsAssigned = $false } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say whether the condition is on'; Set = @{ DeviceComplianceRequired = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say what it does'; Set = @{ AppActionIfDeviceComplianceRequired = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say whether it is assigned'; Set = @{ IsAssigned = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say its platform'; Set = @{ Platform = 'gone' } }
    ) { $r = & $script:Apps @(, (& $script:Ios $Set)) @('iOS'); $r.status | Should -Be $Want -Because $r.reason }

    It 'is <Want> on Android with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'certified devices and a block'; Set = @{} }
        @{ Want = 'fail'; What = 'no attestation'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = 'none' } }
        @{ Want = 'fail'; What = 'basic integrity alone, under Microsoft''s minimum'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = 'basicIntegrity' } }
        @{ Want = 'fail'; What = 'attestation that only warns'; Set = @{ AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'warn' } }
        @{ Want = 'fail'; What = 'the rooted condition off'; Set = @{ DeviceComplianceRequired = $false } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say its attestation'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say what failing attestation does'; Set = @{ AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'gone' } }
    ) { $r = & $script:Apps @(, (& $script:Android $Set)) @('android'); $r.status | Should -Be $Want -Because $r.reason }

    It 'judges each platform the profile names, and no other' {
        $r = & $script:Apps @(, (& $script:Ios)) @('iOS', 'android')
        $r.status | Should -Be 'fail'; @($r.affected.name) | Should -Be @('Android')
        (& $script:Apps @((& $script:Ios), (& $script:Android)) @('iOS', 'android')).status | Should -Be 'pass'
        (& $script:Apps @(, (& $script:Ios)) @('windows')).status | Should -Be 'notApplicable'
        (& $script:Apps @(, (& $script:Ios)) @()).status | Should -Be 'notEvaluated' -Because 'a profile that names no platform says nothing about phones'
    }
}

Describe 'The default branding profile says how to reach IT (UX-025)' {
    BeforeAll {
        $script:Brand = { param([object[]] $Profiles) (& $script:Judge 'experience' @{ '09-intune-policy-settings' = @(); '09-intune-branding' = @($Profiles) })['UX-025'] }
        $script:Default = { param([hashtable] $Set = @{}) & $script:With ([ordered]@{ Id = 'b0'; ProfileName = 'Default'; IsDefault = $true; HasDisplayName = $true; HasPrivacyUrl = $true; HasSupportPhone = $true; HasSupportEmail = $true }) $Set }
    }
    It 'fails a default profile without <Gap>' -ForEach @(@{ Gap = 'HasDisplayName' }, @{ Gap = 'HasSupportPhone' }, @{ Gap = 'HasSupportEmail' }) {
        (& $script:Brand @(, (& $script:Default))).status | Should -Be 'pass'
        (& $script:Brand @(, (& $script:Default @{ $Gap = $false }))).status | Should -Be 'fail'
        (& $script:Brand @((& $script:Default @{ $Gap = $false }), (& $script:Default @{ Id = 'b1'; IsDefault = $false }))).status | Should -Be 'fail' -Because 'the default profile is what everyone outside the targeted groups sees'
        (& $script:Brand @(, (& $script:Default @{ $Gap = 'gone' }))).status | Should -Be 'notEvaluated'
    }
}
