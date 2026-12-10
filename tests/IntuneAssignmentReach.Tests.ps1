# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The settings the device checks read count only for a policy known to be assigned: the compliance policy settings of
# EP-016, EP-018 and EP-046 (Maester MT.1214 and MT.1228), and the update ring settings of EP-014 and UX-017. The Intune
# collector saves the settings of every policy that may reach somebody, which includes one whose assignments did not
# come back, or came back naming only targets that do not say their kind, or with no id. The policy list leaves
# Assignments out of that policy's row. Maester 3.0.0 counts such a policy as assigned to nobody; here it is not known,
# so a setting that would meet the check from it alone gives no answer, never a pass, and the reason says why.
# The collection side is in Invoke-PostureCollection.Tests.ps1 (a policy whose assignments exclude a group, or do not
# say whom they reach).
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-reach-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    # A compliance policy: its row in the policy list (Assignments left out when $null) and its one setting that the
    # checks read, set to $Value.
    $script:Policy = {
        param([string] $Id, [string] $Type, $Assignments, $Value = $true)
        $row = [ordered]@{ Id = $Id; DisplayName = "Policy $Id"; Type = $Type; Targets = @('group') }
        if ($null -ne $Assignments) { $row.Assignments = $Assignments }
        $setting = $(if ($Type -eq 'macOSCompliancePolicy') { 'systemIntegrityProtectionEnabled' } else { 'securityBlockJailbrokenDevices' })
        @{ policy = $row; settings = @([ordered]@{ PolicyId = $Id; PolicyName = "Policy $Id"; Type = $Type; Setting = $setting; Value = $Value }) }
    }
    # The three checks on the policies given, beside an assigned settings catalog policy that turns Gatekeeper and the
    # firewall on for macOS and an assigned app protection policy for iOS and Android, so that only the compliance
    # policy settings decide. -Without leaves files out.
    $script:Judge = {
        param([object[]] $Policies, [string[]] $Without = @(), [hashtable] $Extra = @{}, [string] $Domain = 'endpoint', [object[]] $Exceptions = @())
        $files = [ordered]@{
            '09-intune-config-profiles-settings-catalog' = @([ordered]@{ Id = 'sc-mac'; Name = 'macOS hardening'; Platforms = 'macOS'; TemplateFamily = 'none'; TemplateDisplayName = $null; Assignments = 1; Targets = @('group') })
            '09-intune-policy-settings'                  = @(
                [ordered]@{ PolicyId = 'sc-mac'; Platforms = 'macOS'; SettingDefinitionId = 'com.apple.systempolicy.control_enableassessment'; Value = 'com.apple.systempolicy.control_enableassessment_true' }
                [ordered]@{ PolicyId = 'sc-mac'; Platforms = 'macOS'; SettingDefinitionId = 'com.apple.security.firewall_enablefirewall'; Value = 'com.apple.security.firewall_enablefirewall_true' }
            )
            '09-intune-app-protection-policies'          = @([ordered]@{ Id = 'mam-ios'; Type = 'iosManagedAppProtection'; IsAssigned = $true }, [ordered]@{ Id = 'mam-android'; Type = 'androidManagedAppProtection'; IsAssigned = $true })
            '09-intune-compliance-policies'              = @($Policies | ForEach-Object { $_.policy })
            '09-intune-compliance-policy-settings'       = @($Policies | ForEach-Object { $_.settings })
        }
        foreach ($k in $Extra.Keys) { $files[$k] = $Extra[$k] }
        foreach ($f in $Without) { $files.Remove($f) }
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject $files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ platforms = @('windows', 'macOS', 'iOS', 'android'); byod = 'mam' }
        $more = @{}
        if ($Exceptions.Count -gt 0) { $more.Exceptions = Join-Path $dir 'exceptions.json'; ConvertTo-Json -InputObject @($Exceptions) -Depth 5 | Set-Content -LiteralPath $more.Exceptions }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru @more).results) { $by[[string]$x.id] = $x }
        $by
    }
    # One policy of each platform, each with the assignment count given.
    $script:Each = { param($Assignments, $Value = $true) @((& $script:Policy 'mac' 'macOSCompliancePolicy' $Assignments $Value), (& $script:Policy 'ios' 'iosCompliancePolicy' $Assignments $Value), (& $script:Policy 'android' 'androidDeviceOwnerCompliancePolicy' $Assignments $Value)) }
    $script:Ids = @('EP-016', 'EP-018', 'EP-046')
}

AfterAll { if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Compliance policy settings of a policy whose assignment is not known (EP-016, EP-018, EP-046)' {
    It 'passes on the setting of a policy known to be assigned' {
        $by = & $script:Judge (& $script:Each 1)
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
    }

    It 'has no answer when the only policy that sets it does not say how often it is assigned' {
        $by = & $script:Judge (& $script:Each $null)
        foreach ($id in $script:Ids) {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))"
            $by[$id].reason | Should -Match 'does not say whom it is assigned to in 09-intune-compliance-policies\.json' -Because "$id names the policy list and what is missing"
            $by[$id].reason | Should -Match 'collecting again gives the same answer' -Because "$($id): a target with no kind is still there after another collection"
        }
    }

    It 'keeps a fail the other facts give, with a policy that does not say how often it is assigned' {
        $by = & $script:Judge (& $script:Each $null) -Extra @{ '09-intune-app-protection-policies' = @([ordered]@{ Id = 'mam-ios'; Type = 'iosManagedAppProtection'; IsAssigned = $false }) }
        $by['EP-018'].status | Should -Be 'fail' -Because "no iOS app protection policy is assigned, whatever the compliance policy ($($by['EP-018'].reason))"
    }

    It 'passes when a policy known to be assigned sets it beside one that does not say' {
        $by = & $script:Judge (@(& $script:Each $null) + @((& $script:Policy 'mac2' 'macOSCompliancePolicy' 1), (& $script:Policy 'ios2' 'iosCompliancePolicy' 1), (& $script:Policy 'android2' 'androidWorkProfileCompliancePolicy' 1)))
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
    }

    It 'fails when no saved policy sets it, whether or not each says how often it is assigned' {
        foreach ($count in @($null, 1)) {
            $by = & $script:Judge (& $script:Each $count $false)
            foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'fail' -Because "$id with Assignments $count ($($by[$id].reason))" }
        }
    }

    It 'does not count the setting of a policy assigned to nobody' {
        $by = & $script:Judge (& $script:Each 0)
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'fail' -Because "$id ($($by[$id].reason))" }
    }

    It 'has no answer on a setting whose policy is not in the policy list, or that does not say its policy' {
        $stray = & $script:Each 1
        foreach ($p in $stray) { $p.policy.Id = "other-$($p.policy.Id)" }
        $by = & $script:Judge $stray
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'notEvaluated' -Because "$id, policy not listed ($($by[$id].reason))"; $by[$id].reason | Should -Match 'does not list' }
        $unsaid = & $script:Each 1
        foreach ($p in $unsaid) { $p.settings[0].Remove('PolicyId') }
        $by = & $script:Judge $unsaid
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'notEvaluated' -Because "$id, no PolicyId ($($by[$id].reason))" }
    }

    It 'has no answer without 09-intune-compliance-policies.json, unless no saved policy sets it' {
        $by = & $script:Judge (& $script:Each 1) -Without '09-intune-compliance-policies'
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))"; $by[$id].reason | Should -Match '^09-intune-compliance-policies\.json was not collected' }
        $by = & $script:Judge (& $script:Each 1 $false) -Without '09-intune-compliance-policies'
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'fail' -Because "$($id): the settings file shows no policy sets it ($($by[$id].reason))" }
    }
}

Describe 'Settings catalog policies judged one by one (EP-030, EP-048)' {
    BeforeAll {
        $script:MergeId = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'
        # A Windows settings catalog policy: Assignments left out when $null, Targets as given ('gone' leaves them out).
        $script:Sc = {
            param([string] $Id, $Assignments = 1, $Targets = @('group'))
            $row = [ordered]@{ Id = $Id; Name = "Policy $Id"; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'none'; TemplateDisplayName = $null }
            if ($null -ne $Assignments) { $row.Assignments = $Assignments }
            if ($Targets -ne 'gone') { $row.Targets = @($Targets) }
            $row
        }
        # One setting of a policy: Disable Local Admin Merge (_1 Yes, _0 No), or a setting no check reads.
        $script:ScSetting = {
            param([string] $Policy, [string] $Value)
            $definition = $(if ($Value -eq 'other') { 'device_vendor_msft_policy_config_fixture_unread' } else { $script:MergeId })
            [ordered]@{ PolicyId = $Policy; PolicyName = "Policy $Policy"; Platforms = 'windows10'; SettingDefinitionId = $definition; Value = $(if ($Value -eq 'other') { "$($definition)_1" } else { "$($script:MergeId)$Value" }) }
        }
        # The endpoint checks on the settings catalog policies and settings given, and the files of -Extra.
        $script:Catalog = {
            param([object[]] $Policies, [object[]] $Settings, [hashtable] $Extra = @{}, [object[]] $Exceptions = @())
            $files = @{
                '09-intune-config-profiles-settings-catalog' = @($Policies)
                '09-intune-policy-settings'                  = @($Settings)
                '09-intune-unassigned-policy-settings'       = @()
            }
            foreach ($k in $Extra.Keys) { $files[$k] = $Extra[$k] }
            & $script:Judge (& $script:Each 1) -Extra $files -Exceptions $Exceptions
        }
        $script:Accept = { param([string] $Check, [string] $Object) [ordered]@{ check = $Check; object = $Object; justification = 'Decided'; owner = 'CISO'; approver = 'CISO'; expires = '2099-12-31' } }
    }

    # Each policy is judged on what is known of it: a policy known to reach somebody settles a check that it passes,
    # one whose assignment is not known can only take an answer away.
    It 'passes on a policy known to be assigned beside one that does not say how often it is assigned' {
        $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'b' $null)) @((& $script:ScSetting 'a' '_1'), (& $script:ScSetting 'b' 'other'))
        $by['EP-030'].status | Should -Be 'pass' -Because $by['EP-030'].reason
    }

    It 'has no answer when only the policy that does not say how often it is assigned sets it, and names that policy' {
        $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'b' $null)) @((& $script:ScSetting 'a' 'other'), (& $script:ScSetting 'b' '_1'))
        $by['EP-030'].status | Should -Be 'notEvaluated' -Because $by['EP-030'].reason
        $by['EP-030'].reason | Should -Match 'Policy b'
        $by['EP-030'].cause | Should -Be 'unknownReach' -Because 'the AI brief groups the checks by it'
    }

    It 'has no answer when the policy that does not say would turn a pass into a fail' {
        $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'b' $null)) @((& $script:ScSetting 'a' '_1'), (& $script:ScSetting 'b' '_0'))
        $by['EP-030'].status | Should -Be 'notEvaluated' -Because "policy b sets No, and may reach somebody ($($by['EP-030'].reason))"
    }

    It 'fails when neither policy sets it, whether or not each says how often it is assigned' {
        $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'b' $null)) @((& $script:ScSetting 'a' 'other'), (& $script:ScSetting 'b' 'other'))
        $by['EP-030'].status | Should -Be 'fail' -Because $by['EP-030'].reason
    }

    # Two policies whose reach is not known, one that turns the setting on and one that turns it off: if only the first
    # reaches somebody the check passes, if only the second it fails. The answer is bounded by the best and the worst
    # case, never sampled with both in or both out.
    It 'has no answer when two policies that do not say whom they reach set it opposite ways' {
        foreach ($case in @(@{ What = 'no Assignments'; Count = $null; Targets = @('group') }, @{ What = 'no Targets, as before 0.4.3'; Count = 1; Targets = 'gone' })) {
            $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'u1' $case.Count $case.Targets), (& $script:Sc 'u2' $case.Count $case.Targets)) @((& $script:ScSetting 'a' 'other'), (& $script:ScSetting 'u1' '_1'), (& $script:ScSetting 'u2' '_0'))
            $by['EP-030'].status | Should -Be 'notEvaluated' -Because "$($case.What) ($($by['EP-030'].reason))"
        }
    }

    It 'keeps a fail that holds even at best, and accepts it where the exception covers every case' {
        $policies = @((& $script:Sc 'a'), (& $script:Sc 'u' $null))
        $settings = @((& $script:ScSetting 'a' '_0'), (& $script:ScSetting 'u' '_1'))
        $by = & $script:Catalog $policies $settings
        $by['EP-030'].status | Should -Be 'fail' -Because "policy a, known to reach somebody, sets No ($($by['EP-030'].reason))"
        # Policy u sets Yes, so counting it either way changes neither the answer nor the policies listed: the fail
        # names it as not judged only where it bears on EP-030 (IntuneReachRollout.Tests.ps1).
        $by['EP-030'].reason | Should -Not -Match 'Policy u'
        $by = & $script:Catalog $policies $settings -Exceptions @(, (& $script:Accept 'EP-030' 'Policy a'))
        $by['EP-030'].status | Should -Be 'acceptedRisk' -Because "the only policy that sets No in any case is the one accepted ($($by['EP-030'].reason))"
        $by = & $script:Catalog $policies @((& $script:ScSetting 'a' '_0'), (& $script:ScSetting 'u' '_0')) -Exceptions @(, (& $script:Accept 'EP-030' 'Policy a'))
        $by['EP-030'].status | Should -Be 'fail' -Because "policy u may also set No for the devices it reaches, and is not accepted ($($by['EP-030'].reason))"
    }

    # The policies whose reach is not known bear on the settings catalog checks only (alternatives.checks), and on
    # none of the others.
    It 'leaves the answer and the exceptions of a check that does not read the settings catalog as they are' {
        $noMam = @{ '09-intune-app-protection-policies' = @([ordered]@{ Id = 'mam-ios'; Type = 'iosManagedAppProtection'; IsAssigned = $false }, [ordered]@{ Id = 'mam-android'; Type = 'androidManagedAppProtection'; IsAssigned = $true }) }
        $plain = & $script:Catalog @(, (& $script:Sc 'a')) @(, (& $script:ScSetting 'a' '_1')) -Extra $noMam
        $plain['EP-018'].status | Should -Be 'fail' -Because $plain['EP-018'].reason
        $accepted = @($plain['EP-018'].affected | ForEach-Object { & $script:Accept 'EP-018' ([string]$_.name) })
        foreach ($policies in @(@(, (& $script:Sc 'a')), @((& $script:Sc 'a'), (& $script:Sc 'u' $null)))) {
            $by = & $script:Catalog $policies @(, (& $script:ScSetting 'a' '_1')) -Extra $noMam -Exceptions $accepted
            $by['EP-018'].status | Should -Be 'acceptedRisk' -Because "with $($policies.Count) catalog policies ($($by['EP-018'].reason))"
            $by['EP-018'].reason | Should -Not -Match 'Not judged'
        }
    }

    # A Defender setting, as the settings catalog writes it: a choice ends in _<value>, a number is the number.
    It 'fails when the only policy that sets a protection turns it off, whether or not it reaches anybody' {
        $network = 'device_vendor_msft_policy_config_defender_enablenetworkprotection'
        $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'u1' $null)) @((& $script:ScSetting 'a' 'other'), [ordered]@{ PolicyId = 'u1'; PolicyName = 'Policy u1'; Platforms = 'windows10'; SettingDefinitionId = $network; Value = "$($network)_0" })
        $by['EP-007'].status | Should -Be 'fail' -Because "not set, or turned off ($($by['EP-007'].reason))"
    }

    It 'bounds a number set by policies that do not say whom they reach (EP-028)' {
        $row = { param([string] $Policy, [string] $Name, [string] $Value) [ordered]@{ PolicyId = $Policy; PolicyName = "Policy $Policy"; Platforms = 'windows10'; SettingDefinitionId = "device_vendor_msft_policy_config_defender_$Name"; Value = $Value } }
        $policies = @((& $script:Sc 'a'), (& $script:Sc 'u1' $null), (& $script:Sc 'u2' $null))
        $high = & $row 'a' 'cloudblocklevel' 'device_vendor_msft_policy_config_defender_cloudblocklevel_2'
        $unknown = @((& $row 'u1' 'cloudextendedtimeout' '50'), (& $row 'u2' 'cloudextendedtimeout' '10'))
        $by = & $script:Catalog $policies @(@($high) + $unknown)
        $by['EP-028'].status | Should -Be 'notEvaluated' -Because "50 seconds from u1 alone passes, 10 from u2 or none fails ($($by['EP-028'].reason))"
        $by = & $script:Catalog $policies @(@($high, (& $row 'a' 'cloudextendedtimeout' '10')) + $unknown)
        $by['EP-028'].status | Should -Be 'fail' -Because "policy a, known to reach somebody, sets 10 seconds ($($by['EP-028'].reason))"
    }

    It 'gives no pass on a policy that does not say whom it reaches' {
        foreach ($case in @(@{ What = 'no Targets'; Policy = (& $script:Sc 'a' 1 'gone') }, @{ What = 'no Assignments'; Policy = (& $script:Sc 'a' $null) })) {
            $by = & $script:Catalog @($case.Policy) @(, (& $script:ScSetting 'a' '_1'))
            $by['EP-030'].status | Should -Be 'notEvaluated' -Because "$($case.What) ($($by['EP-030'].reason))"
        }
    }

    # A policy assigned only to a Configuration Manager collection: Maester 3.0.0's helpers count such an assignment
    # and Microsoft's Zero Trust test 41051 does not. Each check takes the reading that is harder to pass.
    It 'gives no credit for a policy assigned only to a Configuration Manager collection, on either reader' {
        $cm = & $script:Sc 'cm' 1 @('configurationManagerCollection')
        $device = [ordered]@{ PolicyId = 'cm'; PolicyName = 'Policy cm'; Platforms = 'windows10'; SettingDefinitionId = 'device_vendor_msft_defender_configuration_devicecontrol_policygroups'; Value = 'fixture' }
        $by = & $script:Catalog @(, $cm) @((& $script:ScSetting 'cm' '_1'), $device)
        $by['EP-030'].status | Should -Be 'fail' -Because "the count of assignments reaches somebody, the collection does not ($($by['EP-030'].reason))"
        $by['EP-048'].status | Should -Be 'fail' -Because "Targets names only the collection ($($by['EP-048'].reason))"
    }

    It 'still counts a setting that turns a protection off in a policy assigned only to a Configuration Manager collection' {
        $by = & $script:Catalog @((& $script:Sc 'a'), (& $script:Sc 'cm' 1 @('configurationManagerCollection+filter'))) @((& $script:ScSetting 'a' '_1'), (& $script:ScSetting 'cm' '_0'))
        $by['EP-030'].status | Should -Be 'fail' -Because "the devices of the collection get No ($($by['EP-030'].reason))"
        @($by['EP-030'].affected.name) | Should -Contain 'Policy cm'
    }
}

Describe 'Update ring settings of a ring whose assignment is not known (EP-014, UX-017)' {
    BeforeAll {
        # One update ring's settings: a quality deadline of 3 days, a feature deadline of 7 and a grace period of $Grace
        # days, as the collector writes them.
        $script:Ring = { param([string] $Id, [int] $Grace = 2) @(
                [ordered]@{ PolicyId = $Id; PolicyName = "Ring $Id"; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineForQualityUpdatesInDays'; Value = 3 }
                [ordered]@{ PolicyId = $Id; PolicyName = "Ring $Id"; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineForFeatureUpdatesInDays'; Value = 7 }
                [ordered]@{ PolicyId = $Id; PolicyName = "Ring $Id"; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineGracePeriodInDays'; Value = $Grace }
            ) }
        # The ring's row in the template profile list, Assignments left out when $null.
        $script:Listed = { param([string] $Id, $Assignments) $row = [ordered]@{ Id = $Id; DisplayName = "Ring $Id"; Type = 'windowsUpdateForBusinessConfiguration' }; if ($null -ne $Assignments) { $row.Assignments = $Assignments }; $row }
        $script:Feature = @([ordered]@{ Id = 'fu'; DisplayName = 'Windows 11'; FeatureUpdateVersion = 'Windows 11, version 25H2'; EndOfSupportDate = [datetime]::UtcNow.AddYears(2).ToString('yyyy-MM-ddT00:00:00Z'); Assignments = 1; Targets = @('group') })
        # EP-014 and UX-017 on the ring settings and template list given (-Templates $null leaves the list out).
        $script:Rings = {
            param([object[]] $Settings, $Templates)
            $extra = @{ '09-intune-config-profile-settings' = @($Settings); '09-intune-feature-update-profiles' = $script:Feature }
            if ($null -ne $Templates) { $extra['09-intune-config-profiles-templates'] = @($Templates) }
            $ep = & $script:Judge (& $script:Each 1) -Extra $extra
            $ux = & $script:Judge (& $script:Each 1) -Extra $extra -Domain experience
            @{ 'EP-014' = $ep['EP-014']; 'UX-017' = $ux['UX-017'] }
        }
    }

    It 'passes both on a ring known to be assigned' {
        $by = & $script:Rings (& $script:Ring 'r1') @((& $script:Listed 'r1' 1))
        foreach ($id in 'EP-014', 'UX-017') { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
    }

    It 'has no answer on a ring that <What>' -ForEach @(
        @{ What = 'does not say how often it is assigned'; Templates = { , @((& $script:Listed 'r1' $null)) }; Reason = 'does not say whom it is assigned to in 09-intune-config-profiles-templates\.json' }
        @{ What = 'the template list does not have'; Templates = { , @((& $script:Listed 'other' 1)) }; Reason = 'or is not listed there' }
        @{ What = 'is in no list, the list not collected'; Templates = { $null }; Reason = '09-intune-config-profiles-templates\.json was not collected' }
    ) {
        $by = & $script:Rings (& $script:Ring 'r1') (& $Templates)
        foreach ($id in 'EP-014', 'UX-017') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))"
            $by[$id].reason | Should -Match $Reason -Because $id
        }
    }

    It 'passes EP-014 on an assigned ring beside one that does not say, and leaves UX-017 open unless the assigned ring falls short' {
        $by = & $script:Rings (@(& $script:Ring 'r1') + @(& $script:Ring 'r2')) @((& $script:Listed 'r1' 1), (& $script:Listed 'r2' $null))
        $by['EP-014'].status | Should -Be 'pass' -Because $by['EP-014'].reason
        $by['UX-017'].status | Should -Be 'notEvaluated' -Because 'the ring that does not say could be assigned with no grace period'
        $by = & $script:Rings (@(& $script:Ring 'r1' 0) + @(& $script:Ring 'r2')) @((& $script:Listed 'r1' 1), (& $script:Listed 'r2' $null))
        $by['UX-017'].status | Should -Be 'fail' -Because 'an assigned ring gives no grace'
        @($by['UX-017'].affected.name) | Should -Be @('Ring r1')
    }

    It 'fails UX-017 only on a ring known to be assigned' {
        $by = & $script:Rings (& $script:Ring 'r1' 0) @((& $script:Listed 'r1' $null))
        $by['UX-017'].status | Should -Be 'notEvaluated' -Because "a ring that may reach nobody is no fail ($($by['UX-017'].reason))"
    }

    It 'does not count a ring assigned to nobody' {
        $by = & $script:Rings (& $script:Ring 'r1') @((& $script:Listed 'r1' 0))
        $by['EP-014'].status | Should -Be 'fail' -Because "no update ring is assigned ($($by['EP-014'].reason))"
        $by['UX-017'].status | Should -Be 'notApplicable' -Because 'there is no assigned ring to judge'
    }
}

# The endpoint security policies of DEV-010 and DEV-011, and the OneDrive and Edge settings of UX-001 and UX-002, read
# whom a settings catalog policy reaches as the endpoint checks do (Get-PostureIntuneReach): a policy assigned only to
# Configuration Manager collections and excluded groups earns no credit, as Microsoft's Zero Trust test 41051 reads it,
# and a setting in it that turns something off still counts, since the devices of the collection get it. A policy
# that does not say whom it reaches is worked out both ways, and an answer that turns on it is no answer.
Describe 'Whom a settings catalog policy reaches, on DEV-010, DEV-011, UX-001 and UX-002' {
    BeforeAll {
        # A policy of a template family: Assignments left out when $null, Targets as given ('gone' leaves them out).
        $script:Fam = {
            param([string] $Id, [string] $Family, [string] $Template = '', $Assignments = 1, $Targets = @('group'))
            $row = [ordered]@{ Id = $Id; Name = "Policy $Id"; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = $Family; TemplateDisplayName = $Template }
            if ($null -ne $Assignments) { $row.Assignments = $Assignments }
            if ($Targets -ne 'gone') { $row.Targets = @($Targets) }
            $row
        }
        # One policy of each family DEV-010 asks for, and the LAPS policy of DEV-011, all reaching a group, but for the
        # firewall policy and the LAPS policy, whose targets are given.
        $script:Families = {
            param($Firewall = @('group'), $FirewallAssignments = 1, [switch] $NoAsr)
            @(
                (& $script:Fam 'av' 'endpointSecurityAntivirus')
                (& $script:Fam 'disk' 'endpointSecurityDiskEncryption')
                (& $script:Fam 'fw' 'endpointSecurityFirewall' '' $FirewallAssignments $Firewall)
                $(if (-not $NoAsr) { & $script:Fam 'asr' 'endpointSecurityAttackSurfaceReduction' })
                (& $script:Fam 'edr' 'endpointSecurityEndpointDetectionAndResponse')
            ) | Where-Object { $_ }
        }
        $script:Laps = { param($Targets = @('group'), $Assignments = 1) & $script:Fam 'laps' 'endpointSecurityAccountProtection' 'Local admin password solution (Windows LAPS)' $Assignments $Targets }
        $script:OneDrive = 'device_vendor_msft_policy_config_onedrivengscv2~policy~onedrivengsc_'
        $script:Edge = 'device_vendor_msft_policy_config_microsoft_edge~policy~microsoft_edge_browsersignin'
        # The OneDrive settings of UX-001 (silent sign-in and the silent folder move, on) in policy $Id.
        $script:OneDriveOn = { param([string] $Id) foreach ($s in 'silentaccountconfig', 'kfmsilentoptin') { [ordered]@{ PolicyId = $Id; PolicyName = "Policy $Id"; SettingDefinitionId = "$($script:OneDrive)$s"; Value = "$($script:OneDrive)$($s)_1" } } }
        # Edge browser sign-in turned off (UX-002) in policy $Id.
        $script:EdgeOff = { param([string] $Id) [ordered]@{ PolicyId = $Id; PolicyName = "Policy $Id"; SettingDefinitionId = $script:Edge; Value = "$($script:Edge)_0" } }
        $script:Plain = { param([string] $Id, $Assignments = 1, $Targets = @('group')) & $script:Fam $Id 'none' '' $Assignments $Targets }
        # The devices and experience checks on the policies and settings given.
        $script:Judge4 = {
            param([object[]] $Policies, [object[]] $Settings = @(), [object[]] $Exceptions = @())
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            ConvertTo-Json -InputObject @($Policies) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
            ConvertTo-Json -InputObject @($Settings) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir '09-intune-policy-settings.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ platforms = @('windows') }
            $more = @{}
            if ($Exceptions.Count -gt 0) { $more.Exceptions = Join-Path $dir 'exceptions.json'; ConvertTo-Json -InputObject @($Exceptions) -Depth 5 | Set-Content -LiteralPath $more.Exceptions }
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain devices, experience -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru @more).results) { $by[[string]$x.id] = $x }
            $by
        }
        $script:Accept4 = { param([string] $Check, [string] $Object) [ordered]@{ check = $Check; object = $Object; justification = 'Decided'; owner = 'CISO'; approver = 'CISO'; expires = '2099-12-31' } }
    }

    It 'passes DEV-010 and DEV-011 on policies assigned to groups' {
        $by = & $script:Judge4 @(@(& $script:Families) + @(& $script:Laps))
        $by['DEV-010'].status | Should -Be 'pass' -Because $by['DEV-010'].reason
        $by['DEV-011'].status | Should -Be 'pass' -Because $by['DEV-011'].reason
    }

    It 'gives DEV-010 and DEV-011 no credit for a policy assigned only to Configuration Manager collections (<What>)' -ForEach @(
        @{ What = 'a collection'; Targets = @('configurationManagerCollection') }
        @{ What = 'a collection with a filter, and an excluded group'; Targets = @('configurationManagerCollection+filter', 'groupExcluded') }
    ) {
        $by = & $script:Judge4 @(@(& $script:Families $Targets) + @(& $script:Laps $Targets))
        $by['DEV-010'].status | Should -Be 'fail' -Because "the firewall policy reaches only the collection ($($by['DEV-010'].reason))"
        @($by['DEV-010'].affected.name) | Should -Be @('firewall')
        $by['DEV-011'].status | Should -Be 'fail' -Because "the LAPS policy reaches only the collection ($($by['DEV-011'].reason))"
    }

    It 'counts a policy assigned to a collection and a group' {
        $both = @('configurationManagerCollection', 'group')
        $by = & $script:Judge4 @(@(& $script:Families $both) + @(& $script:Laps $both))
        $by['DEV-010'].status | Should -Be 'pass' -Because $by['DEV-010'].reason
        $by['DEV-011'].status | Should -Be 'pass' -Because $by['DEV-011'].reason
    }

    It 'has no answer on DEV-010 and DEV-011 when the policy that decides does not say whom it reaches (<What>)' -ForEach @(
        @{ What = 'no Targets, as before 0.4.3'; Assignments = 1; Targets = 'gone' }
        @{ What = 'no Assignments'; Assignments = $null; Targets = @('group') }
        @{ What = 'a collection beside a kind of target not known'; Assignments = 1; Targets = @('configurationManagerCollection', 'someNewKind') }
    ) {
        $by = & $script:Judge4 @(@(& $script:Families $Targets $Assignments) + @(& $script:Laps $Targets $Assignments))
        foreach ($id in 'DEV-010', 'DEV-011') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id, $What ($($by[$id].reason))"
            $by[$id].reason | Should -Match 'Policy (fw|laps)' -Because "$id names the policy"
        }
    }

    It 'keeps the DEV-010 fail that holds even at best, says what was not judged, and lets an exception accept it only where it covers every case' {
        $policies = @(& $script:Families 'gone' -NoAsr)
        $by = & $script:Judge4 $policies
        $by['DEV-010'].status | Should -Be 'fail' -Because "no attack surface reduction policy, whether or not the firewall policy reaches anybody ($($by['DEV-010'].reason))"
        $by['DEV-010'].reason | Should -Match 'Not judged'
        $by['DEV-010'].notJudged | Should -Match '^Not judged: ' -Because 'the AI brief writes it whole, apart from the reason'
        $by = & $script:Judge4 $policies -Exceptions @(, (& $script:Accept4 'DEV-010' 'attackSurfaceReduction'))
        $by['DEV-010'].status | Should -Be 'fail' -Because "the firewall may be missing too, and is not accepted ($($by['DEV-010'].reason))"
        $by = & $script:Judge4 $policies -Exceptions @((& $script:Accept4 'DEV-010' 'attackSurfaceReduction'), (& $script:Accept4 'DEV-010' 'firewall'))
        $by['DEV-010'].status | Should -Be 'acceptedRisk' -Because "every type missing in either case is accepted ($($by['DEV-010'].reason))"
    }

    It 'passes DEV-010 and DEV-011 on a policy assigned to a group beside one that does not say whom it reaches' {
        $by = & $script:Judge4 @(@(& $script:Families) + @(& $script:Laps) + @((& $script:Fam 'fw2' 'endpointSecurityFirewall' '' 1 'gone'), (& $script:Fam 'laps2' 'endpointSecurityAccountProtection' 'Windows LAPS' $null)))
        $by['DEV-010'].status | Should -Be 'pass' -Because $by['DEV-010'].reason
        $by['DEV-011'].status | Should -Be 'pass' -Because $by['DEV-011'].reason
    }

    It 'passes UX-001 and UX-002 on a policy assigned to a group' {
        $by = & $script:Judge4 @(, (& $script:Plain 'od')) @(& $script:OneDriveOn 'od')
        $by['UX-001'].status | Should -Be 'pass' -Because $by['UX-001'].reason
        $by['UX-002'].status | Should -Be 'pass' -Because $by['UX-002'].reason
    }

    It 'gives UX-001 no credit for a policy assigned only to a Configuration Manager collection, and still counts Edge sign-in turned off there' {
        $cm = @('configurationManagerCollection')
        $by = & $script:Judge4 @((& $script:Plain 'od' 1 $cm), (& $script:Plain 'edge' 1 $cm)) @(@(& $script:OneDriveOn 'od') + @(& $script:EdgeOff 'edge'))
        $by['UX-001'].status | Should -Be 'fail' -Because "the OneDrive settings reach only the collection ($($by['UX-001'].reason))"
        $by['UX-002'].status | Should -Be 'fail' -Because "the devices of the collection get Edge sign-in turned off ($($by['UX-002'].reason))"
        @($by['UX-002'].affected.name) | Should -Be @('Policy edge')
    }

    It 'has no answer on UX-001 or UX-002 when the policy that decides does not say whom it reaches (<What>)' -ForEach @(
        @{ What = 'no Targets, as before 0.4.3'; Assignments = 1; Targets = 'gone' }
        @{ What = 'no Assignments'; Assignments = $null; Targets = @('group') }
    ) {
        $by = & $script:Judge4 @((& $script:Plain 'od' $Assignments $Targets), (& $script:Plain 'edge' $Assignments $Targets)) @(@(& $script:OneDriveOn 'od') + @(& $script:EdgeOff 'edge'))
        foreach ($id in 'UX-001', 'UX-002') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id, $What ($($by[$id].reason))"
            $by[$id].reason | Should -Match 'Policy (od|edge)' -Because "$id names the policy"
        }
    }

    It 'has no answer on UX-002 for a setting whose policy is not in the policy list' {
        $by = & $script:Judge4 @(, (& $script:Plain 'od')) @(@(& $script:OneDriveOn 'od') + @(& $script:EdgeOff 'stray'))
        $by['UX-001'].status | Should -Be 'pass' -Because "the OneDrive policy reaches a group ($($by['UX-001'].reason))"
        $by['UX-002'].status | Should -Be 'notEvaluated' -Because "the row that turns Edge sign-in off names no policy in the list ($($by['UX-002'].reason))"
    }

    It 'keeps the UX-002 fail of a policy assigned to a group beside one that does not say whom it reaches' {
        $by = & $script:Judge4 @((& $script:Plain 'edge'), (& $script:Plain 'u' 1 'gone')) @((& $script:EdgeOff 'edge'), (& $script:EdgeOff 'u'))
        $by['UX-002'].status | Should -Be 'fail' -Because $by['UX-002'].reason
        $by['UX-002'].reason | Should -Match 'Not judged'
    }
}

# EP-008 accepts warn for an attack surface reduction rule, but not for the three rules of Microsoft's Standard
# Protection baseline, which Maester's MT.1178 asks to be in block or audit and ranks warn below audit for
# (tests/Fixtures/reference-violations/maester/MT.1178.json holds the fail).
Describe 'Attack surface reduction rules in warn (EP-008)' {
    BeforeAll {
        $script:AsrPrefix = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_'
        $script:AsrRules = @('blockabuseofexploitedvulnerablesigneddrivers', 'blockadobereaderfromcreatingchildprocesses', 'blockallofficeapplicationsfromcreatingchildprocesses', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockexecutablecontentfromemailclientandwebmail', 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion', 'blockexecutionofpotentiallyobfuscatedscripts', 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent', 'blockofficeapplicationsfromcreatingexecutablecontent', 'blockofficeapplicationsfrominjectingcodeintootherprocesses', 'blockofficecommunicationappfromcreatingchildprocesses', 'blockpersistencethroughwmieventsubscription', 'blockprocesscreationsfrompsexecandwmicommands', 'blockrebootingmachineinsafemode', 'blockuntrustedunsignedprocessesthatrunfromusb', 'blockuseofcopiedorimpersonatedsystemtools', 'blockwebshellcreationforservers', 'blockwin32apicallsfromofficemacros', 'useadvancedprotectionagainstransomware')
        # EP-008 on one assigned Windows policy that blocks every rule but $Warn, which it sets to warn, and no legacy
        # Endpoint protection profile or template intent (empty 09-intune-config-profile-settings and 09-intune-intents:
        # without those files EP-008 cannot pass).
        $script:Asr = {
            param([string] $Warn)
            $policy = [ordered]@{ Id = 'asr'; Name = 'ASR'; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAttackSurfaceReduction'; TemplateDisplayName = 'Attack Surface Reduction Rules'; Assignments = 1; Targets = @('group') }
            $settings = @($script:AsrRules | ForEach-Object { [ordered]@{ PolicyId = 'asr'; PolicyName = 'ASR'; Platforms = 'windows10'; SettingDefinitionId = "$($script:AsrPrefix)$_"; Value = "$($script:AsrPrefix)$($_)_$(if ($_ -eq $Warn) { 'warn' } else { 'block' })" } })
            (& $script:Judge (& $script:Each 1) -Extra @{ '09-intune-config-profiles-settings-catalog' = @($policy); '09-intune-policy-settings' = $settings; '09-intune-unassigned-policy-settings' = @(); '09-intune-config-profile-settings' = @(); '09-intune-intents' = @(); '09-intune-intent-settings' = @() })['EP-008']
        }
    }

    It 'passes with a rule outside the Standard Protection baseline in warn' {
        $r = & $script:Asr 'blockwin32apicallsfromofficemacros'
        $r.status | Should -Be 'pass' -Because "warn is accepted for that rule ($($r.reason))"
    }

    It 'fails with a rule of the Standard Protection baseline in warn, and names it' {
        $r = & $script:Asr 'blockpersistencethroughwmieventsubscription'
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @('blockpersistencethroughwmieventsubscription')
    }
}

Describe 'A setting row that names a platform TenantKeep does not know (EP-009)' {
    # The settings catalog rows are sorted by platform. A row whose platform matched neither Windows nor macOS (chromeOS
    # here, a made-up name with no "windows" in it) was dropped, so an exclusion it held was lost and EP-009 passed
    # without it. A row on a platform Graph does name (androidEnterprise) is a row TenantKeep knows, and leaves the
    # Windows checks judged.
    BeforeAll {
        $script:Exclusion = {
            param([string] $Platforms)
            @{
                '09-intune-config-profiles-settings-catalog' = @([ordered]@{ Id = 'sc-asr'; Name = 'Windows ASR'; Platforms = $Platforms; TemplateFamily = 'endpointSecurityAttackSurfaceReduction'; TemplateDisplayName = 'Attack Surface Reduction Rules'; Assignments = 1; Targets = @('group') })
                '09-intune-policy-settings'                  = @([ordered]@{ PolicyId = 'sc-asr'; PolicyName = 'Windows ASR'; Platforms = $Platforms; SettingDefinitionId = 'device_vendor_msft_policy_config_defender_attacksurfacereductiononlyexclusions'; Value = 'C:\Tools\legacy.exe' })
            }
        }
    }

    It 'fails on the exclusion when the row says windows10' {
        (& $script:Judge -Policies (& $script:Each 1) -Extra (& $script:Exclusion 'windows10'))['EP-009'].status | Should -Be 'fail'
    }

    It 'has no answer, naming the policy and the platform, when the row names one it does not know' {
        $r = (& $script:Judge -Policies (& $script:Each 1) -Extra (& $script:Exclusion 'chromeOS'))['EP-009']
        $r.status | Should -Be 'notEvaluated' -Because 'the exclusion may reach Windows devices'
        $r.reason | Should -Match 'names a platform TenantKeep does not know \(policy and platform: Windows ASR: chromeOS\)'
    }

    It 'has no answer on unknownFutureValue, which is Graph not naming the platform, and says to collect again' {
        $r = (& $script:Judge -Policies (& $script:Each 1) -Extra (& $script:Exclusion 'unknownFutureValue'))['EP-009']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Windows ASR: unknownFutureValue'
        $r.reason | Should -Match 'collect Intune again'
    }

    It 'judges the Windows checks beside a row on a platform Graph names: <_>' -ForEach @('androidEnterprise', 'aosp', 'visionOS', 'tvOS') {
        $extra = & $script:Exclusion 'windows10'
        $extra['09-intune-config-profiles-settings-catalog'] += [ordered]@{ Id = 'sc-other'; Name = 'Other platform'; Platforms = $_; TemplateFamily = 'none'; TemplateDisplayName = $null; Assignments = 1; Targets = @('group') }
        $extra['09-intune-policy-settings'] += [ordered]@{ PolicyId = 'sc-other'; PolicyName = 'Other platform'; Platforms = $_; SettingDefinitionId = 'fixture_unrelated_setting'; Value = 'fixture_unrelated_setting_1' }
        $by = & $script:Judge -Policies (& $script:Each 1) -Extra $extra
        $by['EP-009'].status | Should -Be 'fail' -Because $by['EP-009'].reason
        $by['EP-009'].reason | Should -Not -Match 'does not know'
    }
}
