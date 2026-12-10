# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Whom a settings catalog policy reaches (Get-PostureIntuneReach), read the same way by the rest of the checks that
# read the settings catalog:
# - UX-014, UX-015 and UX-016 credit a setting only from a policy that reaches a group, all users or all devices,
#   never from one assigned only to Configuration Manager collections, and a policy that does not say whom it reaches
#   gives no answer where it could change one;
# - EP-048 and EP-049 read the kinds of targets through the same helper (-TargetsOnly), with the answers they gave
#   before;
# - the sentence a fail carries about the policies that were not judged names only the policies that bear on that
#   check, on DEV-010, DEV-011, UX-001, UX-002, UX-014 to UX-016 and the endpoint checks of the settings catalog.
# IntuneAssignmentReach.Tests.ps1 holds the rest of the reach tests.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-rollout-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    # A settings catalog policy: Assignments left out when $null, Targets as given ('gone' leaves them out).
    $script:Pol = {
        param([string] $Id, $Assignments = 1, $Targets = @('group'), [string] $Family = 'none', [string] $Template = '', [string] $Platforms = 'windows10')
        $row = [ordered]@{ Id = $Id; Name = "Policy $Id"; Platforms = $Platforms; Technologies = 'mdm,microsoftSense'; TemplateFamily = $Family; TemplateDisplayName = $Template }
        if ($null -ne $Assignments) { $row.Assignments = $Assignments }
        if (-not ($Targets -is [string] -and $Targets -eq 'gone')) { $row.Targets = @($Targets) }
        $row
    }
    # One setting row of policy $Id.
    $script:Row = {
        param([string] $Id, [string] $Definition, [string] $Value, [string] $Platforms = 'windows10')
        [ordered]@{ PolicyId = $Id; PolicyName = "Policy $Id"; Platforms = $Platforms; SettingDefinitionId = $Definition; Value = $Value }
    }
    # The settings UX-014 to UX-016 read, set to what each check asks for.
    $script:Passwordless = { param([string] $Id) & $script:Row $Id 'device_vendor_msft_policy_config_authentication_enablepasswordlessexperience' 'device_vendor_msft_policy_config_authentication_enablepasswordlessexperience_1' }
    $script:Reset = { param([string] $Id) & $script:Row $Id 'device_vendor_msft_policy_config_authentication_allowaadpasswordreset' 'device_vendor_msft_policy_config_authentication_allowaadpasswordreset_1' }
    $script:Sso = { param([string] $Id) & $script:Row $Id 'com.apple.extensiblesso_com.apple.extensiblesso_extensionidentifier' 'com.microsoft.azureauthenticator.ssoextension' 'iOS' }
    $script:OneDrive = 'device_vendor_msft_policy_config_onedrivengscv2~policy~onedrivengsc_'
    $script:OneDriveOn = { param([string] $Id, [string[]] $Which = @('silentaccountconfig', 'kfmsilentoptin')) foreach ($s in $Which) { & $script:Row $Id "$($script:OneDrive)$s" "$($script:OneDrive)$($s)_1" } }
    $script:Edge = 'device_vendor_msft_policy_config_microsoft_edge~policy~microsoft_edge_browsersignin'
    $script:EdgeOff = { param([string] $Id) & $script:Row $Id $script:Edge "$($script:Edge)_0" }
    $script:Merge = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'
    $script:MergeSet = { param([string] $Id, [string] $Value) & $script:Row $Id $script:Merge "$($script:Merge)$Value" }
    $script:Unread = { param([string] $Id) & $script:Row $Id 'device_vendor_msft_policy_config_fixture_unread' 'device_vendor_msft_policy_config_fixture_unread_1' }
    $script:Device = { param([string] $Id) & $script:Row $Id 'device_vendor_msft_defender_configuration_devicecontrol_policygroups' 'fixture' }

    # The checks of -Domain on the policies and settings given. The profile is cloud-only on Windows, iOS and macOS,
    # so UX-015 turns on the reset setting alone.
    # An evidence folder with the policies and settings given, and the files of -Extra.
    $script:Folder = {
        param([object[]] $Policies, [object[]] $Settings = @(), [hashtable] $Extra = @{})
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $files = @{ '09-intune-config-profiles-settings-catalog' = @($Policies); '09-intune-policy-settings' = @($Settings); '09-intune-unassigned-policy-settings' = @() }
        foreach ($k in $Extra.Keys) { $files[$k] = $Extra[$k] }
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject @($files[$k]) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $dir
    }
    $script:Judge = {
        param([object[]] $Policies, [object[]] $Settings = @(), [string[]] $Domain = @('devices', 'experience'), [object[]] $Exceptions = @(), [hashtable] $Extra = @{})
        $dir = & $script:Folder $Policies $Settings $Extra
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ platforms = @('windows', 'iOS', 'macOS'); identityModel = 'cloud-only' }
        $more = @{}
        if ($Exceptions.Count -gt 0) { $more.Exceptions = Join-Path $dir 'exceptions.json'; ConvertTo-Json -InputObject @($Exceptions) -Depth 5 | Set-Content -LiteralPath $more.Exceptions }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru @more).results) { $by[[string]$x.id] = $x }
        $by
    }
    $script:Sign = @('UX-014', 'UX-015', 'UX-016')
    # A policy for each of UX-014 to UX-016, all with the targets and count given.
    $script:SignPolicies = {
        param($Assignments = 1, $Targets = @('group'))
        @((& $script:Pol 'win' $Assignments $Targets), (& $script:Pol 'ios' $Assignments $Targets '' '' 'iOS'))
    }
    $script:SignSettings = { @((& $script:Passwordless 'win'), (& $script:Reset 'win'), (& $script:Sso 'ios')) }
}

AfterAll { if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Windows sign-in, reset at sign-in and the Apple single sign-on extension, by whom each policy reaches (UX-014 to UX-016)' {
    It 'passes on policies assigned to <What>' -ForEach @(
        @{ What = 'a group'; Targets = @('group') }
        @{ What = 'all devices with a filter'; Targets = @('allDevices+filter') }
        @{ What = 'a collection and a group'; Targets = @('configurationManagerCollection', 'group') }
    ) {
        $by = & $script:Judge (& $script:SignPolicies 1 $Targets) (& $script:SignSettings)
        foreach ($id in $script:Sign) { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
    }

    It 'gives no credit for policies assigned only to Configuration Manager collections (<What>)' -ForEach @(
        @{ What = 'a collection'; Targets = @('configurationManagerCollection') }
        @{ What = 'a collection with a filter, and an excluded group'; Targets = @('configurationManagerCollection+filter', 'groupExcluded') }
    ) {
        $by = & $script:Judge (& $script:SignPolicies 1 $Targets) (& $script:SignSettings)
        foreach ($id in $script:Sign) { $by[$id].status | Should -Be 'fail' -Because "$id, the setting reaches only the collection ($($by[$id].reason))" }
    }

    It 'gives no credit for a policy assigned to nobody' {
        $by = & $script:Judge (& $script:SignPolicies 0 @()) (& $script:SignSettings)
        foreach ($id in $script:Sign) { $by[$id].status | Should -Be 'fail' -Because "$id ($($by[$id].reason))" }
    }

    It 'has no answer when the only policy that sets it does not say whom it reaches (<What>), and names it' -ForEach @(
        @{ What = 'no Assignments'; Assignments = $null; Targets = @('group') }
        @{ What = 'no Targets, as before 0.4.3'; Assignments = 1; Targets = 'gone' }
        @{ What = 'a collection beside a kind of target not known'; Assignments = 1; Targets = @('configurationManagerCollection', 'someNewKind') }
    ) {
        $by = & $script:Judge (& $script:SignPolicies $Assignments $Targets) (& $script:SignSettings)
        foreach ($id in $script:Sign) {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id, $What ($($by[$id].reason))"
            $by[$id].reason | Should -Match 'Policy (win|ios)' -Because "$id names the policy"
        }
        $by['UX-014'].reason | Should -Not -Match 'Policy ios' -Because 'the iOS policy sets nothing UX-014 reads'
        $by['UX-016'].reason | Should -Not -Match 'Policy win' -Because 'the Windows policy sets nothing UX-016 reads'
    }

    It 'passes on a policy assigned to a group beside one that does not say whom it reaches' {
        $policies = @(@(& $script:SignPolicies) + @((& $script:Pol 'u' $null), (& $script:Pol 'v' 1 'gone' 'none' '' 'iOS')))
        $settings = @(@(& $script:SignSettings) + @((& $script:Passwordless 'u'), (& $script:Reset 'u'), (& $script:Sso 'v')))
        $by = & $script:Judge $policies $settings
        foreach ($id in $script:Sign) { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
    }

    It 'has no answer on a setting whose policy is not in the policy list' {
        $by = & $script:Judge @(, (& $script:Pol 'other')) @((& $script:Passwordless 'stray'), (& $script:Unread 'other'))
        $by['UX-014'].status | Should -Be 'notEvaluated' -Because $by['UX-014'].reason
        $by['UX-014'].reason | Should -Match '^1 row of 09-intune-policy-settings\.json names no policy in 09-intune-config-profiles-settings-catalog\.json, ' -Because 'with no policy named before it, the row names the list it is not in'
        $by['UX-015'].status | Should -Be 'fail' -Because "no row sets the reset link, whatever reaches whom ($($by['UX-015'].reason))"
        $by['UX-015'].reason | Should -Not -Match 'Not judged' -Because 'the row whose policy is not listed sets nothing UX-015 reads'
    }

    It 'keeps a fail that holds whatever an unknown policy reaches, and names only the policies that bear on it' {
        # Nothing sets Windows passwordless sign-in. u sets the reset link, v the SSO extension; neither says whom it reaches.
        $policies = @((& $script:Pol 'u' $null), (& $script:Pol 'v' $null 'group' 'none' '' 'iOS'))
        $by = & $script:Judge $policies @((& $script:Reset 'u'), (& $script:Sso 'v'))
        $by['UX-014'].status | Should -Be 'fail' -Because $by['UX-014'].reason
        $by['UX-014'].reason | Should -Not -Match 'Not judged|Policy u|Policy v' -Because 'neither policy sets anything UX-014 reads'
        $by['UX-015'].status | Should -Be 'notEvaluated' -Because $by['UX-015'].reason
        $by['UX-015'].reason | Should -Match 'Policy u'
        $by['UX-015'].reason | Should -Not -Match 'Policy v'
    }
}

Describe 'The policies not judged, named per check (DEV-010, DEV-011, UX-001, UX-002)' {
    BeforeAll {
        $script:Families = {
            param($Firewall = @('group'), $FirewallAssignments = 1, [switch] $NoAsr)
            @(
                (& $script:Pol 'av' 1 @('group') 'endpointSecurityAntivirus')
                (& $script:Pol 'disk' 1 @('group') 'endpointSecurityDiskEncryption')
                (& $script:Pol 'fw' $FirewallAssignments $Firewall 'endpointSecurityFirewall')
                $(if (-not $NoAsr) { & $script:Pol 'asr' 1 @('group') 'endpointSecurityAttackSurfaceReduction' })
                (& $script:Pol 'edr' 1 @('group') 'endpointSecurityEndpointDetectionAndResponse')
            ) | Where-Object { $_ }
        }
        $script:Laps = { param($Targets = @('group'), $Assignments = 1) & $script:Pol 'laps' $Assignments $Targets 'endpointSecurityAccountProtection' 'Local admin password solution (Windows LAPS)' }
    }

    It 'fails DEV-011 with no LAPS policy without naming a firewall policy that does not say whom it reaches' {
        $by = & $script:Judge @(& $script:Families 'gone')
        $by['DEV-011'].status | Should -Be 'fail' -Because $by['DEV-011'].reason
        $by['DEV-011'].reason | Should -Not -Match 'Policy fw' -Because 'the firewall policy has no bearing on LAPS'
        $by['DEV-011'].reason | Should -Not -Match 'Not judged' -Because 'no policy whose reach is not known could give a LAPS policy'
        $by['DEV-010'].status | Should -Be 'notEvaluated' -Because "the firewall policy decides DEV-010 ($($by['DEV-010'].reason))"
        $by['DEV-010'].reason | Should -Match 'Policy fw'
    }

    It 'names on each check only its own policy when both do not say whom they reach' {
        $by = & $script:Judge @(@(& $script:Families 'gone' -NoAsr) + @(& $script:Laps 'gone'))
        $by['DEV-010'].status | Should -Be 'fail' -Because "no attack surface reduction policy in any case ($($by['DEV-010'].reason))"
        $by['DEV-010'].reason | Should -Match 'Not judged: .*Policy fw'
        $by['DEV-010'].reason | Should -Not -Match 'Policy laps'
        $by['DEV-011'].status | Should -Be 'notEvaluated' -Because $by['DEV-011'].reason
        $by['DEV-011'].reason | Should -Match 'Policy laps'
        $by['DEV-011'].reason | Should -Not -Match 'Policy fw'
    }

    It 'fails UX-001 without naming an Edge policy that does not say whom it reaches' {
        $by = & $script:Judge @((& $script:Pol 'od'), (& $script:Pol 'edge' $null)) @((& $script:Unread 'od'), (& $script:EdgeOff 'edge'))
        $by['UX-001'].status | Should -Be 'fail' -Because $by['UX-001'].reason
        $by['UX-001'].reason | Should -Not -Match 'Policy edge|Not judged' -Because 'the Edge policy sets nothing UX-001 reads'
        $by['UX-002'].status | Should -Be 'notEvaluated' -Because $by['UX-002'].reason
        $by['UX-002'].reason | Should -Match 'Policy edge'
    }

    It 'names on a UX-001 fail the OneDrive policy that does not say whom it reaches, and not the Edge one' {
        $by = & $script:Judge @((& $script:Pol 'od2' $null), (& $script:Pol 'edge' $null)) @((& $script:OneDriveOn 'od2' @('silentaccountconfig')), (& $script:EdgeOff 'edge'))
        $by['UX-001'].status | Should -Be 'fail' -Because "no policy moves the folders, whatever reaches whom ($($by['UX-001'].reason))"
        $by['UX-001'].reason | Should -Match 'Not judged: .*Policy od2'
        $by['UX-001'].reason | Should -Not -Match 'Policy edge'
    }
}

Describe 'The policies not judged, named per check on the endpoint settings catalog checks (EP-030)' {
    It 'keeps the EP-030 fail without a sentence about a policy that sets nothing EP-030 reads, or sets Yes beside a No' {
        # Policy u sets Yes: whether or not it reaches anybody, policy a's No fails the check, and u is not listed.
        $by = & $script:Judge @((& $script:Pol 'a'), (& $script:Pol 'u' $null)) @((& $script:MergeSet 'a' '_0'), (& $script:MergeSet 'u' '_1')) -Domain endpoint
        $by['EP-030'].status | Should -Be 'fail' -Because $by['EP-030'].reason
        $by['EP-030'].reason | Should -Not -Match 'Policy u|Not judged' -Because 'counting policy u either way changes neither the answer nor the policies listed'
        $by = & $script:Judge @((& $script:Pol 'a'), (& $script:Pol 'u' $null)) @((& $script:MergeSet 'a' '_0'), (& $script:Unread 'u')) -Domain endpoint
        $by['EP-030'].status | Should -Be 'fail' -Because $by['EP-030'].reason
        $by['EP-030'].reason | Should -Not -Match 'Policy u|Not judged' -Because 'policy u sets nothing EP-030 reads'
    }

    # u sets No too: if it reaches somebody, it is one more policy to fix, so the fail names it. v sets nothing
    # EP-030 reads.
    It 'names on the EP-030 fail the policy that could be affected and not the one that sets nothing it reads' {
        $by = & $script:Judge @((& $script:Pol 'a'), (& $script:Pol 'u' $null), (& $script:Pol 'v' $null)) @((& $script:MergeSet 'a' '_0'), (& $script:MergeSet 'u' '_0'), (& $script:Unread 'v')) -Domain endpoint
        $by['EP-030'].status | Should -Be 'fail' -Because $by['EP-030'].reason
        $by['EP-030'].reason | Should -Match 'Not judged: .*Policy u'
        $by['EP-030'].reason | Should -Not -Match 'Policy v'
    }
}

Describe 'Policies that bear on a check only together (EP-002)' {
    # Require startup authentication (u1) and TPM usage (u2) make one fact together, bitlockerTpmStartup, and neither
    # changes it alone; u3 sets require device encryption, which changes a fact alone; v sets nothing EP-002 reads.
    It 'names every policy whose reach is not known when some bear only together' {
        $bl = { param([string] $Id, [string] $Name, [string] $Value) & $script:Row $Id "device_vendor_msft_bitlocker_$Name" "device_vendor_msft_bitlocker_$($Name)_$Value" }
        $policies = @((& $script:Pol 'disk' 1 @('group') 'endpointSecurityDiskEncryption'), (& $script:Pol 'u1' $null), (& $script:Pol 'u2' $null), (& $script:Pol 'u3' $null), (& $script:Pol 'v' $null))
        $settings = @(
            (& $bl 'disk' 'encryptionmethodwithxtsosdropdown_name' '7'), (& $bl 'disk' 'allowwarningforotherdiskencryption' '0'), (& $bl 'disk' 'osrequireactivedirectorybackup_name' '1')
            (& $bl 'u1' 'systemdrivesrequirestartupauthentication' '1'), (& $bl 'u2' 'configuretpmusagedropdown_name' '1'), (& $bl 'u3' 'requiredeviceencryption' '1'), (& $script:Unread 'v')
        )
        $by = & $script:Judge $policies $settings -Domain endpoint
        $by['EP-002'].status | Should -Be 'notEvaluated' -Because $by['EP-002'].reason
        foreach ($name in 'Policy u1', 'Policy u2', 'Policy u3') { $by['EP-002'].reason | Should -Match $name -Because 'the answer turns on u3 alone, and on u1 and u2 together' }
    }

    # The same fact, changed by one source alone and to another value by the sources together: u3 alone makes n 2, and
    # all three together make it 3, which none gives alone, so u1 and u2 bear on it together. Results are the best case
    # and the worst, in that order.
    It 'names every source when the results together give a fact a value no source gives it alone' {
        $named = InModuleScope TenantKeep.Posture {
            $check = @{ id = 'EP-900'; pass = 'facts.n >= thresholds.minN' }
            $own = @{ available = $true; facts = @{ n = 1 } }
            $result = { param($N) @{ available = $true; facts = @{ n = $N } } }
            $sources = @(
                @{ name = 'u1'; results = @((& $result 1), (& $result 1)) }
                @{ name = 'u2'; results = @((& $result 1), (& $result 1)) }
                @{ name = 'u3'; results = @((& $result 2), (& $result 1)) }
            )
            @{
                together = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $sources -Combined @((& $result 3), (& $result 1))).name)
                same     = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $sources -Combined @((& $result 2), (& $result 1))).name)
                worst    = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $sources -Combined @((& $result 2), (& $result 2))).name)
            }
        }
        $named.together | Should -Be @('u1', 'u2', 'u3') -Because 'n is 3 only with every source counted'
        $named.same | Should -Be @('u3') -Because 'together the sources give n the value u3 gives it alone'
        $named.worst | Should -Be @('u1', 'u2', 'u3') -Because 'in the worst case no source alone makes n 2'
    }

    # Two sources that each add to the same count and the same list, beside a third that changes neither: together the
    # count and the list are what the two make them alone, added up, so the third is not named.
    It 'names only the sources that each add to a count or a list, and not one that changes neither' {
        $named = InModuleScope TenantKeep.Posture {
            $check = @{ id = 'EP-901'; pass = 'facts.n == 0'; affected = 'facts.items' }
            $result = { param([int] $N, [string[]] $Items) @{ available = $true; facts = @{ n = $N }; affected = @{ items = @($Items | ForEach-Object { [ordered]@{ name = $_ } }) } } }
            $own = & $result 1 @('k')
            $sources = @(
                @{ name = 'u1'; results = @((& $result 1 @('k')), (& $result 2 @('k', 'x'))) }
                @{ name = 'u2'; results = @((& $result 1 @('k')), (& $result 2 @('k', 'y'))) }
                @{ name = 'u3'; results = @((& $result 1 @('k')), (& $result 1 @('k'))) }
            )
            # The best case: u1 and u2 each take k off the list; together it is empty.
            $lose = @(
                @{ name = 'u1'; results = @((& $result 1 @()), (& $result 1 @('k'))) }
                @{ name = 'u2'; results = @((& $result 1 @()), (& $result 1 @('k'))) }
                @{ name = 'u3'; results = @((& $result 1 @('k')), (& $result 1 @('k'))) }
            )
            @{
                added    = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $sources -Combined @((& $result 1 @('k')), (& $result 3 @('k', 'x', 'y')))).name)
                lost     = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $lose -Combined @((& $result 1 @()), (& $result 1 @('k')))).name)
                stranger = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $sources -Combined @((& $result 1 @('k')), (& $result 3 @('k', 'x', 'z')))).name)
                more     = @((Get-PostureAlternativeSource -Check $check -Facts $own -Sources $sources -Combined @((& $result 1 @('k')), (& $result 4 @('k', 'x', 'y')))).name)
            }
        }
        $named.added | Should -Be @('u1', 'u2') -Because 'u1 adds x and one to n, u2 adds y and one to n'
        $named.lost | Should -Be @('u1', 'u2') -Because 'each takes k off alone'
        $named.stranger | Should -Be @('u1', 'u2', 'u3') -Because 'no source adds z alone'
        $named.more | Should -Be @('u1', 'u2', 'u3') -Because 'n grows by three together and by two in the sources alone'
    }

    # The case the round-1 review found: u1 turns archive scanning off and u2 email scanning off, so EP-026's list
    # gains both together; u3 sets network protection, which is EP-007's.
    It 'names on EP-026 the two policies that each turn a scan off, and not one that sets network protection' {
        $def = { param([string] $Id, [string] $Name, [string] $Value) & $script:Row $Id "device_vendor_msft_policy_config_defender_$Name" "device_vendor_msft_policy_config_defender_$($Name)_$Value" }
        $scans = 'allowarchivescanning', 'allowemailscanning', 'allowscriptscanning', 'allowfullscanremovabledrivescanning', 'allowscanningnetworkfiles'
        $settings = @(@($scans | ForEach-Object { & $def 'a' $_ '1' }) + @((& $def 'u1' 'allowarchivescanning' '0'), (& $def 'u2' 'allowemailscanning' '0'), (& $def 'u3' 'enablenetworkprotection' '1')))
        $by = & $script:Judge @((& $script:Pol 'a'), (& $script:Pol 'u1' $null), (& $script:Pol 'u2' $null), (& $script:Pol 'u3' $null)) $settings -Domain endpoint
        $by['EP-026'].status | Should -Be 'notEvaluated' -Because $by['EP-026'].reason
        $by['EP-026'].reason | Should -Match '\(Policy u1, Policy u2\)'
        $by['EP-026'].reason | Should -Not -Match 'Policy u3'
    }

    # A count of distinct things: fw and fw2 are both firewall policies, so together with asr they add two families to
    # DEV-010's count, not three. laps is a family DEV-010 does not count, and misc is of no family.
    It 'names on DEV-010 the policies that each add a family, when two add the same one, and not the others' {
        $policies = @(
            (& $script:Pol 'av' 1 @('group') 'endpointSecurityAntivirus')
            (& $script:Pol 'disk' 1 @('group') 'endpointSecurityDiskEncryption')
            (& $script:Pol 'edr' 1 @('group') 'endpointSecurityEndpointDetectionAndResponse')
            (& $script:Pol 'fw' 1 'gone' 'endpointSecurityFirewall')
            (& $script:Pol 'fw2' 1 'gone' 'endpointSecurityFirewall')
            (& $script:Pol 'asr' 1 'gone' 'endpointSecurityAttackSurfaceReduction')
            (& $script:Pol 'laps' 1 'gone' 'endpointSecurityAccountProtection' 'Local admin password solution (Windows LAPS)')
            (& $script:Pol 'misc' 1 'gone')
        )
        $by = & $script:Judge $policies @() -Domain devices
        $by['DEV-010'].status | Should -Be 'notEvaluated' -Because $by['DEV-010'].reason
        $by['DEV-010'].reason | Should -Match '\(Policy fw, Policy fw2, Policy asr\)'
        $by['DEV-010'].reason | Should -Not -Match 'Policy laps|Policy misc'
    }

    # The same in the experience domain: u1 and u2 each turn Edge sign-in off, which adds one to UX-002's count and a
    # name to its list; u3 sets OneDrive sign-in, which is UX-001's.
    It 'names on UX-002 the two policies that each turn Edge sign-in off, and not the OneDrive one' {
        $by = & $script:Judge @((& $script:Pol 'a'), (& $script:Pol 'u1' $null), (& $script:Pol 'u2' $null), (& $script:Pol 'u3' $null)) @((& $script:Unread 'a'), (& $script:EdgeOff 'u1'), (& $script:EdgeOff 'u2'), (& $script:OneDriveOn 'u3' @('silentaccountconfig'))) -Domain experience
        $by['UX-002'].status | Should -Be 'notEvaluated' -Because $by['UX-002'].reason
        $by['UX-002'].reason | Should -Match 'Policy u1'
        $by['UX-002'].reason | Should -Match 'Policy u2'
        $by['UX-002'].reason | Should -Not -Match 'Policy u3'
    }
}

Describe 'The per-device files, streamed once per evaluation of the endpoint domain' {
    BeforeAll {
        $script:DeviceFiles = @{
            'def-01-devices'            = @(
                [ordered]@{ DeviceName = 'pc1'; OnboardingStatus = 'Onboarded'; AadDeviceId = 'aad1'; SensorHealthState = 'Active'; OSPlatform = 'Windows11'; LastSeen = '2026-12-01T00:00:00Z' }
                [ordered]@{ DeviceName = 'pc2'; OnboardingStatus = 'Onboarded'; AadDeviceId = 'aad2'; SensorHealthState = 'Inactive'; OSPlatform = 'Windows11'; LastSeen = '2026-12-01T00:00:00Z' }
            )
            '09-intune-managed-devices' = @(
                [ordered]@{ DeviceName = 'pc1'; OperatingSystem = 'Windows'; AzureAdDeviceId = 'aad1' }
                [ordered]@{ DeviceName = 'pc3'; OperatingSystem = 'Windows'; AzureAdDeviceId = 'aad3' }
            )
            'def-02-av-state'           = @(
                [ordered]@{ DeviceName = 'pc1'; OSPlatform = 'Windows11'; AvMode = '0'; AvIsSignatureUpToDate = 'true' }
                [ordered]@{ DeviceName = 'pc2'; OSPlatform = 'Windows11'; AvMode = '1'; AvIsSignatureUpToDate = 'false' }
            )
        }
        # Three sources whose reach is not known: two policies and a row that names no policy in the list.
        $script:ThreeUnknown = {
            param([hashtable] $Files = $script:DeviceFiles)
            & $script:Folder @((& $script:Pol 'a'), (& $script:Pol 'u' $null), (& $script:Pol 'v' $null)) @((& $script:MergeSet 'a' '_0'), (& $script:MergeSet 'u' '_0'), (& $script:Unread 'v'), (& $script:Unread 'stray')) $Files
        }
        $script:DeviceFacts = @('mdeDevices', 'mdeOnboarded', 'mdeFleet', 'mdeOnboardedPct', 'mdeSensorUnhealthy', 'avDevicesReporting', 'avNotActive', 'avSignatureOutOfDate')
    }

    It 'reads each per-device file once, however many policies do not say whom they reach' {
        $dir = & $script:ThreeUnknown
        # The mock says each file was there (and empty), so the Intune device list, read only after Defender's, is read too.
        $counts = InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } {
            param($Dir)
            $script:DeviceReads = @{}
            Mock Read-PostureEvidenceRow -ParameterFilter { $Name -in 'def-01-devices', '09-intune-managed-devices', 'def-02-av-state' } -MockWith { $script:DeviceReads[$Name] = 1 + [int]$script:DeviceReads[$Name]; $true }
            $null = Get-PostureEndpointFact -Evidence $Dir
            $script:DeviceReads
        }
        $counts['def-01-devices'] | Should -Be 1
        $counts['09-intune-managed-devices'] | Should -Be 1
        $counts['def-02-av-state'] | Should -Be 1
    }

    It 'carries the per-device facts into every alternative as the evaluation found them' {
        $dir = & $script:ThreeUnknown
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } { param($Dir) Get-PostureEndpointFact -Evidence $Dir }
        $r.facts.mdeOnboardedPct | Should -Be 50 -Because 'one of the two Intune devices is onboarded'
        $r.facts.avNotActive | Should -Be 1
        $all = @(@($r.alternatives.results) + @($r.alternatives.sources | ForEach-Object { $_.results }))
        $all.Count | Should -Be 8 -Because 'two results for the whole and two for each of three sources'
        foreach ($k in 'devicesNotOnboarded', 'mdeSensorUnhealthy', 'avNotActive') { $r.affectedCounts[$k] | Should -Be 1 -Because $k }
        foreach ($alt in $all) {
            foreach ($k in $script:DeviceFacts) { $alt.facts[$k] | Should -Be $r.facts[$k] -Because $k }
            @($alt.affected.devicesNotOnboarded.name) | Should -Be @('pc3')
            @($alt.affected.avNotActive.name) | Should -Be @('pc2')
            foreach ($k in 'devicesNotOnboarded', 'mdeSensorUnhealthy', 'avNotActive') { $alt.affectedCounts[$k] | Should -Be 1 -Because "$k is carried" }
        }
    }

    It 'carries a ruling the per-device files gave into every alternative' {
        # An Intune device that does not say what it runs: EP-019 has no answer, whoever the policies reach.
        $files = @{}; foreach ($k in $script:DeviceFiles.Keys) { $files[$k] = $script:DeviceFiles[$k] }
        $files['09-intune-managed-devices'] = @(@($script:DeviceFiles['09-intune-managed-devices']) + @(, [ordered]@{ DeviceName = 'pc4'; AzureAdDeviceId = 'aad4' }))
        $dir = & $script:ThreeUnknown $files
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } { param($Dir) Get-PostureEndpointFact -Evidence $Dir }
        $r.notEvaluated['EP-019'] | Should -Match '^1 row\(s\) of 09-intune-managed-devices do not say'
        $r.facts.Contains('mdeOnboardedPct') | Should -BeFalse
        $all = @(@($r.alternatives.results) + @($r.alternatives.sources | ForEach-Object { $_.results }))
        $all.Count | Should -Be 8
        foreach ($alt in $all) {
            $alt.notEvaluated['EP-019'] | Should -Be $r.notEvaluated['EP-019'] -Because 'the ruling is carried'
            $alt.facts.Contains('mdeOnboardedPct') | Should -BeFalse -Because 'an alternative adds no fact the first pass did not find'
            $alt.affectedCounts['mdeSensorUnhealthy'] | Should -Be 1
            $alt.affectedCounts.Contains('devicesNotOnboarded') | Should -BeFalse
        }
    }
}

Describe 'More than eight policies that do not say whom they reach, on the endpoint checks' {
    # Each would cost two more passes over the evidence, so past eight they are taken together and every one is named.
    It 'keeps the EP-030 fail and names them all' {
        $unknown = @(1..9 | ForEach-Object { "u$_" })
        $policies = @(@(, (& $script:Pol 'a')) + @($unknown | ForEach-Object { & $script:Pol $_ $null }))
        $settings = @(@(, (& $script:MergeSet 'a' '_0')) + @($unknown | ForEach-Object { & $script:Unread $_ }))
        $by = & $script:Judge $policies $settings -Domain endpoint
        $by['EP-030'].status | Should -Be 'fail' -Because $by['EP-030'].reason
        $by['EP-030'].reason | Should -Match 'Not judged: 9 settings catalog policies .*Policy u1, .* and 4 more'
    }
}

Describe 'EP-048 and EP-049 read the kinds of targets through the shared helper' {
    It 'reads <What> as <Expected> from the targets alone' -ForEach @(
        @{ What = 'a group'; Assignments = 1; Targets = @('group'); Expected = 'reaches' }
        @{ What = 'a group, with no count'; Assignments = $null; Targets = @('group'); Expected = 'reaches' }
        @{ What = 'a collection'; Assignments = 1; Targets = @('configurationManagerCollection'); Expected = 'cmOnly' }
        @{ What = 'a collection with a filter and an excluded group'; Assignments = 1; Targets = @('configurationManagerCollection+filter', 'groupExcluded'); Expected = 'cmOnly' }
        @{ What = 'no target'; Assignments = 0; Targets = @(); Expected = 'none' }
        @{ What = 'an excluded group alone'; Assignments = 1; Targets = @('groupExcluded'); Expected = 'none' }
        @{ What = 'a kind of target not known'; Assignments = 1; Targets = @('someNewKind'); Expected = 'unknown' }
        @{ What = 'a collection beside a kind not known'; Assignments = 1; Targets = @('configurationManagerCollection', 'someNewKind'); Expected = 'unknown' }
        @{ What = 'no Targets'; Assignments = 1; Targets = 'gone'; Expected = 'unknown' }
    ) {
        $p = & $script:Pol 'p' $Assignments $Targets
        InModuleScope TenantKeep.Posture -Parameters @{ P = $p } { param($P) Get-PostureIntuneReach -Policy $P -TargetsOnly } | Should -Be $Expected
    }

    It 'fails EP-049 on a policy that sets Disable Local Admin Merge to Yes and is assigned only to a collection' {
        $by = & $script:Judge @((& $script:Pol 'a'), (& $script:Pol 'cm' 1 @('configurationManagerCollection'))) @((& $script:MergeSet 'a' '_1'), (& $script:MergeSet 'cm' '_1')) -Domain endpoint
        $by['EP-049'].status | Should -Be 'fail' -Because $by['EP-049'].reason
        @($by['EP-049'].affected.name) | Should -Be @('Policy cm')
    }

    It 'passes EP-048 on a device control policy assigned to a group whose count is not said' {
        $by = & $script:Judge @(, (& $script:Pol 'dc' $null)) @(, (& $script:Device 'dc')) -Domain endpoint
        $by['EP-048'].status | Should -Be 'pass' -Because "EP-048 reads the targets alone ($($by['EP-048'].reason))"
    }

    It 'has no answer on EP-048 for a device control policy whose only target is of a kind not known' {
        $by = & $script:Judge @(, (& $script:Pol 'dc' 1 @('someNewKind'))) @(, (& $script:Device 'dc')) -Domain endpoint
        $by['EP-048'].status | Should -Be 'notEvaluated' -Because "the targets do not say whether it reaches anybody ($($by['EP-048'].reason))"
    }
}

# Before 2026-12-09 the endpoint domain said only "No Intune policy evidence in the folder", naming no file.
Describe 'The endpoint domain without the settings catalog' {
    It 'names the file it needs' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-no-catalog-$([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            '[]' | Set-Content -LiteralPath (Join-Path $dir '09-intune-compliance-policies.json')
            $r = InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } { param($Dir) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureEndpointFact -Evidence $Dir }
            $r.available | Should -BeFalse
            $r.reason | Should -Match '^09-intune-config-profiles-settings-catalog\.json was not collected'
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
