# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# EP-028, EP-029 and EP-031 judge a Defender number (the cloud extended timeout, the signature update interval, the
# days quarantined items are kept), two of them beside a choice (the cloud block level, the check for signatures before
# a scan). A settings catalog policy that does not say whom it reaches may reach somebody or nobody, and all of its
# settings come with it: the best case takes each such policy in or out whole, never one setting of it without the
# other. Up to ten such policies are tried in every combination. Above ten the best case falls back to bounds: a
# policy's number is added only where no policy known to reach somebody sets it, and then the one most favourable to the
# check (the largest timeout, the smallest interval above zero, a retention of zero or else the longest). Either way an
# answer is given only where every combination agrees; anything else has no answer. EP-005, EP-026 and EP-027, which
# ask for several choices, are combined the same way (at the end).
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-unknown-numbers-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    # A Windows settings catalog policy: one known to reach a group, or one whose row leaves Assignments out (-Unknown).
    # -Antivirus makes it the endpoint security antivirus policy EP-005 asks for.
    $script:Policy = {
        param([string] $Id, [switch] $Unknown, [switch] $Antivirus)
        $row = [ordered]@{ Id = $Id; Name = "Policy $Id"; Platforms = 'windows10'; Technologies = $(if ($Antivirus) { 'mdm,microsoftSense' } else { 'mdm' }); TemplateFamily = $(if ($Antivirus) { 'endpointSecurityAntivirus' } else { 'none' }); TemplateDisplayName = $null; Targets = @('group') }
        if (-not $Unknown) { $row.Assignments = 1 }
        $row
    }
    # A Defender setting of a policy: a choice is written <id>_<value>, a number as the number.
    $script:Setting = {
        param([string] $Policy, [string] $Name, [string] $Value)
        $definition = "device_vendor_msft_policy_config_defender_$Name"
        [ordered]@{ PolicyId = $Policy; PolicyName = "Policy $Policy"; Platforms = 'windows10'; SettingDefinitionId = $definition; Value = $(if ($Value.StartsWith('_')) { "$definition$Value" } else { $Value }) }
    }
    # The endpoint checks on the policies and settings given.
    $script:Judge = {
        param([object[]] $Policies, [object[]] $Settings)
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $files = @{ '09-intune-config-profiles-settings-catalog' = @($Policies); '09-intune-policy-settings' = @($Settings); '09-intune-unassigned-policy-settings' = @() }
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject $files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ platforms = @('windows') }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by
    }
    # Policy a, known to reach somebody, with its settings; unknown policy u1 with its settings; and unknown policies
    # u2 to u<Count> that each set the one number given ($Filler), so that the number of unknown policies bearing on the
    # check is $Count.
    $script:Case = {
        param([object[]] $Known, [object[]] $First, [string] $FillerName, [string] $FillerValue, [int] $Count)
        $policies = @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown))
        $settings = @(@($Known | ForEach-Object { & $script:Setting 'a' $_[0] $_[1] }) + @($First | ForEach-Object { & $script:Setting 'u1' $_[0] $_[1] }))
        foreach ($i in 2..$Count) {
            $policies += & $script:Policy "u$i" -Unknown
            $settings += & $script:Setting "u$i" $FillerName $FillerValue
        }
        & $script:Judge $policies $settings
    }
}

AfterAll { if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'The best case reads each check as its pass expression does' {
    # Get-PostureEndpointFact ($avMeets) says when a combination meets each of the three checks. A pass expression
    # changed without it would make the best case something other than the best.
    It 'finds the pass expressions $avMeets is written to' {
        $catalog = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'checks' 'endpoint.json') | ConvertFrom-Json -AsHashtable
        $pass = @{}; foreach ($c in @($catalog['checks'])) { $pass[[string]$c['id']] = [string]$c['pass'] }
        $pass['EP-028'] | Should -Be 'facts.avCloudBlockHigh && facts.avCloudTimeoutSeconds >= thresholds.minCloudTimeoutSeconds'
        $pass['EP-029'] | Should -Be 'facts.avSignaturesBeforeScan && facts.avSignatureIntervalHours >= 1 && facts.avSignatureIntervalHours <= thresholds.maxSignatureIntervalHours'
        $pass['EP-031'] | Should -Be 'facts.avQuarantineKeptForever || facts.avQuarantineDays >= thresholds.minQuarantineDays'
        $pass['EP-005'] | Should -Be 'facts.avPolicyAssigned && facts.avRealTime && facts.avCloudProtection && facts.avPua && facts.avSampleSubmission && facts.avScheduledScan'
        $pass['EP-026'] | Should -Be 'facts.avArchiveScanning && facts.avEmailScanning && facts.avScriptScanning && facts.avRemovableDriveScanning && facts.avNetworkFileScanning'
        $pass['EP-027'] | Should -Be 'facts.avBehaviorMonitoring && facts.avBothDirections'
    }
}

Describe 'A policy that does not say whom it reaches counts whole, choice and number together (EP-028, EP-029)' {
    # u1 turns the check before a scan on and sets an interval of 0. With u1, the interval is 0, which fails; without
    # it, nothing checks before a scan, which fails too.
    It 'fails EP-029 when the unknown policy that turns the check on also sets an interval of 0' {
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown)) @((& $script:Setting 'a' 'signatureupdateinterval' '2'), (& $script:Setting 'u1' 'checkforsignaturesbeforerunningscan' '_1'), (& $script:Setting 'u1' 'signatureupdateinterval' '0'))
        $by['EP-029'].status | Should -Be 'fail' -Because "every combination fails ($($by['EP-029'].reason))"
        $by['EP-029'].reason | Should -Match 'Not judged'
    }

    It 'fails EP-028 when the unknown policy that sets the block level High also sets a short timeout' {
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown)) @((& $script:Setting 'a' 'cloudextendedtimeout' '50'), (& $script:Setting 'u1' 'cloudblocklevel' '_2'), (& $script:Setting 'u1' 'cloudextendedtimeout' '10'))
        $by['EP-028'].status | Should -Be 'fail' -Because "every combination fails ($($by['EP-028'].reason))"
    }

    It 'has no answer when one combination of unknown policies passes' {
        $policies = @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown), (& $script:Policy 'u2' -Unknown))
        $by = & $script:Judge $policies @((& $script:Setting 'a' 'signatureupdateinterval' '2'), (& $script:Setting 'u1' 'checkforsignaturesbeforerunningscan' '_1'), (& $script:Setting 'u1' 'signatureupdateinterval' '3'), (& $script:Setting 'u2' 'signatureupdateinterval' '0'))
        $by['EP-029'].status | Should -Be 'notEvaluated' -Because "u1 in and u2 out passes, u2 in fails ($($by['EP-029'].reason))"
        $by = & $script:Judge $policies @((& $script:Setting 'a' 'cloudextendedtimeout' '50'), (& $script:Setting 'u1' 'cloudblocklevel' '_2'), (& $script:Setting 'u1' 'cloudextendedtimeout' '40'), (& $script:Setting 'u2' 'cloudextendedtimeout' '10'))
        $by['EP-028'].status | Should -Be 'notEvaluated' -Because "u1 in and u2 out passes, u2 in fails ($($by['EP-028'].reason))"
    }

    It 'passes only when every combination passes' {
        $policies = @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown))
        $by = & $script:Judge $policies @((& $script:Setting 'a' 'checkforsignaturesbeforerunningscan' '_1'), (& $script:Setting 'a' 'signatureupdateinterval' '4'), (& $script:Setting 'u1' 'checkforsignaturesbeforerunningscan' '_1'), (& $script:Setting 'u1' 'signatureupdateinterval' '2'))
        $by['EP-029'].status | Should -Be 'pass' -Because "a passes alone and with u1 ($($by['EP-029'].reason))"
    }

    # Above ten unknown policies the combinations are not tried, and the best case is the bound of each setting on its
    # own: here it takes u1's check before a scan and leaves its interval of 0 out, so it passes, and there is no answer.
    It 'falls back to bounds above ten unknown policies, which can only take an answer away' {
        $by = & $script:Case @(, @('signatureupdateinterval', '2')) @(@('checkforsignaturesbeforerunningscan', '_1'), @('signatureupdateinterval', '0')) 'signatureupdateinterval' '0' 11
        $by['EP-029'].status | Should -Be 'notEvaluated' -Because "eleven unknown policies are not combined ($($by['EP-029'].reason))"
        $by = & $script:Case @(, @('signatureupdateinterval', '2')) @(@('checkforsignaturesbeforerunningscan', '_1'), @('signatureupdateinterval', '0')) 'signatureupdateinterval' '0' 10
        $by['EP-029'].status | Should -Be 'fail' -Because "ten unknown policies are combined ($($by['EP-029'].reason))"
    }
}

# Each case is judged with three unknown policies (every combination tried) and with eleven (the bounds), and has no
# answer in both: some combination passes and another fails. A best case that leaves out the clause named, or picks the
# wrong number, fails where a combination passes.
Describe 'The best case of a number set by unknown policies (EP-028, EP-029, EP-031)' {
    It 'leaves the unknown timeouts out where a known policy sets one (EP-028)' {
        foreach ($count in 3, 11) {
            $by = & $script:Case @(, @('cloudextendedtimeout', '50')) @(, @('cloudblocklevel', '_2')) 'cloudextendedtimeout' '10' $count
            $by['EP-028'].status | Should -Be 'notEvaluated' -Because "with $count unknown policies, u1 alone gives High and 50 seconds ($($by['EP-028'].reason))"
        }
    }

    It 'takes the largest unknown timeout where no known policy sets one (EP-028)' {
        foreach ($count in 3, 11) {
            $by = & $script:Case @(, @('cloudblocklevel', '_2')) @(, @('cloudextendedtimeout', '50')) 'cloudextendedtimeout' '10' $count
            $by['EP-028'].status | Should -Be 'notEvaluated' -Because "with $count unknown policies, u1 alone gives 50 seconds ($($by['EP-028'].reason))"
        }
    }

    It 'leaves the unknown intervals out where a known policy sets one (EP-029)' {
        foreach ($count in 3, 11) {
            $by = & $script:Case @(, @('signatureupdateinterval', '2')) @(, @('checkforsignaturesbeforerunningscan', '_1')) 'signatureupdateinterval' '8' $count
            $by['EP-029'].status | Should -Be 'notEvaluated' -Because "with $count unknown policies, u1 alone gives the check and 2 hours ($($by['EP-029'].reason))"
        }
    }

    It 'takes the smallest unknown interval above zero where no known policy sets one (EP-029)' {
        foreach ($count in 3, 11) {
            foreach ($filler in '8', '0') {
                $by = & $script:Case @(, @('checkforsignaturesbeforerunningscan', '_1')) @(, @('signatureupdateinterval', '2')) 'signatureupdateinterval' $filler $count
                $by['EP-029'].status | Should -Be 'notEvaluated' -Because "with $count unknown policies and the others at $filler, u1 alone gives 2 hours ($($by['EP-029'].reason))"
            }
        }
    }

    It 'takes an unknown retention of 0 where no known policy sets one (EP-031)' {
        foreach ($count in 3, 11) {
            $by = & $script:Case @() @(, @('daystoretaincleanedmalware', '0')) 'daystoretaincleanedmalware' '10' $count
            $by['EP-031'].status | Should -Be 'notEvaluated' -Because "with $count unknown policies, u1 alone keeps them until removed ($($by['EP-031'].reason))"
        }
    }

    It 'takes the longest unknown retention where none is 0 and no known policy sets one (EP-031)' {
        foreach ($count in 3, 11) {
            $by = & $script:Case @() @(, @('daystoretaincleanedmalware', '40')) 'daystoretaincleanedmalware' '10' $count
            $by['EP-031'].status | Should -Be 'notEvaluated' -Because "with $count unknown policies, u1 alone keeps them 40 days ($($by['EP-031'].reason))"
        }
    }

    It 'fails where no combination passes, with a known number that falls short (EP-028, EP-029, EP-031)' {
        foreach ($count in 3, 11) {
            $by = & $script:Case @(@('cloudblocklevel', '_2'), @('cloudextendedtimeout', '10')) @(, @('cloudextendedtimeout', '50')) 'cloudextendedtimeout' '50' $count
            $by['EP-028'].status | Should -Be 'fail' -Because "with $count unknown policies, a sets 10 seconds ($($by['EP-028'].reason))"
            $by = & $script:Case @(@('checkforsignaturesbeforerunningscan', '_1'), @('signatureupdateinterval', '8')) @(, @('signatureupdateinterval', '2')) 'signatureupdateinterval' '2' $count
            $by['EP-029'].status | Should -Be 'fail' -Because "with $count unknown policies, a sets 8 hours ($($by['EP-029'].reason))"
            $by = & $script:Case @(, @('daystoretaincleanedmalware', '10')) @(, @('daystoretaincleanedmalware', '0')) 'daystoretaincleanedmalware' '40' $count
            $by['EP-031'].status | Should -Be 'fail' -Because "with $count unknown policies, a keeps them 10 days ($($by['EP-031'].reason))"
        }
    }
}

# EP-005, EP-026 and EP-027 each ask for several Defender choices at once. A policy that does not say whom it reaches
# brings all of its choices or none: one that turns one on and another off cannot give the first without the second.
Describe 'A policy that does not say whom it reaches counts whole on the checks of several choices (EP-005, EP-026, EP-027)' {
    # Policy a sets both directions. u1 turns behaviour monitoring on and scans incoming files only. With u1 the
    # direction is wrong; without it nothing turns behaviour monitoring on.
    It 'fails EP-027 when the unknown policy that turns one choice on turns the other off' {
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown)) @((& $script:Setting 'a' 'realtimescandirection' '_0'), (& $script:Setting 'u1' 'allowbehaviormonitoring' '_1'), (& $script:Setting 'u1' 'realtimescandirection' '_1'))
        $by['EP-027'].status | Should -Be 'fail' -Because "every combination fails ($($by['EP-027'].reason))"
        $by['EP-027'].reason | Should -Match 'Not judged'
    }

    # u1 is the only antivirus policy of the endpoint security kind, and it turns cloud-delivered protection off. Without
    # u1 there is no such policy; with it, cloud-delivered protection is off. Policy a sets all five choices on.
    It 'fails EP-005 when the only antivirus policy does not say whom it reaches and turns a choice off' {
        $five = @(@('allowrealtimemonitoring', '_1'), @('allowcloudprotection', '_1'), @('puaprotection', '_1'), @('submitsamplesconsent', '_1'), @('schedulescanday', '_0'))
        $settings = @(@($five | ForEach-Object { & $script:Setting 'a' $_[0] $_[1] }) + @((& $script:Setting 'u1' 'allowrealtimemonitoring' '_1'), (& $script:Setting 'u1' 'allowcloudprotection' '_0')))
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown -Antivirus)) $settings
        $by['EP-005'].status | Should -Be 'fail' -Because "u1 out leaves no antivirus policy, u1 in turns cloud protection off ($($by['EP-005'].reason))"
        # The same policies with u1 setting nothing it turns off: u1 in passes, so there is no answer.
        $settings = @(@($five | ForEach-Object { & $script:Setting 'a' $_[0] $_[1] }) + @(, (& $script:Setting 'u1' 'allowrealtimemonitoring' '_1')))
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown -Antivirus)) $settings
        $by['EP-005'].status | Should -Be 'notEvaluated' -Because "u1 in passes, u1 out fails ($($by['EP-005'].reason))"
    }

    It 'has no answer on EP-026 when one combination of unknown policies passes' {
        $four = @('allowarchivescanning', 'allowscriptscanning', 'allowfullscanremovabledrivescanning', 'allowscanningnetworkfiles')
        $settings = @(@($four | ForEach-Object { & $script:Setting 'a' $_ '_1' }) + @((& $script:Setting 'u1' 'allowemailscanning' '_1'), (& $script:Setting 'u2' 'allowemailscanning' '_0')))
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown), (& $script:Policy 'u2' -Unknown)) $settings
        $by['EP-026'].status | Should -Be 'notEvaluated' -Because "u1 in and u2 out passes, u2 in fails ($($by['EP-026'].reason))"
    }

    It 'fails EP-026 when every combination leaves one scan off' {
        # u1 turns email scanning on and archive scanning off; a sets the other four, archives among them.
        $four = @('allowarchivescanning', 'allowscriptscanning', 'allowfullscanremovabledrivescanning', 'allowscanningnetworkfiles')
        $settings = @(@($four | ForEach-Object { & $script:Setting 'a' $_ '_1' }) + @((& $script:Setting 'u1' 'allowemailscanning' '_1'), (& $script:Setting 'u1' 'allowarchivescanning' '_0')))
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown)) $settings
        $by['EP-026'].status | Should -Be 'fail' -Because "u1 in turns archives off, u1 out leaves email off ($($by['EP-026'].reason))"
    }

    It 'passes EP-027 only when every combination passes' {
        $by = & $script:Judge @((& $script:Policy 'a'), (& $script:Policy 'u1' -Unknown)) @((& $script:Setting 'a' 'allowbehaviormonitoring' '_1'), (& $script:Setting 'a' 'realtimescandirection' '_0'), (& $script:Setting 'u1' 'allowbehaviormonitoring' '_1'))
        $by['EP-027'].status | Should -Be 'pass' -Because "a passes alone and with u1 ($($by['EP-027'].reason))"
    }

    # Above ten the choices are bounded one by one, as before: u1's behaviour monitoring counts and its direction does
    # not, so the best case passes and there is no answer.
    It 'falls back to bounds above ten unknown policies on EP-027' {
        $by = & $script:Case @(, @('realtimescandirection', '_0')) @(@('allowbehaviormonitoring', '_1'), @('realtimescandirection', '_1')) 'realtimescandirection' '_1' 11
        $by['EP-027'].status | Should -Be 'notEvaluated' -Because "eleven unknown policies are not combined ($($by['EP-027'].reason))"
        $by = & $script:Case @(, @('realtimescandirection', '_0')) @(@('allowbehaviormonitoring', '_1'), @('realtimescandirection', '_1')) 'realtimescandirection' '_1' 10
        $by['EP-027'].status | Should -Be 'fail' -Because "ten unknown policies are combined ($($by['EP-027'].reason))"
    }
}
