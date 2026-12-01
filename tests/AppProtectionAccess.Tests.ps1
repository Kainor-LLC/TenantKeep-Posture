# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# EP-039 (Zero Trust 51013) and EP-040 (51019): what an app protection policy does when a person can no longer sign in,
# and how soon it checks access again.
Describe 'App protection access checks (EP-039, EP-040)' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'pester' } }
        $script:Policy = { param([hashtable] $Set = @{}) $row = [ordered]@{ Id = 'a'; DisplayName = 'iOS apps'; Platform = 'ios'; IsAssigned = $true; PinRequired = $true; OrganizationalCredentialsRequired = $false; PeriodOnlineBeforeAccessCheck = 'PT30M'; AppActionIfUnableToAuthenticateUser = 'block' }; foreach ($k in @($Set.get_Keys())) { if ("$($Set[$k])" -eq 'gone') { $row.Remove($k) } else { $row[$k] = $Set[$k] } }; $row }
        $script:Judge = {
            param($Policies, [string[]] $Platforms = @('iOS'))
            $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $dir | Out-Null
            ConvertTo-Json -InputObject @() | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
            if ($null -ne $Policies) { ConvertTo-Json -InputObject @($Policies) -Depth 5 | Set-Content (Join-Path $dir '09-intune-app-protection-access.json') }
            @{ version = 1; licenses = @('Intune'); platforms = $Platforms } | ConvertTo-Json | Set-Content (Join-Path $dir 'profile.json')
            $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru).results) { $by[$r.id] = $r }
            $by
        }
    }
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null; Clear-PostureEvidenceCache } }

    It '<Id> is <Want> with <What>' -ForEach @(
        @{ Id = 'EP-039'; Want = 'pass'; What = 'an assigned policy that blocks'; Set = @{} }
        @{ Id = 'EP-039'; Want = 'pass'; What = 'an assigned policy that wipes'; Set = @{ AppActionIfUnableToAuthenticateUser = 'wipe' } }
        @{ Id = 'EP-039'; Want = 'fail'; What = 'a policy that only warns'; Set = @{ AppActionIfUnableToAuthenticateUser = 'warn' } }
        @{ Id = 'EP-039'; Want = 'fail'; What = 'a policy that blocks only where the setting is supported'; Set = @{ AppActionIfUnableToAuthenticateUser = 'blockWhenSettingIsSupported' } }
        @{ Id = 'EP-039'; Want = 'fail'; What = 'a policy without the setting (null)'; Set = @{ AppActionIfUnableToAuthenticateUser = $null } }
        @{ Id = 'EP-039'; Want = 'fail'; What = 'a policy assigned to nobody'; Set = @{ IsAssigned = $false } }
        @{ Id = 'EP-039'; Want = 'notEvaluated'; What = 'a policy that does not say what it does'; Set = @{ AppActionIfUnableToAuthenticateUser = 'gone' } }
        @{ Id = 'EP-039'; Want = 'notEvaluated'; What = 'a policy that does not say whether it is assigned'; Set = @{ IsAssigned = 'gone' } }
        @{ Id = 'EP-039'; Want = 'notEvaluated'; What = 'a policy that does not say its platform'; Set = @{ Platform = 'gone' } }
        @{ Id = 'EP-040'; Want = 'pass'; What = 'a PIN and a check every 30 minutes'; Set = @{} }
        @{ Id = 'EP-040'; Want = 'pass'; What = 'a check every time (PT0S)'; Set = @{ PeriodOnlineBeforeAccessCheck = 'PT0S' } }
        @{ Id = 'EP-040'; Want = 'pass'; What = 'work credentials in place of a PIN'; Set = @{ PinRequired = $false; OrganizationalCredentialsRequired = $true } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'a check every 31 minutes'; Set = @{ PeriodOnlineBeforeAccessCheck = 'PT31M' } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'a check every day'; Set = @{ PeriodOnlineBeforeAccessCheck = 'P1D' } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'no period (null)'; Set = @{ PeriodOnlineBeforeAccessCheck = $null } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'a period that is not a duration'; Set = @{ PeriodOnlineBeforeAccessCheck = 'soon' } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'neither a PIN nor work credentials'; Set = @{ PinRequired = $false } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'a policy assigned to nobody'; Set = @{ IsAssigned = $false } }
        @{ Id = 'EP-040'; Want = 'fail'; What = 'a long period and a PIN that is not said'; Set = @{ PeriodOnlineBeforeAccessCheck = 'PT12H'; PinRequired = 'gone' } }
        @{ Id = 'EP-040'; Want = 'notEvaluated'; What = 'a policy that does not say its period'; Set = @{ PeriodOnlineBeforeAccessCheck = 'gone' } }
        @{ Id = 'EP-040'; Want = 'notEvaluated'; What = 'a policy that does not say its PIN, with no credentials asked for'; Set = @{ PinRequired = 'gone' } }
        @{ Id = 'EP-040'; Want = 'notEvaluated'; What = 'a policy that does not say its credentials, with no PIN'; Set = @{ PinRequired = $false; OrganizationalCredentialsRequired = 'gone' } }
        @{ Id = 'EP-040'; Want = 'notEvaluated'; What = 'a policy that does not say whether it is assigned'; Set = @{ IsAssigned = 'gone' } }
    ) {
        $r = (& $script:Judge @(& $script:Policy $Set))[$Id]
        $r.status | Should -Be $Want -Because $r.reason
    }

    It 'asks every platform in the profile, and names the one with no such policy' {
        $android = & $script:Policy @{ DisplayName = 'Android apps'; Platform = 'android' }
        $one = & $script:Judge @(& $script:Policy) @('iOS', 'android')
        foreach ($id in 'EP-039', 'EP-040') { $one[$id].status | Should -Be 'fail'; @($one[$id].affected.name) | Should -Be @('Android') }
        $both = & $script:Judge @((& $script:Policy), $android) @('iOS', 'android')
        foreach ($id in 'EP-039', 'EP-040') { $both[$id].status | Should -Be 'pass' -Because $both[$id].reason }
    }

    It 'fails a platform known to lack one even where another policy does not say something about its own' {
        $vague = & $script:Policy @{ DisplayName = 'Android apps'; Platform = 'android'; AppActionIfUnableToAuthenticateUser = 'gone'; PeriodOnlineBeforeAccessCheck = 'gone' }
        $r = & $script:Judge @($vague) @('iOS', 'android')
        foreach ($id in 'EP-039', 'EP-040') { $r[$id].status | Should -Be 'fail' -Because $r[$id].reason; @($r[$id].affected.name) | Should -Be @('iOS') }
    }

    It 'is not applicable without phones in the profile, and has no answer when the read was not made' {
        $none = & $script:Judge @() @('windows')
        foreach ($id in 'EP-039', 'EP-040') { $none[$id].status | Should -Be 'notApplicable' }
        $old = & $script:Judge $null
        foreach ($id in 'EP-039', 'EP-040') { $old[$id].status | Should -Be 'notEvaluated'; $old[$id].reason | Should -Match '09-intune-app-protection-access' }
    }
}
