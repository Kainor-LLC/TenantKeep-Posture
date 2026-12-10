# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A time in an affected object's detail is written as the evidence carries it, ISO 8601 in UTC. Before 2026-12-09 a
# provider wrote the DateTime ConvertFrom-Json had made of it straight into the string, which comes out in the
# invariant culture's US order with no zone ("10/01/2026 00:00:00"). Every value below is made up.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-times-$([guid]::NewGuid().ToString('n'))"
    # A folder with only the files given.
    $script:Folder = {
        param([string] $Name, [hashtable] $Files)
        $folder = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        foreach ($k in $Files.get_Keys()) { ConvertTo-Json -Depth 5 -InputObject $Files[$k] | Set-Content -LiteralPath (Join-Path $folder "$k.json") }
        $folder
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Format-PostureUtcTime' {
    It 'writes a time in UTC as the evidence has it, text that is not a time as it came, and nothing for no value' {
        InModuleScope TenantKeep.Posture {
            Format-PostureUtcTime ([datetime]::new(2026, 10, 1, 8, 30, 0, [System.DateTimeKind]::Utc)) | Should -Be '2026-10-01T08:30:00Z'
            Format-PostureUtcTime ([System.DateTimeOffset]::new(2026, 10, 1, 10, 30, 0, [timespan]::FromHours(2))) | Should -Be '2026-10-01T08:30:00Z'
            Format-PostureUtcTime '2026-10-01T08:30:00.5Z' | Should -Be '2026-10-01T08:30:00.5Z'
            Format-PostureUtcTime 'not a time' | Should -Be 'not a time' -Because 'a garbled cell is shown, not a reason to stop'
            Format-PostureUtcTime $null | Should -BeNullOrEmpty
            Format-PostureUtcTime '' | Should -BeNullOrEmpty
        }
    }
}

Describe 'Times in the details a customer reads' {
    It 'HY-024 and HY-026 write the last logon and the password date in UTC' {
        $f = & $script:Folder 'hybrid' @{
            'ad-01-forest-domain'          = @{ ForestFunctionalLevel = 'Windows2016Forest'; DomainFunctionalLevel = 'Windows2016Domain' }
            'ad-07-users-summary'          = @{ Users = 3; Enabled = 3; StaleEnabled = 2; PasswordNeverExpiresEnabledHumans = 2 }
            'ad-07-stale-users'            = @(@{ SamAccountName = 'old'; LastLogon = '2025-03-04T05:06:07Z' }, @{ SamAccountName = 'never' })
            'ad-07-password-never-expires' = @(@{ SamAccountName = 'set'; PasswordLastSet = '2024-01-02T03:04:05Z' }, @{ SamAccountName = 'unsaid' })
        }
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ E = $f } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureHybridFact -Evidence $E }
        @($facts.affected.staleEnabledUsers | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('old: last logon 2025-03-04T05:06:07Z', 'never: never signed in')
        @($facts.affected.passwordNeverExpiresHumans | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('set: password set 2024-01-02T03:04:05Z', 'unsaid: the evidence does not say when the password was set')
    }

    It 'CL-007 writes when an ownerless group was created in UTC, and leaves it out when the row does not say' {
        $f = & $script:Folder 'collaboration' @{
            'teams-federation'            = @{ AllowFederatedUsers = $false }
            'spo-sites-summary'           = @{ Sites = 0; Ownerless = 0 }
            'spo-sites'                   = @()
            '07-groups-ownerless'         = @(@{ DisplayName = 'Dated'; CreatedDateTime = '2025-06-07T08:09:10Z' }, @{ DisplayName = 'Undated' })
            '07-groups-ownerless-summary' = @{ UnifiedGroups = 2 }
        }
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ E = $f } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureCollaborationFact -Evidence $E }
        @($facts.affected.ownerless | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Dated: Microsoft 365 group with no owner, created 2025-06-07T08:09:10Z', 'Undated: Microsoft 365 group with no owner')
    }

    It 'EP-020 writes when an unhealthy sensor was last seen in UTC, and leaves it out when the row does not say' {
        $device = { param([string] $Name, $Seen) $d = [ordered]@{ DeviceName = $Name; OSPlatform = 'Windows11'; OnboardingStatus = 'Onboarded'; AadDeviceId = "aad-$Name"; SensorHealthState = 'Inactive' }; if ($Seen) { $d.LastSeen = $Seen }; $d }
        $f = & $script:Folder 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @(); 'def-01-devices' = @((& $device 'pc1' '2026-09-30T23:00:00Z'), (& $device 'pc2' $null)) }
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ E = $f } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureEndpointFact -Evidence $E }
        @($facts.affected.mdeSensorUnhealthy | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('pc1: Windows11, sensor Inactive, last seen 2026-09-30T23:00:00Z', 'pc2: Windows11, sensor Inactive')
    }
}

Describe 'Dates in what a customer reads, under a culture with another calendar' {
    It 'writes a guest''s last sign-in in the Gregorian year under th-TH, whose calendar is the Thai Buddhist one' {
        # Before 2026-12-09 the date was written with the machine's culture: under th-TH, 2025 came out as 2568.
        $was = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [cultureinfo]::new('th-TH')
            $why = InModuleScope TenantKeep.Posture {
                (Get-PostureGuestActivity -Row @{ LastInteractiveSignIn = '2025-03-04T05:06:07Z'; LastSuccessfulSignIn = '2025-03-04T05:06:07Z'; CreatedDateTime = '2024-01-01T00:00:00Z' } -Cutoff ([datetime]::new(2026, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc))).why
            }
        }
        finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $was }
        $why | Should -Be 'last sign-in 2025-03-04'
    }
}
