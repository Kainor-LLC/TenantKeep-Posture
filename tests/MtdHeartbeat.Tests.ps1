# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# When Intune last heard from a mobile threat defense connector (09-intune-mde-connector.json), as DEV-012 (Defender's
# connector) and EP-061 and EP-065 (any connector whose data app protection uses) read it. Decided 2026-12-08: a
# connector whose lastHeartbeatDateTime is there and empty, or the year-1 placeholder, has never reported and fails;
# a row without the property has no answer, and so has an empty date from a run before 0.4.1, which wrote it empty
# whether or not Graph sent one; the limit is the smaller of the check's threshold and the
# tenant's own partnerUnresponsivenessThresholdInDays; and the three checks read the heartbeat one way
# (Get-PostureMtdHeartbeat), so they cannot disagree on the same row.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mtd-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # Defender's connector, in use for compliance on Windows and for app protection on both phone platforms, heard from
    # on the day of the read. 'gone' takes a property out, as the collector leaves out what Graph did not send.
    $script:Connector = {
        param([hashtable] $Set = @{})
        $r = [ordered]@{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled'; LastHeartbeatDateTime = '2026-12-08T02:00:00Z'; DaysSinceLastHeartbeat = 0; WindowsEnabled = $true; MacEnabled = $false; MicrosoftDefenderForEndpointAttachEnabled = $false; IosEnabled = $false; AndroidEnabled = $false; IosMobileApplicationManagementEnabled = $true; AndroidMobileApplicationManagementEnabled = $true }
        foreach ($k in @($Set.get_Keys())) { if ("$($Set[$k])" -eq 'gone') { $r.Remove($k) } else { $r[$k] = $Set[$k] } }
        $r
    }
    # The three checks on one connector row, judged through the engine, with app protection policies that hold the bar
    # on both platforms so the connector alone decides EP-061 and EP-065.
    $script:Judge = {
        param([System.Collections.IDictionary] $Row)
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $dir | Out-Null
        ConvertTo-Json -InputObject @() | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
        $threat = @(foreach ($p in 'ios', 'android') { [ordered]@{ Id = "$p-1"; DisplayName = "$p apps"; Platform = $p; IsAssigned = $true; MaximumAllowedDeviceThreatLevel = 'low'; MobileThreatDefenseRemediationAction = 'block' } })
        ConvertTo-Json -InputObject $threat -Depth 5 | Set-Content (Join-Path $dir '09-intune-app-protection-threat.json')
        ConvertTo-Json -InputObject @(, $Row) -Depth 5 | Set-Content (Join-Path $dir '09-intune-mde-connector.json')
        $profilePath = Join-Path $dir 'profile.json'
        @{ version = 1; licenses = @('E5', 'MDE2', 'MDO2', 'Intune'); platforms = @('windows', 'iOS', 'android') } | ConvertTo-Json | Set-Content $profilePath
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $by = @{}
        foreach ($r in (Invoke-PostureChecks -Evidence $dir -Domain endpoint, devices -ProfilePath $profilePath -PassThru).results) { if ($r.id -in 'DEV-012', 'EP-061', 'EP-065') { $by[[string]$r.id] = $r } }
        $by
    }
    $script:Detail = { param($Result) @($Result.affected | ForEach-Object { "$($_.name): $($_.detail)" }) }
}

AfterAll { if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'A connector that has never reported a heartbeat' {
    It 'fails DEV-012, EP-061 and EP-065 where the heartbeat is <What>' -ForEach @(
        @{ What = 'null, with no count of days'; Set = @{ LastHeartbeatDateTime = $null; DaysSinceLastHeartbeat = $null } }
        @{ What = 'empty text, with no count of days'; Set = @{ LastHeartbeatDateTime = ''; DaysSinceLastHeartbeat = $null } }
        @{ What = 'the year-1 placeholder, with no count of days'; Set = @{ LastHeartbeatDateTime = '0001-01-01T00:00:00Z'; DaysSinceLastHeartbeat = $null } }
        @{ What = 'the year-1 placeholder, with the count an earlier collector worked out from it'; Set = @{ LastHeartbeatDateTime = '0001-01-01T00:00:00Z'; DaysSinceLastHeartbeat = 739958 } }
    ) {
        $by = & $script:Judge (& $script:Connector $Set)
        foreach ($id in 'DEV-012', 'EP-061', 'EP-065') { $by[$id].status | Should -Be 'fail' -Because "$id ($($by[$id].reason))" }
        foreach ($id in 'EP-061', 'EP-065') { & $script:Detail $by[$id] | Should -Be @('Microsoft Defender for Endpoint connector: enabled, but has never reported a heartbeat') -Because $id }
    }

    It 'does not fail a connector that is not in use' {
        $by = & $script:Judge (& $script:Connector @{ PartnerState = 'available'; LastHeartbeatDateTime = $null; DaysSinceLastHeartbeat = $null })
        # Not in use is a fail of its own, and no heartbeat is named for it.
        foreach ($id in 'EP-061', 'EP-065') { & $script:Detail $by[$id] | Should -Not -Match 'heartbeat' -Because $id }
    }
}

Describe 'A connector row that does not say when it was heard from' {
    It 'has no answer where Graph sent no heartbeat, and does not ask for another collection' {
        $by = & $script:Judge (& $script:Connector @{ LastHeartbeatDateTime = 'gone'; DaysSinceLastHeartbeat = $null })
        foreach ($id in 'DEV-012', 'EP-061', 'EP-065') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))"
            $by[$id].reason | Should -Match '09-intune-mde-connector' -Because $id
            $by[$id].reason | Should -Match 'lastHeartbeatDateTime' -Because "$id names what is missing ($($by[$id].reason))"
            $by[$id].reason | Should -Not -Match 'Collect Intune again' -Because "collecting again reads the same connector ($($by[$id].reason))"
            # The cause the AI brief asks the person about, as a field of its own.
            $by[$id].cause | Should -Be 'mtdConnector' -Because $id
        }
    }

    It 'has no answer on a heartbeat date with no count of days, and asks for a collection by this version' {
        $by = & $script:Judge (& $script:Connector @{ DaysSinceLastHeartbeat = 'gone' })
        foreach ($id in 'DEV-012', 'EP-061', 'EP-065') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))"
            $by[$id].reason | Should -Match '0\.4\.1' -Because $id
            $by[$id].reason | Should -Match 'Collect Intune again' -Because $id
        }
    }

    It 'has no answer on an empty heartbeat from a run before 0.4.1, which wrote the date empty whether or not Graph sent one' {
        # Those runs wrote LastHeartbeatDateTime on every row, null where Graph sent nothing, and no count of days. From
        # 0.4.1 the collector leaves out a date Graph did not send and writes the count on every row, null or not.
        $by = & $script:Judge (& $script:Connector @{ LastHeartbeatDateTime = $null; DaysSinceLastHeartbeat = 'gone' })
        foreach ($id in 'DEV-012', 'EP-061', 'EP-065') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))"
            $by[$id].reason | Should -Match '0\.4\.1' -Because $id
            $by[$id].reason | Should -Match 'Collect Intune again' -Because $id
        }
    }

    It 'has no answer on a heartbeat that is not a date' {
        $by = & $script:Judge (& $script:Connector @{ LastHeartbeatDateTime = 'soon'; DaysSinceLastHeartbeat = $null })
        foreach ($id in 'DEV-012', 'EP-061', 'EP-065') { $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))" }
    }
}

Describe 'The limit: the smaller of the check''s threshold and the tenant''s own' {
    It 'is <Want> on a heartbeat <Days> days old with the tenant''s threshold <Tenant>' -ForEach @(
        @{ Days = 5; Tenant = 3; Want = 'fail'; Limit = '3 days the tenant set before Intune marks a partner unresponsive' }
        @{ Days = 3; Tenant = 3; Want = 'pass' }
        @{ Days = 2; Tenant = 3; Want = 'pass' }
        @{ Days = 8; Tenant = 30; Want = 'fail'; Limit = '7 days this check allows' }
        @{ Days = 7; Tenant = 30; Want = 'pass' }
        @{ Days = 7; Tenant = 'gone'; Want = 'pass' }
        @{ Days = 8; Tenant = 'gone'; Want = 'fail'; Limit = '7 days this check allows' }
        @{ Days = 6; Tenant = $null; Want = 'pass' }
        # Not a whole number of days, or none: the check's 7 stands. Microsoft documents no default and no meaning
        # for 0 (verify), so 0 is not taken as a limit of its own.
        @{ Days = 6; Tenant = 'three'; Want = 'pass' }
        @{ Days = 6; Tenant = 2.5; Want = 'pass' }
        @{ Days = 6; Tenant = 0; Want = 'pass' }
        @{ Days = 6; Tenant = -1; Want = 'pass' }
    ) {
        $by = & $script:Judge (& $script:Connector @{ DaysSinceLastHeartbeat = $Days; PartnerUnresponsivenessThresholdInDays = $Tenant })
        foreach ($id in 'DEV-012', 'EP-061', 'EP-065') { $by[$id].status | Should -Be $Want -Because "$id ($($by[$id].reason))" }
        if ($Want -eq 'fail') {
            foreach ($id in 'EP-061', 'EP-065') { & $script:Detail $by[$id] | Should -Be @("Microsoft Defender for Endpoint connector: enabled, last heard from $Days days before the read, more than the $Limit") -Because $id }
        }
    }
}

Describe 'DEV-012 and EP-061 read the heartbeat the same way' {
    It 'agree on a connector <What>' -ForEach @(
        @{ What = 'heard from today'; Set = @{} }
        @{ What = 'heard from 8 days before the read'; Set = @{ DaysSinceLastHeartbeat = 8 } }
        @{ What = 'never heard from (null)'; Set = @{ LastHeartbeatDateTime = $null; DaysSinceLastHeartbeat = $null } }
        @{ What = 'never heard from (year 1, counted)'; Set = @{ LastHeartbeatDateTime = '0001-01-01T00:00:00Z'; DaysSinceLastHeartbeat = 739958 } }
        @{ What = 'with a date and no count'; Set = @{ DaysSinceLastHeartbeat = 'gone' } }
        @{ What = 'with a date and an empty count'; Set = @{ DaysSinceLastHeartbeat = $null } }
        @{ What = 'with no date at all'; Set = @{ LastHeartbeatDateTime = 'gone'; DaysSinceLastHeartbeat = $null } }
        @{ What = 'with an empty date and no count (a run before 0.4.1)'; Set = @{ LastHeartbeatDateTime = $null; DaysSinceLastHeartbeat = 'gone' } }
        @{ What = 'heard from 5 days before the read, the tenant allowing 3'; Set = @{ DaysSinceLastHeartbeat = 5; PartnerUnresponsivenessThresholdInDays = 3 } }
    ) {
        $by = & $script:Judge (& $script:Connector $Set)
        $by['DEV-012'].status | Should -Be $by['EP-061'].status -Because "DEV-012: $($by['DEV-012'].reason); EP-061: $($by['EP-061'].reason)"
        $by['EP-065'].status | Should -Be $by['EP-061'].status
    }
}

Describe 'The tenant''s threshold, as the Intune collector reads it' {
    BeforeAll {
        Mock -ModuleName TenantKeep.Posture Get-MgContext {
            [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementRBAC.Read.All') }
        }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }
        . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
        # Two connectors: Defender's, whose threshold Graph sends, and another partner's, where Graph sends none.
        $script:SharedRoute = $script:GraphRoute
        $script:GraphRoute = {
            param([string] $Uri, $Body)
            $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery) -replace '^/(v1\.0|beta)/', ''
            if ($path -match '^deviceManagement/mobileThreatDefenseConnectors') {
                return @{ value = @(
                        @{ id = 'fc780465-2017-40d4-a0c5-307022471b92'; partnerState = 'enabled'; lastHeartbeatDateTime = [datetime]::UtcNow.ToString('yyyy-MM-ddT00:00:00Z'); partnerUnresponsivenessThresholdInDays = 3; windowsEnabled = $true }
                        @{ id = 'partner-2'; partnerState = 'enabled'; lastHeartbeatDateTime = [datetime]::UtcNow.ToString('yyyy-MM-ddT00:00:00Z') }
                    )
                }
            }
            & $script:SharedRoute $Uri $Body
        }
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
        $f = Join-Path $script:Root 'collected'; New-Item -ItemType Directory -Path $f | Out-Null
        $script:Run = Invoke-PostureCollection -OutputFolder $f -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
    }

    It 'writes the threshold Graph sent, and leaves it out where Graph sent none' {
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Run.Folder '09-intune-mde-connector.json') | ConvertFrom-Json -AsHashtable | ForEach-Object { $_ })
        $rows.Count | Should -Be 2
        $rows[0]['PartnerUnresponsivenessThresholdInDays'] | Should -Be 3
        $rows[1].Contains('PartnerUnresponsivenessThresholdInDays') | Should -BeFalse -Because 'a property Graph did not send is left out'
    }
}
