# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The settings of the iOS and Android app protection policies that Maester 3.0.0 judges in MT.1238 to MT.1250, one
# check for each section of the policy on each platform:
#   EP-058 and EP-062: the app PIN (MT.1238, MT.1244)
#   EP-059 and EP-063: data protection, where organization data may go and how it is encrypted, and on Android screen
#                      capture (MT.1239, MT.1240; MT.1245, MT.1246, MT.1250)
#   EP-060 and EP-064: conditional launch, the minimum versions and the offline periods (MT.1241, MT.1242; MT.1247, MT.1248)
#   EP-061 and EP-065: the device threat level (MT.1243, MT.1249)
# Each passes when one assigned policy of its platform holds every setting of its section. Maester passes a test when
# one assigned policy holds that test's settings, so a check that names several tests asks at least as much as each.
# Two bars are higher than Maester's: an iOS policy that encrypts only after a restart (afterDeviceRestart) fails EP-059,
# and a threat level of Medium fails EP-061 and EP-065. Each check is judged on made-up evidence one change at a time,
# and the two reads they rest on are collected from the made-up tenant of tests/Fixtures/GraphFixture.ps1, which this
# file extends with the settings of its two policies.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mam-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # A row with some properties changed; 'gone' takes one out, as the collector leaves out what Graph did not send.
    $script:With = { param([System.Collections.IDictionary] $Row, [hashtable] $Set = @{}) $r = [ordered]@{}; foreach ($k in @($Row.get_Keys())) { $r[$k] = $Row[$k] }; foreach ($k in @($Set.get_Keys())) { if ("$($Set[$k])" -eq 'gone') { $r.Remove($k) } else { $r[$k] = $Set[$k] } }; $r }
    # A policy of each platform that holds every setting, as 09-intune-app-protection-settings.json has it.
    $script:Settings = {
        param([string] $Platform, [hashtable] $Set = @{}, [string] $Id = '')
        $row = [ordered]@{ Id = $(if ($Id) { $Id } else { "$Platform-1" }); DisplayName = "$Platform apps"; Platform = $Platform; IsAssigned = $true; PinRequired = $true; SimplePinBlocked = $true; MinimumPinLength = 6; MaximumPinRetries = 5
            AllowedOutboundDataTransferDestinations = 'managedApps'; AllowedOutboundClipboardSharingLevel = 'managedAppsWithPasteIn'; SaveAsBlocked = $true; DataBackupBlocked = $true
            MinimumRequiredOsVersion = $(if ($Platform -eq 'ios') { '17.0' } else { '13.0' }); MinimumRequiredAppVersion = '1.0'; PeriodOfflineBeforeAccessCheck = 'PT12H'; PeriodOfflineBeforeWipeIsEnforced = 'P90D'
        }
        if ($Platform -eq 'ios') { $row.AppDataEncryptionType = 'whenDeviceLocked' }
        else { $row.EncryptAppData = $true; $row.DisableAppEncryptionIfDeviceEncryptionIsEnabled = $false; $row.ScreenCaptureBlocked = $true }
        & $script:With $row $Set
    }
    # The same policy as 09-intune-app-protection-threat.json has it.
    $script:Threat = { param([string] $Platform, [hashtable] $Set = @{}) & $script:With ([ordered]@{ Id = "$Platform-1"; DisplayName = "$Platform apps"; Platform = $Platform; IsAssigned = $true; MaximumAllowedDeviceThreatLevel = 'low'; MobileThreatDefenseRemediationAction = 'block' }) $Set }
    # A mobile threat defense connector as 09-intune-mde-connector.json has it: Defender's, in use, heard from on the day
    # of the read, its data used by app protection on both platforms.
    $script:Connector = { param([hashtable] $Set = @{}) & $script:With ([ordered]@{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled'; LastHeartbeatDateTime = '2026-12-08T02:00:00Z'; DaysSinceLastHeartbeat = 0; IosEnabled = $false; AndroidEnabled = $false; IosMobileApplicationManagementEnabled = $true; AndroidMobileApplicationManagementEnabled = $true }) $Set }
    # The device conditions as 09-intune-app-protection-device-conditions.json has them: an Android policy that asks
    # Google's Play Integrity check for certified devices and blocks on a failure, and blocks rooted devices.
    $script:Conditions = { param([hashtable] $Set = @{}, [string] $Platform = 'android') & $script:With ([ordered]@{ Id = "$Platform-1"; DisplayName = "$Platform apps"; Platform = $Platform; IsAssigned = $true; DeviceComplianceRequired = $true; AppActionIfDeviceComplianceRequired = 'block'; RequiredAndroidSafetyNetDeviceAttestationType = 'basicIntegrityAndDeviceCertification'; AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'block' }) $Set }
    # The three files (null leaves one out; the connector file holds one connector in use unless given), and the device
    # conditions when given, judged in the endpoint domain with the platforms given.
    $script:Judge = {
        param($Settings, $Threat, [string[]] $Platforms = @('iOS', 'android'), $Connectors = 'one', $Conditions = $null)
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $dir | Out-Null
        ConvertTo-Json -InputObject @() | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
        if ($null -ne $Settings) { ConvertTo-Json -InputObject @($Settings) -Depth 5 | Set-Content (Join-Path $dir '09-intune-app-protection-settings.json') }
        if ($null -ne $Threat) { ConvertTo-Json -InputObject @($Threat) -Depth 5 | Set-Content (Join-Path $dir '09-intune-app-protection-threat.json') }
        if ($null -ne $Conditions) { ConvertTo-Json -InputObject @($Conditions) -Depth 5 | Set-Content (Join-Path $dir '09-intune-app-protection-device-conditions.json') }
        if ("$Connectors" -eq 'one') { $Connectors = @(, (& $script:Connector)) }
        if ($null -ne $Connectors) { ConvertTo-Json -InputObject @($Connectors) -Depth 5 | Set-Content (Join-Path $dir '09-intune-mde-connector.json') }
        @{ version = 1; licenses = @('Intune'); platforms = $Platforms } | ConvertTo-Json | Set-Content (Join-Path $dir 'profile.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru).results) { $by[[string]$r.id] = $r }
        $by
    }
    # The check of each section on each platform.
    $script:Ids = @{ ios = @{ pin = 'EP-058'; data = 'EP-059'; launch = 'EP-060'; threat = 'EP-061' }; android = @{ pin = 'EP-062'; data = 'EP-063'; launch = 'EP-064'; threat = 'EP-065' } }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null; Clear-PostureEvidenceCache }
}

Describe 'The settings of the app protection policies (EP-058 to EP-065, Maester MT.1238 to MT.1250)' {
    It 'passes every check where each platform has an assigned policy that holds every setting' {
        $by = & $script:Judge @((& $script:Settings 'ios'), (& $script:Settings 'android')) @((& $script:Threat 'ios'), (& $script:Threat 'android'))
        foreach ($id in 'EP-058', 'EP-059', 'EP-060', 'EP-061', 'EP-062', 'EP-063', 'EP-064', 'EP-065') { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
    }

    It '<Section> on <Platform> is <Want> with <What>' -ForEach @(
        foreach ($platform in 'ios', 'android') {
            # The app PIN (MT.1238, MT.1244).
            @{ Platform = $platform; Section = 'pin'; Want = 'pass'; What = 'one try before the wipe'; Set = @{ MaximumPinRetries = 1 } }
            @{ Platform = $platform; Section = 'pin'; Want = 'pass'; What = 'a PIN of 8'; Set = @{ MinimumPinLength = 8 } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'no PIN required, the length and tries still set'; Set = @{ PinRequired = $false } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'simple PINs allowed'; Set = @{ SimplePinBlocked = $false } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'a PIN of 4'; Set = @{ MinimumPinLength = 4 } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'a PIN of 5'; Set = @{ MinimumPinLength = 5 } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'no minimum length (null is Not configured)'; Set = @{ MinimumPinLength = $null } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = '6 tries'; Set = @{ MaximumPinRetries = 6 } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'tries set to 0'; Set = @{ MaximumPinRetries = 0 } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'no limit on tries (null)'; Set = @{ MaximumPinRetries = $null } }
            @{ Platform = $platform; Section = 'pin'; Want = 'fail'; What = 'the policy assigned to nobody'; Set = @{ IsAssigned = $false } }
            @{ Platform = $platform; Section = 'pin'; Want = 'notEvaluated'; What = 'a policy that does not say whether simple PINs are blocked'; Set = @{ SimplePinBlocked = 'gone' } }
            @{ Platform = $platform; Section = 'pin'; Want = 'notEvaluated'; What = 'a policy that does not say its minimum length'; Set = @{ MinimumPinLength = 'gone' } }
            @{ Platform = $platform; Section = 'pin'; Want = 'notEvaluated'; What = 'a policy that does not say whether it is assigned'; Set = @{ IsAssigned = 'gone' } }
            @{ Platform = $platform; Section = 'pin'; Want = 'notEvaluated'; What = 'a policy that does not say its platform'; Set = @{ Platform = 'gone' } }
            # Where organization data may go (MT.1239, MT.1245).
            @{ Platform = $platform; Section = 'data'; Want = 'pass'; What = 'data sent to no app'; Set = @{ AllowedOutboundDataTransferDestinations = 'none' } }
            @{ Platform = $platform; Section = 'data'; Want = 'pass'; What = 'the clipboard blocked'; Set = @{ AllowedOutboundClipboardSharingLevel = 'blocked' } }
            @{ Platform = $platform; Section = 'data'; Want = 'pass'; What = 'the clipboard limited to managed apps'; Set = @{ AllowedOutboundClipboardSharingLevel = 'managedApps' } }
            @{ Platform = $platform; Section = 'data'; Want = 'fail'; What = 'data sent to any app'; Set = @{ AllowedOutboundDataTransferDestinations = 'allApps' } }
            @{ Platform = $platform; Section = 'data'; Want = 'fail'; What = 'the clipboard open to any app'; Set = @{ AllowedOutboundClipboardSharingLevel = 'allApps' } }
            @{ Platform = $platform; Section = 'data'; Want = 'fail'; What = 'Save As allowed'; Set = @{ SaveAsBlocked = $false } }
            @{ Platform = $platform; Section = 'data'; Want = 'fail'; What = 'backups allowed'; Set = @{ DataBackupBlocked = $false } }
            @{ Platform = $platform; Section = 'data'; Want = 'fail'; What = 'no destination set (null)'; Set = @{ AllowedOutboundDataTransferDestinations = $null } }
            @{ Platform = $platform; Section = 'data'; Want = 'notEvaluated'; What = 'a policy that does not say where data may go'; Set = @{ AllowedOutboundDataTransferDestinations = 'gone' } }
            @{ Platform = $platform; Section = 'data'; Want = 'notEvaluated'; What = 'a policy that does not say whether backups are blocked'; Set = @{ DataBackupBlocked = 'gone' } }
            # The minimum versions and the offline periods (MT.1241, MT.1242; MT.1247, MT.1248).
            @{ Platform = $platform; Section = 'launch'; Want = 'pass'; What = 'an offline check after 720 minutes and a wipe after 30 days'; Set = @{ PeriodOfflineBeforeAccessCheck = 'PT720M'; PeriodOfflineBeforeWipeIsEnforced = 'P30D' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'no minimum operating system version'; Set = @{ MinimumRequiredOsVersion = $null } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'a blank minimum operating system version'; Set = @{ MinimumRequiredOsVersion = ' ' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'no minimum app version'; Set = @{ MinimumRequiredAppVersion = $null } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'an offline check after 13 hours'; Set = @{ PeriodOfflineBeforeAccessCheck = 'PT13H' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'an offline check of zero'; Set = @{ PeriodOfflineBeforeAccessCheck = 'PT0S' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'a wipe after 91 days offline'; Set = @{ PeriodOfflineBeforeWipeIsEnforced = 'P91D' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'no offline wipe (null)'; Set = @{ PeriodOfflineBeforeWipeIsEnforced = $null } }
            @{ Platform = $platform; Section = 'launch'; Want = 'fail'; What = 'an offline period Graph would not write'; Set = @{ PeriodOfflineBeforeAccessCheck = 'twelve hours' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'notEvaluated'; What = 'a policy that does not say its minimum app version'; Set = @{ MinimumRequiredAppVersion = 'gone' } }
            @{ Platform = $platform; Section = 'launch'; Want = 'notEvaluated'; What = 'a policy that does not say when it wipes'; Set = @{ PeriodOfflineBeforeWipeIsEnforced = 'gone' } }
        }
        # Encryption on iOS (MT.1240): only after a restart is below the bar here, though Maester counts it.
        @{ Platform = 'ios'; Section = 'data'; Want = 'pass'; What = 'encryption when locked, open files apart'; Set = @{ AppDataEncryptionType = 'whenDeviceLockedExceptOpenFiles' } }
        @{ Platform = 'ios'; Section = 'data'; Want = 'fail'; What = 'encryption only after a restart'; Set = @{ AppDataEncryptionType = 'afterDeviceRestart' } }
        @{ Platform = 'ios'; Section = 'data'; Want = 'fail'; What = 'the device''s own encryption setting'; Set = @{ AppDataEncryptionType = 'useDeviceSettings' } }
        @{ Platform = 'ios'; Section = 'data'; Want = 'notEvaluated'; What = 'a policy that does not say how it encrypts'; Set = @{ AppDataEncryptionType = 'gone' } }
        # Encryption and screen capture on Android (MT.1246, MT.1250).
        @{ Platform = 'android'; Section = 'data'; Want = 'fail'; What = 'no encryption'; Set = @{ EncryptAppData = $false } }
        @{ Platform = 'android'; Section = 'data'; Want = 'fail'; What = 'encryption switched off on an encrypted device'; Set = @{ DisableAppEncryptionIfDeviceEncryptionIsEnabled = $true } }
        @{ Platform = 'android'; Section = 'data'; Want = 'fail'; What = 'screen capture allowed'; Set = @{ ScreenCaptureBlocked = $false } }
        @{ Platform = 'android'; Section = 'data'; Want = 'notEvaluated'; What = 'a policy that does not say whether screen capture is blocked'; Set = @{ ScreenCaptureBlocked = 'gone' } }
        @{ Platform = 'android'; Section = 'data'; Want = 'notEvaluated'; What = 'a policy that does not say whether device encryption switches its own off'; Set = @{ DisableAppEncryptionIfDeviceEncryptionIsEnabled = 'gone' } }
    ) {
        $id = $script:Ids[$Platform][$Section]
        $r = (& $script:Judge @(, (& $script:Settings $Platform $Set)) @() @($(if ($Platform -eq 'ios') { 'iOS' } else { 'android' })))[$id]
        $r.status | Should -Be $Want -Because "$id ($($r.reason))"
    }

    It 'threat level on <Platform> is <Want> with <What>' -ForEach @(
        foreach ($platform in 'ios', 'android') {
            @{ Platform = $platform; Want = 'pass'; What = 'Secured and a wipe'; Set = @{ MaximumAllowedDeviceThreatLevel = 'secured'; MobileThreatDefenseRemediationAction = 'wipe' } }
            # Maester passes Medium; Microsoft's enhanced level asks for Low.
            @{ Platform = $platform; Want = 'fail'; What = 'Medium'; Set = @{ MaximumAllowedDeviceThreatLevel = 'medium' } }
            @{ Platform = $platform; Want = 'fail'; What = 'High'; Set = @{ MaximumAllowedDeviceThreatLevel = 'high' } }
            @{ Platform = $platform; Want = 'fail'; What = 'the level not configured'; Set = @{ MaximumAllowedDeviceThreatLevel = 'notConfigured' } }
            @{ Platform = $platform; Want = 'fail'; What = 'a warning only'; Set = @{ MobileThreatDefenseRemediationAction = 'warn' } }
            @{ Platform = $platform; Want = 'fail'; What = 'the policy assigned to nobody'; Set = @{ IsAssigned = $false } }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'a policy that does not say its level'; Set = @{ MaximumAllowedDeviceThreatLevel = 'gone' } }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'a policy that does not say what it does'; Set = @{ MobileThreatDefenseRemediationAction = 'gone' } }
        }
    ) {
        $id = $script:Ids[$Platform]['threat']
        $r = (& $script:Judge @() @(, (& $script:Threat $Platform $Set)) @($(if ($Platform -eq 'ios') { 'iOS' } else { 'android' })))[$id]
        $r.status | Should -Be $Want -Because "$id ($($r.reason))"
    }

    It 'threat level on <Platform> is <Want> with <What>, the policy holding the bar' -ForEach @(
        foreach ($platform in 'ios', 'android') {
            $flag = $(if ($platform -eq 'ios') { 'IosMobileApplicationManagementEnabled' } else { 'AndroidMobileApplicationManagementEnabled' })
            $other = $(if ($platform -eq 'ios') { 'AndroidMobileApplicationManagementEnabled' } else { 'IosMobileApplicationManagementEnabled' })
            $compliance = $(if ($platform -eq 'ios') { 'IosEnabled' } else { 'AndroidEnabled' })
            @{ Platform = $platform; Want = 'pass'; What = 'another partner''s connector in use beside Defender''s set up and not used'; Connectors = @(@{ PartnerState = 'available' }, @{ Id = 'partner-2' }) }
            @{ Platform = $platform; Want = 'fail'; What = 'no connector'; Connectors = @() }
            @{ Platform = $platform; Want = 'fail'; What = 'a connector set up and not in use'; Connectors = @(, @{ PartnerState = 'available' }) }
            @{ Platform = $platform; Want = 'fail'; What = 'a connector that stopped answering'; Connectors = @(, @{ PartnerState = 'unresponsive' }) }
            @{ Platform = $platform; Want = 'fail'; What = 'a connector whose data app protection does not use on this platform'; Connectors = @(, @{ $flag = $false }) }
            @{ Platform = $platform; Want = 'fail'; What = 'a connector used for compliance only'; Connectors = @(, @{ $flag = $false; $compliance = $true }) }
            @{ Platform = $platform; Want = 'fail'; What = 'a connector used by app protection on the other platform only'; Connectors = @(, @{ $flag = $false; $other = $true }) }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'the connectors not collected'; Connectors = $null }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'a connector that does not say whether app protection uses it (a run before this version)'; Connectors = @(, @{ $flag = 'gone' }) }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'a connector that does not say its state'; Connectors = @(, @{ PartnerState = 'gone' }) }
        }
    ) {
        $id = $script:Ids[$Platform]['threat']
        # Each connector is given as its changes to the one in use; null leaves the file out.
        $rows = $null; if ($null -ne $Connectors) { $rows = @($Connectors | ForEach-Object { & $script:Connector $_ }) }
        $r = (& $script:Judge @() @(, (& $script:Threat $Platform)) @($(if ($Platform -eq 'ios') { 'iOS' } else { 'android' })) $rows)[$id]
        $r.status | Should -Be $Want -Because "$id ($($r.reason))"
        if ($Want -eq 'fail') { @($r.affected | ForEach-Object { $_.name }) | Should -Contain 'Mobile threat defense connector' }
        if ($Want -eq 'notEvaluated') { $r.reason | Should -Match '09-intune-mde-connector' }
    }

    It 'threat level on <Platform> is <Want> with a connector last heard from <What>, the policy holding the bar' -ForEach @(
        foreach ($platform in 'ios', 'android') {
            # Seven days is the most (thresholds.maxMtdHeartbeatDays); a connector Intune has not heard from for longer
            # sends no threat level, whatever its state says.
            @{ Platform = $platform; Want = 'pass'; What = 'the day of the read'; Set = @{} }
            @{ Platform = $platform; Want = 'pass'; What = '7 days before the read'; Set = @{ DaysSinceLastHeartbeat = 7 } }
            @{ Platform = $platform; Want = 'fail'; What = '8 days before the read'; Set = @{ DaysSinceLastHeartbeat = 8 } }
            @{ Platform = $platform; Want = 'fail'; What = '60 days before the read'; Set = @{ DaysSinceLastHeartbeat = 60; LastHeartbeatDateTime = '2026-10-09T02:00:00Z' } }
            # A heartbeat Graph sent empty is a connector that has never reported, which fails (decided 2026-12-08).
            # No date at all, or a date with no count, is no answer.
            @{ Platform = $platform; Want = 'fail'; What = 'never (no date and no count)'; Set = @{ DaysSinceLastHeartbeat = $null; LastHeartbeatDateTime = $null } }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'at a time the file does not say'; Set = @{ DaysSinceLastHeartbeat = 'gone'; LastHeartbeatDateTime = 'gone' } }
            @{ Platform = $platform; Want = 'notEvaluated'; What = 'at a date with no count of days (a run before 0.4.1)'; Set = @{ DaysSinceLastHeartbeat = 'gone' } }
            # Year 1 is .NET's empty date, not a heartbeat: never reported, and the count a collector worked out from it
            # is not read.
            @{ Platform = $platform; Want = 'fail'; What = 'in year 1, with the count worked out from it'; Set = @{ DaysSinceLastHeartbeat = 739958; LastHeartbeatDateTime = '0001-01-01T00:00:00Z' } }
        }
    ) {
        $id = $script:Ids[$Platform]['threat']
        $r = (& $script:Judge @() @(, (& $script:Threat $Platform)) @($(if ($Platform -eq 'ios') { 'iOS' } else { 'android' })) @(, (& $script:Connector $Set)))[$id]
        $r.status | Should -Be $Want -Because "$id ($($r.reason))"
        if ($Want -eq 'notEvaluated') { $r.reason | Should -Match '09-intune-mde-connector' }
    }

    It 'names the stale connector and its age, and lets a connector heard from lately settle it' {
        $stale = & $script:Connector @{ DaysSinceLastHeartbeat = 60; LastHeartbeatDateTime = '2026-10-09T02:00:00Z' }
        foreach ($platform in 'ios', 'android') {
            $id = $script:Ids[$platform]['threat']; $named = @($(if ($platform -eq 'ios') { 'iOS' } else { 'android' }))
            $r = (& $script:Judge @() @(, (& $script:Threat $platform)) $named @(, $stale))[$id]
            $r.status | Should -Be 'fail'
            @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Microsoft Defender for Endpoint connector: enabled, last heard from 60 days before the read, more than the 7 days this check allows') -Because $id
            # Another partner's connector heard from today beside it.
            (& $script:Judge @() @(, (& $script:Threat $platform)) $named @($stale, (& $script:Connector @{ Id = 'partner-2' })))[$id].status | Should -Be 'pass' -Because $id
            # One with no count of days beside the stale one: no answer, never a fail on the stale one alone.
            (& $script:Judge @() @(, (& $script:Threat $platform)) $named @($stale, (& $script:Connector @{ Id = 'partner-2'; DaysSinceLastHeartbeat = 'gone' })))[$id].status | Should -Be 'notEvaluated' -Because $id
            # Another partner's stale connector is named by its id.
            $other = (& $script:Judge @() @(, (& $script:Threat $platform)) $named @(, (& $script:Connector @{ Id = 'partner-2'; DaysSinceLastHeartbeat = 9 })))[$id]
            @($other.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Mobile threat defense connector partner-2: enabled, last heard from 9 days before the read, more than the 7 days this check allows') -Because $id
        }
    }

    It 'gives the reason of the policy, not of the connectors, where the policy has no answer and the connectors were not read' {
        # R2-1 of the M98 review: the connector file's reason stood in for a policy that does not say its level.
        foreach ($platform in 'ios', 'android') {
            $id = $script:Ids[$platform]['threat']; $named = @($(if ($platform -eq 'ios') { 'iOS' } else { 'android' }))
            $r = (& $script:Judge @() @(, (& $script:Threat $platform @{ MaximumAllowedDeviceThreatLevel = 'gone' })) $named $null)[$id]
            $r.status | Should -Be 'notEvaluated' -Because $id
            # The engine's reason names the policy's fact, and adds that the optional connector file was not collected.
            $r.reason | Should -Match "^Data missing: facts\.appProtectionThreat$(if ($platform -eq 'ios') { 'Ios' } else { 'Android' }) has no value" -Because "the reason names the fact that has no answer ($($r.reason))"
            $r.reason | Should -Not -Match 'feeds app protection' -Because "$id has no answer for its policy first ($($r.reason))"
            # The policy holds the bar: then it is the connectors that leave the answer open, and the reason says so.
            $held = (& $script:Judge @() @(, (& $script:Threat $platform)) $named $null)[$id]
            $held.reason | Should -Match 'feeds app protection' -Because $id
        }
    }

    It 'keeps the fail of a policy below the bar where the connectors were not read or do not say' {
        foreach ($platform in 'ios', 'android') {
            $id = $script:Ids[$platform]['threat']; $named = @($(if ($platform -eq 'ios') { 'iOS' } else { 'android' }))
            (& $script:Judge @() @(, (& $script:Threat $platform @{ MaximumAllowedDeviceThreatLevel = 'medium' })) $named $null)[$id].status | Should -Be 'fail' -Because "$id without the connector file"
            (& $script:Judge @() @(, (& $script:Threat $platform @{ MaximumAllowedDeviceThreatLevel = 'medium' })) $named @(, (& $script:Connector @{ PartnerState = 'gone' })))[$id].status | Should -Be 'fail' -Because "$id with a connector that does not say its state"
        }
    }

    It 'asks one assigned policy to hold every setting of a section, and names what each falls short on' {
        # One iOS policy keeps data in managed apps and does not encrypt; another encrypts and lets data go anywhere.
        $split = @((& $script:Settings 'ios' @{ AppDataEncryptionType = 'useDeviceSettings' } 'ios-1'), (& $script:Settings 'ios' @{ AllowedOutboundDataTransferDestinations = 'allApps'; DisplayName = 'iOS other' } 'ios-2'))
        $r = (& $script:Judge $split @() @('iOS'))['EP-059']
        $r.status | Should -Be 'fail' -Because 'neither policy protects the data on its own'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('ios apps: without encryption when the device is locked', 'iOS other: without organization data kept to managed apps')
        # A policy that holds it all beside one assigned to nobody.
        (& $script:Judge @((& $script:Settings 'ios' @{} 'ios-1'), (& $script:Settings 'ios' @{ IsAssigned = $false; PinRequired = $false } 'ios-2')) @() @('iOS'))['EP-058'].status | Should -Be 'pass'
        # A policy that holds it beside one that does not say whether it is assigned: the one that holds it settles it.
        (& $script:Judge @((& $script:Settings 'ios' @{} 'ios-1'), (& $script:Settings 'ios' @{ IsAssigned = 'gone' } 'ios-2')) @() @('iOS'))['EP-058'].status | Should -Be 'pass'
        # A policy that falls short beside one that does not say: no answer, never a fail.
        (& $script:Judge @((& $script:Settings 'ios' @{ MinimumPinLength = 4 } 'ios-1'), (& $script:Settings 'ios' @{ IsAssigned = 'gone' } 'ios-2')) @() @('iOS'))['EP-058'].status | Should -Be 'notEvaluated'
        $unassigned = (& $script:Judge @(, (& $script:Settings 'ios' @{ IsAssigned = $false })) @() @('iOS'))['EP-058']
        @($unassigned.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('ios apps: assigned to nobody')
    }

    It 'judges each platform on its own policies, and only a platform the profile names' {
        $both = & $script:Judge @(, (& $script:Settings 'ios')) @(, (& $script:Threat 'ios')) @('iOS', 'android')
        foreach ($id in 'EP-058', 'EP-059', 'EP-060', 'EP-061') { $both[$id].status | Should -Be 'pass' -Because $id }
        foreach ($id in 'EP-062', 'EP-063', 'EP-064', 'EP-065') {
            $both[$id].status | Should -Be 'fail' -Because "an iOS policy does nothing for Android ($id)"
            @($both[$id].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Android: no app protection policy for Android')
        }
        # An Android policy is not read for iOS.
        $android = & $script:Judge @(, (& $script:Settings 'android')) @(, (& $script:Threat 'android')) @('iOS')
        foreach ($id in 'EP-058', 'EP-059', 'EP-060', 'EP-061') { $android[$id].status | Should -Be 'fail' -Because $id }
        foreach ($id in 'EP-062', 'EP-063', 'EP-064', 'EP-065') { $android[$id].status | Should -Be 'notApplicable' -Because "the profile does not name Android ($id)" }
        $none = & $script:Judge @(, (& $script:Settings 'ios')) @(, (& $script:Threat 'ios')) @()
        foreach ($id in 'EP-058', 'EP-059', 'EP-060', 'EP-061', 'EP-062', 'EP-063', 'EP-064', 'EP-065') { $none[$id].status | Should -Be 'notEvaluated' -Because "a profile that names no platform says nothing about phones ($id)" }
    }

    It 'has no answer, naming the file, where a file was not collected' {
        $by = & $script:Judge $null @(, (& $script:Threat 'ios')) @('iOS')
        foreach ($id in 'EP-058', 'EP-059', 'EP-060') { $by[$id].status | Should -Be 'notEvaluated'; $by[$id].reason | Should -Match '09-intune-app-protection-settings' }
        $by['EP-061'].status | Should -Be 'pass' -Because 'the threat level is a read of its own'
        $by = & $script:Judge @(, (& $script:Settings 'android')) $null @('android')
        $by['EP-065'].status | Should -Be 'notEvaluated'; $by['EP-065'].reason | Should -Match '09-intune-app-protection-threat'
        $by['EP-062'].status | Should -Be 'pass'
    }
}

Describe 'Android work apps ask Google''s Play Integrity check for certified devices (EP-066, Maester MT.1251)' {
    # Maester fails a tenant with no assigned Android policy that asks for basic integrity or certified devices and
    # blocks or wipes on a failure. EP-066 asks for certified devices, Microsoft's level 1 (data protection framework),
    # so it fails every policy Maester fails and a basic integrity one besides. It is a check of its own, apart from
    # EP-051, so that a profile without Android makes it not applicable rather than letting EP-051 pass on iOS alone.
    BeforeAll { $script:Integrity = { param([object[]] $Conditions, [string[]] $Platforms = @('android')) (& $script:Judge @() @() $Platforms 'one' $Conditions)['EP-066'] } }

    It 'is <Want> with <What>' -ForEach @(
        @{ Want = 'pass'; What = 'certified devices and a block'; Set = @{} }
        @{ Want = 'pass'; What = 'certified devices and a wipe'; Set = @{ AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'wipe' } }
        @{ Want = 'pass'; What = 'certified devices, the rooted condition off (EP-051 judges that)'; Set = @{ DeviceComplianceRequired = $false } }
        @{ Want = 'fail'; What = 'no attestation'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = 'none' } }
        # Maester passes basic integrity; Microsoft's level 1 asks for certified devices.
        @{ Want = 'fail'; What = 'basic integrity alone'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = 'basicIntegrity' } }
        @{ Want = 'fail'; What = 'attestation not configured (null)'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = $null } }
        @{ Want = 'fail'; What = 'a warning on a failure'; Set = @{ AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'warn' } }
        @{ Want = 'fail'; What = 'the policy assigned to nobody'; Set = @{ IsAssigned = $false } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say its attestation'; Set = @{ RequiredAndroidSafetyNetDeviceAttestationType = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say what a failure does'; Set = @{ AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say whether it is assigned'; Set = @{ IsAssigned = 'gone' } }
        @{ Want = 'notEvaluated'; What = 'a policy that does not say its platform'; Set = @{ Platform = 'gone' } }
    ) {
        $r = & $script:Integrity @(, (& $script:Conditions $Set))
        $r.status | Should -Be $Want -Because $r.reason
        if ($Want -eq 'fail') { @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Android: no assigned app protection policy asks Google''s Play Integrity check for certified devices and blocks or wipes on a failure') }
    }

    It 'fails a tenant with Android and no Android policy, and does not apply where the profile does not name Android' {
        $iosOnly = @(, (& $script:Conditions @{ RequiredAndroidSafetyNetDeviceAttestationType = 'gone'; AppActionIfAndroidSafetyNetDeviceAttestationFailed = 'gone' } 'ios'))
        (& $script:Integrity $iosOnly @('iOS', 'android')).status | Should -Be 'fail' -Because 'an iOS policy does nothing for Android'
        (& $script:Integrity @() @('android')).status | Should -Be 'fail' -Because 'no app protection policy at all'
        # The tenant the planned note described: a profile that names iOS alone, and an Android policy without the check.
        $judged = & $script:Judge @() @() @('iOS') 'one' @((& $script:Conditions @{} 'ios'), (& $script:Conditions @{ RequiredAndroidSafetyNetDeviceAttestationType = 'none' }))
        $judged['EP-066'].status | Should -Be 'notApplicable'
        $judged['EP-051'].status | Should -Be 'pass' -Because 'EP-051 judges the platforms the profile names'
        $unnamed = & $script:Integrity @(, (& $script:Conditions)) @()
        $unnamed.status | Should -Be 'notEvaluated' -Because 'a profile that names no platform says nothing about phones'
        $unnamed.reason | Should -Match 'The profile names no platforms' -Because "collecting again would not help ($($unnamed.reason))"
    }

    It 'has no answer, naming the file, where the device conditions were not collected' {
        $r = (& $script:Judge @() @() @('android') 'one' $null)['EP-066']
        $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match '09-intune-app-protection-device-conditions'
    }
}

Describe 'The reads the eight checks rest on' {
    BeforeAll {
        Mock -ModuleName TenantKeep.Posture Get-MgContext {
            [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementRBAC.Read.All') }
        }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }
        . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
        # The made-up tenant's two app protection policies with the settings these reads ask for. The iOS one holds
        # every setting; the Android one, assigned to nobody, lets data go to any app and sends no minimum app version.
        # TKP_TEST_MAM=refused: Intune refuses the settings read and nothing else.
        $script:SharedRoute = $script:GraphRoute
        $script:GraphRoute = {
            param([string] $Uri, $Body)
            $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery) -replace '^/(v1\.0|beta)/', ''
            # Defender's connector, in use, its data used by app protection on iOS and not on Android.
            # TKP_TEST_MTD=never: the connector's heartbeat is the empty date, year 1.
            if ($path -match '^deviceManagement/mobileThreatDefenseConnectors') { return @{ value = @(@{ id = 'fc780465-2017-40d4-a0c5-307022471b92'; partnerState = 'enabled'; lastHeartbeatDateTime = $(if ($env:TKP_TEST_MTD -eq 'never') { '0001-01-01T00:00:00Z' } else { [datetime]::UtcNow.ToString('yyyy-MM-ddT00:00:00Z') }); iosEnabled = $false; androidEnabled = $true; iosMobileApplicationManagementEnabled = $true; androidMobileApplicationManagementEnabled = $false }) } }
            if ($path -match '^deviceAppManagement/(ios|android)ManagedAppProtections\?\$select=(.*)$') {
                $platform = $Matches[1]; $asked = $Matches[2] -split ','
                if ($asked -contains 'minimumPinLength' -and $env:TKP_TEST_MAM -eq 'refused') { throw 'Response status code does not indicate success: BadRequest (Bad Request). {"error":{"code":"BadRequest","message":"no such property"}}' }
                if ($asked -contains 'minimumPinLength' -or $asked -contains 'maximumAllowedDeviceThreatLevel') {
                    $all = $(if ($platform -eq 'ios') {
                            @{ id = 'mam1'; displayName = 'iOS MAM'; isAssigned = $true; pinRequired = $true; simplePinBlocked = $true; minimumPinLength = 6; maximumPinRetries = 5; allowedOutboundDataTransferDestinations = 'managedApps'; allowedOutboundClipboardSharingLevel = 'managedAppsWithPasteIn'; saveAsBlocked = $true; dataBackupBlocked = $true; appDataEncryptionType = 'whenDeviceLocked'; minimumRequiredOsVersion = '17.0'; minimumRequiredAppVersion = '1.0'; periodOfflineBeforeAccessCheck = 'PT12H'; periodOfflineBeforeWipeIsEnforced = 'P90D'; maximumAllowedDeviceThreatLevel = 'low'; mobileThreatDefenseRemediationAction = 'block'; customBrowserProtocol = 'FIXTURE-BROWSER' }
                        }
                        else {
                            @{ id = 'mam2'; displayName = 'Android MAM draft'; isAssigned = $false; pinRequired = $true; simplePinBlocked = $true; minimumPinLength = 6; maximumPinRetries = 5; allowedOutboundDataTransferDestinations = 'allApps'; allowedOutboundClipboardSharingLevel = 'allApps'; saveAsBlocked = $false; dataBackupBlocked = $false; encryptAppData = $true; disableAppEncryptionIfDeviceEncryptionIsEnabled = $false; screenCaptureBlocked = $true; minimumRequiredOsVersion = '13.0'; periodOfflineBeforeAccessCheck = 'PT12H'; periodOfflineBeforeWipeIsEnforced = 'P90D'; maximumAllowedDeviceThreatLevel = 'medium'; mobileThreatDefenseRemediationAction = 'block' }
                        })
                    # Only what was asked for, as Graph answers a $select.
                    $one = @{}; foreach ($k in $asked) { if ($all.ContainsKey($k)) { $one[$k] = $all[$k] } }
                    return @{ value = @($one) }
                }
            }
            & $script:SharedRoute $Uri $Body
        }
        $script:GraphAsked = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { $script:GraphAsked.Add([string]$Uri); & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
        $script:Collect = {
            param([string] $Name)
            $f = Join-Path $script:Root $Name; New-Item -ItemType Directory -Path $f | Out-Null
            Invoke-PostureCollection -OutputFolder $f -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
        }
        $script:RowsOf = { param($Run, [string] $Name) $p = Join-Path $Run.Folder "$Name.json"; if (Test-Path -LiteralPath $p) { @(Get-Content -Raw -LiteralPath $p | ConvertFrom-Json -AsHashtable | ForEach-Object { $_ }) } else { $null } }
        $script:Run = & $script:Collect 'collected'
        $script:Profile = Join-Path $script:Root 'phones-profile.json'
        @{ version = 1; identityModel = 'cloud-only'; platforms = @('iOS', 'android'); licenses = @('Intune', 'P1') } | ConvertTo-Json | Set-Content -LiteralPath $script:Profile
    }

    AfterAll { Remove-Item Env:TKP_TEST_MAM, Env:TKP_TEST_MTD -ErrorAction SilentlyContinue }

    It 'reads the PIN, data protection and conditional launch settings of each platform on beta, asking each only for its own' {
        $asked = @($script:GraphAsked | ForEach-Object { [uri]::UnescapeDataString($_) } | Where-Object { $_ -match 'ManagedAppProtections\?\$select=.*minimumPinLength' })
        $asked.Count | Should -Be 2
        foreach ($a in $asked) { $a | Should -Match '/beta/deviceAppManagement/' }
        @($asked | Where-Object { $_ -match 'iosManagedAppProtections' })[0] | Should -Match 'appDataEncryptionType'
        @($asked | Where-Object { $_ -match 'iosManagedAppProtections' })[0] | Should -Not -Match 'screenCaptureBlocked|encryptAppData' -Because 'iOS has no such property, and asking for it is refused'
        @($asked | Where-Object { $_ -match 'androidManagedAppProtections' })[0] | Should -Not -Match 'appDataEncryptionType'
        $rows = & $script:RowsOf $script:Run '09-intune-app-protection-settings'
        @($rows | ForEach-Object { "$($_['Platform']) $($_['DisplayName']) $($_['IsAssigned']) $($_['MinimumPinLength']) $($_['AllowedOutboundDataTransferDestinations']) $($_['PeriodOfflineBeforeWipeIsEnforced'])" }) | Should -Be @('ios iOS MAM True 6 managedApps P90D', 'android Android MAM draft False 6 allApps P90D')
        $rows[0]['AppDataEncryptionType'] | Should -Be 'whenDeviceLocked'
        $rows[0].Contains('ScreenCaptureBlocked') | Should -BeFalse -Because 'iOS has no screen capture setting'
        $rows[1]['ScreenCaptureBlocked'] | Should -BeTrue
        $rows[1].Contains('MinimumRequiredAppVersion') | Should -BeFalse -Because 'a setting Graph did not send is left out'
        Join-Path $script:Run.Folder '09-intune-app-protection-settings.csv' | Should -Exist
        (Get-ChildItem -LiteralPath $script:Run.Folder -Filter '09-intune-app-protection-*' | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n" | Should -Not -Match 'FIXTURE-BROWSER'
    }

    It 'reads the device threat level in a read of its own' {
        $asked = @($script:GraphAsked | ForEach-Object { [uri]::UnescapeDataString($_) } | Where-Object { $_ -match 'ManagedAppProtections\?\$select=.*maximumAllowedDeviceThreatLevel' })
        $asked.Count | Should -Be 2
        foreach ($a in $asked) { $a | Should -Match '/beta/deviceAppManagement/'; $a | Should -Not -Match 'minimumPinLength' }
        $rows = & $script:RowsOf $script:Run '09-intune-app-protection-threat'
        @($rows | ForEach-Object { "$($_['Platform']) $($_['IsAssigned']) $($_['MaximumAllowedDeviceThreatLevel']) $($_['MobileThreatDefenseRemediationAction'])" }) | Should -Be @('ios True low block', 'android False medium block')
        # And of each connector, whether app protection uses its data, apart from compliance.
        $connector = @(& $script:RowsOf $script:Run '09-intune-mde-connector')[0]
        "$($connector['IosMobileApplicationManagementEnabled']) $($connector['AndroidMobileApplicationManagementEnabled']) $($connector['IosEnabled']) $($connector['AndroidEnabled'])" | Should -Be 'True False False True'
    }

    It 'counts the days since the heartbeat, and writes no count for a heartbeat in year 1' {
        $connector = @(& $script:RowsOf $script:Run '09-intune-mde-connector')[0]
        $connector['DaysSinceLastHeartbeat'] | Should -Be 0
        $env:TKP_TEST_MTD = 'never'
        try { $r = & $script:Collect 'never-heard' }
        finally { Remove-Item Env:TKP_TEST_MTD -ErrorAction SilentlyContinue }
        $never = @(& $script:RowsOf $r '09-intune-mde-connector')[0]
        $never.Contains('DaysSinceLastHeartbeat') | Should -BeTrue
        $never['DaysSinceLastHeartbeat'] | Should -BeNullOrEmpty -Because 'year 1 is no heartbeat, not 739,958 days ago'
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $r.Folder -Domain endpoint -ProfilePath $script:Profile -OutputPath (Join-Path $r.Folder 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by['EP-061'].status | Should -Be 'fail' -Because "a heartbeat in year 1 has never reported ($($by['EP-061'].reason))"
    }

    It 'judges what it read: iOS holds every setting, and Android has no assigned policy' {
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $script:Run.Folder -Domain endpoint -ProfilePath $script:Profile -OutputPath (Join-Path $script:Run.Folder 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        foreach ($id in 'EP-058', 'EP-059', 'EP-060', 'EP-061') { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
        foreach ($id in 'EP-062', 'EP-063', 'EP-064', 'EP-065') { $by[$id].status | Should -Be 'fail' -Because "$id ($($by[$id].reason))" }
    }

    It 'writes no settings file when the read is refused, and only its checks lose their answer' {
        $env:TKP_TEST_MAM = 'refused'
        try { $r = & $script:Collect 'refused' }
        finally { Remove-Item Env:TKP_TEST_MAM -ErrorAction SilentlyContinue }
        @($r.Errors | Where-Object { $_ -like 'App protection settings ::*' }).Count | Should -Be 1
        Join-Path $r.Folder '09-intune-app-protection-settings.json' | Should -Not -Exist
        Join-Path $r.Folder '09-intune-app-protection-threat.json' | Should -Exist
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $r.Folder -Domain endpoint -ProfilePath $script:Profile -OutputPath (Join-Path $r.Folder 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        foreach ($id in 'EP-058', 'EP-059', 'EP-060', 'EP-062', 'EP-063', 'EP-064') { $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))" }
        $by['EP-061'].status | Should -Be 'pass' -Because $by['EP-061'].reason
    }
}
