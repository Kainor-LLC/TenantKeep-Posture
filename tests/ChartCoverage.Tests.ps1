# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The charts on Intune coverage, app protection, Defender plans, data protection, what lapses next and the public references. Unknown is
# drawn as unknown, as ChartUnknown.Tests.ps1 asks of every chart, and a copy made to share hides each new name.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test' } }
    $script:Css = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'templates' 'report.css')
    $script:Folder = {
        param([hashtable] $Files)
        $ev = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        foreach ($n in $Files.get_Keys()) { Set-Content -LiteralPath (Join-Path $ev "$n.json") -Value $Files[$n] }
        $ev
    }
    $script:Data = {
        param([hashtable] $Files, [hashtable] $Facts = @{}, [hashtable] $OrgProfile = @{})
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = (& $script:Folder $Files); F = $Facts; P = $OrgProfile } {
            param($Ev, $F, $P)
            Clear-PostureEvidenceCache
            Get-PostureChartData -Evidence $Ev -DomainFacts $F -OrgProfile $P
        }
    }
    $script:Why = { param($Data, [string] $Title) [string]@($Data.notDrawn | Where-Object title -eq $Title).why }
    $script:Render = {
        param([string] $Ev, [switch] $Redact)
        $null = New-PostureReport -Evidence $Ev -OutputPath (Join-Path $Ev 'out') -Redact:$Redact 6>$null
        $x = @{ html = (Get-Content -Raw (Join-Path $Ev 'out' 'report.html')); md = (Get-Content -Raw (Join-Path $Ev 'out' 'report.md')) }
        if ($Redact) { $x.shareHtml = Get-Content -Raw (Join-Path $Ev 'out' 'share' 'report.html'); $x.shareMd = Get-Content -Raw (Join-Path $Ev 'out' 'share' 'report.md') }
        $x
    }
    $script:Card = { param([string] $Html, [string] $Title) [regex]::Match($Html, "<h4>$Title</h4>.*?</figure>", 'Singleline').Value }
    $script:Row = { param($Chart, [string] $Label) @($Chart.rows | Where-Object label -eq $Label)[0] }
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'Intune coverage by platform' {
    BeforeAll {
        $script:Fleet = @{ '09-intune-summary-compliance' = '[ { "Name": "Windows, compliant", "Count": 8 }, { "Name": "Windows, unknown", "Count": 1 }, { "Name": "Windows, noncompliant", "Count": 2 }, { "Name": "iOS, compliant", "Count": 3 }, { "Name": "macOS, compliant", "Count": null }, { "Name": "Linux, compliant", "Count": 2 } ]' }
        $script:Dev = @{
            devices  = @{ windowsCompliancePolicyAssigned = $true; macCompliancePolicyAssigned = $false; iosCompliancePolicyAssigned = $null; androidFullyManagedCompliancePolicyAssigned = $null
                iosEnterpriseWifiAssigned = $true; macEnterpriseWifiAssigned = $null; complianceRiskByPlatform = [ordered]@{ Windows = 'no'; iOS = 'unsaid' }; personalEnrollmentClosed = [ordered]@{ windows = $true; iOS = $false; macOS = $null }
            }
            endpoint = @{ updateRingsAssigned = 2; featureUpdateProfileAssigned = $false }
        }
    }

    It 'draws a cell nobody read as not read, and a kind with no policy as off' {
        $c = (& $script:Data $script:Fleet $script:Dev @{ platforms = @('windows', 'macOS', 'iOS') }).intuneCoverage
        @($c.rows.label) | Should -Be @('Windows', 'macOS', 'iOS and iPadOS', 'Android', 'Android work profile', 'Android fully managed', 'Linux')
        $w = (& $script:Row $c 'Windows').cells
        @($w.Devices.text, $w.Compliance.state, $w.Policy.state, $w.Risk.state, $w.WiFi.state, $w.Updates.state, $w.Enrolment.state) | Should -Be @('11', 'bar', 'on', 'off', 'blank', 'partly', 'on')
        $w.Compliance.text | Should -Be '80% of 10'
        $m = (& $script:Row $c 'macOS').cells
        @($m.Devices.text, $m.Policy.state, $m.Risk.state, $m.WiFi.state, $m.Enrolment.state) | Should -Be @($null, 'off', 'off', 'unread', 'unread') -Because 'a count with no number is not zero, and no policy asks for no risk level'
        $i = (& $script:Row $c 'iOS and iPadOS').cells
        @($i.Policy.state, $i.Risk.state, $i.WiFi.state, $i.Enrolment.state) | Should -Be @('unread', 'unread', 'on', 'off')
    }

    It 'calls a platform with no device and not in the profile not used, and gives Linux a count and no cells' {
        $c = (& $script:Data $script:Fleet $script:Dev @{ platforms = @('windows') }).intuneCoverage
        foreach ($l in 'Android work profile', 'Android fully managed') { @((& $script:Row $c $l).cells.Policy.state, (& $script:Row $c $l).cells.Policy.text) | Should -Be @('none', 'Not used') }
        (& $script:Row $c 'macOS').cells.Policy.state | Should -Be 'off' -Because 'a platform whose count was not read may be in use'
        @((& $script:Row $c 'Linux').cells.Devices.text, (& $script:Row $c 'Linux').cells.Policy.state) | Should -Be @('2', 'blank')
        $in = (& $script:Data $script:Fleet $script:Dev @{ platforms = @('windows', 'android') }).intuneCoverage
        (& $script:Row $in 'Android fully managed').cells.Policy.state | Should -Be 'unread' -Because 'the list was read on v1.0, and the profile names the platform'
        $un = (& $script:Data @{} $script:Dev).intuneCoverage
        (& $script:Row $un 'Android work profile').cells.Policy.state | Should -Be 'unread' -Because 'no device count was read'
    }

    It 'names the partner that manages Macs, and lets the profile allow personal devices' {
        $f = @{ devices = $script:Dev.devices.Clone(); endpoint = $script:Dev.endpoint }; $f.devices.macPartnerExpected = $true; $f.devices.macPartners = @('Acme MDM')
        $c = (& $script:Data $script:Fleet $f @{ platforms = @('windows', 'macOS', 'iOS'); byod = 'mdm' }).intuneCoverage
        @((& $script:Row $c 'macOS').cells.Policy.state, (& $script:Row $c 'macOS').cells.Policy.text) | Should -Be @('none', 'Acme MDM')
        @((& $script:Row $c 'iOS and iPadOS').cells.Enrolment.state, (& $script:Row $c 'iOS and iPadOS').cells.Enrolment.text) | Should -Be @('none', 'Personal allowed by the profile')
    }

    It 'gives the platforms their device risk and enrolment answers from the checks'' own pass' {
        $ev = & $script:Folder @{
            '09-intune-compliance-policies'    = '[ { "Type": "windows10CompliancePolicy", "Assignments": 1, "DeviceThreatProtectionEnabled": true, "DeviceThreatProtectionRequiredSecurityLevel": "low" }, { "Type": "iosCompliancePolicy", "Assignments": 1, "DeviceThreatProtectionEnabled": false, "AdvancedThreatProtectionRequiredSecurityLevel": "high" }, { "Type": "macOSCompliancePolicy", "Assignments": 1, "DeviceThreatProtectionEnabled": false } ]'
            '09-intune-enrollment-restrictions' = '[ { "Id": "d", "DisplayName": "All", "Type": "deviceEnrollmentPlatformRestrictionsConfiguration", "Priority": 0, "Assignments": 1, "ConfigurationType": "defaultPlatformRestrictions", "Targets": ["allUsers"], "windowsPlatformBlocked": false, "windowsPersonalBlocked": true, "iosPlatformBlocked": false, "iosPersonalBlocked": false } ]'
        }
        $f = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache; (Get-PostureDevicesFact -Evidence $Ev -OrgProfile @{} -Thresholds @{}).facts }
        @($f.complianceRiskByPlatform.get_Keys() | ForEach-Object { "$_=$($f.complianceRiskByPlatform[$_])" }) | Should -Be @('Windows=yes', 'iOS=no', 'macOS=unsaid')
        $f.personalEnrollmentClosed['windows'] | Should -BeTrue
        $f.personalEnrollmentClosed['iOS'] | Should -BeFalse
        $null -eq $f.personalEnrollmentClosed['macOS'] | Should -BeTrue
    }

    It 'is drawn as a grid, with a bar of its own per platform, and tabled in report.md' {
        $ev = & $script:Folder (@{ '09-intune-compliance-policies' = '[]'; '09-intune-compliance-policies-summary' = '{ "ApiVersion": "beta" }' } + $script:Fleet)
        $r = & $script:Render $ev
        $card = & $script:Card $r.html 'Intune Coverage by Platform'
        $card | Should -Match '<th scope="row">Windows</th><td>11</td><td class="sg-bar">'
        $card | Should -Match 'sg-cell t-unk'
        $r.md | Should -Match '### Intune coverage by platform'
        $r.md | Should -Match '\| Windows \| 11 \| 80% of 10 \|'
        & $script:Why (& $script:Data @{}) 'Intune Coverage by Platform' | Should -Be '09-intune-summary-compliance.json and 09-intune-compliance-policies.json were not collected (the Intune collector).'
        & $script:Why (& $script:Data @{ '09-intune-compliance-policies' = '[]' }) 'Intune Coverage by Platform' | Should -Be '09-intune-summary-compliance.json was not collected (the Intune collector).'
    }
}

Describe 'App protection by platform' {
    BeforeAll {
        # The facts as Get-PostureEndpointFact publishes them for EP-058 to EP-066.
        $script:Mam = @{
            appProtectionPinIos = $true; appProtectionDataIos = $true; appProtectionLaunchIos = $false; appProtectionThreatIos = $null; mtdConnectorIos = $true
            appProtectionPinAndroid = $false; appProtectionDataAndroid = $true; appProtectionLaunchAndroid = $true; appProtectionThreatAndroid = $true; mtdConnectorAndroid = $false; appProtectionPlayIntegrity = $null
        }
        # The chart, with the answers of the checks where given, as the report model passes them.
        $script:App = {
            param([hashtable] $Facts, [hashtable] $OrgProfile = @{}, [hashtable] $Status = @{}, [hashtable] $Files = @{})
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = (& $script:Folder $Files); F = @{ endpoint = $Facts }; P = $OrgProfile; S = $Status } {
                param($Ev, $F, $P, $S)
                Clear-PostureEvidenceCache
                Get-PostureChartData -Evidence $Ev -DomainFacts $F -OrgProfile $P -CheckStatus $S
            }
        }
        # A row's cells, column by column: state, and the check behind it.
        $script:Cells = { param($Chart, [string] $Label) $x = (& $script:Row $Chart $Label).cells; @('Pin', 'Data', 'Launch', 'Threat', 'Mtd', 'PlayIntegrity' | ForEach-Object { "$($x[$_].state)$(if ($x[$_].Contains('check')) { ":$($x[$_].check)" })" }) }
    }

    It 'gives each platform a cell per check, unread where the fact has no value, and leaves out a platform the profile does not name' {
        $c = (& $script:App $script:Mam @{ platforms = @('windows', 'iOS') }).appProtection
        @($c.rows.label) | Should -Be @('iOS') -Because 'the Android checks do not apply where the profile names no Android'
        & $script:Cells $c 'iOS' | Should -Be @('on:EP-058', 'on:EP-059', 'off:EP-060', 'unread:EP-061', 'on:EP-061', 'blank') -Because 'Play Integrity is an Android check'
        $both = (& $script:App $script:Mam @{ platforms = @('iOS', 'Android') }).appProtection
        @($both.rows.label) | Should -Be @('iOS', 'Android')
        & $script:Cells $both 'Android' | Should -Be @('off:EP-062', 'on:EP-063', 'on:EP-064', 'on:EP-065', 'off:EP-065', 'unread:EP-066')
        $win = & $script:App $script:Mam @{ platforms = @('windows') }
        $win.Contains('appProtection') | Should -BeFalse -Because 'no phone platform is named, so no check here applies'
        @($(if ($win.Contains('notDrawn')) { $win.notDrawn }) | Where-Object title -EQ 'App Protection by Platform') | Should -BeNullOrEmpty -Because 'nothing waits to be collected'
    }

    It 'says read in part when a cell is not read, and counts without naming' {
        $c = (& $script:App $script:Mam @{ platforms = @('iOS', 'android') }).appProtection
        $c.takeaway | Should -Be '3 of 9 judged cells fall short. Read in part: 2 cells were not read.'
        $all = @{}; foreach ($k in $script:Mam.get_Keys()) { $all[$k] = $true }
        (& $script:App $all @{ platforms = @('iOS', 'android') }).appProtection.takeaway | Should -Be '0 of 11 judged cells fall short.'
    }

    It 'leaves every cell unread when the profile names no platforms, as the checks then give no answer' {
        $c = (& $script:App $script:Mam @{}).appProtection
        @($c.rows.label) | Should -Be @('iOS', 'Android')
        & $script:Cells $c 'iOS' | Should -Be @('unread:EP-058', 'unread:EP-059', 'unread:EP-060', 'unread:EP-061', 'unread:EP-061', 'blank')
        & $script:Cells $c 'Android' | Should -Be @('unread:EP-062', 'unread:EP-063', 'unread:EP-064', 'unread:EP-065', 'unread:EP-065', 'unread:EP-066')
    }

    It 'matches the answer of the check behind each cell' {
        $status = @{ 'EP-065' = 'notEvaluated'; 'EP-063' = 'notApplicable'; 'EP-062' = 'fail' }
        $c = (& $script:App $script:Mam @{ platforms = @('iOS', 'android') } $status).appProtection
        & $script:Cells $c 'Android' | Should -Be @('off:EP-062', 'blank', 'on:EP-064', 'unread:EP-065', 'unread:EP-065', 'unread:EP-066') -Because 'a check with no answer is a cell nobody read, whatever its facts say, and one that does not apply is judged by nobody'
        $none = & $script:App $script:Mam @{ platforms = @('android') } @{ 'EP-062' = 'notApplicable'; 'EP-063' = 'notApplicable'; 'EP-064' = 'notApplicable'; 'EP-065' = 'notApplicable'; 'EP-066' = 'notApplicable' }
        $none.Contains('appProtection') | Should -BeFalse -Because 'a row no check applies to is left out'
        # A check another product covers is neither short nor unread, so the takeaway counts none of its cells.
        $byOther = (& $script:App $script:Mam @{ platforms = @('iOS') } @{ 'EP-060' = 'coveredBy'; 'EP-061' = 'coveredBy' }).appProtection
        & $script:Cells $byOther 'iOS' | Should -Be @('on:EP-058', 'on:EP-059', 'none:EP-060', 'none:EP-061', 'on:EP-061', 'blank') -Because 'what is there is still there'
        $byOther.takeaway | Should -Be '0 of 3 judged cells fall short.'
        $covered = & $script:App $script:Mam @{ platforms = @('iOS') }
        InModuleScope TenantKeep.Posture -Parameters @{ C = $covered } { param($C) Set-PostureChartCovered -Chart $C -Result @([ordered]@{ id = 'EP-060'; status = 'coveredBy'; coveredBy = 'mdm:Acme MDM'; reason = 'r' }) }
        @((& $script:Row $covered.appProtection 'iOS').cells.Launch.state, (& $script:Row $covered.appProtection 'iOS').cells.Launch.text) | Should -Be @('none', 'Covered by Acme MDM')
    }

    It 'is not drawn without the facts, and says why' {
        $d = & $script:App @{} @{ platforms = @('iOS') }
        $d.Contains('appProtection') | Should -BeFalse
        & $script:Why $d 'App Protection by Platform' | Should -Be '09-intune-app-protection-settings.json, 09-intune-app-protection-threat.json and 09-intune-app-protection-device-conditions.json were not collected (the Intune collector).'
        $mtdOnly = & $script:App @{ mtdConnectorIos = $null; mtdConnectorAndroid = $null } @{ platforms = @('iOS') } @{} @{ '09-intune-app-protection-settings' = '[]'; '09-intune-app-protection-threat' = '[]'; '09-intune-app-protection-device-conditions' = '[]' }
        $mtdOnly.Contains('appProtection') | Should -BeFalse -Because 'the connector alone is not an app protection policy'
        & $script:Why $mtdOnly 'App Protection by Platform' | Should -Be 'the app protection checks have no answer in this run; Run Health and the checks say why.'
    }

    It 'is drawn as a grid in the Endpoint charts and tabled in report.md, each cell as its check judged it' {
        $ev = & $script:Folder @{
            '09-intune-config-profiles-settings-catalog' = '[]'
            '09-intune-app-protection-settings'          = '[ { "Id": "i1", "DisplayName": "Zorblax phones", "Platform": "ios", "IsAssigned": true, "PinRequired": true, "SimplePinBlocked": true, "MinimumPinLength": 6, "MaximumPinRetries": 5, "AllowedOutboundDataTransferDestinations": "managedApps", "AllowedOutboundClipboardSharingLevel": "managedAppsWithPasteIn", "SaveAsBlocked": true, "DataBackupBlocked": true, "AppDataEncryptionType": "whenDeviceLocked", "MinimumRequiredOsVersion": "17.0", "MinimumRequiredAppVersion": "1.0", "PeriodOfflineBeforeAccessCheck": "PT12H", "PeriodOfflineBeforeWipeIsEnforced": "P90D" } ]'
            '09-intune-app-protection-threat'            = '[ { "Id": "i1", "DisplayName": "Zorblax phones", "Platform": "ios", "IsAssigned": true, "MaximumAllowedDeviceThreatLevel": "low", "MobileThreatDefenseRemediationAction": "block" } ]'
        }
        @{ version = 1; licenses = @('Intune'); platforms = @('iOS') } | ConvertTo-Json | Set-Content (Join-Path $ev 'profile.json')
        $null = New-PostureReport -Evidence $ev -ProfilePath (Join-Path $ev 'profile.json') -OutputPath (Join-Path $ev 'out') 6>$null
        $html = Get-Content -Raw (Join-Path $ev 'out' 'report.html'); $md = Get-Content -Raw (Join-Path $ev 'out' 'report.md')
        $card = & $script:Card $html 'App Protection by Platform'
        $card | Should -Match '<th scope="row">iOS</th>'
        $card | Should -Not -Match 'Zorblax'
        [regex]::Match($html, '<span class="area-name">Endpoint</span>.*?</details>', 'Singleline').Value | Should -Match '<h4>App Protection by Platform</h4>' -Because 'it is one of the Endpoint charts'
        $md | Should -Match '### App protection by platform'
        # The threat level holds, but without the connector file EP-061 has no answer, so its cell is not read.
        $md | Should -Match '\| iOS \| Met \| Met \| Met \| not read \| not read \|  \|'
    }
}

Describe 'Defender plans' {
    BeforeAll {
        $script:Az = @{
            'az-01-subscriptions'      = '[ { "SubscriptionId": "s1", "Name": "Zorblax Prod", "State": "Enabled", "DetailRead": true }, { "SubscriptionId": "s2", "Name": "Quuxly Test", "State": "Enabled", "DetailRead": true }, { "SubscriptionId": "s3", "Name": "Unread", "State": "Enabled", "DetailRead": false }, { "SubscriptionId": "s4", "Name": "Old", "State": "Warned", "DetailRead": false } ]'
            'az-02-defender-pricings'  = '[ { "SubscriptionId": "s1", "Plan": "VirtualMachines", "Tier": "Standard" }, { "SubscriptionId": "s2", "Plan": "VirtualMachines", "Tier": "Free" }, { "SubscriptionId": "s1", "Plan": "KeyVaults", "Tier": "Free" }, { "SubscriptionId": "s2", "Plan": "KeyVaults", "Tier": null }, { "SubscriptionId": "s1", "Plan": "Arm", "Tier": "Standard" }, { "SubscriptionId": "s1", "Plan": "CloudPosture", "Tier": "Standard" }, { "SubscriptionId": "s1", "Plan": "StorageAccounts", "Tier": "Free" }, { "SubscriptionId": "s2", "Plan": "StorageAccounts", "Tier": "Free" }, { "SubscriptionId": "s1", "Plan": "AI", "Tier": "Free" } ]'
            'az-06-resources-by-type'  = '[ { "SubscriptionId": "s1", "Type": "microsoft.keyvault/vaults", "Count": 2 }, { "SubscriptionId": "s2", "Type": "microsoft.compute/virtualmachines", "Count": 5 }, { "SubscriptionId": "s1", "Type": "microsoft.compute/virtualmachines", "Count": 1 }, { "SubscriptionId": "s2", "Type": "microsoft.keyvault/vaults", "Count": 1 } ]'
            'az-06-ai-accounts-by-kind' = '[ { "SubscriptionId": "s1", "Kind": "OpenAI", "Count": 3 }, { "SubscriptionId": "s1", "Kind": "SpeechServices", "Count": 4 } ]'
        }
        $script:AzFacts = { param([hashtable] $Files) InModuleScope TenantKeep.Posture -Parameters @{ Ev = (& $script:Folder $Files) } { param($Ev) Clear-PostureEvidenceCache; (Get-PostureAzureFact -Evidence $Ev -OrgProfile @{} -Thresholds @{}).facts } }
        $script:Plan = { param($T, [string] $Plan) $p = @($T.rows | Where-Object plan -eq $Plan)[0]; "$($p.on)/$($p.gap)/$($p.none)/$($p.unread)" }
    }

    It 'counts each plan on, off with something to protect, off with nothing, and not read' {
        $t = (& $script:AzFacts $script:Az).defenderPlanTally
        & $script:Plan $t 'VirtualMachines' | Should -Be '1/1/0/1'
        & $script:Plan $t 'StorageAccounts' | Should -Be '0/0/2/1'
        & $script:Plan $t 'AI' | Should -Be '0/1/1/1'
        & $script:Plan $t 'Containers' | Should -Be '0/0/2/1' -Because 'every row says its plan, so one with no row is off, and nothing there needs it'
        & $script:Plan $t 'KeyVaults' | Should -Be '0/1/0/2' -Because 's2''s row has no tier'
        $t.notEnabled | Should -Be 1
        @($t.worst | ForEach-Object { "$($_.name)=$($_.gaps)" }) -join ';' | Should -Match '^Quuxly Test.*=3;Zorblax Prod.*=2$'
        $t.aiKinds['OpenAI'] | Should -Be 3
    }

    It 'never counts a plan as a gap when what it protects was not read' {
        $f = $script:Az.Clone(); $f.Remove('az-06-resources-by-type'); $f.Remove('az-06-ai-accounts-by-kind')
        $t = (& $script:AzFacts $f).defenderPlanTally
        & $script:Plan $t 'VirtualMachines' | Should -Be '1/0/0/2'
        & $script:Plan $t 'AI' | Should -Be '0/0/0/3'
        $null -eq $t.aiKinds | Should -BeTrue
        $f = $script:Az.Clone(); $f['az-02-defender-pricings'] = '[ { "SubscriptionId": "s1", "Plan": "Arm", "Tier": "Standard" } ]'
        $t = (& $script:AzFacts $f).defenderPlanTally
        & $script:Plan $t 'Arm' | Should -Be '1/1/0/1' -Because 'in a whole list, a plan with no row is off, as AZ-003 reads it'
    }

    It 'draws a bar per plan and the ten worst subscriptions, and hides their names in a copy to share' {
        $d = & $script:Data @{} @{ azure = (& $script:AzFacts $script:Az) }
        $d.defenderPlans.takeaway | Should -Match '^\d+ gaps'
        $d.defenderPlans.takeaway | Should -Match '1 of 3 enabled subscriptions was not read in detail'
        $d.defenderPlans.note | Should -Match '1 subscription is not Enabled'
        (@($d.defenderPlans.rows | Where-Object plan -eq 'AI')[0]).label | Should -Match 'OpenAI 3'
        $ev = & $script:Folder $script:Az
        $r = & $script:Render $ev -Redact
        $card = & $script:Card $r.html 'Defender Plans Against What They Protect'
        $card | Should -Match 'Servers'
        $card | Should -Match 'Zorblax Prod'
        $card | Should -Match 'print-only">On 1, Off with something to protect 1, Off, nothing to protect 0, Not read 1<'
        $r.md | Should -Match '### Defender plans'
        $shown = & $script:Card $r.shareHtml 'Defender Plans Against What They Protect'
        $shown | Should -Match 'subscription-00\d|object-0'
        $shown | Should -Not -Match 'Zorblax|Quuxly'
        [regex]::Match($r.shareMd, '### Defender plans.*?\n### ', 'Singleline').Value | Should -Not -Match 'Zorblax|Quuxly'
        & $script:Why (& $script:Data @{}) 'Defender Plans Against What They Protect' | Should -Be 'az-01-subscriptions.json and az-02-defender-pricings.json were not collected (the Azure collector).'
        $some = $script:Az.Clone(); $some.Remove('az-01-subscriptions')
        & $script:Why (& $script:Data $some) 'Defender Plans Against What They Protect' | Should -Be 'az-01-subscriptions.json was not collected (the Azure collector).'
        & $script:Why (& $script:Data $script:Az) 'Defender Plans Against What They Protect' | Should -Be 'the Azure checks have no answer in this run; Run Health and the checks say why.'
    }

    It 'shows a plan another product covers as covered' {
        $c = [ordered]@{ defenderPlans = [ordered]@{ rows = @([ordered]@{ plan = 'CloudPosture'; label = 'CSPM'; check = 'AZ-051'; gap = 2; segment = @(@{ label = 'Off with something to protect'; value = 2; tone = 'err' }) }) } }
        InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) Set-PostureChartCovered -Chart $C -Result @([ordered]@{ id = 'AZ-051'; status = 'coveredBy'; coveredBy = 'cspm:Acme'; reason = 'r' }) }
        $c.defenderPlans.rows[0].label | Should -Be 'CSPM (covered by Acme)'
        $c.defenderPlans.rows[0].segment[0].tone | Should -Be 'na'
    }
}

Describe 'Data protection by workload' {
    BeforeAll {
        $script:Pv = @{
            'pv-02-dlp-policies'       = '[ { "Name": "Zorblax DLP", "Enabled": true, "Mode": "Enable", "Workload": "", "ExchangeLocation": ["All"], "SharePointLocation": [{"Name": "https://x/sites/a"}], "OneDriveLocation": [], "TeamsLocation": [] }, { "Enabled": true, "Mode": "TestWithNotifications", "Workload": "", "ExchangeLocation": ["All"], "SharePointLocation": [], "OneDriveLocation": ["All"], "TeamsLocation": [] } ]'
            'pv-01-autolabel-policies' = '[]'
            'pv-03-retention-policies' = '[ { "Enabled": false, "Mode": "Enforce", "ExchangeLocation": ["All"], "SharePointLocation": [], "OneDriveLocation": [], "TeamsChatLocation": [], "TeamsChannelLocation": [] }, { "Enabled": true, "Mode": "Enforce", "ExchangeLocation": [], "SharePointLocation": [{"Name":"All"}], "OneDriveLocation": [], "TeamsChatLocation": ["All"], "TeamsChannelLocation": [] } ]'
        }
        $script:Say6 = { param($Chart, [string] $Label) $r = & $script:Row $Chart $Label; 'DLP', 'AutoLabelling', 'Retention' | ForEach-Object { "$($r.cells[$_].state):$($r.cells[$_].text)" } }
    }

    It 'says enforced, only simulated, some or none for each workload, and a location that is not there is not read' {
        $c = (& $script:Data $script:Pv).dataProtection
        & $script:Say6 $c 'Exchange' | Should -Be @('on:1 enforced', 'off:None', 'off:None')
        & $script:Say6 $c 'SharePoint' | Should -Be @('partly:1 enforced, some', 'off:None', 'on:1 enforced')
        & $script:Say6 $c 'OneDrive' | Should -Be @('partly:1 simulated', 'off:None', 'off:None')
        & $script:Say6 $c 'Teams' | Should -Be @('off:None', 'none:Does not apply', 'partly:1 enforced, some') -Because 'chats are kept and channels are not'
        & $script:Say6 $c 'Devices' | Should -Be @('unread:', 'none:Does not apply', 'none:Does not apply') -Because 'no policy carries the field'
    }

    It 'reads a missing file, a policy that does not say and a policy named only by its workload' {
        $d = & $script:Data @{ 'pv-02-dlp-policies' = '[ { "Workload": "Teams", "Enabled": true, "Mode": "Enable", "ExchangeLocation": [], "SharePointLocation": [] }, { "ExchangeLocation": ["All"], "Workload": "Exchange" } ]' }
        & $script:Say6 $d.dataProtection 'Teams' | Should -Be @('partly:1 enforced, some', 'none:Does not apply', 'unread:')
        (& $script:Row $d.dataProtection 'Exchange').cells.DLP.state | Should -Be 'unread' -Because 'the policy does not say whether it is on'
        (& $script:Row $d.dataProtection 'SharePoint').cells.DLP.state | Should -Be 'unread' -Because 'the second policy does not carry the location'
        (& $script:Row (& $script:Data @{ 'pv-02-dlp-policies' = '[]' }).dataProtection 'SharePoint').cells.DLP.state | Should -Be 'off' -Because 'a list read and empty is none'
        & $script:Why (& $script:Data @{}) 'Data Protection by Workload' | Should -Match 'pv-02-dlp-policies\.json'
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = 'pv-02-dlp-policies'; collector = 'Purview'; step = 'x'; why = 'y' }) }
        (& $script:Row (& $script:Data $script:Pv).dataProtection 'Teams').cells.DLP.state | Should -Be 'unread' -Because 'a list read in part says nothing about what it lacks'
    }

    It 'shows a product the profile names, and is drawn and tabled without a policy name' {
        $c = & $script:Data $script:Pv
        InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) Set-PostureChartCovered -Chart $C -Result @([ordered]@{ id = 'PV-005'; status = 'coveredBy'; coveredBy = 'dlp:Acme'; reason = 'r' }) }
        @((& $script:Row $c.dataProtection 'Teams').cells.DLP.state, (& $script:Row $c.dataProtection 'Teams').cells.DLP.text) | Should -Be @('none', 'Covered by Acme')
        (& $script:Row $c.dataProtection 'Exchange').cells.DLP.state | Should -Be 'on' -Because 'what is there is still there'
        $r = & $script:Render (& $script:Folder $script:Pv)
        $card = & $script:Card $r.html 'Data Protection by Workload'
        $card | Should -Match '<th scope="row">SharePoint</th>'
        $card | Should -Not -Match 'Zorblax'
        $r.md | Should -Match '\| SharePoint \| 1 enforced, some \| None \| 1 enforced \|'
    }
}

Describe 'What lapses next' {
    BeforeAll {
        $script:Lapse = @{
            'collection'            = '{ "timestampUtc": "2026-11-01T00:00:00Z" }'
            '01-federation-settings' = '[ { "Domain": "zorblax.example", "SigningCertificateExpiry": "2026-11-20T00:00:00Z", "NextSigningCertificateExpiry": null, "SigningCertificateRead": true }, { "Domain": "quuxly.example", "SigningCertificateExpiry": null, "SigningCertificateRead": false } ]'
            '09-apple-push-cert'    = '{ "Present": true, "ExpirationDateTime": "2026-10-20T00:00:00Z" }'
            '09-apple-vpp-tokens'   = '[ { "DisplayName": "Zorblax Apps", "ExpirationDateTime": "2027-01-15T00:00:00Z" }, { "DisplayName": "Far", "ExpirationDateTime": "2028-01-15T00:00:00Z" } ]'
            '01-subscriptions'      = '[ { "SkuPartNumber": "SPE_E5", "Status": "Enabled", "IsTrial": false, "NextLifecycleDateTime": "2026-12-01T00:00:00Z" }, { "SkuPartNumber": "TRIAL", "Status": "Enabled", "IsTrial": true, "NextLifecycleDateTime": "2026-11-10T00:00:00Z" }, { "SkuPartNumber": "GONE", "Status": "Deleted", "NextLifecycleDateTime": "2026-11-10T00:00:00Z" } ]'
            '12-message-center'     = '[ { "Title": "Retire it", "ActionRequiredByDateTime": "2026-12-06T00:00:00Z" } ]'
        }
    }

    It 'lists what lapses in 180 days soonest first, what is past due, and what has no date' {
        $c = (& $script:Data $script:Lapse).lapses
        @($c.items | ForEach-Object { "$($_.kind)|$($_.label)|$($_.date)|$($_.days)" }) | Should -Be @(
            'Apple push certificate|Apple push certificate|2026-10-20|-12', 'Subscription|TRIAL|2026-11-10|9', 'Federation certificate|zorblax.example|2026-11-20|19'
            'Subscription|SPE_E5|2026-12-01|30', 'Message Center|Retire it|2026-12-06|35', 'Apple app token|Zorblax Apps|2027-01-15|75')
        @($c.items | Where-Object label -eq 'SPE_E5')[0].note | Should -Match 'next change of state, the renewal where it renews by itself'
        @($c.items | Where-Object label -eq 'TRIAL')[0].note | Should -Be 'trial ends'
        @($c.undated | ForEach-Object { "$($_.kind)|$($_.label)" }) | Should -Be @('Federation certificate|quuxly.example')
        $c.takeaway | Should -Be 'At least 1 is past due, and at least 4 more lapse or fall due in the next 180 days, at least 2 of them within 30. 1 has no known date. Not read: Apple enrolment token, Application secrets and certificates, SAML signing certificates. Measured from 2026-11-01, when the evidence was collected. A paid subscription''s date is its renewal or next change of state, and is not counted.'
        @($c.lanes | Where-Object { -not $_.read } | ForEach-Object { $_.kind }) | Should -Be @('Apple enrolment token', 'Application secrets and certificates', 'SAML signing certificates')
    }

    It 'draws application credentials by month from the collector''s tally, and never from the list' {
        $f = $script:Lapse.Clone()
        $f['09-apple-ade-tokens'] = '[]'
        $f['10-app-registrations-summary'] = '{ "Applications": 5, "CredentialsNotRead": 0, "Credentials": 9, "Expired": 4, "Undated": 1, "Later": 1, "DueByDay": { "2026-11-20": 2, "2027-04-30": 1, "2027-05-01": 1 } }'
        $f['10-service-principals-summary'] = '{ "ServicePrincipals": 3, "CredentialsNotRead": 0, "SamlCertificates": 1, "SamlExpired": 1, "SamlUndated": 0, "SamlLater": 0, "SamlDueByDay": { "2026-12-05": 1 } }'
        $c = (& $script:Data $f).lapses
        $app = @($c.lanes | Where-Object kind -eq 'Application secrets and certificates')[0]
        @($app.months | ForEach-Object { "$($_.month)=$($_.count)" }) | Should -Be @('2026-11=2', '2027-04=1') -Because 'the hundred and eightieth day is 2027-04-30, and the next one is past it'
        $app.expired | Should -Be 4
        @(@($c.lanes | Where-Object kind -eq 'SAML signing certificates')[0].months | ForEach-Object { "$($_.month)=$($_.count)" }) | Should -Be @('2026-12=1')
        $c.undatedCredentials | Should -Be 1
        $c.takeaway | Should -Match '^1 is past due, and 8 more lapse or fall due in the next 180 days, 4 of them within 30; 4 of them are application credentials or SAML certificates\. 5 application credentials or SAML certificates have already expired and are still listed; one may have been replaced long ago, so none is counted as past due\.'
        $c.takeaway | Should -Not -Match 'At least|Not read'
        (InModuleScope TenantKeep.Posture { (Get-Command Get-PostureLapseChart).Definition }) | Should -Not -Match "'10-app-registrations'|'10-service-principals'"
        $f['10-app-registrations-summary'] = '{ "Applications": 5, "DueByDay": { "2026-11-20": null } }'
        $c = (& $script:Data $f).lapses
        $app = @($c.lanes | Where-Object kind -eq 'Application secrets and certificates')[0]
        @(($null -eq $app.expired), ($null -eq $app.undated), ($null -eq $app.months[0].count)) | Should -Be @($true, $true, $true)
        $c.takeaway | Should -Match '^At least 1 is past due, and at least'
        $c.takeaway | Should -Match 'How many application secrets and certificates have already expired was not read\.'
        $null -eq $c.undatedCredentials | Should -BeTrue
        InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) Get-PostureLapseNote -Chart $C } | Should -Match 'How many application credentials have no date was not read\.'
        InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) ConvertTo-PostureLapseStrip -Chart $C } | Should -Match '>expired not read</text>'
        $f['10-app-registrations-summary'] = '{ "Applications": 5 }'
        @((& $script:Data $f).lapses.lanes | Where-Object kind -eq 'Application secrets and certificates')[0].read | Should -BeFalse
    }

    It 'says at least wherever applications came without their credentials' {
        $f = $script:Lapse.Clone(); $f['09-apple-ade-tokens'] = '[]'
        $f['10-app-registrations-summary'] = '{ "Applications": 5, "CredentialsNotRead": 2, "Credentials": 5, "Expired": 1, "Undated": 1, "Later": 1, "DueByDay": { "2026-11-20": 2 } }'
        $f['10-service-principals-summary'] = '{ "ServicePrincipals": 3, "CredentialsNotRead": 1, "SamlCertificates": 0, "SamlExpired": 0, "SamlUndated": 0, "SamlLater": 0, "SamlDueByDay": {} }'
        $c = (& $script:Data $f).lapses
        $c.takeaway | Should -Match '^At least 1 is past due, and at least \d+ more lapse'
        $c.takeaway | Should -Match 'at least 2 of them are application credentials or SAML certificates\. At least 1 application credential or SAML certificate has already expired'
        $c.takeaway | Should -Match '2 app registrations and 1 service principal came without all their secrets and certificates, which are in no count here\.'
        $r = & $script:Render (& $script:Folder $f)
        $card = & $script:Card $r.html 'What Lapses Next'
        $card | Should -Match '<title>Application secrets and certificates, 2026-11: at least 2</title>'
        $card | Should -Match '>2\+</text>'
        $card | Should -Match '>1\+ expired</text>'
        $card | Should -Match '>not all read</text>' -Because 'no SAML certificate seen to have expired is not none'
        $card | Should -Match '>none read in 180 days</text>'
        $card | Should -Match 'SAML signing certificates none read'
        $card | Should -Match 'At least 1 application credential\(s\) have no date\.'
        $r.md | Should -Match '\| at least 2 in the month \| Application secrets and certificates \|'
        # No credential seen without a date is not none either, and a summary that does not say is not a full one.
        $f['10-app-registrations-summary'] = '{ "Applications": 5, "Credentials": 2, "Expired": 0, "Undated": 0, "Later": 0, "DueByDay": { "2026-11-20": 2 } }'
        $c = (& $script:Data $f).lapses
        $c.takeaway | Should -Match 'at least 2 of them are application credentials'
        $c.takeaway | Should -Match '1 service principal came without all its secrets and certificates, which are in no count here\. Whether every app registration came with its secrets and certificates is not known\.'
        InModuleScope TenantKeep.Posture -Parameters @{ C = $c } { param($C) Get-PostureLapseNote -Chart $C } | Should -Match 'Whether other application credentials have no date was not read\.'
    }

    It 'draws the strip with a shape per kind, words for every mark, and hides the tenant''s names in a copy to share' {
        $ev = & $script:Folder $script:Lapse
        $r = & $script:Render $ev -Redact
        $card = & $script:Card $r.html 'What Lapses Next'
        $card | Should -Match 'class="lapse"'
        $card | Should -Match '<title>Federation certificate, zorblax\.example: 2026-11-20, in 19 days</title>'
        $card | Should -Match '<text class="lane-note"[^>]*>not read</text>'
        $card | Should -Match '<th>Date</th>'
        $card | Should -Match 'Date not known: Federation certificate quuxly\.example'
        ([regex]::Matches($card, '<path class="lm k(\d)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique).Count | Should -BeGreaterThan 3 -Because 'colour is never the only way to tell a kind'
        $r.md | Should -Match '\| 2026-11-20 \| 19 \| zorblax\.example \| Federation certificate \|'
        $shown = & $script:Card $r.shareHtml 'What Lapses Next'
        $shown | Should -Match 'TRIAL'
        $shown | Should -Match 'Retire it' -Because 'Microsoft''s words are nobody''s secret'
        $shown | Should -Not -Match 'zorblax|Zorblax|quuxly'
        [regex]::Match($r.shareMd, '### What lapses next.*?\n### ', 'Singleline').Value | Should -Not -Match '(?i)zorblax|quuxly'
        & $script:Why (& $script:Data @{}) 'What Lapses Next' | Should -Match '01-federation-settings\.json.*10-service-principals-summary\.json'
    }

    It 'says none is past due only when every lane was read, in report.md too' {
        $files = @{
            'collection' = '{ "timestampUtc": "2026-11-01T00:00:00Z" }'; '01-federation-settings' = '[]'; '09-apple-push-cert' = '{ "Present": false }'; '09-apple-vpp-tokens' = '[]'; '09-apple-ade-tokens' = '[]'; '01-subscriptions' = '[]'; '12-message-center' = '[]'
            '10-app-registrations-summary' = '{ "CredentialsNotRead": 0, "Expired": 2, "Undated": 0, "Later": 0, "DueByDay": {} }'; '10-service-principals-summary' = '{ "CredentialsNotRead": 0, "SamlExpired": 0, "SamlUndated": 0, "SamlLater": 0, "SamlDueByDay": {} }'
        }
        (& $script:Data $files).lapses.takeaway | Should -Match '^None is past due, and 0 more lapse or fall due in the next 180 days\. 2 application credentials or SAML certificates have already expired'
        $files.Remove('01-subscriptions'); $files.Remove('10-service-principals-summary')
        $want = '^None of what was read is past due, and at least 0 more lapse or fall due in the next 180 days\..*Not read: Subscription, SAML signing certificates\.'
        (& $script:Data $files).lapses.takeaway | Should -Match $want
        [regex]::Match((& $script:Render (& $script:Folder $files)).md, '### What lapses next\s+(.*?)\n').Groups[1].Value | Should -Match $want
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '12-message-center'; collector = 'Entra'; step = 'x'; why = 'y' }) }
        (& $script:Data $files).lapses.takeaway | Should -Match 'Not read: Subscription, Message Center \(read in part\), SAML signing certificates\.'
    }
}

Describe 'The public references' {
    BeforeAll {
        $script:Cat = @{
            checks     = @(
                @{ id = 'A-1'; frameworks = @{ 'cisa-scuba' = 'MS.AAD.1.1v1' } }, @{ id = 'A-2'; frameworks = @{ 'cisa-scuba' = 'MS.AAD.1.1v1' } }, @{ id = 'A-3'; frameworks = @{ 'cisa-scuba' = 'MS.AAD.2.1v1' } }
                @{ id = 'A-4'; frameworks = @{ 'cisa-scuba' = 'MS.AAD.3.1v1' } }, @{ id = 'A-5'; frameworks = @{ 'cisa-scuba' = 'MS.EXO.1.1v1' } }, @{ id = 'A-6'; frameworks = @{ 'cisa-scuba' = 'MS.EXO.2.1v1' } }, @{ id = 'A-7'; frameworks = @{ 'cisa-scuba' = 'MS.EXO.3.1v1' } }
            )
            references = [ordered]@{ 'cisa-scuba' = @{ name = 'cisa-scuba'; title = 'CISA SCuBA'; version = 'v9'; source = ''; checkKeys = @{ framework = 'cisa-scuba'; reference = 'scuba' }
                    items = [ordered]@{ 'MS.AAD.1.1v1' = 'a'; 'MS.AAD.2.1v1' = 'b'; 'MS.AAD.3.1v1' = 'c'; 'MS.AAD.4.1v1' = 'd'; 'MS.EXO.1.1v1' = 'e'; 'MS.EXO.2.1v1' = 'f'; 'MS.EXO.3.1v1' = 'g' }
                    notCovered = [ordered]@{ 'MS.AAD.4.1v1' = @{ reason = 'noReadApi'; note = 'n' } }
                }
            }
        }
        $script:Standing = { param($Results) InModuleScope TenantKeep.Posture -Parameters @{ C = $script:Cat; R = $Results } { param($C, $R) Get-PostureReferenceStanding -Catalog $C -Result $R } }
        $script:Parts = { param($Group) @($Group.segment | Where-Object { $_.value } | ForEach-Object { "$($_.label)=$($_.value)" }) }
    }

    It 'judges an item by every check that names it, and always counts the items no check judges' {
        $s = @(& $script:Standing @(@{ id = 'A-1'; status = 'pass' }, @{ id = 'A-2'; status = 'fail' }, @{ id = 'A-3'; status = 'notEvaluated' }, @{ id = 'A-5'; status = 'coveredBy' }, @{ id = 'A-6'; status = 'acceptedRisk' }, @{ id = 'A-7'; status = 'notApplicable' }))
        @($s.Count, $s[0].groups.Count) | Should -Be @(1, 2)
        $aad = @($s[0].groups)[0]; $exo = @($s[0].groups)[1]
        @($aad.label, $aad.total) | Should -Be @('Entra ID', 4)
        & $script:Parts $aad | Should -Be @('Fail=1', 'No answer=2', 'No check here=1') -Because 'a check that was not run has no answer'
        & $script:Parts $exo | Should -Be @('Accepted risk=1', 'Covered by another product=1', 'Not applicable=1')
        $s[0].why | Should -Match '1 with no API to read it'
        @($aad.segment | Where-Object label -eq 'No check here')[0].tone | Should -Be 'nocheck'
    }

    It 'takes one without an answer over a pass, and a pass over one that does not apply' {
        $s = @(& $script:Standing @(@{ id = 'A-1'; status = 'pass' }, @{ id = 'A-2'; status = 'notEvaluated' }, @{ id = 'A-3'; status = 'pass' }, @{ id = 'A-4'; status = 'notApplicable' }))
        & $script:Parts @($s[0].groups)[0] | Should -Be @('Pass=1', 'No answer=1', 'Not applicable=1', 'No check here=1')
    }

    It 'groups SCuBA by product and Maester by family, and says it is not the reference''s own result' {
        $r = & $script:Render (& $script:Folder @{ '06-users-summary' = '{ "Members": 1 }' })
        foreach ($t in 'CISA SCuBA baselines for Microsoft 365', 'Maester tests', 'Microsoft Zero Trust Assessment') { $r.html | Should -Match "<h4>Where This Run Stands: $t" }
        $card = & $script:Card $r.html 'Where This Run Stands: CISA SCuBA baselines for Microsoft 365[^<]*'
        $card | Should -Match 'not the reference.+s own result'
        $card | Should -Match 'Security Suite'
        $card | Should -Match 't-nocheck'
        $card | Should -Not -Match '(?i)score|grade'
        & $script:Card $r.html 'Where This Run Stands: Maester tests[^<]*' | Should -Match 'ORCA.*EIDSCA|EIDSCA.*ORCA'
        $r.md | Should -Match '### Where this run stands against public references'
    }
}

Describe 'Names in a copy made to share' {
    It 'gives one name one placeholder wherever a chart holds it, and no placeholder to two names' {
        $chart = [ordered]@{
            azureSecureScore = [ordered]@{ item = @([ordered]@{ label = 'Quuxly Test'; value = 1; tone = 'c1' }, [ordered]@{ label = 'Zorblax Prod'; value = 2; tone = 'c1' }) }
            defenderPlans    = [ordered]@{ worst = @([ordered]@{ name = 'Zorblax Prod'; gaps = 2; plans = 'x' }, [ordered]@{ name = 'Third'; gaps = 1; plans = 'y' }) }
            lapses           = [ordered]@{ items = @([ordered]@{ kind = 'Federation certificate'; label = 'zorblax.example'; own = $true }, [ordered]@{ kind = 'Federation certificate'; label = 'zorblax.example'; own = $true }, [ordered]@{ kind = 'Apple app token'; label = 'Zorblax Apps'; own = $true }, [ordered]@{ kind = 'Subscription'; label = 'SPE_E5'; own = $false }); undated = @([ordered]@{ kind = 'Federation certificate'; label = 'quuxly.example'; own = $true }, [ordered]@{ kind = 'Apple enrolment token'; label = 'Zorblax ADE'; own = $true }) }
        }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ C = $chart } { param($C) ConvertTo-PostureRedactedReport -Report @{ charts = $C; results = @(); catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; appendix = @{ profileAnswers = @{ partnerDomains = @('partner.example') } } } }
        $x = $r.report.charts
        @($x.azureSecureScore.item.label) | Should -Be @('subscription-001', 'subscription-002')
        @($x.defenderPlans.worst.name) | Should -Be @('subscription-002', 'subscription-003')
        @($x.lapses.items.label) | Should -Be @('domain-002', 'domain-002', 'token-001', 'SPE_E5') -Because 'the partner domain of the profile is domain-001'
        @($x.lapses.undated.label) | Should -Be @('domain-003', 'token-002')
        @($r.key.Placeholder | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
        @($r.key | Where-Object Placeholder -eq 'domain-002').Value | Should -Be 'zorblax.example'
    }

    It 'names a subscription the same in both Azure charts' {
        $f = $script:Az.Clone(); $f['az-02-secure-scores'] = '[ { "SubscriptionId": "s1", "Percentage": 0.5 }, { "SubscriptionId": "s2", "Percentage": 0.4 } ]'
        $d = & $script:Data $f @{ azure = (& $script:AzFacts $f) }
        @($d.defenderPlans.worst.name | Sort-Object) | Should -Be @($d.azureSecureScore.item.label | Sort-Object)
        $two = $script:Az.Clone(); $two['az-01-subscriptions'] = $two['az-01-subscriptions'] -replace 'Quuxly Test', 'Zorblax Prod'
        @((& $script:AzFacts $two).defenderPlanTally.worst.name | Sort-Object) | Should -Be @('Zorblax Prod (s1)', 'Zorblax Prod (s2)') -Because 'two with one name are told apart by their ids'
    }
}

Describe 'New marks' {
    It 'paints each with enough contrast on the card in both themes' {
        $light = [regex]::Match($script:Css, '(?s)^.*?:root \{(.*?)\n\}').Groups[1].Value
        $dark = [regex]::Match($script:Css, '(?s)@media screen and \(prefers-color-scheme: dark\) \{\s*:root \{(.*?)\n  \}').Groups[1].Value
        $lum = { param([string] $Hex) $v = @(0, 2, 4 | ForEach-Object { $x = [Convert]::ToInt32($Hex.Substring($_, 2), 16) / 255; if ($x -le 0.03928) { $x / 12.92 } else { [Math]::Pow(($x + 0.055) / 1.055, 2.4) } }); 0.2126 * $v[0] + 0.7152 * $v[1] + 0.0722 * $v[2] }
        $mark = @{ '\.seg\.t-nocheck[^{]*\{[^}]*outline: 1px solid var\(--(\w+)\)' = 3; '\.lapse \.lm \{[^}]*stroke: var\(--(\w+)\)' = 3; '\.lapse \.lane-note \{[^}]*fill: var\(--(\w+)\)' = 4.5; '\.lapse \.today \{[^}]*stroke: var\(--(\w+)\)' = 3 }
        foreach ($rule in $mark.get_Keys()) {
            $name = [regex]::Match($script:Css, $rule).Groups[1].Value
            $name | Should -Not -BeNullOrEmpty -Because $rule
            foreach ($theme in $light, $dark) {
                $a = & $lum ([regex]::Match($theme, "--$($name): #([0-9a-fA-F]{6})").Groups[1].Value); $b = & $lum ([regex]::Match($theme, '--card: #([0-9a-fA-F]{6})').Groups[1].Value)
                ([Math]::Max($a, $b) + 0.05) / ([Math]::Min($a, $b) + 0.05) | Should -BeGreaterOrEqual $mark[$rule] -Because $name
            }
        }
    }

    It 'keeps the words on the strip''s bands and blocks readable in both themes' {
        $light = [regex]::Match($script:Css, '(?s)^.*?:root \{(.*?)\n\}').Groups[1].Value
        $dark = [regex]::Match($script:Css, '(?s)@media screen and \(prefers-color-scheme: dark\) \{\s*:root \{(.*?)\n  \}').Groups[1].Value
        $lum = { param([string] $Hex) $v = @(0, 2, 4 | ForEach-Object { $x = [Convert]::ToInt32($Hex.Substring($_, 2), 16) / 255; if ($x -le 0.03928) { $x / 12.92 } else { [Math]::Pow(($x + 0.055) / 1.055, 2.4) } }); 0.2126 * $v[0] + 0.7152 * $v[1] + 0.0722 * $v[2] }
        $ink = { param([string] $Rule) [regex]::Match($script:Css, $Rule).Groups[1].Value }
        $note = & $ink '\.lapse \.lane-note \{[^}]*fill: var\(--([\w-]+)\)'
        $edge = & $ink '\.lapse \.lm \{[^}]*stroke: var\(--([\w-]+)\)'
        $past = & $ink '\.lapse \.past \{ fill: var\(--([\w-]+)\)'; $soon = & $ink '\.lapse \.band30 \{ fill: var\(--([\w-]+)\)'
        # The count on a month's block takes the block's own ink; on a block nobody read, the page's, on the card.
        $script:Css | Should -Match '\.lapse \.month-n \{[^}]*fill: var\(--ink\)'
        $script:Css | Should -Match '\.t-c1 \{ --ink: var\(--on-c1\); \}'
        $script:Css | Should -Match '\.t-unk \{ --ink: var\(--fg\); \}'
        $pairs = @(@($note, $past, 4.5), @($note, $soon, 4.5), @($note, 'card', 4.5), @('on-c1', 'c1', 4.5), @('fg', 'card', 4.5), @($edge, $past, 3), @($edge, $soon, 3))
        foreach ($theme in $light, $dark) {
            foreach ($p in $pairs) {
                $hex = @($p[0], $p[1] | ForEach-Object { [regex]::Match($theme, "--$($_): #([0-9a-fA-F]{6})").Groups[1].Value })
                $hex[0] | Should -Not -BeNullOrEmpty -Because $p[0]; $hex[1] | Should -Not -BeNullOrEmpty -Because $p[1]
                $a = & $lum $hex[0]; $b = & $lum $hex[1]
                ([Math]::Max($a, $b) + 0.05) / ([Math]::Min($a, $b) + 0.05) | Should -BeGreaterOrEqual $p[2] -Because "$($p[0]) on $($p[1])"
            }
        }
    }

    It 'leaves no unfilled command in a chart''s words' {
        $source = InModuleScope TenantKeep.Posture { 'Get-PostureIntuneCoverageChart', 'Get-PostureDefenderPlanChart', 'Get-PostureDataProtectionChart', 'Get-PostureLapseChart', 'Get-PostureReferenceStanding' | ForEach-Object { (Get-Command $_).Definition } }
        "$source" | Should -Not -Match 'Get-PostureResumeCommand|\{run\}'
    }
}
