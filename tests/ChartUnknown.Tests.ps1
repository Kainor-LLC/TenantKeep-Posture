# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# What a chart draws when the evidence does not say. An unknown has its own colour (the tone unk) and its own words;
# it is never a zero, and never red or green. A number on a chart is the number the page or the check gives.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test' } }
    $script:Css = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'templates' 'report.css')
    # The chart numbers for a made-up evidence folder: file name to the JSON in it.
    $script:Data = {
        param([hashtable] $Files, [hashtable] $Facts = @{}, [hashtable] $Threshold = @{})
        $ev = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $ev | Out-Null
        foreach ($n in $Files.get_Keys()) { Set-Content -LiteralPath (Join-Path $ev "$n.json") -Value $Files[$n] }
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; F = $Facts; T = $Threshold } {
            param($Ev, $F, $T)
            Clear-PostureEvidenceCache
            $a = @{ Evidence = $Ev; DomainFacts = $F }
            if ($T.get_Count()) { $a.Threshold = $T }
            Get-PostureChartData @a
        }
    }
    $script:Say = { param($List) @($List | ForEach-Object { "$($_.label)=$(if ($null -eq $_.value) { 'not read' } else { $_.value })/$($_.tone)" }) }
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'Chart helpers draw an unknown as unknown' {
    It 'leaves a null out of a donut and of its total, and says so' {
        InModuleScope TenantKeep.Posture {
            $svg = ConvertTo-PostureDonutChart -Segment @(@{ label = 'On'; value = 4; tone = 'ok' }, @{ label = 'Off'; value = $null; tone = 'err' })
            $svg | Should -Match 'class="center-value">4\+<' -Because 'the total is of what was read'
            $svg | Should -Match 'Off <strong>not read</strong>'
            $svg | Should -Match 'Not read, and left out of the total: Off\.'
            $svg | Should -Match 'sw t-unk'
            $svg | Should -Not -Match 't-err' -Because 'an unknown never takes the colour of an answer'
            $svg | Should -Match '<td>Off</td><td>not read</td>'
            # A part of things that did not say is striped, as it is in the bars, so it is no plain grey answer.
            $striped = ConvertTo-PostureDonutChart -Segment @(@{ label = 'On'; value = 4; tone = 'ok' }, @{ label = 'Not reported'; value = 4; tone = 'unk' })
            $dash = @(([regex]::Match($striped, '<circle class="t-unk"[^>]*stroke-dasharray="([^"]+)"').Groups[1].Value -split ' '))
            $dash.Count | Should -BeGreaterThan 20
            $dash.Count % 2 | Should -Be 0
            [Math]::Abs(($dash | ForEach-Object { [double]$_ } | Measure-Object -Sum).Sum - 2 * [Math]::PI * 52) | Should -BeLessThan 0.5 -Because 'the stripes and the gap are one turn'
            @([regex]::Match($striped, '<circle class="t-ok"[^>]*stroke-dasharray="([^"]+)"').Groups[1].Value -split ' ').Count | Should -Be 2
            $none = ConvertTo-PostureDonutChart -Segment @(@{ label = 'On'; value = $null; tone = 'ok' }, @{ label = 'Off'; value = $null; tone = 'err' })
            $none | Should -Match 'class="center-value unread">not read<'
            $none | Should -Not -Match '>0<'
        }
    }

    It 'leaves a null out of a bar, with its name and words in the legend' {
        InModuleScope TenantKeep.Posture {
            $bar = ConvertTo-PostureBarChart -Segment @(@{ label = 'Block'; value = 3; tone = 'ok' }, @{ label = 'Audit'; value = $null; tone = 'warn' })
            ([regex]::Matches($bar, 'class="seg ')).Count | Should -Be 1
            $bar | Should -Match 'Block <strong>3</strong>' -Because 'on paper the words beside the bar are all there is for a narrow block'
            $bar | Should -Match 'Audit <strong>not read</strong>'
            $bar | Should -Match 'aria-label="[^"]*Audit not read'
            $bar | Should -Not -Match 't-warn'
            ConvertTo-PostureBarChart -Thin -Segment @(@{ label = 'On'; value = 2; tone = 'ok' }, @{ label = 'Off'; value = $null; tone = 'err' }) | Should -Match '<span class="print-only">On 2, Off not read</span>'
        }
    }

    It 'puts a null last among ranked bars, with no bar and the words at the tip' {
        InModuleScope TenantKeep.Posture {
            $r = ConvertTo-PostureRankedBarChart -ValueSuffix '%' -Item @(@{ label = 'A'; value = $null; tone = 'ok' }, @{ label = 'B'; value = 0; tone = 'err' })
            ([regex]::Matches($r, 'class="rbar-label">(\w+)<') | ForEach-Object { $_.Groups[1].Value }) | Should -Be @('B', 'A')
            $r | Should -Match '<span class="rbar-value unread">not read</span>'
            ([regex]::Matches($r, '<i class="t-')).Count | Should -Be 1
            $r | Should -Match 'not read</td>'
            $r | Should -Not -Match 'not read%'
        }
    }

    It 'leaves a gap in a line, and marks an unread cell of a heatmap' {
        InModuleScope TenantKeep.Posture {
            $l = ConvertTo-PostureLineChart -Point @(@{ label = 'a'; value = 1 }, @{ label = 'b'; value = 2 }, @{ label = 'c'; value = $null }, @{ label = 'd'; value = 4 }, @{ label = 'e'; value = $null })
            ([regex]::Matches($l, '<circle class="dot"')).Count | Should -Be 3
            ([regex]::Match($l, 'class="line" d="([^"]+)"').Groups[1].Value.ToCharArray() | Where-Object { $_ -eq 'M' }).Count | Should -Be 2 -Because 'the line starts again after the gap'
            $l | Should -Match 'class="end-label"[^>]*>not read<'
            $hm = ConvertTo-PostureHeatmap -Row 'R' -Column 'A', 'B' -Cell @{ 'R|A' = $null }
            $hm | Should -Match '<td class="hm unread"[^>]*title="R, A: not read"'
            $hm | Should -Match 'title="R, B: 0">0<' -Because 'a tally with no entry for a pair is none, and one with a null is unknown'
        }
    }

    It 'leaves a flow with no number out of a sankey and names it' {
        InModuleScope TenantKeep.Posture {
            $s = ConvertTo-PostureSankeyChart -Column @(, @(@{ id = 'a'; label = 'All'; tone = 'c1' }), @(@{ id = 'b'; label = 'Some'; tone = 'ok' }, @{ id = 'c'; label = 'Others'; tone = 'err' })) -Flow @(@{ from = 'a'; to = 'b'; value = 4 }, @{ from = 'a'; to = 'c'; value = $null })
            ([regex]::Matches($s, 'class="band')).Count | Should -Be 1
            $s | Should -Match 'Not read, and left out: All to Others\.'
        }
    }

    It 'draws a state grid: a word and a mark in every cell, and a cell nobody read as its own state' {
        InModuleScope TenantKeep.Posture {
            $g = ConvertTo-PostureStateGrid -Name 'Plans' -RowHeader 'Plan' -Column 'One', 'Two', 'Three', 'Four', 'Five' -Row @(
                @{ label = 'Servers <b>'; cells = @{ One = 'on'; Two = 'partly'; Three = 'off'; Four = 'none'; Five = 'unread' } }
                @{ label = 'Storage'; cells = @{ One = @{ state = 'off'; text = 'missing' }; Two = $null; Three = 'something new' } }
            )
            foreach ($w in 'On', 'Partly', 'Off', 'Nothing to protect') { $g | Should -Match ">$w</span>" }
            ([regex]::Matches($g, '>Not read</span>')).Count | Should -Be 5 -Because 'a cell that is not there, null, or of a state nobody knows is not read'
            ([regex]::Matches($g, 'sg-cell t-unk')).Count | Should -Be 5
            $g | Should -Match 'sg-cell t-err"><span class="status-dot t-err" aria-hidden="true">.</span><span>missing</span>'
            $g | Should -Not -Match '<b>'
            $g | Should -Match 'aria-label="Plans"'
        }
    }
}

Describe 'Chart numbers when the evidence does not say' {
    It 'never says a guest never signed in when sign-in activity was not read' {
        $guests = '[ { "Id": "1", "LastInteractiveSignIn": null }, { "Id": "2", "LastInteractiveSignIn": null } ]'
        foreach ($summary in '{ "Members": 1, "Guests": 2, "SignInActivityAvailable": false }', '{ "Members": 1, "Guests": 2 }', $null) {
            $files = @{ '06-users-guests' = $guests }; if ($summary) { $files['06-users-summary'] = $summary }
            $g = (& $script:Data $files).guestAge
            & $script:Say $g.item | Should -Be @('Not read=2/unk')
            $g.takeaway | Should -Be 'When the 2 guests last signed in was not read, so how many are inactive is not known.'
        }
        $d = & $script:Data @{ '06-users-summary' = '{ "SignInActivityAvailable": true }'; 'collection' = '{ "timestampUtc": "2026-11-01T00:00:00Z" }'; '06-users-guests' = '[ { "Id": "1", "LastInteractiveSignIn": "2026-10-25T00:00:00Z" }, { "Id": "2", "LastInteractiveSignIn": null }, { "Id": "3" }, { "Id": "4", "LastInteractiveSignIn": "0001-01-01T00:00:00Z" } ]' } @{ identity = @{ inactiveGuests = 1; guests = 4 } }
        & $script:Say $d.guestAge.item | Should -Be @('Last 30 days=1/c1', '31 to 90 days=0/c1', 'Over 90 days=0/warn', 'Never signed in=2/warn', 'Not read=1/unk')
        $d.guestAge.takeaway | Should -Match '^2 of the 3 guests whose sign-ins were read have no interactive sign-in in 90 days, or ever; 1 could not be read\. ID-012 counts 1 as inactive'
    }

    It 'reads a failed lookup as not read, in the inventory and on the email grid' {
        $ev = Join-Path $TestDrive 'mail'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[ { "DomainName": "a.example", "DomainType": "Authoritative" }, { "DomainName": "b.example", "DomainType": "Authoritative" }, { "DomainName": "c.example", "DomainType": "Authoritative" } ]' | Set-Content (Join-Path $ev 'exo-02-accepted-domains.json')
        '[ { "Domain": "a.example", "Enabled": true }, { "Domain": "b.example" } ]' | Set-Content (Join-Path $ev 'exo-02-dkim.json')
        '[ { "Domain": "a.example", "MX": "", "SPF": "", "DMARC": "", "MTASTS": "", "TLSRPT": "", "LookupFailed": "MX;SPF;DMARC;MTASTS" }, { "Domain": "b.example", "MX": "m", "SPF": "v=spf1 -all", "DMARC": "v=DMARC1; p=reject", "MTASTS": "" }, { "Domain": "c.example", "MX": "m", "SPF": "", "DMARC": "v=DMARC1; p=reject" } ]' | Set-Content (Join-Path $ev 'dns-01-mail-records.json')
        $rows = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache; @((Get-PostureInventory -Evidence $Ev) | Where-Object key -eq 'mail-domains').rows }
        @($rows[0].SPF, $rows[0].DMARC, $rows[0].'MTA-STS', $rows[0].MX) | Should -Be @('not read', 'not read', 'not read', 'not read')
        $rows[1].DKIM | Should -Be 'not read' -Because 'the row does not say whether signing is on'
        $rows[1].'MTA-STS' | Should -Be 'missing'
        $rows[2].DKIM | Should -Be 'no signing config' -Because 'the DKIM list was read and the domain is not in it, as EM-012 reads it'
        $rows[2].'MTA-STS' | Should -Be 'not read' -Because 'a record the row does not carry was not read'
        $rep = New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'mail-out') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' })
        $html | Should -Match '1 of 3 custom domain\(s\) short of DKIM on, SPF hard fail and DMARC at quarantine or reject; 2 not fully read\.'
        $row = [regex]::Match($html, '<tr><th scope="row">a\.example</th>.*?</tr>').Value
        $row | Should -Not -Match 't-err'
        ([regex]::Matches($row, 'sg-cell t-unk')).Count | Should -Be 3
    }

    It 'gives a key whose age was not read no colour and no zero, and takes the limits from the checks' {
        $t = @{ maxKrbtgtAgeDays = 400; maxSsoKeyAgeDays = 5 }
        $k = (& $script:Data @{} @{ hybrid = @{ krbtgtPasswordAgeDays = $null; seamlessSsoPresent = $true; seamlessSsoKeyAgeDays = 10 } } $t).keyAges
        & $script:Say $k.item | Should -Be @('krbtgt password=not read/unk', 'Seamless SSO key=10/err')
        $k.takeaway | Should -Be 'Days since each key was last changed. HY-014 allows 400 days for krbtgt; HY-028 allows 5 for the Seamless SSO key.'
        & $script:Say (& $script:Data @{} @{ hybrid = @{ krbtgtPasswordAgeDays = 300; seamlessSsoPresent = $false; seamlessSsoKeyAgeDays = $null } } $t).keyAges.item | Should -Be @('krbtgt password=300/ok') -Because 'a tenant without Seamless SSO has no such key'
        & $script:Say (& $script:Data @{} @{ hybrid = @{ krbtgtPasswordAgeDays = 300; seamlessSsoPresent = $null; seamlessSsoKeyAgeDays = $null } }).keyAges.item | Should -Be @('krbtgt password=300/c1', 'Seamless SSO key=not read/unk') -Because 'with no limit to hold it to, an age is neither good nor bad'
        # The report hands the chart the limits the checks judged by.
        $ev = Join-Path $TestDrive 'keys'; New-Item -ItemType Directory -Path $ev | Out-Null
        '{ "ForestName": "a.example" }' | Set-Content (Join-Path $ev 'ad-01-forest-domain.json')
        '{ "KrbtgtPasswordAgeDays": 200, "BuiltinAdministratorEnabled": false, "GuestEnabled": false }' | Set-Content (Join-Path $ev 'ad-04-builtin-accounts.json')
        $c = (New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'keys-out') -PassThru 6>$null).Report.charts
        & $script:Say $c.keyAges.item | Should -Be @('krbtgt password=200/err')
        $c.keyAges.takeaway | Should -Match 'HY-014 allows 180 days for krbtgt'
    }

    It 'keeps the AD findings a missing key file used to hide, and lists a count that was not read' {
        $a = (& $script:Data @{} @{ hybrid = @{ kerberoastableAccounts = $null; asrepRoastableAccounts = 0 } }).adExposure
        @($a.rows | ForEach-Object { "$($_.label)=$($_.value)" }) | Should -Be @('Kerberoastable accounts=', 'AS-REP roastable accounts=0')
        $a.takeaway | Should -Match '1 count was not read'
    }

    It 'splits a device that does not say from one that is not encrypted, and dates ages from the collection' {
        $d = & $script:Data @{
            'collection'                  = '{ "timestampUtc": "2026-01-31T00:00:00Z" }'
            '09-intune-managed-devices'   = '[ { "OperatingSystem": "Windows", "ComplianceState": "compliant", "IsEncrypted": true, "LastSyncDateTime": "2026-01-30T00:00:00Z", "ManagedDeviceOwnerType": "company" }, { "OperatingSystem": "Windows", "ComplianceState": "noncompliant", "IsEncrypted": false, "LastSyncDateTime": "2025-10-01T00:00:00Z", "ManagedDeviceOwnerType": "personal" }, { "OperatingSystem": "iOS", "ComplianceState": "unknown" } ]'
        }
        & $script:Say $d.encryption.segment | Should -Be @('Encrypted=1/ok', 'Not encrypted=1/err', 'Not reported=1/unk')
        $d.encryption.takeaway | Should -Be '50% of the 2 managed devices that say are encrypted; 1 does not say.'
        & $script:Say $d.checkIn.item | Should -Be @('Last 7 days=1/c1', '8 to 30 days=0/c1', '31 to 90 days=0/warn', 'Over 90 days=1/err', 'Not reported=1/unk') -Because 'a report built later says the same'
        $d.checkIn.takeaway | Should -Be '1 managed device(s) had not checked in for a month or more when they were read; 1 did not say.'
        ($d.tiles | Where-Object label -eq 'Managed devices').sub | Should -Be '50% compliant' -Because 'the headline divides by the devices with a known state, and one page has one number'
        $d.devices.takeaway | Should -Be '50% of the 2 managed devices with a known compliance state are compliant; 1 has no known state. 1 is personally owned; 1 does not say who owns it.'
    }

    It 'has one compliance number on the page' {
        $d = & $script:Data @{ '09-intune-summary-compliance' = '[ { "Name": "Windows, compliant", "Count": 2 }, { "Name": "Windows, inGracePeriod", "Count": 1 }, { "Name": "iOS, unknown", "Count": 5 } ]' }
        & $script:Say $d.compliance.segment | Should -Be @('Compliant=2/ok', 'Not compliant=0/err', 'In grace, conflict or error=1/warn', 'Not known=5/unk')
        $d.compliance.takeaway | Should -Be '66.7% of the 3 devices with a known compliance state are compliant; 1 is not. 5 have no known state.'
    }

    It 'gives no compliance share where DEV-001 has none, on the tile, the flow or the mix' {
        $files = @{
            '09-intune-managed-devices'   = '[ { "OperatingSystem": "Windows", "ComplianceState": "compliant" }, { "OperatingSystem": "Windows", "ComplianceState": "compliant" }, { "OperatingSystem": "iOS", "ComplianceState": "noncompliant" } ]'
            '09-intune-summary-compliance' = '[ { "Name": "Windows, compliant", "Count": 2 }, { "Name": "iOS, noncompliant", "Count": 1 } ]'
        }
        $d = & $script:Data $files @{ devices = @{ someOtherFact = 1 } }
        ($d.tiles | Where-Object label -eq 'Managed devices').sub | Should -Be 'compliance not known'
        $d.compliance.takeaway | Should -Be 'What share of the 3 devices is compliant is not known: DEV-001 has no answer in this run.'
        $d.devices.takeaway | Should -Match '^What share of the 3 managed devices is compliant is not known: DEV-001 has no answer in this run\.'
        @($d.compliance.segment)[0].value | Should -Be 2 -Because 'the counts are what was read'
        # The report: rows that do not say what manages the device leave DEV-001, and the headline, without an answer.
        $ev = Join-Path $TestDrive 'vague'; New-Item -ItemType Directory -Path $ev | Out-Null
        foreach ($n in $files.get_Keys()) { Set-Content -LiteralPath (Join-Path $ev "$n.json") -Value $files[$n] }
        $html = Get-Content -Raw (@((New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'vague-out') -PassThru 6>$null).Files) | Where-Object { $_ -like '*report.html' })
        $html | Should -Match '<div class="n">not collected yet</div><div class="l">Intune Compliance</div>'
        $html | Should -Not -Match '66\.7%'
        (& $script:Data $files @{ devices = @{ intuneCompliancePct = 66.7 } }).compliance.takeaway | Should -Match '^66\.7%'
    }

    It 'draws no sharing chart and no headline from OneDrive sites alone' {
        $d = & $script:Data @{ 'spo-sites' = '[ { "IsOneDrive": true, "SharingCapability": "Disabled" } ]' }
        $d.Contains('siteSharing') | Should -BeFalse -Because 'a site list with no site in it says nothing about sites'
    }

    It 'names the busiest day only among the days with a number' {
        (& $script:Data @{ '06-signins-summary' = '{ "ByDay": { "2026-11-15": null, "2026-11-17": null } }' }).signInsByDay.takeaway | Should -Be 'The sign-ins by day were not read.' -Because 'the day between is a filled-in zero'
        (& $script:Data @{ '06-signins-summary' = '{ "ByDay": { "2026-11-15": 3, "2026-11-17": null } }' }).signInsByDay.takeaway | Should -Be 'Busiest day read 11-15 with 3 sign-ins.'
    }

    It 'says one of one in the singular' {
        $d = & $script:Data @{
            '06-users-summary' = '{ "SignInActivityAvailable": true }'; '06-users-guests' = '[ { "Id": "1", "LastInteractiveSignIn": null } ]'
            '09-intune-managed-devices' = '[ { "OperatingSystem": "iOS", "ComplianceState": "compliant", "IsEncrypted": true } ]'
            'def-02-av-state-summary' = '{ "WindowDays": 7, "ByMode": [ { "Name": "0", "Count": 1 } ] }'
        }
        $d.guestAge.takeaway | Should -Be '1 of 1 guest has no interactive sign-in in 90 days, or ever.'
        $d.encryption.takeaway | Should -Be '100% of the 1 managed device that says is encrypted.'
        $d.antivirus.takeaway | Should -Be 'Defender Antivirus is active on 100% of the 1 device that reported a mode in the last 7 days.'
        $d.devices.takeaway | Should -Match '^100% of the 1 managed device with a known compliance state is compliant\.'
        (& $script:Data @{ '06-users-guests' = '[ { "Id": "1" } ]' }).guestAge.takeaway | Should -Be 'When the 1 guest last signed in was not read, so how many are inactive is not known.'
    }

    It 'tells the Defender Antivirus modes apart and says what was not read' {
        $d = & $script:Data @{ 'def-02-av-state-summary' = '{ "Devices": 10, "Truncated": true, "WindowDays": 7, "ByMode": [ { "Name": "0", "Count": 4 }, { "Name": "1", "Count": 1 }, { "Name": "2", "Count": 1 }, { "Name": "4", "Count": 2 }, { "Name": "", "Count": 2 } ] }' }
        & $script:Say $d.antivirus.segment | Should -Be @('Active=4/ok', 'Passive=1/warn', 'EDR in block mode=2/c1', 'Disabled=1/err', 'Not reported=2/unk')
        $d.antivirus.takeaway | Should -Be 'Defender Antivirus is active on 50% of the 8 devices that reported a mode in the last 7 days; 2 did not. The list was cut short, so every count is at least this.'
    }

    It 'shows a Global Secure Access profile nobody could read as not read' {
        $n = (& $script:Data @{} @{ network = @{ microsoftProfileEnabled = $true; internetProfileEnabled = $null; privateProfileEnabled = $false } }).networkProfiles
        @($n.rows | ForEach-Object { "$($_.label)=$($_.on)" }) | Should -Be @('Microsoft 365 traffic=True', 'Internet traffic=', 'Private apps=False', 'Original source address=')
        $n.rows[1].detail | Should -Be 'web filtering policies not read'
        $n.takeaway | Should -Be '1 of 3 traffic profiles are forwarding through Global Secure Access; 1 could not be read.'
    }

    It 'gives a forwarding profile without a state as unknown, so NET-001 has no answer' {
        $ev = Join-Path $TestDrive 'gsa'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[ { "Name": "Microsoft traffic forwarding profile", "TrafficForwardingType": "m365" }, { "Name": "Private", "TrafficForwardingType": "private", "State": "disabled" } ]' | Set-Content (Join-Path $ev 'gsa-01-forwarding-profiles.json')
        $f = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache; (Get-PostureNetworkFact -Evidence $Ev -OrgProfile @{} -Thresholds @{}).facts }
        $f.microsoftProfileEnabled | Should -BeNullOrEmpty
        $null -eq $f.microsoftProfileEnabled | Should -BeTrue
        $f.privateProfileEnabled | Should -BeFalse
    }

    It 'never turns a missing number into 0' {
        $d = & $script:Data @{
            '06-users-summary'                = '{ "Guests": 3 }'
            '06-signins-summary'              = '{ "Days": 7, "ByDay": { "2026-11-01": 4, "2026-11-02": null }, "FailuresByErrorCode": { "50126": 4 }, "ByCountry": { "US": 5, "(none)": 2 }, "DeviceTrust": { "managedCompliant": 6, "unmanaged": 4 } }'
            '08-entra-devices-by-join-os'     = '[ { "Name": "x" } ]'
            '05-auth-registration-summary'    = '{ "StrongestMethod": { "PhishingResistant": 3, "Passwordless": 1, "Authenticator": 4, "PhoneOnly": 2 } }'
            'def-04-vulnerabilities-summary'  = '{ "CriticalCves": 5 }'
            'def-05-incidents-weekly'         = '{ "Weeks": [ { "WeekStart": "2026-11-02", "High": 1, "Total": 3 }, { "WeekStart": "2026-11-09" } ] }'
            'def-06-secure-score'             = '{ "MaxScore": 100, "AverageComparativeScores": [ { "Basis": "AllTenants" } ] }'
            'az-02-secure-scores'             = '[ { "SubscriptionId": "s1", "Percentage": 0.5 }, { "SubscriptionId": "s2" } ]'
            'az-02-assessments-summary'       = '[ { "Status": "Unhealthy", "Severity": "High", "Count": 2 }, { "Status": "Unhealthy", "Severity": "", "Count": 3 }, { "Status": "Unhealthy", "Severity": "Low" } ]'
            'az-02-assessments-top'           = '[ { "Recommendation": "r", "Severity": "High" } ]'
            '09-intune-summary-windows-builds' = '[ { "Name": "10.0.26100.1", "Count": 2 }, { "Name": "", "Count": 1 } ]'
            'spo-dag-site-permissions'        = '{ "exposedSites": 1, "top": [ { "url": "https://x.example/s", "anyone": 2 } ] }'
        }
        ($d.tiles | Where-Object label -eq 'Members').value | Should -BeNullOrEmpty
        ($d.tiles | Where-Object label -eq 'Entra devices').value | Should -BeNullOrEmpty
        ($d.tiles | Where-Object label -eq 'Sign-ins read').value | Should -BeNullOrEmpty
        @($d.signInsByDay.point.value) | Should -Be @(4, $null)
        $d.signInFailures.takeaway | Should -Be 'How many sign-ins failed was not read; the commonest error is 50126.'
        & $script:Say $d.signInCountries.item | Should -Be @('US=5/c1', 'Not known=2/unk')
        $d.signInCountries.takeaway | Should -Be '1 country; most sign-ins from US. 2 sign-ins have no country.'
        $d.signInDevice.takeaway | Should -Match '^60% of successful sign-ins came from a managed, compliant device; 40% from a device not known to be managed'
        $d.authUsers.takeaway | Should -Be 'How members sign in is known in part: the registration summary does not say how many have nothing registered.'
        & $script:Say $d.vulnerabilities.item | Should -Be @('Critical CVEs open=5/err', 'Open over 30 days=not read/unk', 'Devices affected=not read/unk')
        $d.vulnerabilities.takeaway | Should -Be 'How many critical vulnerabilities have been open for more than 30 days was not read.'
        @($d.incidentsWeekly.point.value) | Should -Be @(3, $null)
        $d.incidentsWeekly.takeaway | Should -Be 'Incidents created in the last 90 days, by week; 1 week was not read, so there is no total.'
        & $script:Say $d.secureScore.item | Should -Be @('This tenant=not read/unk', 'All tenants (average)=not read/unk')
        & $script:Say $d.azureSecureScore.item | Should -Be @('s1=50/c1', 's2=not read/unk')
        & $script:Say $d.azureRecommendations.segment | Should -Be @('High=2/err', 'Medium=0/warn', 'Low=not read/unk', 'Severity not said=3/unk')
        $d.azureTopRecommendations.rows[0].affected | Should -BeNullOrEmpty
        & $script:Say $d.windowsBuilds.item | Should -Be @('Windows 11 24H2=2/c1', 'Not reported=1/unk')
        $d.windowsBuilds.takeaway | Should -Be '1 Windows release in the fleet, on 1 build; 1 device does not say.'
        $d.topExposed.sites[0].org | Should -BeNullOrEmpty
    }

    It 'says when the Secure Score categories leave out actions without a score' {
        $d = & $script:Data @{ 'def-06-secure-score-controls' = '[ { "Id": "a", "Title": "A", "Category": "Identity", "MaxScore": 5, "Score": 1 }, { "Id": "b", "Title": "B", "Category": "Identity", "MaxScore": 5 }, { "Id": "c", "Title": "C", "Category": "Keys", "MaxScore": 5, "Score": 2 } ]' }
        $d.secureScoreCategories.takeaway | Should -Be 'Points earned and still available, per Secure Score category. 1 action without a score is left out.'
    }

    It 'does not draw devices nobody counted as zero in who manages them' {
        $f = @{ windowsManagedDevices = 7; windowsIntuneOnly = 3; windowsCoManaged = 1; windowsConfigMgrOnly = 1; windowsSecuritySettingsOnly = 0 }
        $m = (& $script:Data @{} @{ devices = $f }).deviceManagement
        ($m.segment | Where-Object label -like 'Group Policy only*').value | Should -BeNullOrEmpty
        ($m.segment | Where-Object label -eq 'Managed another way, or not said').value | Should -Be 2
        $m.takeaway | Should -Be '57% of 7 Windows devices are managed by Intune, alone or with Configuration Manager. Devices with no cloud management were not counted.'
        $f.adOnlyWindowsDevices = 3; $f.adWorkstationsNotInEntra = $null
        (& $script:Data @{} @{ devices = $f }).deviceManagement.takeaway | Should -Match 'At least 3 have no cloud management: there may be more' -Because 'without Active Directory''s own list the count is a floor'
        $f.coManagementWorkloads = @(@{ name = 'officeApps'; onIntune = $null }); $f.coManagedDevices = 4
        $c = (& $script:Data @{} @{ devices = $f }).coManagement.rows[0]
        $c.onIntune | Should -BeNullOrEmpty
        $c.onConfigMgr | Should -BeNullOrEmpty
    }

    It 'says the groups and users nobody counted' {
        $i = (& $script:Data @{} @{ hybrid = @{ syncedUsers = 80; usersManagedInEntraFromAd = $null; cloudOnlyMembers = 25 } }).identitySource
        & $script:Say $i.rows[0].segment | Should -Be @('Managed in AD=80/c3', 'Managed in Entra, created there or moved from AD=25/unk')
        $i.takeaway | Should -Be 'How many groups are still managed in AD was not read.'
    }

    It 'draws an empty risky user list as none, and a level it does not know as unknown' {
        $none = (& $script:Data @{ '11-risky-users' = '[]' }).riskyUsers
        & $script:Say $none.item | Should -Be @('high=0/err', 'medium=0/warn', 'low=0/c1')
        $none.takeaway | Should -Be 'No user is at risk in Identity Protection.'
        & $script:Say (& $script:Data @{ '11-risky-users' = '[ { "RiskLevel": "high" }, { "RiskLevel": "hidden" }, { "RiskLevel": "" } ]' }).riskyUsers.item | Should -Be @('high=1/err', 'medium=0/warn', 'low=0/c1', 'level not said=2/unk')
        (& $script:Data @{}).Contains('riskyUsers') | Should -BeFalse
    }

    It 'takes a label named Keys or Count for a label' {
        $d = & $script:Data @{
            'pv-01-sensitivity-labels' = '[ { "Guid": "g1", "DisplayName": "Keys" }, { "Guid": "g2", "DisplayName": "Count" } ]'
            'spo-sites'                = '[ { "SensitivityLabel": "g1", "SharingCapability": "ExternalUserAndGuestSharing" }, { "SensitivityLabel": "g2", "SharingCapability": "Disabled" } ]'
        }
        @($d.sensitivityExposure.rows) | Should -Be @('Count', 'Keys')
        $d.sensitivityExposure.takeaway | Should -Match '^1 labelled site'
    }

    It 'names every label and subscription, and hides both in a copy made to share' {
        $d = & $script:Data @{
            'pv-01-sensitivity-labels' = '[ { "Guid": "g1", "DisplayName": "Fernquill Board" }, { "Guid": "g2", "DisplayName": "Fernquill Staff" } ]'
            'spo-sites'                = '[ { "SensitivityLabel": "g2", "SharingCapability": "Disabled" } ]'
            'az-01-subscriptions'      = '[ { "SubscriptionId": "s1", "Name": "Fernquill Prod" }, { "SubscriptionId": "s2", "Name": "Fernquill Test" } ]'
            'az-02-secure-scores'      = '[ { "SubscriptionId": "s2", "Percentage": 0.5 } ]'
        }
        @($d.sensitivityExposure.rows) | Should -Be @('Fernquill Staff') -Because 'with several labels every one used to be shown by its id'
        $d.azureSecureScore.item[0].label | Should -Be 'Fernquill Test'
        $red = InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { param($D) (ConvertTo-PostureRedactedReport -Report @{ charts = $D; results = @(); catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null }).report }
        ($red | ConvertTo-Json -Depth 20) | Should -Not -Match 'Fernquill'
    }

    It 'hides every label and subscription name in a copy made to share, whatever the name' {
        # Keys and Count are in the catalog's own words, HR is two letters, and one holds markup: the list of names to
        # replace across the report skips the first three, so these are replaced where the charts hold them.
        $ev = Join-Path $TestDrive 'share-names'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[ { "Guid": "g1", "DisplayName": "Keys" }, { "Guid": "g2", "DisplayName": "Count" }, { "Guid": "g3", "DisplayName": "HR" }, { "Guid": "g4", "DisplayName": "<b>Zorblax</b>" }, { "Guid": "g5", "DisplayName": "No label" } ]' | Set-Content (Join-Path $ev 'pv-01-sensitivity-labels.json')
        '[ { "SensitivityLabel": "g1", "SharingCapability": "Disabled" }, { "SensitivityLabel": "g2", "SharingCapability": "Disabled" }, { "SensitivityLabel": "g3", "SharingCapability": "ExternalUserAndGuestSharing" }, { "SensitivityLabel": "g4", "SharingCapability": "Disabled" }, { "SensitivityLabel": "", "SharingCapability": "Disabled" } ]' | Set-Content (Join-Path $ev 'spo-sites.json')
        '[ { "SubscriptionId": "s1", "Name": "Keys" }, { "SubscriptionId": "s2", "Name": "HR" }, { "SubscriptionId": "s3", "Name": "<b>Quuxly</b>" } ]' | Set-Content (Join-Path $ev 'az-01-subscriptions.json')
        '[ { "SubscriptionId": "s1", "Percentage": 0.5 }, { "SubscriptionId": "s2", "Percentage": 0.4 }, { "SubscriptionId": "s3" } ]' | Set-Content (Join-Path $ev 'az-02-secure-scores.json')
        $out = Join-Path $TestDrive 'share-names-out'
        $rep = New-PostureReport -Evidence $ev -OutputPath $out -Redact -PassThru 6>$null
        $own = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' -and $_ -notmatch '[\\/]share[\\/]' })
        $own | Should -Match '<th>Keys</th>' -Because 'the operator''s own copy names them'
        $own | Should -Match '&lt;b&gt;Zorblax'
        @($rep.Report.charts.sensitivityExposure.rows) | Should -Contain 'Keys' -Because 'the copy is made beside the report, not of it'
        $files = @(Get-ChildItem -LiteralPath (Join-Path $out 'share') -Recurse -File)
        $files.Count | Should -BeGreaterThan 1
        foreach ($f in $files) {
            $text = Get-Content -Raw -LiteralPath $f.FullName
            $text | Should -Not -Match 'Zorblax|Quuxly' -Because $f.Name
            $text | Should -Not -Match '>(Keys|HR)<|"(Keys|HR)"|"(Keys|HR|Count)\||title="(Keys|HR|Count)[,:]' -Because $f.Name
        }
        $html = Get-Content -Raw (Join-Path $out 'share' 'report.html')
        foreach ($card in 'Sensitivity Against Exposure', 'Defender for Cloud Secure Score') {
            $figure = [regex]::Match($html, "<h4>$card</h4>.*?</figure>", 'Singleline').Value
            $figure | Should -Not -BeNullOrEmpty
            $figure | Should -Not -Match '\b(Keys|Count|HR)\b'
        }
        $heat = [regex]::Match($html, '<h4>Sensitivity Against Exposure</h4>.*?</figure>', 'Singleline').Value
        $heat | Should -Match 'title="label-00\d, Anyone: 1"' -Because 'the counts stay with their label'
        ([regex]::Matches($heat, '<th>No label</th>')).Count | Should -BeLessOrEqual 1
        Get-Content -Raw (@($rep.Files | Where-Object { $_ -like '*redaction-key.csv' })[0]) | Should -Match 'label-00\d.*Keys|Keys.*label-00\d|"label-00\d","label","Keys"'
    }

    It 'draws on the page what the numbers say: a profile nobody could read, a tile with no number, the way to the view' {
        $ev = Join-Path $TestDrive 'page'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[ { "Name": "M", "TrafficForwardingType": "m365" }, { "Name": "I", "TrafficForwardingType": "internet", "State": "enabled" }, { "Name": "P", "TrafficForwardingType": "private", "State": "disabled" } ]' | Set-Content (Join-Path $ev 'gsa-01-forwarding-profiles.json')
        '{ "Guests": 3 }' | Set-Content (Join-Path $ev '06-users-summary.json')
        '[ { "SharingCapability": "Disabled" } ]' | Set-Content (Join-Path $ev 'spo-sites.json')
        $html = Get-Content -Raw (@((New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'page-out') -PassThru 6>$null).Files) | Where-Object { $_ -like '*report.html' })
        $card = [regex]::Match($html, '<h4>Global Secure Access</h4>.*?</figure>', 'Singleline').Value
        $card | Should -Match '<span class="status-dot t-unk" aria-hidden="true">.</span><span>Microsoft 365 traffic <strong class="unread">not read</strong>'
        $card | Should -Match '<span class="status-dot t-ok" aria-hidden="true">.</span><span>Internet traffic'
        $card | Should -Match '<span class="status-dot t-err" aria-hidden="true">.</span><span>Private apps'
        $html | Should -Match '<div class="n">not read</div><div class="l">Members</div>'
        $html | Should -Not -Match '<div class="n">0</div><div class="l">Members</div>'
        $html | Should -Match '<a href="#exposure">External Exposure</a>'
        $none = Join-Path $TestDrive 'page-none'; New-Item -ItemType Directory -Path $none | Out-Null
        '{ "Guests": 3 }' | Set-Content (Join-Path $none '06-users-summary.json')
        Get-Content -Raw (@((New-PostureReport -Evidence $none -OutputPath (Join-Path $TestDrive 'page-none-out') -PassThru 6>$null).Files) | Where-Object { $_ -like '*report.html' }) | Should -Match '<a href="#exposure" class="na">External Exposure</a>'
    }

    It 'gives a count a summary does not carry as unknown: the users from AD, the co-managed devices' {
        $ev = Join-Path $TestDrive 'providers'; New-Item -ItemType Directory -Path $ev | Out-Null
        '{ "Synced": 80 }' | Set-Content (Join-Path $ev '06-users-summary.json')
        '[ { "id": "x", "features": {} } ]' | Set-Content (Join-Path $ev '01-onprem-sync-features.json')
        '[ { "OperatingSystem": "Windows", "OSVersion": "10.0.26100.1", "ComplianceState": "compliant", "ManagementAgent": "mdm", "AzureAdDeviceId": "d1", "DeviceName": "a", "AutopilotEnrolled": true } ]' | Set-Content (Join-Path $ev '09-intune-managed-devices.json')
        '{ "Workloads": [ { "Name": "officeApps" } ] }' | Set-Content (Join-Path $ev '09-intune-comanagement.json')
        $f = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            Clear-PostureEvidenceCache
            @{ hybrid = (Get-PostureHybridFact -Evidence $Ev -OrgProfile @{} -Thresholds @{}).facts; devices = (Get-PostureDevicesFact -Evidence $Ev -OrgProfile @{} -Thresholds @{}).facts }
        }
        $f.hybrid.syncedUsers | Should -Be 80
        foreach ($k in 'usersManagedInEntraFromAd', 'cloudOnlyMembers') { $f.hybrid.Contains($k) | Should -BeTrue; $null -eq $f.hybrid[$k] | Should -BeTrue -Because "$k was not written" }
        $f.devices.Contains('coManagedDevices') | Should -BeTrue
        $null -eq $f.devices['coManagedDevices'] | Should -BeTrue -Because 'the summary does not say how many'
        $null -eq $f.devices['coManagementWorkloads'][0]['onIntune'] | Should -BeTrue
    }

    It 'says none only of a list that was read whole' {
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '11-risky-users'; collector = 'Entra'; step = 'x'; why = 'y' }, [ordered]@{ name = 'spo-sites'; collector = 'SharePoint'; step = 'x'; why = 'y' }) }
        $d = & $script:Data @{ '11-risky-users' = '[]'; 'spo-sites' = '[ { "SharingCapability": "Disabled" } ]' }
        & $script:Say $d.riskyUsers.item | Should -Be @('high=not read/unk', 'medium=not read/unk', 'low=not read/unk')
        $d.riskyUsers.takeaway | Should -Be 'The list of risky users was read in part, and nobody in that part is at high risk.'
        $d.siteSharing.anyone | Should -Be 'not read'
        $d.siteSharing.takeaway | Should -Be 'The site list was read in part, and no site in that part is known to allow Anyone links.'
        $d = & $script:Data @{ '11-risky-users' = '[ { "RiskLevel": "high" } ]'; 'spo-sites' = '[ { "SharingCapability": "ExternalUserAndGuestSharing" } ]' }
        $d.riskyUsers.item[0].value | Should -Be 1
        $d.riskyUsers.takeaway | Should -Be 'At least 1 user(s) at high risk in Identity Protection: the list was read in part.'
        $d.siteSharing.anyone | Should -Be 'at least 1'
        $d.siteSharing.takeaway | Should -Be 'At least 1 site(s) allow Anyone links; the site list was read in part.'
    }

    It 'fills the sharing headline from the sites, and never with a zero nobody read' {
        $s = { param([string] $Sites) (& $script:Data @{ 'spo-sites' = $Sites }).siteSharing }
        (& $s '[ { "SharingCapability": "Disabled" } ]').anyone | Should -Be '0'
        (& $s '[ { "SharingCapability": "ExternalUserAndGuestSharing" }, { "SharingCapability": "" } ]').anyone | Should -Be 'at least 1'
        $un = & $s '[ { "SharingCapability": "" } ]'
        $un.anyone | Should -Be 'not read'
        $un.item[0].tone | Should -Be 'unk'
        $ev = Join-Path $TestDrive 'sharing'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[ { "SharingCapability": "ExternalUserAndGuestSharing" } ]' | Set-Content (Join-Path $ev 'spo-sites.json')
        '[]' | Set-Content (Join-Path $ev '01-subscribed-skus.json')
        $rep = New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'sharing-out') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' })
        $html | Should -Match '<div class="n">1</div><div class="l">Sites Allowing Anyone Links</div>'
        $view = [regex]::Match($html, '<section class="view" id="exposure">.*?</section>', 'Singleline').Value
        $view | Should -Match '1 site\(s\) allow Anyone links\.'
        $view | Should -Match 'Not collected, or with nothing in it: .*; guests \(06-users-guests\.json, the Entra collector\)'
        $view | Should -Not -Match 'come from the SharePoint and Teams collectors, not collected yet'
    }

    It 'counts only privileged roles on the Privileged Access card, and an eligible list nobody read is not zero' {
        $ev = Join-Path $TestDrive 'roles'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[ { "Role": "Global Administrator", "AssignmentType": "Assigned" }, { "Role": "Message Center Reader", "AssignmentType": "Assigned" }, { "Role": "Global Administrator" }, { "Role": "Made Up Role", "AssignmentType": "Assigned" } ]' | Set-Content (Join-Path $ev '04-role-assignments-active.json')
        '[ { "DisplayName": "Global Administrator", "IsPrivileged": true }, { "DisplayName": "Message Center Reader", "IsPrivileged": false }, { "DisplayName": "Made Up Role", "IsPrivileged": null } ]' | Set-Content (Join-Path $ev '04-role-privilege.json')
        $rep = New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'roles-out') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' })
        $rows = @($rep.Report.inventory | Where-Object key -eq 'roles').rows
        $ga = $rows | Where-Object Role -eq 'Global Administrator'
        @($ga.Permanent, $ga.'Not said', $ga.Eligible, $ga.Privileged) | Should -Be @('1', '1', 'not read', 'yes')
        ($rows | Where-Object Role -eq 'Made Up Role').Privileged | Should -Be 'not classified'
        $card = [regex]::Match($html, '<h4>Privileged Access</h4>.*?</figure>', 'Singleline').Value
        $row = [regex]::Match($card, '<tr><th scope="row">Global Administrator</th>.*?</tr>').Value
        ([regex]::Matches($row, '>Not read</span>')).Count | Should -BeGreaterOrEqual 2 -Because 'the rows do not say who holds it, so neither count is zero'
        $card | Should -Match '<th scope="row">Made Up Role</th><td>Not classified</td>'
        $card | Should -Match 'How many people hold a privileged role for good was not read'
        $card | Should -Not -Match 'Message Center Reader'
    }

    It 'says a layer no check could answer has no answer, not that it does not apply' {
        InModuleScope TenantKeep.Posture {
            $set = @(@{ id = 's'; name = 'S'; domain = 'email'; layers = @(@{ name = 'A'; checks = @('X-1', 'X-2') }, @{ name = 'B'; checks = @('X-3') }, @{ name = 'C'; checks = @('X-4') }) })
            $r = @(Get-PostureLayerSetResult -LayerSet $set -Result @(@{ id = 'X-1'; status = 'pass' }, @{ id = 'X-2'; status = 'notEvaluated' }, @{ id = 'X-3'; status = 'notEvaluated' }, @{ id = 'X-4'; status = 'notApplicable' }))[0]
            @($r.layers.status) | Should -Be @('pass', 'unknown', 'na')
            $r.takeaway | Should -Be '1 of 1 layers hold; 1 has no answer yet.'
            $html = ConvertTo-PostureRingChart -Layer $r.layers
            $html | Should -Match 'No answer'
            $html | Should -Match 'Holds, 1 of 1 \(1 not evaluated\)'
            $html | Should -Match 't-unk'
        }
    }

    It 'leaves the score sentence without a number when nothing was scored, and a funnel step nobody counted without a zero' {
        $ev = Join-Path $TestDrive 'noscore'; New-Item -ItemType Directory -Path $ev | Out-Null
        '{ "Tally": { "SsprEnabled": 1 } }' | Set-Content (Join-Path $ev '05-auth-registration-summary.json')
        $t = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { param($Ev) Clear-PostureEvidenceCache; Get-PostureRegistrationTally -Folder $Ev }
        $null -eq $t.Users | Should -BeTrue
        $null -eq $t.Phishable | Should -BeTrue
        $rep = New-PostureReport -Evidence $ev -OutputPath (Join-Path $TestDrive 'noscore-out') -PassThru 6>$null
        @($rep.Report.story.funnel.steps.value) | Should -Be @($null, $null)
        $rep.Report.story.funnel.takeaway | Should -Be 'How many members have no device-bound phishing-resistant method was not read.'
    }

}

Describe 'Charts on paper and in the dark' {
    It 'prints the colours, and prints a dark screen as the light page' {
        $script:Css | Should -Match '@media print \{[^}]*print-color-adjust: exact'
        [regex]::Matches($script:Css, '@media \(prefers-color-scheme: dark\)').Count | Should -Be 0 -Because 'a dark token that applies on paper prints dark'
        [regex]::Matches($script:Css, '@media screen and \(prefers-color-scheme: dark\)').Count | Should -BeGreaterThan 0
        $script:Css | Should -Match '\.print-only \{ display: none; \}'
        $script:Css | Should -Match 'details\.area:not\(\[open\]\)::details-content'
    }

    It 'paints a heatmap cell with those tokens' {
        $script:Css | Should -Match 'td\.hm \{[^}]*color-mix\(in srgb, var\(--hm-end\) var\(--hm\), var\(--card\)\)'
        $script:Css | Should -Match 'td\.hm\.dark \{ color: var\(--hm-ink\);'
    }

    It 'has an unknown colour of its own in both themes, and text that can be read on every tone' {
        $light = [regex]::Match($script:Css, '(?s)^.*?:root \{(.*?)\n\}').Groups[1].Value
        $dark = [regex]::Match($script:Css, '(?s)@media screen and \(prefers-color-scheme: dark\) \{\s*:root \{(.*?)\n  \}').Groups[1].Value
        $lum = { param([string] $Hex) $v = @(0, 2, 4 | ForEach-Object { $x = [Convert]::ToInt32($Hex.Substring($_, 2), 16) / 255; if ($x -le 0.03928) { $x / 12.92 } else { [Math]::Pow(($x + 0.055) / 1.055, 2.4) } }); 0.2126 * $v[0] + 0.7152 * $v[1] + 0.0722 * $v[2] }
        $rgb = { param([string] $Hex) 0, 2, 4 | ForEach-Object { [Convert]::ToInt32($Hex.Substring($_, 2), 16) } }
        foreach ($theme in $light, $dark) {
            # A heatmap cell: the page's card colour with the cell's share of the hue mixed in, in the cell's ink.
            $token = { param([string] $n) [regex]::Match($theme, "--$($n): #([0-9a-fA-F]{6})").Groups[1].Value }
            $hue = @(& $rgb (& $token 'hm-end')); $card = @(& $rgb (& $token 'card'))
            foreach ($pct in 0, 15, 30, 54, 55, 70, 80, 90) {
                $cell = -join (0..2 | ForEach-Object { '{0:x2}' -f [int]($hue[$_] * $pct / 100 + $card[$_] * (100 - $pct) / 100) })
                $a = & $lum $cell; $b = & $lum (& $token $(if ($pct -ge 55) { 'hm-ink' } else { 'fg' }))
                ([Math]::Max($a, $b) + 0.05) / ([Math]::Min($a, $b) + 0.05) | Should -BeGreaterThan 4.5 -Because "the count in a cell at $pct per cent"
            }
            $theme | Should -Match '--unk: #'
            foreach ($tone in 'ok', 'warn', 'err', 'c1', 'c2', 'c3', 'c4', 'c5', 'na') {
                $bg = [regex]::Match($theme, "--$($tone): #([0-9a-fA-F]{6})").Groups[1].Value
                $ink = [regex]::Match($theme, "--on-$($tone): #([0-9a-fA-F]{6})").Groups[1].Value
                $a = & $lum $bg; $b = & $lum $ink
                ([Math]::Max($a, $b) + 0.05) / ([Math]::Min($a, $b) + 0.05) | Should -BeGreaterThan 4.5 -Because "the number on $tone is read at 11px"
            }
        }
    }
}

Describe 'The charts that went' {
    It 'draws each chart once, and not device ownership or DLP modes' {
        $demo = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'demo')
        $html = Get-Content -Raw (@((New-PostureReport -Evidence $demo.Evidence -OutputPath (Join-Path $TestDrive 'drops') -PassThru 6>$null).Files) | Where-Object { $_ -like '*report.html' })
        foreach ($t in 'Device Ownership', 'DLP Policies by Mode', 'Members by Sign-in Method') { $html | Should -Not -Match ">$t<" }
        foreach ($t in 'How Members Sign In', 'Administrators by Sign-in Strength', 'Device Compliance') { ([regex]::Matches($html, "<h4>$t</h4>")).Count | Should -Be 1 -Because $t }
        $d = & $script:Data @{ 'pv-02-dlp-policies' = '[ { "Mode": "Enable" } ]'; '09-intune-managed-devices' = '[ { "OperatingSystem": "Windows" } ]' }
        $d.Contains('dlpModes') | Should -BeFalse
        $d.Contains('ownership') | Should -BeFalse
        $source = InModuleScope TenantKeep.Posture { (Get-Command ConvertTo-PostureReportHtml).Definition }
        foreach ($t in 'Sign-ins Through Conditional Access', 'Administrators by Sign-in Strength', 'Device Compliance') { ([regex]::Matches($source, "-Title '$t'")).Count | Should -Be 1 -Because $t }
        $source.IndexOf("-Title 'Sign-ins Through Conditional Access'") | Should -BeGreaterThan $source.IndexOf('id="domains"')
        foreach ($t in 'How Members Sign In', 'Administrators by Sign-in Strength', 'Device Compliance') { $source.IndexOf("-Title '$t'") | Should -BeLessThan $source.IndexOf('id="domains"') }
    }
}
