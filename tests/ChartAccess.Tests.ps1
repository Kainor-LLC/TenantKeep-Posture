# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The charts on report-only policies, privileged access, the sign-ins to look at first and Secure Score over time, and
# the smaller changes to the charts that were there. Unknown is drawn as unknown, as ChartUnknown.Tests.ps1 asks of all.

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
        param([hashtable] $Files, [hashtable] $Facts = @{}, [hashtable] $Threshold = @{})
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = (& $script:Folder $Files); F = $Facts; T = $Threshold } {
            param($Ev, $F, $T)
            Clear-PostureEvidenceCache
            Get-PostureChartData -Evidence $Ev -DomainFacts $F -Threshold $T
        }
    }
    $script:Say = { param($List) @($List | ForEach-Object { "$($_.label)=$(if ($null -eq $_.value) { 'not read' } else { $_.value })/$($_.tone)" }) }
    $script:Render = {
        param([string] $Ev, [switch] $Redact)
        $rep = New-PostureReport -Evidence $Ev -OutputPath (Join-Path $Ev 'out') -Redact:$Redact -PassThru 6>$null
        @{ rep = $rep; html = (Get-Content -Raw (Join-Path $Ev 'out' 'report.html')); md = (Get-Content -Raw (Join-Path $Ev 'out' 'report.md')) }
    }
    $script:Card = { param([string] $Html, [string] $Title) [regex]::Match($Html, "<h4>$Title</h4>.*?</figure>", 'Singleline').Value }
    $script:Holder = { param([string] $Upn, [string] $Role, [string] $Held = 'Direct', [string] $Type = 'Assigned', [string] $RoleId = '') '{ "UserPrincipalName": "' + $Upn + '", "Role": "' + $Role + '", "RoleDefinitionId": "' + $RoleId + '", "Held": "' + $Held + '", "AssignmentType": "' + $Type + '", "Synced": false }' }
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'Report-only policies' {
    BeforeAll {
        $script:Tally = '{ "Days": 7, "Scope": "Interactive user sign-ins, as auditLogs/signIns returns them by default.", "ReportOnlyPolicies": [
            { "Id": "p1", "Name": "Few", "WouldBlock": 5, "WouldInterrupt": 0, "WouldPass": 9, "UsersAffected": 2, "UsersAffectedOrMore": false },
            { "Id": "p2", "Name": "Zorblax <b>", "WouldBlock": 1, "WouldInterrupt": 4, "UsersAffected": 5000, "UsersAffectedOrMore": true },
            { "Id": "p3", "Name": "Vague" },
            { "Id": "p4", "Name": "Was report-only", "WouldBlock": 0, "WouldInterrupt": 0, "WouldPass": 1, "UsersAffected": 3 } ] }'
        $script:Policies = '{ "value": [ { "id": "p1", "displayName": "Few", "state": "enabledForReportingButNotEnforced" }, { "id": "p2", "displayName": "Zorblax <b>", "state": "enabledForReportingButNotEnforced" }, { "id": "p3", "displayName": "Vague", "state": "enabledForReportingButNotEnforced" }, { "id": "p4", "displayName": "Was report-only", "state": "enabled" }, { "id": "p5", "displayName": "Quiet", "state": "enabledForReportingButNotEnforced" }, { "id": "p6", "displayName": "On", "state": "enabled" } ] }'
    }

    It 'lists the policies by the people each would have affected, and an unread count as unread' {
        $c = (& $script:Data @{ '06-signins-summary' = $script:Tally; policies = $script:Policies }).reportOnly
        @($c.rows | ForEach-Object { "$($_.name)/$($_.people)/$($_.state)" }) | Should -Be @('Zorblax <b>/5,000 people or more/seen', 'Was report-only/at least 3 people/gone', 'Few/2 people/seen', 'Vague/people not read/seen', 'Quiet//notSeen')
        & $script:Say $c.rows[0].segment | Should -Be @('Would block=1/err', 'Would interrupt=4/warn', 'Would let through=not read/unk')
        & $script:Say $c.rows[3].segment | Should -Be @('Would block=not read/unk', 'Would interrupt=not read/unk', 'Would let through=not read/unk')
        $c.takeaway | Should -Match 'over the last 7 days'
        $c.takeaway | Should -Match 'Only interactive sign-ins are counted\.'
        $c.takeaway | Should -Not -Match 'Zorblax' -Because 'a sentence that names a policy would name it in a shared copy'
    }

    It 'says there was no sign-in to count, never that a policy has no effect' {
        $c = (& $script:Data @{ '06-signins-summary' = '{ "Days": 7, "ReportOnlyPolicies": [] }'; policies = $script:Policies }).reportOnly
        @($c.rows.state) | Should -Be @('notSeen', 'notSeen', 'notSeen', 'notSeen')
        $c.takeaway | Should -Match '^No report-only policy applied to a sign-in over the last 7 days'
        $none = (& $script:Data @{ '06-signins-summary' = '{ "Days": 7, "ReportOnlyPolicies": [] }' }).reportOnly
        @($none.rows).Count | Should -Be 0
        $none.takeaway | Should -Match 'the policies were not read'
        $d = & $script:Data @{ '06-signins-summary' = '{ "Days": 7 }' }
        $d.Contains('reportOnly') | Should -BeFalse -Because 'a summary that does not carry the list says nothing'
        @($d.notDrawn | Where-Object title -eq 'Report-Only Policies').why | Should -Match '06-signins-summary\.json does not say'
        @((& $script:Data @{}).notDrawn | Where-Object title -eq 'Report-Only Policies').why | Should -Match '06-signins-summary\.json was not collected'
    }

    It 'shows twelve at most and counts the rest' {
        $many = '{ "Days": 7, "ReportOnlyPolicies": [' + ((1..14 | ForEach-Object { "{ `"Id`": `"i$_`", `"Name`": `"P$_`", `"WouldBlock`": 1, `"WouldInterrupt`": 0, `"WouldPass`": 0, `"UsersAffected`": $_, `"UsersAffectedOrMore`": false }" }) -join ',') + '] }'
        $c = (& $script:Data @{ '06-signins-summary' = $many }).reportOnly
        @($c.rows).Count | Should -Be 12
        $c.more | Should -Be 2
        $c.rows[0].name | Should -Be 'P14'
    }

    It 'draws it in the Conditional Access view and the Access area, tables it in report.md, and hides the names in a copy to share' {
        $ev = & $script:Folder @{ '06-signins-summary' = $script:Tally; policies = $script:Policies }
        $r = & $script:Render $ev -Redact
        ([regex]::Matches($r.html, '<h4>Report-Only Policies</h4>')).Count | Should -Be 2
        [regex]::Match($r.html, '<section class="view" id="ca">.*?</section>', 'Singleline').Value | Should -Match '<h4>Report-Only Policies</h4>'
        $card = & $script:Card $r.html 'Report-Only Policies'
        $card | Should -Match 'Zorblax &lt;b&gt;'
        $card | Should -Match 'Quiet.*no sign-in it applied to was seen in 7 days'
        $card | Should -Match 'print-only">Would block 1, Would interrupt 4, Would let through not read<'
        $card | Should -Match 'chart-table'
        $r.md | Should -Match '\| Few \| 5 \| 0 \| 9 \| 2 people \|'
        $share = (Get-Content -Raw (Join-Path $ev 'out' 'share' 'report.html'))
        $shown = & $script:Card $share 'Report-Only Policies'
        $shown | Should -Match 'policy-\d{3}'
        $shown | Should -Not -Match 'Zorblax|Quiet|Vague|>Few<'
        [regex]::Match((Get-Content -Raw (Join-Path $ev 'out' 'share' 'report.md')), '### Report-only policies.*?\n### ', 'Singleline').Value | Should -Not -Match 'Zorblax|Quiet|Vague'
    }
}

Describe 'Privileged access map' {
    BeforeAll {
        $h = $script:Holder
        $script:Roles = @{
            '04-role-holders'                  = '[' + (@((& $h 'a@x.example' 'Global Administrator'), (& $h 'b@x.example' 'Global Administrator' 'Group'), (& $h 'a@x.example' 'Global Administrator' 'Group'), (& $h 'c@x.example' 'Global Administrator' 'Direct' 'Activated'), (& $h 'd@x.example' 'Global Administrator' 'EligibleGroup' 'Eligible'), (& $h 'e@x.example' 'Global Reader' 'Direct' 'Assigned' 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'), (& $h 'f@x.example' 'Exchange Administrator'), (& $h 'g@x.example' 'Zorblax Operators'), (& $h 'h@x.example' 'Message Center Reader')) -join ',') + ']'
            '04-role-assignments-active'       = '[]'
            '04-role-assignments-pim-eligible' = '[]'
            '04-role-assignments-summary'      = '{ "source": "pim" }'
            '04-role-privilege'                = '[ { "DisplayName": "Global Administrator", "IsPrivileged": true, "IsBuiltIn": true }, { "DisplayName": "Global Reader", "IsPrivileged": true, "IsBuiltIn": true }, { "DisplayName": "Exchange Administrator", "IsPrivileged": false, "IsBuiltIn": true }, { "DisplayName": "Zorblax Operators", "IsPrivileged": null, "IsBuiltIn": false }, { "DisplayName": "Message Center Reader", "IsPrivileged": false, "IsBuiltIn": true } ]'
            '04-pim-role-policies'             = '[ { "Role": "Global Administrator", "ActivationMfaRequired": true, "ApprovalRequired": false, "ActivationJustificationRequired": true, "MaxActivationHours": 8, "EligibleAlertToAdmins": true, "EligibleAlertOtherRecipients": 0, "ActiveAlertToAdmins": false, "ActiveAlertOtherRecipients": 0, "ActivationAlertToAdmins": true, "ActivationAlertOtherRecipients": 0 }, { "Role": "Exchange Administrator", "ActivationMfaRequired": false, "ActivationAuthContext": "c1", "ApprovalRequired": false, "ActivationJustificationRequired": null } ]'
        }
        $script:Row = { param($Chart, [string] $Role) @($Chart.rows | Where-Object role -eq $Role)[0] }
        $script:Facts = @{ identity = @{ globalAdminsAmongPrivileged = 4; otherPrivilegedRoleHolders = 6; globalAdminSharePercent = 40.0 } }
    }

    It 'counts people once per role, by whether they hold it for good, and says by whose word it is privileged' {
        $c = (& $script:Data $script:Roles $script:Facts @{ maxGlobalAdminSharePercent = 50 }).privilegedAccess
        @($c.rows | ForEach-Object { "$($_.role)/$($_.standing)/$($_.needed)/$($_.tag)" }) | Should -Be @(
            'Global Administrator/2/2/Entra and TenantKeep', "Exchange Administrator/1/0/TenantKeep's list", 'Global Reader/1/0/Entra', 'Zorblax Operators/1/0/Not classified')
        $c.takeaway | Should -Match '^3 people hold a privileged role for good and 2 only when they need it' -Because 'a role nobody classified and a reader role are not among them'
        $c.takeaway | Should -Match '1 holds only Global Reader or Security Reader for good, a heads-up rather than a fault'
        & $script:Say $c.share.segment | Should -Be @('Global Administrators=4/c1', 'Holders of another privileged role=6/na')
        $c.share.limit | Should -Be 50
    }

    It 'reads what activation asks for, and a rule that was not returned as not read' {
        $c = (& $script:Data $script:Roles).privilegedAccess
        $ga = (& $script:Row $c 'Global Administrator').cells
        @($ga.MFA.state, $ga.Approval.state, $ga.Justification.state, $ga.Alerts.state, $ga.Alerts.text) | Should -Be @('on', 'off', 'on', 'partly', '2 of 3')
        $ga.Longest.text | Should -Be '8 hours'
        $ex = (& $script:Row $c 'Exchange Administrator').cells
        @($ex.MFA.state, $ex.MFA.text, $ex.Approval.state, $ex.Justification.state, $ex.Alerts.state) | Should -Be @('none', 'Authentication context', 'none', 'unread', 'unread')
        $ex.Longest.text | Should -BeNullOrEmpty
        (& $script:Row $c 'Global Reader').cells.MFA.state | Should -Be 'unread' -Because 'the role has no policy in the file'
        $named = (& $script:Data $script:Roles @{} @{ alertRecipients = 'named' }).privilegedAccess
        (& $script:Row $named 'Global Administrator').cells.Alerts.state | Should -Be 'off' -Because 'ID-027 then counts a named mailbox only'
        $c.share | Should -BeNullOrEmpty
        $c.shareNote | Should -Match 'ID-061 has no answer'
    }

    It 'never counts an eligible list nobody read as zero, and gives a group nobody opened a floor' {
        $f = $script:Roles.Clone(); $f['04-role-assignments-summary'] = '{ "source": "roleAssignments" }'
        $c = (& $script:Data $f).privilegedAccess
        (& $script:Row $c 'Exchange Administrator').needed | Should -Be 'not read'
        (& $script:Row $c 'Global Administrator').needed | Should -Be 'at least 2'
        $c.note | Should -Match 'without PIM'
        $f = $script:Roles.Clone(); $f['04-role-holders-summary'] = '{ "GroupsNotRead": [ "G" ] }'
        $f['04-role-assignments-active'] = '[ { "Role": "Global Administrator", "PrincipalType": "group", "PrincipalName": "G", "AssignmentType": "Assigned" }, { "Role": "Security Administrator", "PrincipalType": "group", "PrincipalName": "G", "AssignmentType": "Assigned" } ]'
        $c = (& $script:Data $f).privilegedAccess
        (& $script:Row $c 'Global Administrator').standing | Should -Be 'at least 2'
        (& $script:Row $c 'Security Administrator').standing | Should -Be 'not read' -Because 'the only holder is a group nobody opened'
        (& $script:Row $c 'Exchange Administrator').standing | Should -Be '1'
        $c.takeaway | Should -Match '^At least 3 people'
    }

    It 'never says nobody holds a privileged role: every tenant has a Global Administrator' {
        $said = 'Who holds a privileged role was not read: every tenant has a Global Administrator, and the role assignments that were read name none.'
        foreach ($active in '[]', '[ { "PrincipalType": "user", "PrincipalUpn": "a@x.example", "AssignmentType": "Assigned" } ]', '[ { "Role": "Message Center Reader", "PrincipalType": "user", "PrincipalUpn": "a@x.example", "AssignmentType": "Assigned" } ]') {
            $c = (& $script:Data @{ '04-role-assignments-active' = $active; '04-role-assignments-pim-eligible' = '[]'; '04-role-assignments-summary' = '{ "source": "pim" }'; '04-role-privilege' = '[ { "DisplayName": "Global Administrator", "IsPrivileged": true }, { "DisplayName": "Message Center Reader", "IsPrivileged": false } ]' }).privilegedAccess
            $c.takeaway | Should -Be $said -Because $active
            @($c.rows).Count | Should -Be 0
        }
        $c = (& $script:Data @{ '04-role-assignments-active' = '[ { "Role": "Exchange Administrator", "PrincipalType": "user", "PrincipalUpn": "a@x.example", "AssignmentType": "Assigned" } ]'; '04-role-assignments-pim-eligible' = '[]'; '04-role-assignments-summary' = '{ "source": "pim" }' }).privilegedAccess
        $c.takeaway | Should -Match '^At least 1 person holds a privileged role for good and at least 0 only when' -Because 'no Global Administrator among the holders says the list is not whole'
        $row = & $script:Row $c 'Exchange Administrator'
        @($row.standing, $row.needed, $row.apps) | Should -Be @('at least 1', 'not read', 'not read') -Because 'a list that is not whole gives no flat count in a row either'
        $c = (& $script:Data @{ '04-role-assignments-active' = '[ { "Role": "Exchange Administrator", "PrincipalType": "servicePrincipal", "PrincipalId": "sp1", "AssignmentType": "Assigned" } ]'; '04-role-assignments-pim-eligible' = '[]'; '04-role-assignments-summary' = '{ "source": "pim" }' }).privilegedAccess
        (& $script:Row $c 'Exchange Administrator').apps | Should -Be 'at least 1'
    }

    It 'takes a row with no sign-in name for a holder it cannot count' {
        $row = { param([string] $Upn) '{ "Role": "Global Administrator", "PrincipalType": "user", "AssignmentType": "Assigned"' + $Upn + ' }' }
        $f = @{ '04-role-assignments-active' = '[' + (& $row ', "PrincipalUpn": "a@x.example"') + ',' + (& $row '') + ']'; '04-role-assignments-pim-eligible' = '[]'; '04-role-assignments-summary' = '{ "source": "pim" }' }
        (& $script:Row (& $script:Data $f).privilegedAccess 'Global Administrator').standing | Should -Be 'at least 1'
        $f['04-role-assignments-active'] = '[' + (& $row '') + ']'
        (& $script:Row (& $script:Data $f).privilegedAccess 'Global Administrator').standing | Should -Be 'not read'
        $f['04-role-assignments-active'] = '[' + (& $row ', "PrincipalUpn": "a@x.example"') + ']'
        $f['04-role-assignments-pim-eligible'] = '[ { "Role": "Global Administrator", "PrincipalType": "user", "AssignmentType": "Eligible", "PrincipalUpn": "" } ]'
        $ga = & $script:Row (& $script:Data $f).privilegedAccess 'Global Administrator'
        @($ga.standing, $ga.needed) | Should -Be @('1', 'not read') -Because 'an eligible row says nothing about who holds the role for good'
    }

    It 'puts no (verify) on a page' {
        $f = $script:Roles.Clone(); $f['04-role-assignments-summary'] = '{ "source": "roleAssignments" }'
        $r = & $script:Render (& $script:Folder $f)
        & $script:Card $r.html 'Privileged Access' | Should -Match 'without PIM'
        & $script:Card $r.html 'Privileged Access' | Should -Not -Match '\(verify\)'
        $r.md | Should -Not -Match 'counts as held for good \(verify\)'
    }

    It 'says only TenantKeep''s list was used when Entra''s marking was not read, and draws nothing without the assignments' {
        $f = $script:Roles.Clone(); $f.Remove('04-role-privilege')
        $c = (& $script:Data $f).privilegedAccess
        @($c.rows.tag | Sort-Object -Unique) | Should -Be @("TenantKeep's list")
        $c.note | Should -Match '04-role-privilege\.json was not collected'
        $d = & $script:Data @{}
        $d.Contains('privilegedAccess') | Should -BeFalse
        @($d.notDrawn | Where-Object title -eq 'Privileged Access').why | Should -Be '04-role-assignments-active.json, 04-role-assignments-pim-eligible.json and 04-role-holders.json were not collected (the Entra collector).'
    }

    It 'draws the map with a mark and a word in each cell, tables it in report.md, and hides a custom role in a copy to share' {
        $ev = & $script:Folder $script:Roles
        $r = & $script:Render $ev -Redact
        $card = & $script:Card $r.html 'Privileged Access'
        $card | Should -Match '<th scope="row">Global Administrator</th>'
        $card | Should -Match 'Zorblax Operators'
        $card | Should -Not -Match 'Message Center Reader'
        $card | Should -Match 'sg-cell t-unk'
        $r.html | Should -Not -Match '<h4>Privileged Roles</h4>'
        $r.md | Should -Match '\| Exchange Administrator \| TenantKeep''s list \| 1 \|'
        $shown = & $script:Card (Get-Content -Raw (Join-Path $ev 'out' 'share' 'report.html')) 'Privileged Access'
        $shown | Should -Match 'role-\d{3}'
        $shown | Should -Match 'Global Administrator' -Because 'a built-in role is nobody''s secret'
        $shown | Should -Not -Match 'Zorblax'
    }

    It 'marks the limit on the bar, with its words' {
        InModuleScope TenantKeep.Posture {
            $b = ConvertTo-PostureBarChart -Segment @(@{ label = 'A'; value = 4; tone = 'c1' }, @{ label = 'B'; value = 6; tone = 'na' }) -Tick 50 -TickLabel 'ID-061 fails at 50%'
            $b | Should -Match '<i class="bar-tick" style="left:50%" title="ID-061 fails at 50%"></i>'
            $b | Should -Match 'ID-061 fails at 50%</p>' -Because 'a mark is never the only way to read it'
            ConvertTo-PostureBarChart -Segment @(@{ label = 'A'; value = 4; tone = 'c1' }) | Should -Not -Match 'bar-tick'
        }
    }
}

Describe 'Sign-ins to look at first' {
    BeforeAll { $script:Tile = { param($Chart, [string] $Label) @($Chart.tiles | Where-Object label -eq $Label)[0] } }

    It 'counts attempts, risk, administrators with a single factor and addresses, without a name' {
        $d = & $script:Data @{
            '06-signins-summary' = '{ "Days": 7, "Scope": "Interactive user sign-ins", "LegacySignIns": 12, "LegacyUsers": 4, "LegacyUsersCapped": false, "Risky": 3, "ByClientApp": { "Browser": 50, "IMAP4": 8, "POP3": 4 }, "AdminSignIns": [ { "UserPrincipalName": "zorblax@x.example", "SingleFactor": 2 }, { "SingleFactor": 1 } ], "SprayAddresses": [ { "IpAddress": "203.0.113.9" } ], "SprayTrackingCapped": false }'
            '04-role-holders'    = '[' + (& $script:Holder 'a@x.example' 'Global Administrator') + ']'
        }
        $c = $d.signInsFirst
        @($c.tiles | ForEach-Object { "$($_.label)=$($_.value)" }) | Should -Be @('Legacy protocol attempts=12', 'Risky sign-ins=3', 'Administrators, single factor=3', 'Addresses that look like a spray=1')
        (& $script:Tile $c 'Legacy protocol attempts').text | Should -Match 'attempts, failed ones included, by 4 accounts'
        @($c.item | ForEach-Object { "$($_.label)=$($_.value)" }) | Should -Be @('IMAP4=8', 'POP3=4')
        (ConvertTo-Json $c -Depth 9) | Should -Not -Match 'zorblax|203\.0\.113'
    }

    It 'never says no administrator signed in with a single factor when the role holders were not read' {
        $s = '{ "Days": 7, "LegacySignIns": 1, "LegacyUsers": 1, "LegacyUsersCapped": true, "ByClientApp": null, "AdminSignIns": [], "SprayAddresses": [], "SprayTrackingCapped": true }'
        $c = (& $script:Data @{ '06-signins-summary' = $s }).signInsFirst
        (& $script:Tile $c 'Administrators, single factor').value | Should -Be 'not read'
        (& $script:Tile $c 'Risky sign-ins').value | Should -Be 'not read'
        (& $script:Tile $c 'Addresses that look like a spray').value | Should -Be 'not read' -Because 'no more addresses were tracked at the ceiling, so none seen is not none'
        (& $script:Tile $c 'Legacy protocol attempts').text | Should -Match 'at least 1 account'
        @($c.item).Count | Should -Be 0
        $with = (& $script:Data @{ '06-signins-summary' = $s; '04-role-holders' = '[' + (& $script:Holder 'a@x.example' 'Global Administrator') + ']' }).signInsFirst
        (& $script:Tile $with 'Administrators, single factor').value | Should -Be '0'
        $gap = (& $script:Data @{ '06-signins-summary' = ($s -replace '"AdminSignIns": \[\]', '"AdminSignIns": [ { "SingleFactor": 2 } ]'); '04-role-holders' = '[' + (& $script:Holder 'a@x.example' 'Global Administrator') + ']'; '04-role-holders-summary' = '{ "GroupsNotRead": [ "G" ] }' }).signInsFirst
        (& $script:Tile $gap 'Administrators, single factor').value | Should -Be 'at least 2'
        @((& $script:Data @{}).notDrawn | Where-Object title -eq 'Sign-ins to Look At First').why | Should -Match '06-signins-summary\.json was not collected'
    }

    It 'takes the listed addresses for a floor when the list was cut' {
        $c = (& $script:Data @{ '06-signins-summary' = '{ "SprayAddresses": [ { "IpAddress": "203.0.113.9" } ], "SprayTrackingCapped": false, "Coverage": { "SprayAddressesListed": { "Read": 1, "Total": 80, "Truncated": true } } }' }).signInsFirst
        (& $script:Tile $c 'Addresses that look like a spray').value | Should -Be '80'
        $c = (& $script:Data @{ '06-signins-summary' = '{ "SprayAddresses": [ { "IpAddress": "203.0.113.9" } ], "SprayTrackingCapped": false, "Coverage": { "SprayAddressesListed": { "Read": 1, "Truncated": true } } }' }).signInsFirst
        (& $script:Tile $c 'Addresses that look like a spray').value | Should -Be 'at least 1'
    }

    It 'is drawn in the Access area and tabled in report.md' {
        $r = & $script:Render (& $script:Folder @{ '06-signins-summary' = '{ "Days": 7, "LegacySignIns": 0, "LegacyUsers": 0, "LegacyUsersCapped": false, "Risky": 0, "ByClientApp": { "Browser": 5 } }' })
        $card = & $script:Card $r.html 'Sign-ins to Look At First'
        $card | Should -Match '<div class="n">0</div><div class="l">Legacy protocol attempts</div>'
        $card | Should -Match '<div class="n unread">not read</div><div class="l">Administrators, single factor</div>'
        $card | Should -Match 'No sign-in used a legacy protocol, so there is no bar\.'
        $r.md | Should -Match '\| Administrators, single factor \| not read \|'
    }
}

Describe 'Secure Score over 90 days' {
    It 'draws a point a day with a gap where a day has no score, and the averages as marks' {
        $d = & $script:Data @{
            'def-06-secure-score'         = '{ "CurrentScore": 60, "MaxScore": 100, "AverageComparativeScores": [ { "Basis": "AllTenants", "AverageScore": 48.3 }, { "Basis": "TotalSeats" } ] }'
            'def-06-secure-score-history' = '[ { "Date": "2026-11-05T21:00:00Z", "CurrentScore": 60, "MaxScore": 100 }, { "Date": "2026-11-03T21:00:00Z", "CurrentScore": 30 }, { "Date": "2026-11-02T21:00:00Z", "MaxScore": 100 }, { "Date": "2026-11-01T21:00:00Z", "CurrentScore": 25, "MaxScore": 50 } ]'
        }
        $c = $d.secureScore
        @($c.point.label) | Should -Be @('2026-11-01', '2026-11-02', '2026-11-03', '2026-11-04', '2026-11-05')
        @($c.point.value) | Should -Be @(50, $null, $null, $null, 60) -Because 'each day against the points available that day'
        @($c.reference | ForEach-Object { "$($_.label)=$($_.value)" }) | Should -Be @('All tenants (average)=48')
        $c.takeaway | Should -Be 'Microsoft Secure Score 60%, from 50% on 2026-11-01. 3 days have no score and are gaps in the line. The average of Tenants of a similar size was not read.'
        $one = & $script:Data @{ 'def-06-secure-score' = '{ "CurrentScore": 60, "MaxScore": 100 }' }
        $one.secureScore.Contains('point') | Should -BeFalse
        @($one.notDrawn | Where-Object title -eq 'Secure Score Over 90 Days').why | Should -Match 'def-06-secure-score-history\.json was not collected'
    }

    It 'draws the line with its marks as words too, and small dots where there are many' {
        InModuleScope TenantKeep.Posture {
            $pts = @(1..60 | ForEach-Object { @{ label = "d$_"; value = $(if ($_ -eq 30) { $null } else { 50 }) } })
            $l = ConvertTo-PostureLineChart -Percent -Point $pts -Reference @(@{ label = 'All <b>'; value = 48 }, @{ label = 'Alike'; value = 50 })
            ([regex]::Matches($l, 'class="ref"')).Count | Should -Be 2
            $l | Should -Match 'All &lt;b&gt; 48'
            $l | Should -Match 'class="dot small"'
            $l | Should -Match 'aria-label="[^"]*All &lt;b&gt; 48, Alike 50'
            $y = @([regex]::Matches($l, 'class="ref-label" x="[\d.]+" y="([\d.]+)"') | ForEach-Object { [double]$_.Groups[1].Value })
            [Math]::Abs($y[0] - $y[1]) | Should -BeGreaterOrEqual 12 -Because 'two labels never sit on each other'
        }
    }
}

Describe 'The smaller changes' {
    It 'drops the tiles nobody acts on' {
        $d = & $script:Data @{ '07-groups-summary' = '{ "Groups": 4 }'; '10-app-registrations' = '[ { "Id": "1" } ]'; '06-users-summary' = '{ "Members": 1, "Guests": 0 }' }
        @($d.tiles.label) | Should -Be @('Members')
    }

    It 'marks where the check catalog changed in the score over time' {
        InModuleScope TenantKeep.Posture {
            $l = ConvertTo-PostureLineChart -Percent -Point @(@{ label = 'a'; value = 50 }, @{ label = 'b'; value = 60; mark = 'Check catalog 1 to 2' })
            $l | Should -Match '<line class="mark"[^>]*><title>Check catalog 1 to 2</title>'
            $l | Should -Match '<td>b</td><td>60 \(Check catalog 1 to 2\)</td>'
            $l | Should -Match 'aria-label="[^"]*Check catalog 1 to 2'
            $root = Join-Path $TestDrive 'history'
            foreach ($x in @('a', '2026-09-01', '1'), @('b', '2026-10-01', $null), @('c', '2026-10-02', '1')) {
                $f = New-PostureRunFolder -OutRoot $root -Name $x[0] -Confirm:$false
                @{ tenantId = 't'; startedUtc = "$($x[1])T00:00:00Z" } | ConvertTo-Json | Set-Content (Join-Path $f.logs 'run.json')
                $doc = @{ results = @(@{ status = 'pass'; severity = 'High' }) }; if ($x[2]) { $doc.catalogVersion = $x[2] }
                $doc | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $f.logs 'checks.json')
            }
            $now = New-PostureRunFolder -OutRoot $root -Name 'd' -Confirm:$false
            @{ tenantId = 't'; startedUtc = '2026-11-01T00:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $now.logs 'run.json')
            @(Get-PostureScoreHistory -Run $now.root | ForEach-Object { $_.catalog }) | Should -Be @('1', $null, '1')
            $h = Get-PostureScoreMark -Point @([ordered]@{ label = 'a'; catalog = '1' }, [ordered]@{ label = 'b'; catalog = $null }, [ordered]@{ label = 'c'; catalog = '1' }, [ordered]@{ label = 'd'; catalog = '2' })
            @($h.mark) | Should -Be @($null, 'Check catalog not known', 'Check catalog not known', 'Check catalog 1 to 2') -Because 'a run that does not say is neither the same nor another'
        }
    }

    It 'says the first and last days of the window are part days' {
        $t = (& $script:Data @{ '06-signins-summary' = '{ "WindowStartUtc": "2026-11-09T09:00:00Z", "WindowEndUtc": "2026-11-11T09:00:00Z", "ByDay": { "2026-11-09": 4, "2026-11-10": 9, "2026-11-11": 2 } }' }).signInsByDay.takeaway
        $t | Should -Match 'The first and last days are part days: the window is from 2026-11-09 09:00 to 2026-11-11 09:00 UTC\.'
        (& $script:Data @{ '06-signins-summary' = '{ "WindowStartUtc": "2026-11-09T00:00:00Z", "WindowEndUtc": "2026-11-20T09:00:00Z", "ByDay": { "2026-11-09": 4, "2026-11-10": 9 } }' }).signInsByDay.takeaway | Should -Not -Match 'part day'
    }

    It 'does not show a step of a normal sign-in as a failure' {
        $c = (& $script:Data @{ '06-signins-summary' = '{ "Failures": 10, "FailuresByErrorCode": { "50126": 6, "50140": 4 } }' }).signInFailures
        @($c.item | ForEach-Object { "$($_.label)/$($_.tone)" }) | Should -Be @('50126 wrong password/err', '50140 stay signed in prompt/na')
        $c.takeaway | Should -Be '10 failed sign-ins; the commonest error is 50126. 4 are a step of a sign-in rather than a failure.'
        @($c.legend.label) | Should -Be @('Failed', 'A step of a sign-in')
    }

    It 'groups Windows builds by release, newest first, and leaves a build it does not know as it is' {
        $c = (& $script:Data @{ '09-intune-summary-windows-builds' = '[ { "Name": "10.0.22631.1", "Count": 5 }, { "Name": "10.0.26100.1", "Count": 2 }, { "Name": "10.0.26100.2", "Count": 1 }, { "Name": "10.0.28000.1", "Count": 1 }, { "Name": "10.0.26300.1", "Count": 1 }, { "Name": "10.0.31234.1", "Count": 1 }, { "Name": "10.0.19045.2", "Count": 1 } ]' }).windowsBuilds
        @($c.item | ForEach-Object { "$($_.label)=$($_.value)" }) | Should -Be @('Windows 11 26H2=1', 'Windows 11 26H1=1', 'Windows 11 24H2=3', 'Windows 11 23H2=5', 'Windows 10 22H2=1', 'Build 31234=1')
        $c.takeaway | Should -Match '^6 Windows releases in the fleet, on 7 builds'
    }

    It 'draws high-severity incidents beside all of them' {
        $c = (& $script:Data @{ 'def-05-incidents-weekly' = '{ "Incidents": 4, "Weeks": [ { "WeekStart": "2026-11-02", "High": 1, "Total": 3 }, { "WeekStart": "2026-11-09", "Total": 1 } ] }' }).incidentsWeekly
        @($c.point.second) | Should -Be @(1, $null)
        InModuleScope TenantKeep.Posture {
            $l = ConvertTo-PostureLineChart -SeriesName 'All' -SecondName 'High severity' -Point @(@{ label = 'a'; value = 3; second = 1 }, @{ label = 'b'; value = 4; second = 2 })
            $l | Should -Match 'class="line second"'
            $l | Should -Match 'sw t-err"></i>High severity'
            $l | Should -Match '<th>All</th><th>High severity</th>'
            $l | Should -Match '<td>b</td><td>4</td><td>2</td>'
            $one = ConvertTo-PostureLineChart -SecondName 'High' -Point @(@{ label = 'a'; value = 3 }, @{ label = 'b'; value = 4; second = $null })
            $one | Should -Match '<td>b</td><td>4</td><td>not read</td>'
            $one | Should -Not -Match 'class="line second"'
        }
    }

    It 'lists the subscriptions with the lowest Defender for Cloud score first, unread last' {
        $c = (& $script:Data @{ 'az-02-secure-scores' = '[ { "SubscriptionId": "s1", "Percentage": 0.9 }, { "SubscriptionId": "s2" }, { "SubscriptionId": "s3", "Percentage": 0.2 } ]' }).azureSecureScore
        @($c.item.label) | Should -Be @('s3', 's1', 's2')
        $c.takeaway | Should -Match 'lowest first'
    }

    It 'shows the most widespread critical vulnerabilities, and devices and CVEs not on one axis' {
        $ev = & $script:Folder @{ 'def-04-vulnerabilities-summary' = '{ "CriticalCves": 5, "CriticalCvesOver30d": 1 }'; 'def-04-vulnerabilities-top' = '[ { "CveId": "CVE-2026-1", "SoftwareName": "tool", "SoftwareVendor": "maker", "Devices": 7 }, { "CveId": "CVE-2026-2" } ]' }
        $r = & $script:Render $ev
        $r.rep.Report.charts.vulnerabilities.top | ForEach-Object { "$($_.label)=$($_.value)" } | Should -Be @('CVE-2026-1 maker tool=7', 'CVE-2026-2=')
        $card = & $script:Card $r.html 'Critical Vulnerabilities'
        $card | Should -Match '<div class="n">5</div><div class="l">Critical CVEs open</div>'
        $card | Should -Match '<div class="n unread">not read</div><div class="l">Devices affected</div>'
        $card | Should -Match 'rbar-label">CVE-2026-1 maker tool<'
        (& $script:Data @{ 'def-04-vulnerabilities-summary' = '{ "CriticalCves": 5 }' }).vulnerabilities.Contains('top') | Should -BeFalse
    }

    It 'says the attack surface rules are covered where the profile names another product' {
        $rep = InModuleScope TenantKeep.Posture {
            $c = [ordered]@{ asr = [ordered]@{ segment = @(@{ label = 'Block'; value = 1; tone = 'ok' }, @{ label = 'Off'; value = 2; tone = 'err' }, @{ label = 'Audit'; value = $null; tone = 'unk' }); takeaway = 'x' } }
            Set-PostureChartCovered -Chart $c -Result @([ordered]@{ id = 'EP-008'; status = 'coveredBy'; reason = 'Covered by Acme EDR per the profile; verify there.' })
            $c
        }
        @($rep.asr.segment.tone) | Should -Be @('ok', 'na', 'unk')
        $rep.asr.takeaway | Should -Be 'Covered by Acme EDR per the profile; verify there. x'
    }

    It 'counts pass, accepted, covered and fail apart on the page' {
        $demo = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'demo')
        $rep = New-PostureReport -Evidence $demo.Evidence -OutputPath (Join-Path $TestDrive 'apart') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' -and $_ -notmatch 'share' })
        $html | Should -Not -Match 'Pass, accepted or covered|Accepted or covered'
        $pillar = [regex]::Match($html, '<a class="pillar".*?</a>', 'Singleline').Value
        $pillar | Should -Match '\d+ of \d+ pass'
        $pillar | Should -Match 'Pass \d+, Accepted risk \d+, Covered by another product \d+, Fail \d+'
        $card = & $script:Card $html 'Check Results'
        $card | Should -Match 'Accepted risk <strong>'
        $card | Should -Match 'Covered by another product <strong>'
        $path = & $script:Card $html 'Attack Path: Phishing to Admin'
        $tones = @([regex]::Matches($path, '<i class="t-(\w+)') | ForEach-Object { $_.Groups[1].Value })
        $tones[0] | Should -Be 'c1'
        $tones[-1] | Should -Be 'err'
        @($tones | Where-Object { $_ -eq 'err' }).Count | Should -Be 1
        foreach ($t in 'Report-Only Policies', 'Privileged Access', 'Sign-ins to Look At First', 'Secure Score Over 90 Days') { $html | Should -Match "<h4>$t</h4>" }
    }

    It 'names the charts that were not drawn and the file each waits for' {
        $r = & $script:Render (& $script:Folder @{ '06-users-summary' = '{ "Members": 1 }' })
        $note = [regex]::Match($r.html, '<p class="hint not-drawn">.*?</p>').Value
        $note | Should -Match 'Report-Only Policies: 06-signins-summary\.json was not collected'
        $note | Should -Match 'Privileged Access: '
    }

    It 'folds a wide grid on paper rather than cutting off its last column' {
        # Seen in the demo report printed from Edge on 2026-12-01: the ninth column ran off the card.
        $script:Css | Should -Match '@media print \{ \.stategrid td, \.stategrid th \{ white-space: normal;'
        $script:Css.IndexOf('.stategrid td { white-space: nowrap; }') | Should -BeLessThan $script:Css.IndexOf('@media print { .stategrid td')
    }

    It 'paints every new mark with enough contrast on the card in both themes' {
        $light = [regex]::Match($script:Css, '(?s)^.*?:root \{(.*?)\n\}').Groups[1].Value
        $dark = [regex]::Match($script:Css, '(?s)@media screen and \(prefers-color-scheme: dark\) \{\s*:root \{(.*?)\n  \}').Groups[1].Value
        $lum = { param([string] $Hex) $v = @(0, 2, 4 | ForEach-Object { $x = [Convert]::ToInt32($Hex.Substring($_, 2), 16) / 255; if ($x -le 0.03928) { $x / 12.92 } else { [Math]::Pow(($x + 0.055) / 1.055, 2.4) } }); 0.2126 * $v[0] + 0.7152 * $v[1] + 0.0722 * $v[2] }
        $mark = @{ '\.bar-tick \{[^}]*background: var\(--(\w+)\)' = 3; '\.linechart \.second \{[^}]*stroke: var\(--(\w+)\)' = 3; '\.linechart \.ref \{[^}]*stroke: var\(--(\w+)\)' = 3; '\.linechart \.mark \{[^}]*stroke: var\(--(\w+)\)' = 3; '\.linechart \.ref-label \{[^}]*fill: var\(--(\w+)\)' = 4.5 }
        foreach ($rule in $mark.get_Keys()) {
            $name = [regex]::Match($script:Css, $rule).Groups[1].Value
            $name | Should -Not -BeNullOrEmpty -Because $rule
            foreach ($theme in $light, $dark) {
                $a = & $lum ([regex]::Match($theme, "--$($name): #([0-9a-fA-F]{6})").Groups[1].Value); $b = & $lum ([regex]::Match($theme, '--card: #([0-9a-fA-F]{6})').Groups[1].Value)
                ([Math]::Max($a, $b) + 0.05) / ([Math]::Min($a, $b) + 0.05) | Should -BeGreaterOrEqual $mark[$rule] -Because $name
            }
        }
    }
}
