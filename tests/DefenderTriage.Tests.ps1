# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# What is done with what Defender finds (EP-052 to EP-054, Zero Trust Assessment 3.1.0's 41019, 41022 and 41041), the
# devices it sees and does not protect (EP-055), and devices with critical credentials (EP-055, Maester's MT.1086, and
# EP-056).
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-triage-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Now = [datetime]::new(2026, 11, 30, 12, 0, 0, [System.DateTimeKind]::Utc)
    $script:Ago = { param([double] $Hours) $script:Now.AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    # An object as Graph sends it, with some properties set and some taken away.
    $script:Made = {
        param([hashtable] $From, [hashtable] $Change = @{}, [string[]] $Without = @())
        $o = @{}; foreach ($k in @($From.get_Keys())) { $o[$k] = $From[$k] }
        foreach ($k in @($Change.get_Keys())) { $o[$k] = $Change[$k] }
        foreach ($k in $Without) { $o.Remove($k) }
        $o
    }
    $script:User = { param([hashtable] $Change = @{}, [string[]] $Without = @()) & $script:Made @{ '@odata.type' = '#microsoft.graph.security.userEvidence'; roles = @('compromised'); remediationStatus = 'none'; userAccount = @{ userPrincipalName = 'dana@contoso.example' } } $Change $Without }
    $script:Open = { param([object[]] $Evidence = @((& $script:User)), [hashtable] $Change = @{}, [string[]] $Without = @()) & $script:Made @{ title = 'Stolen by Dana'; status = 'new'; serviceSource = 'microsoftDefenderForIdentity'; evidence = $Evidence; createdDateTime = (& $script:Ago 2) } $Change $Without }
    $script:Raised = { param([hashtable] $Change = @{}, [string[]] $Without = @()) & $script:Made @{ status = 'resolved'; classification = 'truePositive'; serviceSource = 'microsoftDefenderForIdentity'; createdDateTime = (& $script:Ago 48) } $Change $Without }
    $script:Incident = { param([hashtable] $Change = @{}, [string[]] $Without = @()) & $script:Made @{ displayName = 'Phish for Dana'; severity = 'medium'; status = 'active'; assignedTo = 'soc@contoso.example'; classification = 'unknown'; determination = 'unknown'; createdDateTime = (& $script:Ago 2); lastUpdateDateTime = (& $script:Ago 2); alerts = @(@{ serviceSource = 'microsoftDefenderForOffice365' }) } $Change $Without }
    # The three requests of this file answered with what a test gives; every other one is refused.
    $script:Collect = {
        param([object[]] $Open = @(), [object[]] $Raised = @(), [object[]] $Mail = @(), [hashtable] $Hunt = @{})
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $script:Answer = @{ Open = $Open; Raised = $Raised; Mail = $Mail }; $script:HuntAnswer = $Hunt
        $script:Asked = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest {
            $script:Asked.Add("$ApiVersion $(if ($PesterBoundParameters.ContainsKey('Method')) { $PesterBoundParameters['Method'] } else { 'GET' }) $Uri $(if ($PesterBoundParameters.ContainsKey('Headers')) { $PesterBoundParameters['Headers']['Prefer'] })")
            if ($Uri -eq 'security/runHuntingQuery') {
                foreach ($k in $script:HuntAnswer.get_Keys()) { if ([string]$Body.Query -match $k) { return @{ results = $script:HuntAnswer[$k] } } }
                throw 'refused in this test'
            }
            $kind = $(if ($Uri -match "^security/alerts_v2\?\`$filter=serviceSource eq 'microsoftDefenderForIdentity' and \(status eq 'new' or status eq 'inProgress'\)") { 'Open' } elseif ($Uri -match "^security/alerts_v2\?\`$filter=serviceSource eq 'microsoftDefenderForIdentity' and createdDateTime ge") { 'Raised' } elseif ($Uri -match '^security/incidents.*expand=alerts') { 'Mail' })
            if (-not $kind) { throw 'refused in this test' }
            # Two pages.
            $all = @($script:Answer[$kind])
            & $OnPage @($all | Select-Object -First 1)
            & $OnPage @($all | Select-Object -Skip 1)
        }
        InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; N = $script:Now } { param($D, $N) $null = Invoke-PostureDefenderCollection -Folder $D -AsOf $N -WarningAction SilentlyContinue 6>$null }
        $dir
    }
    $script:Read = { param([string] $Dir, [string] $Name) Get-Content -Raw -LiteralPath (Join-Path $Dir "$Name.json") | ConvertFrom-Json -AsHashtable }
    $script:Write = { param([string] $Name, $Data) $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $dir | Out-Null; if ($Name) { ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$Name.json") }; $dir }
    $script:Judge = {
        param([string] $Id, [string] $Dir)
        foreach ($f in '09-intune-config-profiles-settings-catalog', '09-intune-policy-settings') { '[]' | Set-Content -LiteralPath (Join-Path $Dir "$f.json") }
        $pf = Join-Path $Dir 'p.json'
        '{ "version": 1, "identityModel": "hybrid-connect", "licenses": ["E5", "MDE2", "MDI", "MDO2"] }' | Set-Content -LiteralPath $pf
        $run = InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; P = $pf } {
            param($D, $P)
            Clear-PostureEvidenceCache -Confirm:$false
            $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
            try { Invoke-PostureChecks -Evidence $D -Domain endpoint -ProfilePath $P -OutputPath (Join-Path $D 'out') -PassThru } finally { $script:PostureEntitlementOverride = $null }
        }
        @($run.results | Where-Object { $_.id -eq $Id })[0]
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Accounts Defender for Identity found compromised (EP-052, 41019)' {
    It '<Expected> for an open alert <Why>' -ForEach @(
        @{ Why = 'whose account nothing was done about'; Alert = { & $script:Open }; Expected = 'fail' }
        @{ Why = 'whose remediation was declined'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'declined' })) }; Expected = 'fail' }
        @{ Why = 'whose remediation was undone'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'unremediated' })) }; Expected = 'fail' }
        @{ Why = 'whose account was not found'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'notFound' })) }; Expected = 'fail' }
        @{ Why = 'with one account contained and one not'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'remediated' }), (& $script:User)) }; Expected = 'fail' }
        @{ Why = 'classified a false positive and still open'; Alert = { & $script:Open @((& $script:User)) @{ classification = 'falsePositive'; status = 'inProgress' } }; Expected = 'fail' }
        @{ Why = 'that does not say its status'; Alert = { & $script:Open @((& $script:User)) @{} @('status') }; Expected = 'fail' }
        @{ Why = 'whose account is contained'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'remediated' })) }; Expected = 'pass' }
        @{ Why = 'whose attack was prevented'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'prevented' })) }; Expected = 'pass' }
        @{ Why = 'whose attack was blocked'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'blocked' })) }; Expected = 'pass' }
        @{ Why = 'whose account is not a compromised one'; Alert = { & $script:Open @((& $script:User @{ roles = @('contextual') })) }; Expected = 'pass' }
        @{ Why = 'about a device'; Alert = { & $script:Open @((& $script:User @{ '@odata.type' = '#microsoft.graph.security.deviceEvidence' })) }; Expected = 'pass' }
        @{ Why = 'that Graph sends although it is resolved'; Alert = { & $script:Open @((& $script:User)) @{ status = 'resolved' } }; Expected = 'pass' }
        @{ Why = 'of another service'; Alert = { & $script:Open @((& $script:User)) @{ serviceSource = 'microsoftDefenderForEndpoint' } }; Expected = 'pass' }
        @{ Why = 'whose remediation is running'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'running' })) }; Expected = 'notEvaluated' }
        @{ Why = 'whose remediation waits for approval'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'pendingApproval' })) }; Expected = 'notEvaluated' }
        @{ Why = 'whose remediation Graph does not name yet'; Alert = { & $script:Open @((& $script:User @{ remediationStatus = 'unknownFutureValue' })) }; Expected = 'notEvaluated' }
        @{ Why = 'whose account does not say what was done'; Alert = { & $script:Open @((& $script:User @{} @('remediationStatus'))) }; Expected = 'notEvaluated' }
        @{ Why = 'whose account does not say its role'; Alert = { & $script:Open @((& $script:User @{} @('roles'))) }; Expected = 'notEvaluated' }
        @{ Why = 'whose account''s roles are null'; Alert = { & $script:Open @((& $script:User @{ roles = $null })) }; Expected = 'notEvaluated' }
        @{ Why = 'whose account has no role'; Alert = { & $script:Open @((& $script:User @{ roles = @() })) }; Expected = 'pass' }
        @{ Why = 'whose evidence is null'; Alert = { & $script:Open @() @{ evidence = $null } }; Expected = 'notEvaluated' }
        @{ Why = 'whose evidence does not say its kind'; Alert = { & $script:Open @((& $script:User @{} @('@odata.type'))) }; Expected = 'notEvaluated' }
        @{ Why = 'that does not carry its evidence'; Alert = { & $script:Open @() @{} @('evidence') }; Expected = 'notEvaluated' }
        @{ Why = 'at fault, beside one that does not say'; Alert = { (& $script:Open), (& $script:Open @() @{} @('evidence')) }; Expected = 'fail' }
    ) {
        $dir = & $script:Collect -Open @(& $Alert) -Raised @((& $script:Raised))
        $r = & $script:Judge 'EP-052' $dir
        $r.status | Should -Be $Expected -Because $r.reason
    }

    It 'asks for the six values Graph hides, pages the list, and saves counts and nobody''s name' {
        $dir = & $script:Collect -Open @((& $script:Open), (& $script:Open), (& $script:Open @((& $script:User @{ remediationStatus = 'running' })))) -Raised @((& $script:Raised))
        @($script:Asked | Where-Object { $_ -match "^v1\.0 GET security/alerts_v2.*\(status eq 'new' or status eq 'inProgress'\).* include-unknown-enum-members$" }).Count | Should -Be 1
        $text = Get-Content -Raw -LiteralPath (Join-Path $dir 'def-12-identity-alerts.json')
        $text | Should -Not -Match 'dana|Dana|Stolen'
        $s = $text | ConvertFrom-Json -AsHashtable
        @($s.Open, $s.CompromisedNotRemediated, $s.CompromisedInProgress, $s.CompromisedUnknown) | Should -Be @(3, 2, 1, 0)
    }

    It 'says how many are over a day old, and which do not say' {
        $dir = & $script:Collect -Open @((& $script:Open), (& $script:Open @((& $script:User)) @{ createdDateTime = (& $script:Ago 30) }), (& $script:Open @((& $script:User)) @{} @('createdDateTime')), (& $script:Open @((& $script:User @{ remediationStatus = 'remediated' })) @{ createdDateTime = (& $script:Ago 30) }))
        $s = & $script:Read $dir 'def-12-identity-alerts'
        @($s.CompromisedNotRemediated, $s.CompromisedOverDay, $s.CompromisedAgeUnknown) | Should -Be @(3, 1, 1)
        @($script:Asked | Where-Object { $_ -match "status eq 'inProgress'\)&\`$top=100 " }).Count | Should -Be 1 -Because 'the age comes with the list already read: every alert carries createdDateTime'
        $r = & $script:Judge 'EP-052' $dir
        $r.title | Should -Match 'open'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Microsoft Defender for Identity: 3 open alerts that mark an account as compromised, with no remediation recorded; 1 over a day old, 1 not saying when it was raised')
        $r = & $script:Judge 'EP-052' (& $script:Collect -Open @((& $script:Open)))
        $r.affected[0].detail | Should -Be '1 open alert that marks an account as compromised, with no remediation recorded; none over a day old'
        # A file without the age says nothing of it.
        $r = & $script:Judge 'EP-052' (& $script:Write 'def-12-identity-alerts' @{ Open = 1; Raised = 1; CompromisedNotRemediated = 1; CompromisedInProgress = 0; CompromisedUnknown = 0 })
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be '1 open alert that marks an account as compromised, with no remediation recorded'
    }

    It '<Expected> with no open alert, none raised in thirty days and <Why>' -ForEach @(
        @{ Why = 'a sensor that runs'; Sensors = @(, @{ Id = 's1'; ServiceStatus = 'running' }); Expected = 'pass' }
        @{ Why = 'one sensor of two that runs'; Sensors = @(@{ Id = 's1'; ServiceStatus = 'stopped' }, @{ Id = 's2'; ServiceStatus = 'running' }); Expected = 'pass' }
        @{ Why = 'a sensor that is stopped'; Sensors = @(, @{ Id = 's1'; ServiceStatus = 'stopped' }); Expected = 'notEvaluated' }
        @{ Why = 'a sensor that does not say'; Sensors = @(, @{ Id = 's1' }); Expected = 'notEvaluated' }
        @{ Why = 'no sensor'; Sensors = @(); Expected = 'notEvaluated' }
    ) {
        $dir = & $script:Collect
        ConvertTo-Json -InputObject @($Sensors) -Depth 5 | Set-Content -LiteralPath (Join-Path $dir '13-mdi-sensors.json')
        $r = & $script:Judge 'EP-052' $dir
        $r.status | Should -Be $Expected -Because $r.reason
        if ($Expected -eq 'notEvaluated') { $r.reason | Should -Match 'HY-036' }
    }

    It 'passes with alerts raised in the thirty days and none open, with no sensor list' {
        (& $script:Judge 'EP-052' (& $script:Collect -Raised @((& $script:Raised)))).status | Should -Be 'pass'
    }

    It 'has no answer where it cannot be told that Defender for Identity is there, or the file was not collected or lacks a count' {
        (& $script:Judge 'EP-052' (& $script:Collect)).status | Should -Be 'notEvaluated'
        (& $script:Judge 'EP-052' (& $script:Write '' $null)).status | Should -Be 'notEvaluated'
        $good = @{ WindowDays = 30; Open = 1; CompromisedNotRemediated = 0; CompromisedInProgress = 0; CompromisedUnknown = 0; Raised = 1; Classified = 1; ClassifiedUnknown = 0; Stale = 0; StaleUnknown = 0 }
        (& $script:Judge 'EP-052' (& $script:Write 'def-12-identity-alerts' $good)).status | Should -Be 'pass'
        foreach ($k in 'CompromisedNotRemediated', 'CompromisedInProgress', 'CompromisedUnknown') { (& $script:Judge 'EP-052' (& $script:Write 'def-12-identity-alerts' (& $script:Made $good @{} @($k)))).status | Should -Be 'notEvaluated' -Because $k }
        (& $script:Judge 'EP-052' (& $script:Write 'def-12-identity-alerts' (& $script:Made $good @{ Raised = 0; Open = 0 }))).status | Should -Be 'notEvaluated'
    }
}

Describe 'Defender for Identity alerts are classified (EP-053, 41022)' {
    It '<Expected> for <Why>' -ForEach @(
        @{ Why = 'five classified alerts'; Alerts = { 1..5 | ForEach-Object { & $script:Raised } }; Expected = 'pass' }
        @{ Why = 'four of five classified, one new today'; Alerts = { (1..4 | ForEach-Object { & $script:Raised }) + @((& $script:Raised @{ status = 'new'; classification = 'unknown'; createdDateTime = (& $script:Ago 1) })) }; Expected = 'pass' }
        @{ Why = 'three of five classified, two new today'; Alerts = { (1..3 | ForEach-Object { & $script:Raised }) + @(1..2 | ForEach-Object { & $script:Raised @{ status = 'new'; classification = 'unknown'; createdDateTime = (& $script:Ago 1) } }) }; Expected = 'fail' }
        @{ Why = 'resolved alerts nobody classified'; Alerts = { 1..5 | ForEach-Object { & $script:Raised @{ classification = $null } } }; Expected = 'fail' }
        @{ Why = 'one of ten still new after eight days'; Alerts = { (1..9 | ForEach-Object { & $script:Raised }) + @((& $script:Raised @{ status = 'new'; classification = $null; createdDateTime = (& $script:Ago 200) })) }; Expected = 'fail' }
        @{ Why = 'no alert'; Alerts = { }; Expected = 'notApplicable' }
        @{ Why = 'four alerts'; Alerts = { 1..4 | ForEach-Object { & $script:Raised @{ classification = 'unknown' } } }; Expected = 'notApplicable' }
        @{ Why = 'five, one of another service'; Alerts = { (1..4 | ForEach-Object { & $script:Raised @{ classification = 'unknown' } }) + @((& $script:Raised @{ serviceSource = 'microsoftSentinel' })) }; Expected = 'notApplicable' }
        @{ Why = 'one in five that does not say its classification, and could be stale'; Alerts = { (1..4 | ForEach-Object { & $script:Raised }) + @((& $script:Raised @{ status = 'new'; createdDateTime = (& $script:Ago 200) } @('classification'))) }; Expected = 'notEvaluated' }
        @{ Why = 'two in five that do not say their classification'; Alerts = { (1..3 | ForEach-Object { & $script:Raised }) + @(1..2 | ForEach-Object { & $script:Raised @{} @('classification') }) }; Expected = 'notEvaluated' }
        @{ Why = 'one in five that does not say its classification and is resolved'; Alerts = { (1..4 | ForEach-Object { & $script:Raised }) + @((& $script:Raised @{} @('classification'))) }; Expected = 'pass' }
        @{ Why = 'one in five unclassified that does not say its status, after eight days'; Alerts = { (1..4 | ForEach-Object { & $script:Raised }) + @((& $script:Raised @{ classification = 'unknown'; createdDateTime = (& $script:Ago 200) } @('status'))) }; Expected = 'notEvaluated' }
        @{ Why = 'one in five new and unclassified that does not say when it was raised'; Alerts = { (1..4 | ForEach-Object { & $script:Raised }) + @((& $script:Raised @{ status = 'new'; classification = 'unknown' } @('createdDateTime'))) }; Expected = 'notEvaluated' }
        @{ Why = 'a ratio far under the bar whatever the unsaid ones are'; Alerts = { (1..5 | ForEach-Object { & $script:Raised @{ classification = 'unknown' } }) + @((& $script:Raised @{} @('classification'))) }; Expected = 'fail' }
    ) {
        $r = & $script:Judge 'EP-053' (& $script:Collect -Raised @(& $Alerts))
        $r.status | Should -Be $Expected -Because $r.reason
    }

    It 'is not applicable only when the list was read whole' {
        $r = & $script:Judge 'EP-053' (& $script:Collect -Raised @((& $script:Raised)))
        $r.reason | Should -Match 'raised 1 alert in the last 30 days.*5 or more'
        (& $script:Judge 'EP-053' (& $script:Write '' $null)).status | Should -Be 'notEvaluated'
        (& $script:Judge 'EP-053' (& $script:Write 'def-12-identity-alerts' @{ Open = 0; Classified = 0; ClassifiedUnknown = 0; Stale = 0; StaleUnknown = 0 })).status | Should -Be 'notEvaluated' -Because 'the file does not say how many there were'
        # The list stopped part way: no file, so no count of it.
        $dir = Join-Path $script:Root 'stopped'; New-Item -ItemType Directory -Path $dir | Out-Null
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest { if ($Uri -match '^security/alerts_v2.*createdDateTime ge') { & $OnPage @(@{ status = 'new'; classification = 'unknown' }); throw 'stopped part way' }; if ($Uri -notmatch '^security/alerts_v2') { throw 'refused in this test' } }
        InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; N = $script:Now } { param($D, $N) $null = Invoke-PostureDefenderCollection -Folder $D -AsOf $N -WarningAction SilentlyContinue 6>$null }
        (& $script:Judge 'EP-053' $dir).status | Should -Be 'notEvaluated'
    }

    It 'reads the thirty days and says so' {
        $dir = & $script:Collect -Raised @((& $script:Raised))
        @($script:Asked | Where-Object { $_ -match "^v1\.0 GET security/alerts_v2.*createdDateTime ge 2026-10-31T12:00:00Z" }).Count | Should -Be 1
        (& $script:Read $dir 'def-12-identity-alerts').WindowDays | Should -Be 30
    }
}

Describe 'Mail incidents (EP-054, 41041)' {
    It '<Expected> for an incident <Why>' -ForEach @(
        @{ Why = 'with no owner and no change for 25 hours'; Change = @{ assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z' }; Without = @(); Expected = 'fail' }
        @{ Why = 'in progress with a blank owner, over the weekend'; Change = @{ status = 'inProgress'; assignedTo = ' '; lastUpdateDateTime = '2026-11-28T11:00:00Z' }; Without = @(); Expected = 'fail' }
        @{ Why = 'with an owner and no change for 25 hours'; Change = @{ lastUpdateDateTime = '2026-11-29T11:00:00Z' }; Without = @(); Expected = 'pass' }
        @{ Why = 'with no owner, changed today'; Change = @{ assignedTo = $null }; Without = @(); Expected = 'pass' }
        @{ Why = 'of another service'; Change = @{ assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z'; alerts = @(@{ serviceSource = 'microsoftDefenderForEndpoint' }) }; Without = @(); Expected = 'pass' }
        @{ Why = 'with none of its alerts sent'; Change = @{ assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z'; alerts = @() }; Without = @(); Expected = 'pass' }
        @{ Why = 'that Graph sends although it is resolved'; Change = @{ status = 'resolved'; assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z' }; Without = @(); Expected = 'pass' }
        @{ Why = 'that does not carry its alerts'; Change = @{ assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z' }; Without = @('alerts'); Expected = 'notEvaluated' }
        @{ Why = 'whose alerts are null'; Change = @{ assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z'; alerts = $null }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'whose alert does not say its service'; Change = @{ assignedTo = $null; lastUpdateDateTime = '2026-11-29T11:00:00Z'; alerts = @(@{ status = 'new' }) }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'that does not say who has it'; Change = @{ lastUpdateDateTime = '2026-11-29T11:00:00Z' }; Without = @('assignedTo'); Expected = 'notEvaluated' }
        @{ Why = 'that does not say when it changed'; Change = @{ assignedTo = $null }; Without = @('lastUpdateDateTime'); Expected = 'notEvaluated' }
    ) {
        $dir = & $script:Collect -Mail @((& $script:Incident $Change $Without))
        Get-Content -Raw -LiteralPath (Join-Path $dir 'def-13-mail-incidents.json') | Should -Not -Match 'Dana|contoso'
        $r = & $script:Judge 'EP-054' $dir
        $r.status | Should -Be $Expected -Because $r.reason
    }

    It 'says what a small tenant with nobody on weekends does' {
        $check = InModuleScope TenantKeep.Posture { @((Import-PostureCheckCatalog).checks | Where-Object { $_.id -eq 'EP-054' })[0] }
        "$($check.narrative) $(@($check.remediation) -join ' ')" | Should -Match 'small.*weekend'
    }

    It 'reads thirty days of open incidents from v1.0 in one list, and has no answer without the file' {
        $null = & $script:Collect
        @($script:Asked | Where-Object { $_ -match "^v1\.0 GET security/incidents.*createdDateTime ge 2026-10-31T12:00:00Z.*expand=alerts" }).Count | Should -Be 1
        (& $script:Judge 'EP-054' (& $script:Write '' $null)).status | Should -Be 'notEvaluated'
        foreach ($k in 'Stale', 'Unknown') { (& $script:Judge 'EP-054' (& $script:Write 'def-13-mail-incidents' (& $script:Made @{ Open = 0; Stale = 0; Unknown = 0 } @{} @($k)))).status | Should -Be 'notEvaluated' }
    }
}

Describe 'Devices Defender sees and does not protect (EP-055)' {
    It '<Expected> for a device <Why>' -ForEach @(
        @{ Why = 'that can be onboarded'; Change = @{}; Without = @(); Expected = 'fail' }
        @{ Why = 'that somebody excluded'; Change = @{ IsExcluded = $true }; Without = @(); Expected = 'pass' }
        @{ Why = 'that is seen now and then, as 1 and 0'; Change = @{ IsExcluded = 0; IsTransient = 1 }; Without = @(); Expected = 'pass' }
        @{ Why = 'that cannot be onboarded'; Change = @{ OnboardingStatus = 'Unsupported' }; Without = @(); Expected = 'pass' }
        @{ Why = 'of which too little is known'; Change = @{ OnboardingStatus = 'Insufficient info' }; Without = @(); Expected = 'pass' }
        @{ Why = 'of a status Defender does not name yet'; Change = @{ OnboardingStatus = 'Pending' }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'that does not say whether it is excluded'; Change = @{ IsExcluded = $null }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'that does not say whether it is transient'; Change = @{}; Without = @('IsTransient'); Expected = 'notEvaluated' }
        @{ Why = 'that does not say its status'; Change = @{}; Without = @('OnboardingStatus'); Expected = 'notEvaluated' }
        @{ Why = 'group that does not say how many'; Change = @{}; Without = @('Devices'); Expected = 'notEvaluated' }
    ) {
        $row = & $script:Made @{ OnboardingStatus = 'Can be onboarded'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; IsExcluded = $false; IsTransient = $false; Devices = 3 } $Change $Without
        $dir = & $script:Collect -Hunt @{ '^DeviceInfo.*by OnboardingStatus' = @($row, @{ OnboardingStatus = 'Onboarded'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; IsExcluded = $false; IsTransient = $false; Devices = 9 }) }
        $r = & $script:Judge 'EP-055' $dir
        $r.status | Should -Be $Expected -Because $r.reason
        if ($Expected -eq 'fail') { @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Windows11, Workstation: 3 devices that can be onboarded and are not') }
    }

    It 'has no answer with no onboarded device to look around it, or without its rows' {
        (& $script:Judge 'EP-055' (& $script:Collect -Hunt @{ '^DeviceInfo.*by OnboardingStatus' = @() })).status | Should -Be 'notEvaluated'
        (& $script:Judge 'EP-055' (& $script:Write 'def-14-discovered-devices' @{ WindowDays = 7 })).status | Should -Be 'notEvaluated'
        (& $script:Judge 'EP-055' (& $script:Write '' $null)).status | Should -Be 'notEvaluated'
    }
}

Describe 'Devices with critical credentials (EP-056, MT.1086; EP-057)' {
    It 'EP-056 fails on a device Maester''s query names, and keeps counts of the people' {
        $dir = & $script:Collect -Hunt @{ 'let non_critical_users' = @(@{ DeviceName = 'JUMP-1'; CriticalUsers = 1; OtherUsers = 4; CriticalUserList = @('secret-admin') }) }
        Get-Content -Raw -LiteralPath (Join-Path $dir 'def-15-shared-credentials.json') | Should -Not -Match 'secret-admin'
        $r = & $script:Judge 'EP-056' $dir
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].name | Should -Be 'JUMP-1'
        $r.affected[0].detail | Should -Match '1 account of the highest criticality and 4 other accounts'
        (& $script:Judge 'EP-056' (& $script:Collect -Hunt @{ 'let non_critical_users' = @() })).status | Should -Be 'pass'
        (& $script:Judge 'EP-056' (& $script:Write 'def-15-shared-credentials' @{ Other = 1 })).status | Should -Be 'notEvaluated'
        (& $script:Judge 'EP-056' (& $script:Write '' $null)).status | Should -Be 'notEvaluated'
    }

    It 'EP-057 <Expected> for a device <Why>' -ForEach @(
        @{ Why = 'that says it has no TPM'; Row = @{ DeviceName = 'PC-1'; TpmSupported = 'false'; TpmEnabled = 'false'; TpmActivated = 'false'; CriticalUsers = 2 }; Expected = 'fail' }
        @{ Why = 'that says it has none, and no more'; Row = @{ DeviceName = 'PC-1'; TpmSupported = 'False'; TpmEnabled = ''; TpmActivated = ''; CriticalUsers = 2 }; Expected = 'fail' }
        @{ Why = 'that says nothing, as a Mac does'; Row = @{ DeviceName = 'MAC-1'; TpmSupported = ''; TpmEnabled = ''; TpmActivated = ''; CriticalUsers = 2 }; Expected = 'notEvaluated' }
        @{ Why = 'whose TPM is on'; Row = @{ DeviceName = 'PC-2'; TpmSupported = 'true'; TpmEnabled = 'true'; TpmActivated = 'true'; CriticalUsers = 2 }; Expected = 'pass' }
        @{ Why = 'row with no TPM columns'; Row = @{ DeviceName = 'PC-3'; CriticalUsers = 2 }; Expected = 'notEvaluated' }
    ) {
        $dir = & $script:Collect -Hunt @{ 'let no_tpm_devices' = @(, $Row) }
        $r = & $script:Judge 'EP-057' $dir
        $r.status | Should -Be $Expected -Because $r.reason
    }

    It 'EP-057 fails on one device when another says nothing, and passes when there is none' {
        $dir = & $script:Collect -Hunt @{ 'let no_tpm_devices' = @(@{ DeviceName = 'MAC-1'; TpmSupported = '' }, @{ DeviceName = 'PC-1'; TpmSupported = 'false'; CriticalUsers = 1 }) }
        $r = & $script:Judge 'EP-057' $dir
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('PC-1')
        (& $script:Judge 'EP-057' (& $script:Collect -Hunt @{ 'let no_tpm_devices' = @() })).status | Should -Be 'pass'
        (& $script:Judge 'EP-057' (& $script:Write '' $null)).status | Should -Be 'notEvaluated'
    }
}

Describe 'What is asked of Defender, and what its refusals say' {
    BeforeAll {
        # A tenant with Defender for Endpoint P2, whose every request is answered by the test's own mock.
        $script:Licensed = {
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            ConvertTo-Json -InputObject @(@{ skuPartNumber = 'X'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'WINDEFATP' }) }) -Depth 5 | Set-Content -LiteralPath (Join-Path $dir '01-subscribed-skus.json')
            $dir
        }
    }

    # A live run of 0.4.1 had 500 eight times on the open alerts, asked with $select and evidence in it. Microsoft's v1.0
    # page for the list (List alerts_v2) documents $filter (serviceSource, status and createdDateTime among the
    # properties), $top, $skip and $count, and not $select (verify).
    It 'asks for the Defender for Identity alerts with $filter and $top only' {
        $null = & $script:Collect -Open @((& $script:Open)) -Raised @((& $script:Raised))
        $mdi = @($script:Asked | Where-Object { $_ -match "GET security/alerts_v2\?\`$filter=serviceSource eq 'microsoftDefenderForIdentity'" })
        $mdi.Count | Should -Be 2
        foreach ($asked in $mdi) {
            $asked | Should -Not -Match '\$select' -Because 'the page does not document it'
            $asked | Should -Match '&\$top=100 '
            $asked | Should -Not -Match ' ne ' -Because 'the open alerts are asked for by the statuses that are open'
        }
    }

    # The same run had 400 Bad Request to the hunting query for devices exposed to the internet, which then read only
    # as a step that could not be read. Advanced hunting says in its answer what it could not run.
    It 'says why advanced hunting refused a query, for <Why>' -ForEach @(
        @{ Why = 'a table this tenant does not have'; Said = "Failed to resolve table or column expression named 'DeviceTvmSoftwareVulnerabilitiesKB'"; Expect = "Advanced hunting in this tenant has no table or column named 'DeviceTvmSoftwareVulnerabilitiesKB', so this read does not exist here*"; Cause = 'notProvisioned' }
        @{ Why = 'a query it cannot run'; Said = "Query could not be parsed at 'x' on line [3,10]"; Expect = 'Advanced hunting refused the query as written (400 Bad Request): Query could not be parsed at ''x'' on line `[3,10`]. Collecting again*'; Cause = 'unknown' }
        @{ Why = 'an answer with no reason'; Said = ''; Expect = 'Advanced hunting refused the query as written (400 Bad Request). Microsoft gave no reason.*'; Cause = 'unknown' }
    ) {
        $dir = & $script:Licensed
        $failed = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; Said = $Said } {
            param($D, $Said)
            $script:HuntRefusal = $Said
            Clear-PostureEvidenceCache -Confirm:$false
            Mock Invoke-PostureGraphRequest { if ($Uri -eq 'security/runHuntingQuery') { throw "Response status code does not indicate success: BadRequest (Bad Request). [POST https://graph.microsoft.com/v1.0/security/runHuntingQuery] $($script:HuntRefusal)".TrimEnd() }; throw 'refused in this test' }
            $null = Invoke-PostureDefenderCollection -Folder $D -WarningAction SilentlyContinue 6>$null
            @(Read-PostureRunFailure -Folder $D | Where-Object { $_['step'] -eq 'Devices exposed to the internet' } | ForEach-Object { [pscustomobject]@{ message = [string]$_['message']; cause = [string]$_['cause'] } })
        }
        @($failed).Count | Should -Be 1
        $failed = @($failed)
        $failed[0].message | Should -BeLike $Expect
        $failed[0].message | Should -Not -Match 'does not indicate success' -Because 'the sentence says what the status means'
        $failed[0].cause | Should -Be $Cause
    }

    It 'leaves any other refusal of a hunting query as Microsoft gave it' {
        $dir = & $script:Licensed
        $failed = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } {
            param($D)
            Clear-PostureEvidenceCache -Confirm:$false
            Mock Invoke-PostureGraphRequest { if ($Uri -eq 'security/runHuntingQuery') { throw 'Response status code does not indicate success: Forbidden (Forbidden). [POST https://graph.microsoft.com/v1.0/security/runHuntingQuery] Insufficient privileges' }; throw 'refused in this test' }
            $null = Invoke-PostureDefenderCollection -Folder $D -WarningAction SilentlyContinue 6>$null
            @(Read-PostureRunFailure -Folder $D | Where-Object { $_['step'] -eq 'Devices exposed to the internet' } | ForEach-Object { [pscustomobject]@{ message = [string]$_['message']; cause = [string]$_['cause'] } })
        }
        $failed = @($failed)
        $failed[0].message | Should -BeLike '*Forbidden*Insufficient privileges'
        $failed[0].cause | Should -Be 'permission'
    }

    It 'sends a query for exposed devices whose brackets close and that reads only the four tables it names' {
        $dir = & $script:Licensed
        $query = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } {
            param($D)
            Clear-PostureEvidenceCache -Confirm:$false
            $script:Queries = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-PostureGraphRequest { if ($Uri -eq 'security/runHuntingQuery') { $script:Queries.Add([string]$Body.Query); return @{ results = @() } }; throw 'refused in this test' }
            $null = Invoke-PostureDefenderCollection -Folder $D -WarningAction SilentlyContinue 6>$null
            @($script:Queries | Where-Object { $_ -match 'let epss_threshold' })
        }
        @($query).Count | Should -Be 1
        $q = @($query)[0]
        foreach ($pair in @('(', ')'), @('[', ']')) { ([regex]::Matches($q, [regex]::Escape($pair[0]))).Count | Should -Be ([regex]::Matches($q, [regex]::Escape($pair[1]))).Count }
        ([regex]::Matches($q, "'")).Count % 2 | Should -Be 0 -Because 'every quoted text closes'
        # A table starts a pipeline on a line of its own; the query's own names (xspm_base, cve_base) start in lower case.
        @([regex]::Matches($q, '(?m)^\s*([A-Z]\w+)\s*$') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) | Should -Be @('DeviceNetworkEvents', 'DeviceTvmSoftwareVulnerabilities', 'DeviceTvmSoftwareVulnerabilitiesKB', 'ExposureGraphNodes')
    }
}

Describe 'What is asked of a tenant without the licence' {
    It 'makes the requests a tenant''s subscriptions cover, and no other' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            foreach ($case in @(
                    @{ Plan = 'EXCHANGE_S_STANDARD'; Files = @() }
                    @{ Plan = 'ATA'; Files = 'def-12-identity-alerts' }
                    @{ Plan = 'THREAT_INTELLIGENCE'; Files = 'def-13-mail-incidents' }
                    @{ Plan = 'WINDEFATP'; Files = 'def-14-discovered-devices', 'def-15-shared-credentials', 'def-16-critical-credentials-tpm' }
                )) {
                Mock Invoke-PostureGraphRequest { if ($Uri -eq 'security/runHuntingQuery') { return @{ results = @() } } }
                $folder = Join-Path $Root "gate-$($case.Plan)"
                New-Item -ItemType Directory -Path $folder | Out-Null
                ConvertTo-Json -InputObject @(@{ skuPartNumber = 'X'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = $case.Plan }) }) -Depth 5 | Set-Content -LiteralPath (Join-Path $folder '01-subscribed-skus.json')
                Clear-PostureEvidenceCache -Confirm:$false
                $null = Invoke-PostureDefenderCollection -Folder $folder -WarningAction SilentlyContinue 6>$null
                @(Get-ChildItem -LiteralPath $folder -Filter 'def-1*.json' | ForEach-Object BaseName | Where-Object { $_ -match '^def-1[2-6]-' } | Sort-Object) | Should -Be @($case.Files) -Because $case.Plan
            }
        }
    }
}
