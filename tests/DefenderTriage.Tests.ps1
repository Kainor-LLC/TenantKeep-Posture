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
        # The exposure steps count the keys their nodes carry (EP-041, EP-042, EP-056, EP-057): unless a test says
        # otherwise, every node carries every key.
        $probe = '^ExposureGraphNodes\b.*\| summarize Nodes = count\(\)'
        if (-not $Hunt.ContainsKey($probe)) { $Hunt[$probe] = @(@{ Nodes = 5; WithKey0 = 5; WithKey1 = 5 }) }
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
        param([string] $Id, [string] $Dir, [string] $IdentityModel = 'hybrid-connect')
        foreach ($f in '09-intune-config-profiles-settings-catalog', '09-intune-policy-settings') { '[]' | Set-Content -LiteralPath (Join-Path $Dir "$f.json") }
        $pf = Join-Path $Dir 'p.json'
        # An empty identity model is a profile that does not say it.
        $said = [ordered]@{ version = 1; licenses = @('E5', 'MDE2', 'MDI', 'MDO2') }
        if ($IdentityModel) { $said.identityModel = $IdentityModel }
        ConvertTo-Json -InputObject $said | Set-Content -LiteralPath $pf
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

    # Defender for Identity watches on-premises Active Directory: its sensors run on domain controllers, AD CS, AD FS
    # and Entra Connect servers. A tenant the profile calls cloud-only, where nothing collected shows an on-premises
    # directory or a sensor, has nothing for it to mark as compromised. The directory's own answer, 01-organization.json, is needed: Graph answers onPremisesSyncEnabled null for a
    # directory that has never synced. Each case has that file as such a directory writes it unless Org says otherwise.
    It '<Expected> with no alert in thirty days where the profile says <Model> and <Why>' -ForEach @(
        @{ Model = 'cloud-only'; Why = 'nothing shows an on-premises directory'; Add = @{}; Org = 'never'; Expected = 'notApplicable' }
        @{ Model = 'cloud-only'; Why = 'the directory says it syncs from AD'; Add = @{}; Org = 'synced'; Expected = 'notEvaluated' }
        @{ Model = 'cloud-only'; Why = '01-organization.json was not collected'; Add = @{}; Org = 'absent'; Expected = 'notEvaluated' }
        @{ Model = 'cloud-only'; Why = 'the directory does not say whether it syncs'; Add = @{}; Org = 'unsaid'; Expected = 'notEvaluated' }
        @{ Model = 'cloud-only'; Why = '01-organization.json lists nothing'; Add = @{}; Org = 'empty'; Expected = 'notEvaluated' }
        @{ Model = 'cloud-only'; Why = 'the AD collector''s forest file is there'; Add = @{ 'ad-01-forest-domain' = @{ ForestName = 'corp.example' } }; Org = 'never'; Expected = 'notEvaluated' }
        @{ Model = 'cloud-only'; Why = 'a sensor that is stopped'; Add = @{ '13-mdi-sensors' = @(, @{ Id = 's1'; ServiceStatus = 'stopped' }) }; Org = 'never'; Expected = 'notEvaluated' }
        @{ Model = 'cloud-only'; Why = 'a sensor that runs'; Add = @{ '13-mdi-sensors' = @(, @{ Id = 's1'; ServiceStatus = 'running' }) }; Org = 'never'; Expected = 'pass' }
        @{ Model = 'hybrid-connect'; Why = 'nothing shows an on-premises directory'; Add = @{}; Org = 'never'; Expected = 'notEvaluated' }
        @{ Model = ''; Why = 'nothing shows an on-premises directory'; Add = @{}; Org = 'never'; Expected = 'notEvaluated' }
    ) {
        $dir = & $script:Collect
        $files = @{}; foreach ($k in $Add.get_Keys()) { $files[$k] = $Add[$k] }
        switch ($Org) {
            'never' { $files['01-organization'] = @(, @{ id = 'org'; onPremisesSyncEnabled = $null }) }
            'synced' { $files['01-organization'] = @(, @{ id = 'org'; onPremisesSyncEnabled = $true }) }
            'unsaid' { $files['01-organization'] = @(, @{ id = 'org' }) }
            'empty' { $files['01-organization'] = @() }
        }
        foreach ($k in $files.get_Keys()) { ConvertTo-Json -InputObject $files[$k] -Depth 5 -AsArray:($files[$k] -is [array]) | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        $r = & $script:Judge 'EP-052' $dir $Model
        $r.status | Should -Be $Expected -Because $r.reason
        if ($Expected -eq 'notApplicable') {
            $r.reason | Should -Match 'cloud-only'
            $r.reason | Should -Match 'Defender for Identity watches on-premises Active Directory'
            $r.reason | Should -Not -Match '\u2014' -Because 'user-facing text has no em dash (U+2014)'
        }
    }

    It 'stays as it was on a cloud-only tenant whose 01-organization.json was read in part' {
        # The journal says the step wrote the file and then failed, written as ExperienceFacts.Tests.ps1 writes it.
        $dir = & $script:Collect
        ConvertTo-Json -InputObject @(, @{ id = 'org'; onPremisesSyncEnabled = $null }) -Depth 5 | Set-Content -LiteralPath (Join-Path $dir '01-organization.json')
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { param($D) (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Organization' }
            @{ kind = 'file'; name = '01-organization'; rows = 1; bytes = 60; collector = 'Entra'; step = 'Organization' }
            @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Organization'; cause = 'unknown'; message = 'The rest of the organization could not be read.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        InModuleScope TenantKeep.Posture { foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        @(InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { param($D) Get-PosturePartialEvidence -Folder $D | ForEach-Object { [string]$_.name } }) | Should -Contain '01-organization'
        $r = & $script:Judge 'EP-052' $dir 'cloud-only'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'still fails on a cloud-only tenant where Defender for Identity marks an account compromised' {
        $r = & $script:Judge 'EP-052' (& $script:Collect -Open @((& $script:Open))) 'cloud-only'
        $r.status | Should -Be 'fail' -Because 'an alert shows it watches something here'
        (& $script:Judge 'EP-052' (& $script:Collect -Raised @((& $script:Raised))) 'cloud-only').status | Should -Be 'pass'
        (& $script:Judge 'EP-052' (& $script:Write 'def-12-identity-alerts' @{ Open = 0; CompromisedNotRemediated = 0; CompromisedInProgress = 0; CompromisedUnknown = 0 }) 'cloud-only').status | Should -Be 'notEvaluated' -Because 'a file that does not say how many were raised does not show there were none'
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

# The exposure graph queries (EP-041, EP-042, EP-056, EP-057) read keys inside NodeProperties, a dynamic column whose
# keys getschema cannot list. A key Microsoft does not send reads as null, a filter on it keeps no row, and no row was
# read as nothing found. Each step now counts, beside its answer, the nodes of each kind it reads and how many carry
# each key; an empty answer from a graph whose nodes carry none of a key is no answer.
Describe 'Exposure graph keys the queries read (EP-041, EP-042, EP-056, EP-057)' {
    BeforeAll {
        $script:ExposureFile = @{ 'EP-041' = 'def-09-exposed-devices'; 'EP-042' = 'def-10-critical-credentials'; 'EP-056' = 'def-15-shared-credentials'; 'EP-057' = 'def-16-critical-credentials-tpm' }
        $script:ExposureKeys = @{
            'EP-041' = @(@{ Kind = 'device'; Key = 'rawData.exposureScore' }, @{ Kind = 'device'; Key = 'rawData.highRiskVulnerabilityInsights' })
            'EP-042' = @(@{ Kind = 'device'; Key = 'rawData.hasGuardMisconfigurations' }, @{ Kind = 'user'; Key = 'rawData.criticalityLevel.criticalityLevel' })
            'EP-056' = @(@{ Kind = 'user'; Key = 'rawData.criticalityLevel.criticalityLevel' })
            'EP-057' = @(@{ Kind = 'user'; Key = 'rawData.criticalityLevel.criticalityLevel' })
        }
        $script:ExposureRow = @{
            'EP-041' = @{ DeviceName = 'PC-1'; MaxEpssScore = 0.4; MaxCvssScore = 9.8; CveList = @('CVE-2026-0001'); PublicOpenPortList = @(3389) }
            'EP-042' = @{ DeviceName = 'PC-1'; CriticalUsers = 2 }
            'EP-056' = @{ DeviceName = 'JUMP-1'; CriticalUsers = 1; OtherUsers = 4 }
            'EP-057' = @{ DeviceName = 'PC-1'; TpmSupported = 'false'; TpmEnabled = 'false'; TpmActivated = 'false'; CriticalUsers = 2 }
        }
        # What a step writes beside its rows: every node of each kind carries every key, except the one named.
        $script:NodeKeys = {
            param([string] $Id, [string] $Absent = '', [int] $Nodes = 5)
            , @($script:ExposureKeys[$Id] | ForEach-Object { [ordered]@{ Kind = $_.Kind; Key = $_.Key; Nodes = $Nodes; WithKey = $(if ($_.Key -eq $Absent) { 0 } else { $Nodes }) } })
        }
        $script:Exposure = { param([string] $Id, [object[]] $Rows, $NodeKeys) $doc = [ordered]@{ Rows = @($Rows) }; if ($null -ne $NodeKeys) { $doc.NodeKeys = @($NodeKeys) }; & $script:Write $script:ExposureFile[$Id] $doc }
    }

    It '<Id> has no answer from an empty answer when the nodes carry no <Key>' -ForEach @(
        @{ Id = 'EP-041'; Key = 'rawData.exposureScore' }
        @{ Id = 'EP-041'; Key = 'rawData.highRiskVulnerabilityInsights' }
        @{ Id = 'EP-042'; Key = 'rawData.hasGuardMisconfigurations' }
        @{ Id = 'EP-042'; Key = 'rawData.criticalityLevel.criticalityLevel' }
        @{ Id = 'EP-056'; Key = 'rawData.criticalityLevel.criticalityLevel' }
        @{ Id = 'EP-057'; Key = 'rawData.criticalityLevel.criticalityLevel' }
    ) {
        $r = & $script:Judge $Id (& $script:Exposure $Id @() (& $script:NodeKeys $Id $Key))
        $r.status | Should -Be 'notEvaluated' -Because 'a filter on a key no node carries keeps no row, which is not none found'
        $r.reason | Should -Match ([regex]::Escape($Key))
        $r.reason | Should -Match '\b5\b' -Because 'the reason says how many nodes there were'
    }

    It '<Id> passes an empty answer when every key it reads is there' -ForEach @(
        @{ Id = 'EP-041' }, @{ Id = 'EP-042' }, @{ Id = 'EP-056' }, @{ Id = 'EP-057' }
    ) {
        $r = & $script:Judge $Id (& $script:Exposure $Id @() (& $script:NodeKeys $Id))
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It '<Id> passes an empty answer from a graph with no node of the kind it reads, as it did before' -ForEach @(
        @{ Id = 'EP-041' }, @{ Id = 'EP-042' }, @{ Id = 'EP-056' }, @{ Id = 'EP-057' }
    ) {
        $r = & $script:Judge $Id (& $script:Exposure $Id @() (& $script:NodeKeys $Id -Nodes 0))
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It '<Id> fails on what it found, whether or not the keys were counted' -ForEach @(
        @{ Id = 'EP-041' }, @{ Id = 'EP-042' }, @{ Id = 'EP-056' }, @{ Id = 'EP-057' }
    ) {
        foreach ($keys in @((& $script:NodeKeys $Id), (& $script:NodeKeys $Id $script:ExposureKeys[$Id][0].Key), $null)) {
            $r = & $script:Judge $Id (& $script:Exposure $Id @($script:ExposureRow[$Id]) $keys)
            $r.status | Should -Be 'fail' -Because 'a device found is a finding, whatever else the graph lacks'
            $r.affected[0].name | Should -Be $script:ExposureRow[$Id].DeviceName
        }
    }

    It '<Id> has no answer from an empty answer whose file does not say <Why>' -ForEach @(
        foreach ($id in 'EP-041', 'EP-042', 'EP-056', 'EP-057') {
            @{ Id = $id; Why = 'which keys the nodes carry'; Change = { param($k) $null } }
            @{ Id = $id; Why = 'how many nodes carry a key'; Change = { param($k) @($k | ForEach-Object { $_.Remove('WithKey'); $_ }) } }
            @{ Id = $id; Why = 'how many nodes there are'; Change = { param($k) @($k | ForEach-Object { $_.Remove('Nodes'); $_ }) } }
            @{ Id = $id; Why = 'a key the query reads'; Change = { param($k) @($k | Select-Object -Skip 1) } }
        }
    ) {
        $keys = & $Change (& $script:NodeKeys $Id)
        if ($null -ne $keys -and @($keys).Count -eq 0) { $keys = @(@{ Kind = 'other'; Key = 'rawData.other'; Nodes = 5; WithKey = 5 }) }
        $r = & $script:Judge $Id (& $script:Exposure $Id @() $keys)
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'counts, beside each answer, the nodes of each kind and how many carry each key it reads' {
        $probe = '^ExposureGraphNodes\b.*\| summarize Nodes = count\(\)'
        # Every count has 7 nodes; the first key it asks for is carried by all of them and a second by none.
        $answers = @{
            $probe                     = @(@{ Nodes = 7; WithKey0 = 7; WithKey1 = 0 })
            'let epss_threshold'       = @()
            'let no_credguard_devices' = @()
            'let xspm_users'           = @()
            'let no_tpm_devices'       = @()
            '\| getschema \|'           = @('CveId', 'EpssScore', 'CvssScore', 'CvssVector', 'IsExploitAvailable', 'AffectedSoftware' | ForEach-Object { @{ ColumnName = $_ } })
        }
        $dir = & $script:Collect -Hunt $answers
        foreach ($id in 'EP-041', 'EP-042', 'EP-056', 'EP-057') {
            $doc = & $script:Read $dir $script:ExposureFile[$id]
            @($doc.Rows).Count | Should -Be 0
            $doc.Contains('NodeKeys') | Should -BeTrue -Because "$id's file says which keys its nodes carry"
            foreach ($want in $script:ExposureKeys[$id]) {
                $have = @($doc.NodeKeys | Where-Object { $_.Kind -eq $want.Kind -and $_.Key -eq $want.Key })
                $have.Count | Should -Be 1 -Because "$id counts $($want.Kind) nodes with $($want.Key)"
                $have[0].Nodes | Should -Be 7
            }
            (& $script:Judge $id $dir).status | Should -Be $(if ($id -eq 'EP-041') { 'notEvaluated' } else { 'pass' }) -Because 'only EP-041 reads two keys of one kind, and its second is carried by none here'
        }
    }

    It 'asks for the keys by the paths the queries read, of the nodes the queries read' {
        $queries = InModuleScope TenantKeep.Posture -Parameters @{ D = (Join-Path $script:Root ([guid]::NewGuid().ToString('n'))) } {
            param($D)
            New-Item -ItemType Directory -Path $D | Out-Null
            $script:Queries = [System.Collections.Generic.List[string]]::new()
            Clear-PostureEvidenceCache -Confirm:$false
            Mock Invoke-PostureGraphRequest {
                if ($Uri -ne 'security/runHuntingQuery') { throw 'refused in this test' }
                $q = [string]$Body.Query; $script:Queries.Add($q)
                if ($q -match '\| getschema \| where ColumnName in \((?<names>[^)]*)\)') { return @{ results = @([regex]::Matches($Matches['names'], "'([^']+)'") | ForEach-Object { @{ ColumnName = $_.Groups[1].Value } }) } }
                @{ results = @() }
            }
            $null = Invoke-PostureDefenderCollection -Folder $D -WarningAction SilentlyContinue 6>$null
            @($script:Queries | Where-Object { $_ -match '^ExposureGraphNodes\b.*\| summarize Nodes = count\(\)' })
        }
        $device = @($queries | Where-Object { $_ -match "EntityIds\.type == 'DeviceInventoryId'" })
        $device.Count | Should -Be 1
        $device[0] | Should -Match ([regex]::Escape("isnotnull(parse_json(NodeProperties)['rawData']['exposureScore'])"))
        $device[0] | Should -Match ([regex]::Escape("isnotnull(parse_json(NodeProperties)['rawData']['highRiskVulnerabilityInsights'])"))
        $guard = @($queries | Where-Object { $_ -match "NodeLabel in \('device', 'microsoft\.compute/virtualmachines'\)" })
        $guard.Count | Should -Be 1
        $guard[0] | Should -Match ([regex]::Escape("isnotnull(parse_json(NodeProperties)['rawData']['hasGuardMisconfigurations'])"))
        $users = @($queries | Where-Object { $_ -match "NodeLabel == 'user'" })
        $users.Count | Should -Be 3 -Because 'EP-042, EP-056 and EP-057 each count the users they read'
        foreach ($q in $users) { $q | Should -Match ([regex]::Escape("isnotnull(parse_json(NodeProperties)['rawData']['criticalityLevel']['criticalityLevel'])")) }
        foreach ($q in $queries) {
            $q | Should -Match '\| summarize NodeProperties = take_any\(NodeProperties\) by NodeId \|' -Because 'a node is counted once, however many entity ids it has'
            $q | Should -Not -Match '\b(set|update|delete|drop|create|alter)\b' -Because 'the query only reads'
        }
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

    # Connor's second live run (2026-12-01), a tenant with Business Premium and the Defender Suite: advanced hunting
    # refused the query for devices exposed to the internet with "'distinct' operator: Failed to resolve scalar
    # expression named 'EpssScore'", and the step said Microsoft gave no reason. The response as the Graph SDK hands it
    # over: the request, the status, the headers (one of which, x-ms-ags-diagnostic, is JSON of its own) and the body,
    # whose error object carries code, message and innerError as Microsoft's page on Graph error responses documents
    # it. Where the SDK puts the headers is not seen on a live 400 (verify); each body shape below is one the wrapper
    # reads.
    It 'puts Microsoft''s reason for a refused hunting query into the step''s message, for <Why>' -ForEach @(
        @{ Why = 'a body after a header that holds JSON'; Body = '{"error":{"code":"BadRequest","message":"Query execution has failed due to a semantic error: ''distinct'' operator: Failed to resolve scalar expression named ''EpssScore''","innerError":{"date":"2026-12-01T10:00:00","request-id":"00000000-0000-0000-0000-000000000001","client-request-id":"00000000-0000-0000-0000-000000000002"}}}'; Expect = "*no table or column named 'EpssScore'*Failed to resolve scalar expression named 'EpssScore'*" }
        @{ Why = 'a reason in innerError under an empty message'; Body = '{"error":{"code":"BadRequest","message":"","innerError":{"message":"Semantic error: ''distinct'' operator: Failed to resolve scalar expression named ''EpssScore''","date":"2026-12-01T10:00:00","request-id":"r1"}}}'; Expect = "*no table or column named 'EpssScore'*Semantic error*" }
        @{ Why = 'a reason in a nested innerError'; Body = '{"error":{"code":"BadRequest","message":"Bad request.","innerError":{"date":"2026-12-01T10:00:00","innerError":{"message":"Query could not be parsed at ''|'' on line [3,10]"}}}}'; Expect = "Advanced hunting refused the query as written (400 Bad Request): Bad request.*Query could not be parsed at '|' on line ``[3,10``]*" }
        @{ Why = 'a reason in details'; Body = '{"error":{"code":"BadRequest","message":"","details":[{"code":"SemanticError","message":"Failed to resolve scalar expression named ''EpssScore''"}]}}'; Expect = "*no table or column named 'EpssScore'*" }
        @{ Why = 'a top-level Message'; Body = '{"Message":"Failed to resolve scalar expression named ''EpssScore''"}'; Expect = "*no table or column named 'EpssScore'*" }
    ) {
        $dir = & $script:Licensed
        $failed = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; B = $Body } {
            param($D, $B)
            $script:HuntBody = $B
            Clear-PostureEvidenceCache -Confirm:$false
            Mock Invoke-MgGraphRequest {
                if ($Uri -notlike '*/security/runHuntingQuery') { throw 'refused in this test' }
                $ex = [System.Exception]::new('Response status code does not indicate success: BadRequest (Bad Request).')
                $rec = [System.Management.Automation.ErrorRecord]::new($ex, 'BadRequest', 'InvalidOperation', $null)
                $headers = "POST https://graph.microsoft.com/v1.0/security/runHuntingQuery`nHTTP/1.1 400 Bad Request`nCache-Control: no-cache`nx-ms-ags-diagnostic: {""ServerInfo"":{""DataCenter"":""West US 2"",""Slice"":""E"",""Ring"":""1"",""ScaleUnit"":""000"",""RoleInstance"":""MW1"",""ADSiteName"":""WUS2""}}`nDate: Tue, 01 Dec 2026 10:00:00 GMT`n`n"
                $rec.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($headers + $script:HuntBody)
                throw $rec
            }
            $null = Invoke-PostureDefenderCollection -Folder $D -WarningAction SilentlyContinue 6>$null
            @(Read-PostureRunFailure -Folder $D | Where-Object { $_['step'] -eq 'Devices exposed to the internet' } | ForEach-Object { [string]$_['message'] })
        }
        @($failed).Count | Should -Be 1
        @($failed)[0] | Should -BeLike $Expect
        @($failed)[0] | Should -Not -Match 'gave no reason'
        @($failed)[0] | Should -Not -Match 'ServerInfo|request-id' -Because 'a header and the ids of the request are not a reason'
    }

    # The same run: the tenant's DeviceTvmSoftwareVulnerabilitiesKB had these columns and no EpssScore, as the portal's
    # schema pane showed them. The step asks for the columns it reads before the query, and with one missing saves
    # that it could not judge, never an empty list of devices.
    It 'judges no device where the vulnerability table has <Why>, and sends the query only where it has them all' -ForEach @(
        @{ Why = 'no EpssScore column'; Epss = $false }
        @{ Why = 'an EpssScore column as well'; Epss = $true }
    ) {
        $dir = & $script:Licensed
        $seen = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; E = $Epss } {
            param($D, $E)
            $script:KbColumns = @('CveId', 'CvssScore', 'CvssVector', 'CveSupportability', 'IsExploitAvailable', 'VulnerabilitySeverityLevel', 'LastModifiedTime', 'PublishedDate', 'VulnerabilityDescription', 'AffectedSoftware') + @(if ($E) { 'EpssScore' })
            $script:Queries = [System.Collections.Generic.List[string]]::new()
            Clear-PostureEvidenceCache -Confirm:$false
            Mock Invoke-PostureGraphRequest {
                if ($Uri -ne 'security/runHuntingQuery') { throw 'refused in this test' }
                $q = [string]$Body.Query; $script:Queries.Add($q)
                # getschema answers a row per column; the where clause keeps the names it lists.
                if ($q -match '^DeviceTvmSoftwareVulnerabilitiesKB \| getschema \| where ColumnName in \((?<names>[^)]*)\)') {
                    $asked = @([regex]::Matches($Matches['names'], "'([^']+)'") | ForEach-Object { $_.Groups[1].Value })
                    return @{ results = @($script:KbColumns | Where-Object { $_ -in $asked } | ForEach-Object { @{ ColumnName = $_ } }) }
                }
                # The keys the exposure graph's nodes carry: all of them, on every node.
                if ($q -match '^ExposureGraphNodes\b.*\| summarize Nodes = count\(\)') { return @{ results = @(@{ Nodes = 5; WithKey0 = 5; WithKey1 = 5 }) } }
                if ($q -match '^let epss_threshold') { return @{ results = @(@{ DeviceName = 'PC-1'; MaxEpssScore = 0.4; MaxCvssScore = 9.8; CveList = @('CVE-2026-0001'); PublicOpenPortList = @(3389) }) } }
                throw 'refused in this test'
            }
            $null = Invoke-PostureDefenderCollection -Folder $D -WarningAction SilentlyContinue 6>$null
            [pscustomobject]@{ Queries = @($script:Queries); Failed = @(Read-PostureRunFailure -Folder $D | Where-Object { $_['step'] -eq 'Devices exposed to the internet' }).Count }
        }
        $seen.Failed | Should -Be 0 -Because 'a column the tenant does not have is not a failed read'
        @($seen.Queries | Where-Object { $_ -match 'getschema' -and $_ -match "'EpssScore'" }).Count | Should -Be 1
        @($seen.Queries | Where-Object { $_ -match 'column_ifexists' }).Count | Should -Be 0 -Because 'a column that is not there must not read as an empty list'
        $doc = & $script:Read $dir 'def-09-exposed-devices'
        $r = & $script:Judge 'EP-041' $dir
        if ($Epss) {
            @($seen.Queries | Where-Object { $_ -match '^let epss_threshold' }).Count | Should -Be 1
            $doc.Contains('MissingColumns') | Should -BeFalse
            @($doc.Rows).Count | Should -Be 1
            $r.status | Should -Be 'fail'
        }
        else {
            @($seen.Queries | Where-Object { $_ -match '^let epss_threshold' }).Count | Should -Be 0 -Because 'the query would be refused'
            $doc.Contains('Rows') | Should -BeFalse -Because 'no list of devices was read'
            @($doc.MissingColumns) | Should -Be @('DeviceTvmSoftwareVulnerabilitiesKB.EpssScore')
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match "EpssScore"
            $r.reason | Should -Match 'DeviceTvmSoftwareVulnerabilitiesKB'
            $r.reason | Should -Match 'EPSS'
            $r.reason | Should -Not -Match 'Collect Defender again' -Because 'collecting again gives the same answer'
        }
    }

    It 'has no answer for EP-041 from a file that says a column was missing, whatever rows it holds' {
        $r = & $script:Judge 'EP-041' (& $script:Write 'def-09-exposed-devices' @{ WindowDays = 7; MissingColumns = @('DeviceTvmSoftwareVulnerabilitiesKB.EpssScore'); Rows = @() })
        $r.status | Should -Be 'notEvaluated' -Because 'an empty list read without the column is not none'
    }

    It 'sends a query for exposed devices whose brackets close and that reads only the four tables it names' {
        $dir = & $script:Licensed
        $query = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } {
            param($D)
            Clear-PostureEvidenceCache -Confirm:$false
            $script:Queries = [System.Collections.Generic.List[string]]::new()
            # A tenant whose vulnerability table has every column the query reads: getschema names each one asked for.
            Mock Invoke-PostureGraphRequest {
                if ($Uri -ne 'security/runHuntingQuery') { throw 'refused in this test' }
                $q = [string]$Body.Query; $script:Queries.Add($q)
                if ($q -match '\| getschema \| where ColumnName in \((?<names>[^)]*)\)') { return @{ results = @([regex]::Matches($Matches['names'], "'([^']+)'") | ForEach-Object { @{ ColumnName = $_.Groups[1].Value } }) } }
                @{ results = @() }
            }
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
