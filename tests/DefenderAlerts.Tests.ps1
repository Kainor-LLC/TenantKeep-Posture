# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The open Defender alerts (EP-037, EP-038) and the Defender for Identity sensors (HY-036), as Microsoft's Zero Trust
# Assessment 3.1.0 reads them (41062, 41121, 41002, 41003), and the sign-in risk half of CA-004 (21799).
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-alerts-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Now = [datetime]::new(2026, 11, 30, 12, 0, 0, [System.DateTimeKind]::Utc)
    $script:Ago = { param([double] $Hours) $script:Now.AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    # One alert as Graph sends it; -Change sets or removes what a test is about.
    $script:Alert = {
        param([hashtable] $Change = @{}, [string[]] $Without = @())
        $a = @{
            id = [guid]::NewGuid().ToString('n'); title = 'Credential theft by Dana Fixture'; severity = 'high'; status = 'new'; assignedTo = $null; classification = $null
            serviceSource = 'microsoftDefenderForEndpoint'; investigationState = 'running'; createdDateTime = (& $script:Ago 30); lastUpdateDateTime = (& $script:Ago 30)
            evidence = @(@{ userAccount = @{ userPrincipalName = 'dana@contoso.example' } })
        }
        foreach ($k in @($Change.get_Keys())) { $a[$k] = $Change[$k] }
        foreach ($k in $Without) { $a.Remove($k) }
        $a
    }
    # The alerts step alone: every other request of the Defender collector is refused and lands in errors.txt.
    $script:Collect = {
        param([string] $Name, [object[]] $Page)
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        $script:Pages = $Page; $script:Asked = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest {
            if ($Uri -notmatch '^security/alerts_v2\?\$filter=status eq') { throw 'refused in this test' }
            $script:Asked.Add("$ApiVersion $(if ($PSBoundParameters.ContainsKey('Method')) { $PSBoundParameters['Method'] } else { 'GET' }) $Uri")
            foreach ($p in $script:Pages) { & $OnPage @($p) }
        }
        InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; N = $script:Now } { param($D, $N) $null = Invoke-PostureDefenderCollection -Folder $D -AsOf $N -WarningAction SilentlyContinue 6>$null }
        $dir
    }
    $script:Endpoint = {
        param([string] $Dir)
        '[]' | Set-Content -LiteralPath (Join-Path $Dir '09-intune-config-profiles-settings-catalog.json')
        '[]' | Set-Content -LiteralPath (Join-Path $Dir '09-intune-policy-settings.json')
        InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } { param($D) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureEndpointFact -Evidence $D -OrgProfile @{} }
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'The open Defender alerts' {
    It 'reads them once, a page at a time, and saves counts and nothing about a person' {
        $dir = & $script:Collect 'pages' @(
            @((& $script:Alert), (& $script:Alert @{ serviceSource = 'microsoftDefenderForOffice365'; status = 'inProgress' })),
            @((& $script:Alert @{ investigationState = 'pendingApproval'; severity = 'low' }), (& $script:Alert @{ investigationState = 'partiallyInvestigated'; severity = 'medium' }))
        )
        $script:Asked.Count | Should -Be 1
        $script:Asked[0] | Should -Match "^v1\.0 GET security/alerts_v2\?\`$filter=status eq 'new' or status eq 'inProgress'&\`$select="
        $script:Asked[0] | Should -Not -Match 'evidence|title|actor' -Because 'the request names what the checks need'
        $text = Get-Content -Raw -LiteralPath (Join-Path $dir 'def-08-alerts-summary.json')
        $text | Should -Not -Match 'dana|Dana|Credential'
        $s = $text | ConvertFrom-Json -AsHashtable
        $s.Open | Should -Be 4
        $s.WindowHours | Should -Be 24
        $s.HighNotTriaged | Should -Be 2
        $s.HighNotTriagedUnknown | Should -Be 0
        $s.EndpointActionsWaiting | Should -Be 1
        $s.EndpointActionsUnfinished | Should -Be 1
        $s.EndpointActionsUnknown | Should -Be 0
        @($s.Groups | ForEach-Object { "$($_.Kind) $($_.Service) $($_.Count)" } | Sort-Object) | Should -Be @('actionUnfinished microsoftDefenderForEndpoint 1', 'actionWaiting microsoftDefenderForEndpoint 1', 'highNotTriaged microsoftDefenderForEndpoint 1', 'highNotTriaged microsoftDefenderForOffice365 1')
    }

    It 'counts an alert only while its own status says new or in progress' {
        $dir = & $script:Collect 'own-status' @(, @((& $script:Alert), (& $script:Alert @{ status = 'resolved' }), (& $script:Alert @{ status = 'resolved'; investigationState = 'failed' }), (& $script:Alert @{ status = 'inProgress'; severity = 'low' })))
        $s = Get-Content -Raw -LiteralPath (Join-Path $dir 'def-08-alerts-summary.json') | ConvertFrom-Json -AsHashtable
        $s.Open | Should -Be 2 -Because 'Graph may send a resolved alert although the request asks for open ones'
        $s.HighNotTriaged | Should -Be 1
        $s.EndpointActionsUnfinished | Should -Be 0
        $s.EndpointActionsUnknown | Should -Be 0
        (& $script:Endpoint $dir).facts.defenderAlertsOpen | Should -Be 2
    }

    It 'counts a high-severity alert <Why>: <Expected>' -ForEach @(
        @{ Why = 'new after a day, though assigned'; Change = @{ assignedTo = 'x@contoso.example' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'in progress with nobody assigned'; Change = @{ status = 'inProgress'; assignedTo = ' ' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'in progress and assigned'; Change = @{ status = 'inProgress'; assignedTo = 'x@contoso.example' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'under a day old'; Change = @{ createdDateTime = '2026-11-30T00:00:00Z' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'classified a false positive'; Change = @{ classification = 'falsePositive' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'classified a true positive'; Change = @{ classification = 'truePositive' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'of medium severity'; Change = @{ severity = 'medium' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'that does not say its severity'; Change = @{}; Without = @('severity'); Expected = 0; Unknown = 1 }
        @{ Why = 'that does not say when it was created'; Change = @{}; Without = @('createdDateTime'); Expected = 0; Unknown = 1 }
        @{ Why = 'in progress that does not say who has it'; Change = @{ status = 'inProgress' }; Without = @('assignedTo'); Expected = 0; Unknown = 1 }
        @{ Why = 'that does not say how it is classified'; Change = @{}; Without = @('classification'); Expected = 0; Unknown = 1 }
        @{ Why = 'that does not say its status, with nobody assigned'; Change = @{}; Without = @('status'); Expected = 1; Unknown = 0 }
        @{ Why = 'that says neither its status nor who has it'; Change = @{}; Without = @('status', 'assignedTo'); Expected = 0; Unknown = 1 }
        @{ Why = 'under a day old that does not say its severity'; Change = @{ createdDateTime = '2026-11-30T00:00:00Z' }; Without = @('severity'); Expected = 0; Unknown = 0 }
    ) {
        $dir = & $script:Collect "high-$([guid]::NewGuid().ToString('n'))" @(, @((& $script:Alert $Change $Without)))
        $s = Get-Content -Raw -LiteralPath (Join-Path $dir 'def-08-alerts-summary.json') | ConvertFrom-Json -AsHashtable
        $s.HighNotTriaged | Should -Be $Expected
        $s.HighNotTriagedUnknown | Should -Be $Unknown
        $r = & $script:Endpoint $dir
        if ($Expected -gt 0) { $r.facts.defenderHighAlertsNotTriaged | Should -Be $Expected }
        elseif ($Unknown -gt 0) { $r.facts.defenderHighAlertsNotTriaged | Should -BeNullOrEmpty; $r.notEvaluated['EP-038'] | Should -Match '1 open alert\(s\) did not say' }
        else { $r.facts.defenderHighAlertsNotTriaged | Should -Be 0; $r.notEvaluated.ContainsKey('EP-038') | Should -BeFalse }
    }

    It 'counts an endpoint investigation <Why>: <Expected>' -ForEach @(
        @{ Why = 'waiting for approval over a day'; Change = @{ investigationState = 'pendingApproval'; severity = 'informational' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'waiting, updated today'; Change = @{ investigationState = 'pendingApproval'; lastUpdateDateTime = '2026-11-30T09:00:00Z' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'waiting, that does not say when it was updated'; Change = @{ investigationState = 'pendingApproval' }; Without = @('lastUpdateDateTime'); Expected = 0; Unknown = 1 }
        @{ Why = 'failed, high'; Change = @{ investigationState = 'failed' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'with an inner failure, medium'; Change = @{ investigationState = 'innerFailure'; severity = 'medium' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'partly remediated, updated today'; Change = @{ investigationState = 'partiallyRemediated'; lastUpdateDateTime = '2026-11-30T09:00:00Z' }; Without = @(); Expected = 1; Unknown = 0 }
        @{ Why = 'partly investigated, low'; Change = @{ investigationState = 'partiallyInvestigated'; severity = 'low' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'failed, under a day old'; Change = @{ investigationState = 'failed'; createdDateTime = '2026-11-30T09:00:00Z' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'failed, that does not say when it began'; Change = @{ investigationState = 'failed' }; Without = @('createdDateTime'); Expected = 0; Unknown = 1 }
        @{ Why = 'failed, that does not say its severity'; Change = @{ investigationState = 'failed' }; Without = @('severity'); Expected = 0; Unknown = 1 }
        @{ Why = 'that does not say where it stands'; Change = @{}; Without = @('investigationState'); Expected = 0; Unknown = 1 }
        @{ Why = 'of a mail alert'; Change = @{ investigationState = 'failed'; serviceSource = 'microsoftDefenderForOffice365' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'of an alert that does not say its service'; Change = @{ investigationState = 'failed' }; Without = @('serviceSource'); Expected = 0; Unknown = 1 }
        @{ Why = 'that ended as it should'; Change = @{ investigationState = 'successfullyRemediated' }; Without = @(); Expected = 0; Unknown = 0 }
        @{ Why = 'of an alert with none'; Change = @{ investigationState = $null }; Without = @(); Expected = 0; Unknown = 0 }
    ) {
        $dir = & $script:Collect "air-$([guid]::NewGuid().ToString('n'))" @(, @((& $script:Alert $Change $Without)))
        $s = Get-Content -Raw -LiteralPath (Join-Path $dir 'def-08-alerts-summary.json') | ConvertFrom-Json -AsHashtable
        ($s.EndpointActionsWaiting + $s.EndpointActionsUnfinished) | Should -Be $Expected
        $s.EndpointActionsUnknown | Should -Be $Unknown
        $r = & $script:Endpoint $dir
        if ($Expected -gt 0) { $r.facts.defenderEndpointActionsStuck | Should -Be $Expected }
        elseif ($Unknown -gt 0) { $r.facts.defenderEndpointActionsStuck | Should -BeNullOrEmpty; $r.notEvaluated['EP-037'] | Should -Match '1 open alert\(s\) did not say' }
        else { $r.facts.defenderEndpointActionsStuck | Should -Be 0 }
    }

    It 'says by service how many there are and since when' {
        $dir = & $script:Collect 'affected' @(, @((& $script:Alert), (& $script:Alert @{ createdDateTime = (& $script:Ago 200) }), (& $script:Alert @{ severity = 'low'; investigationState = 'pendingApproval' })))
        $r = & $script:Endpoint $dir
        @($r.affected.defenderHighAlertsNotTriaged | ForEach-Object { "$($_.name) | $($_.detail)" }) | Should -Be @('Microsoft Defender for Endpoint | 2 high-severity alerts, the oldest open since 2026-11-22')
        @($r.affected.defenderEndpointActionsStuck | ForEach-Object { "$($_.name) | $($_.detail)" }) | Should -Be @('Microsoft Defender for Endpoint | 1 alert whose investigation waits for approval, the oldest open since 2026-11-29')
    }

    It 'says what was not read' {
        $dir = Join-Path $script:Root 'none'; New-Item -ItemType Directory -Path $dir | Out-Null
        $r = & $script:Endpoint $dir
        foreach ($id in 'EP-037', 'EP-038') { $r.notEvaluated[$id] | Should -Match 'def-08-alerts-summary\.json was not collected.*SecurityAlert\.Read\.All' }
        $r.facts.Contains('defenderHighAlertsNotTriaged') | Should -BeFalse
        # A count that is not in the file is no answer.
        '{ "Open": 0 }' | Set-Content -LiteralPath (Join-Path $dir 'def-08-alerts-summary.json')
        $r = & $script:Endpoint $dir
        $r.facts.defenderHighAlertsNotTriaged | Should -BeNullOrEmpty
        $r.facts.defenderEndpointActionsStuck | Should -BeNullOrEmpty
    }
}

Describe 'Defender for Identity sensors (HY-036)' {
    BeforeAll {
        $script:Sensor = {
            param([hashtable] $Change = @{}, [string[]] $Without = @())
            $s = [ordered]@{ Id = 's'; DisplayName = 'DC01'; DomainName = 'corp.contoso.example'; SensorType = 'domainControllerIntegrated'; Version = '2.250'; DeploymentStatus = 'upToDate'; ServiceStatus = 'running'; HealthStatus = 'healthy'; OpenHealthIssuesCount = 0 }
            foreach ($k in @($Change.get_Keys())) { $s[$k] = $Change[$k] }
            foreach ($k in $Without) { $s.Remove($k) }
            $s
        }
        $script:Hybrid = {
            param([object[]] $Sensors, [switch] $NoFile, [string] $Folder = "hy-$([guid]::NewGuid().ToString('n'))")
            $dir = Join-Path $script:Root $Folder; New-Item -ItemType Directory -Path $dir | Out-Null
            $script:HybridDir = $dir
            '[{ "id": "t", "features": { "passwordSyncEnabled": true } }]' | Set-Content -LiteralPath (Join-Path $dir '01-onprem-sync-features.json')
            if (-not $NoFile) { ConvertTo-Json -InputObject @($Sensors) -Depth 5 | Set-Content -LiteralPath (Join-Path $dir '13-mdi-sensors.json') }
            $run = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } {
                param($D)
                Clear-PostureEvidenceCache -Confirm:$false
                $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
                $p = Join-Path $D 'profile.json'
                '{ "version": 1, "identityModel": "hybrid-connect", "licenses": ["MDI"] }' | Set-Content -LiteralPath $p
                try { Invoke-PostureChecks -Evidence $D -Domain hybrid -ProfilePath $p -OutputPath (Join-Path $D 'out') -PassThru } finally { $script:PostureEntitlementOverride = $null }
            }
            @($run.results | Where-Object { $_.id -eq 'HY-036' })[0]
        }
    }

    It 'answers <Expected> for a domain controller sensor <Why>' -ForEach @(
        @{ Why = 'that is well'; Change = @{}; Without = @(); Expected = 'pass' }
        @{ Why = 'of the standalone kind'; Change = @{ SensorType = 'domainControllerStandalone' }; Without = @(); Expected = 'pass' }
        @{ Why = 'that is disconnected'; Change = @{ DeploymentStatus = 'disconnected'; ServiceStatus = 'unknown' }; Without = @(); Expected = 'fail' }
        @{ Why = 'whose update failed'; Change = @{ DeploymentStatus = 'updateFailed' }; Without = @(); Expected = 'fail' }
        @{ Why = 'that is outdated'; Change = @{ DeploymentStatus = 'outdated' }; Without = @(); Expected = 'fail' }
        @{ Why = 'that is stopped'; Change = @{ ServiceStatus = 'stopped' }; Without = @(); Expected = 'fail' }
        @{ Why = 'with a low health issue'; Change = @{ HealthStatus = 'notHealthyLow' }; Without = @(); Expected = 'fail' }
        @{ Why = 'with an open issue counted'; Change = @{ OpenHealthIssuesCount = 1 }; Without = @(); Expected = 'fail' }
        @{ Why = 'that is being updated'; Change = @{ DeploymentStatus = 'updating' }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'that is starting'; Change = @{ ServiceStatus = 'starting' }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'of a health Graph does not name yet'; Change = @{ HealthStatus = 'unknownFutureValue' }; Without = @(); Expected = 'notEvaluated' }
        @{ Why = 'that does not say its health'; Change = @{}; Without = @('HealthStatus'); Expected = 'notEvaluated' }
        @{ Why = 'that does not count its issues'; Change = @{}; Without = @('OpenHealthIssuesCount'); Expected = 'notEvaluated' }
        @{ Why = 'that does not say its kind'; Change = @{}; Without = @('SensorType'); Expected = 'notEvaluated' }
        @{ Why = 'that is stopped and does not say its kind'; Change = @{ ServiceStatus = 'stopped' }; Without = @('SensorType'); Expected = 'fail' }
    ) {
        $r = & $script:Hybrid @((& $script:Sensor $Change $Without))
        $r.status | Should -Be $Expected -Because $r.reason
    }

    It 'fails an AD FS, AD CS or Entra Connect sensor at fault, and names it' -ForEach 'adfsIntegrated', 'adcsIntegrated', 'adConnectIntegrated' {
        $r = & $script:Hybrid @((& $script:Sensor), (& $script:Sensor @{ DisplayName = 'SRV9'; SensorType = $_; DeploymentStatus = 'notConfigured' }), (& $script:Sensor @{ DisplayName = 'DC02'; ServiceStatus = 'starting' }))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('SRV9')
        $r.affected[0].detail | Should -Match 'notConfigured'
        $r.affected[0].detail | Should -Not -Match 'corp\.contoso|SRV9' -Because 'a share copy hides the name of an affected row, and not its detail'
    }

    It 'counts the sensors it has no answer for, and names none' {
        # The reason ends in the command that collects again, which quotes the run folder. A random folder name can
        # hold "dc02" in its hex, so the folder here holds every name on purpose, and the test takes out exactly the
        # folder it made: a name anywhere else in the reason still fails it.
        $r = & $script:Hybrid @((& $script:Sensor @{ ServiceStatus = 'starting' }), (& $script:Sensor @{ DisplayName = 'DC02' } @('HealthStatus'))) -Folder 'hy-dc01-dc02-corp.contoso'
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '^2 sensor\(s\) are updating, starting or do not say how they are\. '
        $r.reason.Replace("-Path '$script:HybridDir'", '-Path {run}') | Should -Not -Match 'DC01|DC02|corp\.contoso' -Because 'a share copy keeps the reason as it is'
    }

    It 'fails a tenant whose sensors are on no domain controller, and says so' {
        $r = & $script:Hybrid @((& $script:Sensor @{ SensorType = 'adfsIntegrated' }))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.detail }) | Should -Match 'no sensor is registered on a domain controller'
    }

    It 'has no answer where no sensor is listed, or the list was not read' {
        $r = & $script:Hybrid @()
        $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match 'lists no sensor'
        $r = & $script:Hybrid @() -NoFile
        $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match 'SecurityIdentitiesSensors\.Read\.All|13-mdi-sensors\.json'
    }
}

Describe 'Sign-in risk for everyone (CA-004)' {
    BeforeAll {
        $script:CaDir = {
            param([hashtable] $Change = @{}, [string] $Methods)
            $dir = Join-Path $script:Root "ca-$([guid]::NewGuid().ToString('n'))"
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $p = [ordered]@{
                id = 'p-risk'; displayName = 'Risk'; state = 'enabled'; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'
                conditions = [ordered]@{ users = [ordered]@{ includeUsers = @('All'); excludeUsers = @(); includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }; applications = [ordered]@{ includeApplications = @('All'); excludeApplications = @(); includeUserActions = @() }; clientAppTypes = @('all'); platforms = $null; locations = $null; signInRiskLevels = @('high', 'medium'); userRiskLevels = @() }
                grantControls = [ordered]@{ operator = 'OR'; builtInControls = @('mfa'); customAuthenticationFactors = @(); termsOfUse = @() }; sessionControls = $null
            }
            if ($Change.Contains('levels')) { $p.conditions.signInRiskLevels = @($Change.levels) }
            if ($Change.Contains('users')) { $p.conditions.users.includeUsers = @($Change.users) }
            if ($Change.Contains('controls')) { $p.grantControls.builtInControls = @($Change.controls) }
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            ConvertTo-Json -InputObject @($list + @($p)) -Depth 20 | Set-Content -LiteralPath $file
            if ($Methods) { $Methods | Set-Content -LiteralPath (Join-Path $dir '02-authentication-methods-policy.json') }
            $dir
        }
        $script:Ca = {
            param([hashtable] $Change = @{}, [string] $Methods)
            InModuleScope TenantKeep.Posture -Parameters @{ D = (& $script:CaDir $Change $Methods) } { param($D) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} }
        }
        # CA-004 as the engine answers it, with a policy on high user risk beside the one on sign-in risk.
        $script:Ca004 = {
            param([hashtable] $Change = @{}, [string] $Methods, [string[]] $UserRisk = @('high'))
            $dir = & $script:CaDir $Change $Methods
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            $u = $list[-1] | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
            $u.id = 'p-user-risk'; $u.displayName = 'User risk'; $u.conditions.signInRiskLevels = @(); $u.conditions.userRiskLevels = @($UserRisk); $u.grantControls.builtInControls = @('block')
            ConvertTo-Json -InputObject @($list + @($u)) -Depth 20 | Set-Content -LiteralPath $file
            $run = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } {
                param($D)
                Clear-PostureEvidenceCache -Confirm:$false
                $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
                try { Invoke-PostureChecks -Evidence $D -Domain ca -OutputPath (Join-Path $D 'out') -PassThru } finally { $script:PostureEntitlementOverride = $null }
            }
            @($run.results | Where-Object { $_.id -eq 'CA-004' })[0]
        }
    }

    It 'counts <Expected> for a policy <Why>' -ForEach @(
        @{ Why = 'on high and medium risk for all users'; Change = @{}; Expected = 1 }
        @{ Why = 'that blocks high risk alone'; Change = @{ levels = @('high'); controls = @('block') }; Expected = 1 }
        @{ Why = 'on medium risk alone'; Change = @{ levels = @('medium') }; Expected = 0 }
        @{ Why = 'for one person'; Change = @{ users = @('u-admin-1') }; Expected = 0 }
        @{ Why = 'that asks for a compliant device'; Change = @{ controls = @('compliantDevice') }; Expected = 0 }
    ) { (& $script:Ca $Change).facts.signInRiskPolicies | Should -Be $Expected }

    It 'counts only a block where no authentication method is on' {
        $off = '{ "authenticationMethodConfigurations": [ { "id": "Fido2", "state": "disabled" }, { "id": "Sms", "state": "disabled" } ] }'
        (& $script:Ca @{} $off).facts.signInRiskPolicies | Should -Be 0
        (& $script:Ca @{ controls = @('block') } $off).facts.signInRiskPolicies | Should -Be 1
        (& $script:Ca @{} ($off -replace '"Sms", "state": "disabled"', '"Sms", "state": "enabled"')).facts.signInRiskPolicies | Should -Be 1
        (& $script:Ca @{} ($off -replace '"Sms", "state": "disabled"', '"Sms"')).facts.signInRiskPolicies | Should -BeNullOrEmpty -Because 'a method that does not say its state may be the one that is on'
        (& $script:Ca @{} '{ }').facts.signInRiskPolicies | Should -BeNullOrEmpty
    }

    It 'says so when it passes on an MFA policy and the authentication methods policy was not read' {
        $r = & $script:Ca004
        $r.status | Should -Be 'pass' -Because $r.reason
        $r.reason | Should -Match 'authentication methods policy was not read'
        $r.judgedOnPart | Should -Be $r.reason
        $r = & $script:Ca004 @{ controls = @('block') }
        $r.status | Should -Be 'pass'; $r.reason | Should -BeNullOrEmpty -Because 'a block needs no method'
        $r = & $script:Ca004 @{} '{ "authenticationMethodConfigurations": [ { "id": "Fido2", "state": "enabled" } ] }'
        $r.status | Should -Be 'pass'; $r.reason | Should -BeNullOrEmpty -Because 'the policy was read'
        $r = & $script:Ca004 @{} '' @()
        $r.status | Should -Be 'fail'; $r.reason | Should -BeNullOrEmpty -Because 'the missing user risk policy decides, whatever the methods are'
    }
}
