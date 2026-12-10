# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A read that failed is never written as an answer, and a file a step wrote before it failed is never judged whole.
#
# 1. Failure injection. Each collector that has a stand-in for Microsoft's services in the tests is run twice as it
#    is (a file that differs between those two depends on the clock, and its content is not compared), then with
#    the reads of some of its steps refused: every request such a step makes throws as Microsoft refuses it, a
#    request inside a Graph batch included, which Graph refuses on its own while the batch succeeds. After each run:
#      - every evidence file was written by a step that finished, or Get-PosturePartialEvidence names it as read in
#        part, with the step's own message;
#      - every file that a step that was not refused wrote, or that the collector wrote outside a step, is what the
#        run without a refusal wrote. A step that reads what a refused step returned writes nothing (it is not
#        attempted), never what it made of nothing. The exceptions are in $script:Allowed, each with the reason its
#        file may differ: it records the refusal itself, as unknown.
#    Which steps are refused together: each step that made a read gets its own set of runs, and no step's set holds
#    another's, so for any two steps there is a run that refuses the first and not the second. A step that reads
#    what another returned is therefore seen running, with that other refused, whatever it reads itself. Refusing
#    every step alone would show the same at many times the cost (some 180 runs).
#    Collectors with no stand-in here, and why: Power BI and Power Platform (their tests answer each request in the
#    test itself, with no made-up tenant to route), and the Windows AD and SharePoint shell collectors (they run
#    outside the module, on Windows).
#    One case is followed to the report: the Azure subscription list refused. The journal and Run Health say the
#    steps that read it were not attempted, and why, and the Azure checks have no answer.
# 2. The engine. The made-up demo run is evaluated once; then each of its evidence files in turn is marked as read in
#    part in a made-up journal (its step wrote it and then failed), and the checks that need it are evaluated again.
#    None passes. A check that does not say its findings stand on part of the data is not evaluated, with the step's
#    message; one that does keeps a fail, and says it was judged on part of the data.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and stops on errors, and the suite inherits both.
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-failedreads-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:AsOf = [datetime]::new(2026, 10, 15, 12, 0, 0, [System.DateTimeKind]::Utc)
    # The made-up tenant has PIM, so the role holder groups and their eligible members are read too.
    $env:TKP_TEST_PIM = 'ok'

    # The made-up tenant, as the collection tests have it. Each fixture's functions are kept as script blocks: a mock
    # body cannot see a function defined here.
    . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
    foreach ($fixture in 'AzureFixture', 'ExchangeFixture', 'PurviewFixture', 'CollaborationFixture') { . (Join-Path $PSScriptRoot 'Fixtures' "$fixture.ps1") }
    $script:Fixture = @{
        AzQuery = ${function:Get-AzureFixtureQuery}; AzRequest = ${function:Get-AzureFixtureRequest}
        Exo = ${function:Get-ExchangeFixtureObject}; Dns = ${function:Get-ExchangeFixtureDnsRecord}
        Purview = ${function:Get-PurviewFixtureObject}; Collab = ${function:Get-CollaborationFixtureObject}
    }

    # The refusal. Every stand-in asks first: in a step being refused, the read throws as Microsoft refuses it. In a
    # run that refuses nothing it notes which steps made a read.
    $script:Refuse = @{ steps = @(); seen = [System.Collections.Generic.List[string]]::new() }
    $script:Refused = {
        $step = & (Get-Module TenantKeep.Posture) { [string]$script:PostureCurrentStep }
        if ($script:Refuse.steps.Count -eq 0) { if ($step -and -not $script:Refuse.seen.Contains($step)) { $script:Refuse.seen.Add($step) }; return }
        if ($step -and $step -in $script:Refuse.steps) { throw "Authorization_RequestDenied: Insufficient privileges to complete the operation (refused by the test in '$step')." }
    }
    # Graph: the route the collection tests use, behind the refusal. A request inside a batch goes through the route
    # on its own (GraphFixture.ps1), so it is refused there and comes back with its status; the batch itself is not.
    # Answered here as well: Microsoft 365 Backup, which the Azure tests mock apart; a Conditional Access policy that
    # names a group, a named location, an authentication strength and an authentication context, so that the
    # snapshot has names to resolve and a group to count; and a federated domain, so that the federation step has
    # something to read. A step whose output from nothing equals its output in this tenant is not seen here: the
    # tenant has one of each thing such a step reads.
    $script:GraphAnswer = $script:GraphRoute
    $script:GraphRoute = {
        param([string] $Uri, $Body)
        if ($Uri -notmatch '/\$batch$') { & $script:Refused }
        $path = [uri]::UnescapeDataString(([uri]$Uri).AbsolutePath) -replace '^/(v1\.0|beta)/', ''
        switch -Regex ($path) {
            '^solutions/backupRestore/\w+ProtectionPolicies$' { return @{ value = @(@{ status = 'active' }) } }
            '^solutions/backupRestore$' { return @{ serviceStatus = @{ status = 'enabled' } } }
            '^identity/conditionalAccess/policies$' {
                return @{ value = @(@{ id = 'p1'; displayName = 'Require MFA outside the office'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All'); excludeGroups = @('g-ca') }; applications = @{ includeApplications = @('All'); includeAuthenticationContextClassReferences = @('c1') }; locations = @{ includeLocations = @('All'); excludeLocations = @('loc-1') } }; grantControls = @{ operator = 'OR'; builtInControls = @(); authenticationStrength = @{ id = 's-phish' } } }) }
            }
            '^identity/conditionalAccess/namedLocations$' { return @{ value = @(@{ id = 'loc-1'; displayName = 'Office'; '@odata.type' = '#microsoft.graph.ipNamedLocation'; isTrusted = $true }) } }
            '^identity/conditionalAccess/authenticationContextClassReferences$' { return @{ value = @(@{ id = 'c1'; displayName = 'Sensitive apps'; isAvailable = $true }) } }
            '^directoryObjects/getByIds$' { return @{ value = @(@{ '@odata.type' = '#microsoft.graph.group'; id = 'g-ca'; displayName = 'CA exclusions' }) } }
            '^domains$' { return @{ value = @(@{ id = 'contoso.example'; isDefault = $true; isInitial = $false; isVerified = $true; authenticationType = 'Managed' }, @{ id = 'fed.contoso.example'; isDefault = $false; isInitial = $false; isVerified = $true; authenticationType = 'Federated' }) } }
            '^domains/fed\.contoso\.example/federationConfiguration$' { return @{ value = @(@{ id = 'fc1'; displayName = 'Contoso federation'; issuerUri = 'http://sts.fed.contoso.example/adfs/services/trust'; federatedIdpMfaBehavior = 'acceptIfMfaDoneByFederatedIdp'; preferredAuthenticationProtocol = 'wsFed' }) } }
        }
        & $script:GraphAnswer $Uri $Body
    }

    $script:Scopes = @('Policy.Read.All', 'Directory.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'SharePointTenantSettings.Read.All', 'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory', 'IdentityRiskEvent.Read.All', 'ThreatHunting.Read.All', 'SecurityIncident.Read.All', 'SecurityAlert.Read.All', 'SecurityEvents.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementRBAC.Read.All', 'BackupRestore-Configuration.Read.All')
    Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = $script:Scopes } }
    Mock -ModuleName TenantKeep.Posture Write-Host { }
    Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery { & $script:Refused; @(& $script:Fixture.AzQuery -Query $Query) }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest { & $script:Refused; @(& $script:Fixture.AzRequest -Path $Path) }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { & $script:Refused; if ($Path -match '/subscriptions/sub-1/') { @([ordered]@{ Cost = 12.5; ServiceName = 'Microsoft 365 Backup'; Currency = 'USD' }) } else { @() } }
    # Exchange and Purview answer through the same function, each from its own made-up tenant.
    $script:Exo = @{ fixture = $null }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand {
        & $script:Refused
        $items = @(& $script:Exo.fixture -Name $Name)
        if ($PesterBoundParameters.ContainsKey('OnItem')) { foreach ($i in $items) { & $PesterBoundParameters['OnItem'] $i }; return }
        $items
    }
    Mock -ModuleName TenantKeep.Posture Resolve-PostureDnsRecord { & $script:Refused; @(& $script:Fixture.Dns -Name $Name -Type $Type) }
    Mock -ModuleName TenantKeep.Posture Invoke-PosturePnpCommand {
        & $script:Refused
        $items = @(& $script:Fixture.Collab -Name $Name)
        if ($Name -eq 'Get-PnPTenantSite' -and -not ($Parameters -and $Parameters['IncludeOneDriveSites'])) { $items = @($items | Where-Object { [string]$_.Template -notlike 'SPSPERS*' }) }
        if ($PesterBoundParameters.ContainsKey('OnItem')) { foreach ($i in $items) { & $PesterBoundParameters['OnItem'] $i }; return }
        $items
    }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureTeamsCommand { & $script:Refused; @(& $script:Fixture.Collab -Name $Name) }

    # One collection of one collector into a new folder, with the run's journal open, as Invoke-PostureCollection
    # opens it. Answers the folder.
    $script:Collect = {
        param([string] $Collector, [string[]] $Refuse = @())
        $script:Refuse.steps = @($Refuse)
        $folder = Join-Path $script:Root "$Collector-$([guid]::NewGuid().ToString('n').Substring(0, 8))"
        New-Item -ItemType Directory -Path $folder | Out-Null
        $script:Exo.fixture = $(if ($Collector -eq 'Purview') { $script:Fixture.Purview } else { $script:Fixture.Exo })
        try {
            InModuleScope TenantKeep.Posture -Parameters @{ Folder = $folder; Collector = $Collector; AsOf = $script:AsOf } {
                param($Folder, $Collector, $AsOf)
                $script:PostureJournalFolder = $Folder; $script:PostureCurrentCollector = $Collector
                try {
                    $null = switch ($Collector) {
                        'ConditionalAccess' { Export-PostureCaSnapshot -OutputFolder $Folder -IncludeMembers }
                        'Entra' { Invoke-PostureEntraCollection -Folder $Folder -StaleDays 90 -AsOf $AsOf -SkipPerUserMfa }
                        'Intune' { Invoke-PostureIntuneCollection -Folder $Folder -StaleDays 90 -AsOf $AsOf -TenantId 'tenant-guid' }
                        'Defender' { Invoke-PostureDefenderCollection -Folder $Folder -AsOf $AsOf }
                        'Exchange' { Invoke-PostureExchangeCollection -Folder $Folder }
                        'Purview' { Invoke-PosturePurviewCollection -Folder $Folder }
                        'SharePoint' { Invoke-PostureSharePointCollection -Folder $Folder -IncludeOneDriveSites }
                        'Teams' { Invoke-PostureTeamsCollection -Folder $Folder }
                        'Azure' { Invoke-PostureAzureCollection -Folder $Folder }
                    }
                }
                finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null; $script:PostureCurrentStep = $null }
            } 3>$null
        }
        finally { $script:Refuse.steps = @() }
        $folder
    }
    # The evidence files of a folder, name to text, with every date and time in it written as one placeholder: the
    # made-up tenant dates some answers from the clock, to the second.
    $script:Files = {
        param([string] $Folder)
        $out = @{}
        foreach ($f in @(Get-ChildItem -LiteralPath $Folder -File | Where-Object { $_.Extension -in '.json', '.csv' -and $_.BaseName -ne 'collection' })) { $out[$f.Name] = [System.IO.File]::ReadAllText($f.FullName) -replace '\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})?', '<time>' }
        $out
    }
    # What the journal says of each file: the step that wrote it last, how that step ended, and whether the file is
    # named as read in part, with why.
    $script:Journal = {
        param([string] $Folder)
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $Folder } {
            param($Folder)
            $state = Get-PostureJournalState -Folder $Folder
            # A build without Get-PosturePartialEvidence names none, and a file a step wrote before it failed shows
            # here for what it is.
            $partial = @{}
            $named = @(if (Get-Command -Name Get-PosturePartialEvidence -ErrorAction SilentlyContinue) { Get-PosturePartialEvidence -Folder $Folder })
            foreach ($p in $named) { $partial[[string]$p.name] = [string]$p.why }
            $by = @{}
            foreach ($name in @($state.files.get_Keys())) {
                $file = $state.files[$name]
                $step = $(if ($file.step) { $state.steps["$($file.collector)|$($file.step)"] } else { $null })
                $by[$name] = @{ step = [string]$file.step; state = $(if ($step) { [string]$step.state } else { '' }); partial = $partial.ContainsKey($name); why = $(if ($partial.ContainsKey($name)) { $partial[$name] } else { $null }) }
            }
            $by
        }
    }
    # The sets of steps refused together, for n steps: k sets, where k is the smallest with C(k, k/2) codes of
    # k/2 ones for n steps; step i is in set j when its code has a one at j. No code is inside another, so for any
    # two steps a set holds the first and not the second.
    $script:Sets = {
        param([string[]] $Steps)
        $n = $Steps.Count
        if ($n -le 2) { return @(foreach ($s in $Steps) { , @($s) }) }
        $choose = { param([int] $a, [int] $b) $r = 1.0; for ($i = 1; $i -le $b; $i++) { $r = $r * ($a - $b + $i) / $i }; [int]$r }
        $k = 2; while ((& $choose $k ([Math]::Floor($k / 2))) -lt $n) { $k++ }
        $w = [int][Math]::Floor($k / 2)
        $codes = [System.Collections.Generic.List[int[]]]::new()
        $pick = [int[]](0..($w - 1))
        while ($codes.Count -lt $n) {
            $codes.Add([int[]]$pick.Clone())
            $i = $w - 1
            while ($i -ge 0 -and $pick[$i] -eq $k - $w + $i) { $i-- }
            if ($i -lt 0) { break }
            $pick[$i]++
            for ($j = $i + 1; $j -lt $w; $j++) { $pick[$j] = $pick[$j - 1] + 1 }
        }
        @(for ($j = 0; $j -lt $k; $j++) { , @(for ($i = 0; $i -lt $n; $i++) { if ($codes[$i] -contains $j) { $Steps[$i] } }) })
    }

    # The administrators the registration step names, when a step the admin set comes from was refused.
    $script:AdminsFrom = @{
        # A role-holding group whose members were refused is named in 04-role-holders-summary, and the checks that
        # count administrators judge the people read and have no answer where only those unread could change it
        # (Get-PostureRoleHolderGap).
        'Role holders' = 'lists the administrators known; the groups not read are named in 04-role-holders-summary'
    }
    # Files that may differ from the run without a refusal when another step was refused, and why. Each records the
    # refusal itself, as unknown, where the checks read it. An entry with when holds only in a run that refused one
    # of the steps it names, each with its own reason; in any other run the file must be as it was.
    $script:Allowed = @{
        'Azure|az-01-subscriptions' = @{ why = 'says for each subscription whether every per-subscription read answered (DetailRead false, with the error)' }
        'Azure|az-11-m365-backup' = @{ why = 'says the bill is unknown (Billed null) when the spend was not read, and reads the policies instead' }
        'ConditionalAccess|metadata' = @{ why = 'counts a read that failed as null, and the failures' }
        'ConditionalAccess|group-scope' = @{ why = 'keeps a group whose members were refused, marked error, with no count: the checks and the diff hold it unknown' }
        'Entra|10-agent-summary' = @{ why = 'counts a list that was not read as null, and names it in NotRead' }
        # Built from the people known to hold a role.
        'Entra|05-auth-registration-admins' = @{ when = $script:AdminsFrom }
        # With the role assignments refused there is no admin set: the admin file is not written, and the summary
        # records the count of phishable administrators as unknown.
        'Entra|05-auth-registration-summary' = @{ when = $script:AdminsFrom + @{ 'Role assignments' = 'records the count of phishable administrators as unknown (PhishableAdmins null)' } }
    }
    $script:Collectors = 'ConditionalAccess', 'Entra', 'Intune', 'Defender', 'Exchange', 'Purview', 'SharePoint', 'Teams', 'Azure'

    # Every finding of the injection, one line each, and how many runs refused something.
    $script:Found = [System.Collections.Generic.List[string]]::new()
    $script:Runs = 0; $script:StepsRefused = 0
    foreach ($collector in $script:Collectors) {
        $script:Refuse.seen.Clear()
        $base = & $script:Files (& $script:Collect $collector)
        $steps = [string[]]@($script:Refuse.seen)
        $again = & $script:Files (& $script:Collect $collector)
        $clock = @($base.Keys | Where-Object { -not $again.ContainsKey($_) -or $again[$_] -ne $base[$_] })
        $script:StepsRefused += $steps.Count
        $changed = @{}; $same = @{}
        foreach ($set in @(& $script:Sets $steps)) {
            $script:Runs++
            $folder = & $script:Collect $collector $set
            $now = & $script:Files $folder
            $journal = & $script:Journal $folder
            # The files that came out as they did without a refusal: for the message below, the steps refused here
            # are not what they read from.
            foreach ($file in @($now.Keys)) { if ($base.ContainsKey($file) -and $now[$file] -eq $base[$file]) { if (-not $same.ContainsKey($file)) { $same[$file] = [System.Collections.Generic.List[object]]::new() }; $same[$file].Add($set) } }
            foreach ($file in @($now.Keys | Sort-Object)) {
                $name = $file -replace '\.(json|csv)$', ''
                $rec = $(if ($journal.ContainsKey($name)) { $journal[$name] } else { $null })
                if (-not $rec) { $script:Found.Add("${collector}: $file was written outside the journal"); continue }
                if ($rec.step -and $rec.state -ne 'done' -and -not $rec.partial) { $script:Found.Add("${collector}: $file is from '$($rec.step)', which $($rec.state) and is not named as read in part") }
                if ($rec.partial -and -not $rec.why) { $script:Found.Add("${collector}: $file is read in part, and says no reason") }
                # A refused step's own files are judged above. Anything else is what it was without a refusal.
                if ($rec.step -and $rec.step -in $set) { continue }
                if ($file -in $clock) { continue }
                if ($script:Allowed.ContainsKey("$collector|$name")) {
                    $allow = $script:Allowed["$collector|$name"]
                    if (-not $allow.Contains('when') -or @($allow.when.get_Keys() | Where-Object { $_ -in $set }).Count -gt 0) { continue }
                }
                if (-not $base.ContainsKey($file) -or $now[$file] -ne $base[$file]) {
                    $what = $(if (-not $base.ContainsKey($file)) { 'appeared' } else { 'changed' })
                    $by = $(if ($rec.step) { "'$($rec.step)'" } else { 'the collector, outside a step' })
                    if (-not $changed.ContainsKey($file)) { $changed[$file] = @{ what = $what; by = $by; sets = [System.Collections.Generic.List[object]]::new() } }
                    $changed[$file].sets.Add($set)
                }
            }
        }
        # Which refused step it read from: one that every run it changed in refused, and no run it stayed the same in.
        foreach ($file in @($changed.Keys | Sort-Object)) {
            $c = $changed[$file]
            $cleared = @($(if ($same.ContainsKey($file)) { foreach ($set in $same[$file]) { $set } }))
            $suspects = @($c.sets[0] | Where-Object { $s = $_; @($c.sets | Where-Object { $s -notin $_ }).Count -eq 0 -and $s -notin $cleared })
            $script:Found.Add("${collector}: $file $($c.what), written by $($c.by), when '$($suspects -join "' or '")' was refused")
        }
    }
}

AfterAll {
    if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    Remove-Item Env:TKP_TEST_PIM -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null; $script:PostureJournalFolder = $null; $script:PostureCurrentStep = $null; $script:PostureCurrentCollector = $null }
}

Describe 'Reads that fail, in every collector' {
    It 'refuses the reads of every step that makes one, so the test is not empty' {
        $script:StepsRefused | Should -BeGreaterThan 150
        $script:Runs | Should -BeGreaterThan 40
    }

    It 'leaves no file that a step wrote for a read that failed, and names every file a step wrote and then failed' {
        $script:Found | Should -BeNullOrEmpty
    }
}

Describe 'The Azure subscription list refused' {
    BeforeAll {
        $script:NoList = & $script:Collect 'Azure' @('Azure subscriptions')
        $script:PerSubscription = 'Activity log diagnostic settings', 'Azure management locks', 'Azure role assignments above the subscriptions', 'Azure subscriptions read in detail', 'Classic administrators', 'Defender for Cloud plans', 'Defender for Cloud security contacts', 'Microsoft 365 pay-as-you-go spend', 'Subscription budgets'
        $script:NoListReport = New-PostureReport -Evidence $script:NoList -OutputPath (Join-Path $script:Root 'nolist-report') -PassThru 3>$null
    }

    It 'does not attempt the steps that read it, and the journal says why' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:NoList; Steps = $script:PerSubscription } {
            param($F, $Steps)
            $state = Get-PostureJournalState -Folder $F
            $state.steps['Azure|Azure subscriptions'].state | Should -Be 'failed'
            foreach ($s in $Steps) {
                $state.steps["Azure|$s"].state | Should -Be 'skipped' -Because "$s reads the subscription list"
                $state.steps["Azure|$s"].cause | Should -Be 'dependency'
                $state.steps["Azure|$s"].message | Should -Be 'Not attempted: the subscription list was not read.'
            }
        }
        foreach ($n in 'az-01-subscriptions', 'az-02-defender-pricings', 'az-02-security-contacts', 'az-04-activity-log-exports', 'az-05-classic-administrators', 'az-10-m365-payg', 'az-13-budgets') { Join-Path $script:NoList "$n.json" | Should -Not -Exist }
        @(Get-Content -LiteralPath (Join-Path $script:NoList 'errors.txt') | Where-Object { $_ -match "^($($script:PerSubscription -join '|')) ::" }) | Should -BeNullOrEmpty -Because 'the step that failed is the one Run Health asks to grant'
    }

    It 'speaks of one step that failed, and one not attempted after it, in the singular' {
        # Before 2026-12-09 one step read "none of them is fixed", "says why for each" and, in report.md, "a step they
        # read from failed: 1 step. It is read when it is."
        $rh = $script:NoListReport.Report.runHealth
        $saved = @{ failures = $rh.failures; after = $rh.notAttemptedAfterFailure }
        try {
            $first = @($saved.failures)[0]
            $one = [ordered]@{}; foreach ($k in @($first.get_Keys())) { $one[$k] = $first[$k] }
            $one['cause'] = 'license'; $one['otherWay'] = $false
            $rh.failures = @($one); $rh.notAttemptedAfterFailure = @(@($saved.after)[0])
            $render = { InModuleScope TenantKeep.Posture -Parameters @{ M = $script:NoListReport.Report } { param($M) @{ Html = (ConvertTo-PostureReportHtml -Report $M); Markdown = (ConvertTo-PostureReportMarkdown -Report $M) } } }
            $out = & $render
            $out.Html | Should -Match '1 step could not be read</strong> \(.*\)\. The checks that depend on it say not evaluated\. <a href="#health">Run Health</a> says why; it is not fixed by collecting again\.</div>'
            $out.Html | Should -Match '<p>1 step could not be read\. The row says why\. It is not fixed by collecting again: it waits for a licence'
            $out.Html | Should -Match '<p>1 step was not attempted, because a step it reads from failed\. It is read when it is:</p>'
            $out.Markdown | Should -Match '1 step could not be read\. It is not fixed by collecting again: it waits for a licence'
            $out.Markdown | Should -Match '1 step was not attempted, because a step it reads from failed\. It is read when it is\.'
            $one['otherWay'] = $true
            $out = & $render
            $out.Html | Should -Match 'says why; it is not fixed by collecting again the same way, and a row that can be read another way says how\.</div>'
            $out.Html | Should -Match '<p>1 step could not be read\. The row says why\. It is not fixed by collecting again the same way: it waits for a licence'
            $out.Markdown | Should -Match '1 step could not be read\. It is not fixed by collecting again the same way: it waits for a licence'
            $one['cause'] = 'permission'
            (& $render).Html | Should -Match 'says why, what to grant, and how to collect just that step again\.</div>'
        }
        finally { $rh.failures = $saved.failures; $rh.notAttemptedAfterFailure = $saved.after }
    }

    It 'shows them in Run Health as not attempted because of that, never as read, and the Azure checks have no answer' {
        $rh = $script:NoListReport.Report.runHealth
        @($rh.failures | Where-Object { $_.collector -eq 'Azure' } | ForEach-Object { $_.step }) | Should -Contain 'Azure subscriptions'
        @($rh.failures | Where-Object { $_.step -in $script:PerSubscription }) | Should -BeNullOrEmpty
        @($rh.notAttempted) | Should -BeNullOrEmpty -Because 'the sign-in did not end'
        @($rh.notAttemptedAfterFailure | ForEach-Object { $_.step }) | Should -Be $script:PerSubscription
        @($rh.notAttemptedAfterFailure | ForEach-Object { $_.reason } | Sort-Object -Unique) | Should -Be @('Not attempted: the subscription list was not read.')
        $html = Get-Content -Raw -LiteralPath (@($script:NoListReport.Files) -like '*.html')[0]
        $html | Should -Match '9 steps were not attempted, because a step they read from failed\.'
        $html | Should -Match '<td>Azure</td><td>Defender for Cloud plans</td><td>Not attempted: the subscription list was not read\.</td>'
        $html | Should -Not -Match 'because the sign-in they depend on had ended'
        Get-Content -Raw -LiteralPath (@($script:NoListReport.Files) -like '*.md')[0] | Should -Match '9 steps were not attempted, because a step they read from failed\. They are read when it is\.'
        $azure = @($script:NoListReport.Report.results | Where-Object { $_.domain -eq 'azure' })
        $azure.Count | Should -BeGreaterThan 0
        @($azure | Where-Object { $_.status -in 'pass', 'fail' }) | Should -BeNullOrEmpty
    }
}

Describe 'A file its step wrote and then failed, each in turn' {
    BeforeAll {
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'fernquill')
        $script:Marked = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $made.Evidence; ProfilePath = (Join-Path $made.Client 'profile.json') } {
            param($Ev, $ProfilePath)
            $catalog = Import-PostureCheckCatalog
            $baseline = Import-PostureBaseline -Baseline 'standard'
            $orgProfile = Import-PostureProfile -Path $ProfilePath
            $entitlement = Get-PostureEntitlement -Evidence $Ev
            # Marking a file changes nothing a provider reads, so each provider answers once and is asked no more:
            # what is tested is the engine's rule, on the real catalog and the real facts.
            $cache = @{}; $providers = @{}
            foreach ($d in @($catalog.checks | ForEach-Object { [string]$_['domain'] } | Sort-Object -Unique)) {
                $cmd = Get-Command -Name "Get-Posture$($d.Substring(0, 1).ToUpperInvariant() + $d.Substring(1))Fact" -ErrorAction SilentlyContinue
                if ($cmd) { $providers[$d] = { param($Evidence, $OrgProfile, $Thresholds) if (-not $cache.ContainsKey($d)) { $cache[$d] = & $cmd -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds }; $cache[$d] }.GetNewClosure() }
            }
            $evaluate = { param($Checks) Invoke-PostureCheckEvaluation -Catalog $Checks -Baseline $baseline -OrgProfile $orgProfile -Exception @() -Evidence $Ev -Entitlement $entitlement -FactProvider $providers }
            $base = @{}; foreach ($r in (& $evaluate $catalog).results) { $base[[string]$r.id] = [string]$r.status }

            # What each check needs, by the evidence contract: a file in its evidence that is not optional and in no
            # any-of group, or the only member of a group that is in the folder.
            $name = { param($x) ([string]$x) -replace '\.(json|csv)$', '' }
            $here = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($f in @(Get-ChildItem -LiteralPath $Ev -File | Where-Object { $_.Extension -in '.json', '.csv' })) { $null = $here.Add($f.BaseName) }
            $needs = @{}
            foreach ($c in $catalog.checks) {
                $groups = [System.Collections.Generic.List[object]]::new()
                if ($c.Contains('evidenceAnyOf') -and $null -ne $c['evidenceAnyOf']) { foreach ($g in [object[]]$c['evidenceAnyOf']) { $groups.Add(@(@($g) | ForEach-Object { & $name $_ })) } }
                $grouped = @(foreach ($g in $groups) { foreach ($n in $g) { $n } })
                $optional = @($(if ($c.Contains('evidenceOptional')) { $c['evidenceOptional'] }) | ForEach-Object { & $name $_ })
                $wanted = @(@($c['evidence'] | ForEach-Object { & $name $_ }) | Where-Object { $_ -notin $optional -and $_ -notin $grouped })
                foreach ($g in $groups) { $there = @($g | Where-Object { $here.Contains($_) }); if ($there.Count -eq 1) { $wanted += $there } }
                foreach ($n in @($wanted | Where-Object { $here.Contains($_) } | Select-Object -Unique)) { if (-not $needs.ContainsKey($n)) { $needs[$n] = [System.Collections.Generic.List[object]]::new() }; $needs[$n].Add($c) }
            }

            # Each file in turn: the journal says a step wrote it and then failed, with Microsoft's kind of message.
            $journal = Join-Path (Get-PostureRunLayout -Folder $Ev).logs 'journal.jsonl'
            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($file in @($needs.Keys | Sort-Object)) {
                $lines = @(
                    @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = 'Made-up step' }
                    @{ kind = 'file'; name = $file; rows = 3; bytes = 100; collector = 'Made-up'; step = 'Made-up step' }
                    @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = 'Made-up step'; cause = 'permission'; message = 'The settings of 1 of 3 policies could not be read: 403 Forbidden.' }
                ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }
                Set-Content -LiteralPath $journal -Value $lines
                # The readers cache by the journal's size and time; a new journal of the same length could match.
                foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } }
                foreach ($r in @((& $evaluate ([ordered]@{ version = $catalog.version; checks = @($needs[$file]) })).results)) {
                    $check = @($needs[$file] | Where-Object { $_['id'] -eq $r.id })[0]
                    $rows.Add([pscustomobject]@{ File = $file; Check = [string]$r.id; Base = $base[[string]$r.id]; Status = [string]$r.status; Reason = [string]$r.reason; OnPart = [string]$r.judgedOnPart; Stands = ([string]$(if ($check.Contains('evidencePartial')) { $check['evidencePartial'] }) -eq 'findingsStand') })
                }
            }
            Remove-Item -LiteralPath $journal -Force
            , $rows.ToArray()
        }
        $script:Say = { param($Rows) @($Rows | ForEach-Object { "$($_.Check) on $($_.File): $($_.Base) became $($_.Status) ($($_.Reason))" }) }
    }

    It 'marks every demo file a check needs, and the checks that needed them had answers' {
        @($script:Marked | ForEach-Object { $_.File } | Sort-Object -Unique).Count | Should -BeGreaterThan 100
        @($script:Marked | Where-Object { $_.Base -eq 'pass' }).Count | Should -BeGreaterThan 200
    }

    It 'passes no check that needs a file read in part' {
        & $script:Say @($script:Marked | Where-Object { $_.Status -eq 'pass' }) | Should -BeNullOrEmpty
    }

    It 'leaves a check whose findings do not stand on part of the data with no answer, in the step''s own words' {
        $wrong = @($script:Marked | Where-Object { -not $_.Stands -and $_.Base -in 'pass', 'fail' -and ($_.Status -ne 'notEvaluated' -or $_.Reason -notlike "Read in part: $($_.File) was written by the step 'Made-up step', which then failed: The settings of 1 of 3 policies could not be read: 403 Forbidden. Run Health says why*") })
        & $script:Say $wrong | Should -BeNullOrEmpty
    }

    It 'keeps the fail of a check whose findings stand, says it was judged on part of the data, and turns its pass into no answer' {
        $stands = @($script:Marked | Where-Object { $_.Stands -and $_.Base -in 'pass', 'fail' })
        $stands.Count | Should -BeGreaterThan 0 -Because 'the demo has checks that say their findings stand'
        $wrong = @($stands | Where-Object {
                ($_.Base -eq 'fail' -and ($_.Status -ne 'fail' -or $_.OnPart -notlike "*Judged on part of the data: $($_.File) was written by the step 'Made-up step', which then failed*")) -or
                ($_.Base -eq 'pass' -and ($_.Status -ne 'notEvaluated' -or $_.Reason -notlike 'No answer yet: nothing failed in what was read, and *'))
            })
        & $script:Say $wrong | Should -BeNullOrEmpty
    }
}
