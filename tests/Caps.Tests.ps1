# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A collector that stops reading at a fixed number, or reads a fixed stretch of time, must say so: otherwise a check
# judges what was kept as if it were everything, and the 51st workspace or the 501st application is never looked at.
#
# 1. The collectors' syntax tree. Every cap in a collector, and in the readers and stream writers they use, goes
#    through Limit-PostureList.ps1: Limit-PostureList for a list in memory, Get-PostureCoverage to record a ceiling a
#    tally stops at or the days a read covers. Anything else that can cut a list short fails here: Select-Object
#    with -First (other than -First 1, which picks one item), -Last, -Skip or -Index; a $top in an address; a take,
#    top, limit or sample in a query; a ResultSize, Top or PageSize other than Unlimited; a comparison with a ceiling
#    (a number of 50 or more, or a variable named max, limit or top) that does not throw and whose variable is not
#    recorded with Get-PostureCoverage -Limit in the same file; a break out of a loop; a fixed ago() window. What is
#    not a cap is allowed below by name, each with the reason.
# 2. The caps the helper holds, every one of them, so a new one is seen and an old one cannot go quiet.
# 3. Made-up evidence at the caps: 51 Microsoft Sentinel workspaces and 501 Private Access applications, as the
#    collectors write them and as older runs wrote them. A gap among those read fails and says how many were judged;
#    no gap with some unread is no answer; a check that asks for one passes on the first that has it, and says so.
BeforeDiscovery {
    $private = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'
    $readers = 'Invoke-PostureGraphRequest', 'Invoke-PostureGraphBatch', 'Invoke-PostureListRead', 'Invoke-PostureAzureCommand', 'Invoke-PostureExoCommand', 'Invoke-PosturePnpCommand', 'Invoke-PosturePowerRequest', 'Write-PostureEvidence'
    $script:ScannedFiles = @(@(Get-ChildItem -LiteralPath $private -Filter 'Invoke-Posture*Collection.ps1') + @($readers | ForEach-Object { Get-Item -LiteralPath (Join-Path $private "$_.ps1") }) | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-caps-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Private = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'
    $readers = 'Invoke-PostureGraphRequest', 'Invoke-PostureGraphBatch', 'Invoke-PostureListRead', 'Invoke-PostureAzureCommand', 'Invoke-PostureExoCommand', 'Invoke-PosturePnpCommand', 'Invoke-PosturePowerRequest', 'Write-PostureEvidence'
    $script:ScannedPaths = @(@(Get-ChildItem -LiteralPath $script:Private -Filter 'Invoke-Posture*Collection.ps1') + @($readers | ForEach-Object { Get-Item -LiteralPath (Join-Path $script:Private "$_.ps1") }) | ForEach-Object { $_.FullName })

    # ---- 1. The scan ----
    $script:Scan = {
        param([string] $Path)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $file = Split-Path $Path -Leaf
        $found = [System.Collections.Generic.List[object]]::new()
        $add = { param([string] $Kind, $Node, [string] $Text) $found.Add([pscustomobject]@{ File = $file; Line = $Node.Extent.StartLineNumber; Kind = $Kind; Text = $Text }) }
        # The ceilings the file records, by the variable passed to the helper as -Limit.
        $recorded = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Get-PostureCoverage', 'Limit-PostureList' }, $true) | ForEach-Object {
                $e = @($_.CommandElements); for ($i = 0; $i -lt $e.Count - 1; $i++) { if ($e[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $e[$i].ParameterName -eq 'Limit') { $e[$i + 1].Extent.Text } }
            })
        $ceilingName = '^(?i)(max|limit|top|cap)'
        foreach ($n in $ast.FindAll({ $true }, $true)) {
            if ($n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Select-Object') {
                $e = @($n.CommandElements)
                for ($i = 0; $i -lt $e.Count; $i++) {
                    if ($e[$i] -isnot [System.Management.Automation.Language.CommandParameterAst] -or $e[$i].ParameterName -notin 'First', 'Last', 'Skip', 'SkipLast', 'Index') { continue }
                    $arg = $(if ($i + 1 -lt $e.Count) { $e[$i + 1].Extent.Text } else { '' })
                    if ($e[$i].ParameterName -eq 'First' -and $arg -eq '1') { continue }   # one item picked, not a list cut
                    & $add 'Select-Object' $n "-$($e[$i].ParameterName) $arg"
                }
            }
            elseif ($n -is [System.Management.Automation.Language.CommandParameterAst] -and $n.ParameterName -in 'Top', 'ResultSize', 'PageSize', 'MaxResults' -and $n.Parent.GetCommandName() -ne 'Select-Object') {
                & $add 'size' $n "-$($n.ParameterName)"
            }
            elseif ($n -is [System.Management.Automation.Language.HashtableAst]) {
                foreach ($pair in $n.KeyValuePairs) {
                    if ($pair.Item1.Extent.Text -notin 'ResultSize', 'Top', 'PageSize', 'MaxResults') { continue }
                    if ($pair.Item2.Extent.Text -notmatch "^'Unlimited'$") { & $add 'size' $pair.Item1 "$($pair.Item1.Extent.Text) = $($pair.Item2.Extent.Text)" }
                }
            }
            elseif ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                if ($n.Parent -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { continue }
                foreach ($m in [regex]::Matches($n.Value, '(?i)[$`]top=\d+')) { & $add '$top' $n ($m.Value -replace '^`', '$') }
                foreach ($m in [regex]::Matches($n.Value, '(?i)\|\s*(take|top|limit|sample)\s+\d+')) { & $add 'query' $n (($m.Value -replace '^\|\s*', '') -replace '\s+', ' ') }
                foreach ($m in [regex]::Matches($n.Value, '(?i)ago\(\d+[dhm]\)')) { & $add 'window' $n $m.Value }
            }
            elseif ($n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator -in 'Ilt', 'Ile', 'Igt', 'Ige', 'Clt', 'Cle', 'Cgt', 'Cge') {
                $sides = @($n.Left, $n.Right)
                $named = @($sides | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.VariablePath.UserPath -match $ceilingName })
                $big = @($sides | Where-Object { $_ -is [System.Management.Automation.Language.ConstantExpressionAst] -and $_.Value -is [int] -and $_.Value -ge 50 })
                if ($named.Count -eq 0 -and $big.Count -eq 0) { continue }
                # An HTTP status is a number, not a count.
                if (@($sides | Where-Object { $_.Extent.Text -match '(?i)status' }).Count -gt 0) { continue }
                # A ceiling that throws stops the read out loud: nothing is cut short in silence.
                $up = $n.Parent; while ($up -and $up -isnot [System.Management.Automation.Language.IfStatementAst]) { $up = $up.Parent }
                if ($up -and @($up.Clauses | Where-Object { $_.Item1.Extent.StartOffset -le $n.Extent.StartOffset -and $_.Item1.Extent.EndOffset -ge $n.Extent.EndOffset -and @($_.Item2.Statements).Count -eq 1 -and $_.Item2.Statements[0] -is [System.Management.Automation.Language.ThrowStatementAst] }).Count -gt 0) { continue }
                # A ceiling recorded in the summary by the helper.
                if ($named.Count -gt 0 -and @($named | Where-Object { $_.Extent.Text -notin $recorded }).Count -eq 0) { continue }
                & $add 'ceiling' $n $n.Extent.Text
            }
            elseif ($n -is [System.Management.Automation.Language.BreakStatementAst]) {
                $up = $n.Parent; while ($up -and $up -isnot [System.Management.Automation.Language.LoopStatementAst] -and $up -isnot [System.Management.Automation.Language.SwitchStatementAst]) { $up = $up.Parent }
                if ($up -is [System.Management.Automation.Language.SwitchStatementAst]) { continue }   # ends a switch, not a list
                $at = $n.Parent; if ($at -is [System.Management.Automation.Language.StatementBlockAst]) { $at = $at.Parent }
                & $add 'break' $n ($at.Extent.Text -replace '\s+', ' ')
            }
        }
        $found.ToArray()
    }
    # What the scan finds that is not a cap: file, kind and text, with why. Each must still be found, so an entry
    # that no longer matches anything is noticed and taken out.
    $script:Allowed = @(
        @{ File = 'Invoke-PostureEntraCollection.ps1'; Kind = '$top'; Text = '$top=999'; Why = "a page size: Graph's largest page for the directory lists, and Invoke-PostureGraphRequest and Invoke-PostureListRead follow @odata.nextLink to the last page" }
        @{ File = 'Invoke-PostureEntraCollection.ps1'; Kind = '$top'; Text = '$top=500'; Why = "a page size: Identity Protection's largest page (verify), read to the last page" }
        @{ File = 'Invoke-PostureIntuneCollection.ps1'; Kind = '$top'; Text = '$top=999'; Why = 'a page size, read to the last page' }
        @{ File = 'Invoke-PostureIntuneCollection.ps1'; Kind = '$top'; Text = '$top=1'; Why = 'whether any device at all is assigned to an enrollment profile: one answers it, and none is saved' }
        @{ File = 'Invoke-PostureSignInCollection.ps1'; Kind = '$top'; Text = '$top=1000'; Why = 'a page size of the sign-in log, read to the last page through the checkpoint' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = '$top'; Text = '$top=50'; Why = 'a page size of the incident lists, read to the last page' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = '$top'; Text = '$top=100'; Why = 'a page size of the alert list, read to the last page' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = '$top'; Text = '$top=90'; Why = 'ninety daily Secure Scores, which is what Microsoft keeps (verify): the request asks for all of them' }
        @{ File = 'Invoke-PostureNetworkAccessCollection.ps1'; Kind = '$top'; Text = '$top=999'; Why = 'a page size: the assignments are read a page at a time to the last page, and Invoke-PostureGraphBatch follows a next link' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = 'window'; Text = 'ago(7d)'; Why = 'how recent an inbound connection makes a device one that is reached from the internet (EP-041), as Maester asks; def-09-exposed-devices says it (WindowDays)' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = 'window'; Text = 'ago(14d)'; Why = 'the window in which Defender writes each account to IdentityInfo again (verify), as Maester asks (ID-082): every account is in it, so it shortens no list. The links themselves are read over the 30 days def-11-linked-accounts says (WindowDays)' }
        @{ File = 'Invoke-PostureAzureCollection.ps1'; Kind = 'query'; Text = 'top 50'; Why = 'the fifty Defender for Cloud recommendations on most resources (az-02-assessments-top), for the chart; no check reads the list' }
        @{ File = 'Invoke-PostureAzureCollection.ps1'; Kind = 'query'; Text = 'take 50'; Why = 'the fifty policy assignments most resources break (az-03-policy-noncompliant-assignments) name the worst; AZ-029 judges the percentage in az-03-policy-compliance, which is whole' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = 'query'; Text = 'top 50'; Why = 'the fifty critical vulnerabilities on most devices name the worst; EP-024 judges the counts in def-04-vulnerabilities-summary, which are whole' }
        @{ File = 'Invoke-PostureDefenderCollection.ps1'; Kind = 'window'; Text = 'ago(30d)'; Why = 'the age at which a critical vulnerability counts as old (EP-024), not a stretch of time the read covers' }
        @{ File = 'Invoke-PostureEntraCollection.ps1'; Kind = 'ceiling'; Text = '$count.members -le 5000'; Why = "chooses between reading every member's per-user MFA state and a sample; the summary says which (Mode, SampleSize)" }
        @{ File = 'Invoke-PostureEntraCollection.ps1'; Kind = 'ceiling'; Text = '$pending.Count -ge 200'; Why = 'how many dynamic groups are held before their processing status is asked for, twenty to a request: every dynamic group is asked for, two hundred at a time (07-groups-dynamic-status)' }
        @{ File = 'Invoke-PostureListRead.ps1'; Kind = 'ceiling'; Text = '([datetime]::UtcNow - $listRun.lastSave).TotalSeconds -ge 60'; Why = 'how often the cursor is saved, in seconds' }
        @{ File = 'Invoke-PosturePowerRequest.ps1'; Kind = 'ceiling'; Text = '$said.Length -gt 300'; Why = 'how much of an error message is quoted' }
        @{ File = 'Invoke-PostureNetworkAccessCollection.ps1'; Kind = 'ceiling'; Text = '$said.Length -gt 300'; Why = 'how much of the error message is kept for NET-022 and NET-023 to quote when a Global Secure Access read is unavailable' }
        @{ File = 'Invoke-PostureIntuneCollection.ps1'; Kind = 'ceiling'; Text = '$Text.Length -le $maxPlainSettingLength'; Why = 'the longest profile setting value written as plain text: a secret filter on one value, not a cap on a list' }
        @{ File = 'Invoke-PostureExoCommand.ps1'; Kind = 'break'; Text = "if ([string]`$l -match 'status:\s*([A-Z]+)') { `$status = `$Matches[1]; break }"; Why = "a DNS answer's status is on its first status line" }
    )
    $script:Key = { param($x) "$($x.File) | $($x.Kind) | $($x.Text)" }

    # The caps the helper holds. A new one is added here with what records it; one taken away is taken out.
    $script:KnownCaps = @(
        'Invoke-PostureAzureCollection.ps1 | Limit-PostureList -Limit 50'    # Sentinel workspaces whose data connectors are read (az-15-sentinel-summary)
        'Invoke-PostureAzureCollection.ps1 | Limit-PostureList -Limit 50'    # Sentinel workspaces whose configuration is read (az-22-sentinel-settings-summary)
        'Invoke-PostureAzureCollection.ps1 | Limit-PostureList -Limit 200'   # log workspaces asked whether Sentinel is on, where none is listed (OnboardingNotRead in az-15-sentinel-summary counts the rest)
        'Invoke-PostureAzureCollection.ps1 | Limit-PostureList -Limit 200'   # network resources whose diagnostic settings are read (az-20-network-diagnostics-summary)
        'Invoke-PostureNetworkAccessCollection.ps1 | Limit-PostureList -Limit 500'   # private applications whose assignment is looked up (gsa-07-private-apps-summary)
        'Invoke-PostureNetworkAccessCollection.ps1 | Limit-PostureList -Limit 500'   # private applications whose segments are read (gsa-10-private-app-segments-summary)
        'Invoke-PostureSignInCollection.ps1 | Limit-PostureList -Limit 50'   # password spray addresses listed
        'Invoke-PostureSignInCollection.ps1 | Limit-PostureList -Limit $TopUsers'   # legacy sign-in users listed (06-signins-legacy-users)
        'Invoke-PostureSignInCollection.ps1 | Get-PostureCoverage -Limit $maxPolicyUsers'   # accounts counted per report-only policy
        'Invoke-PostureSignInCollection.ps1 | Get-PostureCoverage -Limit $maxIps'   # addresses tracked for password spray
        'Invoke-PostureSignInCollection.ps1 | Get-PostureCoverage -Limit $maxAccountsPerIp'   # accounts counted per address
        'Invoke-PostureSignInCollection.ps1 | Get-PostureCoverage -Limit $maxLegacyKeys'   # legacy accounts counted
        'Invoke-PostureSignInCollection.ps1 | Get-PostureCoverage -Limit $maxLegacyListed'   # legacy accounts tallied by name
        'Invoke-PostureExchangeCollection.ps1 | Get-PostureCoverage -Limit $maxListed'   # remote PowerShell accounts listed (exo-12-remote-powershell-summary)
        'Invoke-PostureExchangeCollection.ps1 | Get-PostureCoverage -Limit $maxOnMicrosoftListed'   # mailboxes on onmicrosoft.com listed by name (exo-09-mailboxes-summary)
        'Invoke-PostureDefenderCollection.ps1 | Get-PostureCoverage -WindowDays $windowDays'   # the days of device events the two device lists cover
    )
    $script:HelperCalls = {
        @(foreach ($f in @(Get-ChildItem -LiteralPath $script:Private -Filter 'Invoke-Posture*Collection.ps1')) {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
                foreach ($c in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Limit-PostureList', 'Get-PostureCoverage' }, $true))) {
                    $e = @($c.CommandElements)
                    $said = @(for ($i = 0; $i -lt $e.Count - 1; $i++) { if ($e[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $e[$i].ParameterName -in 'Limit', 'WindowDays') { "-$($e[$i].ParameterName) $($e[$i + 1].Extent.Text)" } })
                    if ($said.Count) { "$($f.Name) | $($c.GetCommandName()) $($said -join ' ')" }
                }
            })
    }

    # ---- 3. Made-up evidence ----
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Judge = {
        param([string] $Domain, [System.Collections.IDictionary] $Files, [string] $ProfileJson)
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $Files.get_Keys()) { & $script:Write $dir $k $Files[$k] }
        $pf = Join-Path $dir 'profile.json'; $ProfileJson | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -PassThru
        $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
        $by
    }

    # A Sentinel workspace set up the way every check asks, as the collector writes it.
    $script:Workspace = {
        param([int] $n)
        [ordered]@{
            Workspace = "law-$n"; SubscriptionId = 'sub-1'; RulesEnabled = 4; RuleKinds = 'Fusion, Scheduled'; AutomationActive = 1; PlaybookRules = 1; PlaybooksOff = 0
            Watchlists = 1; ActiveWatchlists = 1; Ueba = 'on'; UebaSources = 'AuditLogs, SigninLogs'; ThreatIntelConnectors = 1; ThreatIndicators = 400; HealthLogs = 'on'; RetentionDays = 90
            TableRetention = 'SigninLogs=730; AuditLogs=730'; TablePlans = 'SigninLogs=Analytics; AuditLogs=Analytics'; HuntingQueries = 2; Bookmarks = 1; Workbooks = 1; CollectionRules = 1; Solutions = 'Microsoft Entra ID; Microsoft Defender XDR'; NotRead = ''
        }
    }
    $script:Sentinel = {
        param([int] $Rows, $Total, [scriptblock] $Change)
        $settings = @(1..$Rows | ForEach-Object { & $script:Workspace $_ })
        $files = [ordered]@{
            'az-01-subscriptions'     = @([ordered]@{ SubscriptionId = 'sub-1'; Name = 'Production'; State = 'Enabled'; ManagementGroupChain = 'Tenant Root Group / Landing zones'; ManagementGroupNames = @('root', 'mg-lz'); AtTenantRoot = $false; DetailRead = $true })
            'az-15-sentinel'          = @(1..$Rows | ForEach-Object { [ordered]@{ Workspace = "law-$_"; SubscriptionId = 'sub-1'; Connectors = 'AzureActiveDirectory, MicrosoftThreatProtection, Office365' } })
            'az-22-sentinel-settings' = $settings
        }
        # As the collector writes it since it records what it read; $Total $null is a run from before.
        if ($null -ne $Total) {
            $files['az-15-sentinel-summary'] = [ordered]@{ Read = $Rows; Total = $Total; Truncated = ($Total -gt $Rows); Limit = 50 }
            $files['az-22-sentinel-settings-summary'] = [ordered]@{ Read = $Rows; Total = $Total; Truncated = ($Total -gt $Rows); Limit = 50 }
        }
        if ($Change) { & $Change $files }
        & $script:Judge 'azure' $files '{ "version": 1, "azure": "workloads", "licenses": ["E5"] }'
    }
    $script:SentinelChecks = 'AZ-027', 'AZ-039', 'AZ-040', 'AZ-041', 'AZ-042', 'AZ-043', 'AZ-044', 'AZ-045', 'AZ-046', 'AZ-047', 'AZ-048', 'AZ-049', 'AZ-050'
    # A check that asks for one workspace that has it, and one that asks it of every workspace.
    $script:AnyWorkspace = 'AZ-027', 'AZ-039', 'AZ-040', 'AZ-043', 'AZ-044', 'AZ-046', 'AZ-047'
    $script:EveryWorkspace = 'AZ-041', 'AZ-042', 'AZ-045', 'AZ-048', 'AZ-049', 'AZ-050'

    # Private Access applications as the collector writes them: every application, with who is assigned looked up for
    # the first $Looked of them. $Looked $null is a run from before, which wrote the first 500 and nothing beyond.
    $script:Apps = {
        param([int] $Rows, $Looked, [scriptblock] $Change)
        $apps = @(1..$Rows | ForEach-Object { [ordered]@{ Name = "app-$_"; AppId = "appid-$_"; QuickAccess = $false; Enabled = $true; AssignmentRequired = $true; Assigned = $(if ($null -eq $Looked -or $_ -le $Looked) { $true } else { $null }) } })
        $files = [ordered]@{
            'gsa-01-forwarding-profiles' = @(@{ Name = 'Private'; TrafficForwardingType = 'private'; State = 'enabled'; AssignmentRequired = $true; Assigned = $true })
            'gsa-07-private-apps'        = $apps
            'policies'                   = @(
                @{ displayName = 'MFA for everything'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All'); excludeApplications = @() } }; grantControls = @{ builtInControls = @('mfa') } }
                @{ displayName = 'Managed devices for everything'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All'); excludeApplications = @() } }; grantControls = @{ builtInControls = @('compliantDevice') } })
        }
        if ($null -ne $Looked) { $files['gsa-07-private-apps-summary'] = [ordered]@{ Read = [Math]::Min($Looked, $Rows); Total = $Rows; Truncated = ($Rows -gt $Looked); Limit = 500 } }
        if ($Change) { & $Change $files }
        & $script:Judge 'network' $files '{ "version": 1, "licenses": ["EntraSuite"] }'
    }
    $script:AppChecks = 'NET-020', 'NET-021', 'NET-025'
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Caps in the collectors' {
    It 'scans <Name> and finds no cap outside the helper' -ForEach $script:ScannedFiles {
        $allowed = @($script:Allowed | ForEach-Object { & $script:Key $_ })
        $loose = @(& $script:Scan $Path | Where-Object { (& $script:Key $_) -notin $allowed } | ForEach-Object { "line $($_.Line): $($_.Kind) $($_.Text)" })
        $loose | Should -BeNullOrEmpty -Because 'a cap goes through Limit-PostureList or Get-PostureCoverage, so the summary says how much was read'
    }

    It 'still finds everything it allows, so no allowance outlives its reason' {
        @($script:ScannedPaths).Count | Should -BeGreaterThan 15 -Because 'every collector and every reader the collectors go through'
        @($script:ScannedPaths | ForEach-Object { Split-Path $_ -Leaf }) | Should -Contain 'Invoke-PostureEntraCollection.ps1'
        $all = @($script:ScannedPaths | ForEach-Object { & $script:Scan $_ } | ForEach-Object { & $script:Key $_ })
        @($script:Allowed | Where-Object { (& $script:Key $_) -notin $all } | ForEach-Object { & $script:Key $_ }) | Should -BeNullOrEmpty
        @($script:Allowed | Where-Object { -not $_.Why }) | Should -BeNullOrEmpty -Because 'every allowance says why it is not a cap'
    }

    It 'catches the caps it is written to catch' {
        $probe = Join-Path $script:Root 'probe.ps1'
        @'
function Get-Probe {
    $a = @($rows | Select-Object -First 50)
    $b = Invoke-PostureGraphRequest -Uri 'users?$top=25' -ApiVersion 'v1.0' -Single
    $c = Invoke-PostureAzureQuery -Query 'resources | take 100'
    $d = Invoke-PostureExoCommand -Name 'Get-EXOMailbox' -Parameters @{ ResultSize = 1000 }
    $maxRows = 300
    foreach ($r in $rows) { if ($n -ge $maxRows) { break }; $n++ }
    $e = Invoke-PostureHunt 'DeviceInfo | where Timestamp > ago(14d)'
    if ($n -gt 5000) { return }
}
'@ | Set-Content -LiteralPath $probe
        @(& $script:Scan $probe | ForEach-Object { "$($_.Kind) $($_.Text)" }) | Should -Be @(
            'Select-Object -First 50'
            '$top $top=25'
            'query take 100'
            'size ResultSize = 1000'
            'ceiling $n -ge $maxRows'
            'break if ($n -ge $maxRows) { break }'
            'window ago(14d)'
            'ceiling $n -gt 5000'
        )
    }

    It 'holds every known cap in the helper, and no other' {
        @(& $script:HelperCalls | Sort-Object) | Should -Be @($script:KnownCaps | Sort-Object)
    }
}

Describe 'The helper' {
    It 'keeps the first items and says how many there were' {
        InModuleScope TenantKeep.Posture {
            $cut = Limit-PostureList -InputObject @(1..51) -Limit 50
            @($cut.Items).Count | Should -Be 50
            $cut.Coverage.Read | Should -Be 50
            $cut.Coverage.Total | Should -Be 51
            $cut.Coverage.Truncated | Should -BeTrue
            $cut.Coverage.Limit | Should -Be 50
            $whole = Limit-PostureList -InputObject @(1..3) -Limit 50
            $whole.Coverage.Truncated | Should -BeFalse
            (Limit-PostureList -InputObject @() -Limit 50).Coverage.Total | Should -Be 0
            (Limit-PostureList -InputObject $null -Limit 50).Coverage.Total | Should -Be 0 -Because 'nothing to cut is an empty list, not one empty item'
        }
    }

    It 'records a ceiling whose total is not known, and the days a read covers' {
        InModuleScope TenantKeep.Posture {
            $c = Get-PostureCoverage -Read 5000 -Limit 5000 -Truncated $true
            $c.Total | Should -BeNullOrEmpty
            $c.Truncated | Should -BeTrue
            (Get-PostureCoverage -Read 12 -Total 12 -WindowDays 7).WindowDays | Should -Be 7
            (Get-PostureCoverage -Read 12 -Total 12).Contains('WindowDays') | Should -BeFalse
        }
    }
}

Describe 'The collectors record what they covered' {
    It 'reads 50 of 51 Sentinel workspaces and says so in both summaries' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = (Join-Path $script:Root 'azure-51') } {
            param($Folder)
            New-Item -ItemType Directory -Path $Folder | Out-Null
            Mock Invoke-PostureAzureQuery {
                if ($Query -match "startswith 'SecurityInsights'") { return @(1..51 | ForEach-Object { [pscustomobject]@{ workspaceId = "/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-$_"; subscriptionId = 'sub-1' } }) }
                if ($Query -match "microsoft.resources/subscriptions'") { return @([pscustomobject]@{ subscriptionId = 'sub-1'; name = 'Production'; state = 'Enabled'; chain = @() }) }
                @()
            }
            Mock Invoke-PostureAzureRequest { @() }
            Mock Invoke-PostureCostQuery { @() }
            Mock Invoke-PostureGraphRequest { @() }
            $null = Invoke-PostureAzureCollection -Folder $Folder -WarningAction SilentlyContinue
            $read = { param([string] $Name) Get-Content -Raw -LiteralPath (Join-Path $Folder "$Name.json") | ConvertFrom-Json -AsHashtable }
            @(& $read 'az-15-sentinel').Count | Should -Be 50
            @(& $read 'az-22-sentinel-settings').Count | Should -Be 50
            foreach ($name in 'az-15-sentinel-summary', 'az-22-sentinel-settings-summary') {
                $s = & $read $name
                $s.Read | Should -Be 50 -Because $name
                $s.Total | Should -Be 51 -Because $name
                $s.Truncated | Should -BeTrue -Because $name
                $s.Limit | Should -Be 50 -Because $name
            }
        }
    }

    It 'lists all 501 private applications, looks up who is assigned for 500, and says so' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = (Join-Path $script:Root 'gsa-501') } {
            param($Folder)
            New-Item -ItemType Directory -Path $Folder | Out-Null
            $script:Lookups = 0
            Mock Invoke-PostureGraphRequest {
                if ($Uri -match "^servicePrincipals\?\`$filter=tags/any") { return @(1..501 | ForEach-Object { @{ id = "pa-$_"; appId = "appid-$_"; displayName = "app-$_"; accountEnabled = $true; appRoleAssignmentRequired = $true; tags = @('IsAccessibleViaZTNAClient') } }) }
                if ($Uri -match '^servicePrincipals/pa-\d+/appRoleAssignedTo') { $script:Lookups++; & $OnPage @(@{ id = 'assignment'; principalId = 'u1'; principalType = 'User' }); return }
                if ($Single) { return @{} }
                @()
            }
            $null = Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed 'privateAccess'
            $apps = @(Get-Content -Raw -LiteralPath (Join-Path $Folder 'gsa-07-private-apps.json') | ConvertFrom-Json -AsHashtable)
            $apps.Count | Should -Be 501 -Because 'the list is read whole in one paged request; only the lookup per application is capped'
            @($apps | Where-Object { $_.Assigned -eq $true }).Count | Should -Be 500
            $apps[500].Name | Should -Be 'app-501'
            $apps[500].Assigned | Should -BeNullOrEmpty -Because 'who is assigned to the 501st was not looked up, which is not the same as nobody'
            $script:Lookups | Should -Be 500 -Because 'no request beyond what was made before'
            $s = Get-Content -Raw -LiteralPath (Join-Path $Folder 'gsa-07-private-apps-summary.json') | ConvertFrom-Json -AsHashtable
            "$($s.Read) of $($s.Total), truncated $($s.Truncated), limit $($s.Limit)" | Should -Be '500 of 501, truncated True, limit 500'
            $s = Get-Content -Raw -LiteralPath (Join-Path $Folder 'gsa-10-private-app-segments-summary.json') | ConvertFrom-Json -AsHashtable
            "$($s.Read) of $($s.Total), truncated $($s.Truncated), limit $($s.Limit)" | Should -Be '500 of 501, truncated True, limit 500'
            $segments = @(Get-Content -Raw -LiteralPath (Join-Path $Folder 'gsa-10-private-app-segments.json') | ConvertFrom-Json -AsHashtable)
            $segments.Count | Should -Be 501
            $segments[500].Segments | Should -BeNullOrEmpty -Because 'what the 501st publishes was not read'
        }
    }

    It 'looks up Quick Access first, however many private applications there are' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = (Join-Path $script:Root 'gsa-501-quick') } {
            param($Folder)
            New-Item -ItemType Directory -Path $Folder | Out-Null
            Mock Invoke-PostureGraphRequest {
                if ($Uri -match "^servicePrincipals\?\`$filter=tags/any") { return @(1..501 | ForEach-Object { @{ id = "pa-$_"; appId = "appid-$_"; displayName = "app-$_"; accountEnabled = $true; appRoleAssignmentRequired = $true; tags = @('IsAccessibleViaZTNAClient', $(if ($_ -eq 501) { 'NetworkAccessQuickAccessApplication' })) } }) }
                if ($Uri -match '^servicePrincipals/pa-\d+/appRoleAssignedTo') { & $OnPage @(@{ id = 'assignment'; principalId = 'u1'; principalType = 'User' }); return }
                if ($Single) { return @{} }
                @()
            }
            $null = Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed 'privateAccess'
            $apps = @(Get-Content -Raw -LiteralPath (Join-Path $Folder 'gsa-07-private-apps.json') | ConvertFrom-Json -AsHashtable)
            $apps.Count | Should -Be 501
            @($apps | Where-Object { $_.QuickAccess })[0].Assigned | Should -BeTrue
            $apps[500].Assigned | Should -BeNullOrEmpty
        }
    }
}

Describe 'The sign-in tallies record their ceilings' {
    It 'lists 50 of 60 spray addresses and says so, and says when a report-only policy reached its account ceiling' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = (Join-Path $script:Root 'signins-60') } {
            param($Folder)
            New-Item -ItemType Directory -Path $Folder | Out-Null
            Mock Assert-PostureGraphScope { @{ Scopes = @('AuditLog.Read.All') } }
            Mock Write-Host { }
            # Sixty addresses, ten accounts failing a password from each.
            $records = @(for ($i = 0; $i -lt 600; $i++) {
                    @{ id = "f$i"; createdDateTime = ([datetime]'2026-11-20T11:00:00Z').AddSeconds(-$i).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); userPrincipalName = "user$($i % 10)@contoso.example"
                        clientAppUsed = 'Browser'; isInteractive = $true; conditionalAccessStatus = 'notApplied'; status = @{ errorCode = 50126 }; authenticationRequirement = 'singleFactorAuthentication'
                        ipAddress = "203.0.113.$([Math]::Floor($i / 10))"; location = @{ countryOrRegion = 'US' }; appliedConditionalAccessPolicies = @(@{ id = 'p1'; displayName = 'Require MFA for everyone'; result = 'reportOnlyFailure' })
                    }
                })
            Mock Invoke-MgGraphRequest { @{ value = $records } }
            $null = Invoke-PostureSignInCollection -Folder $Folder -Days 7 -AsOf ([datetime]'2026-11-20T12:00:00Z')
            $s = Get-Content -Raw -LiteralPath (Join-Path $Folder '06-signins-summary.json') | ConvertFrom-Json -AsHashtable
            @($s.SprayAddresses).Count | Should -Be 50
            $listed = $s.Coverage.SprayAddressesListed
            "$($listed.Read) of $($listed.Total), truncated $($listed.Truncated), limit $($listed.Limit)" | Should -Be '50 of 60, truncated True, limit 50'
            $s.Coverage.AccountsPerReportOnlyPolicy.Truncated | Should -BeFalse -Because 'ten accounts are far from the ceiling'
            $s.Coverage.AccountsPerReportOnlyPolicy.Limit | Should -Be 5000
            @($s.ReportOnlyPolicies)[0].UsersAffectedOrMore | Should -BeFalse
            $s.Coverage.LegacyUsersListed.Total | Should -Be 0
        }
    }
}

Describe 'ID-016 when the sign-in collector stopped counting accounts' {
    BeforeAll {
        $script:Legacy = {
            param([string] $Name, [hashtable] $Extra)
            $d = Join-Path $script:Root "legacy-$Name"
            New-Item -ItemType Directory -Path $d | Out-Null
            $summary = [ordered]@{ Days = 30; SignIns = 900000; LegacySignIns = 750000; LegacyUsers = 500000 }
            foreach ($k in $Extra.get_Keys()) { $summary[$k] = $Extra[$k] }
            $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $d '06-signins-summary.json')
            '[{ "UserPrincipalName": "user1@contoso.example", "SignIns": 40, "ClientApps": "IMAP4", "LastSignIn": "2026-11-20T10:00:00Z" }]' | Set-Content -LiteralPath (Join-Path $d '06-signins-legacy-users.json')
            @((Invoke-PostureChecks -Evidence $d -Domain identity -ProfilePath $script:Licensed -PassThru).results | Where-Object { $_.id -eq 'ID-016' })[0]
        }
    }

    It 'says the count of accounts is a floor when the tally reached its ceiling, without calling the answer partial' {
        $r = & $script:Legacy 'capped' @{ LegacyUsersCapped = $true; Coverage = @{ LegacyAccountsCounted = @{ Read = 500000; Total = $null; Truncated = $true; Limit = 500000 } } }
        $r.status | Should -Be 'fail' -Because 'the sign-ins are counted in full, and that is what ID-016 judges'
        $r.affectedCount | Should -Be 500000
        $r.reason | Should -Be 'At least 500,000 accounts signed in over a legacy protocol: the sign-in collector stops counting accounts at 500,000.'
        $r.judgedOnPart | Should -BeNullOrEmpty -Because 'every sign-in was counted; only the number of accounts has a ceiling'
        # A summary with only the older flag, and no Coverage block.
        (& $script:Legacy 'flag-only' @{ LegacyUsersCapped = $true }).reason | Should -Be 'At least 500,000 accounts signed in over a legacy protocol: the sign-in collector stopped counting accounts at its ceiling.'
    }

    It 'says nothing more when the tally did not reach its ceiling, or the summary does not say' {
        (& $script:Legacy 'under' @{ LegacyUsersCapped = $false; Coverage = @{ LegacyAccountsCounted = @{ Read = 500000; Total = $null; Truncated = $false; Limit = 500000 } } }).reason | Should -BeNullOrEmpty
        (& $script:Legacy 'unsaid' @{}).reason | Should -BeNullOrEmpty
    }
}

Describe 'The Defender device lists say the days they cover' {
    It 'writes WindowDays into both summaries, from the window the queries use' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = (Join-Path $script:Root 'defender-window') } {
            param($Folder)
            New-Item -ItemType Directory -Path $Folder | Out-Null
            $script:Queries = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-PostureGraphRequest { if ($Uri -eq 'security/runHuntingQuery') { $script:Queries.Add([string]$Body.Query) }; @{ results = @() } }
            $null = Invoke-PostureDefenderCollection -Folder $Folder -WarningAction SilentlyContinue
            foreach ($name in 'def-01-devices-summary', 'def-02-av-state-summary') {
                (Get-Content -Raw -LiteralPath (Join-Path $Folder "$name.json") | ConvertFrom-Json -AsHashtable).WindowDays | Should -Be 7 -Because $name
            }
            @($script:Queries | Where-Object { $_ -match '^(DeviceInfo|DeviceTvmInfoGathering)' -and $_ -notmatch 'ago\(7d\)' }) | Should -BeNullOrEmpty -Because 'the summary says the window the queries read'
        }
    }
}

Describe 'Sentinel checks at the cap of 50 workspaces' {
    Context '51 workspaces, the first 50 read, every one of those set up well' {
        BeforeAll { $script:By = & $script:Sentinel 50 51 }

        It 'passes <_>, which one workspace can answer for the tenant, and says how many were judged' -ForEach @('AZ-027', 'AZ-039', 'AZ-040', 'AZ-043', 'AZ-044', 'AZ-046', 'AZ-047') {
            $script:By[$_].status | Should -Be 'pass' -Because "$_ $($script:By[$_].reason)"
            $script:By[$_].reason | Should -Match 'Judged on 50 of 51 Sentinel workspaces; the other 1 were not read'
        }

        It 'has no answer for <_>: nothing wrong in the 50, and the 51st not read' -ForEach @('AZ-041', 'AZ-042', 'AZ-045', 'AZ-048', 'AZ-049', 'AZ-050') {
            $script:By[$_].status | Should -Be 'notEvaluated' -Because 'a pass would speak for a workspace nobody read'
            $script:By[$_].reason | Should -Match '50 of 51 Sentinel workspaces that were read do not settle it; the other 1 were not read'
        }
    }

    Context '51 workspaces, the first 50 read, one of them set up badly' {
        BeforeAll {
            $script:By = & $script:Sentinel 50 51 {
                param($files)
                $w = $files['az-22-sentinel-settings'][9]
                $w.PlaybooksOff = 1; $w.Ueba = 'off'; $w.RetentionDays = 30; $w.Workbooks = 0; $w.CollectionRules = 0; $w.TablePlans = 'SigninLogs=Basic'
            }
        }

        It 'fails <_> on the workspace it saw, and says how many were judged' -ForEach @('AZ-041', 'AZ-042', 'AZ-045', 'AZ-048', 'AZ-049', 'AZ-050') {
            $script:By[$_].status | Should -Be 'fail' -Because "$_ $($script:By[$_].reason)"
            $script:By[$_].reason | Should -Match 'Judged on 50 of 51 Sentinel workspaces'
            $script:By[$_].judgedOnPart | Should -Not -BeNullOrEmpty -Because 'Run Health lists every answer from part of the data'
        }
    }

    Context '51 workspaces, the first 50 read, none of them with what one workspace should have' {
        BeforeAll {
            $script:By = & $script:Sentinel 50 51 {
                param($files)
                foreach ($w in $files['az-22-sentinel-settings']) { $w.Watchlists = 0; $w.ActiveWatchlists = 0; $w.ThreatIndicators = 0 }
                foreach ($w in $files['az-15-sentinel']) { $w.Connectors = 'Office365' }
            }
        }

        It 'has no answer for <_>: the 51st workspace could have it' -ForEach @('AZ-027', 'AZ-043', 'AZ-046') {
            $script:By[$_].status | Should -Be 'notEvaluated' -Because 'none of those read has it, and one was not read'
            $script:By[$_].reason | Should -Match '50 of 51 Sentinel workspaces'
        }
    }

    Context 'every workspace read' {
        It 'judges as before, with no note, when the summary says all were read' {
            $by = & $script:Sentinel 50 50
            foreach ($id in $script:SentinelChecks) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)"; $by[$id].reason | Should -BeNullOrEmpty -Because $id }
        }
    }

    Context 'a run from before the summary' {
        It 'judges as before when the file holds fewer than 50 workspaces, which the old collector read whole' {
            $by = & $script:Sentinel 49 $null
            foreach ($id in $script:SentinelChecks) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)"; $by[$id].reason | Should -BeNullOrEmpty -Because $id }
        }

        It 'treats a file of exactly 50 as one that may have stopped there' {
            $by = & $script:Sentinel 50 $null
            foreach ($id in $script:EveryWorkspace) {
                $by[$id].status | Should -Be 'notEvaluated' -Because $id
                $by[$id].reason | Should -Match 'collected before TenantKeep recorded how much it read'
            }
            foreach ($id in $script:AnyWorkspace) {
                $by[$id].status | Should -Be 'pass' -Because $id
                $by[$id].reason | Should -Match 'Judged on the 50 Sentinel workspaces in the file.*collected before TenantKeep recorded how much it read'
            }
        }

        It 'has no answer when the summary is there and does not say how many there are' {
            $by = & $script:Sentinel 50 51 { param($files) $files['az-22-sentinel-settings-summary'].Remove('Total') }
            $by['AZ-042'].status | Should -Be 'notEvaluated'
            $by['AZ-042'].reason | Should -Match 'does not say how many there are'
        }
    }
}

Describe 'Private Access checks at the cap of 500 assignment lookups' {
    Context '501 applications, who is assigned looked up for 500' {
        It 'has no answer for NET-020 when none of the 500 is unassigned, and says how many were judged' {
            $by = & $script:Apps 501 500
            $by['NET-020'].status | Should -Be 'notEvaluated'
            $by['NET-020'].reason | Should -Match 'among the 500 of 501 whose assignments are known'
            $by['NET-020'].reason | Should -Match 'TenantKeep looks up who is assigned for the first 500'
        }

        It 'fails NET-020 on an unassigned one among the 500, and says how many were judged' {
            $by = & $script:Apps 501 500 { param($files) $files['gsa-07-private-apps'][3].Assigned = $false }
            $by['NET-020'].status | Should -Be 'fail'
            @($by['NET-020'].affected).name | Should -Be @('app-4')
            $by['NET-020'].reason | Should -Match 'Judged on 500 of 501 applications'
        }

        It 'judges NET-021 and NET-025 on all 501, the one past the lookups included' {
            $by = & $script:Apps 501 500
            foreach ($id in 'NET-021', 'NET-025') { $by[$id].status | Should -Be 'pass' -Because $id; $by[$id].reason | Should -BeNullOrEmpty }
            $by = & $script:Apps 501 500 { param($files) foreach ($p in $files['policies']) { $p.conditions.applications.excludeApplications = @('appid-501') } }
            foreach ($id in 'NET-021', 'NET-025') {
                $by[$id].status | Should -Be 'fail' -Because $id
                @($by[$id].affected).name | Should -Be @('app-501') -Because "$id judges every application in the list"
            }
        }
    }

    Context 'a run from before the summary' {
        It 'judges as before when the file holds fewer than 500, which the old collector read whole' {
            $by = & $script:Apps 499 $null
            foreach ($id in $script:AppChecks) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)"; $by[$id].reason | Should -BeNullOrEmpty }
        }

        It 'treats a file of exactly 500 as one that may have stopped there' {
            $by = & $script:Apps 500 $null
            foreach ($id in $script:AppChecks) {
                $by[$id].status | Should -Be 'notEvaluated' -Because $id
                $by[$id].reason | Should -Match 'collected before TenantKeep recorded how much it read' -Because $id
            }
            $by = & $script:Apps 500 $null { param($files) $files['gsa-07-private-apps'][7].Assigned = $false }
            $by['NET-020'].status | Should -Be 'fail' -Because 'a gap seen in what was read is a finding'
            $by['NET-020'].reason | Should -Match 'Judged on the 500 Private Access applications in the file'
        }
    }
}

Describe 'Network resources at the cap of 200 diagnostic reads' {
    It 'has no answer for AZ-037 when the 200 read all send logs and more were left out' {
        $files = [ordered]@{
            'az-01-subscriptions'               = @([ordered]@{ SubscriptionId = 'sub-1'; Name = 'Production'; State = 'Enabled'; ManagementGroupChain = 'Tenant Root Group'; ManagementGroupNames = @('root'); AtTenantRoot = $false; DetailRead = $true })
            'az-20-network-diagnostics'         = @(1..200 | ForEach-Object { [ordered]@{ Kind = 'Azure Firewall'; Name = "fw-$_"; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; Read = $true; Settings = 1; LogsToDestination = $true; Destinations = 'Log Analytics'; MissingLogs = ''; Metrics = $false } })
            'az-20-network-diagnostics-summary' = [ordered]@{ Resources = 230; Read = 200; NotRead = 0; BeyondLimit = 30 }
        }
        $by = & $script:Judge 'azure' $files '{ "version": 1, "azure": "workloads", "licenses": ["E5"] }'
        $by['AZ-037'].status | Should -Be 'notEvaluated' -Because 'a pass would speak for 30 resources nobody read'
        $by['AZ-037'].reason | Should -Match '30 more were not read'
        $files['az-20-network-diagnostics'][0].LogsToDestination = $false
        $by = & $script:Judge 'azure' $files '{ "version": 1, "azure": "workloads", "licenses": ["E5"] }'
        $by['AZ-037'].status | Should -Be 'fail'
        $by['AZ-037'].reason | Should -Match '30 more resource\(s\) were not read'
    }
}
