# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Sub = '0b1c2d3e-0000-4000-8000-000000000001'
    $script:Base = {
        param([string] $Dir)
        & $script:Write $Dir 'az-01-subscriptions' @(@{ SubscriptionId = $script:Sub; Name = 'Production'; State = 'Enabled'; ManagementGroupChain = 'root / prod'; ManagementGroupNames = 'Tenant Root / Production'; AtTenantRoot = $false })
        & $script:Write $Dir 'az-12-open-management-ports' @(@{ Nsg = 'web-nsg'; SubscriptionId = $script:Sub; ResourceGroup = 'rg-web'; Rule = 'allow-rdp'; Ports = '3389' })
        & $script:Write $Dir 'az-13-budgets' @(@{ SubscriptionId = $script:Sub; Budgets = 0 })
        & $script:Write $Dir 'az-14-backup-vaults' @(@{ Name = 'rsv-prod'; Type = 'microsoft.recoveryservices/vaults'; SubscriptionId = $script:Sub; SoftDelete = 'Enabled'; Immutability = 'Disabled' }, @{ Name = 'bv-ok'; Type = 'microsoft.dataprotection/backupvaults'; SubscriptionId = $script:Sub; SoftDelete = 'AlwaysON'; Immutability = 'Locked' })
        & $script:Write $Dir 'az-15-sentinel' @(@{ Workspace = 'law-sec'; SubscriptionId = $script:Sub; Connectors = 'AzureActiveDirectory, Office365' })
        & $script:Write $Dir 'az-16-entra-domain-services' @(@{ Name = 'aadds.contoso.example'; SubscriptionId = $script:Sub; NtlmV1 = 'Enabled'; TlsV1 = 'Disabled'; SyncNtlmPasswords = 'Enabled'; KerberosRc4Encryption = 'Disabled' })
        & $script:Write $Dir 'az-02-secure-scores' @(@{ SubscriptionId = $script:Sub; Name = 'ascScore'; Current = 21; Max = 42; Percentage = 0.5 })
        & $script:Write $Dir 'az-02-assessments-summary' @(@{ SubscriptionId = $script:Sub; Status = 'Unhealthy'; Severity = 'High'; Count = 3 }, @{ SubscriptionId = $script:Sub; Status = 'Unhealthy'; Severity = 'Low'; Count = 5 }, @{ SubscriptionId = $script:Sub; Status = 'Healthy'; Severity = 'High'; Count = 9 })
        & $script:Write $Dir 'az-02-assessments-top' @(@{ Recommendation = 'Machines should have vulnerability findings resolved'; Severity = 'High'; Affected = 4 })
        & $script:Write $Dir 'def-06-secure-score-controls' @(
            @{ Id = 'MFARegistrationV2'; Title = 'Ensure all users can complete MFA'; Category = 'Identity'; Service = 'AzureAD'; MaxScore = 9; Score = 3; State = 'Default'; ImplementationCost = 'Moderate'; UserImpact = 'Moderate'; ActionUrl = 'https://security.microsoft.com/securescore?actionId=MFARegistrationV2' }
            @{ Id = 'aad_admin_consent_workflow'; Title = 'Ensure the admin consent workflow is enabled'; Category = 'Identity'; Service = 'AzureAD'; MaxScore = 4; Score = 0; State = 'Default'; ImplementationCost = 'Low'; UserImpact = 'Low'; ActionUrl = '' }
            @{ Id = 'mcas_made_up_action'; Title = 'Connect an app'; Category = 'Apps'; Service = 'MCAS'; MaxScore = 5; Score = 0; State = 'Default'; ImplementationCost = 'Low'; UserImpact = 'Low'; ActionUrl = '' }
            @{ Id = 'older_evidence_action'; Title = 'An action saved before the product was'; Category = 'Device'; MaxScore = 2; Score = 1; State = 'Default'; ImplementationCost = 'Low'; UserImpact = 'Low'; ActionUrl = '' }
            @{ Id = 'BlockLegacyAuthentication'; Title = 'Block legacy authentication'; Category = 'Identity'; MaxScore = 8; Score = 8; State = 'Default'; ImplementationCost = 'Moderate'; UserImpact = 'Moderate'; ActionUrl = 'https://security.microsoft.com/securescore?actionId=BlockLegacyAuthentication' }
            @{ Id = 'mdo_safeattachments'; Title = 'Turn on Safe Attachments'; Category = 'Data'; MaxScore = 8; Score = 0; State = 'ThirdParty'; ImplementationCost = 'Low'; UserImpact = 'Low'; ActionUrl = '' }
        )
    }
}

Describe 'Azure exposure, cost, backups, Sentinel and Entra Domain Services' {
    BeforeAll {
        $script:Dir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-azexp-$([guid]::NewGuid().ToString('n'))"
        & $script:Base $script:Dir
        $pf = Join-Path $script:Dir 'profile.json'
        @{ version = 1; azure = 'workloads' } | ConvertTo-Json | Set-Content $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $script:Run = Invoke-PostureChecks -Evidence $script:Dir -Domain azure -ProfilePath $pf -PassThru
        $script:By = @{}; foreach ($x in $script:Run.results) { $script:By[$x.id] = $x }
    }
    AfterAll { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'AZ-024'; Status = 'fail' }
        @{ Id = 'AZ-025'; Status = 'fail' }
        @{ Id = 'AZ-026'; Status = 'fail' }
        @{ Id = 'AZ-027'; Status = 'fail' }
        @{ Id = 'AZ-028'; Status = 'fail' }
    ) { $script:By[$Id].status | Should -Be $Status -Because ($script:By[$Id].reason) }

    It 'names what to fix' {
        @($script:By['AZ-024'].affected)[0].detail | Should -Be 'ports 3389 open to the internet, Production (0b1c2d3e-0000-4000-8000-000000000001)'
        @($script:By['AZ-026'].affected.name) | Should -Be @('rsv-prod')
        @($script:By['AZ-027'].affected)[0].detail | Should -Be 'missing MicrosoftThreatProtection'
        @($script:By['AZ-028'].affected)[0].detail | Should -Be 'NTLMv1, NTLM password sync on'
    }

    It 'charts the Secure Score actions with Microsoft''s links and the Defender for Cloud picture' {
        InModuleScope TenantKeep.Posture -Parameters @{ D = $script:Dir } {
            $c = Get-PostureChartData -Evidence $D -DomainFacts @{}
            @($c.secureScoreActions.rows.title) | Should -Be @('Ensure all users can complete MFA', 'Connect an app', 'Ensure the admin consent workflow is enabled', 'An action saved before the product was') -Because 'a control already earned or covered by a third party is not an action, and the most points come first'
            @($c.secureScoreActions.all.id) | Should -Be @('MFARegistrationV2', 'mcas_made_up_action', 'aad_admin_consent_workflow', 'older_evidence_action') -Because 'the full list has every open action'
            @($c.secureScoreActions.all.product) | Should -Be @('Microsoft Entra ID', 'Defender for Cloud Apps', 'Microsoft Entra ID', 'Device') -Because 'the product is Microsoft''s, by name, and the category stands in for evidence saved without it'
            $c.secureScoreActions.rows[0].points | Should -Be 6
            ($c.secureScoreCategories.rows | Where-Object label -eq 'Identity').available | Should -Be 10
            $c.azureSecureScore.item[0].value | Should -Be 50
            @($c.azureRecommendations.segment | ForEach-Object { $_.value }) | Should -Be @(3, 0, 5)
        }
        $rep = New-PostureReport -Evidence $script:Dir -OutputPath (Join-Path $script:Dir 'out') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' })
        foreach ($t in 'Top Secure Score Improvements', 'Secure Score by Category', 'Defender for Cloud Secure Score', 'Top Defender for Cloud Recommendations') { $html | Should -Match $t }
        $html | Should -Match 'href="https://security\.microsoft\.com/securescore\?actionId=MFARegistrationV2"'
        # Every open action under its product, with the check here that judges the same setting.
        $html | Should -Match 'All 4 open Secure Score actions, by product'
        $html | Should -Match '2 of 4 are also judged by a check in this report'
        $html | Should -Match '<tr class="group"><th colspan="4">Microsoft Entra ID <span class="tech">2 actions, 10 points</span>'
        $html | Should -Match 'data-check="ID-009" title="[^"]+"><code>ID-009</code></a> <span class="status notEvaluated">Not evaluated</span>'
        $html | Should -Match 'data-check="AU-006"'
        $html | Should -Match 'Connect an app</td><td>5</td><td>Low</td><td><span class="tech">Microsoft''s only</span>'
        [regex]::Matches($html, '<tr class="group">').Count | Should -Be 3 -Because 'three products have an open action'
        $html.IndexOf('Microsoft Entra ID <span class="tech">2 actions') | Should -BeLessThan $html.IndexOf('Defender for Cloud Apps <span class="tech">1 action,') -Because 'the product with the most points to earn comes first'
        # The remediation plan sits beside the roadmap lanes, in the page, the findings file and the Markdown.
        $html | Should -Match '<h4>Remediation Plan</h4>'
        $html | Should -Match '<h4>Roadmap</h4>' -Because 'the lanes stay: they say what matters most, the plan says what comes first'
        $html | Should -Match 'href="#plan-PJ-038"' -Because 'the failing Azure workload checks make that project part of the plan'
        $findings = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*findings.json' }) | ConvertFrom-Json
        @($findings.plan.stages)[0].stage | Should -Be 'start'
        @(@($findings.plan.stages)[0].projects.id) | Should -Contain 'PJ-036' -Because 'Azure foundations has a failing check and waits on nothing'
        $workloads = @(@($findings.plan.stages | Where-Object stage -eq 'then')[0].projects | Where-Object id -eq 'PJ-038')[0]
        $workloads.checks | Should -Contain 'AZ-024'
        @($workloads.waitsOn)[0].id | Should -Be 'PJ-036' -Because 'the workloads project is better after the foundations, which are also in the plan'
        @($workloads.waitsOn)[0].kind | Should -Be 'after'
        Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.md' }) | Should -Match '(?s)### Remediation plan.*\*\*Start now\*\*.*\*\*Then\*\*.*Azure workloads and Defender for Cloud.*better after Azure foundations'
    }

    It 'does not apply AZ-026 or AZ-028 to a tenant without backup vaults or Entra Domain Services, and has no answer on AZ-027 where whether Sentinel is on was not read' {
        $empty = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-azempty-$([guid]::NewGuid().ToString('n'))"
        try {
            & $script:Base $empty
            foreach ($n in 'az-14-backup-vaults', 'az-15-sentinel', 'az-16-entra-domain-services') { & $script:Write $empty $n @() }
            $pf = Join-Path $empty 'profile.json'
            @{ version = 1; azure = 'workloads' } | ConvertTo-Json | Set-Content $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $r = Invoke-PostureChecks -Evidence $empty -Domain azure -ProfilePath $pf -PassThru
            foreach ($id in 'AZ-026', 'AZ-028') { @($r.results | Where-Object id -eq $id)[0].status | Should -Be 'notApplicable' -Because "$id has nothing to judge, and the list was read whole" }
            @($r.results | Where-Object id -eq 'AZ-027')[0].status | Should -Be 'notEvaluated' -Because 'without az-15-sentinel-summary a Sentinel the list does not show may be on'
        }
        finally { Remove-Item -LiteralPath $empty -Recurse -Force -ErrorAction SilentlyContinue }
    }

    Context 'Microsoft Sentinel and the SIEM the profile names' {
        BeforeAll {
            $script:Law = '/subscriptions/0b1c2d3e-0000-4000-8000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-sec'
            # A workspace that meets every check here; a test changes the files it is about. $Siem $null leaves the question unanswered.
            $script:Judge = {
                param([scriptblock] $Change = {}, [AllowNull()] [string] $Siem = 'none', [bool] $WithProfile = $true)
                $dir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-azsiem-$([guid]::NewGuid().ToString('n'))"
                try {
                    & $script:Base $dir
                    $files = [ordered]@{
                        'az-15-sentinel'                 = @(@{ Workspace = 'law-sec'; SubscriptionId = $script:Sub; WorkspaceId = $script:Law; Connectors = 'AzureActiveDirectory, MicrosoftThreatProtection, Office365' })
                        'az-15-sentinel-summary'         = @{ Read = 1; Total = 1; Truncated = $false; Limit = 50; LogWorkspaces = 2; OnboardedWorkspaces = 0; OnboardingNotRead = 0 }
                        'az-22-sentinel-settings'        = @(@{ Workspace = 'law-sec'; SubscriptionId = $script:Sub; Solutions = 'Microsoft Defender XDR; Microsoft Purview Information Protection'; NotRead = '' })
                        'az-09-entra-diagnostic-settings' = @(@{ Name = 'one'; WorkspaceId = $script:Law.ToUpperInvariant(); Categories = @('RiskyAgents') }, @{ Name = 'two'; WorkspaceId = $script:Law; Categories = @('AgentRiskEvents', 'AuditLogs') })
                        '10-agent-summary'               = @{ AgentIdentities = 3; NotRead = @() }
                        'pv-01-sensitivity-labels'       = @(@{ Name = 'Confidential' })
                    }
                    & $Change $files
                    foreach ($k in $files.get_Keys()) { & $script:Write $dir $k $files[$k] }
                    $doc = @{ version = 1; azure = 'workloads'; licenses = @('E5', 'P2'); thirdParty = @{} }
                    if ($PSBoundParameters.ContainsKey('Siem') -eq $false -or $Siem) { $doc.thirdParty.siem = $Siem }
                    $pf = Join-Path $dir 'profile.json'
                    if ($WithProfile) { $doc | ConvertTo-Json -Depth 5 | Set-Content $pf }
                    InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                    $run = $(if ($WithProfile) { Invoke-PostureChecks -Evidence $dir -Domain azure -ProfilePath $pf -PassThru } else { Invoke-PostureChecks -Evidence $dir -Domain azure -PassThru })
                    $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
                    $by
                }
                finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
            }
            $script:NoSentinel = { param($f) $f['az-15-sentinel'] = @(); $f['az-22-sentinel-settings'] = @(); $f['az-15-sentinel-summary'].Read = 0; $f['az-15-sentinel-summary'].Total = 0 }
        }

        It 'passes a workspace set up as every check asks' {
            $by = & $script:Judge
            foreach ($id in 'AZ-027', 'AZ-057', 'AZ-058', 'AZ-059') { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
        }

        It 'AZ-057 fails log workspaces with neither Sentinel nor another SIEM over them' {
            (& $script:Judge $script:NoSentinel)['AZ-057'].status | Should -Be 'fail'
            $on = & $script:Judge { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].OnboardedWorkspaces = 1 }
            $on['AZ-057'].status | Should -Be 'pass' -Because 'the onboarding state says Sentinel is on where the solution is not listed'
        }

        It 'AZ-057 does not fail a tenant with another SIEM, with no log workspace, or with nothing known' {
            $other = (& $script:Judge $script:NoSentinel 'Splunk')['AZ-057']
            $other.status | Should -Be 'notApplicable'
            $other.reason | Should -Match 'Splunk'
            (& $script:Judge $script:NoSentinel 'SentinelOne')['AZ-057'].status | Should -Be 'notApplicable' -Because 'SentinelOne is another product'
            $elsewhere = (& $script:Judge $script:NoSentinel 'Sentinel in another tenant')['AZ-057']
            $elsewhere.status | Should -Be 'notEvaluated' -Because 'the Sentinel the profile names can be where this sign-in does not see'
            (& $script:Judge { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].LogWorkspaces = 0 })['AZ-057'].status | Should -Be 'notApplicable'
            (& $script:Judge { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].OnboardingNotRead = 1 })['AZ-057'].status | Should -Be 'notEvaluated'
            foreach ($key in 'LogWorkspaces', 'OnboardedWorkspaces', 'OnboardingNotRead') {
                $by = & $script:Judge { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].Remove($key) }
                $by['AZ-057'].status | Should -Be 'notEvaluated' -Because "$key is not in the summary"
            }
            (& $script:Judge $script:NoSentinel $null)['AZ-057'].status | Should -Be 'notEvaluated' -Because 'the profile does not answer the question'
            (& $script:Judge $script:NoSentinel -WithProfile $false)['AZ-057'].status | Should -Be 'notEvaluated'
        }

        It 'judges a Sentinel workspace that is there, whatever SIEM the profile names' {
            $by = & $script:Judge { param($f) $f['az-15-sentinel'][0].Connectors = ''; $f['az-22-sentinel-settings'][0].Solutions = ''; $f['az-22-sentinel-settings'][0].Workbooks = 0; $f['az-09-entra-diagnostic-settings'] = @() } 'Splunk'
            foreach ($id in 'AZ-027', 'AZ-048', 'AZ-058', 'AZ-059') { $by[$id].status | Should -Be 'fail' -Because "$id $($by[$id].reason)" }
            $by['AZ-057'].status | Should -Be 'pass' -Because 'Sentinel is on, whatever else there is'
        }

        It 'does not apply where the profile names another SIEM and no Sentinel workspace is listed' {
            $all = @('AZ-027') + @(39..50 | ForEach-Object { "AZ-0$_" }) + @('AZ-058', 'AZ-059')
            $by = & $script:Judge $script:NoSentinel 'Splunk'
            foreach ($id in $all) { $by[$id].status | Should -Be 'notApplicable' -Because $id; $by[$id].reason | Should -Match 'Splunk as the SIEM and the subscriptions have no Microsoft Sentinel workspace\.' -Because $id }
            # Where the onboarding state was not read, all that is known is that none is listed.
            foreach ($change in { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].OnboardingNotRead = 1 }, { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].Remove('OnboardedWorkspaces') }, { param($f) & $script:NoSentinel $f; $f.Remove('az-15-sentinel-summary') }) {
                $by = & $script:Judge $change 'Splunk'
                foreach ($id in $all) { $by[$id].status | Should -Be 'notApplicable' -Because $id; $by[$id].reason | Should -Match 'Splunk as the SIEM and no Sentinel workspace is listed' -Because "$id $change" }
            }
            $by = & $script:Judge { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].OnboardedWorkspaces = 1 } 'Splunk'
            foreach ($id in $all) { $by[$id].status | Should -Be 'notEvaluated' -Because "${id}: Sentinel is on and its workspace was not read" }
            $by = & $script:Judge $script:NoSentinel
            foreach ($id in $all) { $by[$id].status | Should -Be 'notApplicable' -Because "${id}: the read shows no Sentinel, and AZ-057 asks for a SIEM"; $by[$id].reason | Should -Match 'OP-001 and AZ-057' -Because $id }
        }

        It 'takes "<Answer>" for <State>' -ForEach @(
            @{ Answer = 'no'; State = 'none' }, @{ Answer = ' None '; State = 'none' }
            @{ Answer = 'n/a'; State = 'unanswered' }, @{ Answer = 'NA'; State = 'unanswered' }, @{ Answer = 'unknown'; State = 'unanswered' }, @{ Answer = 'Not sure'; State = 'unanswered' }
            @{ Answer = '-'; State = 'unanswered' }, @{ Answer = 'TBD'; State = 'unanswered' }, @{ Answer = ''; State = 'unanswered' }
            @{ Answer = 'Microsoft Sentinel'; State = 'sentinel' }, @{ Answer = 'Sentinel in another tenant'; State = 'sentinel' }
            @{ Answer = 'SentinelOne'; State = 'other' }, @{ Answer = 'Sentinel One'; State = 'other' }, @{ Answer = 'Nagios'; State = 'other' }, @{ Answer = 'Splunk'; State = 'other' }
        ) {
            InModuleScope TenantKeep.Posture -Parameters @{ A = $Answer; S = $State } { param($A, $S) (Get-PostureSiemAnswer -OrgProfile @{ present = $true; thirdParty = @{ siem = $A } }).state | Should -Be $S; (Get-PostureSiemAnswer -OrgProfile @{ present = $false; thirdParty = @{ siem = $A } }).state | Should -Be 'unanswered' -Because 'there is no profile' }
            $by = & $script:Judge $script:NoSentinel $Answer
            $by['AZ-057'].status | Should -Be @{ none = 'fail'; unanswered = 'notEvaluated'; sentinel = 'notEvaluated'; other = 'notApplicable' }[$State] -Because $by['AZ-057'].reason
            # With the read showing no Sentinel there is nothing to judge, unless the profile names Sentinel, which may be where this sign-in does not read.
            foreach ($id in 'AZ-027', 'AZ-048', 'AZ-058', 'AZ-059') { $by[$id].status | Should -Be $(if ($State -eq 'sentinel') { 'notEvaluated' } else { 'notApplicable' }) -Because $id }
        }

        It 'AZ-057 says when the only log workspaces are the ones Defender for Cloud makes' {
            $by = & $script:Judge { param($f) & $script:NoSentinel $f; $f['az-15-sentinel-summary'].LogWorkspaces = 0; $f['az-15-sentinel-summary'].DefaultWorkspaces = 2 }
            $by['AZ-057'].status | Should -Be 'notApplicable'
            $by['AZ-057'].reason | Should -Match 'only Log Analytics workspaces.*2.*Defender for Cloud'
        }

        It 'AZ-027 also asks for the Defender XDR solution' {
            $by = & $script:Judge { param($f) $f['az-22-sentinel-settings'][0].Solutions = 'Microsoft Entra ID' }
            $by['AZ-027'].status | Should -Be 'fail'
            @($by['AZ-027'].affected)[0].detail | Should -Match 'Microsoft Defender XDR solution is not installed'
            (& $script:Judge { param($f) $f['az-22-sentinel-settings'][0].Solutions = 'Microsoft 365 Defender' })['AZ-027'].status | Should -Be 'pass' -Because 'its earlier name'
            (& $script:Judge { param($f) $f['az-22-sentinel-settings'][0].Solutions = $null })['AZ-027'].status | Should -Be 'notEvaluated'
            (& $script:Judge { param($f) $f.Remove('az-22-sentinel-settings') })['AZ-027'].status | Should -Be 'notEvaluated'
            (& $script:Judge { param($f) $f['az-22-sentinel-settings'][0].Solutions = $null; $f['az-15-sentinel'][0].Connectors = 'Office365' })['AZ-027'].status | Should -Be 'fail' -Because 'the missing connectors were seen'
        }

        It 'AZ-058 asks for both agent risk logs in one Sentinel workspace, and only of a tenant with agents' {
            (& $script:Judge { param($f) $f['az-09-entra-diagnostic-settings'][1].Categories = @('AuditLogs') })['AZ-058'].status | Should -Be 'fail'
            (& $script:Judge { param($f) $f['az-09-entra-diagnostic-settings'][1].WorkspaceId = "$($script:Law)-other" })['AZ-058'].status | Should -Be 'fail' -Because 'the other workspace has no Sentinel'
            (& $script:Judge { param($f) $f['az-09-entra-diagnostic-settings'] = @() })['AZ-058'].status | Should -Be 'fail'
            (& $script:Judge { param($f) $f['10-agent-summary'].AgentIdentities = 0 })['AZ-058'].status | Should -Be 'notApplicable'
            foreach ($change in @(
                    { param($f) $f['10-agent-summary'].Remove('AgentIdentities') }, { param($f) $f.Remove('10-agent-summary') }, { param($f) $f.Remove('az-09-entra-diagnostic-settings') }, { param($f) $f['az-15-sentinel'][0].Remove('WorkspaceId') }
                    { param($f) foreach ($x in $f['az-09-entra-diagnostic-settings']) { $x.Remove('WorkspaceId') } }, { param($f) foreach ($x in $f['az-09-entra-diagnostic-settings']) { $x.Remove('Categories') } })) {
                (& $script:Judge $change)['AZ-058'].status | Should -Be 'notEvaluated' -Because "$change"
            }
            (& $script:Judge $script:NoSentinel)['AZ-058'].status | Should -Be 'notApplicable' -Because 'the read shows no Sentinel workspace to send them to'
        }

        It 'AZ-059 asks for the solution in one workspace, of a tenant with labels' {
            $by = & $script:Judge { param($f) $f['az-22-sentinel-settings'][0].Solutions = 'Microsoft Purview' }
            $by['AZ-059'].status | Should -Be 'fail' -Because 'it is asked by its whole name'
            $by['AZ-059'].severity | Should -Be 'Low'
            (& $script:Judge { param($f) $f['az-22-sentinel-settings'] += @{ Workspace = 'law-dev'; SubscriptionId = $script:Sub; Solutions = ''; NotRead = '' } })['AZ-059'].status | Should -Be 'pass' -Because 'one workspace is enough'
            (& $script:Judge { param($f) $f['az-22-sentinel-settings'][0].Solutions = $null })['AZ-059'].status | Should -Be 'notEvaluated'
            (& $script:Judge { param($f) $f['pv-01-sensitivity-labels'] = @() })['AZ-059'].status | Should -Be 'notApplicable' -Because 'no label, no label activity'
            (& $script:Judge { param($f) $f.Remove('pv-01-sensitivity-labels') })['AZ-059'].status | Should -Be 'notEvaluated'
            (& $script:Judge $script:NoSentinel)['AZ-059'].status | Should -Be 'notApplicable' -Because 'no workspace is not a pass, and the read shows there is none'
        }
    }

    It 'AZ-023 and AZ-025 count a budget only when it alerts someone' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-azbudget-$([guid]::NewGuid().ToString('n'))"
        try {
            $judge = {
                param($Budgets, $Payg)
                & $script:Base $dir
                & $script:Write $dir 'az-13-budgets' @($Budgets)
                & $script:Write $dir 'az-10-m365-payg' @($Payg)
                $pf = Join-Path $dir 'profile.json'
                @{ version = 1; azure = 'workloads' } | ConvertTo-Json | Set-Content $pf
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
                $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain azure -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }; $by
            }
            $services = @(@{ Name = 'Microsoft 365 Backup'; Cost = 12.5; Currency = 'USD' })
            $silent = & $judge @{ SubscriptionId = $script:Sub; Budgets = 1; BudgetsWithAlert = 0 } @{ SubscriptionId = $script:Sub; Services = $services; Budgets = 1; BudgetsWithAlert = 0 }
            foreach ($id in 'AZ-023', 'AZ-025') { $silent[$id].status | Should -Be 'fail' -Because "${id}: a budget that tells nobody is no alert" }
            @($silent['AZ-025'].affected)[0].detail | Should -Be '1 budget, which alerts nobody'
            $twoSilent = & $judge @{ SubscriptionId = $script:Sub; Budgets = 2; BudgetsWithAlert = 0 } @{ SubscriptionId = $script:Sub; Services = $services; Budgets = 2; BudgetsWithAlert = 0 }
            @($twoSilent['AZ-025'].affected)[0].detail | Should -Be '2 budgets, none alerts anyone'
            $told = & $judge @{ SubscriptionId = $script:Sub; Budgets = 2; BudgetsWithAlert = 1 } @{ SubscriptionId = $script:Sub; Services = $services; Budgets = 2; BudgetsWithAlert = 1 }
            foreach ($id in 'AZ-023', 'AZ-025') { $told[$id].status | Should -Be 'pass' -Because $id }
            # Evidence from before the alerts were counted: a subscription with no budget still fails; one with a
            # budget has no answer, since whether it alerts was not read.
            $old = & $judge @{ SubscriptionId = $script:Sub; Budgets = 1 } @{ SubscriptionId = $script:Sub; Services = $services; Budgets = 1 }
            foreach ($id in 'AZ-023', 'AZ-025') { $old[$id].status | Should -Be 'notEvaluated' -Because $id; $old[$id].reason | Should -Match 'Collect Azure again' -Because $id }
            # A pay-as-you-go row that does not say how many budgets it has is not known to have one.
            $silentRow = & $judge @{ SubscriptionId = $script:Sub; Budgets = 1; BudgetsWithAlert = 1 } @{ SubscriptionId = $script:Sub; Services = $services }
            $silentRow['AZ-023'].status | Should -Be 'notEvaluated'
            $silentRow['AZ-023'].reason | Should -Not -Match 'has a budget' -Because 'how many budgets it has was not said'
            $silentRow['AZ-023'].reason | Should -Match '1 subscription row of az-10-m365-payg\.json does not say how many budgets it has'
            $none = & $judge @{ SubscriptionId = $script:Sub; Budgets = 0 } @{ SubscriptionId = $script:Sub; Services = $services; Budgets = 0 }
            foreach ($id in 'AZ-023', 'AZ-025') { $none[$id].status | Should -Be 'fail' -Because "${id}: no budget is no alert, whenever it was collected" }
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
