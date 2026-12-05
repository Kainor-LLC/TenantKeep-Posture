# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-network-$([guid]::NewGuid().ToString('n'))"
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Checks = {
        param([string] $Dir, [string] $ProfileJson)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $pf = Join-Path $Dir 'profile.json'; $ProfileJson | Set-Content $pf
        $r = Invoke-PostureChecks -Evidence $Dir -Domain network -ProfilePath $pf -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Global Secure Access (network domain)' {
    It 'judges the profiles, web filtering and signaling for a licensed tenant' {
        $d = Join-Path $script:Root 'gsa'
        & $script:Write $d 'gsa-01-forwarding-profiles' @(@{ Name = 'Microsoft traffic'; TrafficForwardingType = 'm365'; State = 'enabled' }, @{ Name = 'Internet'; TrafficForwardingType = 'internet'; State = 'enabled' }, @{ Name = 'Private'; TrafficForwardingType = 'private'; State = 'disabled' })
        & $script:Write $d 'gsa-02-filtering-profiles' @(@{ Name = 'Baseline'; State = 'enabled'; Policies = 0 })
        & $script:Write $d 'gsa-04-security-profiles' @(@{ Name = 'Baseline'; State = 'enabled'; Priority = 65000; Baseline = $true; ConditionalAccessPolicies = 0; Links = @() })
        & $script:Write $d 'gsa-03-settings' @{ RemoteNetworks = 0; SignalingStatus = 'enabled' }
        $by = & $script:Checks $d '{ "version": 1, "licenses": ["EntraSuite"] }'
        $by['NET-001'].status | Should -Be 'pass'
        $by['NET-002'].status | Should -Be 'fail' -Because 'the profile is on but no filtering policy is linked'
        $by['NET-003'].status | Should -Be 'fail'
        $by['NET-004'].status | Should -Be 'pass'
    }

    It 'reads as covered when another gateway does the job, and as needing the licence otherwise' {
        $d = Join-Path $script:Root 'vendor'
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        $by = & $script:Checks $d '{ "version": 1, "licenses": ["E3"], "thirdParty": { "swg": "Zscaler", "ztna": "none" } }'
        $by['NET-002'].status | Should -Be 'coveredBy'
        $by['NET-002'].reason | Should -Match 'Zscaler'
        $by['NET-003'].status | Should -Be 'notApplicable' -Because 'the profile lists neither licence (not applicable since 2026-12-01)'
        $by['NET-003'].reason | Should -Match 'Requires PrivateAccess or EntraSuite'
    }
}

Describe 'Global Secure Access configuration (catalog 2026.11.3)' {
    BeforeAll {
        # A tenant set up the way every check asks, as the collector saves it; a test changes what it is about.
        $script:Good = {
            $baselineLinks = @(@{ Kind = 'webFiltering'; State = 'enabled'; Priority = 100; PolicyId = 'wf-1'; Policy = 'Block bad sites'; Action = 'block' }, @{ Kind = 'threatIntelligence'; State = 'enabled'; PolicyId = 'ti-1' }, @{ Kind = 'tlsInspection'; State = 'enabled'; PolicyId = 'tls-1' }, @{ Kind = 'cloudFirewall'; State = 'enabled'; PolicyId = 'fw-1' })
            [ordered]@{
                'gsa-01-forwarding-profiles' = @(
                    @{ Name = 'Microsoft traffic'; TrafficForwardingType = 'm365'; State = 'enabled'; AssignmentRequired = $true; Assigned = $true }
                    @{ Name = 'Internet'; TrafficForwardingType = 'internet'; State = 'enabled'; AssignmentRequired = $false; Assigned = $false }
                    @{ Name = 'Private'; TrafficForwardingType = 'private'; State = 'enabled'; AssignmentRequired = $true; Assigned = $true })
                'gsa-02-filtering-profiles'  = @(@{ Name = 'Baseline'; State = 'enabled'; Priority = 65000; Policies = 4 })
                'gsa-03-settings'            = @{ RemoteNetworks = 1; SignalingStatus = 'enabled'; TenantRestrictionsTagging = 'enabled'; PrivateNetworks = 1; DeploymentsRecent = 3; DeploymentsFailed = 0; DevicesSeen = 40; CompliantNetworkLocations = @('loc-compliant') }
                'gsa-04-security-profiles'   = @(
                    @{ Id = 'prof-base'; Name = 'Baseline'; State = 'enabled'; Priority = 65000; Baseline = $true; ConditionalAccessPolicies = 0; Links = $baselineLinks }
                    @{ Id = 'prof-dev'; Name = 'Developers'; State = 'enabled'; Priority = 100; Baseline = $false; ConditionalAccessPolicies = 1; Links = @(@{ Kind = 'file'; State = 'enabled'; PolicyId = 'f-1' }, @{ Kind = 'prompt'; State = 'enabled'; PolicyId = 'p-1' }) })
                # What Conditional Access hands out, from the beta read; a policy with no such control, and one that is off.
                'gsa-08-conditional-access'  = @(
                    @{ Id = 'ca-1'; Name = 'Developer web rules'; State = 'enabled'; HasSecurityProfile = $true; SecurityProfileId = 'prof-dev'; SecurityProfileOn = $true; ContinuousAccessEvaluation = $null }
                    @{ Id = 'ca-2'; Name = 'MFA for everything'; State = 'enabled'; HasSecurityProfile = $false; ContinuousAccessEvaluation = $null })
                'gsa-09-cloud-firewall'      = @(@{ Id = 'fw-1'; Name = 'Branches'; Rules = 2; RulesOn = 1 })
                'gsa-05-filtering-policies'  = @(@{ Id = 'wf-1'; Name = 'Block bad sites'; Action = 'block'; RuleTypes = @('fqdn', 'webCategory'); WebCategories = @('CriminalActivity', 'Gambling', 'Hacking', 'IllegalSoftware'); HostRules = 2 })
                'gsa-06-tls-inspection'      = @{ Policies = @(@{ Id = 'tls-1'; Name = 'Inspect'; DefaultAction = 'inspect'; LastModifiedUtc = '2026-11-01T00:00:00Z'; Rules = 3; BypassRules = 2 }); CertificatesRead = $true; Certificates = @(@{ Name = 'ca-2026'; Status = 'active'; ExpiresUtc = '2027-11-01T00:00:00Z' }) }
                'gsa-07-private-apps'        = @(@{ Name = 'Quick Access'; AppId = 'app-qa'; QuickAccess = $true; Enabled = $true; AssignmentRequired = $true; Assigned = $true }, @{ Name = 'Payroll'; AppId = 'app-pay'; QuickAccess = $false; Enabled = $true; AssignmentRequired = $true; Assigned = $true })
                'gsa-10-private-app-segments' = @(
                    @{ Name = 'Quick Access'; AppId = 'app-qa'; QuickAccess = $true; Enabled = $true; Segments = 2; BroadSegments = 0; BroadKinds = ''; WideSegments = 1; WideKinds = '1 x address range wider than /24'; DomainControllerRdp = 0; MaybeDomainControllerRdp = 0 }
                    @{ Name = 'Payroll'; AppId = 'app-pay'; QuickAccess = $false; Enabled = $true; Segments = 1; BroadSegments = 0; BroadKinds = ''; WideSegments = 0; WideKinds = ''; DomainControllerRdp = 0; MaybeDomainControllerRdp = 0 })
                '02-cross-tenant-access-defaults' = @{ tenantRestrictions = @{ usersAndGroups = @{ accessType = 'blocked'; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = 'blocked'; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } } }
                'policies'                   = @(
                    @{ displayName = 'MFA for everything'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All'); excludeApplications = @() }; locations = $null }; grantControls = @{ builtInControls = @('mfa'); operator = 'OR' }; sessionControls = $null }
                    @{ displayName = 'Compliant network only'; state = 'enabled'; conditions = @{ applications = @{ includeApplications = @('Office365') }; locations = @{ includeLocations = @('All'); excludeLocations = @('loc-compliant') } }; grantControls = @{ builtInControls = @('block') } })
                'az-09-entra-diagnostic-settings' = @(@{ Name = 'to-law'; WorkspaceId = '/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/law'; Categories = @('AuditLogs', 'SignInLogs', 'NetworkAccessTrafficLogs', 'NetworkAccessAlerts', 'NetworkAccessConnectionEvents', 'NetworkAccessGenerativeAIInsights', 'RemoteNetworkHealthLogs', 'EnrichedOffice365AuditLogs') })
            }
        }
        $script:Judge = {
            param([System.Collections.IDictionary] $Files)
            $d = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            foreach ($name in $Files.Keys) { & $script:Write $d $name $Files[$name] }
            $by = & $script:Checks $d '{ "version": 1, "licenses": ["EntraSuite"] }'
            # A provider that stops leaves every check without an answer, which must not pass for one of these tests' own.
            $stopped = @($by.get_Values() | Where-Object { [string]$_.reason -match 'Fact provider for' } | Select-Object -First 1)
            if ($stopped.Count) { throw $stopped[0].reason }
            $by
        }
        $script:New = { 'NET-005', 'NET-006', 'NET-007', 'NET-008', 'NET-009', 'NET-010', 'NET-011', 'NET-012', 'NET-013', 'NET-014', 'NET-015', 'NET-016', 'NET-017', 'NET-018', 'NET-019', 'NET-020', 'NET-021', 'NET-022', 'NET-023', 'NET-024' }
    }

    It 'passes every check on a tenant that filters, inspects, restricts and logs' {
        $by = & $script:Judge (& $script:Good)
        foreach ($id in (& $script:New)) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
        $by['NET-004'].status | Should -Be 'pass'
    }

    It 'says which file is missing for evidence collected before these reads, and still judges the forwarding profiles' {
        $files = & $script:Good
        foreach ($name in 'gsa-04-security-profiles', 'gsa-05-filtering-policies', 'gsa-06-tls-inspection', 'gsa-07-private-apps') { $files.Remove($name) }
        $files['gsa-03-settings'] = @{ RemoteNetworks = 0; SignalingStatus = 'enabled' }
        $by = & $script:Judge $files
        $by['NET-001'].status | Should -Be 'pass'
        $by['NET-002'].status | Should -Be 'notEvaluated' -Because 'the older count of linked policies did not say which kind of policy, or whether the profile applies'
        $by['NET-002'].reason | Should -Match 'gsa-04-security-profiles\.json'
        foreach ($id in 'NET-005', 'NET-009', 'NET-012') { $by[$id].status | Should -Be 'notEvaluated'; $by[$id].reason | Should -Match 'gsa-04-security-profiles\.json' -Because $id }
        $by['NET-010'].reason | Should -Match 'gsa-06-tls-inspection\.json'
        $by['NET-020'].reason | Should -Match 'gsa-07-private-apps\.json'
        foreach ($id in 'NET-017', 'NET-018', 'NET-022', 'NET-023') { $by[$id].status | Should -Be 'notEvaluated' -Because "${id}: a setting that was not read is not off" }
        $by['NET-017'].reason | Should -Match 'could not be read'
    }

    It 'says that Graph did not answer the private networks and deployment reads, which Microsoft''s schema no longer lists' {
        $files = & $script:Good
        $files['gsa-03-settings'] = @{ RemoteNetworks = 1; SignalingStatus = 'enabled'; TenantRestrictionsTagging = 'enabled'; DevicesSeen = 40; CompliantNetworkLocations = @('loc-compliant'); NotRead = @{ PrivateNetworks = 'Graph answered 400 Bad Request: Resource not found for the segment privateNetworks.'; DeploymentsRecent = 'Graph answered 400 Bad Request: Resource not found for the segment deployments.' } }
        $by = & $script:Judge $files
        $by['NET-022'].status | Should -Be 'notEvaluated'
        $by['NET-022'].reason | Should -Match 'networkAccess/privateNetworks'
        $by['NET-022'].reason | Should -Match 'published'
        $by['NET-022'].reason | Should -Match 'segment privateNetworks'
        $by['NET-023'].status | Should -Be 'notEvaluated'
        $by['NET-023'].reason | Should -Match 'networkAccess/deployments'
        $by['NET-023'].reason | Should -Match 'deprecated'
        # Graph's message without a full stop of its own (and one cut at 300 characters has none) still ends its sentence.
        $files['gsa-03-settings'].NotRead = @{ PrivateNetworks = 'Graph answered 400 Bad Request'; DeploymentsRecent = 'Resource not found for the segment deployments' }
        $by = & $script:Judge $files
        $by['NET-022'].reason | Should -Match 'Bad Request\. That address'
        $by['NET-023'].reason | Should -Match 'segment deployments\. Microsoft'
        $by['NET-022'].reason | Should -Not -Match '\.\.' -Because 'a message that ends with a full stop gets no second one'
        foreach ($id in 'NET-022', 'NET-023') { $by[$id].reason | Should -Not -Match '\(verify' -Because 'the tag is for our notes, not the report' }
        # A message that is empty or only spaces is not quoted: the read is reported as not collected.
        $files['gsa-03-settings'].NotRead = @{ PrivateNetworks = ''; DeploymentsRecent = '   ' }
        $by = & $script:Judge $files
        foreach ($id in 'NET-022', 'NET-023') {
            $by[$id].status | Should -Be 'notEvaluated'
            $by[$id].reason | Should -Not -Match 'did not answer' -Because "$id has nothing of Graph's to quote"
            $by[$id].reason | Should -Not -Match ':\s{2,}|\s{2,}'
        }
    }

    It 'NET-002 counts web filtering links that are on, on a profile that applies, and no other kind of link' {
        $files = & $script:Good
        (& $script:Judge $files)['NET-002'].status | Should -Be 'pass'
        # The baseline holds threat intelligence, TLS inspection and a firewall, but its web filtering link moves to a
        # profile that no Conditional Access policy hands out. gsa-02 still counts four linked policies.
        $files['gsa-04-security-profiles'][0].Links = @($files['gsa-04-security-profiles'][0].Links | Where-Object { $_.Kind -ne 'webFiltering' })
        $files['gsa-04-security-profiles'] += @{ Id = 'prof-unused'; Name = 'Unused'; State = 'enabled'; Priority = 200; Baseline = $false; ConditionalAccessPolicies = 0; Links = @(@{ Kind = 'webFiltering'; State = 'enabled'; PolicyId = 'wf-1'; Policy = 'Block bad sites' }) }
        (& $script:Judge $files)['NET-002'].status | Should -Be 'fail' -Because 'no web filtering policy reaches anyone'
        # On a profile that applies, a link that is off does not count either.
        $files = & $script:Good
        @($files['gsa-04-security-profiles'][0].Links | Where-Object { $_.Kind -eq 'webFiltering' })[0].State = 'disabled'
        (& $script:Judge $files)['NET-002'].status | Should -Be 'fail'
    }

    It 'counts a policy only when its link is on, on a profile that is on and reaches someone' {
        $files = & $script:Good
        # The baseline profile is turned off, and the other profile has no Conditional Access policy.
        $files['gsa-04-security-profiles'][0].State = 'disabled'
        $files['gsa-08-conditional-access'][0].State = 'disabled'
        $by = & $script:Judge $files
        foreach ($id in 'NET-005', 'NET-006', 'NET-007', 'NET-009', 'NET-012', 'NET-013', 'NET-014', 'NET-015') { $by[$id].status | Should -Be 'fail' -Because $id }
        @($by['NET-005'].affected).name | Should -Be @('Developers') -Because 'it is on, holds policies and reaches nobody'
        $by['NET-008'].status | Should -Be 'fail' -Because 'a policy that applies to nobody blocks nothing'
        $by['NET-010'].status | Should -Be 'notEvaluated' -Because 'the certificate matters once inspection is in use'
        # A link that is off does not count, on a profile that applies.
        $files = & $script:Good
        @($files['gsa-04-security-profiles'][0].Links | Where-Object { $_.Kind -eq 'threatIntelligence' })[0].State = 'disabled'
        (& $script:Judge $files)['NET-012'].status | Should -Be 'fail'
    }

    It 'NET-008 names each high-risk category no applied policy blocks' {
        $files = & $script:Good
        $files['gsa-05-filtering-policies'][0].WebCategories = @('Gambling', 'Hacking')
        $by = & $script:Judge $files
        $by['NET-008'].status | Should -Be 'fail'
        @($by['NET-008'].affected).name | Should -Be @('Criminal activity', 'Illegal software')
        $files['gsa-05-filtering-policies'][0].Action = 'allow'; $files['gsa-04-security-profiles'][0].Links[0].Action = 'allow'
        @((& $script:Judge $files)['NET-008'].affected).Count | Should -Be 3 -Because 'a policy that allows a category does not block it'
    }

    It 'NET-010 and NET-011 go by dates: a certificate close to its end and bypass rules nobody has touched' {
        $files = & $script:Good
        $soon = [datetime]::UtcNow.AddDays(30).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $files['gsa-06-tls-inspection'].Certificates = @(@{ Name = 'ca-old'; Status = 'active'; ExpiresUtc = $soon }, @{ Name = 'ca-new'; Status = 'active'; ExpiresUtc = '2029-01-01T00:00:00Z' }, @{ Name = 'ca-request'; Status = 'csrGenerated'; ExpiresUtc = '' })
        $files['gsa-06-tls-inspection'].Policies[0].LastModifiedUtc = '2025-01-01T00:00:00Z'
        $by = & $script:Judge $files
        $by['NET-010'].status | Should -Be 'fail'
        @($by['NET-010'].affected).name | Should -Be @('ca-old')
        @($by['NET-010'].affected)[0].detail | Should -Match '^expires in (29|30) days$'
        $by['NET-011'].status | Should -Be 'fail'
        @($by['NET-011'].affected)[0].detail | Should -Match '^2 bypass rule\(s\), last changed \d+ days ago$'
        $files['gsa-06-tls-inspection'].Policies[0].BypassRules = 0
        (& $script:Judge $files)['NET-011'].status | Should -Be 'notEvaluated' -Because 'there is nothing to review'
        $files['gsa-06-tls-inspection'].CertificatesRead = $false
        (& $script:Judge $files)['NET-010'].status | Should -Be 'notEvaluated'
    }

    It 'judges who the profiles and the private applications reach, and has no answer where that was not read' {
        $files = & $script:Good
        $files['gsa-01-forwarding-profiles'][2].Assigned = $false
        $files['gsa-07-private-apps'][1].Assigned = $false
        $by = & $script:Judge $files
        $by['NET-016'].status | Should -Be 'fail'
        @($by['NET-016'].affected).name | Should -Be @('Private')
        $by['NET-020'].status | Should -Be 'fail'
        @($by['NET-020'].affected).name | Should -Be @('Payroll')
        $files = & $script:Good
        $files['gsa-01-forwarding-profiles'][0].Assigned = $null
        $files['gsa-07-private-apps'][0].Assigned = $null
        $by = & $script:Judge $files
        $by['NET-016'].status | Should -Be 'notEvaluated'
        $by['NET-020'].status | Should -Be 'notEvaluated'
        $files['gsa-07-private-apps'] = @()
        $by = & $script:Judge $files
        foreach ($id in 'NET-020', 'NET-021') { $by[$id].reason | Should -Match '^No Private Access application is published' -Because $id }
    }

    It 'NET-020 leaves out an application that is off, which is where Microsoft''s deployment guide leaves Quick Access' {
        $files = & $script:Good
        $files['gsa-07-private-apps'][0].Enabled = $false; $files['gsa-07-private-apps'][0].Assigned = $false
        $by = & $script:Judge $files
        $by['NET-020'].status | Should -Be 'pass' -Because $by['NET-020'].reason
        foreach ($app in $files['gsa-07-private-apps']) { $app.Enabled = $false }
        foreach ($app in $files['gsa-10-private-app-segments']) { $app.Enabled = $false }
        $by = & $script:Judge $files
        foreach ($id in 'NET-020', 'NET-021', 'NET-025') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
        $by['NET-030'].reason | Should -Be 'Every Private Access application is turned off.'
    }

    It 'NET-028 and NET-029 pass on narrow segments, and NET-030 has no answer where no domain controller takes Remote Desktop' {
        $by = & $script:Judge (& $script:Good)
        $by['NET-028'].status | Should -Be 'pass' -Because $by['NET-028'].reason
        $by['NET-029'].status | Should -Be 'pass' -Because 'a wide range in Quick Access is not judged'
        $by['NET-030'].status | Should -Be 'notEvaluated'
        $by['NET-030'].reason | Should -Match 'Kerberos \(88\) and LDAP \(389\)'
    }

    It '<Id> <What>' -ForEach @(
        foreach ($set in @(@{ Id = 'NET-028'; Field = 'BroadSegments' }, @{ Id = 'NET-029'; Field = 'WideSegments' })) {
            @{ Id = $set.Id; Field = $set.Field; What = 'fails on one application, on or off'; Do = { param($rows, $field) $rows[1][$field] = 1; $rows[1].Enabled = $false }; Status = 'fail' }
            @{ Id = $set.Id; Field = $set.Field; What = 'fails on one when another is not known'; Do = { param($rows, $field) $rows[1][$field] = 1; $rows[0][$field] = $null; $rows += $rows[0] }; Status = 'fail' }
            @{ Id = $set.Id; Field = $set.Field; What = 'has no answer when one is not known'; Do = { param($rows, $field) $rows[1][$field] = $null }; Status = 'notEvaluated' }
            @{ Id = $set.Id; Field = $set.Field; What = 'has no answer when the count is not there'; Do = { param($rows, $field) $rows[1].Remove($field) }; Status = 'notEvaluated' }
            @{ Id = $set.Id; Field = $set.Field; What = 'has no answer where nothing is published'; Do = { param($rows, $field) foreach ($row in $rows) { $row.Segments = 0; $row[$field] = 0 } }; Status = 'notEvaluated' }
        }
        @{ Id = 'NET-029'; Field = ''; What = 'has no answer when a row does not say whether it is Quick Access'; Do = { param($rows, $field) $rows[0].Remove('QuickAccess') }; Status = 'notEvaluated' }
    ) {
        $files = & $script:Good
        & $Do $files['gsa-10-private-app-segments'] $Field
        $r = (& $script:Judge $files)[$Id]
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'NET-028 to NET-030 have no answer without the segments, or with no application' {
        $files = & $script:Good; $files.Remove('gsa-10-private-app-segments')
        $by = & $script:Judge $files
        foreach ($id in 'NET-028', 'NET-029', 'NET-030') { $by[$id].status | Should -Be 'notEvaluated'; $by[$id].reason | Should -Match 'gsa-10-private-app-segments\.json' -Because $id }
        $files['gsa-10-private-app-segments'] = @()
        $by = & $script:Judge $files
        foreach ($id in 'NET-028', 'NET-029', 'NET-030') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
    }

    It 'NET-030 wants a strength that allows phishing-resistant methods alone: <What>' -ForEach @(
        @{ What = 'MFA is not enough'; Grant = @{ builtInControls = @('mfa'); operator = 'OR' }; Status = 'fail' }
        @{ What = 'the built-in strength'; Grant = @{ builtInControls = @(); operator = 'OR'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }; Status = 'pass' }
        @{ What = 'a custom strength of passkeys'; Grant = @{ operator = 'OR'; authenticationStrength = @{ id = 's-1'; allowedCombinations = @('fido2') } }; Status = 'pass' }
        @{ What = 'a custom strength that allows a weaker method'; Grant = @{ operator = 'OR'; authenticationStrength = @{ id = 's-1'; allowedCombinations = @('fido2', 'password,sms') } }; Status = 'fail' }
        @{ What = 'a strength that does not say'; Grant = @{ operator = 'OR'; authenticationStrength = @{ id = 's-1' } }; Status = 'notEvaluated' }
        @{ What = 'a managed device accepted instead'; Grant = @{ builtInControls = @('compliantDevice'); operator = 'OR'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }; Status = 'fail' }
        @{ What = 'a managed device asked for as well'; Grant = @{ builtInControls = @('compliantDevice'); operator = 'AND'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }; Status = 'pass' }
    ) {
        $files = & $script:Good
        $files['gsa-10-private-app-segments'][1].DomainControllerRdp = 1
        $files['policies'][0].grantControls = $Grant
        $r = (& $script:Judge $files)['NET-030']
        $r.status | Should -Be $Status -Because $r.reason
        if ($Status -eq 'fail') { @($r.affected).name | Should -Be @('Payroll') }
    }

    It 'NET-030 has no answer for a host on a run of ports that would include a domain controller''s' {
        $files = & $script:Good
        $files['gsa-10-private-app-segments'][1].MaybeDomainControllerRdp = 1
        $r = (& $script:Judge $files)['NET-030']
        $r.status | Should -Be 'notEvaluated' -Because 'what it is is not known, and no policy asks for a strength'
        $r.reason | Should -Match 'published on a run of ports that would include a domain controller.s \(88 and 389\), so whether it is one cannot be told: Payroll\.'
        # Beside one that is known: its fail stands, and its pass does not.
        $files['gsa-10-private-app-segments'][0].DomainControllerRdp = 1
        $r = (& $script:Judge $files)['NET-030']
        $r.status | Should -Be 'fail'
        @($r.affected).name | Should -Be @('Quick Access')
        $files['policies'][0].grantControls = @{ operator = 'OR'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated'
        $files['gsa-10-private-app-segments'][1].MaybeDomainControllerRdp = 0
        (& $script:Judge $files)['NET-030'].status | Should -Be 'pass'
        $files['gsa-10-private-app-segments'][1].Remove('MaybeDomainControllerRdp')
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated'
    }

    It 'NET-030 has no answer on a part of <_>, where a policy that covers the application could be in the rest' -ForEach 'policies', 'gsa-10-private-app-segments' {
        $files = & $script:Good
        $files['gsa-10-private-app-segments'][1].DomainControllerRdp = 1
        $files['policies'][0].grantControls = @{ builtInControls = @('mfa'); operator = 'OR' }
        (& $script:Judge $files)['NET-030'].status | Should -Be 'fail' -Because 'both were read whole'
        $part = $_
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = $part; collector = 'Entra'; step = 'x'; why = 'refused' }) }.GetNewClosure()
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated'
    }

    It 'NET-030 has no answer for a filter on attributes, an application not known, or one that does not say it is on' {
        $strength = @{ operator = 'OR'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }
        $files = & $script:Good
        $files['gsa-10-private-app-segments'][1].DomainControllerRdp = 1
        $files['policies'] += @{ displayName = 'Tagged apps'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @(); applicationFilter = @{ mode = 'include'; rule = 'x' } } }; grantControls = $strength }
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated' -Because 'whether the filter takes it in is not known'
        $files = & $script:Good
        $files['policies'][0].grantControls = $strength
        $files['gsa-10-private-app-segments'][1].DomainControllerRdp = 1; $files['gsa-10-private-app-segments'][0].DomainControllerRdp = $null
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated'
        $files['gsa-10-private-app-segments'][0].DomainControllerRdp = 0; $files['gsa-10-private-app-segments'][1].Remove('Enabled')
        $files['policies'][0].grantControls = @{ builtInControls = @('mfa'); operator = 'OR' }
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated'
        $files['gsa-10-private-app-segments'][1].Enabled = $false
        (& $script:Judge $files)['NET-030'].status | Should -Be 'notEvaluated' -Because 'it is off, and nothing else reaches a domain controller'
    }

    It 'NET-021 wants multifactor authentication asked of each private application, by name or through All' {
        $files = & $script:Good
        $files['policies'][0].conditions.applications.excludeApplications = @('app-pay')
        $by = & $script:Judge $files
        $by['NET-021'].status | Should -Be 'fail'
        @($by['NET-021'].affected).name | Should -Be @('Payroll')
        $files['policies'] += @{ displayName = 'Strength for payroll'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('app-pay') } }; grantControls = @{ authenticationStrength = @{ id = 'strength-1'; requirementsSatisfied = 'mfa' } } }
        (& $script:Judge $files)['NET-021'].status | Should -Be 'pass'
        $files['policies'][2].state = 'enabledForReportingButNotEnforced'
        (& $script:Judge $files)['NET-021'].status | Should -Be 'fail' -Because 'a policy in report-only asks nobody for anything'
    }

    It 'NET-012 wants threat intelligence on the baseline profile, which reaches everyone' {
        $files = & $script:Good
        # Moved off the baseline, onto the profile Conditional Access hands to developers.
        $files['gsa-04-security-profiles'][0].Links = @($files['gsa-04-security-profiles'][0].Links | Where-Object { $_.Kind -ne 'threatIntelligence' })
        $files['gsa-04-security-profiles'][1].Links += @{ Kind = 'threatIntelligence'; State = 'enabled'; PolicyId = 'ti-1' }
        (& $script:Judge $files)['NET-012'].status | Should -Be 'fail' -Because 'everyone who is not a developer browses without it'
    }

    It 'NET-025 wants a managed device asked of each private application' {
        $files = & $script:Good
        $by = & $script:Judge $files
        $by['NET-025'].status | Should -Be 'fail' -Because 'the policies ask for multifactor authentication and the network, not for the device'
        @($by['NET-025'].affected).name | Should -Be @('Quick Access', 'Payroll')
        $files['policies'] += @{ displayName = 'Managed devices for private apps'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('app-qa', 'app-pay') } }; grantControls = @{ builtInControls = @('compliantDevice', 'domainJoinedDevice'); operator = 'OR' } }
        (& $script:Judge $files)['NET-025'].status | Should -Be 'pass'
        $files['policies'][2].conditions.applications.includeApplications = @('app-qa')
        @((& $script:Judge $files)['NET-025'].affected).name | Should -Be @('Payroll')
        $files['gsa-07-private-apps'] = @()
        (& $script:Judge $files)['NET-025'].reason | Should -Match '^No Private Access application is published'
    }

    It 'NET-025 fails a policy that offers MFA beside the device, and counts both required' {
        $files = & $script:Good
        $files['policies'] += @{ displayName = 'Device or MFA'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }; grantControls = @{ builtInControls = @('mfa', 'compliantDevice'); operator = 'OR' } }
        $by = & $script:Judge $files
        $by['NET-025'].status | Should -Be 'fail'
        $by['NET-021'].status | Should -Be 'pass'
        $files['policies'][2].grantControls.operator = 'AND'
        (& $script:Judge $files)['NET-025'].status | Should -Be 'pass'
    }

    It 'NET-021 and NET-025 have no answer for applications a policy reaches only by an attribute filter, as Microsoft documents it' {
        $files = & $script:Good
        $policy = { param($Apps, $Filter) @{ displayName = 'By attribute'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = $Apps; applicationFilter = @{ mode = $Filter; rule = 'CustomSecurityAttribute.x -eq "y"' } } }; grantControls = @{ builtInControls = @('mfa', 'compliantDevice'); operator = 'AND' } } }
        $files['policies'] = @((& $policy @() 'include'))
        $by = & $script:Judge $files
        foreach ($id in 'NET-021', 'NET-025') { $by[$id].status | Should -Be 'notEvaluated' -Because 'the attributes are not in the evidence' }
        $files['policies'] = @((& $policy @('app-pay') 'include'))
        $by = & $script:Judge $files
        $by['NET-025'].status | Should -Be 'notEvaluated' -Because 'Payroll is named and covered, and Quick Access may carry the attribute'
        $files['policies'] = @((& $policy @('All') 'exclude'))
        (& $script:Judge $files)['NET-025'].status | Should -Be 'notEvaluated' -Because 'which applications the filter leaves out is not in the evidence'
    }

    It 'NET-025 judges an application whose id is not in the evidence only by policies that do not depend on it' {
        $files = & $script:Good
        $files['gsa-07-private-apps'][0].Remove('AppId')
        $policy = { param($Apps, $Left) @{ displayName = 'Managed'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = $Apps; excludeApplications = $Left } }; grantControls = @{ builtInControls = @('compliantDevice'); operator = 'OR' } } }
        $status = { param($Apps, $Left) $files['policies'] = @((& $policy $Apps $Left)); (& $script:Judge $files)['NET-025'].status }
        & $status @('All') @() | Should -Be 'pass'
        & $status @('All') @('app-else') | Should -Be 'notEvaluated' -Because 'the one left out may be it'
        & $status @('app-pay', 'app-else') @() | Should -Be 'notEvaluated' -Because 'the other one named may be it'
        & $status @('None') @() | Should -Be 'fail'
    }

    It 'NET-021 and NET-025 do not pass on a policy <Case>' -ForEach @(
        @{ Case = 'for one pilot user'; Status = 'notEvaluated'; C = @{ users = @{ includeUsers = @('u-1') } } }
        @{ Case = 'for one device platform'; Status = 'notEvaluated'; C = @{ platforms = @{ includePlatforms = @('windows') } } }
        @{ Case = 'that leaves out trusted locations'; Status = 'notEvaluated'; C = @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } } }
        @{ Case = 'for nobody'; Status = 'fail'; C = @{ users = @{ includeUsers = @('None') } } }
        @{ Case = 'for nobody by user, and one group'; Status = 'notEvaluated'; C = @{ users = @{ includeUsers = @('None'); includeGroups = @('g-1') } } }
        @{ Case = 'for high sign-in risk'; Status = 'fail'; C = @{ signInRiskLevels = @('high') } }
    ) {
        $files = & $script:Good
        $conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
        foreach ($k in $C.get_Keys()) { $conditions[$k] = $C[$k] }
        $files['policies'] = @(@{ displayName = 'Narrow'; state = 'enabled'; conditions = $conditions; grantControls = @{ builtInControls = @('mfa', 'compliantDevice'); operator = 'AND' } })
        $by = & $script:Judge $files
        foreach ($id in 'NET-021', 'NET-025') { $by[$id].status | Should -Be $Status -Because "$id $($by[$id].reason)" }
    }

    It 'NET-019 fails an enabled policy that turns continuous access evaluation off, which the v1.0 snapshot does not say' {
        # policies.json as Graph v1.0 sends it: session controls without continuousAccessEvaluation.
        $files = & $script:Good
        $files['policies'] += @{ displayName = 'Legacy app sessions'; state = 'enabled'; conditions = @{ applications = @{ includeApplications = @('All') } }; sessionControls = @{ signInFrequency = $null; persistentBrowser = $null } }
        $files['gsa-08-conditional-access'] += @{ Id = 'ca-3'; Name = 'Legacy app sessions'; State = 'enabled'; HasSecurityProfile = $false; ContinuousAccessEvaluation = 'disabled' }
        $by = & $script:Judge $files
        $by['NET-019'].status | Should -Be 'fail'
        @($by['NET-019'].affected).name | Should -Be @('Legacy app sessions')
        $files['gsa-08-conditional-access'][2].State = 'enabledForReportingButNotEnforced'
        (& $script:Judge $files)['NET-019'].status | Should -Be 'pass' -Because 'a report-only policy turns nothing off'
        $files['gsa-08-conditional-access'][2].State = 'enabled'; $files['gsa-08-conditional-access'][2].ContinuousAccessEvaluation = 'strictLocation'
        (& $script:Judge $files)['NET-019'].status | Should -Be 'pass' -Because 'a stricter evaluation is not off'
    }

    It 'NET-019 has no answer when the mode was not read, and names the file' {
        $files = & $script:Good; $files.Remove('gsa-08-conditional-access')
        $r = (& $script:Judge $files)['NET-019']
        $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match 'gsa-08-conditional-access\.json'
        # A run made before the mode was kept: the rows are there without it.
        $files = & $script:Good; foreach ($row in $files['gsa-08-conditional-access']) { $row.Remove('ContinuousAccessEvaluation') }
        $r = (& $script:Judge $files)['NET-019']
        $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match 'gsa-08-conditional-access\.json.*Collect Entra again'
        $files['gsa-08-conditional-access'] += @{ Id = 'ca-3'; Name = 'Off'; State = 'enabled'; HasSecurityProfile = $false; ContinuousAccessEvaluation = 'disabled' }
        (& $script:Judge $files)['NET-019'].status | Should -Be 'fail' -Because 'a policy that says it is off stands, whatever the others leave out'
        $files['gsa-08-conditional-access'][2].Remove('State')
        (& $script:Judge $files)['NET-019'].status | Should -Be 'notEvaluated' -Because 'a policy that does not say whether it is on could be'
        $files['gsa-08-conditional-access'] = @()
        (& $script:Judge $files)['NET-019'].status | Should -Be 'pass' -Because 'a tenant with no policy turns nothing off'
    }

    It 'judges what Conditional Access is told about the network' {
        $files = & $script:Good
        $files['policies'][1].conditions.locations.excludeLocations = @('some-other-location')
        (& $script:Judge $files)['NET-018'].status | Should -Be 'fail' -Because 'no enabled policy names the compliant network'
        $files = & $script:Good
        $files['gsa-03-settings'].CompliantNetworkLocations = @()
        (& $script:Judge $files)['NET-018'].status | Should -Be 'fail' -Because 'the location does not exist until signaling is turned on'
        $files = & $script:Good
        $files['02-cross-tenant-access-defaults'].tenantRestrictions.applications.accessType = 'allowed'
        (& $script:Judge $files)['NET-017'].status | Should -Be 'fail' -Because 'tagging with a default that allows everything restricts nothing'
        $files = & $script:Good
        $files['gsa-03-settings'].TenantRestrictionsTagging = 'disabled'
        (& $script:Judge $files)['NET-017'].status | Should -Be 'fail'
    }

    It 'takes a profile as handed out only by an enabled policy whose session control is on' -ForEach @(
        @{ Change = 'report-only'; Edit = { param($f) $f['gsa-08-conditional-access'][0].State = 'enabledForReportingButNotEnforced' }; Expect = 'fail' }
        @{ Change = 'session control off'; Edit = { param($f) $f['gsa-08-conditional-access'][0].SecurityProfileOn = $false }; Expect = 'fail' }
        @{ Change = 'another profile'; Edit = { param($f) $f['gsa-08-conditional-access'][0].SecurityProfileId = 'prof-gone' }; Expect = 'fail' }
        @{ Change = 'profile off'; Edit = { param($f) $f['gsa-04-security-profiles'][1].State = 'disabled' }; Expect = 'fail' }
        @{ Change = 'profile id not saved'; Edit = { param($f) $f['gsa-04-security-profiles'][1].Remove('Id') }; Expect = 'notEvaluated' }
        @{ Change = 'policy state not sent'; Edit = { param($f) $f['gsa-08-conditional-access'][0].Remove('State') }; Expect = 'notEvaluated' }
        @{ Change = 'control not sent'; Edit = { param($f) $f['gsa-08-conditional-access'][0].Remove('HasSecurityProfile') }; Expect = 'notEvaluated' }
        @{ Change = 'switch not sent'; Edit = { param($f) $f['gsa-08-conditional-access'][0].Remove('SecurityProfileOn') }; Expect = 'notEvaluated' }
        @{ Change = 'links not sent'; Edit = { param($f) $f['gsa-04-security-profiles'][1].Remove('Links') }; Expect = 'notEvaluated'; Ids = 'NET-013', 'NET-014' }
        @{ Change = 'no policies read'; Edit = { param($f) $f.Remove('gsa-08-conditional-access') }; Expect = 'notEvaluated' }
        @{ Change = 'no policies at all'; Edit = { param($f) $f['gsa-08-conditional-access'] = @() }; Expect = 'fail' }
    ) {
        $files = & $script:Good
        & $Edit $files
        $by = & $script:Judge $files
        foreach ($id in $(if ($_.Contains('Ids')) { $_.Ids } else { 'NET-006', 'NET-013', 'NET-014' })) { $by[$id].status | Should -Be $Expect -Because "$Change, ${id}: $($by[$id].reason)" }
        # The baseline applies to all traffic without Conditional Access, whatever is known of the policies.
        foreach ($id in 'NET-002', 'NET-005', 'NET-007', 'NET-009') { $by[$id].status | Should -Be 'pass' -Because "$Change, ${id}: $($by[$id].reason)" }
        if (-not $files.Contains('gsa-08-conditional-access')) { $by['NET-006'].reason | Should -Match 'gsa-08-conditional-access\.json was not collected' }
    }

    It 'has no answer, for what only a handed-out profile could pass, in evidence from before the policies were read' {
        $files = & $script:Good
        $files['gsa-04-security-profiles'][1].Links += $files['gsa-04-security-profiles'][0].Links
        $files['gsa-04-security-profiles'][0].Links = @()
        $files['gsa-04-security-profiles'][1].Remove('Id'); $files.Remove('gsa-08-conditional-access')
        $by = & $script:Judge $files
        foreach ($id in 'NET-002', 'NET-005', 'NET-008', 'NET-009', 'NET-013', 'NET-014') {
            $by[$id].status | Should -Be 'notEvaluated' -Because $id
            $by[$id].reason | Should -Match 'gsa-08-conditional-access\.json was not collected' -Because $id
        }
        $by['NET-010'].status | Should -Be 'pass' -Because 'whether inspection is in use is not known, and the certificate is judged as it was without the profiles'
        # What is already a fail without it stays one.
        $files['gsa-01-forwarding-profiles'][1].State = 'disabled'
        (& $script:Judge $files)['NET-002'].status | Should -Be 'fail'
    }

    It 'NET-002 and NET-007 do not count the All websites policy, and have no answer where a policy does not say its name' {
        $files = & $script:Good
        $files['gsa-04-security-profiles'][0].Links[0].Policy = 'All websites'
        $by = & $script:Judge $files
        foreach ($id in 'NET-002', 'NET-007') { $by[$id].status | Should -Be 'fail' -Because $id }
        $files['gsa-04-security-profiles'][0].Links[0].Remove('Policy')
        $by = & $script:Judge $files
        foreach ($id in 'NET-002', 'NET-007') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
        # A state that is not in the file is neither on nor off.
        $files = & $script:Good
        $files['gsa-04-security-profiles'][0].Links[0].Remove('State')
        $by = & $script:Judge $files
        foreach ($id in 'NET-002', 'NET-005', 'NET-007', 'NET-008') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
    }

    It 'NET-002 wants the Internet profile to reach someone' {
        $files = & $script:Good
        $files['gsa-01-forwarding-profiles'][1].AssignmentRequired = $true
        $by = & $script:Judge $files
        $by['NET-002'].status | Should -Be 'fail'
        $files['gsa-01-forwarding-profiles'][1].Assigned = $true
        (& $script:Judge $files)['NET-002'].status | Should -Be 'pass'
        $files['gsa-01-forwarding-profiles'][1].Assigned = $null
        (& $script:Judge $files)['NET-002'].status | Should -Be 'notEvaluated'
        $files['gsa-01-forwarding-profiles'][1].AssignmentRequired = $null
        $files['gsa-01-forwarding-profiles'][1].Assigned = $false
        (& $script:Judge $files)['NET-002'].status | Should -Be 'notEvaluated'
    }

    It 'NET-008 takes a category as open where a policy that lets it through comes before the block' {
        $allow = { param([int] $Priority) @{ Kind = 'webFiltering'; State = 'enabled'; Priority = $Priority; PolicyId = 'wf-2'; Policy = 'Security team'; Action = 'allow' } }
        $second = @{ Id = 'wf-2'; Name = 'Security team'; Action = 'allow'; RuleTypes = @('webCategory'); WebCategories = @('Hacking'); HostRules = 0 }
        # On the baseline itself, before the block and after it.
        $files = & $script:Good
        $files['gsa-05-filtering-policies'] += $second
        $files['gsa-04-security-profiles'][0].Links += & $allow 50
        $by = & $script:Judge $files
        $by['NET-008'].status | Should -Be 'fail' -Because 'the allow is reached first'
        @($by['NET-008'].affected).name | Should -Be @('Hacking')
        @($by['NET-008'].affected)[0].detail | Should -Match '^let through on Baseline'
        $files['gsa-04-security-profiles'][0].Links[-1].Priority = 200
        (& $script:Judge $files)['NET-008'].status | Should -Be 'pass'
        $files['gsa-04-security-profiles'][0].Links[-1].Priority = 100
        (& $script:Judge $files)['NET-008'].status | Should -Be 'fail' -Because 'two at the same priority: which wins is not known to be the block'
        $files['gsa-04-security-profiles'][0].Links[-1].Remove('Priority')
        (& $script:Judge $files)['NET-008'].status | Should -Be 'notEvaluated'
        # On a profile that comes before the baseline, when it is handed out.
        $files = & $script:Good
        $files['gsa-05-filtering-policies'] += $second
        $files['gsa-04-security-profiles'][1].Links += & $allow 100
        (& $script:Judge $files)['NET-008'].status | Should -Be 'fail'
        $files['gsa-08-conditional-access'][0].State = 'disabled'
        (& $script:Judge $files)['NET-008'].status | Should -Be 'pass' -Because 'nobody gets that profile'
        $files.Remove('gsa-08-conditional-access')
        (& $script:Judge $files)['NET-008'].status | Should -Be 'notEvaluated' -Because 'whether anyone gets that profile is not known'
        # An address rule that allows one site is the exception the remediation names.
        $files = & $script:Good
        $files['gsa-05-filtering-policies'] += @{ Id = 'wf-2'; Name = 'Security team'; Action = 'allow'; RuleTypes = @('fqdn'); WebCategories = @(); HostRules = 1 }
        $files['gsa-04-security-profiles'][1].Links += & $allow 100
        (& $script:Judge $files)['NET-008'].status | Should -Be 'pass'
        $files['gsa-05-filtering-policies'][0].Remove('WebCategories')
        (& $script:Judge $files)['NET-008'].status | Should -Be 'notEvaluated'
    }

    It 'NET-015 wants a rule that is on in the cloud firewall policy of the baseline' {
        $files = & $script:Good
        $files['gsa-09-cloud-firewall'][0].RulesOn = 0
        (& $script:Judge $files)['NET-015'].status | Should -Be 'fail'
        foreach ($row in @($null, 'gone')) {
            $files['gsa-09-cloud-firewall'] = $(if ($row) { @(@{ Id = 'fw-other'; RulesOn = 3 }) } else { @(@{ Id = 'fw-1'; RulesOn = $null }) })
            (& $script:Judge $files)['NET-015'].status | Should -Be 'notEvaluated'
        }
        $files.Remove('gsa-09-cloud-firewall')
        $by = & $script:Judge $files
        $by['NET-015'].status | Should -Be 'notEvaluated'
        $by['NET-015'].reason | Should -Match 'gsa-09-cloud-firewall\.json'
    }

    It 'NET-017 wants all users and all applications blocked by default' {
        foreach ($part in 'usersAndGroups', 'applications') {
            $files = & $script:Good
            $files['02-cross-tenant-access-defaults'].tenantRestrictions[$part].targets[0].target = 'some-id'
            (& $script:Judge $files)['NET-017'].status | Should -Be 'fail' -Because "$part blocks only some"
            foreach ($gone in 'targets', 'accessType') {
                $files = & $script:Good
                $files['02-cross-tenant-access-defaults'].tenantRestrictions[$part].Remove($gone)
                (& $script:Judge $files)['NET-017'].status | Should -Be 'notEvaluated' -Because "$part without $gone"
            }
        }
    }

    It 'NET-018 counts only a policy that blocks every location but the compliant network' -ForEach @(
        @{ Change = 'named as a place to block'; Edit = { param($p) $p.conditions.locations.includeLocations = @('loc-compliant'); $p.conditions.locations.excludeLocations = @() }; Expect = 'fail' }
        @{ Change = 'asks for MFA outside it'; Edit = { param($p) $p.grantControls.builtInControls = @('mfa') }; Expect = 'fail' }
        @{ Change = 'blocks one other place'; Edit = { param($p) $p.conditions.locations.includeLocations = @('loc-elsewhere') }; Expect = 'fail' }
        @{ Change = 'report-only'; Edit = { param($p) $p.state = 'enabledForReportingButNotEnforced' }; Expect = 'fail' }
        @{ Change = 'no location condition'; Edit = { param($p) $p.conditions.locations = $null }; Expect = 'fail' }
        @{ Change = 'no grant control'; Edit = { param($p) $p.grantControls = $null }; Expect = 'fail' }
        @{ Change = 'control not in the snapshot'; Edit = { param($p) $p.grantControls.Remove('builtInControls') }; Expect = 'notEvaluated' }
        @{ Change = 'excluded locations not in the snapshot'; Edit = { param($p) $p.conditions.locations.Remove('excludeLocations') }; Expect = 'notEvaluated' }
    ) {
        $files = & $script:Good
        & $Edit $files['policies'][1]
        (& $script:Judge $files)['NET-018'].status | Should -Be $Expect -Because $Change
    }

    It 'judges branch offices, deployments and logs, each with its own no-answer case' {
        $files = & $script:Good
        $files['gsa-03-settings'].RemoteNetworks = 0
        (& $script:Judge $files)['NET-015'].reason | Should -Match '^No remote network'
        $files = & $script:Good
        $files['gsa-03-settings'].DeploymentsFailed = 1
        $files['gsa-03-settings'].PrivateNetworks = 0
        $by = & $script:Judge $files
        $by['NET-023'].status | Should -Be 'fail'
        $by['NET-022'].status | Should -Be 'fail'
        $files['gsa-03-settings'].DeploymentsRecent = 0; $files['gsa-03-settings'].DeploymentsFailed = 0
        (& $script:Judge $files)['NET-023'].status | Should -Be 'notEvaluated' -Because 'nothing was deployed, so nothing can be said to have worked'
        $files = & $script:Good
        $files['az-09-entra-diagnostic-settings'][0].Categories = @('AuditLogs', 'SignInLogs', 'NetworkAccessTrafficLogs')
        $by = & $script:Judge $files
        $by['NET-024'].status | Should -Be 'fail'
        @($by['NET-024'].affected).name | Should -Be @('NetworkAccessAlerts', 'NetworkAccessConnectionEvents', 'NetworkAccessGenerativeAIInsights', 'RemoteNetworkHealthLogs', 'EnrichedOffice365AuditLogs')
        $files.Remove('az-09-entra-diagnostic-settings')
        $by = & $script:Judge $files
        $by['NET-024'].status | Should -Be 'notEvaluated'
        $by['NET-024'].reason | Should -Match 'az-09-entra-diagnostic-settings\.json'
    }
}
