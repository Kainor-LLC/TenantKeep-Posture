# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The stricter readings the CISA SCuBA baseline sets through thresholds for the collaboration and Purview checks
# (baselines/cisa-scuba.json). Each default leaves the check where it was; each stricter value moves a tenant that
# meets the check and not the policy. The Conditional Access, identity, authentication and email readings are tested
# beside their providers (CaFacts, IdentityAuthFacts, EmailFacts). Every value is made up.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cisa-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Folder = {
        param([string] $Name, [hashtable] $Files)
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($k in $Files.Keys) { ConvertTo-Json -InputObject $Files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $dir
    }
    $script:Collab = { param([string] $Dir, [hashtable] $Thresholds = @{}) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds } { Get-PostureCollaborationFact -Evidence $D -OrgProfile @{} -Thresholds $T } }
    $script:Purview = { param([string] $Dir, [hashtable] $Thresholds = @{}, [hashtable] $OrgProfile = @{}) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds; P = $OrgProfile } { Get-PosturePurviewFact -Evidence $D -OrgProfile $P -Thresholds $T } }
    # The SharePoint admin read's settings, as the SharePoint collector saves them.
    $script:Spo = { param([hashtable] $Change = @{}) $s = @{ SharingCapability = 'ExistingExternalUserSharingOnly'; OneDriveSharingCapability = 'ExistingExternalUserSharingOnly'; SharingDomainRestrictionMode = 'AllowList'; DefaultSharingLinkType = 'Direct'; DefaultLinkPermission = 'View'; RequireAnonymousLinksExpireInDays = 14 }; foreach ($k in $Change.Keys) { $s[$k] = $Change[$k] }; @{ 'spo-tenant-settings' = $s } }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'SharePoint and OneDrive sharing levels (CL-001, CL-016)' {
    It 'passes new guests by default and fails them at existingGuests, for <Setting>' -ForEach @(
        @{ Setting = 'SharingCapability'; Fact = 'tenantSharingLevelOk'; Limit = 'maxSharingLevel'; Pass = $true }
        @{ Setting = 'OneDriveSharingCapability'; Fact = 'oneDriveSharingTooOpen'; Limit = 'maxOneDriveSharingLevel'; Pass = $false }
    ) {
        $dir = & $script:Folder "level-$Setting" (& $script:Spo @{ $Setting = 'ExternalUserSharingOnly' })
        (& $script:Collab $dir).facts[$Fact] | Should -Be $Pass
        (& $script:Collab $dir @{ $Limit = 'existingGuests' }).facts[$Fact] | Should -Be (-not $Pass)
        $dir = & $script:Folder "level-anyone-$Setting" (& $script:Spo @{ $Setting = 'ExternalUserAndGuestSharing' })
        (& $script:Collab $dir).facts[$Fact] | Should -Be (-not $Pass) -Because 'Anyone links fail either way'
    }

    It 'has no answer for a level SharePoint does not use, or one that is not there' {
        $dir = & $script:Folder 'level-odd' (& $script:Spo @{ SharingCapability = 'SomethingNew'; OneDriveSharingCapability = $null })
        $f = & $script:Collab $dir
        $f.facts.tenantSharingLevelOk | Should -BeNullOrEmpty
        $f.facts.oneDriveSharingTooOpen | Should -BeNullOrEmpty
    }

    It 'judges OneDrive from Graph alone only when the tenant level is already within the limit' {
        $graph = @{ 'spo-tenant-settings-graph' = @{ sharingCapability = 'externalUserSharingOnly'; sharingDomainRestrictionMode = 'none' } }
        $dir = & $script:Folder 'level-graph' $graph
        (& $script:Collab $dir).facts.oneDriveSharingTooOpen | Should -BeFalse -Because 'OneDrive cannot be more open than the tenant, which is at new guests'
        $f = & $script:Collab $dir @{ maxOneDriveSharingLevel = 'existingGuests' }
        $f.facts.Contains('oneDriveSharingTooOpen') | Should -BeFalse
        $f.notEvaluated['CL-016'] | Should -Match 'OneDrive sharing level'
    }
}

Describe 'Sharing domain restriction (CL-004)' {
    It 'passes a list of domains refused by default and only a list of those allowed at allowList' {
        $dir = & $script:Folder 'domains-block' (& $script:Spo @{ SharingDomainRestrictionMode = 'BlockList' })
        (& $script:Collab $dir).facts.sharingDomainRestricted | Should -BeTrue
        (& $script:Collab $dir @{ sharingDomainRestriction = 'allowList' }).facts.sharingDomainRestricted | Should -BeFalse
        $dir = & $script:Folder 'domains-allow' (& $script:Spo)
        (& $script:Collab $dir @{ sharingDomainRestriction = 'allowList' }).facts.sharingDomainRestricted | Should -BeTrue
        $dir = & $script:Folder 'domains-unsaid' (& $script:Spo @{ SharingDomainRestrictionMode = $null })
        (& $script:Collab $dir @{ sharingDomainRestriction = 'allowList' }).facts.sharingDomainRestricted | Should -BeNullOrEmpty
    }
}

Describe 'The meeting lobby and callers by phone (CL-013)' {
    BeforeAll {
        $script:Meeting = { param([hashtable] $Change = @{}) $m = @{ Identity = 'Global'; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests'; AllowAnonymousUsersToStartMeeting = $false; AllowPSTNUsersToBypassLobby = $true; AllowExternalParticipantGiveRequestControl = $false; AllowCloudRecording = $false }; foreach ($k in $Change.Keys) { $m[$k] = $Change[$k] }; @{ 'teams-meeting-policy-global' = $m; 'teams-federation' = @{ Identity = 'Global'; AllowFederatedUsers = $false; AllowedDomains = ''; AllowTeamsConsumer = $false; AllowPublicUsers = $false } } }
    }

    It 'leaves callers by phone to CL-024 by default and holds them to the lobby with lobbyCountsDialIn' {
        $dir = & $script:Folder 'lobby-dialin' (& $script:Meeting)
        (& $script:Collab $dir).facts.lobbyForExternal | Should -BeTrue
        (& $script:Collab $dir @{ lobbyCountsDialIn = $true }).facts.lobbyForExternal | Should -BeFalse
        $dir = & $script:Folder 'lobby-held' (& $script:Meeting @{ AllowPSTNUsersToBypassLobby = $false })
        (& $script:Collab $dir @{ lobbyCountsDialIn = $true }).facts.lobbyForExternal | Should -BeTrue
    }

    It 'has no answer with lobbyCountsDialIn when the policy does not say whether callers skip the lobby' {
        $dir = & $script:Folder 'lobby-unsaid' (& $script:Meeting @{ AllowPSTNUsersToBypassLobby = $null })
        (& $script:Collab $dir @{ lobbyCountsDialIn = $true }).facts.lobbyForExternal | Should -BeNullOrEmpty
        (& $script:Collab $dir).facts.lobbyForExternal | Should -BeTrue -Because 'the standard reading does not ask'
    }
}

Describe 'Audit retention (PV-001) and the alert policies (PV-012)' {
    BeforeAll {
        $script:Audit = @{ 'exo-01-audit-config' = @{ UnifiedAuditLogIngestionEnabled = $true; AdminAuditLogEnabled = $true } }
        $script:Alerts = @('Suspicious email sending patterns detected', 'Suspicious connector activity', 'Suspicious email forwarding activity', 'Messages have been delayed', 'Tenant restricted from sending unprovisioned email', 'Tenant restricted from sending email') | ForEach-Object { @{ Name = $_; Disabled = $false; NotifyUser = @('TenantAdmins'); NotificationEnabled = $true } }
    }

    It 'passes any retention policy by default and asks for 12 months at minAuditRetentionMonths 12, whatever the licence' {
        $dir = & $script:Folder 'retention-short' ($script:Audit + @{ 'pv-05-audit-retention-policies' = @(@{ Name = 'Short'; RetentionDuration = 'ThreeMonths' }) })
        $e5 = @{ present = $true; licenses = @('E5') }
        (& $script:Purview $dir @{} $e5).facts.auditRetentionOk | Should -BeTrue
        (& $script:Purview $dir @{ minAuditRetentionMonths = 12 } $e5).facts.auditRetentionOk | Should -BeFalse
        $dir = & $script:Folder 'retention-none' ($script:Audit + @{ 'pv-05-audit-retention-policies' = @() })
        (& $script:Purview $dir @{} @{ present = $true; licenses = @('BusinessPremium') }).facts.auditRetentionOk | Should -BeTrue -Because 'the standard reading asks for a policy only where E5 allows one'
        (& $script:Purview $dir @{ minAuditRetentionMonths = 12 }).facts.auditRetentionOk | Should -BeFalse -Because 'Audit (Standard) alone keeps records 180 days'
        $dir = & $script:Folder 'retention-year' ($script:Audit + @{ 'pv-05-audit-retention-policies' = @(@{ Name = 'Short'; RetentionDuration = 'ThreeMonths' }, @{ Name = 'Year'; RetentionDuration = 'TwelveMonths' }) })
        (& $script:Purview $dir @{ minAuditRetentionMonths = 12 }).facts.auditRetentionOk | Should -BeTrue
    }

    It 'has no answer at minAuditRetentionMonths 12 for a duration that is not one of Microsoft''s names, or not there' {
        $dir = & $script:Folder 'retention-odd' ($script:Audit + @{ 'pv-05-audit-retention-policies' = @(@{ Name = 'Odd'; RetentionDuration = 'Forever' }, @{ Name = 'Unsaid' }) })
        (& $script:Purview $dir @{ minAuditRetentionMonths = 12 }).facts.auditRetentionOk | Should -BeNullOrEmpty
    }

    It 'asks for the alert on a malicious link click as well at alertPolicyList cisa, and counts it missing when it is not in the list' {
        $dir = & $script:Folder 'alerts-six' @{ 'pv-07-alert-policies' = @($script:Alerts) }
        $f = & $script:Purview $dir
        $f.facts.alertPoliciesExpected | Should -Be 6
        $f.facts.alertPoliciesOff | Should -Be 0
        $f = & $script:Purview $dir @{ alertPolicyList = 'cisa' }
        $f.facts.alertPoliciesExpected | Should -Be 7
        $f.facts.alertPoliciesOff | Should -Be 1
        $f.affected.alertPoliciesOff[0].name | Should -Be 'A potentially malicious URL click was detected'
        $dir = & $script:Folder 'alerts-seven' @{ 'pv-07-alert-policies' = @($script:Alerts + @(@{ Name = 'A potentially malicious URL click was detected'; Disabled = $false; NotifyUser = @('TenantAdmins'); NotificationEnabled = $true })) }
        (& $script:Purview $dir @{ alertPolicyList = 'cisa' }).facts.alertPoliciesOff | Should -Be 0
    }
}

Describe 'A threshold set to a reading the provider does not know' {
    It 'leaves its check with no answer, naming the value, instead of reading it as the default' {
        $dir = & $script:Folder 'unknown-threshold' (& $script:Spo @{ SharingDomainRestrictionMode = 'BlockList' })
        $f = & $script:Collab $dir @{ sharingDomainRestriction = 'allowlist only'; maxSharingLevel = 'guests' }
        $f.notEvaluated['CL-004'] | Should -Be "The threshold sharingDomainRestriction is set to 'allowlist only', which is not one of 'allowOrBlockList', 'allowList'. Correct it in the baseline or the profile."
        $f.notEvaluated['CL-001'] | Should -Match "maxSharingLevel is set to 'guests'"
        $f.notEvaluated.Contains('CL-016') | Should -BeFalse -Because 'only the misspelt threshold''s check loses its answer'
        $dir = & $script:Folder 'unknown-months' @{ 'exo-01-audit-config' = @{ UnifiedAuditLogIngestionEnabled = $true }; 'pv-05-audit-retention-policies' = @() }
        (& $script:Purview $dir @{ minAuditRetentionMonths = 'twelve' }).notEvaluated['PV-001'] | Should -Match "minAuditRetentionMonths is set to 'twelve'"
        $alerts = & $script:Folder 'unknown-alerts' @{ 'pv-07-alert-policies' = @(@{ Name = 'Suspicious connector activity'; Disabled = $false }) }
        (& $script:Purview $alerts @{ alertPolicyList = 'all' }).notEvaluated['PV-012'] | Should -Match "alertPolicyList is set to 'all'"
        InModuleScope TenantKeep.Posture {
            $p = Get-PostureThresholdProblem -Thresholds @{ riskPolicyControl = 'BlockHigh'; adminRoleList = 'cisa' } -Choice @{ 'CA-004' = @{ name = 'riskPolicyControl'; values = 'any', 'blockHigh' }; 'CA-003' = @{ name = 'adminRoleList'; values = 'microsoft', 'microsoftAndCisa' }; 'CA-005' = @{ name = 'compliantDeviceScope'; values = 'office365Desktop' } }
            @($p.Keys) | Should -Be @('CA-003') -Because 'a value differs from a known one only in case is known, and a threshold not set is the default'
        }
    }
}

Describe 'The same refusal in the other providers that take a reading' {
    It 'gives <Check> no answer when <Name> is <Value>' -ForEach @(
        @{ Provider = 'Auth'; Check = 'AU-001'; Name = 'weakMethodsScope'; Value = 'everyone' }
        @{ Provider = 'Ca'; Check = 'CA-003'; Name = 'adminRoleList'; Value = 'cisa' }
        @{ Provider = 'Ca'; Check = 'CA-004'; Name = 'riskPolicyControl'; Value = 'block' }
        @{ Provider = 'Ca'; Check = 'CA-005'; Name = 'compliantDeviceScope'; Value = 'all' }
        @{ Provider = 'Ca'; Check = 'CA-031'; Name = 'agentRiskPolicyWhen'; Value = 'always' }
        @{ Provider = 'Email'; Check = 'EM-023'; Name = 'fileFilterTypes'; Value = 'scuba' }
        @{ Provider = 'Identity'; Check = 'ID-003'; Name = 'syncedAdminScope'; Value = 'eligible' }
        @{ Provider = 'Identity'; Check = 'ID-008'; Name = 'userConsentAllowed'; Value = 'never' }
        @{ Provider = 'Identity'; Check = 'ID-020'; Name = 'guestInviters'; Value = 'admins' }
        @{ Provider = 'Identity'; Check = 'ID-021'; Name = 'guestAccess'; Value = 'members' }
    ) {
        $dir = switch ($Provider) {
            'Ca' { Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' }
            'Email' { & $script:Folder "unknown-$Check" @{ 'exo-04-eop-malware' = @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true }) } }
            'Auth' { & $script:Folder "unknown-$Check" @{ '02-authentication-methods-policy' = @{ authenticationMethodConfigurations = @(@{ id = 'Sms'; state = 'disabled'; includeTargets = @() }) } } }
            default { & $script:Folder "unknown-$Check" @{ '02-authorization-policy' = @{ allowInvitesFrom = 'none' } } }
        }
        $f = InModuleScope TenantKeep.Posture -Parameters @{ P = $Provider; D = $dir; T = @{ $Name = $Value } } { & "Get-Posture$($P)Fact" -Evidence $D -OrgProfile @{} -Thresholds $T }
        $f.notEvaluated[$Check] | Should -Match "^The threshold $Name is set to '$Value', which is not one of '" -Because 'a value the provider does not know is not read as the default'
    }
}

