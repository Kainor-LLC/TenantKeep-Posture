# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The checks added in catalog 2026.11.3, most from settings the run already collects. Each is judged from a folder
# holding only the files it reads: good, bad, and the setting not there (no answer, never a pass).
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-hardening-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    . (Join-Path $PSScriptRoot 'Fixtures' 'SharedCatalog.ps1')
    $script:Judge = {
        param([string] $Domain, [System.Collections.IDictionary] $Files, [string] $Baseline = 'standard')
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($name in $Files.Keys) { ConvertTo-Json -InputObject $Files[$name] -Depth 8 | Set-Content (Join-Path $dir "$name.json") }
        '{ "version": 1, "licenses": ["E5", "MDO1", "MDO2", "P1", "P2"] }' | Set-Content (Join-Path $dir 'profile.json')
        # A folder of its own each time, and Invoke-PostureChecks lets the parsed evidence go when it ends.
        $run = Invoke-PostureChecks -Evidence $dir -Domain $Domain -Baseline $Baseline -ProfilePath (Join-Path $dir 'profile.json') -PassThru
        $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
        $by
    }
    # Rows as a collection saves them: every property the provider reads is there.
    $script:ContentFilter = { param($Allowed) @(@{ Name = 'Default'; ZapEnabled = $true; SpamZapEnabled = $true; PhishZapEnabled = $true; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy'; AllowedSenderDomains = @($Allowed) }) }
    $script:AntiPhish = { param([bool] $Tips, [bool] $FirstContact = $Tips) @(@{ Name = 'Office365 AntiPhish Default'; Enabled = $true; EnableSpoofIntelligence = $true; HonorDmarcPolicy = $true; EnableTargetedUserProtection = $true; TargetedUsersToProtect = @('x'); EnableOrganizationDomainsProtection = $true; EnableMailboxIntelligence = $true; EnableFirstContactSafetyTips = $FirstContact; EnableSimilarUsersSafetyTips = $Tips; EnableSimilarDomainsSafetyTips = $Tips; EnableUnusualCharactersSafetyTips = $Tips }) }
    $script:SafeLinks = { param([string] $Name, [bool] $Track, $ClickThrough = $false, [bool] $BuiltIn = $false) @{ Name = $Name; IsBuiltInProtection = $BuiltIn; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; ScanUrls = $true; DeliverMessageAfterScan = $true; TrackClicks = $Track; AllowClickThrough = $ClickThrough; EnableForInternalSenders = $true } }
    $script:Spo = { param([hashtable] $Set) $row = @{ SharingCapability = 'ExternalUserAndGuestSharing'; FileAnonymousLinkType = 'View'; FolderAnonymousLinkType = 'View'; LegacyAuthProtocolsEnabled = $false; PreventExternalUsersFromResharing = $true; EmailAttestationRequired = $true; EmailAttestationReAuthDays = 30 }; foreach ($k in $Set.Keys) { if ($null -eq $Set[$k] -and $k -like 'Remove:*') { $row.Remove($k.Substring(7)) } else { $row[$k] = $Set[$k] } }; $row }
    $script:Teams = { param([hashtable] $Client, [hashtable] $Meeting) @{ 'teams-federation' = @{ AllowFederatedUsers = $false; AllowedDomains = ''; AllowTeamsConsumer = $false; AllowPublicUsers = $false }; 'teams-client-config' = (@{ AllowGuestUser = $false } + $Client); 'teams-meeting-policy-global' = (@{ AllowAnonymousUsersToJoinMeeting = $false; AllowAnonymousUsersToStartMeeting = $false; AutoAdmittedUsers = 'EveryoneInCompany' } + $Meeting) } }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    & $script:AssertCatalogUnchanged
}

Describe 'Email settings (catalog 2026.11.3)' {
    It 'EM-029 fails on a sender domain an anti-spam policy allows, and names it' {
        (& $script:Judge 'email' @{ 'exo-04-eop-content-filter' = (& $script:ContentFilter @()) })['EM-029'].status | Should -Be 'pass'
        $r = (& $script:Judge 'email' @{ 'exo-04-eop-content-filter' = (& $script:ContentFilter @('partner.example', @{ Domain = 'other.example' })) })['EM-029']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('partner.example', 'other.example') -Because 'a domain is saved as text or as an object, depending on the module'
        (& $script:Judge 'email' @{ 'exo-06-sharing-policies' = @() })['EM-029'].status | Should -Be 'notEvaluated' -Because 'the anti-spam policies were not collected'
    }

    It 'EM-030 wants every Safe Links policy to check, record and refuse click-through, and looks past the built-in one' {
        $good = & $script:SafeLinks 'Standard' $true
        $builtIn = & $script:SafeLinks 'Built-In Protection Policy' $true $true $true
        (& $script:Judge 'email' @{ 'exo-05-mdo-safelinks' = @($good, $builtIn) })['EM-030'].status | Should -Be 'pass' -Because 'the built-in policy covers only people no other policy does'
        $r = (& $script:Judge 'email' @{ 'exo-05-mdo-safelinks' = @($good, (& $script:SafeLinks 'Sales' $false $true)) })['EM-030']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('Sales')
        $r.affected[0].detail | Should -Match 'records clicks False, click-through allowed True'
        (& $script:Judge 'email' @{ 'exo-05-mdo-safelinks' = @($builtIn) })['EM-030'].status | Should -Be 'fail' -Because 'when the built-in policy is the only one, its click-through is what people get'
    }

    It 'EM-031 fails while the connection filter safe list is on' {
        (& $script:Judge 'email' @{ 'exo-04-eop-connection-filter' = @(@{ Name = 'Default'; IPAllowList = @(); EnableSafeList = $false }) })['EM-031'].status | Should -Be 'pass'
        (& $script:Judge 'email' @{ 'exo-04-eop-connection-filter' = @(@{ Name = 'Default'; IPAllowList = @(); EnableSafeList = $true }) })['EM-031'].status | Should -Be 'fail'
    }

    It 'EM-032 fails when an anti-phishing policy has a safety tip off, and says which' {
        (& $script:Judge 'email' @{ 'exo-04-antiphish' = (& $script:AntiPhish $true) })['EM-032'].status | Should -Be 'pass'
        $r = (& $script:Judge 'email' @{ 'exo-04-antiphish' = (& $script:AntiPhish $true $false) })['EM-032']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'off: first contact'
    }

    It 'EM-033 fails only when every outside domain gets contacts or calendar detail' {
        $policy = { param($Domains, $Enabled = $true) @(@{ Name = 'Default Sharing Policy'; Enabled = $Enabled; Domains = @($Domains) }) }
        (& $script:Judge 'email' @{ 'exo-06-sharing-policies' = (& $policy @('*:CalendarSharingFreeBusySimple', 'partner.example:CalendarSharingFreeBusyDetail, ContactsSharing')) })['EM-033'].status | Should -Be 'pass' -Because 'free and busy time for all, detail for a named partner'
        $r = (& $script:Judge 'email' @{ 'exo-06-sharing-policies' = (& $policy @('*:CalendarSharingFreeBusyDetail, ContactsSharing')) })['EM-033']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'every outside domain gets CalendarSharingFreeBusyDetail, ContactsSharing'
        (& $script:Judge 'email' @{ 'exo-06-sharing-policies' = (& $policy @('*:ContactsSharing') $false) })['EM-033'].status | Should -Be 'pass' -Because 'a disabled policy shares nothing'
    }
}

Describe 'Teams and SharePoint settings (catalog 2026.11.3)' {
    It 'CL-030 asks that nobody under the global policy can hand over or take control of a shared screen (MT.1037)' {
        $of = { param([hashtable] $Meeting) (& $script:Judge 'collaboration' (& $script:Teams @{} $Meeting))['CL-030'] }
        (& $of @{ AllowParticipantGiveRequestControl = $false }).status | Should -Be 'pass'
        (& $of @{ AllowParticipantGiveRequestControl = $true }).status | Should -Be 'fail'
        (& $of @{ AllowParticipantGiveRequestControl = $null }).status | Should -Be 'notEvaluated'
        $r = & $of @{ AllowExternalParticipantGiveRequestControl = $false }
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'did not say whether participants may take control'
    }

    It 'CL-020, CL-023 and CL-024 judge one Teams setting each' {
        $good = & $script:Judge 'collaboration' (& $script:Teams @{ AllowEmailIntoChannel = $false } @{ AllowExternalParticipantGiveRequestControl = $false; AllowPSTNUsersToBypassLobby = $false })
        foreach ($id in 'CL-020', 'CL-023', 'CL-024') { $good[$id].status | Should -Be 'pass' -Because $id }
        $bad = & $script:Judge 'collaboration' (& $script:Teams @{ AllowEmailIntoChannel = $true } @{ AllowExternalParticipantGiveRequestControl = $true; AllowPSTNUsersToBypassLobby = $true })
        foreach ($id in 'CL-020', 'CL-023', 'CL-024') { $bad[$id].status | Should -Be 'fail' -Because $id }
        $unknown = & $script:Judge 'collaboration' (& $script:Teams @{} @{})
        foreach ($id in 'CL-020', 'CL-023', 'CL-024') { $unknown[$id].status | Should -Be 'notEvaluated' -Because "${id}: a setting that was not read is not a pass" }
        $unknown['CL-023'].reason | Should -Match 'did not say whether outside participants may take control'
    }

    It 'CL-021 and CL-022 apply only where the sharing level makes them matter' {
        $ok = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = (& $script:Spo @{}) }
        foreach ($id in 'CL-021', 'CL-022', 'CL-025', 'CL-026') { $ok[$id].status | Should -Be 'pass' -Because $id }
        $bad = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = (& $script:Spo @{ FolderAnonymousLinkType = 'Edit'; EmailAttestationReAuthDays = 90; LegacyAuthProtocolsEnabled = $true; PreventExternalUsersFromResharing = $false }) }
        foreach ($id in 'CL-021', 'CL-022', 'CL-025', 'CL-026') { $bad[$id].status | Should -Be 'fail' -Because $id }
        (& $script:Judge 'collaboration' @{ 'spo-tenant-settings' = (& $script:Spo @{ EmailAttestationRequired = $false }) })['CL-022'].status | Should -Be 'fail' -Because 'the reauthentication is not required at all'
        $closed = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = (& $script:Spo @{ SharingCapability = 'ExistingExternalUserSharingOnly'; FolderAnonymousLinkType = 'Edit'; EmailAttestationRequired = $false }) }
        $closed['CL-021'].status | Should -Be 'pass' -Because 'no Anyone link can be made, so what one may do does not matter'
        $closed['CL-022'].status | Should -Be 'pass' -Because 'nobody new is invited, so nobody signs in with a code'
    }

    It 'CL-022 has no answer for a collection made before the two settings were saved' {
        $old = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = (& $script:Spo @{ 'Remove:EmailAttestationRequired' = $null; 'Remove:EmailAttestationReAuthDays' = $null }) }
        $old['CL-022'].status | Should -Be 'notEvaluated'
        $old['CL-022'].reason | Should -Match 'collected before TenantKeep read the verification code settings'
        $old['CL-021'].status | Should -Be 'pass' -Because 'the link types were saved all along'
    }

    It 'CL-025 and CL-026 answer from Graph alone, and have no answer when Graph left the value out' {
        $graph = & $script:Judge 'collaboration' @{ 'spo-tenant-settings-graph' = @{ sharingCapability = 'externalUserSharingOnly'; isLegacyAuthProtocolsEnabled = $false; isResharingByExternalUsersEnabled = $true } }
        $graph['CL-025'].status | Should -Be 'pass'
        $graph['CL-026'].status | Should -Be 'fail' -Because 'guests may share on'
        $graph['CL-022'].status | Should -Be 'notEvaluated' -Because 'Graph does not carry the verification code settings'
        $thin = & $script:Judge 'collaboration' @{ 'spo-tenant-settings-graph' = @{ sharingCapability = 'externalUserSharingOnly' } }
        $thin['CL-025'].status | Should -Be 'notEvaluated'
        $thin['CL-026'].status | Should -Be 'notEvaluated'
    }
}

Describe 'ID-025: only administrators can register applications' {
    It 'reads the authorization policy, and has no answer when the policy does not say' {
        $policy = { param($Value) $p = @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b'; defaultUserRolePermissions = @{ permissionGrantPoliciesAssigned = @() } }; if ($null -ne $Value) { $p.defaultUserRolePermissions['allowedToCreateApps'] = $Value }; $p }
        (& $script:Judge 'identity' @{ '02-authorization-policy' = (& $policy $false) })['ID-025'].status | Should -Be 'pass'
        (& $script:Judge 'identity' @{ '02-authorization-policy' = (& $policy $true) })['ID-025'].status | Should -Be 'fail'
        $r = (& $script:Judge 'identity' @{ '02-authorization-policy' = (& $policy $null) })['ID-025']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'did not say whether users may register applications'
    }
}

Describe 'DLP rules and alert policies (catalog 2026.11.3)' {
    BeforeAll {
        $script:Dlp = { param($Rules, [string] $Mode = 'Enable') @{ 'pv-02-dlp-policies' = @(@{ Name = 'Cards'; Enabled = $true; Mode = $Mode; Workload = 'Exchange'; ExchangeLocation = @('All'); SharePointLocation = @(); OneDriveLocation = @(); TeamsLocation = @(); EndpointDlpLocation = @() }); 'pv-02-dlp-rules' = @($Rules) } }
        $script:Rule = { param([bool] $Block, $Notify = @('LastModifier'), [string] $Name = 'Card numbers') @{ Name = $Name; ParentPolicyName = 'Cards'; Disabled = $false; BlockAccess = $Block; BlockAccessScope = $(if ($Block) { 'All' } else { $null }); NotifyUser = @($Notify) } }
        $script:AlertNames = 'Suspicious email sending patterns detected', 'Suspicious connector activity', 'Suspicious email forwarding activity', 'Messages have been delayed', 'Tenant restricted from sending unprovisioned email', 'Tenant restricted from sending email'
        $script:Alerts = { param([string[]] $Off = @(), [string[]] $Absent = @(), [string[]] $Quiet = @()) @{ 'pv-07-alert-policies' = @($script:AlertNames | Where-Object { $_ -notin $Absent } | ForEach-Object { @{ Name = $_; Disabled = ($_ -in $Off); NotifyUser = @($(if ($_ -notin $Quiet) { 'TenantAdmins' })); NotificationEnabled = $true } }) } }
    }

    It 'PV-010 wants an enforced policy with a rule that blocks, and names the policies that only report' {
        (& $script:Judge 'purview' (& $script:Dlp (& $script:Rule $true)))['PV-010'].status | Should -Be 'pass'
        $r = (& $script:Judge 'purview' (& $script:Dlp (& $script:Rule $false)))['PV-010']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('Cards')
        (& $script:Judge 'purview' (& $script:Dlp (& $script:Rule $true) 'TestWithNotifications'))['PV-010'].status | Should -Be 'fail' -Because 'a policy in simulation blocks nothing'
    }

    It 'PV-010 and PV-011 have no answer without the rules, or with rules saved before their actions were' {
        $policiesOnly = & $script:Dlp @(); $policiesOnly.Remove('pv-02-dlp-rules')
        $none = & $script:Judge 'purview' $policiesOnly
        foreach ($id in 'PV-010', 'PV-011') { $none[$id].status | Should -Be 'notEvaluated' -Because $id }
        $old = & $script:Judge 'purview' (& $script:Dlp @(@{ Name = 'Card numbers'; ParentPolicyName = 'Cards'; Disabled = $false }))
        foreach ($id in 'PV-010', 'PV-011') { $old[$id].reason | Should -Match 'collected before TenantKeep read what a rule does' -Because $id }
    }

    It 'PV-011 fails a policy that blocks without a word, and waits for PV-010 when nothing blocks' {
        (& $script:Judge 'purview' (& $script:Dlp (& $script:Rule $true)))['PV-011'].status | Should -Be 'pass'
        $r = (& $script:Judge 'purview' (& $script:Dlp @((& $script:Rule $true @() 'Silent block'), (& $script:Rule $false))))['PV-011']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'blocks without telling the person: Silent block'
        $waits = (& $script:Judge 'purview' (& $script:Dlp (& $script:Rule $false)))['PV-011']
        $waits.status | Should -Be 'notEvaluated'
        $waits.reason | Should -Match 'no block to explain'
    }

    It 'PV-012 fails on an alert policy that is off or not there, and has no answer for an empty list' {
        (& $script:Judge 'purview' (& $script:Alerts))['PV-012'].status | Should -Be 'pass'
        $r = (& $script:Judge 'purview' (& $script:Alerts -Off 'Messages have been delayed' -Absent 'Suspicious connector activity'))['PV-012']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Suspicious connector activity: not found among the alert policies', 'Messages have been delayed: turned off')
        $empty = (& $script:Judge 'purview' @{ 'pv-07-alert-policies' = @(); 'pv-02-dlp-policies' = @() })['PV-012']
        $empty.status | Should -Be 'notEvaluated' -Because 'a tenant always has built-in alert policies, so none means not read'
    }

    It 'PV-013 fails on an alert that emails nobody, and has no answer when recipients were never saved' {
        (& $script:Judge 'purview' (& $script:Alerts))['PV-013'].status | Should -Be 'pass'
        $r = (& $script:Judge 'purview' (& $script:Alerts -Quiet 'Tenant restricted from sending email'))['PV-013']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('Tenant restricted from sending email')
        $old = (& $script:Judge 'purview' @{ 'pv-07-alert-policies' = @($script:AlertNames | ForEach-Object { @{ Name = $_; Disabled = $false } }) })
        $old['PV-012'].status | Should -Be 'pass' -Because 'whether a policy is on was saved all along'
        $old['PV-013'].reason | Should -Match 'collected before TenantKeep read who an alert is sent to'
    }

    It 'PV-020 fails on a built-in alert Maester ORCA.242 names that is turned off, as ORCA.242 does' {
        $air = { param([string] $Name, $Disabled = $true, $System = $true) $row = @{ Name = $Name; Disabled = $Disabled; IsSystemRule = $System; NotifyUser = @('TenantAdmins'); NotificationEnabled = $true }; if ($null -eq $Disabled) { $row.Remove('Disabled') }; $row }
        $with = { param([object[]] $Extra) @{ 'pv-07-alert-policies' = @((& $script:Alerts)['pv-07-alert-policies'] + @($Extra)) } }
        $r = (& $script:Judge 'purview' (& $with @(& $air 'Email reported by user as malware or phish' $false)))['PV-020']
        $r.status | Should -Be 'pass'
        (& $script:Judge 'purview' (& $script:Alerts))['PV-020'].status | Should -Be 'pass' -Because 'an alert the tenant does not have is not judged: Maester skips it, and its plan may not be held'
        $r = (& $script:Judge 'purview' (& $with @((& $air 'Email reported by user as malware or phish'), (& $air 'A user clicked through to a potentially malicious URL' $false))))['PV-020']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('Email reported by user as malware or phish')
        # Maester names the forwarding alert with capitals, and compares without regard to case.
        (& $script:Judge 'purview' (& $script:Alerts -Off 'Suspicious email forwarding activity'))['PV-020'].status | Should -Be 'fail'
        (& $script:Judge 'purview' (& $with @(& $air 'Email messages removed after delivery' $true $false)))['PV-020'].status | Should -Be 'pass' -Because 'Maester reads the built-in alerts only, and a custom policy that shares a name is not one'
        $unmarked = & $air 'Email messages removed after delivery'; $unmarked.Remove('IsSystemRule')
        (& $script:Judge 'purview' (& $with @($unmarked)))['PV-020'].status | Should -Be 'fail' -Because 'a policy that does not say whether it is built in may be the built-in one'
        $unsaid = (& $script:Judge 'purview' (& $with @(& $air 'Email messages removed after delivery' $null)))['PV-020']
        $unsaid.status | Should -Be 'notEvaluated' -Because 'an alert that does not say whether it is off has no answer'
        $nameless = (& $script:Judge 'purview' (& $with @(@{ Disabled = $true; IsSystemRule = $true })))['PV-020']
        $nameless.status | Should -Be 'notEvaluated' -Because 'an alert that does not say its name could be one of those asked for'
        (& $script:Judge 'purview' @{ 'pv-07-alert-policies' = @() })['PV-020'].status | Should -Be 'notEvaluated' -Because 'a tenant always has built-in alert policies, so none means not read'
    }
}

Describe 'Teams recording and custom apps (catalog 2026.11.3)' {
    It 'CL-027 judges recording in the policy everybody gets' {
        (& $script:Judge 'collaboration' (& $script:Teams @{} @{ AllowCloudRecording = $false }))['CL-027'].status | Should -Be 'pass'
        (& $script:Judge 'collaboration' (& $script:Teams @{} @{ AllowCloudRecording = $true }))['CL-027'].status | Should -Be 'fail'
        (& $script:Judge 'collaboration' (& $script:Teams @{} @{}))['CL-027'].status | Should -Be 'notEvaluated'
    }

    It 'CL-028 fails only when live events are always recorded, and needs the live events policy' {
        $with = { param($Policy) (& $script:Teams @{} @{}) + @{ 'teams-live-event-policy-global' = $Policy } }
        (& $script:Judge 'collaboration' (& $with @{ Identity = 'Global'; BroadcastRecordingMode = 'UserOverride' }))['CL-028'].status | Should -Be 'pass'
        (& $script:Judge 'collaboration' (& $with @{ Identity = 'Global'; BroadcastRecordingMode = 'AlwaysEnabled' }))['CL-028'].status | Should -Be 'fail'
        (& $script:Judge 'collaboration' (& $with @{ Identity = 'Global' }))['CL-028'].reason | Should -Match 'did not say when an event is recorded'
        $none = (& $script:Judge 'collaboration' (& $script:Teams @{} @{}))['CL-028']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'teams-live-event-policy-global'
    }

    It 'CL-029 reads the org-wide setting for custom apps, else the global permission policy' {
        $with = { param([hashtable] $Files) (& $script:Teams @{} @{}) + $Files }
        $setting = { param([string] $Value) @{ 'teams-app-settings' = @(@{ SettingName = 'GlobalApp'; SettingValue = 'None'; Users = ''; Groups = '' }, @{ SettingName = 'PrivateApp'; SettingValue = $Value; Users = ''; Groups = '' }) } }
        (& $script:Judge 'collaboration' (& $with (& $setting 'None')))['CL-029'].status | Should -Be 'pass'
        $r = (& $script:Judge 'collaboration' (& $with (& $setting 'All')))['CL-029']
        $r.status | Should -Be 'fail'
        $r.affected[0].name | Should -Be 'Org-wide app settings'
        $policy = { param([string] $Type) @{ 'teams-app-permission-policies' = @(@{ Identity = 'Global'; GlobalCatalogAppsType = 'AllowedAppList'; PrivateCatalogAppsType = $Type }) } }
        (& $script:Judge 'collaboration' (& $with (& $policy 'AllowedAppList')))['CL-029'].status | Should -Be 'pass'
        (& $script:Judge 'collaboration' (& $with (& $policy 'BlockedAppList')))['CL-029'].status | Should -Be 'fail'
        (& $script:Judge 'collaboration' (& $script:Teams @{} @{}))['CL-029'].status | Should -Be 'notEvaluated'
    }
}

Describe 'Role alerts and the app management policy (catalog 2026.11.3)' {
    BeforeAll {
        # 04-role-privilege as the Entra collector writes it: Entra marks Global Administrator privileged, so ID-027
        # judges the roles Entra marks and does not stop at the catalog's list (RoleHolders covers the file missing).
        $script:Pim = { param([hashtable] $Alerts) @{ '04-pim-role-policies' = @(@{ Role = 'Global Administrator'; RoleDefinitionId = 'r-ga'; MaxActivationHours = 4; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ApprovalRequired = $true } + $Alerts); '04-role-privilege' = @(@{ Id = 'r-ga'; DisplayName = 'Global Administrator'; IsBuiltIn = $true; IsPrivileged = $true }) } }
        $script:AlertRules = { param($Admins, $Others) @{ EligibleAlertToAdmins = $Admins; EligibleAlertOtherRecipients = $Others; ActiveAlertToAdmins = $Admins; ActiveAlertOtherRecipients = $Others; ActivationAlertToAdmins = $Admins; ActivationAlertOtherRecipients = $Others } }
        $script:AppPolicy = { param([bool] $On, $SecretRules = @(), $CertificateRules = @()) @{ '02-app-management-policy' = @{ id = 'policy'; isEnabled = $On; applicationRestrictions = @{ passwordCredentials = @($SecretRules); keyCredentials = @($CertificateRules) } } } }
        $script:Restriction = { param([string] $Type, $Life = $null) @{ restrictionType = $Type; state = 'enabled'; maxLifetime = $Life; restrictForAppsCreatedAfterDateTime = '0001-01-01T00:00:00Z' } }
    }

    It 'ID-026 and ID-027 pass when the default recipients get the alerts, and fail when nobody does' {
        $default = & $script:Judge 'identity' (& $script:Pim (& $script:AlertRules $true 0))
        foreach ($id in 'ID-026', 'ID-027') { $default[$id].status | Should -Be 'pass' -Because $id }
        $nobody = & $script:Judge 'identity' (& $script:Pim (& $script:AlertRules $false 0))
        foreach ($id in 'ID-026', 'ID-027') { $nobody[$id].status | Should -Be 'fail' -Because $id }
        $nobody['ID-026'].affected[0].detail | Should -Be 'the alert that someone was made eligible goes to nobody; the alert that someone was made active goes to nobody'
        $nobody['ID-027'].affected[0].name | Should -Be 'Global Administrator'
    }

    It 'ID-006 asks that the approval of Global Administrator names an approver' {
        $judge = { param([hashtable] $More) (& $script:Judge 'identity' (& $script:Pim (@{ ActivationAuthContext = '' } + $More)))['ID-006'] }
        (& $judge @{ ApproverCount = 1 }).status | Should -Be 'pass'
        $none = & $judge @{ ApproverCount = 0 }
        $none.status | Should -Be 'fail'
        $none.affected[0].detail | Should -Be 'approval names no approver'
        foreach ($unsaid in @{}, @{ ApproverCount = $null }) { $r = & $judge $unsaid; $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match 'how many approvers' }
        $off = & $script:Pim @{ ActivationAuthContext = '' }; $off['04-pim-role-policies'][0].MaxActivationHours = 24
        (& $script:Judge 'identity' $off)['ID-006'].status | Should -Be 'fail' -Because 'another fault stands, whoever approves'
        $noGa = & $script:Pim @{ ActivationAuthContext = ''; ApproverCount = 1 }; $noGa['04-pim-role-policies'][0].Role = 'Security Administrator'
        $r = (& $script:Judge 'identity' $noGa)['ID-006']
        $r.status | Should -Be 'fail' -Because 'the policy list is whole, and Microsoft''s test fails a tenant with none for Global Administrator'
        $r.affected[0].detail | Should -Match 'no PIM policy came back'
        $noGa['04-pim-role-policies'] += @{ RoleDefinitionId = 'x' }
        (& $script:Judge 'identity' $noGa)['ID-006'].status | Should -Be 'notEvaluated' -Because 'the row that does not say its role could be Global Administrator''s'
    }

    It 'ID-083 fails a privileged role with any of its nine notifications sent to nobody, and has no answer when a rule does not say' {
        $pairs = [ordered]@{
            EligibleAlertToAdmins = 'EligibleAlertOtherRecipients'; EligibleNoticeToAssignee = 'EligibleNoticeOtherRecipients'; EligibleNoticeToApprovers = 'EligibleApproverOtherRecipients'
            ActiveAlertToAdmins = 'ActiveAlertOtherRecipients'; ActiveNoticeToAssignee = 'ActiveNoticeOtherRecipients'; ActiveNoticeToApprovers = 'ActiveApproverOtherRecipients'
            ActivationAlertToAdmins = 'ActivationAlertOtherRecipients'; ActivationNoticeToRequestor = 'ActivationNoticeOtherRecipients'; ActivationNoticeToApprovers = 'ActivationApproverOtherRecipients'
        }
        $all = @{}; foreach ($k in $pairs.get_Keys()) { $all[$k] = $true; $all[$pairs[$k]] = 0 }
        (& $script:Judge 'identity' (& $script:Pim $all))['ID-083'].status | Should -Be 'pass'
        foreach ($k in $pairs.get_Keys()) {
            $one = $all.Clone(); $one[$k] = $false
            (& $script:Judge 'identity' (& $script:Pim $one))['ID-083'].status | Should -Be 'fail' -Because $k
            $one[$pairs[$k]] = 1
            (& $script:Judge 'identity' (& $script:Pim $one))['ID-083'].status | Should -Be 'pass' -Because "$k goes to a named address"
            foreach ($gone in $k, $pairs[$k]) { $one = $all.Clone(); $one.Remove($gone); (& $script:Judge 'identity' (& $script:Pim $one))['ID-083'].status | Should -Be 'notEvaluated' -Because "$gone is not there" }
        }
        $noFile = & $script:Pim $all; $noFile.Remove('04-role-privilege')
        (& $script:Judge 'identity' $noFile)['ID-083'].status | Should -Be 'notEvaluated' -Because 'a role Entra marks could have a notification off'
    }

    It 'the CISA SCuBA baseline counts only an address beyond the default recipients' {
        $default = & $script:Judge 'identity' (& $script:Pim (& $script:AlertRules $true 0)) 'cisa-scuba'
        foreach ($id in 'ID-026', 'ID-027') { $default[$id].status | Should -Be 'fail' -Because $id }
        $default['ID-027'].affected[0].detail | Should -Be 'the alert that someone activated the role goes only to the administrators Microsoft sends it to by default'
        $named = & $script:Judge 'identity' (& $script:Pim (& $script:AlertRules $false 1)) 'cisa-scuba'
        foreach ($id in 'ID-026', 'ID-027') { $named[$id].status | Should -Be 'pass' -Because $id }
    }

    It 'ID-026 and ID-027 have no answer for role settings saved before the alert rules, or without them' {
        $old = & $script:Judge 'identity' (& $script:Pim @{})
        foreach ($id in 'ID-026', 'ID-027') { $old[$id].reason | Should -Match 'collected before TenantKeep read the alert rules' -Because $id }
        $blank = & $script:Judge 'identity' (& $script:Pim (& $script:AlertRules $null $null))
        $blank['ID-026'].reason | Should -Match 'without their assignment alert rules'
        $blank['ID-027'].reason | Should -Match 'without their activation alert rule'
    }

    It 'ID-026 and ID-027 say which licence brings PIM when no role settings came back' {
        $none = & $script:Judge 'identity' @{ '04-pim-role-policies' = @() }
        foreach ($id in 'ID-026', 'ID-027') {
            $none[$id].status | Should -Be 'notEvaluated' -Because $id
            $none[$id].reason | Should -Be 'No PIM role management policies were returned (PIM needed, which Entra ID P2 and Entra ID Governance include).' -Because $id
        }
    }

    It 'ID-028 wants the policy on and new secrets refused' {
        (& $script:Judge 'identity' (& $script:AppPolicy $true @((& $script:Restriction 'passwordAddition'))))['ID-028'].status | Should -Be 'pass'
        (& $script:Judge 'identity' (& $script:AppPolicy $false @((& $script:Restriction 'passwordAddition'))))['ID-028'].status | Should -Be 'fail' -Because 'a restriction in a policy that is off restricts nothing'
        (& $script:Judge 'identity' (& $script:AppPolicy $true))['ID-028'].status | Should -Be 'fail'
    }

    It 'ID-028 counts the refusal only when it covers the applications that already exist' {
        $dated = & $script:Restriction 'passwordAddition'; $dated.restrictForAppsCreatedAfterDateTime = '2025-06-01T00:00:00Z'
        $r = (& $script:Judge 'identity' (& $script:AppPolicy $true @($dated)))['ID-028']
        $r.status | Should -Be 'fail' -Because 'applications created before the date can still be given a new secret'
        $r.observed.appSecretAdditionCoversExisting | Should -BeFalse
        $undated = & $script:Restriction 'passwordAddition'; $undated.restrictForAppsCreatedAfterDateTime = $null
        (& $script:Judge 'identity' (& $script:AppPolicy $true @($undated)))['ID-028'].status | Should -Be 'pass' -Because 'no date is every application'
        $silent = & $script:Restriction 'passwordAddition'; $silent.Remove('restrictForAppsCreatedAfterDateTime')
        $r = (& $script:Judge 'identity' (& $script:AppPolicy $true @($silent)))['ID-028']
        $r.status | Should -Be 'notEvaluated' -Because 'a restriction that does not say whom it covers may leave the older applications out'
        $r.reason | Should -Match 'does not say which applications it covers'
        $r.reason | Should -Match 'Collect Entra again'
    }

    It 'ID-029 wants a lifetime on secrets and on certificates, within the limits' {
        $good = & $script:AppPolicy $true @((& $script:Restriction 'passwordLifetime' 'P181D')) @((& $script:Restriction 'asymmetricKeyLifetime' 'P180D'))
        (& $script:Judge 'identity' $good)['ID-029'].status | Should -Be 'pass'
        $r = (& $script:Judge 'identity' (& $script:AppPolicy $true @((& $script:Restriction 'passwordLifetime' 'P730D'))))['ID-029']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Client secrets: may live 730 days (limit 181)', 'Certificates: no maximum lifetime')
        $noSecrets = & $script:AppPolicy $true @((& $script:Restriction 'passwordAddition')) @((& $script:Restriction 'asymmetricKeyLifetime' 'P180D'))
        (& $script:Judge 'identity' $noSecrets)['ID-029'].status | Should -Be 'pass' -Because 'a tenant that refuses new secrets has no secret lifetime left to cap'
    }

    It 'ID-029 holds certificates to the 180 days ID-044 holds each application certificate to' {
        $year = & $script:AppPolicy $true @((& $script:Restriction 'passwordLifetime' 'P181D')) @((& $script:Restriction 'asymmetricKeyLifetime' 'P365D'))
        $r = (& $script:Judge 'identity' $year)['ID-029']
        $r.status | Should -Be 'fail' -Because 'a policy that allows a year lets a certificate be issued that ID-044 then fails'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Certificates: may live 365 days (limit 180)')
    }

    It 'ID-029 under the CISA SCuBA baseline holds certificates to CISA''s 365 days' {
        # MS.AAD.5.7 asks for 365 days or less; the baseline enters 366, as CISA's instructions do for its limits.
        $year = & $script:AppPolicy $true @((& $script:Restriction 'passwordLifetime' 'P181D')) @((& $script:Restriction 'asymmetricKeyLifetime' 'P365D'))
        (& $script:Judge 'identity' $year 'cisa-scuba')['ID-029'].status | Should -Be 'pass'
        $longer = & $script:AppPolicy $true @((& $script:Restriction 'passwordLifetime' 'P181D')) @((& $script:Restriction 'asymmetricKeyLifetime' 'P730D'))
        (& $script:Judge 'identity' $longer 'cisa-scuba')['ID-029'].status | Should -Be 'fail'
    }

    It 'ID-028 and ID-029 have no answer when the policy was not read or does not say whether it is on' {
        $blank = & $script:Judge 'identity' @{ '02-app-management-policy' = @{ id = 'policy' } }
        foreach ($id in 'ID-028', 'ID-029') { $blank[$id].reason | Should -Match 'did not say whether it is on' -Because $id }
        $none = & $script:Judge 'identity' @{ '02-authorization-policy' = @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b'; defaultUserRolePermissions = @{ permissionGrantPoliciesAssigned = @() } } }
        foreach ($id in 'ID-028', 'ID-029') { $none[$id].reason | Should -Match '02-app-management-policy' -Because $id }
    }
}

Describe 'CA-017: registering a sign-in method is protected' {
    BeforeAll {
        # The sample snapshot holds one policy on the action: p-007, enabled, blocks registration away from trusted locations.
        $script:Snapshot = {
            param([scriptblock] $Change)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
            $path = Join-Path $dir 'policies.json'
            $policies = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 30
            if ($Change) { & $Change ($policies | Where-Object { $_.id -eq 'p-007' }) }
            ConvertTo-Json -InputObject @($policies) -Depth 30 | Set-Content -LiteralPath $path
            '{ "version": 1, "licenses": ["E5", "P1", "P2"] }' | Set-Content (Join-Path $dir 'profile.json')
            $dir
        }
        $script:Registration = {
            param([string] $Folder, [string] $Baseline = 'standard')
            $run = Invoke-PostureChecks -Evidence $Folder -Domain ca -Baseline $Baseline -ProfilePath (Join-Path $Folder 'profile.json') -PassThru
            @($run.results | Where-Object { $_.id -eq 'CA-017' })[0]
        }
    }

    It 'passes on any policy that protects the action, and fails when that policy is off' {
        (& $script:Registration (& $script:Snapshot $null)).status | Should -Be 'pass'
        (& $script:Registration (& $script:Snapshot { param($p) $p.state = 'disabled' })).status | Should -Be 'fail'
        (& $script:Registration (& $script:Snapshot { param($p) $p.state = 'enabledForReportingButNotEnforced' })).status | Should -Be 'fail' -Because 'report-only protects nothing'
    }

    It 'under the CISA SCuBA baseline counts only a policy that asks for a managed device' {
        (& $script:Registration (& $script:Snapshot $null) 'cisa-scuba').status | Should -Be 'fail' -Because 'the sample policy blocks by location'
        $managed = & $script:Snapshot { param($p) $p.grantControls.builtInControls = @('compliantDevice', 'domainJoinedDevice') }
        (& $script:Registration $managed 'cisa-scuba').status | Should -Be 'pass'
        (& $script:Registration $managed).status | Should -Be 'pass'
    }
}

Describe 'Directory and sign-in settings (catalog 2026.11.3)' {
    BeforeAll {
        # The authorization policy as Graph sends it; a key set to 'absent' is left out.
        $script:Authz = {
            param([hashtable] $Set = @{}, [hashtable] $Role = @{})
            $permissions = @{ permissionGrantPoliciesAssigned = @(); allowedToCreateApps = $false; allowedToCreateTenants = $false; allowedToCreateSecurityGroups = $false }
            foreach ($k in $Role.Keys) { if ($Role[$k] -is [string] -and $Role[$k] -eq 'absent') { $permissions.Remove($k) } else { $permissions[$k] = $Role[$k] } }
            $p = @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b'; allowedToSignUpEmailBasedSubscriptions = $false; allowEmailVerifiedUsersToJoinOrganization = $false; allowedToUseSSPR = $false; allowUserConsentForRiskyApps = $false; defaultUserRolePermissions = $permissions }
            foreach ($k in $Set.Keys) { if ($Set[$k] -is [string] -and $Set[$k] -eq 'absent') { $p.Remove($k) } else { $p[$k] = $Set[$k] } }
            $p
        }
        $script:Setting = { param([string] $Name, [string] $TemplateId, [hashtable] $Values) @{ DisplayName = $Name; TemplateId = $TemplateId; Values = $Values } }
        $script:Lockout = { param([hashtable] $Values) & $script:Setting 'Password Rule Settings' '5cf42378-d67d-4f36-ba46-e8b86229381d' $Values }
        $script:Unified = { param([hashtable] $Values) & $script:Setting 'Group.Unified' '62375ab9-6b52-47ed-826b-58e47e0e304b' $Values }
        $script:Consent = { param([hashtable] $Values) & $script:Setting 'Consent Policy Settings' 'dffd5d46-495d-40a9-8e21-954ff55e198a' $Values }
        $script:Identity = { param($Authz, $Settings = @()) @{ '02-authorization-policy' = $Authz; '02-directory-settings' = @($Settings) } }
    }

    It 'ID-030, ID-031 and ID-034 each read one switch of the authorization policy' {
        $good = & $script:Judge 'identity' (& $script:Identity (& $script:Authz))
        foreach ($id in 'ID-030', 'ID-031', 'ID-034') { $good[$id].status | Should -Be 'pass' -Because $id }
        $bad = & $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowedToUseSSPR = $true } @{ allowedToCreateTenants = $true; allowedToCreateSecurityGroups = $true }))
        foreach ($id in 'ID-030', 'ID-031', 'ID-034') { $bad[$id].status | Should -Be 'fail' -Because $id }
        $silent = & $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowedToUseSSPR = 'absent' } @{ allowedToCreateTenants = 'absent'; allowedToCreateSecurityGroups = 'absent' }))
        foreach ($id in 'ID-030', 'ID-031', 'ID-034') { $silent[$id].status | Should -Be 'notEvaluated' -Because "${id}: a switch the policy did not send is not a pass" }
        $silent['ID-030'].reason | Should -Match 'did not say whether users may create tenants'
    }

    It 'ID-033 fails on either way to an account with an email address alone, and names it' {
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz)))['ID-033'].status | Should -Be 'pass'
        $r = (& $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowEmailVerifiedUsersToJoinOrganization = $true })))['ID-033']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('Join by email validation')
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowedToSignUpEmailBasedSubscriptions = 'absent' })))['ID-033'].status | Should -Be 'notEvaluated'
    }

    It 'ID-035 fails when either place allows risky consent, and needs both files' {
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz)))['ID-035'].status | Should -Be 'pass'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowUserConsentForRiskyApps = $null })))['ID-035'].status | Should -Be 'pass' -Because 'with neither place saying anything Microsoft''s default applies, which blocks'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowUserConsentForRiskyApps = 'absent' })))['ID-035'].status | Should -Be 'notEvaluated' -Because 'a policy that does not carry the setting at all says nothing about it'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ allowUserConsentForRiskyApps = $true })))['ID-035'].status | Should -Be 'fail'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz) @((& $script:Consent @{ BlockUserConsentForRiskyApps = 'false'; EnableGroupSpecificConsent = 'false' }))))['ID-035'].status | Should -Be 'fail' -Because 'the consent settings object says it is not blocked'
        $half = (& $script:Judge 'identity' @{ '02-authorization-policy' = (& $script:Authz) })['ID-035']
        $half.status | Should -Be 'notEvaluated'
        $half.reason | Should -Match '02-directory-settings'
    }

    It 'ID-036 reads group owner consent, and has no answer for a tenant with no consent settings object' {
        $with = { param([string] $Value) & $script:Identity (& $script:Authz) @((& $script:Consent @{ EnableGroupSpecificConsent = $Value })) }
        (& $script:Judge 'identity' (& $with 'false'))['ID-036'].status | Should -Be 'pass'
        (& $script:Judge 'identity' (& $with 'True'))['ID-036'].status | Should -Be 'fail'
        $none = (& $script:Judge 'identity' (& $script:Identity (& $script:Authz)))['ID-036']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'no consent settings object'
        $none.reason | Should -Match 'Entra admin center'
        # M148: a live tenant's consent settings object carried the risky-app and admin consent request values and no
        # EnableGroupSpecificConsent. The object is there, so the reason does not say it is not, and no Microsoft page
        # read states a default for the missing value, so there is no answer.
        $without = (& $script:Judge 'identity' (& $script:Identity (& $script:Authz) @((& $script:Consent @{ BlockUserConsentForRiskyApps = 'true'; EnableAdminConsentRequests = 'true' }))))['ID-036']
        $without.status | Should -Be 'notEvaluated'
        $without.reason | Should -Not -Match 'no consent settings object'
        $without.reason | Should -Match 'EnableGroupSpecificConsent'
        $without.reason | Should -Match 'Entra admin center'
    }

    It 'ID-032 and ID-039 read the Microsoft 365 group settings, with Microsoft''s defaults where there are none' {
        $default = & $script:Judge 'identity' (& $script:Identity (& $script:Authz))
        $default['ID-032'].status | Should -Be 'fail' -Because 'with no settings object everyone may create a group'
        $default['ID-039'].status | Should -Be 'pass' -Because 'with no settings object no guest may own one'
        $set = & $script:Judge 'identity' (& $script:Identity (& $script:Authz) @((& $script:Unified @{ EnableGroupCreation = 'false'; AllowGuestsToBeGroupOwner = 'true' })))
        $set['ID-032'].status | Should -Be 'pass'
        $set['ID-039'].status | Should -Be 'fail'
    }

    It 'ID-038 holds smart lockout to ten tries and a minute, and passes on Microsoft''s defaults' {
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz)))['ID-038'].status | Should -Be 'pass'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz) @((& $script:Lockout @{ LockoutThreshold = '5'; LockoutDurationInSeconds = '120' }))))['ID-038'].status | Should -Be 'pass'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz) @((& $script:Lockout @{ LockoutThreshold = '50'; LockoutDurationInSeconds = '60' }))))['ID-038'].status | Should -Be 'fail'
        (& $script:Judge 'identity' (& $script:Identity (& $script:Authz) @((& $script:Lockout @{ LockoutThreshold = '10'; LockoutDurationInSeconds = '30' }))))['ID-038'].status | Should -Be 'fail'
    }

    It 'ID-037 wants reviewers told and requests to expire, where the workflow is on' {
        $policy = { param([hashtable] $Set = @{}) $p = @{ isEnabled = $true; notifyReviewers = $true; remindersEnabled = $true; requestDurationInDays = 30; reviewers = @(@{ query = '/users/reviewer'; queryType = 'MicrosoftGraph' }) }; foreach ($k in $Set.Keys) { if ($Set[$k] -is [string] -and $Set[$k] -eq 'absent') { $p.Remove($k) } else { $p[$k] = $Set[$k] } }; @{ '02-admin-consent-request-policy' = $p } }
        (& $script:Judge 'identity' (& $policy))['ID-037'].status | Should -Be 'pass'
        $r = (& $script:Judge 'identity' (& $policy @{ notifyReviewers = $false; requestDurationInDays = 60 }))['ID-037']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('New requests: reviewers are not emailed when someone asks', 'Expiry: a request stays open 60 days (limit 30)')
        (& $script:Judge 'identity' (& $policy @{ isEnabled = $false }))['ID-037'].reason | Should -Match 'ID-009 comes first'
        (& $script:Judge 'identity' (& $policy @{ notifyReviewers = 'absent' }))['ID-037'].status | Should -Be 'notEvaluated'
    }

    It 'AU-010 wants Report suspicious activity on for everyone, from either copy of the policy' {
        $beta = { param([string] $State, $Target = 'all_users') @{ '02-auth-system-preferred' = @{ State = 'enabled'; ReportSuspiciousActivityState = $State; ReportSuspiciousActivityTarget = $Target } } }
        (& $script:Judge 'auth' (& $beta 'enabled'))['AU-010'].status | Should -Be 'pass'
        (& $script:Judge 'auth' (& $beta 'default'))['AU-010'].status | Should -Be 'fail' -Because 'left to Microsoft it is off'
        (& $script:Judge 'auth' (& $beta 'enabled' '6f1c3a52-0000-4000-8000-000000000001'))['AU-010'].status | Should -Be 'fail' -Because 'a pilot group is not everyone'
        $v1 = @{ '02-authentication-methods-policy' = @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = @(); reportSuspiciousActivitySettings = @{ state = 'enabled'; includeTarget = @{ id = 'all_users' } } } }
        (& $script:Judge 'auth' $v1)['AU-010'].status | Should -Be 'pass'
        $old = (& $script:Judge 'auth' @{ '02-auth-system-preferred' = @{ State = 'enabled' } })['AU-010']
        $old.status | Should -Be 'notEvaluated'
        $old.reason | Should -Match 'collected before TenantKeep read Report suspicious activity'
    }

    It 'AU-002 asks for the app name and the location, shown to everyone' {
        $policy = {
            param([string] $Location = 'enabled', [string] $Target = 'all_users')
            $nobody = @{ targetType = 'group'; id = '00000000-0000-0000-0000-000000000000' }
            $shown = @{ displayAppInformationRequiredState = @{ state = 'enabled'; includeTarget = @{ id = 'all_users' }; excludeTarget = $nobody }; displayLocationInformationRequiredState = @{ state = $Location; includeTarget = @{ id = $Target }; excludeTarget = $nobody } }
            $authenticator = @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }); featureSettings = $shown }
            @{ '02-authentication-methods-policy' = @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = @($authenticator) } }
        }
        (& $script:Judge 'auth' (& $policy))['AU-002'].status | Should -Be 'pass'
        (& $script:Judge 'auth' (& $policy 'default'))['AU-002'].status | Should -Be 'fail' -Because 'the app name alone is half of what the title says'
        (& $script:Judge 'auth' (& $policy 'enabled' '6f1c3a52-0000-4000-8000-000000000001'))['AU-002'].status | Should -Be 'fail' -Because 'the location is shown to a pilot group only'
    }
}

Describe 'Mail protection detail (catalog 2026.11.3)' {
    BeforeAll {
        # Policies as Exchange saves them whole. A key in $Set replaces the sound value.
        $script:Spam = {
            param([hashtable] $Set = @{})
            $p = @{ Name = 'Default'; IsDefault = $true; RecommendedPolicyType = 'Custom'; ZapEnabled = $true; SpamZapEnabled = $true; PhishZapEnabled = $true; HighConfidencePhishAction = 'Quarantine'; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy'; AllowedSenderDomains = @(); AllowedSenders = @(); BulkThreshold = 6; MarkAsSpamBulkMail = 'On'; SpamAction = 'MoveToJmf'; BulkSpamAction = 'MoveToJmf'; HighConfidenceSpamAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; QuarantineRetentionPeriod = 30; InlineSafetyTipsEnabled = $true; MarkAsSpamNdrBackscatter = 'Off' }
            foreach ($k in 'IncreaseScoreWithImageLinks', 'IncreaseScoreWithNumericIps', 'IncreaseScoreWithRedirectToOtherPort', 'IncreaseScoreWithBizOrInfoUrls', 'MarkAsSpamEmptyMessages', 'MarkAsSpamJavaScriptInHtml', 'MarkAsSpamFramesInHtml', 'MarkAsSpamObjectTagsInHtml', 'MarkAsSpamEmbedTagsInHtml', 'MarkAsSpamFormTagsInHtml', 'MarkAsSpamWebBugsInHtml', 'MarkAsSpamSensitiveWordList', 'MarkAsSpamFromAddressAuthFail', 'MarkAsSpamSpfRecordHardFail') { $p[$k] = 'Off' }
            foreach ($k in $Set.Keys) { $p[$k] = $Set[$k] }
            $p
        }
        $script:Phish = {
            param([hashtable] $Set = @{})
            $p = @{ Name = 'Office365 AntiPhish Default'; RecommendedPolicyType = 'Custom'; Enabled = $true; EnableSpoofIntelligence = $true; HonorDmarcPolicy = $true; EnableTargetedUserProtection = $true; TargetedUsersToProtect = @('x'); EnableOrganizationDomainsProtection = $true; EnableTargetedDomainsProtection = $false; EnableMailboxIntelligence = $true; EnableFirstContactSafetyTips = $true; EnableSimilarUsersSafetyTips = $true; EnableSimilarDomainsSafetyTips = $true; EnableUnusualCharactersSafetyTips = $true; EnableUnauthenticatedSender = $true; AuthenticationFailAction = 'MoveToJmf'; PhishThresholdLevel = 3; EnableMailboxIntelligenceProtection = $true; MailboxIntelligenceProtectionAction = 'Quarantine'; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine'; ExcludedSenders = @(); ExcludedDomains = @() }
            foreach ($k in $Set.Keys) { $p[$k] = $Set[$k] }
            $p
        }
        # The preset's rule, with the six lists the collector writes: for everyone, or for one pilot group.
        $script:PresetRule = { param([bool] $Everyone) @(@{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 0; SentTo = @(); SentToMemberOf = @($(if (-not $Everyone) { 'pilot@contoso.example' })); RecipientDomainIs = @(); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() }) }
        $script:SpamFiles = { param($Policies, [bool] $PresetForAll = $false) @{ 'exo-04-eop-content-filter' = @($Policies); 'exo-04-preset-rules-eop' = (& $script:PresetRule $PresetForAll) } }
        $script:PhishFiles = { param($Policies, [bool] $PresetForAll = $false) @{ 'exo-04-antiphish' = @($Policies); 'exo-04-preset-rules-eop' = (& $script:PresetRule $PresetForAll); 'exo-04-preset-rules-mdo' = (& $script:PresetRule $PresetForAll) } }
    }

    It 'EM-034 holds an anti-spam policy to the recommended values, and says which it misses' {
        (& $script:Judge 'email' (& $script:SpamFiles (& $script:Spam)))['EM-034'].status | Should -Be 'pass'
        $loose = & $script:Spam @{ BulkThreshold = 7; HighConfidenceSpamAction = 'MoveToJmf'; MarkAsSpamNdrBackscatter = 'On' }
        $r = (& $script:Judge 'email' (& $script:SpamFiles $loose))['EM-034']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'bulk threshold 7 (limit 6); high-confidence spam: MoveToJmf; 1 advanced spam filter option on'
    }

    It 'EM-034 judges no other policy where a preset is known to cover everyone' {
        $loose = & $script:Spam @{ BulkThreshold = 7 }
        $custom = & $script:Spam @{ Name = 'Finance'; IsDefault = $false; RecommendedPolicyType = 'Custom'; AllowedSenders = @('a@partner.example') }
        (& $script:Judge 'email' (& $script:SpamFiles $loose $true))['EM-034'].status | Should -Be 'pass' -Because 'the default policy applies to nobody where a preset covers everyone'
        (& $script:Judge 'email' (& $script:SpamFiles $loose))['EM-034'].status | Should -Be 'fail'
        (& $script:Judge 'email' (& $script:SpamFiles @($loose, $custom) $true))['EM-034'].status | Should -Be 'pass' -Because 'a preset comes before a custom policy too, which then reaches nobody'
        @((& $script:Judge 'email' (& $script:SpamFiles @($loose, $custom)))['EM-034'].affected.name) | Should -Be @('Default', 'Finance')
        # A rule that names every accepted domain covers everyone too; one domain short, or one exception, does not.
        $byDomain = { param([string[]] $Named, $Accepted = @('contoso.example', 'contoso.onmicrosoft.com'), [hashtable] $Set = @{})
            $f = & $script:SpamFiles $loose $true
            $f['exo-04-preset-rules-eop'].RecipientDomainIs = @($Named)
            foreach ($k in @($Set.get_Keys())) { $f['exo-04-preset-rules-eop'][$k] = $Set[$k] }
            if ($null -ne $Accepted) { $f['exo-02-accepted-domains'] = @($Accepted | ForEach-Object { @{ DomainName = $_; DomainType = 'Authoritative' } }) }
            (& $script:Judge 'email' $f)['EM-034'].status }
        & $byDomain @('Contoso.example', 'contoso.onmicrosoft.com') | Should -Be 'pass'
        & $byDomain @('contoso.example') | Should -Be 'fail'
        & $byDomain @('contoso.example') $null | Should -Be 'notEvaluated' -Because 'the accepted domains were not read'
        & $byDomain @('contoso.example', 'contoso.onmicrosoft.com') @('contoso.example', 'contoso.onmicrosoft.com') @{ ExceptIfSentTo = @('a@contoso.example') } | Should -Be 'fail'
        & $byDomain @() @('contoso.example') @{ State = 'Disabled' } | Should -Be 'fail'
        # Unknown preset rules: no answer, as either policy may reach nobody.
        $strip = { param($Policies, [string] $Property) $f = & $script:SpamFiles $Policies $true; if ($Property) { $f['exo-04-preset-rules-eop'].Remove($Property) } else { $f.Remove('exo-04-preset-rules-eop') }; (& $script:Judge 'email' $f)['EM-034'] }
        foreach ($property in '', 'State', 'Name', 'SentTo', 'ExceptIfRecipientDomainIs') {
            (& $strip $loose $property).status | Should -Be 'notEvaluated' -Because "preset rules without '$property'"
            (& $strip @($loose, $custom) $property).status | Should -Be 'notEvaluated'
        }
        # An empty name or state is one that was not said.
        foreach ($case in @('Name', ''), @('Name', $null), @('State', ''), @('State', $null)) {
            $f = & $script:SpamFiles $loose $true; $f['exo-04-preset-rules-eop'][$case[0]] = $case[1]
            (& $script:Judge 'email' $f)['EM-034'].status | Should -Be 'notEvaluated' -Because "an empty $($case[0]) is not known"
        }
        (& $strip $loose '').reason | Should -Match 'exo-04-preset-rules-eop'
        $preset = & $script:Spam @{ Name = 'Standard Preset Security Policy1700000000000'; RecommendedPolicyType = 'Standard'; IsDefault = $false; BulkThreshold = 9 }
        $r = (& $script:Judge 'email' (& $script:SpamFiles @($preset, $loose)))['EM-034']
        @($r.affected.name) | Should -Be @('Default') -Because 'a preset policy carries Microsoft''s values and is not second-guessed'
    }

    It 'EM-034 asks for the rest of what Microsoft judges: high-confidence phishing, purge and the allowed lists' {
        foreach ($case in @(
                @(@{ HighConfidencePhishAction = 'Redirect' }, 'high-confidence phishing: Redirect'), @(@{ HighConfidencePhishQuarantineTag = 'DefaultFullAccessPolicy' }, 'high-confidence phishing held under DefaultFullAccessPolicy'),
                @(@{ PhishZapEnabled = $false }, 'zero-hour auto purge off for phishing'), @(@{ SpamZapEnabled = $false }, 'zero-hour auto purge off for spam'),
                @(@{ AllowedSenders = @('a@partner.example') }, '1 allowed sender'), @(@{ AllowedSenderDomains = @('partner.example', 'other.example') }, '2 allowed sender domains'),
                @(@{ InlineSafetyTipsEnabled = $false }, 'safety tips off'), @(@{ MarkAsSpamBulkMail = 'Off' }, 'bulk mail is not marked as spam'), @(@{ PhishSpamAction = 'MoveToJmf' }, 'phishing: MoveToJmf'))) {
            $r = (& $script:Judge 'email' (& $script:SpamFiles (& $script:Spam $case[0])))['EM-034']
            $r.status | Should -Be 'fail' -Because $case[1]
            $r.affected[0].detail | Should -Be $case[1]
        }
        foreach ($property in 'HighConfidencePhishAction', 'HighConfidencePhishQuarantineTag', 'PhishZapEnabled', 'SpamZapEnabled', 'AllowedSenders', 'AllowedSenderDomains', 'BulkThreshold', 'RecommendedPolicyType', 'Name') {
            $p = & $script:Spam; $p.Remove($property)
            (& $script:Judge 'email' (& $script:SpamFiles $p))['EM-034'].status | Should -Be 'notEvaluated' -Because "$property did not come back"
        }
        (& $script:Judge 'email' (& $script:SpamFiles (& $script:Spam @{ HighConfidencePhishQuarantineTag = '' })))['EM-034'].status | Should -Be 'notEvaluated' -Because 'a blank setting says nothing'
    }

    It 'EM-034 judges a custom quarantine policy by what it allows' {
        $of = { param($Quarantine) $f = & $script:SpamFiles (& $script:Spam @{ HighConfidencePhishQuarantineTag = 'NoAccess' }); if ($null -ne $Quarantine) { $f['exo-05-quarantine-policies'] = @($Quarantine) }; (& $script:Judge 'email' $f)['EM-034'].status }
        & $of @{ Name = 'NoAccess'; EndUserQuarantinePermissionsValue = 0 } | Should -Be 'pass'
        & $of @{ Name = 'NoAccess'; EndUserQuarantinePermissionsValue = 27 } | Should -Be 'fail'
        & $of $null | Should -Be 'notEvaluated'
    }

    It 'EM-034 has no answer from a policy list with no actions in it, or with no policy' {
        (& $script:Judge 'email' (& $script:SpamFiles @()))['EM-034'].status | Should -Be 'notEvaluated' -Because 'every organisation has the default policy'
        $custom = & $script:Spam @{ Name = 'Finance'; IsDefault = $false }
        (& $script:Judge 'email' (& $script:SpamFiles $custom))['EM-034'].status | Should -Be 'notEvaluated' -Because 'the default policy is not in the list'
        $noKind = & $script:Spam; $noKind.Remove('IsDefault')
        (& $script:Judge 'email' (& $script:SpamFiles $noKind))['EM-034'].status | Should -Be 'notEvaluated'
        (& $script:Judge 'email' (& $script:SpamFiles @(@{ Name = 'Default'; ZapEnabled = $true; SpamZapEnabled = $true; PhishZapEnabled = $true; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy' })))['EM-034'].status | Should -Be 'notEvaluated'
    }

    It 'EM-039 names each sender on an allowed list, however the module wrote it' {
        (& $script:Judge 'email' (& $script:SpamFiles (& $script:Spam)))['EM-039'].status | Should -Be 'pass'
        $r = (& $script:Judge 'email' (& $script:SpamFiles (& $script:Spam @{ AllowedSenders = @('billing@partner.example', @{ Sender = @{ Address = 'news@other.example' } }) })))['EM-039']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('billing@partner.example', 'news@other.example')
    }

    It 'EM-035 fails a policy that lets spoofed mail through unmarked' {
        (& $script:Judge 'email' (& $script:PhishFiles (& $script:Phish)))['EM-035'].status | Should -Be 'pass'
        $r = (& $script:Judge 'email' (& $script:PhishFiles (& $script:Phish @{ EnableUnauthenticatedSender = $false; AuthenticationFailAction = 'NoAction' })))['EM-035']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'no question mark on senders that fail authentication; spoofed mail: NoAction'
    }

    It 'EM-036 wants impersonation quarantined, a threshold of three and nobody trusted past it' {
        (& $script:Judge 'email' (& $script:PhishFiles (& $script:Phish)))['EM-036'].status | Should -Be 'pass'
        $weak = & $script:Phish @{ PhishThresholdLevel = 1; TargetedUserProtectionAction = 'NoAction'; ExcludedDomains = @('partner.example') }
        $r = (& $script:Judge 'email' (& $script:PhishFiles $weak))['EM-036']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'phishing threshold 1 (at least 3); impersonated people: NoAction; 1 trusted domain skips impersonation protection'
        (& $script:Judge 'email' (& $script:PhishFiles $weak $true))['EM-036'].status | Should -Be 'pass' -Because 'the preset covers everyone'
        $files = & $script:PhishFiles $weak; $files.Remove('exo-04-preset-rules-mdo')
        $half = & $script:Judge 'email' $files
        $half['EM-036'].status | Should -Be 'notEvaluated'
        $half['EM-035'].status | Should -Be 'pass' -Because 'the spoof settings lean on the EOP preset rules only'
    }

    It 'EM-037 judges a custom quarantine policy by what it lets people do' {
        $of = { param($Quarantine, [string] $Action = 'Block')
            $f = @{
                'exo-05-mdo-global' = @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $true; AllowSafeDocsOpen = $false }
                'exo-05-mdo-safeattachments' = @(@{ Name = 'Attachments'; Enable = $true; Action = $Action; IsBuiltInProtection = $false; QuarantineTag = 'ContosoNoAccess' }, @{ Name = 'Built-In Protection Policy'; Enable = $true; Action = 'Block'; IsBuiltInProtection = $true; QuarantineTag = 'AdminOnlyAccessPolicy' })
            }
            if ($null -ne $Quarantine) { $f['exo-05-quarantine-policies'] = @($Quarantine) }
            (& $script:Judge 'email' $f)['EM-037'] }
        foreach ($set in @{ EndUserQuarantinePermissionsValue = 0 }, @{ EndUserQuarantinePermissionsValue = 128 }, @{ EndUserQuarantinePermissions = 'PermissionToViewHeader: True PermissionToDownload: False PermissionToRelease: False' }, @{ EndUserQuarantinePermissions = 'None' }) {
            (& $of (@{ Name = 'contosonoaccess' } + $set)).status | Should -Be 'pass' -Because ($set | ConvertTo-Json -Compress)
        }
        foreach ($set in @{ EndUserQuarantinePermissionsValue = 4 }, @{ EndUserQuarantinePermissionsValue = 27 }, @{ EndUserQuarantinePermissions = 'PermissionToDownload: False PermissionToRequestRelease: True' }, @{ EndUserQuarantinePermissions = 'Full' }) {
            $r = & $of (@{ Name = 'ContosoNoAccess' } + $set)
            $r.status | Should -Be 'fail' -Because ($set | ConvertTo-Json -Compress)
            $r.affected[0].detail | Should -Be 'held under ContosoNoAccess, which lets people act on what it holds'
        }
        (& $of $null).status | Should -Be 'notEvaluated' -Because 'the quarantine policies were not read'
        (& $of @{ Name = 'Another'; EndUserQuarantinePermissionsValue = 0 }).status | Should -Be 'notEvaluated'
        (& $of @{ Name = 'ContosoNoAccess' }).status | Should -Be 'notEvaluated'
        (& $of $null 'Allow').status | Should -Be 'fail' -Because 'an attachment let through is a finding whatever the quarantine policy allows'
    }

    It 'EM-037 wants Safe Attachments to block a file, hold it for an administrator, and Safe Documents to allow no click-through' {
        $builtInPolicy = @{ Name = 'Built-In Protection Policy'; Enable = $true; Action = 'Block'; IsBuiltInProtection = $true; QuarantineTag = 'AdminOnlyAccessPolicy' }
        $files = { param([string] $Action = 'Block', [bool] $ClickThrough = $false, [hashtable] $BuiltIn = @{}, [string] $Tag = 'AdminOnlyAccessPolicy') @{ 'exo-05-mdo-safeattachments' = @(@{ Name = 'Attachments'; Enable = $true; Action = $Action; IsBuiltInProtection = $false; QuarantineTag = $Tag }, ($builtInPolicy.Clone() | ForEach-Object { $c = $_; foreach ($k in @($BuiltIn.get_Keys())) { $c[$k] = $BuiltIn[$k] }; $c })); 'exo-05-mdo-global' = @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $true; AllowSafeDocsOpen = $ClickThrough } } }
        (& $script:Judge 'email' (& $files))['EM-037'].status | Should -Be 'pass'
        (& $script:Judge 'email' (& $files 'DynamicDelivery'))['EM-037'].status | Should -Be 'fail' -Because 'Microsoft''s page has Block in every column'
        foreach ($case in @(@{ Enable = $false }, 'the policy is off'), @(@{ Action = 'DynamicDelivery' }, 'an attachment it cannot clear: DynamicDelivery'), @(@{ QuarantineTag = 'DefaultFullAccessPolicy' }, 'held under DefaultFullAccessPolicy, which lets people act on what it holds')) {
            $b = (& $script:Judge 'email' (& $files 'Block' $false $case[0]))['EM-037']
            $b.status | Should -Be 'fail' -Because 'the built-in policy covers everyone no other policy does'
            @($b.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @("Built-In Protection Policy: $($case[1])")
        }
        (& $script:Judge 'email' (& $files 'Block' $false @{} 'DefaultFullAccessPolicy'))['EM-037'].status | Should -Be 'fail'
        $alone = & $files; $alone['exo-05-mdo-safeattachments'] = @($alone['exo-05-mdo-safeattachments'][0])
        $gone = (& $script:Judge 'email' $alone)['EM-037']
        $gone.status | Should -Be 'fail'
        $gone.affected[0].name | Should -Be 'Built-in protection'
        foreach ($property in 'Enable', 'Action', 'IsBuiltInProtection', 'QuarantineTag') {
            $part = & $files; $part['exo-05-mdo-safeattachments'][0].Remove($property)
            (& $script:Judge 'email' $part)['EM-037'].status | Should -Be 'notEvaluated' -Because "$property did not come back"
        }
        $blank = (& $script:Judge 'email' (& $files 'Block' $false @{} ''))['EM-037']
        $blank.status | Should -Be 'notEvaluated' -Because 'a blank quarantine policy does not say who may release the message'
        $offBlank = & $files 'Block' $false @{ Enable = $false; QuarantineTag = '' }
        (& $script:Judge 'email' $offBlank)['EM-037'].status | Should -Be 'fail' -Because 'a policy that is off holds nothing, so its blank quarantine policy does not hide that it is off'
        $offNull = & $files; $offNull['exo-05-mdo-safeattachments'][0].Enable = $false; $offNull['exo-05-mdo-safeattachments'][0].QuarantineTag = $null
        (& $script:Judge 'email' $offNull)['EM-037'].status | Should -Be 'fail'
        $r = (& $script:Judge 'email' (& $files 'Allow' $true))['EM-037']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Attachments: an attachment it cannot clear: Allow', 'Safe Documents: people can leave Protected View for a file Safe Documents flagged')
        $none = (& $script:Judge 'email' @{ 'exo-05-mdo-safeattachments' = @(); 'exo-05-mdo-global' = @{ EnableSafeDocs = $false } })['EM-037']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'EM-005 comes first'
    }

    It 'EM-049 asks for every part of Teams protection, in every Safe Links policy (41114)' {
        $make = { @{
                'exo-05-mdo-global' = @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $true; AllowSafeDocsOpen = $false }
                'exo-05-mdo-safelinks' = @(@{ Name = 'Staff'; IsBuiltInProtection = $false; EnableSafeLinksForTeams = $true }, @{ Name = 'Built-In Protection Policy'; IsBuiltInProtection = $true; EnableSafeLinksForTeams = $true })
                'exo-05-teams-protection' = @(@{ Name = 'Teams Protection Policy'; ZapEnabled = $true }); 'exo-13-report-submission' = @(@{ ReportChatMessageEnabled = $true })
            } }
        $of = { param($Files) (& $script:Judge 'email' $Files)['EM-049'] }
        (& $of (& $make)).status | Should -Be 'pass'
        $cases = [ordered]@{
            'Safe Attachments for SharePoint, OneDrive and Teams' = { param($f) $f['exo-05-mdo-global'].EnableATPForSPOTeamsODB = $false }
            'Teams Protection Policy' = { param($f) $f['exo-05-teams-protection'][0].ZapEnabled = $false }
            'Staff' = { param($f) $f['exo-05-mdo-safelinks'][0].EnableSafeLinksForTeams = $false }
            'Built-In Protection Policy' = { param($f) $f['exo-05-mdo-safelinks'][1].EnableSafeLinksForTeams = $false }
            'User reported settings' = { param($f) $f['exo-13-report-submission'][0].ReportChatMessageEnabled = $false }
        }
        foreach ($name in @($cases.get_Keys())) { $f = & $make; & $cases[$name] $f; $r = & $of $f; $r.status | Should -Be 'fail' -Because $name; @($r.affected.name) | Should -Be @($name) }
        $missing = @(
            { param($f) $f['exo-05-mdo-global'].Remove('EnableATPForSPOTeamsODB') }, { param($f) $f['exo-05-teams-protection'][0].Remove('ZapEnabled') }, { param($f) $f['exo-05-teams-protection'] = @() }
            { param($f) $f['exo-05-teams-protection'] += @{ Name = 'Second'; ZapEnabled = $true } }, { param($f) $f['exo-05-mdo-safelinks'][1].Remove('EnableSafeLinksForTeams') }, { param($f) $f['exo-05-mdo-safelinks'][0].Remove('IsBuiltInProtection') }
            { param($f) $f['exo-05-mdo-safelinks'] = @($f['exo-05-mdo-safelinks'][0]) }, { param($f) $f['exo-05-mdo-safelinks'] = @() }, { param($f) $f['exo-13-report-submission'] = @() }, { param($f) $f['exo-13-report-submission'][0].Remove('ReportChatMessageEnabled') }
            { param($f) $f.Remove('exo-05-teams-protection') }, { param($f) $f.Remove('exo-13-report-submission') }, { param($f) $f.Remove('exo-05-mdo-global') }, { param($f) $f.Remove('exo-05-mdo-safelinks') }
        )
        foreach ($m in $missing) { $f = & $make; & $m $f; (& $of $f).status | Should -Be 'notEvaluated' -Because "$m" }
        $f = & $make; $f['exo-05-teams-protection'][0].ZapEnabled = $false; $f['exo-13-report-submission'] = @()
        (& $of $f).status | Should -Be 'fail' -Because 'a part that is off is a finding whatever else was not read'
    }

    It 'EM-038 fails on an enabled rule that skips Safe Attachments or Safe Links' {
        $rule = { param([string] $State = 'Enabled', $Header = 'X-MS-Exchange-Organization-SkipSafeLinksProcessing') @{ 'exo-03-transport-rules' = @(@{ Name = 'Scanner'; State = $State; Priority = 0; SetSCL = $null; SetHeaderName = $Header; SetHeaderValue = '1'; SenderIpRanges = @(); HeaderContainsMessageHeader = $null; FromScope = 'NotInOrganization' }) } }
        $r = (& $script:Judge 'email' (& $rule))['EM-038']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'sets X-MS-Exchange-Organization-SkipSafeLinksProcessing'
        (& $script:Judge 'email' (& $rule 'Disabled'))['EM-038'].status | Should -Be 'pass'
        (& $script:Judge 'email' (& $rule 'Enabled' 'X-Disclaimer'))['EM-038'].status | Should -Be 'pass'
        $old = (& $script:Judge 'email' @{ 'exo-03-transport-rules' = @(@{ Name = 'Scanner'; State = 'Enabled'; SetSCL = $null; SenderIpRanges = @() }) })['EM-038']
        $old.status | Should -Be 'notEvaluated'
        $old.reason | Should -Match 'collected before TenantKeep read the headers a rule sets'
    }

    It 'EM-030 also fails a Safe Links policy that leaves mail between colleagues unchecked' {
        $policy = & $script:SafeLinks 'Standard' $true; $policy['EnableForInternalSenders'] = $false
        $r = (& $script:Judge 'email' @{ 'exo-05-mdo-safelinks' = @($policy) })['EM-030']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'mail between colleagues checked False'
    }
}

Describe 'Conditional Access detail (catalog 2026.11.3)' {
    BeforeAll {
        # The sample snapshot with its policies changed: the scriptblock gets them by id.
        $script:Policies = {
            param([scriptblock] $Change)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
            $path = Join-Path $dir 'policies.json'
            $policies = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 30
            $byId = @{}; foreach ($policy in $policies) { $byId[$policy.id] = $policy }
            if ($Change) { & $Change $byId }
            ConvertTo-Json -InputObject @($policies) -Depth 30 | Set-Content -LiteralPath $path
            '{ "version": 1, "licenses": ["E5", "P1", "P2"] }' | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain ca -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
    }

    It 'CA-018 wants authentication transfer blocked for everyone, and needs a snapshot that carries the flows' {
        (& $script:Policies $null)['CA-018'].status | Should -Be 'fail'
        $blocked = & $script:Policies { param($p) $p['p-003'].conditions.clientAppTypes = @('all'); $p['p-003'].conditions.authenticationFlows = @{ transferMethods = 'deviceCodeFlow,authenticationTransfer' } }
        $blocked['CA-018'].status | Should -Be 'pass'
        $blocked['CA-016'].status | Should -Be 'pass'
        $bare = & $script:Policies { param($p) foreach ($policy in $p.Values) { $policy.conditions.Remove('authenticationFlows') } }
        $bare['CA-018'].status | Should -Be 'notEvaluated'
        $bare['CA-018'].reason | Should -Match 'carries no authentication flows'
    }

    It 'CA-019 and CA-020 name the policy with a retired grant, and the one that needs both risks at once' {
        $clean = & $script:Policies $null
        foreach ($id in 'CA-019', 'CA-020', 'CA-024') { $clean[$id].status | Should -Be 'pass' -Because $id }
        $r = & $script:Policies { param($p) $p['p-005'].grantControls.builtInControls = @('compliantDevice', 'approvedApplication'); $p['p-002'].conditions.signInRiskLevels = @('high'); $p['p-002'].conditions.userRiskLevels = @('high') }
        $r['CA-019'].status | Should -Be 'fail'
        @($r['CA-019'].affected.id) | Should -Be @('p-005')
        $r['CA-019'].affected[0].detail | Should -Match 'still enforced' -Because 'Microsoft keeps enforcing it while the policy is enabled (2026-05-29)'
        $r['CA-020'].status | Should -Be 'fail'
        @($r['CA-020'].affected.id) | Should -Be @('p-002')
    }

    It 'CA-019 says the policies with the retired grant are still enforced, and asks for nothing Microsoft no longer lets an admin do' {
        $check = InModuleScope TenantKeep.Posture { @((Import-PostureCheckCatalog).checks | Where-Object { $_.id -eq 'CA-019' })[0] }
        $check | Should -Not -BeNullOrEmpty
        "$($check.narrative)" | Should -Match 'still enforced' -Because 'existing policies are enforced as long as they are enabled (Migrate approved client app, 2026-05-29)'
        "$($check.narrative)" | Should -Not -Match 'no longer enforces'
        "$($check.narrative)" | Should -Match 'Require approved client app or Require app protection policy' -Because 'the step Microsoft documents is quoted, with the date of the page'
        "$($check.narrative)" | Should -Match '2026-05-29'
        "$($check.narrative)" | Should -Match 'CA-029' -Because 'that check judges a policy on the step'
        $advice = "$($check.remediation)"
        $advice | Should -Match 'new policy' -Because 'a policy with the grant can be turned off or deleted, and not edited'
        $advice | Should -Not -Match 'tick both|Replace Require approved'
    }

    It 'CA-021 passes on a block for every platform but the named ones' {
        (& $script:Policies $null)['CA-021'].status | Should -Be 'fail'
        (& $script:Policies { param($p) $p['p-003'].conditions.clientAppTypes = @('all'); $p['p-003'].conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('windows', 'macOS', 'iOS', 'android') } })['CA-021'].status | Should -Be 'pass'
        (& $script:Policies { param($p) $p['p-003'].conditions.clientAppTypes = @('all'); $p['p-003'].conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @() } })['CA-021'].status | Should -Be 'fail' -Because 'a block with no platform excluded blocks everything and is not this control'
    }

    It 'CA-022 wants both session controls on a policy for unmanaged devices' {
        $unmanaged = { param($p, [bool] $Frequency, [string[]] $Places = @()) $p['p-002'].conditions.locations = @{ includeLocations = @('All'); excludeLocations = $Places }; $p['p-002'].conditions.devices = @{ deviceFilter = @{ mode = 'include'; rule = 'device.isCompliant -ne True' } }; $p['p-002'].sessionControls = @{ persistentBrowser = @{ isEnabled = $true; mode = 'never' }; signInFrequency = @{ isEnabled = $Frequency; value = 8; type = 'hours' } } }
        (& $script:Policies { param($p) & $unmanaged $p $true })['CA-022'].status | Should -Be 'pass'
        (& $script:Policies { param($p) & $unmanaged $p $true @('AllTrusted') })['CA-022'].status | Should -Be 'fail' -Because 'no session ends in the trusted locations'
        (& $script:Policies { param($p) & $unmanaged $p $false })['CA-022'].status | Should -Be 'fail' -Because 'the session never persists but is never asked to sign in again either'
        (& $script:Policies $null)['CA-022'].status | Should -Be 'fail' -Because 'the sample''s only device filter is about ownership'
    }

    It 'CA-023 looks for app enforced restrictions on Office 365 for everyone' {
        (& $script:Policies $null)['CA-023'].status | Should -Be 'fail'
        (& $script:Policies { param($p) $p['p-002'].sessionControls = @{ applicationEnforcedRestrictions = @{ isEnabled = $true } } })['CA-023'].status | Should -Be 'pass'
    }

    It 'CA-024 names an enabled policy that targets nothing' {
        $r = (& $script:Policies { param($p) $p['p-003'].conditions.applications.includeApplications = @() })['CA-024']
        $r.status | Should -Be 'fail'
        @($r.affected.id) | Should -Be @('p-003')
    }
}

Describe 'MSOnline, BitLocker keys and passkey attestation (catalog 2026.11.3)' {
    It 'ID-040 and ID-041 each read one switch of the authorization policy' {
        $good = & $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ blockMsolPowerShell = $true } @{ allowedToReadBitlockerKeysForOwnedDevice = $false }))
        foreach ($id in 'ID-040', 'ID-041') { $good[$id].status | Should -Be 'pass' -Because $id }
        $bad = & $script:Judge 'identity' (& $script:Identity (& $script:Authz @{ blockMsolPowerShell = $false } @{ allowedToReadBitlockerKeysForOwnedDevice = $true }))
        foreach ($id in 'ID-040', 'ID-041') { $bad[$id].status | Should -Be 'fail' -Because $id }
        $silent = & $script:Judge 'identity' (& $script:Identity (& $script:Authz))
        foreach ($id in 'ID-040', 'ID-041') { $silent[$id].status | Should -Be 'notEvaluated' -Because "${id}: a switch the policy did not send is not a pass" }
    }

    It 'AU-011 judges attestation only where passkeys are on' {
        $policy = { param([hashtable] $Fido) @{ '02-authentication-methods-policy' = @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = @((@{ id = 'Fido2'; includeTargets = @(@{ id = 'all_users' }); keyRestrictions = @{ isEnforced = $false } } + $Fido)) } } }
        (& $script:Judge 'auth' (& $policy @{ state = 'enabled'; isAttestationEnforced = $true }))['AU-011'].status | Should -Be 'pass'
        (& $script:Judge 'auth' (& $policy @{ state = 'enabled'; isAttestationEnforced = $false }))['AU-011'].status | Should -Be 'fail'
        (& $script:Judge 'auth' (& $policy @{ state = 'disabled'; isAttestationEnforced = $false }))['AU-011'].reason | Should -Match 'AU-003 comes first'
        (& $script:Judge 'auth' (& $policy @{ state = 'enabled' }))['AU-011'].status | Should -Be 'notEvaluated'
    }
}

Describe 'Azure firewall and WAF policies (catalog 2026.11.3)' {
    BeforeAll {
        $script:Azure = {
            param([System.Collections.IDictionary] $Files)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            # A subscription row as a collection saves it.
            ConvertTo-Json -InputObject @(@{ SubscriptionId = 'sub-1'; Name = 'Prod'; State = 'Enabled'; ManagementGroupChain = 'Landing zones / Tenant Root Group'; ManagementGroupNames = @('lz', 'root'); AtTenantRoot = $false; DetailRead = $true }) -Depth 4 | Set-Content (Join-Path $dir 'az-01-subscriptions.json')
            foreach ($name in $Files.Keys) { ConvertTo-Json -InputObject @($Files[$name]) -Depth 6 | Set-Content (Join-Path $dir "$name.json") }
            '{ "version": 1, "azure": "workloads", "licenses": ["E5", "P1", "P2"] }' | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain azure -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
    }

    It 'does not apply, with the reason, to a tenant that has none of the resource' {
        $none = & $script:Azure @{ 'az-18-firewall-policies' = @(); 'az-19-waf-policies' = @() }
        $none['AZ-031'].reason | Should -Be 'No Azure Firewall policy (Standard or Premium) in the subscriptions.'
        $none['AZ-032'].reason | Should -Match 'No Azure Firewall Premium policy'
        foreach ($id in 'AZ-033', 'AZ-034') { $none[$id].reason | Should -Be 'No Application Gateway WAF policy in use in the subscriptions. A policy on an Application Gateway for Containers is not judged.' -Because $id }
        foreach ($id in 'AZ-035', 'AZ-036') { $none[$id].reason | Should -Be 'No Front Door WAF policy in use in the subscriptions.' -Because $id }
        foreach ($id in 'AZ-031', 'AZ-032', 'AZ-033', 'AZ-034', 'AZ-035', 'AZ-036') { $none[$id].status | Should -Be 'notApplicable' -Because "${id}: nothing to protect is not a pass, and a list read whole with none in it is no missing data" }
    }

    It 'says the files were not collected when an older Azure collection has none of them' {
        $old = & $script:Azure @{}
        $old['AZ-031'].reason | Should -Match 'az-18-firewall-policies\.json was not collected'
        $old['AZ-035'].reason | Should -Match 'az-19-waf-policies\.json was not collected'
    }

    It 'judges a Standard firewall policy on threat intelligence alone, and fails a Standard Front Door policy for the rules it cannot run' {
        $r = & $script:Azure @{
            'az-18-firewall-policies' = @(@{ Name = 'fw'; SubscriptionId = 'sub-1'; Tier = 'Standard'; ThreatIntelMode = 'Deny'; IdpsMode = ''; TlsInspection = $false; Firewalls = 1 })
            'az-19-waf-policies'      = @(@{ Kind = 'FrontDoor'; Name = 'fd-standard'; SubscriptionId = 'sub-1'; Sku = 'Standard_AzureFrontDoor'; Attached = 1; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true; DefaultRuleSet = $true; BotRuleSet = $false; HttpDdosRuleSet = $true; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1 })
        }
        $r['AZ-031'].status | Should -Be 'pass' -Because 'intrusion detection is a Premium feature and is not held against a Standard policy'
        $r['AZ-032'].status | Should -Be 'notApplicable' -Because 'TLS inspection is a Premium feature and there is no Premium policy'
        $r['AZ-035'].status | Should -Be 'fail' -Because 'Standard cannot run the default rules, whatever the policy lists'
        $r['AZ-036'].status | Should -Be 'fail' -Because 'the bot rule set and the challenges come with Front Door Premium only'
    }
}

Describe 'Microsoft Sentinel configuration (catalog 2026.11.3)' {
    BeforeAll {
        $script:SentinelIds = 'AZ-039', 'AZ-040', 'AZ-041', 'AZ-042', 'AZ-043', 'AZ-044', 'AZ-045', 'AZ-046', 'AZ-047', 'AZ-048', 'AZ-049', 'AZ-050'
        # A workspace set up the way every check asks, as the collector saves it; a test changes what it is about.
        $script:Workspace = {
            param([System.Collections.IDictionary] $Change = @{})
            $row = [ordered]@{
                Workspace = 'law-soc'; SubscriptionId = 'sub-1'; RulesEnabled = 14; RuleKinds = 'Fusion, MicrosoftSecurityIncidentCreation, Scheduled'; AutomationActive = 2; PlaybookRules = 1; PlaybooksOff = 0
                Watchlists = 1; ActiveWatchlists = 1; Ueba = 'on'; UebaSources = 'AuditLogs, SigninLogs'; ThreatIntelConnectors = 'MicrosoftThreatIntelligence'; ThreatIndicators = 5200; HealthLogs = 'on'
                RetentionDays = 90; TableRetention = 'SigninLogs=365; AuditLogs=730; SecurityAlert=365'; TablePlans = 'SigninLogs=Analytics; AuditLogs=Analytics; SecurityAlert=Analytics'
                HuntingQueries = 3; Bookmarks = 2; Workbooks = 2; CollectionRules = 1; Solutions = 'Microsoft Entra ID; Microsoft Defender XDR'; NotRead = ''
            }
            foreach ($key in $Change.Keys) { $row[$key] = $Change[$key] }
            $row
        }
        $script:Sentinel = { param([object[]] $Rows) & $script:Azure @{ 'az-22-sentinel-settings' = @($Rows) } }
    }

    It 'passes every check on a workspace that detects, responds, keeps its logs and watches itself' {
        $r = & $script:Sentinel @(& $script:Workspace)
        foreach ($id in $script:SentinelIds) { $r[$id].status | Should -Be 'pass' -Because "$id $($r[$id].reason)" }
    }

    It 'has no answer where no Sentinel workspace is listed and whether Sentinel is on was not read, and says the file is missing for an older collection' {
        $none = & $script:Azure @{ 'az-22-sentinel-settings' = @() }
        foreach ($id in $script:SentinelIds) {
            $none[$id].status | Should -Be 'notEvaluated' -Because "${id}: no workspace listed is not a pass, and without az-15-sentinel it is not known that there is none"
            $none[$id].reason | Should -Match '^No Microsoft Sentinel workspace is listed in the subscriptions, but whether Sentinel is on'
        }
        $old = & $script:Azure @{}
        foreach ($id in $script:SentinelIds) { $old[$id].reason | Should -Match 'az-22-sentinel-settings\.json was not collected' -Because $id }
    }

    It 'fails each check on the setting it is about' {
        (& $script:Sentinel @(& $script:Workspace @{ RulesEnabled = 1; RuleKinds = 'Fusion' }))['AZ-039'].status | Should -Be 'fail' -Because 'Fusion is on by default and detects little alone'
        (& $script:Sentinel @(& $script:Workspace @{ RulesEnabled = 0; RuleKinds = '' }))['AZ-039'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ AutomationActive = 0; PlaybookRules = 0 }))['AZ-040'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ PlaybookRules = 0 }))['AZ-041'].status | Should -Be 'fail' -Because 'no automation rule runs a playbook'
        $off = & $script:Sentinel @(& $script:Workspace @{ PlaybookRules = 2; PlaybooksOff = 1 })
        $off['AZ-041'].status | Should -Be 'fail' -Because 'a rule that runs a playbook that is off runs nothing'
        @($off['AZ-041'].affected)[0].detail | Should -Match '1 playbook'
        $ueba = & $script:Sentinel @(& $script:Workspace @{ Ueba = 'off'; UebaSources = '' })
        $ueba['AZ-042'].status | Should -Be 'fail'
        @($ueba['AZ-042'].affected)[0].detail | Should -Be 'off'
        @((& $script:Sentinel @(& $script:Workspace @{ UebaSources = '' }))['AZ-042'].affected)[0].detail | Should -Be 'on, with no data source chosen'
        (& $script:Sentinel @(& $script:Workspace @{ ThreatIndicators = 0 }))['AZ-043'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ HealthLogs = 'off' }))['AZ-044'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ Watchlists = 0; ActiveWatchlists = 0 }))['AZ-046'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ Watchlists = 2; ActiveWatchlists = 0 }))['AZ-046'].status | Should -Be 'fail' -Because 'a watchlist marked deleted is none (Zero Trust 41208)'
        $before = & $script:Workspace; $before.Remove('ActiveWatchlists')
        $old = (& $script:Sentinel @(, $before))['AZ-046']
        $old.status | Should -Be 'notEvaluated' -Because 'the one watchlist counted could be a deleted one'
        $old.reason | Should -Match 'deleted'
        $before.Watchlists = 0
        (& $script:Sentinel @(, $before))['AZ-046'].status | Should -Be 'fail' -Because 'with none listed, none is active'
        (& $script:Sentinel @(& $script:Workspace @{ HuntingQueries = 0; Bookmarks = 0 }))['AZ-047'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ HuntingQueries = 0; Bookmarks = 4 }))['AZ-047'].status | Should -Be 'pass' -Because 'a bookmark is what a hunt leaves'
        # Saved hunting queries alone could be the ones the installed solutions brought, which the evidence cannot
        # tell from the team's own: no answer, never a pass, and not a fail either.
        $queries = (& $script:Sentinel @(& $script:Workspace @{ HuntingQueries = 12; Bookmarks = 0 }))['AZ-047']
        $queries.status | Should -Be 'notEvaluated'
        $queries.reason | Should -Match 'solutions'
        # No bookmark, and how many saved queries there are was not read: the same no answer, never a fail.
        $unsaid = (& $script:Sentinel @(& $script:Workspace @{ HuntingQueries = $null; Bookmarks = 0 }))['AZ-047']
        $unsaid.status | Should -Be 'notEvaluated'
        $unsaid.reason | Should -Match 'does not say how many saved hunting queries 1 workspace'
        (& $script:Sentinel @(& $script:Workspace @{ HuntingQueries = $null; Bookmarks = 4 }))['AZ-047'].status | Should -Be 'pass' -Because 'a bookmark answers it'
        (& $script:Sentinel @(& $script:Workspace @{ Workbooks = 0 }))['AZ-048'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ CollectionRules = 0 }))['AZ-049'].status | Should -Be 'fail'
        $plan = & $script:Sentinel @(& $script:Workspace @{ TablePlans = 'SigninLogs=Basic; AuditLogs=Analytics' })
        $plan['AZ-050'].status | Should -Be 'fail'
        @($plan['AZ-050'].affected)[0].detail | Should -Be 'SigninLogs on Basic'
    }

    It 'AZ-045 asks for 90 days to hand and a year in total, and a profile can ask for more' {
        $short = & $script:Sentinel @(& $script:Workspace @{ RetentionDays = 30; TableRetention = 'SigninLogs=90; AuditLogs=365' })
        $short['AZ-045'].status | Should -Be 'fail'
        @($short['AZ-045'].affected)[0].detail | Should -Be 'to hand for 30 days; kept in total: SigninLogs 90 days'
        (& $script:Sentinel @(& $script:Workspace @{ TableRetention = 'SigninLogs=364' }))['AZ-045'].status | Should -Be 'fail'
        (& $script:Sentinel @(& $script:Workspace @{ TableRetention = '' }))['AZ-045'].status | Should -Be 'pass' -Because 'only the tables the workspace has are judged'
    }

    It 'asks "one workspace" of some checks and "every workspace" of others' {
        $two = & $script:Sentinel @((& $script:Workspace), (& $script:Workspace @{ Workspace = 'law-dev'; RulesEnabled = 0; RuleKinds = ''; AutomationActive = 0; PlaybookRules = 0; Watchlists = 0; ActiveWatchlists = 0; ThreatIndicators = 0; HealthLogs = 'off'; HuntingQueries = 0; Bookmarks = 0; Ueba = 'off'; UebaSources = ''; Workbooks = 0; CollectionRules = 0; RetentionDays = 30 }))
        foreach ($id in 'AZ-039', 'AZ-040', 'AZ-041', 'AZ-043', 'AZ-044', 'AZ-046', 'AZ-047') { $two[$id].status | Should -Be 'pass' -Because "${id}: one workspace that does it is enough" }
        foreach ($id in 'AZ-042', 'AZ-045', 'AZ-048', 'AZ-049') {
            $two[$id].status | Should -Be 'fail' -Because "${id}: every workspace is asked"
            @($two[$id].affected).name | Should -Be @('law-dev')
        }
    }

    It 'has no answer for a part that could not be read, and never reads it as zero' {
        $unread = & $script:Sentinel @(& $script:Workspace @{ RulesEnabled = $null; RuleKinds = $null; Ueba = $null; UebaSources = $null; PlaybooksOff = $null; RetentionDays = $null; TableRetention = $null; TablePlans = $null; NotRead = 'analytics rules, UEBA, retention' })
        foreach ($id in 'AZ-039', 'AZ-041', 'AZ-042', 'AZ-045', 'AZ-050') { $unread[$id].status | Should -Be 'notEvaluated' -Because "${id}: $($unread[$id].reason)" }
        $unread['AZ-040'].status | Should -Be 'pass' -Because 'the automation rules were read'
        # One workspace read and failing is an answer, whatever the other could not say.
        $mixed = & $script:Sentinel @((& $script:Workspace @{ Ueba = 'off'; UebaSources = '' }), (& $script:Workspace @{ Workspace = 'law-2'; Ueba = $null; UebaSources = $null; NotRead = 'UEBA' }))
        $mixed['AZ-042'].status | Should -Be 'fail'
        # One workspace read and passing settles a "one workspace" check; none passing with one unread does not.
        $one = & $script:Sentinel @((& $script:Workspace @{ Watchlists = 0; ActiveWatchlists = 0 }), (& $script:Workspace @{ Workspace = 'law-2'; Watchlists = $null; ActiveWatchlists = $null; NotRead = 'watchlists' }))
        $one['AZ-046'].status | Should -Be 'notEvaluated'
    }
}

Describe 'Passkey settings, Authenticator codes, guest sessions and workload identities (catalog 2026.11.3)' {
    BeforeAll {
        $script:Methods = {
            param([hashtable] $Fido, [hashtable] $Authenticator = @{ state = 'enabled'; isSoftwareOathEnabled = $false })
            $fidoConfig = @{ id = 'Fido2'; includeTargets = @(@{ id = 'all_users' }) }; foreach ($key in $Fido.Keys) { $fidoConfig[$key] = $Fido[$key] }
            $authConfig = @{ id = 'MicrosoftAuthenticator'; includeTargets = @(@{ id = 'all_users' }) }; foreach ($key in $Authenticator.Keys) { $authConfig[$key] = $Authenticator[$key] }
            & $script:Judge 'auth' @{ '02-authentication-methods-policy' = @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = @($fidoConfig, $authConfig) } }
        }
        # Conditional Access policies as Graph sends them, judged with the Workload Identities licence in the profile.
        $script:Raw = {
            param([object[]] $Add)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
            $path = Join-Path $dir 'policies.json'
            $policies = @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 30) + @($Add | Where-Object { $_ })
            ConvertTo-Json -InputObject @($policies) -Depth 30 | Set-Content -LiteralPath $path
            '{ "version": 1, "licenses": ["E5", "P1", "P2", "WorkloadID"] }' | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain ca -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
        $script:Policy = { param([string] $Name, [hashtable] $Conditions, [hashtable] $Grant, [hashtable] $Session) @{ id = [guid]::NewGuid().ToString(); displayName = $Name; state = 'enabled'; conditions = $Conditions; grantControls = $Grant; sessionControls = $Session } }
    }

    It 'AU-012 and AU-013 judge self-service set up and the list of accepted keys, only where passkeys are on' {
        $good = & $script:Methods @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $true; enforcementType = 'allow'; aaGuids = @('90a3ccdf-635c-4729-a248-9b709135078f', 'de1e552d-db1d-4423-a619-566b625cdc84') } }
        $good['AU-012'].status | Should -Be 'pass'
        $good['AU-013'].status | Should -Be 'pass'
        $good['AU-013'].observed.fido2RestrictedKeys | Should -Be 2 -Because 'how many kinds of key are named is kept, not which'
        $bad = & $script:Methods @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $false; keyRestrictions = @{ isEnforced = $true; enforcementType = 'allow'; aaGuids = @() } }
        $bad['AU-012'].status | Should -Be 'fail'
        $bad['AU-013'].status | Should -Be 'fail' -Because 'restrictions that name no key restrict nothing'
        (& $script:Methods @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $false; aaGuids = @('90a3ccdf-635c-4729-a248-9b709135078f') } })['AU-013'].status | Should -Be 'fail'
        $blockList = (& $script:Methods @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $true; enforcementType = 'block'; aaGuids = @('90a3ccdf-635c-4729-a248-9b709135078f') } })['AU-013']
        $blockList.status | Should -Be 'fail' -Because 'a list of keys refused lets every other key in'
        $unsaid = (& $script:Methods @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $true; aaGuids = @('90a3ccdf-635c-4729-a248-9b709135078f') } })['AU-013']
        $unsaid.status | Should -Be 'notEvaluated' -Because 'restrictions that do not say whether the list allows or refuses could be either'
        $unsaid.reason | Should -Match 'does not say whether the keys named are allowed or refused'
        $off = & $script:Methods @{ state = 'disabled' }
        foreach ($id in 'AU-012', 'AU-013') { $off[$id].reason | Should -Match 'AU-003 comes first' -Because $id }
        $silent = & $script:Methods @{ state = 'enabled' }
        foreach ($id in 'AU-012', 'AU-013') { $silent[$id].status | Should -Be 'notEvaluated' -Because "${id}: a setting the policy did not carry is not off" }
    }

    It 'AU-014 wants the Authenticator code off, and has no answer where the policy does not say' {
        $fido = @{ state = 'enabled'; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $false; aaGuids = @() } }
        (& $script:Methods $fido @{ state = 'enabled'; isSoftwareOathEnabled = $false })['AU-014'].status | Should -Be 'pass'
        (& $script:Methods $fido @{ state = 'enabled'; isSoftwareOathEnabled = $true })['AU-014'].status | Should -Be 'fail'
        (& $script:Methods $fido @{ state = 'enabled' })['AU-014'].status | Should -Be 'notEvaluated'
        (& $script:Methods $fido @{ state = 'disabled'; isSoftwareOathEnabled = $true })['AU-014'].reason | Should -Match 'not enabled'
    }

    It 'CA-025 wants a policy that reaches guests and ends their session within a day' {
        (& $script:Raw @())['CA-025'].status | Should -Be 'fail' -Because 'the sample snapshot has no guest session policy'
        $guests = @{ users = @{ includeUsers = @(); includeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'; externalTenants = @{ membershipKind = 'all' } } }; applications = @{ includeApplications = @('All') } }
        (& $script:Raw @(& $script:Policy 'Guests: 12 hours' $guests $null @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 12 } }))['CA-025'].status | Should -Be 'pass'
        (& $script:Raw @(& $script:Policy 'Guests: 1 day' $guests $null @{ signInFrequency = @{ isEnabled = $true; type = 'days'; value = 1 } }))['CA-025'].status | Should -Be 'pass'
        (& $script:Raw @(& $script:Policy 'Guests: 7 days' $guests $null @{ signInFrequency = @{ isEnabled = $true; type = 'days'; value = 7 } }))['CA-025'].status | Should -Be 'fail'
        (& $script:Raw @(& $script:Policy 'Guests: set and off' $guests $null @{ signInFrequency = @{ isEnabled = $false; type = 'hours'; value = 8 } }))['CA-025'].status | Should -Be 'fail'
        # A policy for everyone covers guests unless it leaves them out.
        $everyone = @{ users = @{ includeUsers = @('All'); excludeUsers = @() }; applications = @{ includeApplications = @('All') } }
        (& $script:Raw @(& $script:Policy 'Everyone: every time' $everyone $null @{ signInFrequency = @{ isEnabled = $true; frequencyInterval = 'everyTime' } }))['CA-025'].status | Should -Be 'pass'
        $notGuests = @{ users = @{ includeUsers = @('All'); excludeUsers = @('GuestsOrExternalUsers') }; applications = @{ includeApplications = @('All') } }
        (& $script:Raw @(& $script:Policy 'Members: 8 hours' $notGuests $null @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 8 } }))['CA-025'].status | Should -Be 'fail'
    }

    It 'CA-026 and CA-027 want a block for risky workload identities and one that names locations' {
        $none = & $script:Raw @()
        $none['CA-026'].status | Should -Be 'fail'
        $none['CA-027'].status | Should -Be 'fail'
        $risk = & $script:Policy 'Workloads: block risky' @{ clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }; servicePrincipalRiskLevels = @('high'); applications = @{ includeApplications = @('All') } } @{ builtInControls = @('block') } $null
        $place = & $script:Policy 'Workloads: known networks' @{ clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }; locations = @{ includeLocations = @('All'); excludeLocations = @('11111111-1111-1111-1111-111111111111') }; applications = @{ includeApplications = @('All') } } @{ builtInControls = @('block') } $null
        $both = & $script:Raw @($risk, $place)
        $both['CA-026'].status | Should -Be 'pass'
        $both['CA-027'].status | Should -Be 'pass'
        $only = & $script:Raw @($risk)
        $only['CA-026'].status | Should -Be 'pass'
        $only['CA-027'].status | Should -Be 'fail'
        # A policy for users that happens to look at risk is not a policy for workload identities.
        $users = & $script:Policy 'Users: risky' @{ users = @{ includeUsers = @('All') }; servicePrincipalRiskLevels = @('high'); applications = @{ includeApplications = @('All') } } @{ builtInControls = @('block') } $null
        (& $script:Raw @($users))['CA-026'].status | Should -Be 'fail'
    }

    It 'CA-027 counts only a policy that blocks every location but the named ones' {
        $workloads = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }
        $country = & $script:Policy 'Workloads: block one country' @{ clientApplications = $workloads; locations = @{ includeLocations = @('22222222-2222-2222-2222-222222222222') }; applications = @{ includeApplications = @('All') } } @{ builtInControls = @('block') } $null
        (& $script:Raw @($country))['CA-027'].status | Should -Be 'fail' -Because 'blocking one place leaves every other network open'
        $trusted = & $script:Policy 'Workloads: trusted only' @{ clientApplications = $workloads; locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') }; applications = @{ includeApplications = @('All') } } @{ builtInControls = @('block') } $null
        (& $script:Raw @($trusted))['CA-027'].status | Should -Be 'pass'
        $everywhere = & $script:Policy 'Workloads: block everywhere' @{ clientApplications = $workloads; locations = @{ includeLocations = @('All') }; applications = @{ includeApplications = @('All') } } @{ builtInControls = @('block') } $null
        (& $script:Raw @($everywhere))['CA-027'].status | Should -Be 'fail' -Because 'a block with no named location left out is not holding them to their networks'
    }

    It 'CA-010 counts a token protection policy that is enforced, not one in report-only' {
        $session = @{ secureSignInSession = @{ isEnabled = $true } }
        $scope = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000') }; clientAppTypes = @('mobileAppsAndDesktopClients'); platforms = @{ includePlatforms = @('windows') } }
        $on = & $script:Policy 'Token protection' $scope $null $session
        (& $script:Raw @($on))['CA-010'].status | Should -Be 'pass'
        $exchangeOnly = & $script:Policy 'Token protection: Exchange' @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('00000002-0000-0ff1-ce00-000000000000') }; clientAppTypes = @('mobileAppsAndDesktopClients'); platforms = @{ includePlatforms = @('windows') } } $null $session
        $r = (& $script:Raw @($exchangeOnly))['CA-010']
        $r.status | Should -Be 'fail' -Because 'Microsoft sets token protection up for Exchange Online and SharePoint Online together'
        $r.affected[0].detail | Should -Match 'does not name Exchange Online and SharePoint Online'
        $trial = & $script:Policy 'Token protection: trial' $scope $null $session; $trial.state = 'enabledForReportingButNotEnforced'
        (& $script:Raw @($trial))['CA-010'].status | Should -Be 'fail' -Because 'a policy in report-only protects no token'
    }

    It 'CA-026 and CA-027 need the Workload Identities licence, and say so without it' {
        $by = & $script:Policies $null
        foreach ($id in 'CA-026', 'CA-027') { $by[$id].status | Should -Be 'notApplicable' -Because 'not applicable since 2026-12-01: the tenant does not hold the licence'; $by[$id].reason | Should -Match 'WorkloadID' -Because $id }
    }
}

Describe 'The rest of the Defender Antivirus policy (catalog 2026.11.3)' {
    BeforeAll {
        # Settings catalog rows as the Intune collector saves them: one per setting of an assigned policy.
        $script:Av = {
            param([System.Collections.IDictionary] $Settings)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            $rows = @(foreach ($id in $Settings.Keys) {
                    $full = $(if ($id -like 'configuration_*') { "device_vendor_msft_defender_$id" } else { "device_vendor_msft_policy_config_defender_$id" })
                    $value = [string]$Settings[$id]
                    @{ PolicyId = 'p1'; PolicyName = 'Antivirus'; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; Platforms = 'windows10'; SettingDefinitionId = $full; Value = $(if ($value -match '^_') { "$full$value" } else { $value }) }
                })
            ConvertTo-Json -InputObject @($rows) -Depth 5 | Set-Content (Join-Path $dir '09-intune-policy-settings.json')
            ConvertTo-Json -InputObject @(@{ Id = 'p1'; Name = 'Antivirus'; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; SettingCount = 13; CreatedDateTime = '2026-01-10T09:00:00Z'; LastModifiedDateTime = '2026-10-01T09:00:00Z'; Assignments = 1; Targets = @('group') }) -Depth 5 | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
            '{ "version": 1, "licenses": ["Intune", "P1"], "platforms": ["windows"] }' | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
        $script:AvGood = {
            [ordered]@{
                allowarchivescanning = '_1'; allowemailscanning = '_1'; allowscriptscanning = '_1'; allowfullscanremovabledrivescanning = '_1'; allowscanningnetworkfiles = '_1'
                allowbehaviormonitoring = '_1'; realtimescandirection = '_0'; cloudblocklevel = '_2'; cloudextendedtimeout = '50'
                checkforsignaturesbeforerunningscan = '_1'; signatureupdateinterval = '4'; configuration_disablelocaladminmerge = '_1'; daystoretaincleanedmalware = '30'
            }
        }
        $script:AvIds = 'EP-026', 'EP-027', 'EP-028', 'EP-029', 'EP-030', 'EP-031'
    }

    It 'passes all six on a policy that sets every one of them' {
        $by = & $script:Av (& $script:AvGood)
        foreach ($id in $script:AvIds) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
    }

    It 'fails all six on a policy that sets none of them: a default is not enforced' {
        $by = & $script:Av @{ allowrealtimemonitoring = '_1' }
        foreach ($id in $script:AvIds) { $by[$id].status | Should -Be 'fail' -Because $id }
        @($by['EP-026'].affected).name | Should -Be @('archives', 'email', 'scripts', 'removable drives in a full scan', 'files on the network')
    }

    It 'EP-026 lists the scans no policy turns on' {
        $settings = & $script:AvGood; $settings.Remove('allowemailscanning'); $settings['allowscanningnetworkfiles'] = '_0'
        $by = & $script:Av $settings
        $by['EP-026'].status | Should -Be 'fail'
        @($by['EP-026'].affected).name | Should -Be @('email', 'files on the network')
    }

    It 'EP-027 wants both directions: incoming only is not enough' {
        $settings = & $script:AvGood; $settings['realtimescandirection'] = '_1'
        (& $script:Av $settings)['EP-027'].status | Should -Be 'fail'
        $settings = & $script:AvGood; $settings['allowbehaviormonitoring'] = '_0'
        (& $script:Av $settings)['EP-027'].status | Should -Be 'fail'
    }

    It 'EP-028 wants High or above and a timeout of at least 30 seconds' {
        foreach ($level in '_2', '_4', '_6') { $settings = & $script:AvGood; $settings['cloudblocklevel'] = $level; (& $script:Av $settings)['EP-028'].status | Should -Be 'pass' -Because $level }
        $settings = & $script:AvGood; $settings['cloudblocklevel'] = '_0'
        (& $script:Av $settings)['EP-028'].status | Should -Be 'fail' -Because 'the default level lets an unknown file run'
        $settings = & $script:AvGood; $settings['cloudextendedtimeout'] = '10'
        $short = & $script:Av $settings
        $short['EP-028'].status | Should -Be 'fail'
        $short['EP-028'].observed.avCloudTimeoutSeconds | Should -Be 10
    }

    It 'EP-029 wants an interval between one hour and the threshold, and the check before a scan' {
        $settings = & $script:AvGood; $settings['signatureupdateinterval'] = '8'
        (& $script:Av $settings)['EP-029'].status | Should -Be 'fail'
        $settings = & $script:AvGood; $settings['signatureupdateinterval'] = '1'
        (& $script:Av $settings)['EP-029'].status | Should -Be 'pass'
        $settings = & $script:AvGood; $settings.Remove('signatureupdateinterval')
        (& $script:Av $settings)['EP-029'].status | Should -Be 'fail' -Because 'no interval set leaves the daily default'
        $settings = & $script:AvGood; $settings['checkforsignaturesbeforerunningscan'] = '_0'
        (& $script:Av $settings)['EP-029'].status | Should -Be 'fail'
    }

    It 'EP-031 accepts the threshold or more, and zero, which keeps quarantined files until someone removes them' {
        $settings = & $script:AvGood; $settings['daystoretaincleanedmalware'] = '7'
        (& $script:Av $settings)['EP-031'].status | Should -Be 'fail'
        $settings = & $script:AvGood; $settings['daystoretaincleanedmalware'] = '90'
        (& $script:Av $settings)['EP-031'].status | Should -Be 'pass'
        $settings = & $script:AvGood; $settings['daystoretaincleanedmalware'] = '0'
        (& $script:Av $settings)['EP-031'].status | Should -Be 'pass'
    }

    It 'EP-030 fails when an assigned policy turns local admin merge back on, though another turns it off' {
        # Zero Trust 41119 fails a policy that sets Disable Local Admin Merge to No: the devices that get it keep the
        # exclusions their administrators add. One policy that sets Yes does not make up for it.
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $id = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'
        $row = { param([string] $Policy, [string] $Value) @{ PolicyId = $Policy; PolicyName = $Policy; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; Platforms = 'windows10'; SettingDefinitionId = $id; Value = "$id$Value" } }
        $policy = { param([string] $Policy) @{ Id = $Policy; Name = $Policy; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; SettingCount = 1; CreatedDateTime = '2026-01-10T09:00:00Z'; LastModifiedDateTime = '2026-10-01T09:00:00Z'; Assignments = 1; Targets = @('group') } }
        ConvertTo-Json -InputObject @((& $row 'p1' '_1'), (& $row 'p2' '_0')) -Depth 5 | Set-Content (Join-Path $dir '09-intune-policy-settings.json')
        ConvertTo-Json -InputObject @((& $policy 'p1'), (& $policy 'p2')) -Depth 5 | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
        '{ "version": 1, "licenses": ["Intune", "P1"], "platforms": ["windows"] }' | Set-Content (Join-Path $dir 'profile.json')
        $run = Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru
        $r = @($run.results | Where-Object { $_.id -eq 'EP-030' })[0]
        $r.status | Should -Be 'fail'
        @($r.affected).name | Should -Be @('p2') -Because 'the affected list names the policy that sets No, and not the one that sets Yes'
        $r.affected[0].detail | Should -Match 'Disable Local Admin Merge to No'
    }

    It 'says the settings were not collected when the file is missing' {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        '[]' | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
        '{ "version": 1, "licenses": ["Intune", "P1"], "platforms": ["windows"] }' | Set-Content (Join-Path $dir 'profile.json')
        $run = Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru
        foreach ($r in @($run.results | Where-Object { $_.id -in $script:AvIds })) { $r.status | Should -Be 'notEvaluated'; $r.reason | Should -Match '09-intune-policy-settings\.json' }
    }
}

Describe 'Application credentials, tenant restrictions and trusted locations (catalog 2026.11.3)' {
    BeforeAll {
        $script:App = { param([string] $Name, [int] $Secrets = 0, [int] $Certs = 0, [int] $LongestCertDays = 0) @{ Id = "id-$Name"; AppId = "app-$Name"; DisplayName = $Name; SignInAudience = 'AzureADMyOrg'; Secrets = $Secrets; Certs = $Certs; EarliestExpiry = '2029-01-01T00:00:00Z'; ExpiredCredentials = 0; LongestCertDays = $LongestCertDays } }
        $script:Sp = {
            param([string] $Name, [string] $Owner = 'own', [int] $Secrets = 0, [int] $Certs = 0, [bool] $AssignmentRequired = $false)
            $tenant = @{ own = '33333333-3333-3333-3333-333333333333'; microsoft = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'; vendor = '44444444-4444-4444-4444-444444444444' }[$Owner]
            $row = @{ Id = "sp-$Name"; AppId = "app-$Name"; DisplayName = $Name; AccountEnabled = $true; ServicePrincipalType = 'Application'; AppOwnerOrganizationId = $tenant; PreferredSingleSignOnMode = $null; SignInAudience = 'AzureADMultipleOrgs' }
            $row += @{ AppRoleAssignmentRequired = $AssignmentRequired; HomeTenantApp = ($Owner -eq 'own'); IsEnterpriseAppListed = $true; SamlCertExpiry = $null; HasExpiredCreds = $false; Secrets = $Secrets; Certs = $Certs; SigningCredentials = 0; OwnerCount = 1 }
            $row
        }
    }

    It 'ID-043 and ID-044 list app registrations with a secret, and with a certificate valid too long' {
        $by = & $script:Judge 'identity' @{ '10-app-registrations' = @((& $script:App 'Clean' 0 1 180), (& $script:App 'Old sync' 2 0 0), (& $script:App 'Portal' 0 1 730)) }
        $by['ID-043'].status | Should -Be 'fail'
        @($by['ID-043'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Old sync: 2 client secrets')
        $by['ID-044'].status | Should -Be 'fail'
        @($by['ID-044'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Portal: a certificate valid for 730 days (limit 180)')
        $good = & $script:Judge 'identity' @{ '10-app-registrations' = @((& $script:App 'Clean' 0 1 180)) }
        $good['ID-043'].status | Should -Be 'pass'
        $good['ID-044'].status | Should -Be 'pass' -Because '180 days is the limit, not past it'
        # Evidence from before the lifetime was saved has an answer for secrets and none for certificates.
        $old = & $script:Judge 'identity' @{ '10-app-registrations' = @(@{ DisplayName = 'Old sync'; AppId = 'a1'; Secrets = 1; Certs = 1; EarliestExpiry = '2029-01-01T00:00:00Z'; ExpiredCredentials = 0 }) }
        $old['ID-043'].status | Should -Be 'fail'
        $old['ID-044'].status | Should -Be 'notEvaluated'
        $old['ID-044'].reason | Should -Match 'before certificate lifetimes were saved'
        # One registration Graph sent without its certificates: no pass on the others, and what was found stands.
        $unsent = @{ DisplayName = 'Unsent'; AppId = 'a2'; Secrets = 0; SignInAudience = 'AzureADMyOrg' }
        $some = (& $script:Judge 'identity' @{ '10-app-registrations' = @((& $script:App 'Clean' 0 1 180), $unsent) })['ID-044']
        $some.status | Should -Be 'notEvaluated'
        $some.reason | Should -Match '1 app registration does not say how long its certificates are valid'
        $found = (& $script:Judge 'identity' @{ '10-app-registrations' = @((& $script:App 'Portal' 0 1 730), $unsent) })['ID-044']
        $found.status | Should -Be 'fail'
        ($found | ConvertTo-Json -Depth 8) | Should -Match '1 app registration does not say how long its certificates are valid'
    }

    It 'ID-045 and ID-046 tell a credential on your own or a vendor''s service principal from one on a Microsoft application' {
        $by = & $script:Judge 'identity' @{ '10-service-principals' = @((& $script:Sp 'Intranet' 'own'), (& $script:Sp 'Vendor CRM' 'vendor' 1 0), (& $script:Sp 'Office 365 Exchange Online' 'microsoft' 0 1)) }
        $by['ID-045'].status | Should -Be 'fail'
        @($by['ID-045'].affected).name | Should -Be @('Vendor CRM')
        $by['ID-046'].status | Should -Be 'fail'
        @($by['ID-046'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Office 365 Exchange Online: 0 secrets, 1 certificate on the service principal')
        $good = & $script:Judge 'identity' @{ '10-service-principals' = @((& $script:Sp 'Intranet' 'own'), (& $script:Sp 'Office 365 Exchange Online' 'microsoft')) }
        foreach ($id in 'ID-045', 'ID-046') { $good[$id].status | Should -Be 'pass' -Because $id }
        $row = & $script:Sp 'Intranet' 'own'; $row.Remove('Secrets'); $row.Remove('Certs')
        $old = & $script:Judge 'identity' @{ '10-service-principals' = @($row) }
        foreach ($id in 'ID-045', 'ID-046') { $old[$id].status | Should -Be 'notEvaluated'; $old[$id].reason | Should -Match 'Collect Entra again' -Because $id }
        # A row that does not say how many secrets it has leaves the check with no answer, and is never written as
        # having 0 of them. These lines, added 2026-12-09, pin behaviour that already held: the provider
        # did this before they were written, and no change to it went with them.
        $half = & $script:Sp 'Vendor ERP' 'vendor' 0 1; $half.Remove('Secrets')
        $mixed = (& $script:Judge 'identity' @{ '10-service-principals' = @((& $script:Sp 'Vendor CRM' 'vendor' 1 0), $half) })['ID-045']
        $mixed.status | Should -Be 'notEvaluated'
        ($mixed | ConvertTo-Json -Depth 8) | Should -Not -Match 'Vendor ERP: 0 secrets|0 secrets, 1 certificate'
    }

    It 'ID-045 and ID-046 leave out the token signing certificate of a SAML application' {
        # The collector leaves the SAML signing set (a Sign key, its Verify key and the key's password) out of Secrets
        # and Certs, and counts it in SigningCredentials.
        $saml = & $script:Sp 'Payroll SAML' 'own'; $saml.PreferredSingleSignOnMode = 'saml'; $saml.SigningCredentials = 3
        foreach ($id in 'ID-045', 'ID-046') { (& $script:Judge 'identity' @{ '10-service-principals' = @($saml) })[$id].status | Should -Be 'pass' -Because $id }
        # Rows from before the signing set was told apart: a SAML application's credentials may be its signing
        # certificate, so they are not a finding, and with nothing else found there is no answer.
        $oldSaml = & $script:Sp 'Payroll SAML' 'own' 1 2; $oldSaml.PreferredSingleSignOnMode = 'saml'; $oldSaml.Remove('SigningCredentials')
        $r = (& $script:Judge 'identity' @{ '10-service-principals' = @($oldSaml) })['ID-045']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Collect Entra again'
        # A credential on an application that does not use SAML is a finding on old rows too.
        $oldVendor = & $script:Sp 'Vendor CRM' 'vendor' 1 0; $oldVendor.Remove('SigningCredentials')
        $r = (& $script:Judge 'identity' @{ '10-service-principals' = @($oldSaml, $oldVendor) })['ID-045']
        $r.status | Should -Be 'fail'
        @($r.affected).name | Should -Be @('Vendor CRM')
        $r.reason | Should -Match 'SAML'
    }

    It 'ID-086 lists app registrations with an unsafe redirect address by kind, and has no answer where one does not say' {
        $app = { param([string] $Name, [int] $Wild = 0, [int] $Http = 0, [int] $Short = 0) $a = & $script:App $Name; $a.WildcardRedirects = $Wild; $a.HttpRedirects = $Http; $a.ShortenerRedirects = $Short; $a }
        (& $script:Judge 'identity' @{ '10-app-registrations' = @((& $app 'Clean')) })['ID-086'].status | Should -Be 'pass'
        $by = & $script:Judge 'identity' @{ '10-app-registrations' = @((& $app 'Clean'), (& $app 'A' 2), (& $app 'B' 0 1), (& $app 'C' 0 0 1), (& $script:App 'Unsaid')) }
        $by['ID-086'].status | Should -Be 'fail'
        @($by['ID-086'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('A: redirect addresses: 2 with a wildcard', 'B: redirect addresses: 1 over plain http', 'C: redirect addresses: 1 on a URL shortener')
        $r = (& $script:Judge 'identity' @{ '10-app-registrations' = @((& $app 'Clean'), (& $script:App 'Unsaid')) })['ID-086']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'redirect addresses'
    }

    It 'counts an unsafe redirect address once, and leaves safe ones and the schemes of apps alone' {
        InModuleScope TenantKeep.Posture {
            $s = Get-PostureRedirectSummary -Uri @('https://app.contoso.example/cb', 'https://contoso.azurewebsites.net/.auth/login/aad/callback', 'http://localhost/cb', 'http://127.0.0.1:8400/', 'msauth.com.contoso.app://auth', 'https://notbit.ly.example/x', 'https://azurewebsites.net.contoso.example/', 'urn:ietf:wg:oauth:2.0:oob', 'https://t.company.example/', '')
            "$($s.wildcard) $($s.http) $($s.shortener)" | Should -Be '0 0 0' -Because 'App Service documents its own address'
            $s = Get-PostureRedirectSummary -Uri @('http://*.azurewebsites.net/', 'http://x.azurewebsites.net/', 'https://X.AzureWebsites.net/cb', 'https://x-staging.scm.azurewebsites.net./', 'https://tinyurl.com/x', 'http://10.0.0.4/cb')
            "$($s.wildcard) $($s.http) $($s.shortener)" | Should -Be '1 2 1'
        }
    }

    It 'GV-018 lists applications with single sign-on that ask for no assignment and provision nobody chosen' {
        $users = @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
        $sso = { param([string] $Name, [string] $Mode = 'saml', [bool] $Required = $false, [string] $Owner = 'own') $a = & $script:Sp $Name $Owner 0 0 $Required; $a.PreferredSingleSignOnMode = $Mode; $a }
        $job = { param([string] $Name, $Jobs, $Unscoped) $r = @{ Id = "sp-$Name"; AppId = "app-$Name"; DisplayName = $Name }; if ($null -ne $Jobs) { $r.Jobs = $Jobs }; if ($null -ne $Unscoped) { $r.UnscopedJobs = $Unscoped }; $r }
        $run = { param($Sps, $Rows) $f = @{ '06-users-summary' = $users; '10-service-principals' = @($Sps) }; if ($null -ne $Rows) { $f['10-app-provisioning'] = @($Rows) }; (& $script:Judge 'governance' $f)['GV-018'] }
        $off = & $sso 'Off'; $off.AccountEnabled = $false
        $sound = @((& $sso 'Payroll' 'saml' $true), $off, (& $script:Sp 'No SSO'))
        (& $run $sound @()).status | Should -Be 'pass'
        (& $run $sound $null).status | Should -Be 'pass' -Because 'with no application to ask about, the provisioning says nothing'
        (& $run @((& $sso 'Wiki')) @((& $job 'Wiki' 1 0))).status | Should -Be 'pass'
        $r = & $run @((& $sso 'Wiki'), (& $sso 'Vault' 'password'), (& $sso 'Portal' 'oidc' $false 'microsoft'), (& $sso 'CRM')) @((& $job 'Wiki' 1 0), (& $job 'Vault' 0 0), (& $job 'Portal' 2 1), (& $job 'CRM' $null $null))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Portal: asks for no assignment; 1 provisioning job without a scope', 'Vault: asks for no assignment and has no provisioning job')
        # Never a fail, and never a pass, on what was not read.
        (& $run @((& $sso 'Wiki')) $null).status | Should -Be 'notEvaluated'
        (& $run @((& $sso 'Wiki')) @((& $job 'Wiki' 1 $null))).status | Should -Be 'notEvaluated'
        (& $run @((& $sso 'Wiki')) @()).status | Should -Be 'notEvaluated'
        foreach ($gone in 'PreferredSingleSignOnMode', 'AccountEnabled', 'AppRoleAssignmentRequired') {
            $row = & $sso 'Wiki'; $row.Remove($gone)
            (& $run @($row) @((& $job 'Wiki' 1 0))).status | Should -Be 'notEvaluated' -Because $gone
        }
    }

    It 'GV-012 lists applications from other organisations that ask for no assignment, and leaves your own and Microsoft''s alone' {
        # The governance provider answers nothing without the users summary, so the folder carries one.
        $users = @{ Total = 7; Members = 4; Guests = 3; EnabledInactiveMembers = 0; SignInActivityAvailable = $true; StaleDays = 90 }
        $by = & $script:Judge 'governance' @{ '06-users-summary' = $users; '10-service-principals' = @((& $script:Sp 'Intranet' 'own'), (& $script:Sp 'Vendor CRM' 'vendor'), (& $script:Sp 'Vendor HR' 'vendor' 0 0 $true), (& $script:Sp 'Microsoft Teams' 'microsoft')) }
        $by['GV-012'].status | Should -Be 'fail'
        @($by['GV-012'].affected).name | Should -Be @('Vendor CRM')
        (& $script:Judge 'governance' @{ '06-users-summary' = $users; '10-service-principals' = @((& $script:Sp 'Vendor HR' 'vendor' 0 0 $true)) })['GV-012'].status | Should -Be 'pass'
    }

    It 'ID-042 wants the tenant restrictions default to block all users and all applications' {
        $inbound = @{ usersAndGroups = @{ accessType = 'allowed'; targets = @(@{ target = 'AllUsers' }) }; applications = @{ accessType = 'allowed'; targets = @(@{ target = 'AllApplications' }) } }
        $policy = {
            param([string] $Users, [string] $Apps)
            $restrictions = @{ usersAndGroups = @{ accessType = $Users; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = $Apps; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } }
            @{ '02-cross-tenant-access-defaults' = @{ b2bCollaborationInbound = $inbound; tenantRestrictions = $restrictions } }
        }
        (& $script:Judge 'identity' (& $policy 'blocked' 'blocked'))['ID-042'].status | Should -Be 'pass'
        (& $script:Judge 'identity' (& $policy 'allowed' 'allowed'))['ID-042'].status | Should -Be 'fail' -Because 'the default that ships allows everything'
        (& $script:Judge 'identity' (& $policy 'blocked' 'allowed'))['ID-042'].status | Should -Be 'fail'
        $bare = @{ '02-cross-tenant-access-defaults' = @{ b2bCollaborationInbound = $inbound } }
        (& $script:Judge 'identity' $bare)['ID-042'].status | Should -Be 'notEvaluated' -Because 'a policy the evidence does not carry is not an answer'
    }

    It 'CA-028 wants a named location marked as trusted' {
        (& $script:Policies $null)['CA-028'].status | Should -Be 'pass' -Because 'the sample snapshot marks its office egress as trusted'
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
        $path = Join-Path $dir 'named-locations.json'
        $locations = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 20
        foreach ($location in @($(if ($locations -is [System.Collections.IDictionary] -and $locations.Contains('value')) { $locations['value'] } else { $locations }))) { if ($location.Contains('isTrusted')) { $location['isTrusted'] = $false } }
        ConvertTo-Json -InputObject $locations -Depth 20 | Set-Content -LiteralPath $path
        '{ "version": 1, "licenses": ["E5", "P1", "P2"] }' | Set-Content (Join-Path $dir 'profile.json')
        $run = Invoke-PostureChecks -Evidence $dir -Domain ca -ProfilePath (Join-Path $dir 'profile.json') -PassThru
        @($run.results | Where-Object { $_.id -eq 'CA-028' })[0].status | Should -Be 'fail'
    }
}

Describe 'Compliance policies for the fleet and protected apps on phones (catalog 2026.11.3)' {
    BeforeAll {
        $script:Fleet = {
            param([string[]] $Systems, [object[]] $Policies)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            $n = 0
            # Rows as the Intune collector saves them: every property the provider reads is there.
            $devices = @($Systems | ForEach-Object {
                    $n++
                    $row = @{ Id = "d$n"; DeviceName = "device-$n"; UserPrincipalName = "user$n@contoso.example"; OperatingSystem = $_; OSVersion = '1.0'; SkuFamily = ''; ComplianceState = 'compliant'; ManagementAgent = 'mdm'; JoinType = 'azureADJoined' }
                    $row += @{ DeviceEnrollmentType = 'userEnrollment'; ManagedDeviceOwnerType = 'company'; AutopilotEnrolled = $false; IsEncrypted = $true; IsSupervised = $false; LastSyncDateTime = '2026-11-20T08:00:00Z'; EnrolledDateTime = '2026-01-10T08:00:00Z' }
                    $row += @{ Manufacturer = 'Contoso'; Model = 'Model'; SerialNumber = "SN$n"; AzureAdDeviceId = "aad-$n"; IntuneWorkloads = '' }
                    $row
                })
            ConvertTo-Json -InputObject @($devices) -Depth 5 | Set-Content (Join-Path $dir '09-intune-managed-devices.json')
            ConvertTo-Json -InputObject @($Policies) -Depth 5 | Set-Content (Join-Path $dir '09-intune-compliance-policies.json')
            '{ "version": 1, "licenses": ["Intune", "P1"] }' | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain devices -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            @($run.results | Where-Object { $_.id -eq 'DEV-027' })[0]
        }
        $script:Compliance = { param([string] $Type, [int] $Assignments = 1) @{ Id = "cp-$Type"; DisplayName = $Type; Type = $Type; Assignments = $Assignments; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable' } }
    }

    It 'DEV-027 names each platform with managed devices and no assigned compliance policy' {
        $all = @((& $script:Compliance 'windows10CompliancePolicy'), (& $script:Compliance 'macOSCompliancePolicy'), (& $script:Compliance 'iosCompliancePolicy'), (& $script:Compliance 'androidWorkProfileCompliancePolicy'))
        (& $script:Fleet @('Windows', 'macOS', 'iOS', 'iPadOS', 'Android') $all).status | Should -Be 'pass'
        $gap = & $script:Fleet @('Windows', 'macOS', 'iPadOS', 'Android') @((& $script:Compliance 'windows10CompliancePolicy'), (& $script:Compliance 'macOSCompliancePolicy' 0))
        $gap.status | Should -Be 'fail'
        @($gap.affected).name | Should -Be @('Android', 'iOS', 'macOS') -Because 'a policy that is assigned to nobody covers nobody, and an iPad counts as iOS'
        (& $script:Fleet @('Windows') @((& $script:Compliance 'windows10CompliancePolicy'))).status | Should -Be 'pass' -Because 'a platform with no devices needs no policy'
        (& $script:Fleet @('Linux') @()).reason | Should -Match '^No managed Windows, macOS, iOS or Android device'
    }

    It 'CA-029 wants protected apps required on iOS and on Android, in one policy or two' {
        $profileJson = '{ "version": 1, "licenses": ["E5", "P1", "P2"], "platforms": ["windows", "iOS", "android"] }'
        $judge = {
            param([object[]] $Add)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
            $path = Join-Path $dir 'policies.json'
            $policies = @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 30 | Where-Object { @($_.grantControls.builtInControls) -notcontains 'compliantApplication' }) + @($Add | Where-Object { $_ })
            ConvertTo-Json -InputObject @($policies) -Depth 30 | Set-Content -LiteralPath $path
            $profileJson | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain ca -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            @($run.results | Where-Object { $_.id -eq 'CA-029' })[0]
        }
        $grant = @{ builtInControls = @('compliantApplication') }
        $apps = @{ includeApplications = @('Office365') }
        (& $judge @()).status | Should -Be 'fail'
        (& $judge @(& $script:Policy 'Phones: protected apps' @{ users = @{ includeUsers = @('All') }; applications = $apps; platforms = @{ includePlatforms = @('iOS', 'android') } } $grant $null)).status | Should -Be 'pass'
        (& $judge @(& $script:Policy 'Everything: protected apps' @{ users = @{ includeUsers = @('All') }; applications = $apps } $grant $null)).status | Should -Be 'pass' -Because 'a policy with no platform condition covers both'
        (& $judge @(& $script:Policy 'iPhones only' @{ users = @{ includeUsers = @('All') }; applications = $apps; platforms = @{ includePlatforms = @('iOS') } } $grant $null)).status | Should -Be 'fail' -Because 'Android is left out'
        $two = @((& $script:Policy 'iPhones' @{ users = @{ includeUsers = @('All') }; applications = $apps; platforms = @{ includePlatforms = @('iOS') } } $grant $null), (& $script:Policy 'Android' @{ users = @{ includeUsers = @('All') }; applications = $apps; platforms = @{ includePlatforms = @('android') } } $grant $null))
        (& $judge $two).status | Should -Be 'pass'
    }

    It 'CA-029 does not count app protection offered as one choice beside a weaker control' {
        $profileJson = '{ "version": 1, "licenses": ["E5", "P1", "P2"], "platforms": ["windows", "iOS", "android"] }'
        $judge = {
            param([object[]] $Add)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $dir -Recurse
            $path = Join-Path $dir 'policies.json'
            $policies = @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 30 | Where-Object { @($_.grantControls.builtInControls) -notcontains 'compliantApplication' }) + @($Add | Where-Object { $_ })
            ConvertTo-Json -InputObject @($policies) -Depth 30 | Set-Content -LiteralPath $path
            $profileJson | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain ca -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            @($run.results | Where-Object { $_.id -eq 'CA-029' })[0]
        }
        $apps = @{ includeApplications = @('Office365') }
        $everyone = @{ includeUsers = @('All') }
        $phones = @{ users = $everyone; applications = $apps; platforms = @{ includePlatforms = @('iOS', 'android') } }
        (& $judge @(& $script:Policy 'Phones: protected apps or MFA' $phones @{ operator = 'OR'; builtInControls = @('compliantApplication', 'mfa') } $null)).status | Should -Be 'fail' -Because 'MFA alone lets any app in'
        (& $judge @(& $script:Policy 'Phones: protected or approved apps' $phones @{ operator = 'OR'; builtInControls = @('compliantApplication', 'approvedApplication') } $null)).status | Should -Be 'fail' -Because 'the retired approved client app grant is weaker'
        (& $judge @(& $script:Policy 'Phones: protected apps or a strength' $phones @{ operator = 'OR'; builtInControls = @('compliantApplication'); authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000002' } } $null)).status | Should -Be 'fail' -Because 'an authentication strength alone lets any app in'
        (& $judge @(& $script:Policy 'Phones: protected apps and MFA' $phones @{ operator = 'AND'; builtInControls = @('compliantApplication', 'mfa') } $null)).status | Should -Be 'pass'
        (& $judge @(& $script:Policy 'Phones: protected apps or a managed phone' $phones @{ operator = 'OR'; builtInControls = @('compliantApplication', 'compliantDevice') } $null)).status | Should -Be 'pass' -Because 'a compliant phone is managed by the organisation'
        $everywhere = @{ applications = $apps; users = @{ includeUsers = @('All') } }
        (& $judge @(& $script:Policy 'All: compliant, joined or protected apps' $everywhere @{ operator = 'OR'; builtInControls = @('compliantDevice', 'domainJoinedDevice', 'compliantApplication') } $null)).status | Should -Be 'pass' -Because 'a phone cannot be hybrid joined, so on a phone the choice is a managed phone or a protected app'
        (& $judge @(& $script:Policy 'Phones: protected apps, one control' $phones @{ operator = 'OR'; builtInControls = @('compliantApplication') } $null)).status | Should -Be 'pass' -Because 'with one control the operator decides nothing'
        $unsaid = (& $judge @(& $script:Policy 'Phones: two controls, no operator' $phones @{ builtInControls = @('compliantApplication', 'mfa') } $null))
        $unsaid.status | Should -Be 'notEvaluated' -Because 'without the operator two controls may be either'
    }
}

Describe 'Endpoint security policies and Apple update policies (Zero Trust 24540, 24575, 24564, 24568, 24554, 24690, 24784)' {
    # Microsoft's Zero Trust Assessment asks for an assigned policy of a given kind: the endpoint security firewall
    # and antivirus policies on Windows, an antivirus policy for Macs, a Local Users and Groups policy, the Company
    # Portal single sign-on extension on Macs, and an update policy for iOS and for macOS. Each folder holds what an
    # Intune collection saves: every settings catalog policy, the settings of the assigned ones, and every template
    # profile.
    BeforeAll {
        $script:Pol = {
            param([string] $Id, [string] $Platforms, [string] $Technologies, [string] $Family = 'none', [int] $Assignments = 1)
            @{ Id = $Id; Name = $Id; Platforms = $Platforms; Technologies = $Technologies; TemplateFamily = $Family; TemplateDisplayName = $(if ($Family -eq 'none') { $null } else { $Family }); SettingCount = 3; CreatedDateTime = '2026-01-10T09:00:00Z'; LastModifiedDateTime = '2026-10-01T09:00:00Z'; Assignments = $Assignments; Targets = @('group') }
        }
        $script:Set = { param($Policy, [string] $Id, [string] $Value) @{ PolicyId = $Policy.Id; PolicyName = $Policy.Name; TemplateFamily = $Policy.TemplateFamily; TemplateDisplayName = $Policy.TemplateDisplayName; Platforms = $Policy.Platforms; SettingDefinitionId = $Id; Value = $Value } }
        $script:Tpl = { param([string] $Type, [int] $Assignments = 1) @{ Id = "tpl-$Type"; DisplayName = $Type; Type = $Type; CreatedDateTime = '2026-01-10T09:00:00Z'; LastModifiedDateTime = '2026-10-01T09:00:00Z'; Assignments = $Assignments } }
        # A tenant that meets all seven: each policy assigned, with the settings the checks read.
        $script:Good = {
            $fw = & $script:Pol 'fw' 'windows10' 'mdm,microsoftSense' 'endpointSecurityFirewall'
            $av = & $script:Pol 'av' 'windows10' 'mdm,microsoftSense' 'endpointSecurityAntivirus'
            $lug = & $script:Pol 'lug' 'windows10' 'mdm' 'endpointSecurityAccountProtection'
            $sso = & $script:Pol 'sso' 'macOS' 'mdm,appleRemoteManagement'
            $macAv = & $script:Pol 'mac-av' 'macOS' 'mdm,microsoftSense' 'endpointSecurityAntivirus'
            $settings = @(
                foreach ($p in 'domain', 'private', 'public') { & $script:Set $fw "vendor_msft_firewall_mdmstore_$($p)profile_enablefirewall" "vendor_msft_firewall_mdmstore_$($p)profile_enablefirewall_true" }
                foreach ($s in @(@('allowrealtimemonitoring', '_1'), @('allowcloudprotection', '_1'), @('puaprotection', '_1'), @('submitsamplesconsent', '_3'), @('schedulescanday', '_0'))) { & $script:Set $av "device_vendor_msft_policy_config_defender_$($s[0])" "device_vendor_msft_policy_config_defender_$($s[0])$($s[1])" }
                (& $script:Set $lug 'device_vendor_msft_policy_config_localusersandgroups_configure_groupconfiguration_accessgroup_action' 'device_vendor_msft_policy_config_localusersandgroups_configure_groupconfiguration_accessgroup_action_add_restrict')
                (& $script:Set $sso 'com.apple.extensiblesso_extensionidentifier' 'com.microsoft.CompanyPortalMac.ssoextension')
                (& $script:Set $sso 'com.apple.extensiblesso_platformsso_authenticationmethod' 'com.apple.extensiblesso_platformsso_authenticationmethod_1')
            )
            @{
                '09-intune-config-profiles-settings-catalog' = @($fw, $av, $lug, $sso, $macAv)
                '09-intune-policy-settings'                  = $settings
                '09-intune-config-profiles-templates'        = @((& $script:Tpl 'iosUpdateConfiguration'), (& $script:Tpl 'macOSSoftwareUpdateConfiguration'))
            }
        }
        $script:Ep = {
            param([System.Collections.IDictionary] $Files, [hashtable] $ThirdParty)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            foreach ($name in $Files.Keys) { ConvertTo-Json -InputObject $Files[$name] -Depth 8 -AsArray:($Files[$name] -is [array]) | Set-Content (Join-Path $dir "$name.json") }
            $answers = @{ version = 1; licenses = @('Intune', 'P1', 'MDE2'); platforms = @('windows', 'macOS', 'iOS') }; if ($ThirdParty) { $answers.thirdParty = $ThirdParty }
            $answers | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
        $script:EpIds = 'EP-003', 'EP-005', 'EP-017', 'EP-032', 'EP-033', 'EP-034', 'EP-035'
        # What the Intune collector writes beside the template profiles since it reads them on beta.
        $script:OnBeta = [ordered]@{ ApiVersion = 'beta'; Rows = 2 }
    }

    It 'passes all seven when each policy is there and assigned' {
        $by = & $script:Ep (& $script:Good)
        foreach ($id in $script:EpIds) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
    }

    It 'EP-003 and EP-005 fail when the settings come from a policy that is not the endpoint security kind' {
        $files = & $script:Good
        foreach ($p in $files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -in 'fw', 'av' }) { $p.TemplateFamily = 'baseline' }
        $by = & $script:Ep $files
        $by['EP-003'].status | Should -Be 'fail' -Because 'Microsoft asks for an assigned endpoint security firewall policy'
        $by['EP-003'].observed.firewallPolicyAssigned | Should -BeFalse
        $by['EP-005'].status | Should -Be 'fail' -Because 'Microsoft asks for an assigned endpoint security antivirus policy'
        $by['EP-005'].observed.avPolicyAssigned | Should -BeFalse
    }

    It 'EP-005 fails on an antivirus policy that is not managed through Defender for Endpoint, and EP-003 on a firewall policy for Macs alone' {
        $files = & $script:Good
        @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -eq 'av' })[0].Technologies = 'mdm'
        @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -eq 'fw' })[0].Platforms = 'macOS'
        $by = & $script:Ep $files
        $by['EP-005'].status | Should -Be 'fail'
        $by['EP-003'].status | Should -Be 'fail' -Because 'EP-003 judges Windows'
    }

    It 'EP-017 wants the Company Portal extension on an assigned macOS policy' {
        $files = & $script:Good
        @($files['09-intune-policy-settings'] | Where-Object { $_.SettingDefinitionId -eq 'com.apple.extensiblesso_extensionidentifier' })[0].Value = 'com.example.ssoextension'
        (& $script:Ep $files)['EP-017'].status | Should -Be 'fail'
        $files = & $script:Good
        @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -eq 'sso' })[0].Technologies = 'mdm'
        (& $script:Ep $files)['EP-017'].status | Should -Be 'fail' -Because 'Microsoft counts a macOS policy delivered through Apple remote management'
    }

    It 'EP-032 fails without a Local Users and Groups setting in an assigned Windows policy' {
        $files = & $script:Good
        $files['09-intune-policy-settings'] = @($files['09-intune-policy-settings'] | Where-Object { $_.SettingDefinitionId -notmatch 'localusersandgroups' })
        $by = & $script:Ep $files
        $by['EP-032'].status | Should -Be 'fail'
        foreach ($id in @($script:EpIds | Where-Object { $_ -ne 'EP-032' })) { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
    }

    It 'EP-033 fails when the update profile is assigned to nobody; EP-034 fails only when the profiles were read on beta' {
        $files = & $script:Good
        $files['09-intune-config-profiles-templates'] = @((& $script:Tpl 'iosUpdateConfiguration' 0), (& $script:Tpl 'macOSSoftwareUpdateConfiguration' 0))
        $by = & $script:Ep $files
        $by['EP-033'].status | Should -Be 'fail'
        $by['EP-034'].status | Should -Be 'notEvaluated' -Because 'with no summary the profiles were read on v1.0, and Microsoft documents macOSSoftwareUpdateConfiguration on beta only'
        $by['EP-034'].reason | Should -Match 'may be there unseen'
        $files['09-intune-config-profiles-templates-summary'] = $script:OnBeta
        $by = & $script:Ep $files
        $by['EP-034'].status | Should -Be 'fail' -Because 'both routes were read whole and neither found a policy'
        $by['EP-034'].observed.macUpdateProfileAssigned | Should -BeFalse
        $by['EP-034'].observed.macDdmUpdatePolicyAssigned | Should -BeFalse
    }

    It 'EP-032 counts only the Local Users and Groups setting itself, on a Windows policy' {
        $files = & $script:Good
        @($files['09-intune-policy-settings'] | Where-Object { $_.SettingDefinitionId -match 'localusersandgroups' })[0].SettingDefinitionId = 'device_vendor_msft_policy_config_localusersandgroups_configurexyz'
        (& $script:Ep $files)['EP-032'].status | Should -Be 'fail' -Because 'a setting that only shares the start of the id is another setting'
        $files = & $script:Good
        $row = @($files['09-intune-policy-settings'] | Where-Object { $_.SettingDefinitionId -match 'localusersandgroups' })[0]
        $row.Platforms = 'macOS'
        @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -eq 'lug' })[0].Platforms = 'macOS'
        (& $script:Ep $files)['EP-032'].status | Should -Be 'fail' -Because 'Microsoft reads Windows policies'
    }

    It 'EP-033 and EP-034 count a declarative setting only by its whole id' {
        foreach ($id in 'com.example.enforcement_targetosversion', 'enforcement_targetosversion_extra', 'xddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion') {
            $files = & $script:Good
            $files['09-intune-config-profiles-templates'] = @((& $script:Tpl 'iosUpdateConfiguration' 0))
            $ios = & $script:Pol 'ios-ddm' 'iOS' 'mdm,appleRemoteManagement'
            $mac = & $script:Pol 'mac-ddm' 'macOS' 'mdm,appleRemoteManagement'
            $files['09-intune-config-profiles-settings-catalog'] += @($ios, $mac)
            $files['09-intune-policy-settings'] += @((& $script:Set $ios $id '18.1'), (& $script:Set $mac $id '15.1'))
            $by = & $script:Ep $files
            $by['EP-033'].status | Should -Be 'fail' -Because "$id is not a setting Microsoft names"
            $by['EP-034'].status | Should -Be 'notEvaluated' -Because "$id is not a setting Microsoft names, and a profile may be there unseen"
            $files['09-intune-config-profiles-templates-summary'] = $script:OnBeta
            (& $script:Ep $files)['EP-034'].status | Should -Be 'fail' -Because "$id is not a setting Microsoft names, and the profiles were read on beta"
        }
    }

    It 'EP-033 and EP-034 pass on a declarative software update policy, as Microsoft counts one' {
        $files = & $script:Good
        $files['09-intune-config-profiles-templates'] = @()
        $files['09-intune-config-profiles-templates-summary'] = $script:OnBeta
        $ios = & $script:Pol 'ios-ddm' 'iOS' 'mdm,appleRemoteManagement'
        $mac = & $script:Pol 'mac-ddm' 'macOS' 'appleRemoteManagement'
        $files['09-intune-config-profiles-settings-catalog'] += @($ios, $mac)
        $files['09-intune-policy-settings'] += @((& $script:Set $ios 'enforcement_targetosversion' '18.1'), (& $script:Set $mac 'ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion' 'ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion_true'))
        $by = & $script:Ep $files
        $by['EP-033'].status | Should -Be 'pass' -Because $by['EP-033'].reason
        $by['EP-034'].status | Should -Be 'pass' -Because $by['EP-034'].reason
        @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -eq 'ios-ddm' })[0].Technologies = 'appleRemoteManagement'
        (& $script:Ep $files)['EP-033'].status | Should -Be 'fail' -Because 'for iOS Microsoft counts a policy that is both MDM and Apple remote management'
    }

    It 'EP-017 and EP-033 have no answer when a settings row of the platform does not name its policy' {
        # A row that does not say which policy it belongs to could be the Company Portal extension, or a declarative
        # update setting, of an assigned policy delivered the way Microsoft counts.
        $files = & $script:Good
        foreach ($r in @($files['09-intune-policy-settings'] | Where-Object { $_.Platforms -eq 'macOS' })) { $r.Remove('PolicyId') }
        $files['09-intune-config-profiles-templates'] = @((& $script:Tpl 'iosUpdateConfiguration' 0), (& $script:Tpl 'macOSSoftwareUpdateConfiguration'))
        $ios = & $script:Pol 'ios-ddm' 'iOS' 'mdm,appleRemoteManagement'
        $files['09-intune-config-profiles-settings-catalog'] += @($ios)
        $row = & $script:Set $ios 'enforcement_targetosversion' '18.1'
        $row.Remove('PolicyId')
        $files['09-intune-policy-settings'] += @($row)
        $by = & $script:Ep $files
        $by['EP-017'].status | Should -Be 'notEvaluated' -Because 'the Company Portal row names no policy'
        $by['EP-033'].status | Should -Be 'notEvaluated' -Because 'the iOS update setting names no policy'
        $by['EP-034'].status | Should -Be 'pass' -Because 'the assigned macOS update profile is found whatever the rows say'
    }

    It 'EP-017 does not match a settings row with an empty policy id to a policy with an empty id' {
        # An empty id names no policy, even where a policy in the list has an empty id too: the row could belong to
        # any policy, so it is the same as a row that does not name its policy.
        $files = & $script:Good
        @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -eq 'sso' })[0].Id = ''
        foreach ($r in @($files['09-intune-policy-settings'] | Where-Object { $_.PolicyId -eq 'sso' })) { $r.PolicyId = '' }
        $by = & $script:Ep $files
        $by['EP-017'].status | Should -Be 'notEvaluated' -Because 'a row whose policy id is empty names no policy'
    }

    It 'EP-035 fails when the only assigned antivirus policy is for Windows' {
        $files = & $script:Good
        $files['09-intune-config-profiles-settings-catalog'] = @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -ne 'mac-av' })
        (& $script:Ep $files)['EP-035'].status | Should -Be 'fail'
    }

    It 'EP-035 is covered by an endpoint product the profile names, and the firewall check EP-003 is not' {
        $files = & $script:Good
        $files['09-intune-config-profiles-settings-catalog'] = @($files['09-intune-config-profiles-settings-catalog'] | Where-Object { $_.Id -notin 'mac-av', 'fw' })
        $by = & $script:Ep $files @{ edr = 'CrowdStrike'; mdm = 'none'; macMdm = 'none' }
        $by['EP-035'].status | Should -Be 'coveredBy'
        $by['EP-035'].coveredBy | Should -Be 'edr:CrowdStrike'
        $by['EP-003'].status | Should -Be 'fail' -Because 'a firewall policy is not an endpoint detection product''s job'
        (& $script:Ep $files @{ edr = 'none'; cspm = 'Wiz' })['EP-035'].status | Should -Be 'fail' -Because 'a cloud posture product does not protect a Mac'
    }

    It 'has no answer when a policy does not say its technologies, or the template profiles were not collected' {
        $files = & $script:Good
        foreach ($p in $files['09-intune-config-profiles-settings-catalog']) { $p.Remove('Technologies') }
        $by = & $script:Ep $files
        foreach ($id in 'EP-005', 'EP-017', 'EP-035') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
        $files = & $script:Good
        $files.Remove('09-intune-config-profiles-templates')
        $by = & $script:Ep $files
        foreach ($id in 'EP-033', 'EP-034') { $by[$id].status | Should -Be 'notEvaluated'; $by[$id].reason | Should -Match '09-intune-config-profiles-templates' }
        # Without the file, a declarative policy still answers.
        $ios = & $script:Pol 'ios-ddm' 'iOS' 'mdm,appleRemoteManagement'
        $files['09-intune-config-profiles-settings-catalog'] += @($ios)
        $files['09-intune-policy-settings'] += @((& $script:Set $ios 'enforcement_targetosversion' '18.1'))
        (& $script:Ep $files)['EP-033'].status | Should -Be 'pass'
    }
}

Describe 'EP-014: feature update profiles in support (Maester MT.1102)' {
    # Maester fails a tenant when any Windows feature update profile, assigned or not, has an end of support date
    # before the day it runs. EP-014 asks the same, beside its update ring and assigned profile.
    BeforeAll {
        $script:Ring = @(
            @{ PolicyId = 'ring-1'; PolicyName = 'Ring'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineForQualityUpdatesInDays'; Value = 3 }
        )
        $script:Profile = { param([string] $Id, $EndOfSupport, [int] $Assignments = 1) @{ Id = $Id; DisplayName = $Id; FeatureUpdateVersion = "Windows 11, version $Id"; EndOfSupportDate = $EndOfSupport; Assignments = $Assignments } }
        $script:Ep14 = {
            param([object[]] $Profiles)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            # The ring counts as assigned only where the template list says so (IntuneAssignmentReach.Tests.ps1).
            $files = @{ '09-intune-config-profiles-settings-catalog' = @(); '09-intune-policy-settings' = @(); '09-intune-config-profile-settings' = $script:Ring; '09-intune-config-profiles-templates' = @(@{ Id = 'ring-1'; Type = 'windowsUpdateForBusinessConfiguration'; Assignments = 1 }) }
            if ($null -ne $Profiles) { $files['09-intune-feature-update-profiles'] = $Profiles }
            foreach ($name in $files.Keys) { ConvertTo-Json -InputObject @($files[$name]) -Depth 8 -AsArray | Set-Content (Join-Path $dir "$name.json") }
            '{ "version": 1, "licenses": ["Intune", "P1"], "platforms": ["windows"] }' | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            @($run.results | Where-Object { $_.id -eq 'EP-014' })[0]
        }
        $script:Future = [datetime]::UtcNow.AddYears(2).ToString('yyyy-MM-ddT00:00:00Z')
        $script:Past = [datetime]::UtcNow.AddDays(-2).ToString('yyyy-MM-ddT00:00:00Z')
    }

    It 'passes when every profile is in support' {
        (& $script:Ep14 @((& $script:Profile '25H2' $script:Future))).status | Should -Be 'pass'
    }

    It 'fails on a profile past its end of support, assigned or not, and names it' {
        $r = & $script:Ep14 @((& $script:Profile '25H2' $script:Future), (& $script:Profile '23H2' $script:Past 0))
        $r.status | Should -Be 'fail' -Because 'Maester counts every profile, whether or not it is assigned'
        @($r.affected.name) | Should -Be @('23H2')
        (& $script:Ep14 @((& $script:Profile '23H2' $script:Past))).status | Should -Be 'fail'
    }

    It 'has no answer when a profile does not say its end of support, and nothing else is past it' {
        $r = & $script:Ep14 @((& $script:Profile '25H2' $script:Future), (& $script:Profile 'odd' $null))
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'featureUpdateProfilesPastSupport'
        (& $script:Ep14 @((& $script:Profile 'odd' $null), (& $script:Profile '23H2' $script:Past))).status | Should -Be 'fail' -Because 'one profile past support is enough'
    }

    It 'has no answer when a profile says a date that is not a date, and nothing else is past it' {
        $r = & $script:Ep14 @((& $script:Profile '25H2' $script:Future), (& $script:Profile 'garbled' 'end of 2027'))
        $r.status | Should -Be 'notEvaluated' -Because 'a date that cannot be read could be in the past'
        $r.reason | Should -Match 'featureUpdateProfilesPastSupport'
    }
}

Describe 'EP-036: App Control for Business enforced on Windows (Zero Trust 41052 and 51018)' {
    # Microsoft's 51018 asks for an assigned App Control for Business policy for Windows with a way of building it
    # chosen (the built-in controls, XML entered or XML uploaded); 41052 asks that one is enforced, not audit only.
    # EP-036 asks for both. Each folder holds what an Intune collection saves: the settings catalog policies and the
    # settings of the assigned ones, flattened a row a setting.
    BeforeAll {
        $script:AcPrefix = 'device_vendor_msft_policy_config_applicationcontrol'
        $script:AcOption = "$($script:AcPrefix)_policies_{policyguid}_policiesoptions"
        $script:AcPolicy = {
            param([string] $Id, [int] $Assignments = 1, [string] $Platforms = 'windows10')
            @{ Id = $Id; Name = $Id; Platforms = $Platforms; Technologies = 'mdm'; TemplateFamily = 'endpointSecurityApplicationControl'; TemplateDisplayName = 'App Control for Business'; SettingCount = 2; CreatedDateTime = '2026-01-10T09:00:00Z'; LastModifiedDateTime = '2026-10-01T09:00:00Z'; Assignments = $Assignments; Targets = @('group') }
        }
        $script:AcRow = { param($Policy, [string] $Id, $Value) @{ PolicyId = $Policy.Id; PolicyName = $Policy.Name; TemplateFamily = $Policy.TemplateFamily; TemplateDisplayName = $Policy.TemplateDisplayName; Platforms = $Policy.Platforms; SettingDefinitionId = $Id; Value = $Value; Secret = $false } }
        # The built-in controls, with trust of Windows components enforced (enabled) or audit only.
        $script:AcBuiltIn = {
            param($Policy, [string] $Mode = 'enabled')
            (& $script:AcRow $Policy $script:AcOption "$($script:AcOption)_built_in_controls_selected")
            (& $script:AcRow $Policy "$($script:AcPrefix)_enable_app_control" "$($script:AcPrefix)_enable_app_control_$Mode")
        }
        $script:AcXml = {
            param($Policy, $Xml)
            (& $script:AcRow $Policy $script:AcOption "$($script:AcOption)_configure_xml_selected")
            (& $script:AcRow $Policy "$($script:AcPrefix)_policies_{policyguid}_xml" $Xml)
        }
        $script:SiPolicy = {
            param([string] $Type = 'Base Policy', [string[]] $Options = @('Enabled:Unsigned System Integrity Policy'))
            $rules = ($Options | ForEach-Object { "<Rule><Option>$_</Option></Rule>" }) -join ''
            "<?xml version=`"1.0`" encoding=`"utf-8`"?><SiPolicy xmlns=`"urn:schemas-microsoft-com:sipolicy`" PolicyType=`"$Type`"><VersionEx>10.0.0.0</VersionEx><Rules>$rules</Rules></SiPolicy>"
        }
        $script:Ac = {
            param([object[]] $Policies, [object[]] $Settings, [string] $Platforms = '"windows"')
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            ConvertTo-Json -InputObject @($Policies) -Depth 5 -AsArray | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
            ConvertTo-Json -InputObject @($Settings) -Depth 5 -AsArray | Set-Content (Join-Path $dir '09-intune-policy-settings.json')
            "{ `"version`": 1, `"licenses`": [`"Intune`", `"P1`"], `"platforms`": [$Platforms] }" | Set-Content (Join-Path $dir 'profile.json')
            $run = Invoke-PostureChecks -Evidence $dir -Domain endpoint -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            @($run.results | Where-Object { $_.id -eq 'EP-036' })[0]
        }
    }

    It 'passes on an assigned policy that enforces the built-in controls' {
        $p = & $script:AcPolicy 'ac'
        $r = & $script:Ac @($p) @(& $script:AcBuiltIn $p)
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'fails when the only policy is audit only, and names it' {
        $p = & $script:AcPolicy 'ac-audit'
        $r = & $script:Ac @($p) @(& $script:AcBuiltIn $p 'audit_only')
        $r.status | Should -Be 'fail'
        @($r.affected).name | Should -Be @('ac-audit')
        $r.affected[0].detail | Should -Match 'audit only'
    }

    It 'fails with no App Control policy, with one assigned to nobody, and with one that chooses no way of building it' {
        (& $script:Ac @() @()).status | Should -Be 'fail'
        $unassigned = & $script:AcPolicy 'ac-none' 0
        (& $script:Ac @($unassigned) @()).status | Should -Be 'fail' -Because 'the settings of a policy assigned to nobody are not collected, and it reaches no device'
        $installer = & $script:AcPolicy 'ac-installer'
        (& $script:Ac @($installer) @(& $script:AcRow $installer "$($script:AcPrefix)_managedinstaller_enable" "$($script:AcPrefix)_managedinstaller_enable_1")).status | Should -Be 'fail' -Because 'a managed installer alone allows apps; it blocks nothing'
    }

    It 'counts only a policy for Windows' {
        $p = & $script:AcPolicy 'ac-other' 1 'linux'
        (& $script:Ac @($p) @(& $script:AcBuiltIn $p)).status | Should -Be 'fail'
    }

    It 'reads the mode from XML, as text or Base64, and does not count a supplemental policy alone' {
        $p = & $script:AcPolicy 'ac-xml'
        (& $script:Ac @($p) @(& $script:AcXml $p (& $script:SiPolicy))).status | Should -Be 'pass'
        $audit = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((& $script:SiPolicy 'Base Policy' @('Enabled:Unsigned System Integrity Policy', 'Enabled:Audit Mode'))))
        $r = & $script:Ac @($p) @(& $script:AcXml $p $audit)
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'audit only'
        $r = & $script:Ac @($p) @(& $script:AcXml $p (& $script:SiPolicy 'Supplemental Policy'))
        $r.status | Should -Be 'fail' -Because 'a supplemental policy adds to a base policy and enforces nothing by itself'
    }

    It 'reads Base64 of UTF-16 in either byte order' {
        $p = & $script:AcPolicy 'ac-xml'
        $audit = & $script:SiPolicy 'Base Policy' @('Enabled:Unsigned System Integrity Policy', 'Enabled:Audit Mode')
        $r = & $script:Ac @($p) @(& $script:AcXml $p ([Convert]::ToBase64String([Text.Encoding]::BigEndianUnicode.GetBytes($audit))))
        $r.status | Should -Be 'fail' -Because 'Microsoft''s own test also decodes big-endian UTF-16, so the mode is read'
        $r.affected[0].detail | Should -Match 'audit only'
    }

    It 'has no answer for XML with a DTD, or with an element inside an Option' {
        # A DTD is refused, never parsed: here an entity would expand to the Audit Mode option. An element inside an
        # Option hides what the option says, so the option is read as nothing rather than as a rule that is not Audit
        # Mode, which would make the policy enforced.
        $p = & $script:AcPolicy 'ac-xml'
        $cases = [ordered]@{
            'a DTD'                   = '<?xml version="1.0"?><!DOCTYPE SiPolicy [<!ENTITY m "Enabled:Audit Mode">]><SiPolicy PolicyType="Base Policy"><Rules><Rule><Option>&m;</Option></Rule></Rules></SiPolicy>'
            'an Option in an Option'  = & $script:SiPolicy 'Base Policy' @('Enabled:Unsigned System Integrity Policy', 'x<Option>Enabled:Audit Mode</Option>')
            'an element in an Option' = & $script:SiPolicy 'Base Policy' @('Enabled:Unsigned System Integrity Policy', 'Enabled:<b> </b>Audit Mode')
        }
        foreach ($name in $cases.Keys) {
            $r = & $script:Ac @($p) @(& $script:AcXml $p $cases[$name])
            $r.status | Should -Be 'notEvaluated' -Because "XML with $name could be audit only"
        }
    }

    It 'has no answer when an assigned policy''s mode cannot be read, and nothing else is enforced' {
        $p = & $script:AcPolicy 'ac-hidden'
        $r = & $script:Ac @($p) @(& $script:AcXml $p $null)
        $r.status | Should -Be 'notEvaluated' -Because 'XML that was not saved could be enforced'
        $r.reason | Should -Match 'App Control'
        (& $script:Ac @($p) @(& $script:AcXml $p 'not xml at all')).status | Should -Be 'notEvaluated'
        $two = @(& $script:AcBuiltIn $p) + @(& $script:AcRow $p $script:AcOption "$($script:AcOption)_upload_xml_selected")
        (& $script:Ac @($p) $two).status | Should -Be 'notEvaluated' -Because 'a policy with two ways of building it chosen says neither'
        $ok = & $script:AcPolicy 'ac-ok'
        (& $script:Ac @($p, $ok) (@(& $script:AcXml $p $null) + @(& $script:AcBuiltIn $ok))).status | Should -Be 'pass' -Because 'one enforced policy is enough'
    }

    It 'is not applicable where the profile names no Windows devices' {
        (& $script:Ac @() @() '"macOS"').status | Should -Be 'notApplicable'
    }

    It 'has no answer when a policy does not say its id or its platforms' {
        foreach ($drop in 'Id', 'Platforms') {
            $p = & $script:AcPolicy 'ac'
            $rows = @(& $script:AcBuiltIn $p)
            $p.Remove($drop)
            $r = & $script:Ac @($p) $rows
            $r.status | Should -Be 'notEvaluated' -Because "a policy without its $drop could be an enforced App Control policy for Windows"
        }
    }

    It 'has no answer for XML nested too deep or too long to read, and the run carries on' {
        # Each case runs in a pwsh of its own: a reader that walked the nesting would end that process with a stack
        # overflow, which no try and catch can stop, and this test would see it as a failure rather than die with it.
        $child = Join-Path $script:Root 'ep036-child.ps1'
        Set-Content -LiteralPath $child -Value @'
param([string] $Module, [string] $Dir)
Import-Module $Module -Force
& (Get-Module TenantKeep.Posture) { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
$run = Invoke-PostureChecks -Evidence $Dir -Domain endpoint -ProfilePath (Join-Path $Dir 'profile.json') -PassThru -WarningAction SilentlyContinue
'STATUS=' + @($run.results | Where-Object { $_.id -eq 'EP-036' })[0].status
'@
        $nest = ('<a>' * 300000) + ('</a>' * 300000)
        $cases = [ordered]@{
            'nested under Option'     = '<SiPolicy PolicyType="Base Policy"><Rules><Rule><Option>' + $nest + '</Option></Rule></Rules></SiPolicy>'
            'nested under PolicyType' = '<SiPolicy><PolicyType>' + $nest + '</PolicyType></SiPolicy>'
            'nested under Rules'      = '<SiPolicy PolicyType="Base Policy"><Rules>' + $nest + '</Rules></SiPolicy>'
            'longer than 4 MB'        = '<SiPolicy PolicyType="Base Policy"><Rules>' + ('<Rule><Option>Enabled:UMCI</Option></Rule>' * 100000) + '</Rules></SiPolicy>'
        }
        foreach ($name in $cases.Keys) {
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            $p = & $script:AcPolicy 'ac'
            ConvertTo-Json -InputObject @($p) -Depth 5 -AsArray | Set-Content (Join-Path $dir '09-intune-config-profiles-settings-catalog.json')
            ConvertTo-Json -InputObject @(& $script:AcXml $p $cases[$name]) -Depth 5 -AsArray | Set-Content (Join-Path $dir '09-intune-policy-settings.json')
            '{ "version": 1, "licenses": ["Intune", "P1"], "platforms": ["windows"] }' | Set-Content (Join-Path $dir 'profile.json')
            $out = @(& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $child -Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Dir $dir 2>&1 | ConvertTo-PlainText)
            $LASTEXITCODE | Should -Be 0 -Because "the run lives through XML $name"
            @($out | Where-Object { "$_" -like 'STATUS=*' })[-1] | Should -Be 'STATUS=notEvaluated' -Because "XML $name could be anything, so it is no answer"
        }
    }
}
