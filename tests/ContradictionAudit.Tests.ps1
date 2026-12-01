# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The contradiction audit's findings on collaboration, Copilot, operations, hybrid LAPS and the baselines: each case is
# the tenant the finding named. Every value is made up.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-contra-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Judge = {
        param([string] $Domain, [hashtable] $Files, [hashtable] $OrgProfile = @{}, [hashtable] $Imports = @{})
        $client = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); $dir = Join-Path $client 'evidence'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($k in $Files.Keys) { ConvertTo-Json -InputObject $Files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        if ($Imports.Count) {
            New-Item -ItemType Directory -Path (Join-Path $client 'imports' 'sam-dag') -Force | Out-Null
            foreach ($k in $Imports.Keys) { Set-Content -LiteralPath (Join-Path $client 'imports' 'sam-dag' $k) -Value $Imports[$k] }
        }
        $path = Join-Path $client 'profile.json'
        ConvertTo-Json -InputObject (@{ version = 1; licenses = @('E5', 'P1', 'P2', 'SAM', 'Copilot') } + $OrgProfile) -Depth 10 | Set-Content -LiteralPath $path
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $dir -ProfilePath $path -Domain $Domain -PassThru).results) { $by[$r.id] = $r }
        $by
    }
    $script:Catalog = InModuleScope TenantKeep.Posture { Import-PostureCheckCatalog }
    $script:Check = { param([string] $Id) @($script:Catalog.checks | Where-Object { $_['id'] -eq $Id })[0] }
    $script:BaselineFolder = Join-Path $PSScriptRoot '..' 'baselines'
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'External sharing turned off (CL-004, CL-006)' {
    BeforeAll {
        $script:Spo = @{ SharingCapability = 'Disabled'; OneDriveSharingCapability = 'Disabled'; SharingDomainRestrictionMode = 'None'; ExternalUserExpirationRequired = $false; ExternalUserExpireInDays = 60 }
        $script:Locked = @{ externalCollaboration = 'locked' }
    }

    It 'asks for no domain list and no guest expiry where nothing can be shared outside' {
        $by = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $script:Spo } $script:Locked
        $by['CL-004'].status | Should -Be 'pass'
        $by['CL-006'].status | Should -Be 'pass'
    }

    It 'answers from Graph alone too' {
        $by = & $script:Judge 'collaboration' @{ 'spo-tenant-settings-graph' = @{ sharingCapability = 'disabled'; sharingDomainRestrictionMode = 'none' } } $script:Locked
        $by['CL-004'].status | Should -Be 'pass'
        $by['CL-006'].status | Should -Be 'pass'
    }

    It 'still asks for both where existing guests may be shared with, and has no answer for a level not returned' {
        $open = $script:Spo.Clone(); $open.SharingCapability = 'ExistingExternalUserSharingOnly'
        $by = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $open } $script:Locked
        $by['CL-004'].status | Should -Be 'fail'
        $by['CL-006'].status | Should -Be 'fail'
        $unsaid = $script:Spo.Clone(); $unsaid.Remove('SharingCapability')
        $by = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $unsaid } $script:Locked
        $by['CL-004'].status | Should -Be 'notEvaluated'
        $by['CL-006'].status | Should -Be 'notEvaluated'
    }

    It 'asks nothing about what guests may share on where nothing can be shared outside (CL-026)' {
        (& $script:Judge 'collaboration' @{ 'spo-tenant-settings' = ($script:Spo + @{ PreventExternalUsersFromResharing = $false }) } $script:Locked)['CL-026'].status | Should -Be 'pass'
        (& $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $script:Spo } $script:Locked)['CL-026'].status | Should -Be 'pass' -Because 'the switch that did not come back would change nothing'
        (& $script:Judge 'collaboration' @{ 'spo-tenant-settings-graph' = @{ sharingCapability = 'disabled'; sharingDomainRestrictionMode = 'none'; isResharingByExternalUsersEnabled = $true } } $script:Locked)['CL-026'].status | Should -Be 'pass'
        $open = $script:Spo + @{ PreventExternalUsersFromResharing = $false }; $open.SharingCapability = 'ExistingExternalUserSharingOnly'
        (& $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $open } $script:Locked)['CL-026'].status | Should -Be 'fail'
        $open.Remove('SharingCapability')
        (& $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $open } $script:Locked)['CL-026'].status | Should -Be 'notEvaluated'
    }

    It 'does not call guests in Teams governed because SharePoint shares nothing' {
        $by = & $script:Judge 'collaboration' @{ 'spo-tenant-settings' = $script:Spo; 'teams-federation' = @{ AllowFederatedUsers = $false; AllowedDomains = '' }; 'teams-client-config' = @{ AllowGuestUser = $true } } $script:Locked
        $by['CL-012'].status | Should -Be 'fail'
    }
}

Describe 'What CL-013 judges and is mapped to' {
    It 'claims neither "only invited users" nor "anonymous users cannot join", which it does not judge' {
        $refs = (& $script:Check 'CL-013')['references']
        foreach ($id in 'meeting_autoadmitusers_v1', 'meeting_restrictanonymousjoin_v1') { @($refs['secureScore']) | Should -Not -Contain $id }
        foreach ($id in 'MT.1045', 'MT.1046') { @($refs['maester']) | Should -Not -Contain $id }
        @($refs['maester']) | Should -Contain 'MT.1047'
        $maester = @(InModuleScope TenantKeep.Posture { Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) } | Where-Object { $_.name -eq 'maester' })[0]
        foreach ($id in 'MT.1045', 'MT.1046') { $i = @($maester.items | Where-Object { $_.id -eq $id })[0]; $i.reason | Should -Be 'planned'; $i.note | Should -Match 'CL-013' }
    }

    It 'says what people in the organization and guests (Microsoft''s default) lets through' {
        $c = & $script:Check 'CL-013'
        $c['title'] | Should -Not -Match 'external'
        $c['narrative'] | Should -Match 'guest'
    }

    It 'says that people who were invited skip the lobby, from another organisation too, and when trusted ones may' {
        $c = & $script:Check 'CL-013'
        $c['narrative'] | Should -Match 'invited'
        $c['narrative'] | Should -Match 'trusted'
        $c['title'] | Should -Match 'uninvited'
        $c['userImpact']['text'] | Should -Match 'not invited'
    }

    It 'passes people in the organization and guests, and people who were invited' {
        $set = { param([string] $Value) @{ 'teams-federation' = @{ AllowFederatedUsers = $true; AllowedDomains = 'AllowAllKnownDomains' }; 'teams-meeting-policy-global' = @{ AutoAdmittedUsers = $Value; AllowAnonymousUsersToStartMeeting = $false } } }
        (& $script:Judge 'collaboration' (& $set 'EveryoneInCompany'))['CL-013'].status | Should -Be 'pass'
        (& $script:Judge 'collaboration' (& $set 'InvitedUsers'))['CL-013'].status | Should -Be 'pass'
        (& $script:Judge 'collaboration' (& $set 'Everyone'))['CL-013'].status | Should -Be 'fail'
    }

    It 'judges trusted organizations by the domains external access allows: <Case>' -ForEach @(
        @{ Case = 'open to every domain'; Fed = @{ AllowFederatedUsers = $true; AllowedDomains = 'AllowAllKnownDomains' }; Policy = 'OrganizationDefault'; Start = $false; Status = 'fail' }
        @{ Case = 'an allow list'; Fed = @{ AllowFederatedUsers = $true; AllowedDomains = 'partner.example' }; Policy = 'OrganizationDefault'; Start = $false; Status = 'pass' }
        @{ Case = 'external access off'; Fed = @{ AllowFederatedUsers = $false; AllowedDomains = 'AllowAllKnownDomains' }; Policy = 'OrganizationDefault'; Start = $false; Status = 'pass' }
        @{ Case = 'the switch did not come back'; Fed = @{ AllowedDomains = 'partner.example' }; Policy = 'OrganizationDefault'; Start = $false; Status = 'notEvaluated' }
        @{ Case = 'not read'; Fed = $null; Policy = 'OrganizationDefault'; Start = $false; Status = 'notEvaluated' }
        @{ Case = 'an allow list and a policy that opens every domain'; Fed = @{ AllowFederatedUsers = $true; AllowedDomains = 'partner.example' }; Policy = 'AllowAllExternalDomains'; Start = $false; Status = 'notEvaluated' }
        @{ Case = 'open, whoever may start a meeting'; Fed = $null; Start = $true; Policy = 'OrganizationDefault'; Status = 'fail' }
    ) {
        $files = @{ 'spo-tenant-settings' = @{ SharingCapability = 'Disabled' }; 'teams-meeting-policy-global' = @{ AutoAdmittedUsers = 'EveryoneInSameAndFederatedCompany'; AllowAnonymousUsersToStartMeeting = $Start }; 'teams-external-access' = @(@{ Identity = 'Global'; EnableFederationAccess = $true; CommunicationWithExternalOrgs = $Policy }) }
        if ($Fed) { $files['teams-federation'] = $Fed }
        $r = (& $script:Judge 'collaboration' $files)['CL-013']
        $r.status | Should -Be $Status
        if ($Status -eq 'notEvaluated') { $r.reason | Should -Match 'trusted' }
    }
}

Describe 'External access policies that set their own domains (CL-010)' {
    BeforeAll {
        $script:Fed = { param($Policies, [hashtable] $Org = @{}) $f = @{ AllowFederatedUsers = $true; AllowedDomains = 'partner.example' }; foreach ($k in $Org.Keys) { $f[$k] = $Org[$k] }; $files = @{ 'teams-federation' = $f }; if ($null -ne $Policies) { $files['teams-external-access'] = @($Policies) }; (& $script:Judge 'collaboration' $files)['CL-010'] }
        $script:Pol = { param([string] $Name, $Comm = 'OrganizationDefault', $On = $true) $p = @{ Identity = $Name }; if ($null -ne $On) { $p.EnableFederationAccess = $On }; if ($null -ne $Comm) { $p.CommunicationWithExternalOrgs = $Comm }; $p }
        $script:Global = & $script:Pol 'Global'
    }

    It 'has no answer where a policy opens every domain to whoever holds it, and names the policy' -ForEach @(@{ Value = 'AllowAllExternalDomains' }, @{ Value = 'BlockSpecificExternalDomains' }) {
        $r = & $script:Fed @($script:Global, (& $script:Pol 'Tag:Sales' $Value))
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Sales'
        $r.reason | Should -Match 'assigned'
    }

    It 'passes an allow list where every policy follows it, names its own domains, blocks all, or is off' {
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' 'AllowSpecificExternalDomains'), (& $script:Pol 'Tag:B' 'BlockAllExternalDomains'), (& $script:Pol 'Tag:C' 'AllowAllExternalDomains' $false))).status | Should -Be 'pass'
    }

    It 'has no answer where the policies were not read or one does not say' {
        (& $script:Fed $null).status | Should -Be 'notEvaluated'
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' $null))).status | Should -Be 'notEvaluated'
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' 'AllowAllExternalDomains' $null))).status | Should -Be 'notEvaluated'
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' 'SomethingNew'))).status | Should -Be 'notEvaluated'
    }

    It 'has no answer for a list that came back empty, where Teams always has the Global policy' {
        $r = & $script:Fed @()
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'empty'
    }

    It 'words the reason for one policy and for several' {
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' $null))).reason | Should -Match '1 external access policy does not say which outside domains it allows'
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' $null), (& $script:Pol 'Tag:B' $null))).reason | Should -Match '2 external access policies do not say which outside domains they allow'
        (& $script:Fed @($script:Global, (& $script:Pol 'Tag:A' 'AllowAllExternalDomains'))).reason | Should -Match '1 external access policy lets in domains that are not on it \(A\), for whoever it is assigned to'
    }

    It 'fails open federation and passes federation off, whatever the policies say or whether they were read' {
        (& $script:Fed $null @{ AllowedDomains = 'AllowAllKnownDomains' }).status | Should -Be 'fail'
        (& $script:Fed $null @{ AllowFederatedUsers = $false }).status | Should -Be 'pass'
        (& $script:Fed @(& $script:Pol 'Tag:A' 'AllowAllExternalDomains') @{ AllowFederatedUsers = $false }).status | Should -Be 'pass' -Because 'Microsoft: with the organization setting off, the policies'' domains do not apply'
    }
}

Describe 'Texts of features with a date or a licence (CL-019, CL-028)' {
    It 'asks for the idle sign-out only where Entra ID P1 is held' {
        @((& $script:Check 'CL-019')['license']) | Should -Be @('P1')
    }
    It 'says live events are retired and until when the scheduled ones run' {
        $n = (& $script:Check 'CL-028')['narrative']
        $n | Should -Match 'June 30, 2026'
        $n | Should -Match 'February 28, 2027'
        $n | Should -Match 'town hall'
    }
}

Describe 'The oversharing baseline is dated by its report (CP-003, CP-017)' {
    BeforeAll {
        $script:Base = @{ 'exo-01-audit-config' = @{ UnifiedAuditLogIngestionEnabled = $true } }
        $script:Csv = { param([string] $Date, [string] $Url = 'https://contoso.sharepoint.example/sites/a') "Site URL,Anyone link count,People In Your Org link count,EEEU permission count,Everyone permission count$(if ($Date) { ',Report Date' })`n$Url,0,0,0,0$(if ($Date) { ",$Date" })" }
        $script:Today = [datetime]::UtcNow.ToString('yyyy-MM-dd')
        $script:Gate = { param([hashtable] $Imports) (& $script:Judge 'copilot' $script:Base @{ copilot = 'deployed' } $Imports) }
    }

    It 'fails a report dated two years ago, whatever its name says and whenever it was copied in' {
        $by = & $script:Gate @{ "site-permissions-sharepoint-$($script:Today).csv" = (& $script:Csv '2024-01-05') }
        $by['CP-003'].status | Should -Be 'fail'
        $by['CP-017'].status | Should -Be 'fail'
    }
    It 'passes a report dated today' {
        (& $script:Gate @{ 'r.csv' = (& $script:Csv $script:Today) })['CP-003'].status | Should -Be 'pass'
    }
    It 'has no answer, and keeps the rest of the domain, for a date that cannot be told: <Date>' -ForEach @(
        @{ Date = 'soon' }, @{ Date = '25/11/2026' }, @{ Date = '02/03/2026' }, @{ Date = '3/2/26' }, @{ Date = '2026-13-45' }, @{ Date = '2099-01-05' }, @{ Date = '20261120' }
    ) {
        $by = & $script:Gate @{ 'r.csv' = (& $script:Csv $Date) }
        $by['CP-003'].status | Should -Be 'notEvaluated'
        $by['CP-003'].reason | Should -Match 'date'
        $by['CP-003'].reason | Should -Not -Match 'failed'
        $by['CP-017'].status | Should -Be 'notEvaluated'
        $by['CP-001'].status | Should -Be 'pass'
    }
    It 'reads a date that can only be read one way: <Date>' -ForEach @(@{ Date = '2024-01-05T10:00:00Z' }, @{ Date = '1/25/2024 10:00:00 AM' }, @{ Date = '2024-01-05 10:00:00' }, @{ Date = '5/5/2024' }, @{ Date = 'Jan 5 2024' }) {
        (& $script:Gate @{ 'r.csv' = (& $script:Csv $Date) })['CP-003'].status | Should -Be 'fail'
    }
    It 'reads the date the same way whatever the culture of the machine' {
        $was = [cultureinfo]::CurrentCulture
        try { [cultureinfo]::CurrentCulture = [cultureinfo]'de-DE'; (& $script:Gate @{ 'r.csv' = (& $script:Csv '1/25/2024') })['CP-003'].status | Should -Be 'fail' }
        finally { [cultureinfo]::CurrentCulture = $was }
    }
    It 'keeps the domain where a CSV there cannot be read as one' {
        $by = & $script:Gate @{ 'twice.csv' = "Site URL,Site URL,Anyone link count,People In Your Org link count,EEEU permission count,Everyone permission count`na,b,0,0,0,0"; 'empty.csv' = '' }
        $by['CP-003'].status | Should -Be 'notEvaluated'
        $by['CP-001'].status | Should -Be 'pass'
    }
    It 'summarises a report with no date that can be told, and gives it none' {
        $client = Join-Path $script:Root 'undated'; $imports = Join-Path $client 'imports' 'sam-dag'
        New-Item -ItemType Directory -Path $imports -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $imports 'r.csv') -Value (& $script:Csv '02/03/2026')
        $s = InModuleScope TenantKeep.Posture -Parameters @{ C = $client } { Write-PostureSharingSummary -Client $C -Folder $C -Confirm:$false }
        $s.totals.sites | Should -Be 1
        $s.reportDateUtc | Should -BeNullOrEmpty
    }
    It 'has no answer for a file that is not the site permissions report, one with no date, or OneDrive alone' {
        (& $script:Gate @{ "notes_$($script:Today).csv" = 'a,b' })['CP-003'].status | Should -Be 'notEvaluated'
        (& $script:Gate @{ "list_$($script:Today).json" = '{}' })['CP-003'].status | Should -Be 'notEvaluated'
        (& $script:Gate @{ "site-permissions-sharepoint-$($script:Today).csv" = (& $script:Csv '') })['CP-003'].status | Should -Be 'notEvaluated'
        $oneDrive = (& $script:Gate @{ 'o.csv' = (& $script:Csv $script:Today 'https://contoso-my.sharepoint.example/personal/a') })
        $oneDrive['CP-003'].status | Should -Be 'notEvaluated'
        $oneDrive['CP-017'].status | Should -Be 'notEvaluated'
    }
}

Describe 'Restricted content discovery is a dated review (CP-008)' {
    It 'can be met, missed, and left without an answer' {
        $today = [datetime]::UtcNow.ToString('yyyy-MM-dd')
        $base = @{ 'exo-01-audit-config' = @{ UnifiedAuditLogIngestionEnabled = $true } }
        (& $script:Judge 'copilot' $base @{ attestations = @{ restrictedDiscoveryReviewedUtc = "$($today)T00:00:00Z" } })['CP-008'].status | Should -Be 'pass'
        (& $script:Judge 'copilot' $base @{ attestations = @{ restrictedDiscoveryReviewedUtc = '2020-01-01T00:00:00Z' } })['CP-008'].status | Should -Be 'fail'
        $none = (& $script:Judge 'copilot' $base)['CP-008']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'Record the date'
        $none.reason | Should -Not -Match 'not collected yet'
    }
}

Describe 'What the operations checks say they judge (OP-001, OP-007, HY-004)' {
    It 'titles OP-001 for the profile answer it reads and points to AZ-027 for the sources' {
        $c = & $script:Check 'OP-001'
        $c['title'] | Should -Not -Match 'sources'
        $c['narrative'] | Should -Match 'AZ-027'
        $c['narrative'] | Should -Not -Match 'will later'
    }
    It 'titles OP-007 for the service it looks for, and each of the two names the other' {
        $c = & $script:Check 'OP-007'
        $c['title'] | Should -Not -Match 'routed'
        $c['narrative'] | Should -Match 'HY-004'
        $c['narrative'] | Should -Not -Match 'once the Azure collector exists'
        (& $script:Check 'HY-004')['narrative'] | Should -Match 'OP-007'
    }
}

Describe 'The expiry calendar and credentials that lapsed long ago (OP-006)' {
    BeforeAll {
        $script:Soon = [datetime]::UtcNow.AddDays(10).ToString('o'); $script:Later = [datetime]::UtcNow.AddDays(400).ToString('o')
        $script:Calendar = { param([hashtable] $App) $row = @{ DisplayName = 'Sync'; AppId = 'a'; Secrets = 2; Certs = 0 }; foreach ($k in $App.Keys) { $row[$k] = $App[$k] }; (& $script:Judge 'operations' @{ '10-app-registrations' = @($row); '10-service-principals' = @() })['OP-006'] }
    }

    It 'passes an app with an old lapsed secret and a valid one far off' {
        (& $script:Calendar @{ EarliestExpiry = '2023-01-01T00:00:00Z'; ExpiredCredentials = 1; NextExpiry = $script:Later; LatestExpiry = $script:Later }).status | Should -Be 'pass'
    }
    It 'fails it when the valid one is near its date' {
        $r = & $script:Calendar @{ EarliestExpiry = '2023-01-01T00:00:00Z'; ExpiredCredentials = 1; NextExpiry = $script:Soon; LatestExpiry = $script:Soon }
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'expires in'
    }
    It 'fails an app whose every credential lapsed, from the day the last one did' {
        $r = & $script:Calendar @{ EarliestExpiry = '2023-01-01T00:00:00Z'; ExpiredCredentials = 2; NextExpiry = $null; LatestExpiry = [datetime]::UtcNow.AddDays(-5).ToString('o') }
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'expired [56] day'
    }
    It 'has no answer in evidence from before the two dates where a lapsed credential hides the next date' {
        (& $script:Calendar @{ EarliestExpiry = '2023-01-01T00:00:00Z'; ExpiredCredentials = 1 }).status | Should -Be 'notEvaluated'
        (& $script:Calendar @{ EarliestExpiry = $script:Later; ExpiredCredentials = 0 }).status | Should -Be 'pass' -Because 'none lapsed, so the earliest is the next'
        $two = & $script:Calendar @{ EarliestExpiry = '2023-01-01T00:00:00Z'; ExpiredCredentials = 2 }
        $two.status | Should -Be 'fail' -Because 'both have lapsed'
        $two.affected[0].detail | Should -Match 'first of its credentials to lapse' -Because 'the day the last one did is not in this evidence'
        $one = & $script:Calendar @{ Secrets = 1; EarliestExpiry = '2023-01-01T00:00:00Z'; ExpiredCredentials = 1 }
        $one.status | Should -Be 'fail'
        $one.affected[0].detail | Should -Not -Match 'first of its' -Because 'one credential has one end'
        (& $script:Calendar @{ ExpiredCredentials = 0 }).status | Should -Be 'notEvaluated' -Because 'a row with credentials and no date does not say when they end'
        (& $script:Calendar @{ Secrets = 0; EarliestExpiry = $null; ExpiredCredentials = 0 }).status | Should -Be 'pass' -Because 'no credential, no date'
    }
    It 'has no answer where nothing near its date was read and an application came without its credentials' {
        $far = @{ DisplayName = 'Far'; AppId = 'a'; Secrets = 1; Certs = 0; EarliestExpiry = $script:Later; NextExpiry = $script:Later; LatestExpiry = $script:Later; ExpiredCredentials = 0 }
        $r = (& $script:Judge 'operations' @{ '10-app-registrations' = @($far, @{ DisplayName = 'Unsent'; AppId = 'b' }); '10-service-principals' = @() })['OP-006']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '1 application registration\(s\) do not say when their next credential ends'
        $saml = @{ DisplayName = 'Payroll'; AppId = 'p'; PreferredSingleSignOnMode = 'saml' }
        $r = (& $script:Judge 'operations' @{ '10-app-registrations' = @($far); '10-service-principals' = @($saml) })['OP-006']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '1 SAML application\(s\) do not say when their signing certificate ends'
        (& $script:Judge 'operations' @{ '10-app-registrations' = @($far); '10-service-principals' = @(@{ DisplayName = 'Other'; AppId = 'o'; PreferredSingleSignOnMode = $null }, ($saml + @{ SamlCertExpiry = $null })) })['OP-006'].status | Should -Be 'pass' -Because 'one has no SAML sign-in and the other has no certificate'
    }
    It 'fails on what is near its date and says it is at least that many' {
        $near = @{ DisplayName = 'Near'; AppId = 'a'; Secrets = 1; Certs = 0; EarliestExpiry = $script:Soon; NextExpiry = $script:Soon; LatestExpiry = $script:Soon; ExpiredCredentials = 0 }
        $r = (& $script:Judge 'operations' @{ '10-app-registrations' = @($near, @{ DisplayName = 'Unsent'; AppId = 'b' }); '10-service-principals' = @() })['OP-006']
        $r.status | Should -Be 'fail'
        ($r | ConvertTo-Json -Depth 8) | Should -Match 'the calendar is everything else, so at least this many are on it'
    }
}

Describe 'Windows LAPS backed up to Entra ID (HY-020)' {
    BeforeAll {
        $script:Laps = {
            param([int] $Covered, $Entra)
            $files = @{ 'ad-01-forest-domain' = @{ CollectedUtc = '2026-11-20T00:00:00Z' }; 'ad-06-computers-summary' = @{ EnabledComputers = 120; ActiveWindowsNonDc = 100; WindowsLaps = $Covered; LegacyLaps = 0 } }
            if ($null -ne $Entra) { $files['02-device-registration-policy'] = $Entra }
            (& $script:Judge 'hybrid' $files @{ identityModel = 'hybrid-connect' })['HY-020']
        }
        $script:On = @{ localAdminPassword = @{ isEnabled = $true } }; $script:Off = @{ localAdminPassword = @{ isEnabled = $false } }
    }

    It 'has no answer for a fleet that may back up to Entra ID, where Active Directory holds no password' {
        $r = & $script:Laps 0 $script:On
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '0 of 100'
        $r.reason | Should -Match 'Entra ID'
    }
    It 'fails where Entra ID takes no LAPS password, and passes enough computers in Active Directory either way' {
        (& $script:Laps 80 $script:Off).status | Should -Be 'fail'
        (& $script:Laps 96 $script:Off).status | Should -Be 'pass'
        (& $script:Laps 96 $script:On).status | Should -Be 'pass'
        (& $script:Laps 96 $null).status | Should -Be 'pass'
    }
    It 'has no answer below the threshold where the Entra switch was not read or does not say' {
        (& $script:Laps 80 $null).status | Should -Be 'notEvaluated'
        (& $script:Laps 80 @{ id = 'deviceRegistrationPolicy' }).status | Should -Be 'notEvaluated'
    }
    It 'says which checks judge the Entra side, and that its computers are not counted one by one' {
        $n = (& $script:Check 'HY-020')['narrative']
        $n | Should -Match 'DEV-045 and EP-004'
        $n | Should -Match 'not counted one by one'
    }
    It 'does not count Maester''s test for the retired LAPS as covered' {
        @((& $script:Check 'HY-020')['references']['maester']) | Should -Not -Contain 'AD-SCH-05'
    }
}

Describe 'What the framework baselines promise' {
    It '<_> promises no severity change it does not make' -ForEach 'hipaa', 'nist-800-171', 'cmmc-2', 'nist-csf-2', 'iso-27001-2022', 'standard' {
        $b = Get-Content -Raw -LiteralPath (Join-Path $script:BaselineFolder "$_.json") | ConvertFrom-Json -AsHashtable
        if (@($b['severity'].get_Keys()).Count -eq 0) { $b['description'] | Should -Not -Match '(?i)lift|raised|to High' }
    }
    It 'the profile question and the guide promise no severity lift and no crosswalk from the answer alone' {
        foreach ($f in 'TenantKeep.Posture/Public/New-PostureProfile.ps1', 'docs/profile.md') {
            $line = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..' $f) | Where-Object { $_ -match 'hipaa' -and $_ -match '(?i)crosswalk' })
            $line.Count | Should -BeGreaterThan 0
            $line | Should -Not -Match 'severity lift'
            $line | Should -Match 'baseline'
        }
    }
    It 'the profile guide names the baseline that does change severities' {
        $raising = @(Get-ChildItem -LiteralPath $script:BaselineFolder -Filter '*.json' | Where-Object { @((Get-Content -Raw -LiteralPath $_.FullName | ConvertFrom-Json -AsHashtable)['severity'].get_Keys()).Count } | ForEach-Object BaseName)
        $line = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..' 'docs' 'profile.md') | Where-Object { $_ -match '^\| `frameworks` \|' })
        $line | Should -Not -Match 'no baseline shipped'
        foreach ($name in $raising) { $line | Should -Match $name }
    }
    It 'names each CMMC practice one way, with the Level 2 number, in a domain the baselines list' {
        $ids = @($script:Catalog.checks | ForEach-Object { [string]$_['frameworks']['cmmc'] } | Where-Object { $_ } | Sort-Object -Unique)
        @($ids | Group-Object { ($_ -split '-')[-1] } | Where-Object Count -gt 1 | ForEach-Object { $_.Group -join ' and ' }) | Should -BeNullOrEmpty
        foreach ($name in 'cmmc-2', 'nist-800-171') {
            $groups = (Get-Content -Raw -LiteralPath (Join-Path $script:BaselineFolder "$name.json") | ConvertFrom-Json -AsHashtable)['crosswalk']['groups']
            $groups.Contains('CP') | Should -BeFalse -Because 'CMMC has no contingency planning domain'
            @($ids | Where-Object { $_ -notmatch '^([A-Z]{2})\.L2-3\.\d{1,2}\.\d{1,2}$' -or -not $groups.Contains($_.Substring(0, 2)) }) | Should -BeNullOrEmpty
        }
    }
}
