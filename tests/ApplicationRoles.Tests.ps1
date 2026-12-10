# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# ID-080: no application or managed identity holds a permanent privileged directory role, directly or through a group.
# Microsoft's own service principals (by the tenant that owns them) and the roles of Entra Connect's own identity (by
# role id) are left out, and nothing else: what ID-007 and ID-051 fail is counted here too.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-approles-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Microsoft = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
    $script:RoleIds = @{ 'Global Administrator' = '62e90394-69f5-4237-9190-012177145e10'; 'Application Administrator' = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'; 'Partner Tier2 Support' = 'e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8'; 'Reports Reader' = '4a5d8f65-41da-4de4-8968-e035b65339cf'; 'Directory Synchronization Accounts' = 'd29b2b05-8046-44ba-8758-1e26182fcf32' }
    $script:Assign = {
        param([string] $Role, [string] $Id, [hashtable] $Set = @{})
        $r = [ordered]@{ Role = $Role; RoleDefinitionId = $script:RoleIds[$Role]; AssignmentType = 'Assigned'; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01T00:00:00Z'; EndDateTime = $null; PrincipalType = 'servicePrincipal'; PrincipalName = "Name of $Id"; PrincipalId = $Id }
        foreach ($k in $Set.Keys) { if ($null -eq $Set[$k]) { $r.Remove($k) } else { $r[$k] = $Set[$k] } }
        $r
    }
    $script:Group = { param([string] $Role) & $script:Assign $Role 'g-1' @{ PrincipalType = 'group'; PrincipalName = 'SG-Admins' } }
    $script:Member = { param([string] $Role, [string] $Id, [string] $Type = 'Assigned') [ordered]@{ ServicePrincipalId = $Id; AppId = "app-$Id"; DisplayName = "Name of $Id"; AccountEnabled = $true; Role = $Role; RoleDefinitionId = $script:RoleIds[$Role]; DirectoryScopeId = '/'; AssignmentType = $Type; Held = $(if ($Type -eq 'Eligible') { 'EligibleGroup' } else { 'Group' }); GroupId = 'g-1'; GroupName = 'SG-Admins' } }
    $script:Sp = {
        param([string] $Id, [hashtable] $Set = @{})
        $r = [ordered]@{ Id = $Id; AppId = "app-$Id"; DisplayName = "App $Id"; AccountEnabled = $true; ServicePrincipalType = 'Application'; AppOwnerOrganizationId = 'own-tenant'; HomeTenantApp = $true }
        foreach ($k in $Set.Keys) { if ($null -eq $Set[$k]) { $r.Remove($k) } else { $r[$k] = $Set[$k] } }
        $r
    }
    # The tenant: one break-glass person, the rows given, and the files a run writes. A file named in -Without is not there.
    $script:Judge = {
        param([object[]] $Active = @(), [object[]] $Apps = @(), [object[]] $Members = @(), [string[]] $NotRead = @(), [string[]] $Without = @(), [hashtable] $More = @{}, [string] $Baseline = 'standard')
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $files = @{
            '04-role-assignments-active' = @([ordered]@{ Role = 'Global Administrator'; RoleDefinitionId = $script:RoleIds['Global Administrator']; AssignmentType = 'Assigned'; DirectoryScopeId = '/'; PrincipalType = 'user'; PrincipalName = 'BreakGlass-01'; PrincipalUpn = 'breakglass01@contoso.example'; PrincipalSynced = $false; PrincipalId = 'u-1' }) + $Active
            '04-role-privilege' = @($script:RoleIds.Keys | ForEach-Object { [ordered]@{ Id = $script:RoleIds[$_]; DisplayName = $_; IsBuiltIn = $true; IsPrivileged = ($_ -ne 'Reports Reader') } })
            '04-role-holders-service-principals' = @($Members)
            '04-role-holders-service-principals-summary' = @{ GroupsHoldingRoles = 1; GroupsRead = 1 - $NotRead.Count; ServicePrincipalGroupsNotRead = @($NotRead) }
            '10-service-principals' = @($Apps)
        }
        foreach ($k in $More.Keys) { $files[$k] = $More[$k] }
        foreach ($k in $files.Keys) { if ($k -notin $Without) { ConvertTo-Json -InputObject $files[$k] -Depth 6 | Set-Content -LiteralPath (Join-Path $dir "$k.json") } }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $script:Last = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain identity -Baseline $Baseline -PassThru).results) { $script:Last[[string]$x.id] = $x }
        $script:Last['ID-080']
    }
    $script:Agents = @{ '10-agent-identities' = @(@{ Id = 'ag'; DisplayName = 'Agent' }); '10-agent-blueprint-principals' = @(@{ Id = 'bp'; DisplayName = 'Blueprint' }); '10-agent-users' = @() }
    $script:List = { param($r) @($r.affected | ForEach-Object { "$($_.name) ($($_.detail))" }) }
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'An application with a permanent privileged role (ID-080)' {
    It 'passes a tenant where no application holds a role, with or without the service principal list' {
        (& $script:Judge).status | Should -Be 'pass'
        (& $script:Judge -Without '10-service-principals').status | Should -Be 'pass' -Because 'there is nobody to look up in it'
    }

    It 'fails an application, another organisation''s application and a managed identity, each by its name and kind' {
        $r = & $script:Judge @((& $script:Assign 'Application Administrator' 'a'), (& $script:Assign 'Partner Tier2 Support' 'b'), (& $script:Assign 'Application Administrator' 'm')) @(
            (& $script:Sp 'a'), (& $script:Sp 'b' @{ AppOwnerOrganizationId = 'partner-tenant'; HomeTenantApp = $false }), (& $script:Sp 'm' @{ ServicePrincipalType = 'ManagedIdentity'; AppOwnerOrganizationId = $script:Microsoft; HomeTenantApp = $false }))
        $r.status | Should -Be 'fail'
        & $script:List $r | Should -Be @(
            'App a: Application Administrator (application, permanent)'
            'App b: Partner Tier2 Support (application published by another organisation, permanent)'
            'App m: Application Administrator (managed identity, permanent)'
        )
    }

    It 'leaves out Microsoft''s own service principal by the tenant that owns it, and never by its name' {
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'x')) @((& $script:Sp 'x' @{ AppOwnerOrganizationId = $script:Microsoft; HomeTenantApp = $false }))).status | Should -Be 'pass'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'x' @{ PrincipalName = 'Microsoft Graph' })) @((& $script:Sp 'x' @{ DisplayName = 'Microsoft Graph' }))).status | Should -Be 'fail'
    }

    It 'leaves out the sync roles of Entra Connect by their ids, says so, and counts any other role the same application holds' {
        $r = & $script:Judge @((& $script:Assign 'Directory Synchronization Accounts' 'c')) @((& $script:Sp 'c'))
        $r.status | Should -Be 'pass'
        $r.reason | Should -Match '^1 application left out: it holds a directory synchronization role'
        $r.reason | Should -Not -Match 'App c'
        (& $script:Judge @((& $script:Assign 'Directory Synchronization Accounts' 'c'), (& $script:Assign 'Directory Synchronization Accounts' 'd')) @((& $script:Sp 'c'), (& $script:Sp 'd'))).reason | Should -Match '^2 applications left out: they hold a directory synchronization role'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'c' @{ PrincipalName = 'ConnectSyncProvisioning_SRV1' })) @((& $script:Sp 'c' @{ DisplayName = 'ConnectSyncProvisioning_SRV1' }))).status | Should -Be 'fail' -Because 'a name is anyone''s to choose'
        $custom = & $script:Judge @((& $script:Assign 'Directory Synchronization Accounts' 'c' @{ RoleDefinitionId = 'a-custom-role' })) @((& $script:Sp 'c'))
        $custom.status | Should -Be 'fail' -Because 'a custom role can carry the name'
        $noId = & $script:Judge @((& $script:Assign 'Directory Synchronization Accounts' 'c' @{ RoleDefinitionId = $null })) @((& $script:Sp 'c'))
        $noId.status | Should -Be 'notEvaluated'
    }

    It 'counts a role held for good through a group, once, and not one the group is eligible for' {
        $r = & $script:Judge @((& $script:Group 'Application Administrator'), (& $script:Assign 'Application Administrator' 'b')) @((& $script:Sp 'a'), (& $script:Sp 'b')) @((& $script:Member 'Application Administrator' 'a'), (& $script:Member 'Application Administrator' 'b'))
        & $script:List $r | Should -Be @('App a: Application Administrator (application, through a group)', 'App b: Application Administrator (application, permanent)')
        (& $script:Judge @() @((& $script:Sp 'a')) @((& $script:Member 'Application Administrator' 'a' 'Eligible'))).status | Should -Be 'pass'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'a' @{ AssignmentType = 'Activated' })) @((& $script:Sp 'a'))).status | Should -Be 'pass'
    }

    It 'counts Global Administrator held directly, which ID-007 fails as well, and through a group' {
        $r = & $script:Judge @((& $script:Assign 'Global Administrator' 'a')) @((& $script:Sp 'a'))
        $r.status | Should -Be 'fail' -Because $r.reason
        & $script:List $r | Should -Be @('App a: Global Administrator (application, permanent)')
        $script:Last['ID-007'].status | Should -Be 'fail'
        (& $script:Judge @((& $script:Group 'Global Administrator')) @((& $script:Sp 'a')) @((& $script:Member 'Global Administrator' 'a'))).status | Should -Be 'fail'
    }

    It 'counts an agent''s role, which ID-051 fails as well, and names it as an agent where <What>' -ForEach @(
        @{ What = 'an agent list says so'; Type = 'servicePrincipal'; Id = 'ag'; Detail = 'agent identity' }
        @{ What = 'the blueprint list says so'; Type = 'servicePrincipal'; Id = 'bp'; Detail = 'agent blueprint principal' }
        @{ What = 'the assignment''s own type is an agent''s'; Type = 'agentIdentity'; Id = 'ag'; Detail = 'agent identity' }
        @{ What = 'the assignment''s own type is a blueprint''s'; Type = 'agentIdentityBlueprintPrincipal'; Id = 'bp'; Detail = 'agent blueprint principal' }
        @{ What = 'the assignment''s type says so without the lists'; Type = 'agentIdentity'; Id = 'ag'; Detail = 'agent identity'; Without = @('10-agent-identities', '10-agent-blueprint-principals', '10-agent-users') }
        @{ What = 'nothing does, as an application'; Type = 'servicePrincipal'; Id = 'ag'; Detail = 'application'; Without = @('10-agent-identities', '10-agent-blueprint-principals', '10-agent-users') }
    ) {
        $without = @($(if ($_.ContainsKey('Without')) { $_.Without }))
        $r = & $script:Judge @((& $script:Assign 'Application Administrator' $Id @{ PrincipalType = $Type })) @((& $script:Sp $Id)) -More $script:Agents -Without $without
        $r.status | Should -Be 'fail' -Because $r.reason
        & $script:List $r | Should -Be @("App ${Id}: Application Administrator ($Detail, permanent)")
        $script:Last['ID-051'].status | Should -Be $(if ($without) { 'notEvaluated' } else { 'fail' })
    }

    It 'names an agent that holds the role through a group, and leaves out Microsoft''s own' {
        $r = & $script:Judge @((& $script:Group 'Application Administrator')) @((& $script:Sp 'ag')) @((& $script:Member 'Application Administrator' 'ag')) -More $script:Agents
        & $script:List $r | Should -Be @('App ag: Application Administrator (agent identity, through a group)')
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'ag')) @((& $script:Sp 'ag' @{ AppOwnerOrganizationId = $script:Microsoft; HomeTenantApp = $false })) -More $script:Agents).status | Should -Be 'pass'
    }

    It 'has no answer for an agent that is not in the service principal list' {
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'ag' @{ PrincipalType = 'agentIdentity' })) -More $script:Agents).status | Should -Be 'notEvaluated'
    }

    It 'fails in a run whose baseline leaves <Excluded> out' -ForEach @(
        @{ Excluded = 'ID-007'; Role = 'Global Administrator'; Id = 'a' }
        @{ Excluded = 'ID-051'; Role = 'Application Administrator'; Id = 'ag' }
    ) {
        $file = Join-Path $script:Root "baseline-$Excluded.json"
        @{ name = "no-$Excluded"; checks = @('domain:identity'); exclude = @($Excluded) } | ConvertTo-Json | Set-Content -LiteralPath $file
        $r = & $script:Judge @((& $script:Assign $Role $Id)) @((& $script:Sp $Id)) -More $script:Agents -Baseline $file
        $script:Last.ContainsKey($Excluded) | Should -BeFalse
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'judges a role by Entra''s mark, and without the marks only a role on the catalog''s list' {
        (& $script:Judge @((& $script:Assign 'Reports Reader' 'a')) @((& $script:Sp 'a'))).status | Should -Be 'pass'
        $fail = & $script:Judge @((& $script:Assign 'Application Administrator' 'a')) @((& $script:Sp 'a')) -Without '04-role-privilege'
        $fail.status | Should -Be 'fail'
        $fail.reason | Should -Match '04-role-privilege\.json was not collected'
        (& $script:Judge @((& $script:Assign 'Partner Tier2 Support' 'a')) @((& $script:Sp 'a')) -Without '04-role-privilege').status | Should -Be 'notEvaluated'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'a' @{ Role = 'Custom Operator' })) @((& $script:Sp 'a'))).status | Should -Be 'notEvaluated' -Because 'the file does not classify the role'
    }

    It 'has no answer when <What>, and still fails on another application' -ForEach @(
        @{ What = 'the application is not in the list'; Active = { & $script:Assign 'Application Administrator' 'a' }; Apps = { } }
        @{ What = 'the list does not say whose application it is'; Active = { & $script:Assign 'Application Administrator' 'a' }; Apps = { & $script:Sp 'a' @{ AppOwnerOrganizationId = $null; HomeTenantApp = $null } } }
        @{ What = 'a Microsoft row does not say whether it is a managed identity'; Active = { & $script:Assign 'Application Administrator' 'a' }; Apps = { & $script:Sp 'a' @{ AppOwnerOrganizationId = $script:Microsoft; HomeTenantApp = $false; ServicePrincipalType = $null } } }
        @{ What = 'an assignment does not say which principal'; Active = { & $script:Assign 'Application Administrator' 'a' @{ PrincipalId = $null } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'an assignment does not say which role'; Active = { & $script:Assign 'Application Administrator' 'a' @{ Role = $null } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'an assignment does not say what holds it'; Active = { & $script:Assign 'Application Administrator' 'a' @{ PrincipalType = $null } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'an assignment says what holds it with nothing'; Active = { & $script:Assign 'Application Administrator' 'a' @{ PrincipalType = '' } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'an assignment is held by a kind of principal this version does not know'; Active = { & $script:Assign 'Application Administrator' 'a' @{ PrincipalType = 'somethingNew' } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'an unknown kind of principal holds a role the file does not classify'; Active = { & $script:Assign 'Application Administrator' 'a' @{ PrincipalType = 'somethingNew'; Role = 'Custom Operator' } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'an assignment does not say how it is held'; Active = { & $script:Assign 'Application Administrator' 'a' @{ AssignmentType = $null } }; Apps = { & $script:Sp 'a' } }
        @{ What = 'a group''s service principals were refused'; Active = { & $script:Group 'Application Administrator' }; Apps = { & $script:Sp 'a' }; NotRead = @('SG-Admins') }
        @{ What = 'the groups'' service principals were not read'; Active = { & $script:Group 'Application Administrator' }; Apps = { & $script:Sp 'a' }; Without = @('04-role-holders-service-principals', '04-role-holders-service-principals-summary') }
        @{ What = 'a member row does not say its role'; Active = { & $script:Group 'Application Administrator' }; Apps = { & $script:Sp 'a' }; Members = { $m = & $script:Member 'Application Administrator' 'a'; $m.Remove('Role'); $m } }
        @{ What = 'a member row does not say who it is'; Active = { & $script:Group 'Application Administrator' }; Apps = { & $script:Sp 'a' }; Members = { $m = & $script:Member 'Application Administrator' 'a'; $m.Remove('ServicePrincipalId'); $m } }
    ) {
        $case = $_
        $more = @{ NotRead = @($(if ($case.ContainsKey('NotRead')) { $case.NotRead })); Without = @($(if ($case.ContainsKey('Without')) { $case.Without })); Members = @($(if ($case.ContainsKey('Members')) { & $case.Members })) }
        $r = & $script:Judge @(& $Active) @(& $Apps) @more
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Collect Entra again'
        $r = & $script:Judge @(@(& $Active) + @((& $script:Assign 'Application Administrator' 'z'))) @(@(& $Apps) + @((& $script:Sp 'z'))) @more
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match 'Judged on'
        @($r.affected).Count | Should -Be 1
    }

    It 'counts no one else''s kind as an application, and an unknown kind only where its role may be privileged and is held for good' {
        foreach ($type in 'user', 'group') { (& $script:Judge @((& $script:Assign 'Application Administrator' 'a' @{ PrincipalType = $type })) @((& $script:Sp 'a'))).status | Should -Be 'pass' -Because $type }
        (& $script:Judge @((& $script:Assign 'Reports Reader' 'a' @{ PrincipalType = 'somethingNew' }))).status | Should -Be 'pass' -Because 'the role is not privileged'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'a' @{ PrincipalType = 'somethingNew'; AssignmentType = 'Activated' }))).status | Should -Be 'pass' -Because 'an activated role ends'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'a' @{ PrincipalType = 'agentUser' }))).status | Should -Be 'pass' -Because 'an agent user is a user account, which ID-051 judges'
        (& $script:Judge @((& $script:Assign 'Application Administrator' 'a' @{ PrincipalType = 'somethingNew' }))).reason | Should -Match '1 assignment of a privileged role is held by a kind of principal'
    }

    It 'has no answer when the service principal list was not collected and an application holds a privileged role' {
        $r = & $script:Judge @((& $script:Assign 'Application Administrator' 'a')) -Without '10-service-principals'
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '10-service-principals\.json was not collected'
        (& $script:Judge @((& $script:Assign 'Reports Reader' 'a')) -Without '10-service-principals').status | Should -Be 'pass'
        (& $script:Judge @((& $script:Group 'Reports Reader')) -NotRead 'SG-Admins').status | Should -Be 'pass' -Because 'the group holds no privileged role'
        (& $script:Judge -Without '04-role-assignments-active').status | Should -Be 'notEvaluated'
    }
}

Describe 'What ID-080 and AZ-034 say in a share copy' {
    # A share copy replaces each affected row's whole name, and nothing else of these sentences. So a name stands in a
    # row's name alone: a group, an application left out or not known, and a WAF policy with one rule off.
    It 'holds no group, application or WAF policy name: <What>' -ForEach @(
        @{ What = 'a finding'; Id080 = 'fail'; Known = $true }
        @{ What = 'no answer'; Id080 = 'notEvaluated'; Known = $false }
        @{ What = 'a pass'; Id080 = 'pass'; Pass = $true; Known = $true }
    ) {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root "share-$([guid]::NewGuid().ToString('n'))")
        $pass = $_.ContainsKey('Pass')
        $active = @((& $script:Assign 'Directory Synchronization Accounts' 'c' @{ PrincipalName = 'SYNCNAME' }))
        $members = @(); $notRead = @()
        $apps = @((& $script:Sp 'c' @{ DisplayName = 'SYNCNAME' }))
        if (-not $pass) {
            $active += @((& $script:Assign 'Application Administrator' 'g-1' @{ PrincipalType = 'group'; PrincipalName = 'GROUPNAME' }), (& $script:Assign 'Application Administrator' 'u' @{ PrincipalName = 'UNSURENAME' }), (& $script:Assign 'Directory Synchronization Accounts' 'n' @{ PrincipalName = 'NOIDNAME'; RoleDefinitionId = $null }))
            $notRead = @('GROUPNAME')
            $apps += @((& $script:Sp 'u' @{ DisplayName = 'UNSURENAME'; AppOwnerOrganizationId = $null; HomeTenantApp = $null }), (& $script:Sp 'n' @{ DisplayName = 'NOIDNAME' }))
            if ($Known) { $m = & $script:Member 'Application Administrator' 'k'; $m.GroupName = 'GROUPNAME'; $members = @($m); $apps += & $script:Sp 'k' @{ DisplayName = 'FOUNDNAME' } }
        }
        $files = @{
            '04-role-assignments-active' = $active; '10-service-principals' = $apps; '04-role-holders-service-principals' = $members
            '04-role-privilege' = @($script:RoleIds.Keys | ForEach-Object { [ordered]@{ Id = $script:RoleIds[$_]; DisplayName = $_; IsBuiltIn = $true; IsPrivileged = ($_ -ne 'Reports Reader') } })
            '04-role-holders-service-principals-summary' = @{ GroupsHoldingRoles = 1; GroupsRead = 1 - $notRead.Count; ServicePrincipalGroupsNotRead = $notRead }
            'az-01-subscriptions' = @(@{ SubscriptionId = 'sub-1'; Name = 'Prod'; State = 'Enabled' })
            'az-19-waf-policies' = @(@{ Kind = 'ApplicationGateway'; Name = 'WAFNAME'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; Sku = ''; Attached = 1; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true; HttpDdosRulesOff = 1; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 0; FrontDoorProfiles = @() })
        }
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject $files[$k] -Depth 8 | Set-Content -LiteralPath (Join-Path $ev "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = New-PostureReport -Evidence $ev -Redact -PassThru 6>$null
        $by = @{}; foreach ($x in $r.Run.results) { $by[[string]$x.id] = $x }
        $by['ID-080'].status | Should -Be $Id080 -Because $by['ID-080'].reason
        $by['AZ-034'].status | Should -Be 'pass' -Because $by['AZ-034'].reason
        $by['AZ-034'].reason | Should -Match 'Heads-up: 1 policy has one rule'
        $text = foreach ($id in 'ID-080', 'AZ-034') { [string]$by[$id].reason; [string]$by[$id].judgedOnPart; foreach ($a in @($by[$id].affected)) { [string]$a.detail } }
        $doc = Get-Content -Raw -LiteralPath (Join-Path $ev 'share' 'findings.json') | ConvertFrom-Json -AsHashtable
        $share = @(foreach ($list in $doc.get_Values()) { foreach ($x in @($list)) { if ($x -is [System.Collections.IDictionary] -and $x.Contains('id') -and [string]$x['id'] -in 'ID-080', 'AZ-034') { ConvertTo-Json -InputObject $x -Depth 12 } } })
        $share += @(Get-Content -LiteralPath (Join-Path $ev 'share' 'report.md') | Where-Object { $_ -match 'ID-080|AZ-034' })
        ($share -join "`n") | Should -Match 'Heads-up: 1 policy has one rule'
        if ($Id080 -eq 'fail') { ($share -join "`n") | Should -Match 'Judged on the applications that were read' }
        foreach ($name in 'GROUPNAME', 'SYNCNAME', 'UNSURENAME', 'NOIDNAME', 'WAFNAME') {
            ($text -join "`n").Contains($name) | Should -BeFalse -Because "$name is no affected row's name"
            ($share -join "`n").Contains($name) | Should -BeFalse -Because "$name in the share copy"
        }
    }
}
