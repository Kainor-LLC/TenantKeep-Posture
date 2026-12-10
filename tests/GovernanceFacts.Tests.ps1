# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-governance-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    # A tenant with $Assignable role-assignable groups and the PIM for Groups summary the collector wrote.
    $script:Pim = {
        param([string] $Name, [int] $Assignable, [hashtable] $Summary, [scriptblock] $Edit)
        $d = Join-Path $script:Root $Name
        & $script:Write $d '06-users-summary' @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
        & $script:Write $d '07-groups' @(@(1..$Assignable | ForEach-Object { @{ Id = "ra$_"; DisplayName = "Admins $_"; IsAssignableToRole = $true } }) + @(@{ Id = 'g-plain'; DisplayName = 'Staff'; IsAssignableToRole = $false }))
        & $script:Write $d 'gov-04-pim-groups-summary' $Summary
        # One person in each group, holding a role through it; the first $Summary.Groups of them are under PIM.
        & $script:Write $d '04-role-holders' @(1..$Assignable | ForEach-Object { @{ UserId = "u$_"; UserPrincipalName = "p$_@contoso.example"; DisplayName = "P $_"; Role = 'Helpdesk Administrator'; RoleDefinitionId = 'r'; Held = 'Group'; AssignmentType = 'Assigned'; GroupId = "ra$_"; GroupName = "Admins $_"; Membership = 'Member' } })
        & $script:Write $d '04-role-holders-summary' @{ GroupsHoldingRoles = $Assignable; GroupsRead = $Assignable; GroupsNotRead = @(); EligibleMembersNotRead = @() }
        & $script:Write $d 'gov-04-pim-groups' @($(if ($Summary.Groups -gt 0) { 1..$Summary.Groups | ForEach-Object { @{ Id = "e$_"; GroupId = "ra$_"; AccessId = 'member'; PrincipalId = 'u9'; Status = 'Provisioned'; MemberType = 'direct' } } }))
        if ($Edit) { & $Edit $d }
        $pf = Join-Path $d 'profile.json'
        @{ version = 1; licenses = @('P2') } | ConvertTo-Json | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        @((Invoke-PostureChecks -Evidence $d -Domain governance -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'GV-006' })[0]
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'PIM for Groups (GV-006) when some role-assignable groups were not read' {
    It 'fails when every group was read and none is under PIM' {
        (& $script:Pim 'all-read' 3 @{ EligibleAssignments = 0; Groups = 0; RoleAssignableGroups = 3; GroupsRead = 3 }).status | Should -Be 'fail'
    }

    It 'has no answer when none is under PIM among those read and others were not read' {
        $r = & $script:Pim 'short' 5 @{ EligibleAssignments = 0; Groups = 0; RoleAssignableGroups = 5; GroupsRead = 2 }
        $r.status | Should -Be 'notEvaluated' -Because 'the three groups nobody asked about are not groups without PIM'
        $r.reason | Should -Match 'among the 2 role-assignable groups that were read; the other 3 were not read'
    }

    It 'fails when one group of many is under PIM, naming the others' {
        $r = & $script:Pim 'one-of-three' 3 @{ EligibleAssignments = 1; Groups = 1; RoleAssignableGroups = 3; GroupsRead = 3 }
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('Admins 2', 'Admins 3')
    }

    It 'passes when every group that gives a role is under PIM, and one that gives nobody a role for good is not asked' {
        (& $script:Pim 'all-pim' 3 @{ EligibleAssignments = 3; Groups = 3; RoleAssignableGroups = 3; GroupsRead = 3 }).status | Should -Be 'pass'
        $eligible = { param($d) & $script:Write $d '04-role-holders' @(@{ UserId = 'u1'; UserPrincipalName = 'p1@contoso.example'; DisplayName = 'P 1'; Role = 'Helpdesk Administrator'; RoleDefinitionId = 'r'; Held = 'EligibleGroup'; AssignmentType = 'Eligible'; GroupId = 'ra1'; GroupName = 'Admins 1'; Membership = 'Member' }) }
        (& $script:Pim 'eligible-group' 2 @{ EligibleAssignments = 0; Groups = 0; RoleAssignableGroups = 2; GroupsRead = 2 } $eligible).status | Should -Be 'pass' -Because 'the members of a group eligible for a role activate it'
    }

    It 'takes an eligible owner for no eligible member, and leaves out a group of break-glass accounts' {
        $owner = { param($d) & $script:Write $d 'gov-04-pim-groups' @(@{ Id = 'e1'; GroupId = 'ra1'; AccessId = 'owner'; PrincipalId = 'u9' }) }
        (& $script:Pim 'owner' 1 @{ EligibleAssignments = 1; Groups = 1; RoleAssignableGroups = 1; GroupsRead = 1 } $owner).status | Should -Be 'fail'
        $bg = { param($d) & $script:Write $d '04-role-holders' @(@{ UserId = 'u1'; UserPrincipalName = 'breakglass1@contoso.example'; DisplayName = 'BG'; Role = 'Global Administrator'; RoleDefinitionId = 'r'; Held = 'Group'; AssignmentType = 'Assigned'; GroupId = 'ra1'; GroupName = 'Emergency'; Membership = 'Member' }) }
        (& $script:Pim 'bg' 1 @{ EligibleAssignments = 0; Groups = 0; RoleAssignableGroups = 1; GroupsRead = 1 } $bg).status | Should -Be 'pass'
    }

    It 'has no answer without the role holders, or when a group that holds a role was not opened' {
        (& $script:Pim 'no-holders' 1 @{ EligibleAssignments = 0; Groups = 0; RoleAssignableGroups = 1; GroupsRead = 1 } { param($d) Remove-Item -LiteralPath (Join-Path $d '04-role-holders.json') }).status | Should -Be 'notEvaluated'
        $closed = {
            param($d)
            & $script:Write $d '04-role-assignments-active' @(@{ Role = 'Helpdesk Administrator'; AssignmentType = 'Assigned'; PrincipalType = 'group'; PrincipalName = 'Closed'; PrincipalId = 'ra9' })
            & $script:Write $d '04-role-holders-summary' @{ GroupsNotRead = @('Closed'); EligibleMembersNotRead = @() }
        }
        (& $script:Pim 'unopened' 1 @{ EligibleAssignments = 1; Groups = 1; RoleAssignableGroups = 1; GroupsRead = 1 } $closed).status | Should -Be 'notEvaluated'
    }

    It 'GV-001 counts the members who never signed in, and divides by the enabled ones' {
        $judge = {
            param([string] $Name, [hashtable] $Summary)
            $d = Join-Path $script:Root $Name
            & $script:Write $d '06-users-summary' $Summary
            $pf = Join-Path $d 'profile.json'
            @{ version = 1; licenses = @('P1') } | ConvertTo-Json | Set-Content -LiteralPath $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            @((Invoke-PostureChecks -Evidence $d -Domain governance -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'GV-001' })[0]
        }
        $base = @{ Members = 1000; Guests = 0; EnabledInactiveMembers = 0; EnabledNeverSignedIn = 300; EnabledMembers = 1000; EnabledMembersUnused = 300; EnabledMembersUndated = 0; SignInActivityAvailable = $true; StaleDays = 90 }
        (& $judge 'gv1-never' $base).status | Should -Be 'fail'
        $half = $base.Clone(); $half.EnabledMembers = 500; $half.EnabledMembersUnused = 30; $half.EnabledInactiveMembers = 30
        (& $judge 'gv1-half' $half).status | Should -Be 'fail' -Because '30 of 500 enabled members is 6 per cent, whatever else is disabled'
        $fine = $base.Clone(); $fine.EnabledMembersUnused = 50
        (& $judge 'gv1-fine' $fine).status | Should -Be 'pass'
        $old = $base.Clone(); $old.Remove('EnabledMembers'); $old.Remove('EnabledMembersUnused')
        (& $judge 'gv1-old' $old).status | Should -Be 'notEvaluated'
        $undated = $fine.Clone(); $undated.EnabledMembersUndated = 1
        (& $judge 'gv1-undated' $undated).status | Should -Be 'notEvaluated'
    }

    It 'has no answer without the group list, and names the permission the group list is read with' {
        $d = Join-Path $script:Root 'no-groups'
        & $script:Write $d '06-users-summary' @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
        & $script:Write $d 'gov-04-pim-groups-summary' @{ EligibleAssignments = 0; Groups = 0 }
        $pf = Join-Path $d 'profile.json'
        @{ version = 1; licenses = @('P2') } | ConvertTo-Json | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = @((Invoke-PostureChecks -Evidence $d -Domain governance -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'GV-006' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'needs Directory\.Read\.All' -Because 'the TenantKeep app no longer asks for Group.Read.All (retired 2026-11-24)'
    }

    It 'takes evidence from before the collector read them all as the first 100' {
        (& $script:Pim 'old-small' 40 @{ EligibleAssignments = 0; Groups = 0 }).status | Should -Be 'fail' -Because 'up to 100 groups the old collector read every one'
        $r = & $script:Pim 'old-large' 130 @{ EligibleAssignments = 0; Groups = 0 }
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'the other 30 were not read'
    }
}

Describe 'Enterprise applications without an owner (GV-010) when Graph sent no owners' {
    It 'has no answer for a service principal whose owner count was not written, and says Graph may not have sent it' {
        $d = Join-Path $script:Root 'gv010-unsent'
        & $script:Write $d '06-users-summary' @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
        $sp = { param([string] $Id, [object] $Owners) $r = [ordered]@{ Id = $Id; AppId = "app-$Id"; DisplayName = "App $Id"; AccountEnabled = $true; ServicePrincipalType = 'Application'; HomeTenantApp = $true; IsEnterpriseAppListed = $true }; if ($null -ne $Owners) { $r.OwnerCount = $Owners }; $r }
        & $script:Write $d '10-service-principals' @((& $sp 'a' 1), (& $sp 'b' $null))
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = @((Invoke-PostureChecks -Evidence $d -Domain governance -PassThru).results | Where-Object { $_.id -eq 'GV-010' })[0]
        $r.status | Should -Be 'notEvaluated' -Because 'a service principal sent without its owners is not one without owners'
        $r.reason | Should -Match 'without its owners'
        & $script:Write $d '10-service-principals' @((& $sp 'a' $null), (& $sp 'b' $null))
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = @((Invoke-PostureChecks -Evidence $d -Domain governance -PassThru).results | Where-Object { $_.id -eq 'GV-010' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'without their owners'
    }
}

Describe 'Two owners for every enterprise application (GV-010)' {
    It 'fails one with no owner or one owner, passes two, and takes the number from the profile''s threshold' {
        $sp = { param([string] $Id, [int] $Owners) [ordered]@{ Id = $Id; AppId = "app-$Id"; DisplayName = "App $Id"; AccountEnabled = $true; ServicePrincipalType = 'Application'; HomeTenantApp = $true; IsEnterpriseAppListed = $true; OwnerCount = $Owners } }
        $judge = {
            param([string] $Name, $Rows, $Minimum)
            $d = Join-Path $script:Root $Name
            & $script:Write $d '06-users-summary' @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
            & $script:Write $d '10-service-principals' @($Rows)
            $profileData = @{ version = 1; licenses = @('P2') }
            if ($Minimum) { $profileData.thresholds = @{ minimumApplicationOwners = $Minimum } }
            $pf = Join-Path $d 'profile.json'; $profileData | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            @((Invoke-PostureChecks -Evidence $d -Domain governance -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'GV-010' })[0]
        }
        InModuleScope TenantKeep.Posture { @((Import-PostureCheckCatalog).checks | Where-Object { $_.id -eq 'GV-010' })[0].pass | Should -Be 'facts.enterpriseAppsWithFewerThanTwoOwners == 0' }
        (& $judge 'owners-two' @((& $sp 'a' 2), (& $sp 'b' 3))).status | Should -Be 'pass'
        $r = & $judge 'owners-few' @((& $sp 'a' 2), (& $sp 'b' 1), (& $sp 'c' 0))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('App c: enterprise application with no owner', 'App b: enterprise application with one owner')
        (& $judge 'owners-one' @((& $sp 'a' 1)) 1).status | Should -Be 'pass'
    }
}

Describe 'A service principal row whose values are not what they should be' {
    BeforeAll {
        # Two enterprise applications with SAML; the second with one value that cannot be read.
        $script:Odd = {
            param([string] $Name, [string] $Property, $Value)
            $d = Join-Path $script:Root $Name
            & $script:Write $d '06-users-summary' @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
            $sp = { param([string] $Id) [ordered]@{ Id = $Id; AppId = "app-$Id"; DisplayName = "App $Id"; AccountEnabled = $true; IsEnterpriseAppListed = $true; HomeTenantApp = $true; AppOwnerOrganizationId = 'x'; AppRoleAssignmentRequired = $true; PreferredSingleSignOnMode = 'saml'; SamlCertExpiry = '2099-01-01T00:00:00Z'; OwnerCount = 2 } }
            $bad = & $sp 'b'; $bad[$Property] = $Value
            & $script:Write $d '10-service-principals' @((& $sp 'a'), $bad)
            $pf = Join-Path $d 'profile.json'; @{ version = 1; licenses = @('P2') } | ConvertTo-Json | Set-Content -LiteralPath $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $d -Domain governance -ProfilePath $pf -PassThru).results) { $by[[string]$r.id] = $r }
            $by
        }
    }

    It 'has no answer on a SAML certificate date that is not a date (<Value>), and judges the rest of the domain' -ForEach @(@{ Value = 'not a date' }, @{ Value = '2099-13-45T00:00:00Z' }, @{ Value = $true }) {
        $by = & $script:Odd "odd-date-$([guid]::NewGuid().ToString('n'))" 'SamlCertExpiry' $Value
        $by['GV-008'].status | Should -Be 'notEvaluated'
        $by['GV-008'].reason | Should -Match 'samlCertsExpiringSoon'
        $by['GV-010'].status | Should -Be 'pass'
    }

    It 'has no answer on an owner count that is not a number (<Value>), and judges the rest of the domain' -ForEach @(@{ Value = 'many' }, @{ Value = '' }, @{ Value = $true }, @{ Value = '99999999999999999999 owners' }) {
        $by = & $script:Odd "odd-owner-$([guid]::NewGuid().ToString('n'))" 'OwnerCount' $Value
        $by['GV-010'].status | Should -Be 'notEvaluated'
        $by['GV-010'].reason | Should -Match 'how many owners it has'
        $by['GV-008'].status | Should -Be 'pass'
    }

    It 'judges the same rows when both values can be read' {
        $by = & $script:Odd 'odd-none' 'OwnerCount' 1
        $by['GV-010'].status | Should -Be 'fail'
        $by['GV-008'].status | Should -Be 'pass'
    }
}

# Before 2026-12-09 the governance reasons wrote every count with "(s)", as in "1 approver(s) no longer exist".
Describe 'Governance reasons say one or several, with the verb that agrees' {
    BeforeAll {
        $script:Gov = {
            param([string] $Name, [hashtable] $Files)
            $d = Join-Path $script:Root $Name
            & $script:Write $d '06-users-summary' @{ Members = 40; Guests = 2; EnabledInactiveMembers = 0 }
            foreach ($k in $Files.get_Keys()) { & $script:Write $d $k $Files[$k] }
            InModuleScope TenantKeep.Posture -Parameters @{ E = $d } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureGovernanceFact -Evidence $E }
        }
        $script:Policy = {
            param([int] $N)
            @{
                'gov-02-package-approvers' = @(@{ PolicyId = 'p1'; PolicyName = 'Partners'; AccessPackageName = 'Workspace'; ApprovalRequired = $true; Stages = 2; StagesWithoutApprover = $N; PeopleAndGroups = 9; WithoutId = $N; PeopleGone = $N; PeopleOff = $N; GroupsGone = $N; GroupsEmpty = $N; NotRead = 0 })
                'gov-02-catalog-resources' = @{
                    SharePointSitesListed = $true
                    Packages              = @(@{ Id = 'k1'; Name = 'Workspace'; CatalogId = 'c1'; Read = $true; Resources = @(1..$N | ForEach-Object { @{ OriginSystem = 'AadGroup'; OriginId = "g$_"; GroupExists = $false } }) })
                    Catalogs              = @(@{ Id = 'c1'; Name = 'General'; Read = $true; Resources = @() })
                }
            }
        }
    }

    It 'GV-016 and GV-015 name one approver, stage and group in the singular' {
        $f = & $script:Gov 'agree-approvers-one' (& $script:Policy 1)
        @($f.affected.packagePoliciesWithBrokenApproval)[0].detail | Should -Be '1 stage with no approver, 1 approver with no id, 1 approver no longer exists, 1 approver with a disabled account, 1 approver group no longer exists, 1 approver group with no members'
        @($f.affected.accessPackageGroupsGone.detail) | Should -Be @('the access package names 1 group that no longer exists', '1 approver group no longer exists')
    }

    It 'GV-016 and GV-015 name several in the plural' {
        $f = & $script:Gov 'agree-approvers-two' (& $script:Policy 2)
        @($f.affected.packagePoliciesWithBrokenApproval)[0].detail | Should -Be '2 stages with no approver, 2 approvers with no id, 2 approvers no longer exist, 2 approvers with a disabled account, 2 approver groups no longer exist, 2 approver groups with no members'
        @($f.affected.accessPackageGroupsGone.detail) | Should -Be @('the access package names 2 groups that no longer exist', '2 approver groups no longer exist')
    }

    It 'GV-022 says one guest or two came back without their sponsors' {
        $guest = { param([string] $Id) @{ Id = $Id; UserPrincipalName = "$Id@contoso.example"; SponsorCount = $null } }
        (& $script:Gov 'agree-sponsor-one' @{ '06-guest-sponsors' = @(& $guest 'g1') }).notEvaluated['GV-022'] | Should -Match '^1 guest came back without their sponsors'
        (& $script:Gov 'agree-sponsor-two' @{ '06-guest-sponsors' = @((& $guest 'g1'), (& $guest 'g2')) }).notEvaluated['GV-022'] | Should -Match '^2 guests came back without their sponsors'
    }

    It 'GV-001 says one enabled member or two never signed in' {
        $summary = { param([int] $N) @{ Members = 1000; Guests = 0; EnabledInactiveMembers = 0; EnabledNeverSignedIn = 10; EnabledMembers = 1000; EnabledMembersUnused = 10; EnabledMembersUndated = $N; SignInActivityAvailable = $true; StaleDays = 90 } }
        (& $script:Gov 'agree-gv1-one' @{ '06-users-summary' = (& $summary 1) }).notEvaluated['GV-001'] | Should -Match '^1 enabled member never signed in and'
        (& $script:Gov 'agree-gv1-two' @{ '06-users-summary' = (& $summary 2) }).notEvaluated['GV-001'] | Should -Match '^2 enabled members never signed in and'
    }
}

Describe 'Counts in the governance provider''s text' {
    It 'writes no "(s)", "(es)" or "(ies)" in a string' {
        $path = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'Get-PostureGovernanceFact.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref] $null, [ref] $null)
        $strings = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)
        @($strings | Where-Object { $_.Extent.Text -match '[a-z]\((s|es|ies)\)' } | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" }) | Should -BeNullOrEmpty
    }

    It 'sets $count once, to the helper the text calls, so that nothing later in the provider replaces it' {
        $path = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'Get-PostureGovernanceFact.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref] $null, [ref] $null)
        $set = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -eq 'count' }, $true)
        @($set | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" }) | Should -HaveCount 1
        @($set)[0].Right.Extent.Text | Should -BeLike '{ param(*'
    }
}
