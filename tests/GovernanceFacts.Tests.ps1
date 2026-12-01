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
