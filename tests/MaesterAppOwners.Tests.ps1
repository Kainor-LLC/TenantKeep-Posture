# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Two Maester 2.3.0 tests on the owners of app registrations, which the Entra collector reads in a step of its own
# (App registration owners, $expand=owners on the applications list) into 10-app-registration-owners: OwnerCount,
# UserOwnerCount, OwnerUpns and OwnersCapped, one row per registration:
#   ID-070 (MT.1063): every owner of an app registration has MFA registered;
#   ID-071: no owner of an application that holds a directory role lacks that role (Microsoft's page on application
#   owners; it was filed under Maester's MT.1078, which fails any owner).
# Maester's code: powershell/public/maester/entra/Test-MtAppRegistrationOwnersWithoutMFA.ps1 and
# powershell/public/xspm/Test-MtXspmAppRegWithPrivilegedRolesAndOwners.ps1.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-maester-owners-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }

    # A row of 10-app-registration-owners as the owners step writes it. -Owners is the user owners' sign-in names;
    # -Count the number of owners, service principals included; -Users the number of user owners (more than the names
    # when one came without a sign-in name); -Capped that Graph sent its 20, the most it sends. 'absent' leaves the owner
    # columns out, as a row whose owners were not read.
    $script:App = {
        param([string] $Name, [string] $AppId, [object] $Owners = @(), [object] $Count, [object] $Users, [bool] $Capped = $false)
        $row = [ordered]@{ Id = "obj-$AppId"; AppId = $AppId; DisplayName = $Name }
        if (-not ($Owners -is [string] -and $Owners -eq 'absent')) {
            $row.OwnerCount = $(if ($null -ne $Count) { $Count } else { @($Owners).Count })
            $row.UserOwnerCount = $(if ($null -ne $Users) { $Users } else { @($Owners).Count })
            $row.OwnerUpns = (@($Owners) -join ';')
            $row.OwnersCapped = $Capped
            # The id of a user owner is the name before the @.
            $row.OwnerIds = (@(@($Owners) | ForEach-Object { ([string]$_ -split '@')[0] }) -join ';'); $row.OwnerIdsComplete = -not $Capped
        }
        $row
    }
    $script:Sp = {
        param([string] $Id, [string] $AppId, [string] $Name, [int] $Owners = 0, [bool] $HomeApp = $true, [string] $Type = 'Application')
        [ordered]@{ Id = $Id; AppId = $AppId; DisplayName = $Name; AccountEnabled = $true; ServicePrincipalType = $Type; HomeTenantApp = $HomeApp; IsEnterpriseAppListed = $true; OwnerCount = $Owners; OwnerIds = (@(for ($n = 1; $n -le $Owners; $n++) { "spowner$n" }) -join ';'); OwnerIdsComplete = $true }
    }
    $script:Reg = {
        param([string] $Upn, [object] $Mfa)
        $r = [ordered]@{ UserPrincipalName = $Upn; UserDisplayName = $Upn; UserType = 'member'; IsAdmin = $false }
        if (-not ($Mfa -is [string] -and $Mfa -eq 'absent')) { $r.IsMfaRegistered = $Mfa }
        $r
    }
    $script:SpRole = {
        param([string] $Id, [string] $Name, [string] $Role = 'Application Administrator', [string] $Type = 'Assigned')
        [ordered]@{ Role = $Role; RoleDefinitionId = 'role-id'; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = '/'; PrincipalType = 'servicePrincipal'; PrincipalName = $Name; PrincipalId = $Id }
    }
    # -NoOwners leaves out the owners file, as a run whose owners step was refused: the registrations are still read.
    $script:Tenant = {
        param([string] $Name, [object[]] $Apps = @(), [object[]] $Sps = @(), [object] $Registration = @(), [object[]] $Active = @(), [object[]] $Eligible = @(), [switch] $NoOwners)
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-registrations' @($Apps | ForEach-Object { [ordered]@{ Id = $_.Id; AppId = $_.AppId; DisplayName = $_.DisplayName; Secrets = 1; Certs = 1; EarliestExpiry = '2030-01-01T00:00:00Z'; ExpiredCredentials = 0; LongestCertDays = 180 } })
        if (-not $NoOwners) { & $script:Write $dir '10-app-registration-owners' @($Apps) }
        & $script:Write $dir '10-service-principals' @($Sps)
        if ($null -ne $Registration) { & $script:Write $dir '05-auth-registration' @($Registration) }
        & $script:Write $dir '04-role-assignments-active' @($Active)
        & $script:Write $dir '04-role-assignments-pim-eligible' @($Eligible)
        & $script:Write $dir '04-role-assignments-summary' @{ source = 'pim'; active = @($Active).Count; eligible = @($Eligible).Count }
        $dir
    }
    $script:Facts = {
        param([string] $Dir)
        InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } {
            Clear-PostureEvidenceCache -Confirm:$false
            Get-PostureIdentityFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{ credentialExpiryWarningDays = 30; unusedAppDays = 90; inactiveGuestDays = 90 }
        }
    }
    $script:Judge = {
        param([string] $Dir)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $Dir -Domain 'identity' -OutputPath (Join-Path $Dir 'out') -PassThru
        $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
        $by
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'App registration owners without MFA (ID-070, MT.1063)' {
    It 'passes when every owner found in the registration report has MFA registered, and skips an owner the report does not have, as Maester does' {
        $dir = & $script:Tenant 'mfa-pass' -Apps @((& $script:App 'Payroll' 'a1' @('ann@contoso.example')), (& $script:App 'Portal' 'a2' @('ann@contoso.example', 'gone@contoso.example')), (& $script:App 'Orphan' 'a3' @()), (& $script:App 'Robot owned' 'a4' @() 1)) -Registration @((& $script:Reg 'ann@contoso.example' $true), (& $script:Reg 'bob@contoso.example' $false))
        $f = & $script:Facts $dir
        $f.facts.appOwnersWithoutMfa | Should -Be 0
        $f.notEvaluated.Contains('ID-070') | Should -BeFalse
        $f.notes['ID-070'] | Should -Match '1 owner' -Because 'an owner who is not in the registration report is set aside and said so'
        (& $script:Judge $dir)['ID-070'].status | Should -Be 'pass'
    }

    It 'fails an owner with no MFA registered and names the application and the owner' {
        $dir = & $script:Tenant 'mfa-fail' -Apps @((& $script:App 'Payroll' 'a1' @('ann@contoso.example', 'bob@contoso.example'))) -Registration @((& $script:Reg 'ann@contoso.example' $true), (& $script:Reg 'bob@contoso.example' $false))
        $f = & $script:Facts $dir
        $f.facts.appOwnersWithoutMfa | Should -Be 1
        @($f.affected.appOwnersWithoutMfa)[0].name | Should -Be 'Payroll: bob@contoso.example'
        (& $script:Judge $dir)['ID-070'].status | Should -Be 'fail'
    }

    It 'counts an owner of several applications once for each, as Maester lists each application' {
        $dir = & $script:Tenant 'mfa-two' -Apps @((& $script:App 'Payroll' 'a1' @('bob@contoso.example')), (& $script:App 'Portal' 'a2' @('BOB@contoso.example'))) -Registration @((& $script:Reg 'bob@contoso.example' $false))
        (& $script:Facts $dir).facts.appOwnersWithoutMfa | Should -Be 2
    }

    It 'has no answer when the registrations were read without owners, the registration report is missing, or an owner''s row does not say' {
        $old = & $script:Tenant 'mfa-old' -Apps @((& $script:App 'Payroll' 'a1' 'absent')) -Registration @((& $script:Reg 'bob@contoso.example' $false))
        $f = & $script:Facts $old
        $f.notEvaluated['ID-070'] | Should -Match 'owners'
        $f.facts['appOwnersWithoutMfa'] | Should -BeNullOrEmpty

        $noNames = & $script:App 'Payroll' 'a1' @('bob@contoso.example'); $noNames.Remove('OwnerUpns')
        $unnamed = & $script:Tenant 'mfa-unnamed' -Apps @($noNames) -Registration @((& $script:Reg 'bob@contoso.example' $false))
        (& $script:Facts $unnamed).notEvaluated['ID-070'] | Should -Match 'owners' -Because 'owners counted with no names could be anyone'

        $noReg = & $script:Tenant 'mfa-noreg' -Apps @((& $script:App 'Payroll' 'a1' @('bob@contoso.example'))) -Registration $null
        $r = (& $script:Judge $noReg)['ID-070']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '05-auth-registration'

        $nobody = & $script:Tenant 'mfa-nobody' -Apps @((& $script:App 'Payroll' 'a1' @('gone@contoso.example'))) -Registration @((& $script:Reg 'bob@contoso.example' $true))
        (& $script:Facts $nobody).notEvaluated['ID-070'] | Should -Match 'None of the 1 owners' -Because 'a report with none of the owners in it is no evidence that they registered'

        $vague = & $script:Tenant 'mfa-vague' -Apps @((& $script:App 'Payroll' 'a1' @('bob@contoso.example'))) -Registration @((& $script:Reg 'bob@contoso.example' 'absent'))
        $f = & $script:Facts $vague
        $f.notEvaluated['ID-070'] | Should -Match 'does not say'
    }

    It 'gives no answer for a registration with a user owner who came without a sign-in name, unless another owner already fails' {
        $reg = @((& $script:Reg 'ann@contoso.example' $true), (& $script:Reg 'bob@contoso.example' $false))
        $gap = & $script:Tenant 'mfa-noname' -Apps @((& $script:App 'Payroll' 'a1' @('ann@contoso.example') -Count 2 -Users 2)) -Registration $reg
        $f = & $script:Facts $gap
        $f.notEvaluated['ID-070'] | Should -Match 'Payroll \(a user owner with no sign-in name\)'
        (& $script:Judge $gap)['ID-070'].status | Should -Be 'notEvaluated'
        $both = & $script:Tenant 'mfa-noname-fail' -Apps @((& $script:App 'Payroll' 'a1' @('ann@contoso.example') -Count 2 -Users 2), (& $script:App 'Portal' 'a2' @('bob@contoso.example'))) -Registration $reg
        $f = & $script:Facts $both
        $f.facts.appOwnersWithoutMfa | Should -Be 1
        $f.notes['ID-070'] | Should -Match 'Payroll'
        (& $script:Judge $both)['ID-070'].status | Should -Be 'fail'
        # A service principal owner has no sign-in name and is not a user: no gap.
        $robot = & $script:Tenant 'mfa-robot' -Apps @((& $script:App 'Payroll' 'a1' @('ann@contoso.example') -Count 2 -Users 1)) -Registration $reg
        (& $script:Judge $robot)['ID-070'].status | Should -Be 'pass'
    }

    It 'never passes a registration with 20 owners, which may have more than were read, but fails on the owners it found' {
        $reg = @((& $script:Reg 'ann@contoso.example' $true), (& $script:Reg 'bob@contoso.example' $false))
        $twenty = @(1..20 | ForEach-Object { 'ann@contoso.example' })
        $capped = & $script:Tenant 'mfa-capped' -Apps @((& $script:App 'Big team app' 'a1' $twenty -Capped $true)) -Registration $reg
        $r = (& $script:Judge $capped)['ID-070']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Big team app \(20 or more owners'
        $found = & $script:Tenant 'mfa-capped-fail' -Apps @((& $script:App 'Big team app' 'a1' @(@('bob@contoso.example') + $twenty[1..19]) -Capped $true)) -Registration $reg
        $f = & $script:Facts $found
        $f.facts.appOwnersWithoutMfa | Should -Be 1
        $f.notes['ID-070'] | Should -Match 'Big team app'
        (& $script:Judge $found)['ID-070'].status | Should -Be 'fail'
    }

    It 'still judges the registrations when the owners step was refused, and gives the owner checks no answer' {
        $dir = & $script:Tenant 'owners-refused' -Apps @((& $script:App 'Payroll' 'a1' @('bob@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Payroll')) -Registration @((& $script:Reg 'bob@contoso.example' $false)) -Active @((& $script:SpRole 'sp1' 'Payroll')) -NoOwners
        $by = & $script:Judge $dir
        $by['ID-043'].status | Should -Be 'fail' -Because 'the registrations were read and each holds a client secret'
        $by['ID-010'].status | Should -Be 'pass'
        $by['ID-044'].status | Should -Be 'pass'
        foreach ($id in 'ID-070', 'ID-071') {
            $by[$id].status | Should -Be 'notEvaluated'
            $by[$id].reason | Should -Match '10-app-registration-owners'
        }
    }

    It 'still fails on an owner without MFA when another owner''s row does not say' {
        $dir = & $script:Tenant 'mfa-mixed' -Apps @((& $script:App 'Payroll' 'a1' @('bob@contoso.example', 'cat@contoso.example'))) -Registration @((& $script:Reg 'bob@contoso.example' $false), (& $script:Reg 'cat@contoso.example' 'absent'))
        $f = & $script:Facts $dir
        $f.facts.appOwnersWithoutMfa | Should -Be 1
        $f.notes['ID-070'] | Should -Match 'does not say'
    }
}

Describe 'Applications that hold a directory role and have an owner without it (ID-071)' {
    BeforeAll {
        # A person's assignment: ann is 'ann'.
        $script:UserRole = { param([string] $Id, [string] $RoleId = 'role-id', [string] $Scope = '/', [string] $Type = 'Assigned') [ordered]@{ Role = 'Application Administrator'; RoleDefinitionId = $RoleId; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = $Scope; PrincipalType = 'user'; PrincipalName = $Id; PrincipalUpn = "$Id@contoso.example"; PrincipalId = $Id } }
        $script:HolderRow = { param([string] $Id, [string] $Held = 'Group') [ordered]@{ UserId = $Id; UserPrincipalName = "$Id@contoso.example"; DisplayName = $Id; AccountEnabled = $true; Synced = $false; Role = 'Application Administrator'; RoleDefinitionId = 'role-id'; DirectoryScopeId = '/'; AssignmentType = 'Assigned'; Held = $Held; GroupId = 'g1'; GroupName = 'Admins'; Membership = 'Member' } }
    }

    It 'passes two owners who hold the role, eligible for it as well or not, through a group, or as a Global or Privileged Role Administrator' {
        $n = 0
        foreach ($case in @(
                @{ active = @((& $script:UserRole 'ann'), (& $script:UserRole 'bob')) }
                @{ active = @((& $script:UserRole 'ann'), (& $script:UserRole 'bob')); eligible = @((& $script:UserRole 'ann' 'role-id' '/' 'Eligible')) }
                @{ active = @((& $script:UserRole 'ann' '62e90394-69f5-4237-9190-012177145e10'), (& $script:UserRole 'bob' 'e8611ab8-c189-46e8-94e1-60213ab1f814')) }
                @{ active = @(); holders = @((& $script:HolderRow 'ann'), (& $script:HolderRow 'bob')) }
            )) {
            $n++
            $dir = & $script:Tenant "role-held-$n" -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example', 'bob@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @(@((& $script:SpRole 'sp1' 'Sync')) + @($case['active'])) -Eligible @($case['eligible'] | Where-Object { $_ })
            if ($case['holders']) { & $script:Write $dir '04-role-holders' @($case['holders']); & $script:Write $dir '04-role-holders-summary' @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } }
            (& $script:Judge $dir)['ID-071'].status | Should -Be 'pass' -Because "case $n"
        }
    }

    It 'fails an owner who is only eligible for the role, or has activated it for now: owning the application goes round PIM' {
        $n = 0
        foreach ($case in @(
                @{ eligible = @((& $script:UserRole 'ann' 'role-id' '/' 'Eligible')) }
                @{ eligible = @((& $script:UserRole 'ann' '62e90394-69f5-4237-9190-012177145e10' '/' 'Eligible')) }
                @{ active = @((& $script:UserRole 'ann' 'role-id' '/' 'Activated')); eligible = @((& $script:UserRole 'ann' 'role-id' '/' 'Eligible')) }
                @{ holders = @((& $script:HolderRow 'ann' 'EligibleGroup')) }
            )) {
            $n++
            $dir = & $script:Tenant "role-eligible-$n" -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @(@((& $script:SpRole 'sp1' 'Sync')) + @($case['active'] | Where-Object { $_ })) -Eligible @($case['eligible'] | Where-Object { $_ })
            if ($case['holders']) { & $script:Write $dir '04-role-holders' @($case['holders']); & $script:Write $dir '04-role-holders-summary' @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } }
            (& $script:Judge $dir)['ID-071'].status | Should -Be 'fail' -Because "case $n"
        }
    }

    It 'has no answer for the part held through groups where a summary of who was read is not there' {
        $group = & $script:UserRole 'g1'; $group.PrincipalType = 'group'; $group.PrincipalName = 'Admins'
        $spNone = @{ ServicePrincipalGroupsNotRead = @() }; $none = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() }
        $make = {
            param([string] $Name, $Owners, [hashtable] $Files)
            $dir = & $script:Tenant $Name -Apps @((& $script:App 'Sync' 'a1' $Owners)) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'), $group, (& $script:UserRole 'bob'))
            foreach ($f in @($Files.get_Keys())) { & $script:Write $dir $f $Files[$f] }
            (& $script:Judge $dir)['ID-071']
        }
        $all = @{ '04-role-holders' = @(); '04-role-holders-summary' = $none; '04-role-holders-service-principals' = @(); '04-role-holders-service-principals-summary' = $spNone }
        (& $make 'groups-whole' @('ann@contoso.example') $all).status | Should -Be 'fail' -Because 'every list that could hold the owner was read'
        foreach ($gone in @($all.get_Keys())) {
            $files = $all.Clone(); $files.Remove($gone)
            (& $make "groups-no-$gone" @('ann@contoso.example') $files).status | Should -Be 'notEvaluated' -Because $gone
            (& $make "groups-held-$gone" @('bob@contoso.example') $files).status | Should -Be 'pass' -Because "an owner who holds the role directly needs no group ($gone)"
        }
        $files = $all.Clone(); $files['04-role-holders-summary'] = @{ EligibleMembersNotRead = @() }
        (& $make 'groups-vague' @('ann@contoso.example') $files).status | Should -Be 'notEvaluated'
    }

    It 'fails an owner who holds another role, or the role over less than the application has it' {
        $other = & $script:Tenant 'role-other' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'), (& $script:UserRole 'ann' 'another'))
        (& $script:Judge $other)['ID-071'].status | Should -Be 'fail'
        $narrow = & $script:Tenant 'role-narrow' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'), (& $script:UserRole 'ann' 'role-id' '/administrativeUnits/au1'))
        (& $script:Judge $narrow)['ID-071'].status | Should -Be 'fail'
    }

    It 'never fails an owner who could hold the role through a group that was not read, or on a row that names no owner' {
        $dir = & $script:Tenant 'role-group-unread' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        & $script:Write $dir '04-role-holders' @(); & $script:Write $dir '04-role-holders-summary' @{ GroupsNotRead = @('Admins'); EligibleMembersNotRead = @() }
        $r = (& $script:Judge $dir)['ID-071']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'role holders were not all read'
        $app = & $script:App 'Sync' 'a1' @('ann@contoso.example'); $app.Remove('OwnerIds'); $app.Remove('OwnerIdsComplete')
        $old = & $script:Tenant 'role-noids' -Apps @($app) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $r = (& $script:Judge $old)['ID-071']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'owners its row does not name'
        $capped = & $script:Tenant 'role-capped' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example') -Capped $true)) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'), (& $script:UserRole 'ann'))
        (& $script:Judge $capped)['ID-071'].status | Should -Be 'notEvaluated'
        $app = & $script:App 'Sync' 'a1' @(); $app.Remove('AppId')
        $unsaid = & $script:Tenant 'role-noappid' -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        & $script:Write $unsaid '10-app-registration-owners' @($app)
        (& $script:Judge $unsaid)['ID-071'].status | Should -Be 'notEvaluated'
    }

    It 'passes when no application that holds a role has an owner, an owned application with no role left aside' {
        $dir = & $script:Tenant 'role-pass' -Apps @((& $script:App 'Sync' 'a1' @()), (& $script:App 'Portal' 'a2' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync'), (& $script:Sp 'sp2' 'a2' 'Portal' 1)) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $f = & $script:Facts $dir
        $f.facts.appsOwnedBelowTheirRole | Should -Be 0
        (& $script:Judge $dir)['ID-071'].status | Should -Be 'pass'
    }

    It 'fails an application with a role whose app registration has an owner' {
        $dir = & $script:Tenant 'role-app-owner' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync' 'Directory Readers'))
        $f = & $script:Facts $dir
        $f.facts.appsOwnedBelowTheirRole | Should -Be 1 -Because 'any directory role counts, a stricter bar than the privileged roles Maester reads'
        @($f.affected.appsOwnedBelowTheirRole)[0].name | Should -Be 'Sync'
        @($f.affected.appsOwnedBelowTheirRole)[0].detail | Should -Match 'Directory Readers'
        (& $script:Judge $dir)['ID-071'].status | Should -Be 'fail'
    }

    It 'fails one whose service principal has an owner, one eligible for its role, and one from another organisation with a local owner' {
        $sp = & $script:Tenant 'role-sp-owner' -Apps @((& $script:App 'Sync' 'a1' @())) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync' 1)) -Active @((& $script:SpRole 'sp1' 'Sync'))
        (& $script:Facts $sp).facts.appsOwnedBelowTheirRole | Should -Be 1
        $eligible = & $script:Tenant 'role-eligible' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Eligible @((& $script:SpRole 'sp1' 'Sync' 'Global Administrator' 'Eligible'))
        (& $script:Facts $eligible).facts.appsOwnedBelowTheirRole | Should -Be 1
        $foreign = & $script:Tenant 'role-foreign' -Sps @((& $script:Sp 'sp1' 'x1' 'Vendor tool' 1 $false)) -Active @((& $script:SpRole 'sp1' 'Vendor tool'))
        (& $script:Facts $foreign).facts.appsOwnedBelowTheirRole | Should -Be 1
    }

    It 'judges a managed identity and an application from another organisation on the service principal alone' {
        $dir = & $script:Tenant 'role-mi' -Sps @((& $script:Sp 'sp1' 'mi1' 'Automation' 0 $true 'ManagedIdentity'), (& $script:Sp 'sp2' 'x1' 'Vendor tool' 0 $false)) -Active @((& $script:SpRole 'sp1' 'Automation'), (& $script:SpRole 'sp2' 'Vendor tool'))
        $f = & $script:Facts $dir
        $f.facts.appsOwnedBelowTheirRole | Should -Be 0
        $f.notEvaluated.Contains('ID-071') | Should -BeFalse
    }

    It 'judges an application of this tenant whose registration is gone on its service principal alone, and says so' {
        $noApp = & $script:Tenant 'role-noapp' -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $f = & $script:Facts $noApp
        $f.facts.appsOwnedBelowTheirRole | Should -Be 0
        $f.notes['ID-071'] | Should -Match 'Judged on the enterprise application alone for Sync'
        (& $script:Judge $noApp)['ID-071'].status | Should -Be 'pass'
        $owned = & $script:Tenant 'role-noapp-owned' -Sps @((& $script:Sp 'sp1' 'a1' 'Sync' 1)) -Active @((& $script:SpRole 'sp1' 'Sync'))
        (& $script:Judge $owned)['ID-071'].status | Should -Be 'fail'
    }

    It 'has no answer for a holder whose service principal row was written without its owners' {
        $sp = & $script:Sp 'sp1' 'a1' 'Sync'; $sp.Remove('OwnerCount')
        $dir = & $script:Tenant 'role-sp-unread' -Apps @((& $script:App 'Sync' 'a1' @())) -Sps @($sp) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $r = (& $script:Judge $dir)['ID-071']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'does not say how many owners'
    }

    It 'fails a holder whose service principal has an owner though its registration''s owners were not read, and has no answer when it has none' {
        $owned = & $script:Tenant 'role-reg-unread-owned' -Apps @((& $script:App 'Sync' 'a1' 'absent')) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync' 1)) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $f = & $script:Facts $owned
        $f.facts.appsOwnedBelowTheirRole | Should -Be 1 -Because 'the owner that was read can use the role, whoever else owns the registration'
        @($f.affected.appsOwnedBelowTheirRole)[0].name | Should -Be 'Sync'
        @($f.affected.appsOwnedBelowTheirRole)[0].detail | Should -Match '1 owner\(s\) without its role, and it has an app registration whose owners were not read'
        (& $script:Judge $owned)['ID-071'].status | Should -Be 'fail'
        $none = & $script:Tenant 'role-reg-unread' -Apps @((& $script:App 'Sync' 'a1' 'absent')) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $r = (& $script:Judge $none)['ID-071']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'owners were not read'
    }

    It 'says so when the eligible list was read in part, and passes nothing on it' {
        $dir = & $script:Tenant 'role-eligible-part' -Apps @((& $script:App 'Sync' 'a1' @())) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $journal = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { Join-Path (Get-PostureRunLayout -Folder $D).logs 'journal.jsonl' }
        New-Item -ItemType Directory -Path (Split-Path -Parent $journal) -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Role assignments' }
            @{ kind = 'file'; name = '04-role-assignments-pim-eligible'; rows = 0; bytes = 2; collector = 'Entra'; step = 'Role assignments' }
            @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Role assignments'; cause = 'permission'; message = 'The eligible assignments could not be read: 403 Forbidden.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath $journal
        InModuleScope TenantKeep.Posture { foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $f = & $script:Facts $dir
        $f.notEvaluated['ID-071'] | Should -Match 'read in part'
        $owned = & $script:App 'Sync' 'a1' @('ann@contoso.example')
        & $script:Write $dir '10-app-registration-owners' @($owned)
        $f = & $script:Facts $dir
        $f.facts.appsOwnedBelowTheirRole | Should -Be 1
        $f.notes['ID-071'] | Should -Match 'read in part'
    }

    It 'has no answer when a role holder is not in the service principal list, or the owners were not read' {
        $missing = & $script:Tenant 'role-missing' -Sps @() -Active @((& $script:SpRole 'sp1' 'Sync'))
        (& $script:Facts $missing).notEvaluated['ID-071'] | Should -Match 'service principal list'
        $untyped = & $script:SpRole 'sp1' 'Sync'; $untyped.Remove('PrincipalType')
        $vague = & $script:Tenant 'role-untyped' -Apps @((& $script:App 'Sync' 'a1' @('ann@contoso.example'))) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @($untyped)
        (& $script:Facts $vague).notEvaluated['ID-071'] | Should -Match 'what kind of principal'
        $old = & $script:Tenant 'role-old' -Apps @((& $script:App 'Sync' 'a1' 'absent')) -Sps @((& $script:Sp 'sp1' 'a1' 'Sync')) -Active @((& $script:SpRole 'sp1' 'Sync'))
        $r = (& $script:Judge $old)['ID-071']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'owners'
    }
}
