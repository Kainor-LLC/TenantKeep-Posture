# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Maester 2.3.0's tests on administrators' devices (MT.1014, CA-037), legacy authentication (MT.1033, CA-038),
# protected groups (MT.1035, CA-039; MT.1103, DEV-047), application permissions (MT.1050, ID-078; MT.1051, ID-079) and
# memberOf rules (MT.1197, GV-014): the checks one change at a time, and the reads they rest on.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    Set-StrictMode -Version Latest
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mta-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:RoleIds = '62e90394-69f5-4237-9190-012177145e10', '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', 'c4e39bd9-1100-46d3-8c65-fb160da0071f', 'b0f54661-2d74-4c50-afa3-1ec803f12efe', '158c047a-c907-4556-b7ef-446551a6b5f7',
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9', '29232cdf-9323-42fd-ade2-1d097af3e4de', '729827e3-9c14-49f7-bb1b-9608f156bbb8', '966707d0-3269-4727-9be2-8c3a10f19b9d', '7be44c8a-adaf-4e2a-84d6-ab2649e08a13',
    'e8611ab8-c189-46e8-94e1-60213ab1f814', '194ae4cb-b126-40b2-bd5b-6091b380977d', 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', 'fe930be7-5e62-47db-91af-98c3a49a38b1'
    # A policy as Graph sends it. -Users, -Conditions and -Grant replace parts of it.
    $script:Policy = {
        param([hashtable] $Users = @{}, [hashtable] $Conditions = @{}, [hashtable] $Grant = @{}, [string] $State = 'enabled', [string] $Id = 'p-new')
        $u = @{ includeUsers = @(); excludeUsers = @(); includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }
        foreach ($k in $Users.Keys) { $u[$k] = $Users[$k] }
        $c = @{ users = $u; applications = @{ includeApplications = @('All'); excludeApplications = @(); includeUserActions = @() }; clientAppTypes = @('all'); platforms = $null; locations = $null; signInRiskLevels = @(); userRiskLevels = @(); authenticationFlows = $null }
        foreach ($k in $Conditions.Keys) { $c[$k] = $Conditions[$k] }
        $g = @{ operator = 'OR'; builtInControls = @('compliantDevice', 'domainJoinedDevice'); customAuthenticationFactors = @(); termsOfUse = @() }
        foreach ($k in $Grant.Keys) { if ($null -eq $Grant[$k]) { $g.Remove($k) } else { $g[$k] = $Grant[$k] } }
        @{ id = $Id; displayName = "Policy $Id"; state = $State; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'; conditions = $c; grantControls = $g; sessionControls = $null }
    }
    # The sample snapshot with its policies replaced, judged. -Files are written beside it; -Scope replaces group-scope.
    $script:Judge = {
        param([object[]] $Policies, [hashtable] $Files = @{}, [object[]] $Scope, [object[]] $Sample = @())
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
        & $script:Write $dir 'policies' @($Policies)
        if ($Scope) { & $script:Write $dir 'group-scope' @($Scope) }
        foreach ($k in $Files.Keys) { & $script:Write $dir $k $Files[$k] }
        $pf = Join-Path $dir 'profile.json'
        @{ version = 1; identityModel = 'cloud-only'; licenses = @('P1'); breakGlass = @('BreakGlass-01', 'CA-Exclude-ServiceAccounts') } | ConvertTo-Json | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain ca -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by
    }
    # Files alone, judged in one domain.
    $script:JudgeFiles = {
        param([string] $Domain, [hashtable] $Files)
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $Files.Keys) { & $script:Write $dir $k $Files[$k] }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        # A tenant that holds every licence: the folder has no subscription list, and the checks are judged on their facts.
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed')
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'A managed device for administrators (CA-037, MT.1014)' {
    It 'passes one policy for <What>' -ForEach @(
        @{ What = 'the fourteen roles'; Users = @{}; Grant = @{} }
        @{ What = 'all users'; Users = @{ includeUsers = @('All'); includeRoles = @() }; Grant = @{} }
        @{ What = 'the fourteen roles, with MFA as well'; Users = @{}; Grant = @{ operator = 'AND'; builtInControls = @('mfa', 'compliantDevice') } }
    ) {
        $r = (& $script:Judge @(, (& $script:Policy $(if ($Users.Count -gt 0) { $Users } else { @{ includeRoles = $script:RoleIds } }) @{} $Grant)))['CA-037']
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'fails a policy that <What>' -ForEach @(
        @{ What = 'is in report-only'; State = 'enabledForReportingButNotEnforced' }
        @{ What = 'leaves out a role'; Users = @{ excludeRoles = @('62e90394-69f5-4237-9190-012177145e10') } }
        @{ What = 'names thirteen roles'; Short = $true }
        @{ What = 'offers the device beside MFA'; Grant = @{ builtInControls = @('mfa', 'compliantDevice') } }
        @{ What = 'offers the device beside an authentication strength'; Grant = @{ builtInControls = @('compliantDevice'); authenticationStrength = @{ id = 's' } } }
        @{ What = 'is for Office 365'; Conditions = @{ applications = @{ includeApplications = @('Office365') } } }
        @{ What = 'is for Windows only'; Conditions = @{ platforms = @{ includePlatforms = @('windows'); excludePlatforms = @() } } }
        @{ What = 'leaves out trusted locations'; Conditions = @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } } }
        @{ What = 'is for sign-ins at risk'; Conditions = @{ signInRiskLevels = @('high') } }
        @{ What = 'is for browsers only'; Conditions = @{ clientAppTypes = @('browser') } }
    ) {
        $case = $_
        $part = { param([string] $n, $Default) if ($case.ContainsKey($n)) { $case[$n] } else { $Default } }
        $users = @{ includeRoles = @($script:RoleIds | Select-Object -First $(if (& $part 'Short' $false) { 13 } else { 14 })) } + (& $part 'Users' @{})
        $r = (& $script:Judge @(, (& $script:Policy $users (& $part 'Conditions' @{}) (& $part 'Grant' @{}) (& $part 'State' 'enabled'))))['CA-037']
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'counts policies that cover the four platforms between them, as CA-035 does' {
        $on = { param([string] $Id, [string[]] $In, [string[]] $Out = @(), [hashtable] $Users = @{ includeRoles = $script:RoleIds }, [hashtable] $Grant = @{}) & $script:Policy $Users @{ platforms = @{ includePlatforms = $In; excludePlatforms = $Out } } $Grant 'enabled' $Id }
        $judge = { param([object[]] $Policies) (& $script:Judge $Policies)['CA-037'] }
        $r = & $judge @((& $on 'desk' @('windows', 'macOS')), (& $on 'phone' @('all') @('windows', 'macOS')))
        $r.status | Should -Be 'pass' -Because $r.reason
        $r = & $judge @((& $on 'desk' @('windows', 'macOS')), (& $on 'phone' @('android')))
        $r.status | Should -Be 'fail' -Because 'iOS is open'
        @($r.affected).Count | Should -Be 2
        foreach ($a in $r.affected) { $a.detail | Should -Match 'still open: iOS$' }
        $r = & $judge @((& $on 'desk' @('windows', 'macOS')), (& $on 'phone' @('android', 'iOS') @() @{ includeRoles = @($script:RoleIds | Select-Object -First 13) }))
        $r.status | Should -Be 'fail' -Because 'each policy of the set has to hold all fourteen roles'
        $r = & $judge @((& $on 'desk' @('windows', 'macOS')), (& $on 'phone' @('android', 'iOS') @() @{ includeRoles = $script:RoleIds } @{ builtInControls = @('mfa', 'compliantDevice') }))
        $r.status | Should -Be 'fail' -Because 'the phones'' device is one choice beside MFA'
        $unsaid = @{ operator = $null; builtInControls = @('mfa', 'compliantDevice') }
        (& $judge @((& $on 'desk' @('windows', 'macOS')), (& $on 'phone' @('android', 'iOS') @() @{ includeRoles = $script:RoleIds } $unsaid))).status | Should -Be 'notEvaluated'
        (& $judge @((& $on 'desk' @('windows', 'macOS')), (& $on 'phone' @('android') @() @{ includeRoles = $script:RoleIds } $unsaid))).status | Should -Be 'fail' -Because 'iOS is open whatever the operator is'
    }

    It 'has no answer when the operator beside another control is not in the snapshot' {
        $r = (& $script:Judge @(, (& $script:Policy @{ includeRoles = $script:RoleIds } @{} @{ operator = $null; builtInControls = @('mfa', 'compliantDevice') })))['CA-037']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'operator'
    }
}

Describe 'Legacy authentication blocked for everyone but break-glass (CA-038)' {
    BeforeAll {
        $script:Legacy = {
            param([hashtable] $Users = @{}, [hashtable] $Conditions = @{}, [object[]] $Scope)
            $p = & $script:Policy (@{ includeUsers = @('All') } + $Users) (@{ clientAppTypes = @('exchangeActiveSync', 'other') } + $Conditions) @{ builtInControls = @('block') }
            & $script:Judge @(, $p) @{} $Scope
        }
    }

    It 'passes a block that leaves out <What>' -ForEach @(
        @{ What = 'nobody'; Users = @{} }
        @{ What = 'a break-glass account'; Users = @{ excludeUsers = @('11111111-1111-1111-1111-111111111111') } }
        @{ What = 'a break-glass group'; Users = @{ excludeGroups = @('22222222-2222-2222-2222-222222222201') } }
        @{ What = 'a group with no members, and a deleted one'; Users = @{ excludeGroups = @('22222222-2222-2222-2222-222222222203', '22222222-2222-2222-2222-222222222299') } }
    ) {
        $r = (& $script:Legacy $Users)['CA-038']
        $r.status | Should -Be 'pass' -Because "$($r.reason) $(@($r.affected | ForEach-Object { $_.detail }) -join '; ')"
    }

    It 'fails a block that <What>, where CA-001 passes' -ForEach @(
        @{ What = 'leaves out a small group'; Users = @{ excludeGroups = @('22222222-2222-2222-2222-222222222202') }; Scope = @(@{ groupId = '22222222-2222-2222-2222-222222222202'; memberCount = 3; memberHash = 'x' }) }
        @{ What = 'leaves out a person'; Users = @{ excludeUsers = @('99999999-9999-9999-9999-999999999999') } }
    ) {
        $case = $_
        $p = & $script:Policy (@{ includeUsers = @('All') } + $case.Users) @{ clientAppTypes = @('exchangeActiveSync', 'other') } @{ builtInControls = @('block') }
        $by = & $script:Judge @(, $p) @{} $(if ($case.ContainsKey('Scope')) { $case.Scope })
        $by['CA-038'].status | Should -Be 'fail' -Because $by['CA-038'].reason
        $by['CA-001'].status | Should -Be 'pass'
    }

    # CA-001 counts no block that leaves out a role, guests or an app, or that a condition narrows, so such a block alone
    # is CA-001's finding (below). Beside one that CA-001 counts, whether it makes up for the people that one leaves out
    # is this check's question.
    It 'is <Expected> where one block leaves out a small group and another <What>' -ForEach @(
        @{ What = 'leaves out nobody'; Expected = 'pass' }
        @{ What = 'leaves out guests'; Expected = 'pass'; Users = @{ excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest,serviceProvider' } } }
        @{ What = 'leaves out a role'; Expected = 'fail'; Users = @{ excludeRoles = @('62e90394-69f5-4237-9190-012177145e10') } }
        @{ What = 'leaves out members from other organisations'; Expected = 'fail'; Users = @{ excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationMember' } } }
        @{ What = 'leaves out an app'; Expected = 'fail'; Conditions = @{ applications = @{ includeApplications = @('All'); excludeApplications = @('00000002-0000-0ff1-ce00-000000000000') } } }
        @{ What = 'is for one platform'; Expected = 'fail'; Conditions = @{ platforms = @{ includePlatforms = @('windows'); excludePlatforms = @() } } }
    ) {
        $case = $_
        $part = { param([string] $n) if ($case.ContainsKey($n)) { $case[$n] } else { @{} } }
        $types = @{ clientAppTypes = @('exchangeActiveSync', 'other') }
        $group = & $script:Policy @{ includeUsers = @('All'); excludeGroups = @('22222222-2222-2222-2222-222222222202') } $types @{ builtInControls = @('block') }
        $other = & $script:Policy (@{ includeUsers = @('All') } + (& $part 'Users')) ($types + (& $part 'Conditions')) @{ builtInControls = @('block') } 'enabled' 'p-other'
        $by = & $script:Judge @($group, $other) @{} @(@{ groupId = '22222222-2222-2222-2222-222222222202'; memberCount = 3; memberHash = 'x' })
        $by['CA-001'].status | Should -Be 'pass' -Because $by['CA-001'].reason
        $by['CA-038'].status | Should -Be $Expected -Because $by['CA-038'].reason
    }

    It 'is not applicable where CA-001 fails, so that a tenant with <What> has one finding' -ForEach @(
        @{ What = 'no block at all'; Grant = @{} }
        @{ What = 'a block in report-only'; State = 'enabledForReportingButNotEnforced' }
        @{ What = 'a block that leaves out guests'; Users = @{ excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest,serviceProvider' } } }
        @{ What = 'a block that leaves out a role'; Users = @{ excludeRoles = @('62e90394-69f5-4237-9190-012177145e10') } }
        @{ What = 'a block that leaves out members from other organisations'; Users = @{ excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationMember' } } }
        @{ What = 'a block that leaves out an app'; Conditions = @{ applications = @{ includeApplications = @('All'); excludeApplications = @('00000002-0000-0ff1-ce00-000000000000') } } }
        @{ What = 'a block that is for one platform'; Conditions = @{ platforms = @{ includePlatforms = @('windows'); excludePlatforms = @() } } }
        @{ What = 'a block that leaves out a break-glass group of forty'; Users = @{ excludeGroups = @('22222222-2222-2222-2222-222222222201') }; Scope = @(@{ groupId = '22222222-2222-2222-2222-222222222201'; memberCount = 40; memberHash = 'x' }) }
        @{ What = 'a block on one client type'; Types = @('other') }
        @{ What = 'a block on one client type that leaves out a group not read'; Types = @('other'); Users = @{ excludeGroups = @('22222222-2222-2222-2222-222222222202') }; Scope = @(@{ groupId = '22222222-2222-2222-2222-222222222202'; error = $true; memberCount = $null; memberHash = $null }) }
    ) {
        $case = $_
        $part = { param([string] $n, $Default) if ($case.ContainsKey($n)) { $case[$n] } else { $Default } }
        $p = & $script:Policy (@{ includeUsers = @('All') } + (& $part 'Users' @{})) (@{ clientAppTypes = (& $part 'Types' @('exchangeActiveSync', 'other')) } + (& $part 'Conditions' @{})) (& $part 'Grant' @{ builtInControls = @('block') }) (& $part 'State' 'enabled')
        $by = & $script:Judge @(, $p) @{} (& $part 'Scope' $null)
        $by['CA-001'].status | Should -Be 'fail' -Because $by['CA-001'].reason
        $by['CA-038'].status | Should -Be 'notApplicable' -Because $by['CA-038'].reason
        $by['CA-038'].reason | Should -Match 'CA-001'
    }

    It 'has no answer when the members of an excluded group were not read' {
        $r = (& $script:Legacy @{ excludeGroups = @('22222222-2222-2222-2222-222222222202') } @{} @(@{ groupId = '22222222-2222-2222-2222-222222222202'; error = $true; memberCount = $null; memberHash = $null }))['CA-038']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'could not be read'
    }
}

Describe 'Protected groups (CA-039 MT.1035, DEV-047 MT.1103)' {
    BeforeAll {
        $script:Row = { param([string] $Id, $Assignable, $Restricted, [bool] $Exists = $true) @{ Id = $Id; Exists = $Exists; DisplayName = "Group $Id"; IsAssignableToRole = $Assignable; IsManagementRestricted = $Restricted; Roles = 'Help Desk Operator' } }
        $script:Without = { param($Row, [string] $Name) $Row.Remove($Name); $Row }
        $script:TwoGroups = @((& $script:Policy @{ includeUsers = @('All'); excludeGroups = @('a') }), (& $script:Policy @{ includeGroups = @('b') } @{} @{} 'enabledForReportingButNotEnforced' 'p-two'), (& $script:Policy @{ includeGroups = @('off') } @{} @{} 'disabled' 'p-off'))
    }

    It '<What> is <Expected>' -ForEach @(
        @{ What = 'each group protected one way or the other'; Rows = { @((& $script:Row 'a' $true $null), (& $script:Row 'b' $false $true)) }; Expected = 'pass' }
        @{ What = 'a group that is gone'; Rows = { @((& $script:Row 'a' $true $null), (& $script:Row 'b' $null $null $false)) }; Expected = 'pass' }
        @{ What = 'an excluded group that is neither'; Rows = { @((& $script:Row 'a' $false $null), (& $script:Row 'b' $true $null)) }; Expected = 'fail' }
        @{ What = 'a group only a report-only policy includes, neither, both null'; Rows = { @((& $script:Row 'a' $true $null), (& $script:Row 'b' $null $null)) }; Expected = 'fail' }
        @{ What = 'a group that does not say whether it is restricted'; Rows = { @((& $script:Row 'a' $true $null), (& $script:Without (& $script:Row 'b' $false $null) 'IsManagementRestricted')) }; Expected = 'notEvaluated' }
        @{ What = 'a role-assignable group that does not say whether it is restricted'; Rows = { @((& $script:Row 'a' $true $null), (& $script:Without (& $script:Row 'b' $true $null) 'IsManagementRestricted')) }; Expected = 'pass' }
        @{ What = 'an open group beside one that does not say'; Rows = { @((& $script:Row 'a' $false $false), (& $script:Without (& $script:Row 'b' $false $null) 'IsAssignableToRole')) }; Expected = 'fail' }
    ) {
        $files = @(& $Rows)
        $ca = (& $script:Judge $script:TwoGroups @{ '07-ca-groups' = $files })['CA-039']
        $ca.status | Should -Be $Expected -Because $ca.reason
        $dev = (& $script:JudgeFiles 'devices' @{ '08-entra-devices' = @(); '09-intune-managed-devices' = @(); '09-intune-role-groups' = $files })['DEV-047']
        $dev.status | Should -Be $Expected -Because $dev.reason
        if ($What -match 'beside') { $ca.judgedOnPart | Should -Match 'not known'; $dev.judgedOnPart | Should -Match 'not known' }
    }

    It 'has no answer for a group the file does not have, and names the file when it was not collected' {
        $r = (& $script:Judge $script:TwoGroups @{ '07-ca-groups' = @(, (& $script:Row 'a' $true $null)) })['CA-039']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '1 of the 2 groups'
        $none = (& $script:Judge $script:TwoGroups)['CA-039']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match '07-ca-groups'
    }

    It 'passes when no policy names a group, and no group holds an Intune role' {
        (& $script:Judge @(, (& $script:Policy @{ includeUsers = @('All') })) @{ '07-ca-groups' = @() })['CA-039'].status | Should -Be 'pass'
        (& $script:JudgeFiles 'devices' @{ '08-entra-devices' = @(); '09-intune-managed-devices' = @(); '09-intune-role-groups' = @() })['DEV-047'].status | Should -Be 'pass'
    }
}

Describe 'Application permissions with a path to Global Administrator (ID-078 MT.1050, ID-079 MT.1051)' {
    BeforeAll {
        $script:Perm = { param([string] $Permission) @{ PrincipalDisplayName = 'Portal'; PrincipalId = 's1'; PrincipalType = 'ServicePrincipal'; Permission = $Permission; CreatedDateTime = '2026-01-01T00:00:00Z' } }
        $script:Grant = { param([string] $Scope, [string] $Type = 'Principal', [string] $User = 'u1') @{ ClientId = 's2'; ConsentType = $Type; PrincipalId = $User; ResourceId = 'r'; Scope = $Scope } }
        $script:Apps = { param([object[]] $Perms = @(), [object[]] $Grants = @()) & $script:JudgeFiles 'identity' @{ '10-graph-app-permissions' = @($Perms); '10-oauth2-delegated-grants' = @($Grants); '10-service-principals' = @(@{ Id = 's2'; AppId = 'a2'; DisplayName = 'Graph Explorer' }) } }
    }

    It 'fails <Check> alone for <Permission>, held by the application or granted for a user' -ForEach @(
        foreach ($p in 'Policy.ReadWrite.ConditionalAccess', 'PrivilegedAccess.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'RoleAssignmentSchedule.ReadWrite.Directory', 'RoleManagement.ReadWrite.Directory', 'User.DeleteRestore.All', 'User.EnableDisableAccount.All', 'UserAuthenticationMethod.ReadWrite.All') { @{ Permission = $p; Check = 'ID-078'; Other = 'ID-079' } }
        foreach ($p in 'AdministrativeUnit.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All', 'Application.ReadWrite.OwnedBy', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementRBAC.ReadWrite.All', 'Directory.ReadWrite.All', 'Domain.ReadWrite.All', 'EntitlementManagement.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Organization.ReadWrite.All', 'Policy.ReadWrite.AuthenticationMethod', 'Policy.ReadWrite.PermissionGrant', 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'RoleEligibilitySchedule.ReadWrite.Directory', 'RoleManagementPolicy.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.Directory', 'User-PasswordProfile.ReadWrite.All', 'User.ReadWrite.All') { @{ Permission = $p; Check = 'ID-079'; Other = 'ID-078' } }
    ) {
        foreach ($by in (& $script:Apps @(, (& $script:Perm $Permission))), (& $script:Apps @() @(, (& $script:Grant "openid $Permission profile")))) {
            $by[$Check].status | Should -Be 'fail' -Because $by[$Check].reason
            $by[$Other].status | Should -Be 'pass' -Because $by[$Other].reason
        }
    }

    It 'passes a tenant whose applications hold none of them, a mail permission included' {
        $by = & $script:Apps @((& $script:Perm 'Mail.ReadWrite'), (& $script:Perm 'User.Read.All')) @((& $script:Grant 'User.Read Group.Read.All'))
        $by['ID-078'].status | Should -Be 'pass'; $by['ID-079'].status | Should -Be 'pass'
        $by['ID-011'].status | Should -Be 'fail'
    }

    It 'names the application and the permission once however many users granted it' {
        $r = (& $script:Apps @() @((& $script:Grant 'Directory.ReadWrite.All' 'Principal' 'u1'), (& $script:Grant 'Directory.ReadWrite.All' 'Principal' 'u2')))['ID-079']
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Be 'Graph Explorer: Directory.ReadWrite.All'
        $r.affected[0].detail | Should -Be 'delegated, for 2 users'
    }

    It 'has no answer when a grant does not say its scope or a permission has no name, and a finding stands' {
        $g = & $script:Grant 'x'; $g.Remove('Scope')
        (& $script:Apps @() @(, $g))['ID-078'].status | Should -Be 'notEvaluated'
        $p = & $script:Perm 'x'; $p.Remove('Permission')
        (& $script:Apps @(, $p))['ID-079'].status | Should -Be 'notEvaluated'
        $by = & $script:Apps @(, (& $script:Perm 'Directory.ReadWrite.All')) @(, $g)
        $by['ID-079'].status | Should -Be 'fail'
        $by['ID-079'].judgedOnPart | Should -Match '1 delegated grant does not say what it grants'
        $by['ID-078'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer without either list' {
        foreach ($name in '10-graph-app-permissions', '10-oauth2-delegated-grants') {
            $by = & $script:JudgeFiles 'identity' @{ $name = @() }
            foreach ($id in 'ID-078', 'ID-079') { $by[$id].status | Should -Be 'notEvaluated' }
        }
    }
}

Describe 'Dynamic groups on the ended memberOf preview (GV-014, MT.1197)' {
    It '<What> is <Expected>' -ForEach @(
        @{ What = 'no group with a memberOf rule'; Rows = @(); Expected = 'pass' }
        @{ What = 'a group moved to MemberOf Next'; Rows = @(@{ Id = 'g'; DisplayName = 'Next'; DynamicMembershipPriority = 'Standard' }); Expected = 'pass' }
        @{ What = 'a group on High'; Rows = @(@{ Id = 'g'; DisplayName = 'Old'; DynamicMembershipPriority = 'High' }); Expected = 'fail' }
        @{ What = 'a group whose priority is null, which no page documents'; Rows = @(@{ Id = 'g'; DisplayName = 'Old'; DynamicMembershipPriority = $null }); Expected = 'notEvaluated'; Says = 'empty.*not documented' }
        @{ What = 'one moved beside one whose priority is null'; Rows = @(@{ Id = 'g'; DisplayName = 'Next'; DynamicMembershipPriority = 'Standard' }, @{ Id = 'h'; DisplayName = 'Empty'; DynamicMembershipPriority = $null }); Expected = 'notEvaluated'; Says = '^1 of the 2 groups' }
        @{ What = 'one on High beside one whose priority is null'; Rows = @(@{ Id = 'g'; DisplayName = 'Old'; DynamicMembershipPriority = 'High' }, @{ Id = 'h'; DisplayName = 'Empty'; DynamicMembershipPriority = $null }); Expected = 'fail'; Names = 'Old' }
        @{ What = 'a group that does not say its priority'; Rows = @(@{ Id = 'g'; DisplayName = 'Unread' }); Expected = 'notEvaluated' }
        @{ What = 'one on High beside one that does not say'; Rows = @(@{ Id = 'g'; DisplayName = 'Old'; DynamicMembershipPriority = 'High' }, @{ Id = 'h'; DisplayName = 'Unread' }); Expected = 'fail' }
    ) {
        $r = (& $script:JudgeFiles 'governance' @{ '06-users-summary' = @{ Members = 10 }; '10-service-principals' = @(); '07-groups-memberof' = @($Rows) })['GV-014']
        $r.status | Should -Be $Expected -Because $r.reason
        if ($_.ContainsKey('Says')) { $r.reason | Should -Match $Says }
        if ($_.ContainsKey('Names')) { @($r.affected | ForEach-Object { $_.name }) | Should -Be @($Names) }
    }
}

Describe 'The reads behind them' {
    BeforeAll {
        # The steps alone, over a folder that has what the earlier ones wrote. Every batch request is noted with the
        # API version; a group named gone answers 404, one named refused 403, one named quiet without its properties.
        $script:Asked = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest {
            $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery)
            if ($path -match '^/(v1\.0|beta)/\$batch$') {
                $version = $Matches[1]
                return @{ responses = @(foreach ($r in @(($PesterBoundParameters['Body'] | ConvertFrom-Json -AsHashtable).requests)) {
                            $script:Asked.Add("$($r.method) $version$($r.url)")
                            $id = ($r.url.Trim('/') -split '[/?]')[1]
                            if ($id -eq 'gone') { @{ id = $r.id; status = 404; body = @{ error = @{ message = 'not found' } } } }
                            elseif ($id -eq 'refused') { @{ id = $r.id; status = 403; body = @{ error = @{ message = 'Insufficient privileges' } } } }
                            elseif ($id -eq 'quiet') { @{ id = $r.id; status = 200; body = @{ id = $id; displayName = 'quiet' } } }
                            else { @{ id = $r.id; status = 200; body = @{ id = $id; displayName = "n-$id"; isAssignableToRole = $null; isManagementRestricted = ($id -eq 'kept'); dynamicMembershipPriority = $(if ($id -eq 'next') { 'Standard' } else { 'High' }) } } }
                        })
                }
            }
            if ($path -match '/deviceManagement/roleAssignments') { return @{ value = @($script:Assignments) } }
            if ($path -match '/groups\?\$select=id,displayName,groupTypes') { return @{ value = @($script:GroupList) } }
            throw 'Request_ResourceNotFound: not part of this test'
        }
        Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Directory.Read.All') } }
        Mock -ModuleName TenantKeep.Posture Write-Host { }
        $script:Entra = {
            param([object[]] $Policies, [object[]] $Groups)
            $script:Asked.Clear(); $script:GroupList = @($Groups)
            $f = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $f | Out-Null
            if ($null -ne $Policies) { & $script:Write $f 'policies' @($Policies) }
            InModuleScope TenantKeep.Posture -Parameters @{ F = $f } { param($F) $null = Invoke-PostureEntraCollection -Folder $F -SkipPerUserMfa 3>$null 6>$null }
            $f
        }
        $script:Dynamic = { param([string] $Id, [string] $Rule) @{ id = $Id; displayName = "n-$Id"; groupTypes = @('DynamicMembership'); mailEnabled = $false; securityEnabled = $true; membershipRule = $Rule } }
        $script:Rows = { param([string] $Folder, [string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $Folder "$Name.json") | ConvertFrom-Json -AsHashtable -NoEnumerate | ForEach-Object { $_ }) }
        $script:Errors = { param([string] $Folder) $e = Join-Path $Folder 'errors.txt'; if (Test-Path -LiteralPath $e) { (Get-Content -LiteralPath $e) -join "`n" } else { '' } }
    }

    It 'reads each group a policy that is on or in report-only names, once, on v1.0' {
        $f = & $script:Entra @((& $script:Policy @{ includeUsers = @('All'); excludeGroups = @('kept', 'open') }), (& $script:Policy @{ includeGroups = @('open', 'gone') } @{} @{} 'enabledForReportingButNotEnforced' 'p2'), (& $script:Policy @{ includeGroups = @('off') } @{} @{} 'disabled' 'p3')) @()
        $by = @{}; foreach ($r in (& $script:Rows $f '07-ca-groups')) { $by[$r.Id] = $r }
        @($by.Keys | Sort-Object) | Should -Be @('gone', 'kept', 'open')
        $by['kept'].IsManagementRestricted | Should -BeTrue
        $by['open'].IsManagementRestricted | Should -BeFalse
        $by['open'].ContainsKey('IsAssignableToRole') | Should -BeTrue -Because 'Graph sent null, which is kept'
        $by['gone'].Exists | Should -BeFalse
        $by['gone'].ContainsKey('IsManagementRestricted') | Should -BeFalse
        @($script:Asked | Where-Object { $_ -match 'isManagementRestricted' }).Count | Should -Be 3
        @($script:Asked | Where-Object { $_ -match 'isManagementRestricted' -and $_ -notmatch '^GET v1\.0/groups/[^/]+\?\$select=id,displayName,isAssignableToRole,isManagementRestricted$' }) | Should -BeNullOrEmpty
        & $script:Errors $f | Should -Not -Match 'Conditional Access groups'
    }

    It 'keeps what was read and fails the step when a group is refused, and leaves out what Graph did not send' {
        $f = & $script:Entra @(, (& $script:Policy @{ includeUsers = @('All'); excludeGroups = @('kept', 'quiet', 'refused') })) @()
        @(& $script:Rows $f '07-ca-groups' | ForEach-Object { $_.Id } | Sort-Object) | Should -Be @('kept', 'quiet')
        @(& $script:Rows $f '07-ca-groups' | Where-Object { $_.Id -eq 'quiet' })[0].ContainsKey('IsManagementRestricted') | Should -BeFalse
        & $script:Errors $f | Should -Match 'Conditional Access groups :: .*1 of the 3 groups'
    }

    It 'writes no group file in a run without a snapshot' {
        $f = & $script:Entra $null @()
        Join-Path $f '07-ca-groups.json' | Should -Not -Exist
        & $script:Errors $f | Should -Not -Match 'Conditional Access groups'
    }

    It 'asks the priority of the groups with a memberOf rule alone, on beta' {
        $f = & $script:Entra $null @((& $script:Dynamic 'next' "user.memberOf -any (group.objectId -in ['x'])"), (& $script:Dynamic 'old' "DEVICE.MEMBEROF -any (group.objectId -in ['x'])"), (& $script:Dynamic 'other' 'user.department -eq "memberOf"'), @{ id = 'plain'; displayName = 'plain'; groupTypes = @(); mailEnabled = $false; securityEnabled = $true })
        @(& $script:Rows $f '07-groups-memberof' | ForEach-Object { "$($_.Id)=$($_.DynamicMembershipPriority)" } | Sort-Object) | Should -Be @('next=Standard', 'old=High')
        @($script:Asked | Where-Object { $_ -match 'dynamicMembershipPriority' }) | Should -Be @('GET beta/groups/next?$select=id,displayName,dynamicMembershipPriority', 'GET beta/groups/old?$select=id,displayName,dynamicMembershipPriority')
        & $script:Errors $f | Should -Not -Match 'memberOf rule'
    }

    It 'fails the step when a priority is refused or a dynamic group has no rule, and a deleted group has no row' {
        $f = & $script:Entra $null @((& $script:Dynamic 'refused' 'user.memberOf -any (x)'), (& $script:Dynamic 'gone' 'user.memberOf -any (x)'))
        $rows = @(& $script:Rows $f '07-groups-memberof')
        @($rows | ForEach-Object { $_.Id }) | Should -Be @('refused')
        $rows[0].ContainsKey('DynamicMembershipPriority') | Should -BeFalse
        & $script:Errors $f | Should -Match 'Groups with a memberOf rule :: .*1 of 2'
        $g = & $script:Entra $null @(, (& $script:Dynamic 'norule' ''))
        & $script:Errors $g | Should -Match 'Groups with a memberOf rule :: .*without a membership rule'
    }

    It 'reads each group that holds an Intune role once, with the roles it holds' {
        $script:Asked.Clear()
        $script:Assignments = @(@{ id = 'r1'; displayName = 'Desk'; members = @('kept', 'open'); roleDefinition = @{ displayName = 'Help Desk Operator' } }, @{ id = 'r2'; displayName = 'Mac'; members = @('open'); roleDefinition = @{ displayName = 'Application Manager' } }, @{ id = 'r3'; displayName = 'Quiet'; roleDefinition = @{ displayName = 'Read Only Operator' } })
        $f = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $f | Out-Null
        InModuleScope TenantKeep.Posture -Parameters @{ F = $f } { param($F) $null = Invoke-PostureIntuneCollection -Folder $F -TenantId 't' 3>$null 6>$null }
        @(& $script:Rows $f '09-intune-role-groups' | ForEach-Object { "$($_.Id): $($_.Roles)" }) | Should -Be @('kept: Help Desk Operator', 'open: Application Manager; Help Desk Operator')
        @($script:Asked | Where-Object { $_ -match 'isManagementRestricted' }).Count | Should -Be 2
        & $script:Errors $f | Should -Match 'Intune role groups :: 1 Intune role assignment\(s\) came back without their member groups'
    }
}
