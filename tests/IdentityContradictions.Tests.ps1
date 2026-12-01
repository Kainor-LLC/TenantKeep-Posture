# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# Identity and authentication checks found, on 2026-11-30, to fail a sound tenant, to pass one that is not, or to pass
# on what was not read. Each case is one made-up tenant.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-contra-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:N = 0
    # The results by check id for a folder holding these files, under a profile.
    $script:Judge = {
        param([string] $Domain, [System.Collections.IDictionary] $Files, [hashtable] $OrgProfile = @{ licenses = @('P1', 'P2') })
        $d = Join-Path $script:Root "t$(($script:N++))"
        New-Item -ItemType Directory -Path $d | Out-Null
        foreach ($f in $Files.get_Keys()) { ConvertTo-Json -InputObject $Files[$f] -Depth 12 | Set-Content -LiteralPath (Join-Path $d "$f.json") }
        $pf = Join-Path $d 'profile.json'
        ([ordered]@{ version = 1 } + $OrgProfile) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}
        foreach ($r in (Invoke-PostureChecks -Evidence $d -Domain $Domain -ProfilePath $pf -PassThru).results) { $by[$r.id] = $r }
        $by
    }
    # A role assignment, and the person's row in 04-role-holders.
    $script:Assign = { param([string] $Upn, [string] $Role = 'Global Administrator', [string] $Type = 'Assigned', $End = $null, [string] $Kind = 'user', [string] $Id = "id-$Upn")
        [ordered]@{ Role = $Role; RoleDefinitionId = "rid-$Role"; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01T00:00:00Z'; EndDateTime = $End; PrincipalType = $Kind; PrincipalName = $Upn; PrincipalUpn = $(if ($Kind -eq 'user') { $Upn }); PrincipalSynced = $false; PrincipalId = $Id } }
    $script:Hold = { param([string] $Upn, [string] $Role = 'Global Administrator', [string] $Held = 'Direct', [string] $Type = 'Assigned', [string] $Group = '')
        [ordered]@{ UserId = "id-$Upn"; UserPrincipalName = $Upn; DisplayName = $Upn; AccountEnabled = $true; Synced = $false; Role = $Role; RoleDefinitionId = "rid-$Role"; DirectoryScopeId = '/'; AssignmentType = $Type; Held = $Held; GroupId = $Group; GroupName = $Group; Membership = '' } }
    $script:Roles = { param($Active, $Holders, $Eligible = @(), [string] $Source = 'pim')
        [ordered]@{ '04-role-assignments-active' = @($Active); '04-role-assignments-pim-eligible' = @($Eligible); '04-role-assignments-summary' = @{ source = $Source }; '04-role-holders' = @($Holders); '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } } }
    $script:Privilege = @(@('Global Administrator', $true), @('Security Operator', $true), @('Reports Reader', $false) | ForEach-Object { @{ Id = $_[0]; DisplayName = $_[0]; IsBuiltIn = $true; IsPrivileged = $_[1] } })
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'ID-005 follows Microsoft''s emergency access page' {
    BeforeAll {
        # Two accounts that meet the page, changed by -Change.
        $script:Bg = {
            param([scriptblock] $Change = {}, [string[]] $Named = @('bg1@contoso.onmicrosoft.com', 'bg2@contoso.onmicrosoft.com'), [string[]] $Licenses = @('P2'))
            $upns = 'bg1@contoso.onmicrosoft.com', 'bg2@contoso.onmicrosoft.com'
            $files = & $script:Roles @($upns | ForEach-Object { & $script:Assign $_ }) @($upns | ForEach-Object { & $script:Hold $_ })
            $files['06-users-breakglass-candidates'] = @($upns | ForEach-Object { [ordered]@{ UserPrincipalName = $_; DisplayName = $_; AccountEnabled = $true; OnPremisesSyncEnabled = $false } })
            $files['05-auth-registration-admins'] = @($upns | ForEach-Object { [ordered]@{ UserPrincipalName = $_; IsAdmin = $true; MethodsRegistered = 'fido2' } })
            $null = & $Change $files
            (& $script:Judge 'identity' $files @{ licenses = $Licenses; breakGlass = $Named })['ID-005']
        }
    }

    It 'passes two accounts that meet it' { $r = & $script:Bg; $r.status | Should -Be 'pass' -Because $r.reason }

    It 'fails <Name>' -ForEach @(
        @{ Name = 'one account'; Change = { param($f) $f['06-users-breakglass-candidates'] = @($f['06-users-breakglass-candidates'][0]) }; Say = '' }
        @{ Name = 'an account synced from AD'; Change = { param($f) $f['06-users-breakglass-candidates'][0].OnPremisesSyncEnabled = $true }; Say = 'synced' }
        @{ Name = 'an account eligible for the role'; Change = { param($f) $f['04-role-holders'][0].Held = 'Eligible'; $f['04-role-holders'][0].AssignmentType = 'Eligible'; $f['04-role-assignments-active'] = @($f['04-role-assignments-active'][1]) }; Say = 'only eligible' }
        @{ Name = 'a role that ends'; Change = { param($f) $f['04-role-assignments-active'][0].EndDateTime = '2027-01-01T00:00:00Z' }; Say = 'until a set date' }
        @{ Name = 'an account without the role'; Change = { param($f) $f['04-role-holders'] = @($f['04-role-holders'][1]); $f['04-role-assignments-active'] = @($f['04-role-assignments-active'][1]) }; Say = 'does not hold Global Administrator' }
        @{ Name = 'a password alone'; Change = { param($f) $f['05-auth-registration-admins'][1].MethodsRegistered = '' }; Say = 'registered: nothing' }
        @{ Name = 'a phone'; Change = { param($f) $f['05-auth-registration-admins'][1].MethodsRegistered = 'mobilePhone;microsoftAuthenticatorPush' }; Say = 'no passkey or certificate' }
        @{ Name = 'a Windows Hello passkey, which is one computer'; Change = { param($f) $f['05-auth-registration-admins'][1].MethodsRegistered = 'passKeyDeviceBoundWindowsHello' }; Say = 'no passkey or certificate' }
        @{ Name = 'Windows Hello, which is one computer'; Change = { param($f) $f['05-auth-registration-admins'][1].MethodsRegistered = 'windowsHelloForBusiness' }; Say = 'no passkey or certificate' }
    ) {
        $r = & $script:Bg $Change
        $r.status | Should -Be 'fail' -Because $r.reason
        if ($Say) { @($r.affected.detail) -join '; ' | Should -Match $Say }
    }

    It 'passes a certificate, and a role held through a group assigned it for good' {
        (& $script:Bg { param($f) $f['05-auth-registration-admins'][1].MethodsRegistered = 'x509CertificateMultiFactor' }).status | Should -Be 'pass'
        (& $script:Bg { param($f) $f['04-role-holders'][0].Held = 'Group'; $f['04-role-holders'][0].GroupId = 'g1'; $f['04-role-assignments-active'][0] = (& $script:Assign 'Emergency' 'Global Administrator' 'Assigned' $null 'group' 'g1') }).status | Should -Be 'pass'
    }

    It 'has no answer on <Name>' -ForEach @(
        @{ Name = 'methods that were not collected'; Change = { param($f) $f.Remove('05-auth-registration-admins') }; Say = 'registered methods were not collected' }
        @{ Name = 'an account the report does not list'; Change = { param($f) $f['05-auth-registration-admins'] = @($f['05-auth-registration-admins'][0]) }; Say = 'no row for it' }
        @{ Name = 'roles that were not collected'; Change = { param($f) foreach ($k in @($f.get_Keys() | Where-Object { $_ -like '04-*' })) { $f.Remove($k) } }; Say = 'role assignments were not collected' }
        @{ Name = 'an assignment that does not say whether it ends'; Change = { param($f) $f['04-role-assignments-active'][0].Remove('EndDateTime') }; Say = 'does not say' }
    ) {
        $r = & $script:Bg $Change
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match $Say
    }

    It 'fails all the same when one part fails and another was not read' {
        $r = & $script:Bg { param($f) $f.Remove('05-auth-registration-admins'); $f['06-users-breakglass-candidates'][0].AccountEnabled = $false }
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match 'Judged on what was read'
    }

    It 'takes plain role assignments for permanent in a tenant known to have no PIM, and for unknown in one that has it' {
        # As the collector writes the fallback (roleAssignments): AssignmentType empty, and no MemberType, start or end.
        $plain = { param($f) foreach ($a in $f['04-role-assignments-active']) { foreach ($k in 'MemberType', 'StartDateTime', 'EndDateTime') { $a.Remove($k) }; $a.AssignmentType = '' }; foreach ($h in $f['04-role-holders']) { $h.AssignmentType = '' }; $f['04-role-assignments-summary'] = @{ source = 'roleAssignments' } }
        (& $script:Bg $plain -Licenses @('P1')).status | Should -Be 'pass'
        (& $script:Bg $plain -Licenses @('P2')).status | Should -Be 'notEvaluated'
    }

    It 'without a list in the profile, does not count an account only named like one' {
        $add = { param($f) $f['06-users-breakglass-candidates'] += [ordered]@{ UserPrincipalName = 'emergencyroom@contoso.example'; DisplayName = 'Emergency Room'; AccountEnabled = $true; OnPremisesSyncEnabled = $true }
            foreach ($k in '06-users-breakglass-candidates') { $f[$k][0].DisplayName = 'BreakGlass 1'; $f[$k][1].DisplayName = 'BreakGlass 2' } }
        $r = & $script:Bg $add -Named @()
        $r.status | Should -Be 'pass' -Because $r.reason
        $r.reason | Should -Match 'emergencyroom@contoso\.example'
    }
}

Describe 'Role holders the checks did not see' {
    It 'ID-007 counts a service principal in a group assigned Global Administrator' {
        $files = & $script:Roles @((& $script:Assign 'Tier0' 'Global Administrator' 'Assigned' $null 'group' 'g1')) @()
        $files['04-role-holders-service-principals'] = @([ordered]@{ ServicePrincipalId = 'sp9'; AppId = 'a9'; DisplayName = 'Pipeline'; Role = 'Global Administrator'; AssignmentType = 'Assigned'; Held = 'Group'; GroupId = 'g1'; GroupName = 'Tier0' })
        $files['04-role-holders-service-principals-summary'] = @{ ServicePrincipalGroupsNotRead = @() }
        $r = (& $script:Judge 'identity' $files)['ID-007']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Contain 'Pipeline: Global Administrator'
        $files['04-role-holders-service-principals'][0].Held = 'EligibleGroup'; $files['04-role-holders-service-principals'][0].AssignmentType = 'Eligible'
        (& $script:Judge 'identity' $files)['ID-007'].status | Should -Be 'pass'
        $files['04-role-holders-service-principals-summary'] = @{ ServicePrincipalGroupsNotRead = @('Tier0') }
        (& $script:Judge 'identity' $files)['ID-007'].status | Should -Be 'notEvaluated'
        $files.Remove('04-role-holders-service-principals'); $files.Remove('04-role-holders-service-principals-summary')
        (& $script:Judge 'identity' $files)['ID-007'].status | Should -Be 'notEvaluated'
        $none = & $script:Roles @((& $script:Assign 'a@contoso.example')) @((& $script:Hold 'a@contoso.example'))
        (& $script:Judge 'identity' $none)['ID-007'].status | Should -Be 'pass' -Because 'no group holds the role, so there was nothing to open'
    }

    Context 'PIM was refused and the tenant has it' {
        BeforeAll {
            $files = & $script:Roles @((& $script:Assign 'a@contoso.example')) @((& $script:Hold 'a@contoso.example')) @() 'roleAssignments'
            $files['04-role-privilege'] = $script:Privilege
            $files['06-users-summary'] = @{ SignInActivityAvailable = $true; StaleDays = 90; Members = 1 }
            $files['06-users-admins'] = @([ordered]@{ UserPrincipalName = 'a@contoso.example'; UserType = 'Member'; AccountEnabled = $true; LicenseCount = 0; LastInteractiveSignIn = [datetime]::UtcNow.ToString('o'); LastNonInteractiveSignIn = $null; LastSuccessfulSignIn = [datetime]::UtcNow.ToString('o'); CreatedDateTime = '2025-01-01T00:00:00Z' })
            $files['05-auth-registration-admins'] = @([ordered]@{ UserPrincipalName = 'a@contoso.example'; IsAdmin = $true; MethodsRegistered = 'fido2' })
            $files['10-agent-identities'] = @([ordered]@{ Id = 'ag1'; DisplayName = 'Agent' }); $files['10-agent-blueprint-principals'] = @(); $files['10-agent-users'] = @()
            $script:Refused = $files
        }
        It '<Id> has no answer, and passes where the tenant is known to have no PIM' -ForEach @(
            @{ Id = 'ID-059'; Domain = 'identity' }, @{ Id = 'ID-062'; Domain = 'identity' }, @{ Id = 'ID-051'; Domain = 'identity' }, @{ Id = 'AU-008'; Domain = 'auth' }
        ) {
            $r = (& $script:Judge $Domain $script:Refused)[$Id]
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match 'nobody eligible for a role was read'
            $r = (& $script:Judge $Domain $script:Refused @{ licenses = @('P1') })[$Id]
            $r.status | Should -Be 'pass' -Because $r.reason
        }
    }

    It 'ID-051 fails an agent in a role only Entra marks, and has no answer on one it cannot place' {
        $files = & $script:Roles @((& $script:Assign 'Agent' 'Security Operator' 'Assigned' $null 'servicePrincipal' 'ag1')) @()
        $files['04-role-privilege'] = $script:Privilege
        $files['10-agent-identities'] = @([ordered]@{ Id = 'ag1'; DisplayName = 'Agent' }); $files['10-agent-blueprint-principals'] = @(); $files['10-agent-users'] = @()
        (& $script:Judge 'identity' $files)['ID-051'].status | Should -Be 'fail'
        $files['04-role-assignments-active'][0].Role = 'Reports Reader'
        (& $script:Judge 'identity' $files)['ID-051'].status | Should -Be 'pass'
        $files['04-role-assignments-active'][0].Role = 'Custom Approver'
        (& $script:Judge 'identity' $files)['ID-051'].reason | Should -Match 'does not say whether 1 role\(s\) agents hold are privileged \(Custom Approver\)'
        $files.Remove('04-role-privilege')
        (& $script:Judge 'identity' $files)['ID-051'].status | Should -Be 'notEvaluated'
    }

    It 'AU-008 has no answer on an administrator the registration report does not list, and leaves out a disabled one by name' {
        $upns = 'a@contoso.example', 'new@contoso.example'
        $files = & $script:Roles @($upns | ForEach-Object { & $script:Assign $_ }) @($upns | ForEach-Object { & $script:Hold $_ })
        $files['05-auth-registration-admins'] = @([ordered]@{ UserPrincipalName = 'a@contoso.example'; IsAdmin = $true; MethodsRegistered = 'fido2' })
        $r = (& $script:Judge 'auth' $files)['AU-008']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '1 administrator\(s\) have no row in the registration report \(new@contoso\.example\)'
        $files['06-users-admins'] = @([ordered]@{ UserPrincipalName = 'new@contoso.example'; AccountEnabled = $false })
        $r = (& $script:Judge 'auth' $files)['AU-008']
        $r.status | Should -Be 'pass' -Because $r.reason
        $r.reason | Should -Match 'Left out as disabled.*new@contoso\.example'
        $files['05-auth-registration-admins'][0].MethodsRegistered = 'mobilePhone'
        (& $script:Judge 'auth' $files)['AU-008'].status | Should -Be 'fail'
    }
}

Describe 'PIM activation through an authentication context (ID-006)' {
    BeforeAll {
        $script:Pim = {
            param($Context, $Policies, [bool] $Mfa = $false, $Other)
            $row = [ordered]@{ Role = 'Security Administrator'; MaxActivationHours = 8; ActivationMfaRequired = $Mfa; ActivationJustificationRequired = $true; ApprovalRequired = $false }
            if ($null -ne $Context) { $row.ActivationAuthContext = $Context }
            $ga = [ordered]@{ Role = 'Global Administrator'; MaxActivationHours = 8; ActivationMfaRequired = $true; ActivationAuthContext = ''; ActivationJustificationRequired = $true; ApprovalRequired = $true; ApproverCount = 2 }
            $files = [ordered]@{ '04-pim-role-policies' = @($row, $ga) }
            if ($null -ne $Policies) { $files['policies'] = @{ value = @($Policies) } }
            $files['resolved-names'] = @{ 'bg-id' = @{ displayName = 'BG One'; type = 'user'; userPrincipalName = 'bg1@contoso.example' }; 'adm-id' = @{ displayName = 'Admins'; type = 'group' } }
            if ($Other) { $files['04-pim-role-policies'] += $Other }
            (& $script:Judge 'identity' $files @{ licenses = @('P1', 'P2'); breakGlass = @('bg1@contoso.example') })['ID-006']
        }
        $script:Ca = { param([string] $State = 'enabled', $Grant = @{ operator = 'OR'; builtInControls = @(); authenticationStrength = @{ id = 's1' } }, [hashtable] $More = @{}) if ($More.Contains('users')) { $u = $More.users; $More = $More.Clone(); $More.Remove('users'); $p = & $script:Ca $State $Grant $More; $p.conditions.users = $u; return $p }; @{ id = 'p1'; displayName = 'Ctx'; state = $State; conditions = (@{ applications = @{ includeAuthenticationContextClassReferences = @('c1') }; users = @{ includeUsers = @('All') } } + $More); grantControls = $Grant } }
        $script:Mfa = @{ operator = 'OR'; builtInControls = @('mfa') }
    }
    It 'passes a context whose enabled policy asks for a strength or MFA, and one no policy targets' {
        (& $script:Pim 'c1' @(& $script:Ca)).status | Should -Be 'pass'
        (& $script:Pim 'c1' @(& $script:Ca 'enabled' @{ operator = 'AND'; builtInControls = @('mfa', 'compliantDevice') })).status | Should -Be 'pass'
        (& $script:Pim 'c1' @()).status | Should -Be 'pass' -Because 'PIM asks for MFA itself when no policy targets the context'
        (& $script:Pim '' $null $true).status | Should -Be 'pass'
    }
    It 'fails a context whose policy is <Name>' -ForEach @(
        @{ Name = 'report-only'; State = 'enabledForReportingButNotEnforced'; Grant = @{ operator = 'OR'; builtInControls = @('mfa') } }
        @{ Name = 'off'; State = 'disabled'; Grant = @{ operator = 'OR'; builtInControls = @('mfa') } }
        @{ Name = 'MFA or a compliant device'; State = 'enabled'; Grant = @{ operator = 'OR'; builtInControls = @('mfa', 'compliantDevice') } }
        @{ Name = 'a compliant device alone'; State = 'enabled'; Grant = @{ operator = 'OR'; builtInControls = @('compliantDevice') } }
    ) {
        $r = & $script:Pim 'c1' @(& $script:Ca $State $Grant)
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'authentication context c1'
    }
    It 'has no answer on a context whose policy <Name>' -ForEach @(
        @{ Name = 'reaches a pilot group and leaves out the administrators'; More = @{ users = @{ includeGroups = @('pilot'); excludeGroups = @('adm-id') } } }
        @{ Name = 'is for a role, which the person does not hold yet'; More = @{ users = @{ includeRoles = @('rid') } } }
        @{ Name = 'leaves out a group that is not break-glass'; More = @{ users = @{ includeUsers = @('All'); excludeGroups = @('adm-id') } } }
        @{ Name = 'leaves out an account nothing names'; More = @{ users = @{ includeUsers = @('All'); excludeUsers = @('who') } } }
        @{ Name = 'leaves out guests'; More = @{ users = @{ includeUsers = @('All'); excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest' } } } }
        @{ Name = 'applies on one platform'; More = @{ platforms = @{ includePlatforms = @('iOS') } } }
        @{ Name = 'applies outside the office'; More = @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } } }
        @{ Name = 'applies at high risk'; More = @{ signInRiskLevels = @('high') } }
        @{ Name = 'applies to browsers'; More = @{ clientAppTypes = @('browser') } }
    ) {
        $r = & $script:Pim 'c1' @(& $script:Ca 'enabled' $script:Mfa $More)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'authentication context c1'
    }
    It 'passes a policy for all users that leaves out the break-glass account' {
        (& $script:Pim 'c1' @(& $script:Ca 'enabled' $script:Mfa @{ users = @{ includeUsers = @('All'); excludeUsers = @('bg-id') } })).status | Should -Be 'pass'
        (& $script:Pim 'c1' @(& $script:Ca 'enabled' $script:Mfa @{ clientAppTypes = @('all'); locations = $null; platforms = $null; signInRiskLevels = @() })).status | Should -Be 'pass'
    }
    It 'still fails on another role while one is unknown' {
        $bad = [ordered]@{ Role = 'Global Administrator'; MaxActivationHours = 8; ActivationMfaRequired = $true; ActivationAuthContext = ''; ActivationJustificationRequired = $true; ApprovalRequired = $false }
        $r = & $script:Pim 'c1' @(& $script:Ca 'enabled' $script:Mfa @{ users = @{ includeGroups = @('pilot') } }) $false $bad
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match 'Security Administrator.*authentication context c1'
    }
    It 'fails a role that asks for neither, and has no answer when a part was not read' {
        (& $script:Pim '' @()).status | Should -Be 'fail'
        (& $script:Pim 'c1' $null).status | Should -Be 'notEvaluated'
        (& $script:Pim $null @()).status | Should -Be 'notEvaluated' -Because 'an older collection does not say whether a context takes its place'
    }
}

Describe 'Consent, permissions, passwords and counts' {
    It 'ID-008 reads <Name> as <Status>' -ForEach @(
        @{ Name = 'user consent off with owned-resource policies kept'; Grants = @('ManagePermissionGrantsForOwnedResource.DeveloperConsent'); Status = 'pass' }
        @{ Name = 'an empty list'; Grants = @(); Status = 'pass' }
        @{ Name = 'low impact with owned-resource policies'; Grants = @('managePermissionGrantsForSelf.microsoft-user-default-low', 'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team'); Status = 'pass' }
        @{ Name = 'low impact beside a wider policy'; Grants = @('ManagePermissionGrantsForSelf.microsoft-user-default-low', 'ManagePermissionGrantsForSelf.everything'); Status = 'fail' }
        @{ Name = 'Microsoft''s managed setting'; Grants = @('ManagePermissionGrantsForSelf.microsoft-user-default-recommended'); Status = 'fail' }
        @{ Name = 'the legacy policy'; Grants = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy'); Status = 'fail' }
    ) {
        (& $script:Judge 'identity' @{ '02-authorization-policy' = @{ defaultUserRolePermissions = @{ permissionGrantPoliciesAssigned = $Grants } } })['ID-008'].status | Should -Be $Status
    }

    It 'ID-011 sees a full-access app on Exchange, and has no answer without that list' {
        $graph = @(@{ PrincipalDisplayName = 'App'; PrincipalId = 's'; PrincipalType = 'ServicePrincipal'; Permission = 'User.Read.All' })
        $exo = { param([string] $P) @(@{ Resource = 'Office 365 Exchange Online'; PrincipalDisplayName = 'Archiver'; PrincipalId = 's2'; PrincipalType = 'ServicePrincipal'; Permission = $P; CreatedDateTime = '2025-01-01' }) }
        $r = (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = (& $exo 'full_access_as_app') })['ID-011']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'on Office 365 Exchange Online'
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = (& $exo 'IMAP.AccessAsApp') })['ID-011'].status | Should -Be 'pass'
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = @() })['ID-011'].status | Should -Be 'pass'
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph })['ID-011'].status | Should -Be 'notEvaluated'
        # The right to every site reads the same on Graph as on SharePoint.
        $sites = @([ordered]@{ PrincipalDisplayName = 'Site Tool'; Permission = 'Sites.Manage.All'; CreatedDateTime = '2026-01-01T00:00:00Z' })
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $sites; '10-exchange-sharepoint-app-permissions' = @() })['ID-011'].status | Should -Be 'fail'
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = (& $exo 'Exchange.ManageAsApp') })['ID-011'].status | Should -Be 'pass' -Because 'it opens nothing without a role, and the scheduled Purview run needs it (New-PosturePurviewApp.ps1)'
        $spo = { param([string] $P) @(@{ Resource = 'Office 365 SharePoint Online'; PrincipalDisplayName = 'Sites app'; PrincipalId = 's3'; PrincipalType = 'ServicePrincipal'; Permission = $P; CreatedDateTime = '2025-01-01' }) }
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = (& $spo 'User.ReadWrite.All') })['ID-011'].status | Should -Be 'pass' -Because 'on SharePoint it is user profiles, not the directory'
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = (& $spo 'Sites.FullControl.All') })['ID-011'].status | Should -Be 'fail'
        $noApi = @(& $spo 'Sites.FullControl.All'); $noApi[0].Remove('Resource')
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph; '10-exchange-sharepoint-app-permissions' = $noApi })['ID-011'].status | Should -Be 'notEvaluated'
        $graph[0].Permission = 'Mail.ReadWrite'
        (& $script:Judge 'identity' @{ '10-graph-app-permissions' = $graph })['ID-011'].status | Should -Be 'fail'
    }

    It 'ID-017 has no answer on a root domain with no period, and leaves a child to its root' {
        $domain = { param([string] $Id, [bool] $Root, $Days) [ordered]@{ Id = $Id; IsVerified = $true; IsRoot = $Root; AuthenticationType = 'Managed'; SupportedServices = @('Email', 'OfficeCommunicationsOnline'); PasswordValidityPeriodInDays = $Days } }
        $never = 2147483647
        (& $script:Judge 'identity' @{ '01-domains' = @((& $domain 'contoso.example' $true $never), (& $domain 'eu.contoso.example' $false $null)) })['ID-017'].status | Should -Be 'pass'
        $r = (& $script:Judge 'identity' @{ '01-domains' = @((& $domain 'contoso.example' $true $never), (& $domain 'other.example' $true $null)) })['ID-017']
        $r.status | Should -Be 'notEvaluated' -Because 'that Graph sends none for a domain on the default of 90 days has not been seen'
        $r.reason | Should -Match 'other\.example.*90 days'
        $r = (& $script:Judge 'identity' @{ '01-domains' = @((& $domain 'contoso.example' $true 90), (& $domain 'other.example' $true $null)) })['ID-017']
        $r.status | Should -Be 'fail' -Because 'a period seen stands'
        @($r.affected.name) | Should -Be @('contoso.example')
        $r.reason | Should -Match 'other\.example'
        $spo = & $domain 'sites.example' $true $null; $spo.SupportedServices = @('Sharepoint', 'SharePointPublic')
        (& $script:Judge 'identity' @{ '01-domains' = @((& $domain 'contoso.example' $true $never), $spo) })['ID-017'].status | Should -Be 'pass' -Because 'a domain for SharePoint alone has nobody signing in with it'
        $unsaid = & $domain 'sites.example' $true $null; $unsaid.Remove('SupportedServices')
        (& $script:Judge 'identity' @{ '01-domains' = @((& $domain 'contoso.example' $true $never), $unsaid) })['ID-017'].status | Should -Be 'notEvaluated'
        $old = & $domain 'other.example' $true $null; $old.Remove('IsRoot')
        (& $script:Judge 'identity' @{ '01-domains' = @((& $domain 'contoso.example' $true $never), $old) })['ID-017'].status | Should -Be 'notEvaluated'
    }

    It 'AU-006 takes an earlier rounded 100 per cent of many members for no answer' {
        $sum = { param([int] $Members, [switch] $Counted) $s = @{ TotalMembers = $Members; MfaRegisteredPct = 100; PasswordlessCapablePct = 1; SsprRegisteredPct = 1; UsersWithSms = 0 }; if ($Counted) { $s.MfaRegistered = $Members }; @{ '05-auth-registration-summary' = $s } }
        (& $script:Judge 'auth' (& $sum 10000))['AU-006'].status | Should -Be 'notEvaluated'
        (& $script:Judge 'auth' (& $sum 10000 -Counted))['AU-006'].status | Should -Be 'pass'
        (& $script:Judge 'auth' (& $sum 1500))['AU-006'].status | Should -Be 'pass'
    }

    It 'the registration summary never rounds a share up' {
        $source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'Invoke-PostureEntraCollection.ps1')
        $source | Should -Match 'MfaRegisteredPct = \[Math\]::Floor\(1000 \* \$c\.mfa / \$n\) / 10'
    }

    It 'AU-009 has no answer when some reads failed and none of the others found anything' {
        $sum = { param([int] $Enforced, [int] $Errors) @{ '05-per-user-mfa-summary' = @{ Users = 1000; Members = 1000; Mode = 'all'; Enforced = $Enforced; Enabled = 0; Disabled = 1000 - $Enforced - $Errors; Errors = $Errors; FirstError = '429' } } }
        (& $script:Judge 'auth' (& $sum 0 999))['AU-009'].status | Should -Be 'notEvaluated'
        (& $script:Judge 'auth' (& $sum 0 0))['AU-009'].status | Should -Be 'pass'
        $r = (& $script:Judge 'auth' (& $sum 1 5))['AU-009']
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match '5 of the 1000 per-user MFA reads failed'
    }
}
