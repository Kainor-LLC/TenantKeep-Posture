# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-idauth-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'evidence')
    $script:AsOf = [datetime]::new(2026, 10, 14, 0, 0, 0, [System.DateTimeKind]::Utc)
    InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev; AsOf = $script:AsOf } {
        $script:Id = Get-PostureIdentityFact -Evidence $E -OrgProfile (Import-PostureProfile) -Thresholds @{} -AsOf $AsOf
        $script:Au = Get-PostureAuthFact -Evidence $E -OrgProfile (Import-PostureProfile) -Thresholds @{}
    }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Get-PostureIdentityFact' {
    It 'computes <Fact> = <Expected>' -ForEach @(
        @{ Fact = 'globalAdmins'; Expected = 4 }
        @{ Fact = 'permanentPrivilegedOutsideBreakGlass'; Expected = 2 }
        @{ Fact = 'eligiblePrivileged'; Expected = 1 }
        @{ Fact = 'adminsSyncedFromOnPrem'; Expected = 1 }
        @{ Fact = 'adminsWithLicenses'; Expected = 1 }
        @{ Fact = 'servicePrincipalsWithRoles'; Expected = 1 }
        @{ Fact = 'servicePrincipalsWithGlobalAdmin'; Expected = 1 }
        @{ Fact = 'breakGlassAccounts'; Expected = 1 }
        @{ Fact = 'breakGlassSynced'; Expected = 0 }
        @{ Fact = 'userConsentMode'; Expected = 'all' }
        @{ Fact = 'adminConsentWorkflowEnabled'; Expected = $false }
        @{ Fact = 'appCredentialsExpired'; Expected = 1 }
        @{ Fact = 'appCredentialsExpiringSoon'; Expected = 1 }
        @{ Fact = 'highPrivilegeAppPermissions'; Expected = 1 }
        @{ Fact = 'inactiveGuests'; Expected = 2 }
        @{ Fact = 'crossTenantInboundDefaultOpen'; Expected = $true }
        @{ Fact = 'highRiskUsersUnaddressed'; Expected = 1 }
        @{ Fact = 'pimPolicyRolesChecked'; Expected = 4 }
        @{ Fact = 'pimPolicyCompliantRoles'; Expected = 2 }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Fact = $Fact; Expected = $Expected } { $script:Id.facts[$Fact] | Should -Be $Expected }
    }

    It 'names the affected objects and the checks it cannot evaluate' {
        InModuleScope TenantKeep.Posture {
            $script:Id.affected.permanentPrivilegedOutsideBreakGlass.name | Should -Be @('Admin One: Global Administrator', 'Admin Two: Global Administrator')
            $script:Id.affected.adminsWithLicenses.name | Should -Be @('admin1@contoso.example')
            $script:Id.affected.inactiveGuests.name | Should -Be @('old_guest#EXT#@contoso.example', 'never_guest#EXT#@contoso.example')
            $script:Id.affected.appCredentialProblems.name | Should -Be @('Old App', 'Soon App')
            $script:Id.affected.highRiskUsersUnaddressed.name | Should -Be @('admin1@contoso.example')
            $script:Id.affected.pimPolicyProblems.name | Should -Be @('Global Administrator', 'Security Administrator')
            ($script:Id.affected.pimPolicyProblems | Where-Object name -eq 'Global Administrator').detail | Should -Be 'no approval'
            ($script:Id.affected.pimPolicyProblems | Where-Object name -eq 'Security Administrator').detail | Should -Match 'no MFA on activation, activation up to 24h'
            $script:Id.notEvaluated.Keys | Should -Not -Contain 'ID-006'
            $script:Id.notEvaluated.Keys | Should -Contain 'ID-014'
            $script:Id.notEvaluated.Keys | Should -Not -Contain 'ID-015'
        }
    }

    It 'uses the profile break-glass list and marks missing files' {
        InModuleScope TenantKeep.Posture -Parameters @{ E = $script:Ev; AsOf = $script:AsOf; Root = $script:Root } {
            $p = Import-PostureProfile; $p.breakGlass = @('admin1@contoso.example')
            $f = Get-PostureIdentityFact -Evidence $E -OrgProfile $p -Thresholds @{ maxGlobalAdmins = 2 } -AsOf $AsOf
            $f.facts.permanentPrivilegedOutsideBreakGlass | Should -Be 2 -Because 'BreakGlass-01 is no longer break-glass by the profile list, Admin One is'
            $f.facts.breakGlassAccounts | Should -Be 1
            $empty = Join-Path $Root 'empty'; New-Item -ItemType Directory -Path $empty -Force | Out-Null
            $g = Get-PostureIdentityFact -Evidence $empty -AsOf $AsOf
            $g.notEvaluated['ID-001'] | Should -Match '04-role-assignments-active.json was not collected'
            $g.notEvaluated['ID-015'] | Should -Match 'P2'
            '[]' | Set-Content (Join-Path $empty '11-risky-users.json')
            $h = Get-PostureIdentityFact -Evidence $empty -AsOf $AsOf
            $h.notEvaluated.Keys | Should -Not -Contain 'ID-015' -Because 'an empty list is a collected, clean result'
            $h.facts.highRiskUsersUnaddressed | Should -Be 0
        }
    }

    It 'counts a high-risk user an administrator confirmed as compromised, and not one remediated or dismissed' {
        # The second pre-release review (2026-11-24): only users still at risk were counted, so ID-015 passed a tenant
        # whose high-risk users had all been confirmed as compromised and then left that way.
        InModuleScope TenantKeep.Posture -Parameters @{ AsOf = $script:AsOf; Root = $script:Root } {
            $folder = Join-Path $Root 'risk-states'; New-Item -ItemType Directory -Path $folder -Force | Out-Null
            $old = $AsOf.AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
            ConvertTo-Json -Depth 3 -InputObject @(
                [ordered]@{ UserPrincipalName = 'confirmed@contoso.example'; RiskLevel = 'high'; RiskState = 'confirmedCompromised'; RiskLastUpdatedDateTime = $old }
                [ordered]@{ UserPrincipalName = 'atrisk@contoso.example'; RiskLevel = 'high'; RiskState = 'atRisk'; RiskLastUpdatedDateTime = $old }
                [ordered]@{ UserPrincipalName = 'remediated@contoso.example'; RiskLevel = 'high'; RiskState = 'remediated'; RiskLastUpdatedDateTime = $old }
                [ordered]@{ UserPrincipalName = 'dismissed@contoso.example'; RiskLevel = 'high'; RiskState = 'dismissed'; RiskLastUpdatedDateTime = $old }
            ) | Set-Content (Join-Path $folder '11-risky-users.json')
            $f = Get-PostureIdentityFact -Evidence $folder -AsOf $AsOf
            $f.facts.highRiskUsersUnaddressed | Should -Be 2
            @($f.affected.highRiskUsersUnaddressed | ForEach-Object { $_.name }) | Should -Be @('confirmed@contoso.example', 'atrisk@contoso.example')
            @($f.affected.highRiskUsersUnaddressed | Where-Object { $_.name -eq 'confirmed@contoso.example' })[0].detail | Should -Match 'confirmed compromised'
            @($f.affected.highRiskUsersUnaddressed | Where-Object { $_.name -eq 'atrisk@contoso.example' })[0].detail | Should -Not -Match 'confirmed'
        }
    }
}

Describe 'Get-PostureAuthFact' {
    It 'computes <Fact> = <Expected>' -ForEach @(
        @{ Fact = 'smsEnabledForAllUsers'; Expected = $true }
        @{ Fact = 'voiceEnabledForAllUsers'; Expected = $false }
        @{ Fact = 'authenticatorEnabled'; Expected = $true }
        @{ Fact = 'authenticatorAppInformation'; Expected = $false }
        @{ Fact = 'authenticatorLocationInformation'; Expected = $true }
        @{ Fact = 'fido2Enabled'; Expected = $true }
        @{ Fact = 'policyMigrationState'; Expected = 'migrationInProgress' }
        @{ Fact = 'tapEnabled'; Expected = $true }
        @{ Fact = 'tapOneTimeDefault'; Expected = $false }
        @{ Fact = 'mfaRegisteredPct'; Expected = 75 }
        @{ Fact = 'passwordlessCapablePct'; Expected = 50 }
        @{ Fact = 'admins'; Expected = 5 }
        @{ Fact = 'adminsWithoutPhishingResistant'; Expected = 3 }   # admin1 (push, sms), admin3 (push), auditor (Global Reader, nothing registered)
        @{ Fact = 'perUserMfaEnforced'; Expected = 1 }
        @{ Fact = 'perUserMfaEnabled'; Expected = 0 }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Fact = $Fact; Expected = $Expected } { $script:Au.facts[$Fact] | Should -Be $Expected }
    }

    It 'marks AU-009 not evaluated when every per-user MFA read failed' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            $dir = Join-Path $Root 'mfa-errors'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
            @{ Users = 5; Enforced = 0; Enabled = 0; Disabled = 0; Errors = 5; FirstError = "400 Resource not found for the segment 'requirements'." } | ConvertTo-Json | Set-Content (Join-Path $dir '05-per-user-mfa-summary.json')
            $f = Get-PostureAuthFact -Evidence $dir
            $f.notEvaluated['AU-009'] | Should -Match "Every per-user MFA read failed \(400 Resource not found"
        }
    }

    It 'lists admins without a phishing-resistant method, joining roles and the report' {
        InModuleScope TenantKeep.Posture {
            $script:Au.affected.adminsWithoutPhishingResistant.name | Should -Be @('admin1@contoso.example', 'admin3@contoso.example', 'auditor@contoso.example')
            $script:Au.notEvaluated.Keys | Should -BeNullOrEmpty
            $script:Au.affected.perUserMfaEnforced.name | Should -Be @('admin2@contoso.example')
        }
    }
}

Describe 'Invoke-PostureChecks for identity and auth on the fixture' {
    BeforeAll {
        $script:Run = Invoke-PostureChecks -Evidence $script:Ev -Domain identity, auth -OutputPath $script:Root -PassThru
        $script:By = @{}; foreach ($r in $script:Run.results) { $script:By[$r.id] = $r }
    }

    It 'evaluates every identity and auth check' { $script:Run.results.Count | Should -Be @(Get-PostureCheckCatalog -Domain identity, auth).Count }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'ID-001'; Status = 'pass' }
        @{ Id = 'ID-002'; Status = 'fail' }
        @{ Id = 'ID-003'; Status = 'fail' }
        @{ Id = 'ID-004'; Status = 'fail' }
        @{ Id = 'ID-005'; Status = 'pass' }
        @{ Id = 'ID-006'; Status = 'fail' }
        @{ Id = 'ID-007'; Status = 'fail' }
        @{ Id = 'ID-008'; Status = 'fail' }
        @{ Id = 'ID-009'; Status = 'fail' }
        @{ Id = 'ID-010'; Status = 'fail' }
        @{ Id = 'ID-011'; Status = 'fail' }
        @{ Id = 'ID-012'; Status = 'fail' }
        @{ Id = 'ID-013'; Status = 'fail' }
        @{ Id = 'ID-014'; Status = 'notEvaluated' }
        @{ Id = 'ID-015'; Status = 'fail' }
        @{ Id = 'AU-001'; Status = 'fail' }
        @{ Id = 'AU-002'; Status = 'fail' }
        @{ Id = 'AU-003'; Status = 'pass' }
        @{ Id = 'AU-004'; Status = 'fail' }
        @{ Id = 'AU-005'; Status = 'fail' }
        @{ Id = 'AU-006'; Status = 'fail' }
        @{ Id = 'AU-007'; Status = 'notEvaluated' }   # no target set: the profile or a baseline sets one
        @{ Id = 'AU-008'; Status = 'fail' }
        @{ Id = 'AU-009'; Status = 'fail' }
    ) {
        $script:By[$Id].status | Should -Be $Status
    }

    It 'AU-007 says no target is set, and judges the target the profile sets' {
        $script:By['AU-007'].reason | Should -Match '^No target set'
        $script:By['AU-007'].reason | Should -Match '"minPasswordlessCapablePct"'
        $p = Join-Path $script:Root 'target-profile.json'
        @{ version = 1; thresholds = @{ minPasswordlessCapablePct = 60 } } | ConvertTo-Json | Set-Content $p
        $r = Invoke-PostureChecks -Evidence $script:Ev -Domain auth -Profile $p -OutputPath (Join-Path $script:Root 'target') -PassThru
        ($r.results | Where-Object id -eq 'AU-007').status | Should -Be 'fail' -Because 'half the members are passwordless capable and the target is 60%'
    }

    It 'covers the MFA checks when the profile names a third-party MFA vendor' {
        $p = Join-Path $script:Root 'profile.json'
        $null = New-PostureProfile -Path $p -NonInteractive -ThirdParty @{ mfa = 'duo' } -Licenses P1
        $r = Invoke-PostureChecks -Evidence $script:Ev -Domain auth, identity -Profile $p -OutputPath (Join-Path $script:Root 'p') -PassThru
        ($r.results | Where-Object id -eq 'AU-001').status | Should -Be 'coveredBy'
        ($r.results | Where-Object id -eq 'ID-002').status | Should -Be 'notEvaluated'
        ($r.results | Where-Object id -eq 'ID-002').reason | Should -Be 'Requires P2.'
    }
}

Describe 'The readings CISA''s baseline sets through thresholds (identity and auth)' {
    BeforeAll {
        $script:Folder = {
            param([string] $Name, [hashtable] $Files)
            $dir = Join-Path $script:Root "cisa-$Name"
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            foreach ($k in $Files.Keys) { ConvertTo-Json -InputObject $Files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
            $dir
        }
        $script:Methods = {
            param([object[]] $Configs)
            @{ '02-authentication-methods-policy' = @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = $Configs } }
        }
        $script:IdFacts = { param([string] $Dir, [hashtable] $Thresholds, [string[]] $Licenses = @()) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds; L = $Licenses } { $p = Import-PostureProfile; $p['licenses'] = @($L); Get-PostureIdentityFact -Evidence $D -OrgProfile $p -Thresholds $T } }
        $script:AuFacts = { param([string] $Dir, [hashtable] $Thresholds) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds } { Get-PostureAuthFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds $T } }
    }

    It 'AU-004 has no answer when Microsoft returns the migration state empty or not at all, and says which' {
        $sms = @(@{ id = 'Sms'; state = 'disabled'; includeTargets = @() })
        $files = & $script:Methods $sms
        $files['02-authentication-methods-policy']['policyMigrationState'] = $null
        $f = & $script:AuFacts (& $script:Folder 'au004-null' $files) @{}
        $f.facts.policyMigrationState | Should -BeNullOrEmpty
        $f.notEvaluated['AU-004'] | Should -Match '^Microsoft returned the migration state of the authentication methods policy empty'
        $f.notEvaluated['AU-004'] | Should -Not -Match 'older version'
        $files['02-authentication-methods-policy'].Remove('policyMigrationState')
        $f = & $script:AuFacts (& $script:Folder 'au004-absent' $files) @{}
        $f.notEvaluated['AU-004'] | Should -Match '^Microsoft''s answer for the authentication methods policy has no migration state'
        $f.notEvaluated['AU-004'] | Should -Not -Match 'older version'
        $files['02-authentication-methods-policy']['policyMigrationState'] = 'migrationInProgress'
        $f = & $script:AuFacts (& $script:Folder 'au004-set' $files) @{}
        $f.facts.policyMigrationState | Should -Be 'migrationInProgress'
        $f.notEvaluated.Contains('AU-004') | Should -BeFalse
    }

    It 'AU-001 passes SMS for one group by default, and fails it, or email codes for anyone, under weakMethodsScope any' {
        $group = @(@{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = 'g-1'; targetType = 'group' }) }, @{ id = 'Voice'; state = 'disabled'; includeTargets = @() }, @{ id = 'Email'; state = 'disabled'; includeTargets = @() })
        $dir = & $script:Folder 'au-group' (& $script:Methods $group)
        (& $script:AuFacts $dir @{}).facts.weakMethodsOff | Should -BeTrue
        (& $script:AuFacts $dir @{ weakMethodsScope = 'any' }).facts.weakMethodsOff | Should -BeFalse
        $email = @(@{ id = 'Sms'; state = 'disabled'; includeTargets = @() }, @{ id = 'Voice'; state = 'disabled'; includeTargets = @() }, @{ id = 'Email'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) })
        $dir = & $script:Folder 'au-email' (& $script:Methods $email)
        (& $script:AuFacts $dir @{}).facts.weakMethodsOff | Should -BeTrue -Because 'the standard reading does not judge email codes'
        $f = & $script:AuFacts $dir @{ weakMethodsScope = 'any' }
        $f.facts.weakMethodsOff | Should -BeFalse
        $f.facts.emailOtpEnabled | Should -BeTrue
    }

    It 'AU-001 has no answer under weakMethodsScope any when the policy does not list email codes, or by default when it does not say whom SMS targets' {
        $dir = & $script:Folder 'au-noemail' (& $script:Methods @(@{ id = 'Sms'; state = 'disabled'; includeTargets = @() }, @{ id = 'Voice'; state = 'disabled'; includeTargets = @() }))
        (& $script:AuFacts $dir @{ weakMethodsScope = 'any' }).facts.weakMethodsOff | Should -BeNullOrEmpty
        $dir = & $script:Folder 'au-notarget' (& $script:Methods @(@{ id = 'Sms'; state = 'enabled' }, @{ id = 'Voice'; state = 'disabled'; includeTargets = @() }, @{ id = 'Email'; state = 'disabled'; includeTargets = @() }))
        (& $script:AuFacts $dir @{}).facts.weakMethodsOff | Should -BeNullOrEmpty
        (& $script:AuFacts $dir @{ weakMethodsScope = 'any' }).facts.weakMethodsOff | Should -BeFalse -Because 'SMS is on, whoever it is on for'
    }

    It 'ID-008 passes low-impact consent by default and only no consent under userConsentAllowed none' {
        $low = & $script:Folder 'id008-low' @{ '02-authorization-policy' = @{ defaultUserRolePermissions = @{ permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-low') } } }
        (& $script:IdFacts $low @{}).facts.userConsentWithinLimit | Should -BeTrue
        (& $script:IdFacts $low @{ userConsentAllowed = 'none' }).facts.userConsentWithinLimit | Should -BeFalse
        $none = & $script:Folder 'id008-none' @{ '02-authorization-policy' = @{ defaultUserRolePermissions = @{ permissionGrantPoliciesAssigned = @() } } }
        (& $script:IdFacts $none @{ userConsentAllowed = 'none' }).facts.userConsentWithinLimit | Should -BeTrue
        $unsaid = & $script:Folder 'id008-unsaid' @{ '02-authorization-policy' = @{ defaultUserRolePermissions = @{ allowedToCreateApps = $false } } }
        (& $script:IdFacts $unsaid @{ userConsentAllowed = 'none' }).facts.userConsentWithinLimit | Should -BeNullOrEmpty
    }

    It 'ID-020 fails every member inviting only under guestInviters guestInviters, and has no answer when the policy does not say' {
        $members = & $script:Folder 'id020-members' @{ '02-authorization-policy' = @{ allowInvitesFrom = 'adminsGuestInvitersAndAllMembers' } }
        (& $script:IdFacts $members @{}).facts.guestInvitesTooOpen | Should -BeFalse
        (& $script:IdFacts $members @{ guestInviters = 'guestInviters' }).facts.guestInvitesTooOpen | Should -BeTrue
        $inviters = & $script:Folder 'id020-inviters' @{ '02-authorization-policy' = @{ allowInvitesFrom = 'adminsAndGuestInviters' } }
        (& $script:IdFacts $inviters @{ guestInviters = 'guestInviters' }).facts.guestInvitesTooOpen | Should -BeFalse
        $unsaid = & $script:Folder 'id020-unsaid' @{ '02-authorization-policy' = @{ guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3' } }
        (& $script:IdFacts $unsaid @{ guestInviters = 'guestInviters' }).facts.guestInvitesTooOpen | Should -BeNullOrEmpty
    }

    It 'ID-003 counts a synced account eligible for a role only under syncedAdminScope all, and has no answer when its row does not say' {
        $ga = '62e90394-69f5-4237-9190-012177145e10'
        $active = @(@{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; PrincipalType = 'user'; PrincipalName = 'Cloud Admin'; PrincipalUpn = 'cloud@contoso.example'; PrincipalSynced = $false; PrincipalId = 'u-1' })
        $eligible = @(@{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Eligible'; PrincipalType = 'user'; PrincipalName = 'Synced Admin'; PrincipalUpn = 'synced@contoso.example'; PrincipalSynced = $true; PrincipalId = 'u-2' })
        $holders = @(
            @{ UserId = 'u-1'; UserPrincipalName = 'cloud@contoso.example'; DisplayName = 'Cloud Admin'; AccountEnabled = $true; Synced = $false; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; Held = 'Direct'; GroupId = $null; GroupName = $null; Membership = '' }
            @{ UserId = 'u-2'; UserPrincipalName = 'synced@contoso.example'; DisplayName = 'Synced Admin'; AccountEnabled = $true; Synced = $true; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Eligible'; Held = 'Eligible'; GroupId = $null; GroupName = $null; Membership = '' }
        )
        $files = @{ '04-role-assignments-active' = $active; '04-role-assignments-pim-eligible' = $eligible; '04-role-holders' = $holders; '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } }
        $dir = & $script:Folder 'id003' $files
        (& $script:IdFacts $dir @{}).facts.adminsSyncedFromOnPrem | Should -Be 0 -Because 'the standard reading judges who holds a role today'
        $f = & $script:IdFacts $dir @{ syncedAdminScope = 'all' }
        $f.facts.adminsSyncedFromOnPrem | Should -Be 1
        $f.affected.adminsSyncedFromOnPrem[0].name | Should -Be 'Synced Admin: Global Administrator'
        $holders[1].Remove('Synced'); $files['04-role-holders'] = $holders; $eligible[0].Remove('PrincipalSynced'); $files['04-role-assignments-pim-eligible'] = $eligible
        $dir = & $script:Folder 'id003-unsaid' $files
        $f = & $script:IdFacts $dir @{ syncedAdminScope = 'all' }
        $f.notEvaluated['ID-003'] | Should -Match 'do not say'
    }

    It 'ID-003 on a cloud-only tenant: a sync flag Graph sent empty is not synced, and one it did not send is taken from the admin''s user row' {
        $ga = '62e90394-69f5-4237-9190-012177145e10'
        $assignment = @{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; PrincipalType = 'user'; PrincipalName = 'Cloud Admin'; PrincipalUpn = 'cloud@contoso.example'; PrincipalId = 'u-1' }
        $holder = @{ UserId = 'u-1'; UserPrincipalName = 'cloud@contoso.example'; DisplayName = 'Cloud Admin'; AccountEnabled = $true; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; Held = 'Direct'; GroupId = $null; GroupName = $null; Membership = '' }
        $user = @{ Id = 'u-1'; UserPrincipalName = 'cloud@contoso.example'; DisplayName = 'Cloud Admin'; AccountEnabled = $true; UserType = 'Member'; LicenseCount = 1 }
        $files = {
            param($Synced, $UserSynced)
            $a = $assignment.Clone(); $h = $holder.Clone(); $u = $user.Clone()
            # 'absent' leaves the property out, as the collector does for one Graph did not send (the string on the left,
            # so a flag is compared as text, not 'absent' as a flag).
            if ('absent' -ne $Synced) { $a['PrincipalSynced'] = $Synced; $h['Synced'] = $Synced }
            if ('absent' -ne $UserSynced) { $u['OnPremisesSyncEnabled'] = $UserSynced }
            @{ '04-role-assignments-active' = @($a); '04-role-assignments-pim-eligible' = @(); '04-role-holders' = @($h); '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() }; '06-users-admins' = @($u) }
        }

        # Graph sent onPremisesSyncEnabled with the principal, null: never synced.
        $f = & $script:IdFacts (& $script:Folder 'id003-null' (& $files $null 'absent')) @{}
        $f.facts.adminsSyncedFromOnPrem | Should -Be 0
        $f.notEvaluated.Contains('ID-003') | Should -BeFalse -Because "$($f.notEvaluated['ID-003'])"

        # Graph did not send it with the principal; the users read, which asks for it by name, did.
        $f = & $script:IdFacts (& $script:Folder 'id003-fromusers' (& $files 'absent' $false)) @{}
        $f.facts.adminsSyncedFromOnPrem | Should -Be 0
        $f.notEvaluated.Contains('ID-003') | Should -BeFalse -Because "$($f.notEvaluated['ID-003'])"
        $f = & $script:IdFacts (& $script:Folder 'id003-fromusers-synced' (& $files 'absent' $true)) @{}
        $f.facts.adminsSyncedFromOnPrem | Should -Be 1
        $f.affected.adminsSyncedFromOnPrem[0].name | Should -Be 'Cloud Admin: Global Administrator'

        # Neither says: no answer.
        $f = & $script:IdFacts (& $script:Folder 'id003-nowhere' (& $files 'absent' 'absent')) @{}
        $f.notEvaluated['ID-003'] | Should -Match 'do not say'
    }

    It 'ID-003 under syncedAdminScope all has no answer when the eligible holders were not read, and fails on a synced holder it did see' {
        $ga = '62e90394-69f5-4237-9190-012177145e10'
        $person = { param([string] $Id, [string] $Upn, [bool] $Synced) @{ UserId = $Id; UserPrincipalName = $Upn; DisplayName = $Upn; AccountEnabled = $true; Synced = $Synced; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; Held = 'Direct'; GroupId = $null; GroupName = $null; Membership = '' } }
        $row = { param([string] $Id, [string] $Upn, [bool] $Synced) @{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; PrincipalType = 'user'; PrincipalName = $Upn; PrincipalUpn = $Upn; PrincipalSynced = $Synced; PrincipalId = $Id } }
        $base = @{ '04-role-assignments-active' = @(& $row 'u-1' 'cloud@contoso.example' $false); '04-role-holders' = @(& $person 'u-1' 'cloud@contoso.example' $false); '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } }

        # The eligible assignments not collected at all.
        $dir = & $script:Folder 'id003-noeligible' $base
        (& $script:IdFacts $dir @{}).facts.adminsSyncedFromOnPrem | Should -Be 0 -Because 'the standard reading asks only about who holds a role today'
        $f = & $script:IdFacts $dir @{ syncedAdminScope = 'all' }
        $f.notEvaluated['ID-003'] | Should -Match '04-role-assignments-pim-eligible.json was not collected'
        $seen = $base.Clone(); $seen['04-role-assignments-active'] = @(& $row 'u-1' 'cloud@contoso.example' $true); $seen['04-role-holders'] = @(& $person 'u-1' 'cloud@contoso.example' $true)
        $f = & $script:IdFacts (& $script:Folder 'id003-noeligible-synced' $seen) @{ syncedAdminScope = 'all' }
        $f.facts.adminsSyncedFromOnPrem | Should -Be 1
        $f.notEvaluated.Contains('ID-003') | Should -BeFalse
        $f.notes['ID-003'] | Should -Match 'not collected'

        # The collection fell back to plain role assignments: the eligible list is empty because it was not read.
        $fallback = $base.Clone(); $fallback['04-role-assignments-pim-eligible'] = @(); $fallback['04-role-assignments-summary'] = @{ source = 'roleAssignments'; active = 1; eligible = 0 }
        $dir = & $script:Folder 'id003-fallback' $fallback
        (& $script:IdFacts $dir @{ syncedAdminScope = 'all' } @('P1', 'P2')).notEvaluated['ID-003'] | Should -Match 'PIM was refused.*has Entra ID P2'
        $f = & $script:IdFacts $dir @{ syncedAdminScope = 'all' } @('P1')
        $f.notEvaluated.Contains('ID-003') | Should -BeFalse -Because 'without P2 nobody is eligible, so the empty list is the whole answer'
        $f.facts.adminsSyncedFromOnPrem | Should -Be 0
        (& $script:IdFacts $dir @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'neither the profile''s licences nor the run''s subscriptions say'
        $withSkus = $fallback.Clone(); $withSkus['01-subscribed-skus'] = @(@{ skuPartNumber = 'EMSPREMIUM'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-skus' $withSkus) @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'has Entra ID P2'
        # Entra ID Governance carries PIM as well as P2 does, and the run's own subscriptions count beside the profile.
        (& $script:IdFacts $dir @{ syncedAdminScope = 'all' } @('P1', 'Governance')).notEvaluated['ID-003'] | Should -Match 'P2 or Entra ID Governance'
        (& $script:IdFacts $dir @{ syncedAdminScope = 'all' } @('P1', 'EntraSuite')).notEvaluated['ID-003'] | Should -Match 'P2 or Entra ID Governance'
        (& $script:IdFacts (& $script:Folder 'id003-fallback-skus-p1' $withSkus) @{ syncedAdminScope = 'all' } @('P1')).notEvaluated['ID-003'] | Should -Match 'P2 or Entra ID Governance' -Because 'a profile without P2 does not outweigh subscriptions that carry it'
        $governanceSkus = $fallback.Clone(); $governanceSkus['01-subscribed-skus'] = @(@{ skuPartNumber = 'Microsoft_Entra_ID_Governance'; servicePlans = @(@{ servicePlanName = 'Entra_Identity_Governance' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-gov' $governanceSkus) @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'P2 or Entra ID Governance'
        $p1Skus = $fallback.Clone(); $p1Skus['01-subscribed-skus'] = @(@{ skuPartNumber = 'AAD_PREMIUM'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-p1skus' $p1Skus) @{ syncedAdminScope = 'all' }).notEvaluated.Contains('ID-003') | Should -BeFalse -Because 'subscriptions read whole without P2 or Governance say nobody can be eligible'

        # An empty eligible list with no summary, or a summary that does not say its source, was not shown to be read.
        $noSummary = $fallback.Clone(); $noSummary.Remove('04-role-assignments-summary')
        (& $script:IdFacts (& $script:Folder 'id003-nosummary' $noSummary) @{ syncedAdminScope = 'all' } @('P2')).notEvaluated['ID-003'] | Should -Match 'does not say it was read from PIM'
        $noSource = $fallback.Clone(); $noSource['04-role-assignments-summary'] = @{ active = 1; eligible = 0 }
        (& $script:IdFacts (& $script:Folder 'id003-nosource' $noSource) @{ syncedAdminScope = 'all' } @('P2')).notEvaluated['ID-003'] | Should -Match 'does not say it was read from PIM'

        $pim = $fallback.Clone(); $pim['04-role-assignments-summary'] = @{ source = 'pim'; active = 1; eligible = 0 }
        (& $script:IdFacts (& $script:Folder 'id003-pim-empty' $pim) @{ syncedAdminScope = 'all' }).notEvaluated.Contains('ID-003') | Should -BeFalse -Because 'PIM was read and nobody is eligible'
    }
}
