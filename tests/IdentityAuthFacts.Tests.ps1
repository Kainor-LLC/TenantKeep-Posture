# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-idauth-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'evidence')
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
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

    It 'writes when a high-privilege permission was granted as the evidence has it, in UTC' {
        # Before 2026-12-09 the date came out as "01/01/2025 00:00:00", the invariant culture's US order with no zone.
        InModuleScope TenantKeep.Posture {
            @($script:Id.affected.highPrivilegeAppPermissions | Where-Object { $_.name -like 'Backup Tool:*' })[0].detail | Should -Match ' granted 2025-01-01T00:00:00Z$'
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
            # AU-017 alone: the fixture holds the v1.0 policy and not the beta one, which lists every method.
            @($script:Au.notEvaluated.Keys | Where-Object { $_ -ne 'AU-017' }) | Should -BeNullOrEmpty
            $script:Au.notEvaluated['AU-017'] | Should -Match 'only the beta policy lists'
            $script:Au.affected.perUserMfaEnforced.name | Should -Be @('admin2@contoso.example')
        }
    }
}

Describe 'Invoke-PostureChecks for identity and auth on the fixture' {
    BeforeAll {
        $script:Run = Invoke-PostureChecks -Evidence $script:Ev -Domain identity, auth -ProfilePath $script:Licensed -OutputPath $script:Root -PassThru
        $script:By = @{}; foreach ($r in $script:Run.results) { $script:By[$r.id] = $r }
    }

    It 'evaluates every identity and auth check' { $script:Run.results.Count | Should -Be @(Get-PostureCheckCatalog -Domain identity, auth).Count }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'ID-001'; Status = 'pass' }
        @{ Id = 'ID-002'; Status = 'fail' }
        @{ Id = 'ID-003'; Status = 'fail' }
        @{ Id = 'ID-004'; Status = 'fail' }
        @{ Id = 'ID-005'; Status = 'fail' }   # one break-glass account, and Microsoft asks for two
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
        ($r.results | Where-Object id -eq 'ID-002').status | Should -Be 'notApplicable' -Because 'the profile lists no P2 (not applicable since 2026-12-01)'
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
        $group = @(@{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = '6f1c3a52-0000-4000-8000-0000000000a1'; targetType = 'group' }) }, @{ id = 'Voice'; state = 'disabled'; includeTargets = @() }, @{ id = 'Email'; state = 'disabled'; includeTargets = @() })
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

    It 'ID-003 counts a synced account eligible for a role unless syncedAdminScope is standing, and has no answer when its row does not say' {
        $ga = '62e90394-69f5-4237-9190-012177145e10'
        $active = @(@{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; PrincipalType = 'user'; PrincipalName = 'Cloud Admin'; PrincipalUpn = 'cloud@contoso.example'; PrincipalSynced = $false; PrincipalId = 'u-1' })
        $eligible = @(@{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Eligible'; PrincipalType = 'user'; PrincipalName = 'Synced Admin'; PrincipalUpn = 'synced@contoso.example'; PrincipalSynced = $true; PrincipalId = 'u-2' })
        $holders = @(
            @{ UserId = 'u-1'; UserPrincipalName = 'cloud@contoso.example'; DisplayName = 'Cloud Admin'; AccountEnabled = $true; Synced = $false; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; Held = 'Direct'; GroupId = $null; GroupName = $null; Membership = '' }
            @{ UserId = 'u-2'; UserPrincipalName = 'synced@contoso.example'; DisplayName = 'Synced Admin'; AccountEnabled = $true; Synced = $true; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Eligible'; Held = 'Eligible'; GroupId = $null; GroupName = $null; Membership = '' }
        )
        $files = @{ '04-role-assignments-active' = $active; '04-role-assignments-pim-eligible' = $eligible; '04-role-holders' = $holders; '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } }
        $dir = & $script:Folder 'id003' $files
        (& $script:IdFacts $dir @{ syncedAdminScope = 'standing' }).facts.adminsSyncedFromOnPrem | Should -Be 0 -Because 'that reading judges who holds a role today'
        $f = & $script:IdFacts $dir @{}
        $f.facts.adminsSyncedFromOnPrem | Should -Be 1 -Because 'every holder counts by default (Zero Trust 21814)'
        $f.affected.adminsSyncedFromOnPrem[0].name | Should -Be 'Synced Admin: Global Administrator'
        $holders[1].Remove('Synced'); $files['04-role-holders'] = $holders; $eligible[0].Remove('PrincipalSynced'); $files['04-role-assignments-pim-eligible'] = $eligible
        $dir = & $script:Folder 'id003-unsaid' $files
        $f = & $script:IdFacts $dir @{ syncedAdminScope = 'all' }
        $f.notEvaluated['ID-003'] | Should -Match 'but 1 row does not say'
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
            @{ '04-role-assignments-active' = @($a); '04-role-assignments-pim-eligible' = @(); '04-role-holders' = @($h); '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() }; '04-role-assignments-summary' = @{ source = 'pim' }; '06-users-admins' = @($u) }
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
        $f.notEvaluated['ID-003'] | Should -Match 'but 1 row does not say'

        # The engine, without 06-users-admins: judged when the role rows say, and no answer naming the file when they do not.
        $check = {
            param([string] $Name, [hashtable] $Files)
            $Files.Remove('06-users-admins')
            $run = Invoke-PostureChecks -Evidence (& $script:Folder $Name $Files) -Domain identity -OutputPath (Join-Path $script:Root "$Name-out") -PassThru
            $run.results | Where-Object id -eq 'ID-003'
        }
        $r = & $check 'id003-nousers-said' (& $files $false 'absent')
        $r.status | Should -Be 'pass' -Because "the role rows say the account is not synced: $($r.reason)"
        $r = & $check 'id003-nousers-unsaid' (& $files 'absent' 'absent')
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '06-users-admins\.json'
    }

    It 'ID-003 under syncedAdminScope all has no answer when the eligible holders were not read, and fails on a synced holder it did see' {
        $ga = '62e90394-69f5-4237-9190-012177145e10'
        $person = { param([string] $Id, [string] $Upn, [bool] $Synced) @{ UserId = $Id; UserPrincipalName = $Upn; DisplayName = $Upn; AccountEnabled = $true; Synced = $Synced; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; Held = 'Direct'; GroupId = $null; GroupName = $null; Membership = '' } }
        $row = { param([string] $Id, [string] $Upn, [bool] $Synced) @{ Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = 'Assigned'; PrincipalType = 'user'; PrincipalName = $Upn; PrincipalUpn = $Upn; PrincipalSynced = $Synced; PrincipalId = $Id } }
        $base = @{ '04-role-assignments-active' = @(& $row 'u-1' 'cloud@contoso.example' $false); '04-role-holders' = @(& $person 'u-1' 'cloud@contoso.example' $false); '04-role-holders-summary' = @{ GroupsNotRead = @(); EligibleMembersNotRead = @() } }

        # The eligible assignments not collected at all.
        $dir = & $script:Folder 'id003-noeligible' $base
        (& $script:IdFacts $dir @{ syncedAdminScope = 'standing' }).facts.adminsSyncedFromOnPrem | Should -Be 0 -Because 'the standing reading asks only about who holds a role today'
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
        $p1Skus = $fallback.Clone(); $p1Skus['01-subscribed-skus'] = @(@{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-p1skus' $p1Skus) @{ syncedAdminScope = 'all' }).notEvaluated.Contains('ID-003') | Should -BeFalse -Because 'subscriptions read whole without P2 or Governance say nobody can be eligible'

        # A tenant with several subscriptions: each one's plans are read, not the list as one object.
        $several = $fallback.Clone(); $several['01-subscribed-skus'] = @(@{ skuPartNumber = 'FLOW_FREE'; servicePlans = @(@{ servicePlanName = 'FLOW_FREE' }) }, @{ skuPartNumber = 'EMSPREMIUM'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }, @{ servicePlanName = 'AAD_PREMIUM_P2' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-several' $several) @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'and the tenant has Entra ID P2' -Because 'the second of two subscriptions carries it'
        $none = $fallback.Clone(); $none['01-subscribed-skus'] = @(@{ skuPartNumber = 'FLOW_FREE'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'FLOW_FREE' }) }, @{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-several-none' $none) @{ syncedAdminScope = 'all' }).notEvaluated.Contains('ID-003') | Should -BeFalse -Because 'neither of two subscriptions carries P2 or Governance, so nobody can be eligible'

        # "Nobody can be eligible" needs the subscriptions read whole, as the engine's licence gate reads them
        # (Get-PostureSubscriptionLicence): a subscription that does not say its state or its plans, a list read in
        # part, or Entra ID P2 carried under a plan name the report does not list, leaves PIM not known.
        $unsaid = $fallback.Clone(); $unsaid['01-subscribed-skus'] = @(@{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) }, @{ skuPartNumber = 'OTHER'; capabilityStatus = 'Enabled' })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-unsaid' $unsaid) @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'neither the profile''s licences nor the run''s subscriptions say' -Because 'the second subscription does not list its plans, and P2 could be among them'
        $stateUnsaid = $fallback.Clone(); $stateUnsaid['01-subscribed-skus'] = @(@{ skuPartNumber = 'AAD_PREMIUM'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-state-unsaid' $stateUnsaid) @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'neither the profile''s licences nor the run''s subscriptions say'
        $suffixed = $fallback.Clone(); $suffixed['01-subscribed-skus'] = @(@{ skuPartNumber = 'AAD_PREMIUM_P2_GOV_X'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2_GOV' }) })
        (& $script:IdFacts (& $script:Folder 'id003-fallback-suffixed' $suffixed) @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'neither the profile''s licences nor the run''s subscriptions say' -Because 'Entra ID P2 may be carried under that name'
        $partDir = & $script:Folder 'id003-fallback-partial' $p1Skus
        Set-Content -LiteralPath (Join-Path $partDir 'journal.jsonl') -Value @(@(
                @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'file'; name = '01-subscribed-skus.json'; rows = 1; bytes = 100; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = 'Made-up step'; cause = 'permission'; message = 'Plans of 1 of 2 subscriptions not read.' }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress })
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        (& $script:IdFacts $partDir @{ syncedAdminScope = 'all' }).notEvaluated['ID-003'] | Should -Match 'neither the profile''s licences nor the run''s subscriptions say' -Because 'the subscription not read could carry P2'

        # An empty eligible list with no summary, or a summary that does not say its source, was not shown to be read.
        $noSummary = $fallback.Clone(); $noSummary.Remove('04-role-assignments-summary')
        (& $script:IdFacts (& $script:Folder 'id003-nosummary' $noSummary) @{ syncedAdminScope = 'all' } @('P2')).notEvaluated['ID-003'] | Should -Match 'does not say it was read from PIM'
        $noSource = $fallback.Clone(); $noSource['04-role-assignments-summary'] = @{ active = 1; eligible = 0 }
        (& $script:IdFacts (& $script:Folder 'id003-nosource' $noSource) @{ syncedAdminScope = 'all' } @('P2')).notEvaluated['ID-003'] | Should -Match 'does not say it was read from PIM'

        $pim = $fallback.Clone(); $pim['04-role-assignments-summary'] = @{ source = 'pim'; active = 1; eligible = 0 }
        (& $script:IdFacts (& $script:Folder 'id003-pim-empty' $pim) @{ syncedAdminScope = 'all' }).notEvaluated.Contains('ID-003') | Should -BeFalse -Because 'PIM was read and nobody is eligible'
    }
}

Describe 'The authentication methods read as Microsoft''s Zero Trust Assessment reads them' {
    # Release 3.1.0, tests 21802, 21804, 21839, 21841 and 21889: each fails a state the check named under it passed.
    BeforeAll {
        $script:ZtDir = {
            param([string] $Name, [object[]] $Configs, [hashtable] $Beta)
            $dir = Join-Path $script:Root "zt-$Name"
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            ConvertTo-Json -Depth 10 -InputObject @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = $Configs } | Set-Content -LiteralPath (Join-Path $dir '02-authentication-methods-policy.json')
            if ($Beta) { ConvertTo-Json -Depth 10 -InputObject $Beta | Set-Content -LiteralPath (Join-Path $dir '02-auth-system-preferred.json') }
            $dir
        }
        $script:ZtFacts = { param([string] $Dir) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } { Get-PostureAuthFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} } }
        $script:ZtJudge = {
            param([string] $Dir)
            $run = Invoke-PostureChecks -Evidence $Dir -Domain auth -OutputPath (Join-Path $Dir 'out') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[[string]$r.id] = $r }
            $by
        }
        $script:Off = { param([string] $Id) @{ id = $Id; state = 'disabled'; includeTargets = @() } }
        $script:Everyone = @(@{ targetType = 'group'; id = 'all_users' })
        $script:Group = @(@{ targetType = 'group'; id = '6f1c3a52-0000-4000-8000-000000000001' })
        $script:NoOne = '00000000-0000-0000-0000-000000000000'
        $script:Authenticator = {
            param([hashtable] $Exclude, [string] $Mode = 'any')
            $location = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' }; excludeTarget = @{ targetType = 'group'; id = $script:NoOne } }
            if ($Exclude) { $location['excludeTarget'] = $Exclude }
            $app = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' }; excludeTarget = @{ targetType = 'group'; id = $script:NoOne } }
            $targets = @(@{ targetType = 'group'; id = 'all_users'; authenticationMode = $Mode })
            @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = $targets; featureSettings = @{ displayAppInformationRequiredState = $app; displayLocationInformationRequiredState = $location } }
        }
        $script:Sound = {
            param([hashtable] $Replace = @{})
            $configs = [ordered]@{
                Sms = & $script:Off 'Sms'; Voice = & $script:Off 'Voice'; Email = & $script:Off 'Email'
                MicrosoftAuthenticator = & $script:Authenticator
                Fido2 = @{ id = 'Fido2'; state = 'enabled'; includeTargets = $script:Everyone; isAttestationEnforced = $true; isSelfServiceRegistrationAllowed = $true; keyRestrictions = @{ isEnforced = $false; enforcementType = 'block'; aaGuids = @() } }
            }
            foreach ($k in $Replace.Keys) { $configs[$k] = $Replace[$k] }
            @($configs.Values)
        }
        $script:RsaOn = @{ State = 'enabled'; ReportSuspiciousActivityState = 'enabled'; ReportSuspiciousActivityTarget = 'all_users' }
    }

    It 'passes AU-002, AU-003, AU-010, AU-015 and AU-016 on a policy Microsoft''s tests pass' {
        $by = & $script:ZtJudge (& $script:ZtDir 'sound' (& $script:Sound) $script:RsaOn)
        foreach ($id in 'AU-002', 'AU-003', 'AU-010', 'AU-015', 'AU-016') { $by[$id].status | Should -Be 'pass' -Because "$id on a sound policy: $($by[$id].reason)" }
    }

    It 'AU-002 fails the app name or location shown to all users but a group left out (21802)' {
        $out = @{ targetType = 'group'; id = '6f1c3a52-0000-4000-8000-000000000002' }
        $f = & $script:ZtFacts (& $script:ZtDir 'au002-exclude' (& $script:Sound @{ MicrosoftAuthenticator = (& $script:Authenticator $out) }) $script:RsaOn)
        $f.facts.authenticatorLocationInformation | Should -BeFalse -Because 'a group left out does not see the location'
        $f.facts.authenticatorAppInformation | Should -BeTrue
    }

    It 'AU-002 reads each target of a setting as Microsoft does: <Case> on the <Setting> is <Expected>' -ForEach @(
        @{ Case = 'a group left out'; Setting = 'displayAppInformationRequiredState'; Part = 'excludeTarget'; Value = @{ targetType = 'group'; id = '6f1c3a52-0000-4000-8000-000000000002' }; Expected = 'false' }
        @{ Case = 'a group left out'; Setting = 'displayLocationInformationRequiredState'; Part = 'excludeTarget'; Value = @{ targetType = 'group'; id = '6f1c3a52-0000-4000-8000-000000000002' }; Expected = 'false' }
        @{ Case = 'a target that is null'; Setting = 'displayLocationInformationRequiredState'; Part = 'includeTarget'; Value = $null; Expected = 'false' }
        @{ Case = 'a target whose id is null'; Setting = 'displayLocationInformationRequiredState'; Part = 'includeTarget'; Value = @{ targetType = 'group'; id = $null }; Expected = 'false' }
        @{ Case = 'a target that is not there'; Setting = 'displayLocationInformationRequiredState'; Part = 'includeTarget'; Value = 'absent'; Expected = 'unknown' }
        @{ Case = 'a target whose id is not there'; Setting = 'displayLocationInformationRequiredState'; Part = 'includeTarget'; Value = @{ targetType = 'group' }; Expected = 'unknown' }
        @{ Case = 'an exclusion whose id is not there'; Setting = 'displayAppInformationRequiredState'; Part = 'excludeTarget'; Value = @{ targetType = 'group' }; Expected = 'unknown' }
        @{ Case = 'an exclusion that is null'; Setting = 'displayLocationInformationRequiredState'; Part = 'excludeTarget'; Value = $null; Expected = 'false' }
        @{ Case = 'an exclusion with an empty id'; Setting = 'displayLocationInformationRequiredState'; Part = 'excludeTarget'; Value = @{ targetType = 'group'; id = '' }; Expected = 'false' }
        @{ Case = 'an exclusion that is not there'; Setting = 'displayLocationInformationRequiredState'; Part = 'excludeTarget'; Value = 'absent'; Expected = 'unknown' }
        @{ Case = 'an exclusion that is not there'; Setting = 'displayAppInformationRequiredState'; Part = 'excludeTarget'; Value = 'absent'; Expected = 'unknown' }
    ) {
        $auth = & $script:Authenticator
        if ('absent' -eq $Value) { $auth.featureSettings[$Setting].Remove($Part) } else { $auth.featureSettings[$Setting][$Part] = $Value }
        $name = "au002-$Setting-$Part-$($Case -replace '\W', '')"
        $f = & $script:ZtFacts (& $script:ZtDir $name (& $script:Sound @{ MicrosoftAuthenticator = $auth }) $script:RsaOn)
        $fact = $(if ($Setting -eq 'displayAppInformationRequiredState') { 'authenticatorAppInformation' } else { 'authenticatorLocationInformation' })
        $got = $f.facts[$fact]
        $(if ($null -eq $got) { 'unknown' } else { ([string]$got).ToLowerInvariant() }) | Should -Be $Expected
        $by = & $script:ZtJudge (& $script:ZtDir "$name-run" (& $script:Sound @{ MicrosoftAuthenticator = $auth }) $script:RsaOn)
        $by['AU-002'].status | Should -Be $(if ($Expected -eq 'false') { 'fail' } else { 'notEvaluated' })
    }

    It 'AU-015 fails SMS or voice on for a group, which AU-001 passes by default, and passes both off (21804)' {
        $dir = & $script:ZtDir 'au015-group' (& $script:Sound @{ Sms = @{ id = 'Sms'; state = 'enabled'; includeTargets = $script:Group } }) $script:RsaOn
        $by = & $script:ZtJudge $dir
        $by['AU-001'].status | Should -Be 'pass' -Because 'the standard reading lets a group stay on SMS while it moves'
        $by['AU-015'].status | Should -Be 'fail'
        $by = & $script:ZtJudge (& $script:ZtDir 'au015-voice' (& $script:Sound @{ Voice = @{ id = 'Voice'; state = 'enabled'; includeTargets = $script:Group } }) $script:RsaOn)
        $by['AU-015'].status | Should -Be 'fail'
    }

    It 'AU-003 fails passkeys on for nobody, and has no answer when the policy does not say whom they target (21839)' {
        $f = & $script:ZtFacts (& $script:ZtDir 'au003-noone' (& $script:Sound @{ Fido2 = @{ id = 'Fido2'; state = 'enabled'; includeTargets = @() } }) $script:RsaOn)
        $f.facts.fido2Enabled | Should -BeTrue
        $f.facts.fido2Targeted | Should -BeFalse
        $by = & $script:ZtJudge (& $script:ZtDir 'au003-noone-run' (& $script:Sound @{ Fido2 = @{ id = 'Fido2'; state = 'enabled'; includeTargets = @() } }) $script:RsaOn)
        $by['AU-003'].status | Should -Be 'fail'
        $f = & $script:ZtFacts (& $script:ZtDir 'au003-unsaid' (& $script:Sound @{ Fido2 = @{ id = 'Fido2'; state = 'enabled' } }) $script:RsaOn)
        $f.facts.fido2Targeted | Should -BeNullOrEmpty
        $f = & $script:ZtFacts (& $script:ZtDir 'au003-group' (& $script:Sound @{ Fido2 = @{ id = 'Fido2'; state = 'enabled'; includeTargets = $script:Group } }) $script:RsaOn)
        $f.facts.fido2Targeted | Should -BeTrue -Because 'Microsoft asks that the method names someone, not everyone'
    }

    It 'AU-003 and AU-016 have no answer when the list of targets is null or holds a null and no other target settles it: <Case>' -ForEach @(
        @{ Case = 'the list itself null'; Targets = $null; Someone = 'unknown'; Passwordless = 'unknown' }
        @{ Case = 'null alone'; Targets = @($null); Someone = 'unknown'; Passwordless = 'unknown' }
        @{ Case = 'null beside a target that allows passwordless'; Targets = @(@{ targetType = 'group'; id = 'all_users'; authenticationMode = 'any' }, $null); Someone = 'true'; Passwordless = 'true' }
        @{ Case = 'null beside a target on push alone'; Targets = @($null, @{ targetType = 'group'; id = 'all_users'; authenticationMode = 'push' }); Someone = 'true'; Passwordless = 'unknown' }
        @{ Case = 'an empty list'; Targets = @(); Someone = 'false'; Passwordless = 'false' }
    ) {
        $say = { param($x) $(if ($null -eq $x) { 'unknown' } else { ([string]$x).ToLowerInvariant() }) }
        $name = "null-target-$($Case -replace '\W', '')"
        $auth = & $script:Authenticator
        $auth['includeTargets'] = $Targets
        $dir = & $script:ZtDir $name (& $script:Sound @{ Fido2 = @{ id = 'Fido2'; state = 'enabled'; includeTargets = $Targets }; MicrosoftAuthenticator = $auth }) $script:RsaOn
        $f = & $script:ZtFacts $dir
        & $say $f.facts.fido2Targeted | Should -Be $Someone
        & $say $f.facts.authenticatorPasswordlessOffered | Should -Be $Passwordless
        $by = & $script:ZtJudge $dir
        $status = @{ true = 'pass'; false = 'fail'; unknown = 'notEvaluated' }
        $by['AU-003'].status | Should -Be $status[$Someone]
        $by['AU-016'].status | Should -Be $status[$Passwordless]
    }

    It 'AU-010 fails Report suspicious activity on with no target, and has no answer when the file does not carry the target (21841)' {
        $dir = { param([string] $Name, [hashtable] $Beta) & $script:ZtDir $Name (& $script:Sound) $Beta }
        (& $script:ZtFacts (& $dir 'au010-empty' @{ State = 'enabled'; ReportSuspiciousActivityState = 'enabled'; ReportSuspiciousActivityTarget = $null })).facts.reportSuspiciousActivityOn | Should -BeFalse -Because 'Microsoft asks the setting to target all users'
        (& $script:ZtFacts (& $dir 'au010-unsaid' @{ State = 'enabled'; ReportSuspiciousActivityState = 'enabled' })).facts.reportSuspiciousActivityOn | Should -BeNullOrEmpty
        (& $script:ZtFacts (& $dir 'au010-all' $script:RsaOn)).facts.reportSuspiciousActivityOn | Should -BeTrue
    }

    It 'AU-010 reads the v1.0 policy''s target as AU-002 reads one: <Case> is <Expected>' -ForEach @(
        @{ Case = 'a target of all users'; Target = @{ targetType = 'group'; id = 'all_users' }; Expected = 'true' }
        @{ Case = 'a target naming a group'; Target = @{ targetType = 'group'; id = '6f1c3a52-0000-4000-8000-000000000001' }; Expected = 'false' }
        @{ Case = 'a target that is null'; Target = $null; Expected = 'false' }
        @{ Case = 'a target whose id is null'; Target = @{ targetType = 'group'; id = $null }; Expected = 'false' }
        @{ Case = 'a target whose id is not there'; Target = @{ targetType = 'group' }; Expected = 'unknown' }
        @{ Case = 'a target that is not there'; Target = 'absent'; Expected = 'unknown' }
    ) {
        # No beta file: the setting is read from the v1.0 policy alone, as from a run before the beta read.
        $name = "au010-v1-$($Case -replace '\W', '')"
        $dir = & $script:ZtDir $name (& $script:Sound) $null
        $file = Join-Path $dir '02-authentication-methods-policy.json'
        $policy = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json -AsHashtable
        $settings = @{ state = 'enabled' }
        if ('absent' -ne $Target) { $settings['includeTarget'] = $Target }
        $policy['reportSuspiciousActivitySettings'] = $settings
        ConvertTo-Json -Depth 10 -InputObject $policy | Set-Content -LiteralPath $file
        $got = (& $script:ZtFacts $dir).facts.reportSuspiciousActivityOn
        $(if ($null -eq $got) { 'unknown' } else { ([string]$got).ToLowerInvariant() }) | Should -Be $Expected
    }

    It 'AU-016 asks for passkeys and passwordless sign-in in Authenticator both on for someone (21889)' {
        $facts = { param([string] $Name, [hashtable] $Replace) (& $script:ZtFacts (& $script:ZtDir $Name (& $script:Sound $Replace) $script:RsaOn)).facts.authenticatorPasswordlessOffered }
        & $facts 'au016-any' @{} | Should -BeTrue
        & $facts 'au016-device' @{ MicrosoftAuthenticator = (& $script:Authenticator $null 'deviceBasedPush') } | Should -BeTrue
        & $facts 'au016-push' @{ MicrosoftAuthenticator = (& $script:Authenticator $null 'push') } | Should -BeFalse -Because 'push alone keeps the password in use'
        & $facts 'au016-off' @{ MicrosoftAuthenticator = (& $script:Off 'MicrosoftAuthenticator') } | Should -BeFalse
        & $facts 'au016-unsaid' @{ MicrosoftAuthenticator = @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users' }) } } | Should -BeNullOrEmpty
        & $facts 'au016-nullmode' @{ MicrosoftAuthenticator = @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users'; authenticationMode = $null }) } } | Should -BeFalse -Because 'a mode Graph sent empty is not passwordless, as Microsoft''s test reads it'
        $by = & $script:ZtJudge (& $script:ZtDir 'au016-push-run' (& $script:Sound @{ MicrosoftAuthenticator = (& $script:Authenticator $null 'push') }) $script:RsaOn)
        $by['AU-016'].status | Should -Be 'fail'
        $by = & $script:ZtJudge (& $script:ZtDir 'au016-nofido-run' (& $script:Sound @{ Fido2 = @{ id = 'Fido2'; state = 'enabled'; includeTargets = @() } }) $script:RsaOn)
        $by['AU-016'].status | Should -Be 'fail'
    }
}

Describe 'AU-017 reads the groups the authentication methods name as Maester reads them (MT.1067)' {
    # Maester 3.0.0 takes every include target of every method in the beta policy whose id is a GUID and fails on any
    # group it cannot read. Here a group missing from a whole 07-groups is one that does not exist.
    BeforeAll {
        $script:Kept = '6f1c3a52-0000-4000-8000-000000000001'
        $script:Gone = '6f1c3a52-0000-4000-8000-0000000000ff'
        $script:GroupsDir = {
            param([string] $Name, [object[]] $V1Targets, $BetaTargets, [object[]] $Groups = @(@{ Id = $script:Kept; DisplayName = 'Passkey pilot' }))
            $dir = Join-Path $script:Root "au017-$Name"
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $configs = @(@{ id = 'Sms'; state = 'disabled'; includeTargets = @() }, @{ id = 'Fido2'; state = 'enabled'; includeTargets = $V1Targets })
            ConvertTo-Json -Depth 10 -InputObject @{ policyMigrationState = 'migrationComplete'; authenticationMethodConfigurations = $configs } | Set-Content -LiteralPath (Join-Path $dir '02-authentication-methods-policy.json')
            $beta = [ordered]@{ State = 'enabled'; ReportSuspiciousActivityState = 'enabled'; ReportSuspiciousActivityTarget = 'all_users' }
            if ($null -ne $BetaTargets) { $beta['MethodTargets'] = @($BetaTargets) }
            ConvertTo-Json -Depth 10 -InputObject $beta | Set-Content -LiteralPath (Join-Path $dir '02-auth-system-preferred.json')
            if ($null -ne $Groups) { ConvertTo-Json -Depth 5 -InputObject @($Groups) | Set-Content -LiteralPath (Join-Path $dir '07-groups.json') }
            $dir
        }
        $script:Au017 = {
            param([string] $Dir)
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $run = Invoke-PostureChecks -Evidence $Dir -Domain auth -OutputPath (Join-Path $Dir 'out') -PassThru
            @($run.results | Where-Object { $_.id -eq 'AU-017' })[0]
        }
        $script:Target = { param([string] $Method, [string] $Id) [ordered]@{ Method = $Method; Id = $Id; TargetType = 'group' } }
    }

    It 'passes when every group a method names exists, or no method names a group' {
        (& $script:Au017 (& $script:GroupsDir 'kept' @(@{ targetType = 'group'; id = $script:Kept }) @(& $script:Target 'Fido2' $script:Kept))).status | Should -Be 'pass'
        (& $script:Au017 (& $script:GroupsDir 'everyone' @(@{ targetType = 'group'; id = 'all_users' }) @(& $script:Target 'Fido2' 'all_users'))).status | Should -Be 'pass' -Because 'all_users is not a group'
        (& $script:Au017 (& $script:GroupsDir 'none' @() @())).status | Should -Be 'pass' -Because 'the beta policy names no group at all'
    }

    # M148: Graph's beta policy lists the Password method with no includeTargets, by design: Microsoft documents
    # passwordAuthenticationMethodConfiguration with excludeTargets alone, applying tenant-wide. The collector writes
    # it as the method alone. That names no group, so it is no gap.
    It 'reads the Password method, which Microsoft documents without targets, as naming no group' {
        $everyone = @('Fido2', 'MicrosoftAuthenticator', 'Sms', 'TemporaryAccessPass', 'HardwareOath', 'SoftwareOath', 'Voice') | ForEach-Object { & $script:Target $_ 'all_users' }
        $r = & $script:Au017 (& $script:GroupsDir 'password' @(@{ targetType = 'group'; id = 'all_users' }) @(@($everyone) + @([ordered]@{ Method = 'Password' }) + @(& $script:Target 'Email' 'all_users')))
        $r.status | Should -Be 'pass' -Because "the Password method has no targets to name a group with ($($r.reason))"
        # Beside a group that is gone it fails as before, with nothing said of the Password method.
        $r = & $script:Au017 (& $script:GroupsDir 'password-gone' @() @((& $script:Target 'Fido2' $script:Gone), [ordered]@{ Method = 'Password' }))
        $r.status | Should -Be 'fail'
        [string]$r.reason | Should -Not -Match 'does not say which group'
        # Another method without targets is still no answer, and the reason does not promise that collecting again helps.
        $r = & $script:Au017 (& $script:GroupsDir 'other-no-targets' @() @((& $script:Target 'Fido2' $script:Kept), [ordered]@{ Method = 'Email' }))
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'does not say which group'
        $r.reason | Should -Not -Match 'Collect Entra again'
    }

    It 'fails a group that no longer exists, in a method only the beta policy lists' {
        $r = & $script:Au017 (& $script:GroupsDir 'gone-beta' @(@{ targetType = 'group'; id = $script:Kept }) @((& $script:Target 'Fido2' $script:Kept), (& $script:Target 'QRCodePin' $script:Gone)))
        $r.status | Should -Be 'fail' -Because 'Maester reads the beta policy, which carries methods the v1.0 one does not'
        @($r.affected.name) | Should -Contain $script:Gone
        @($r.affected.detail) -join ' ' | Should -Match 'QRCodePin'
    }

    It 'fails on the v1.0 policy alone when it names a missing group, and has no answer when it does not' {
        (& $script:Au017 (& $script:GroupsDir 'gone-v1' @(@{ targetType = 'group'; id = $script:Gone }) $null)).status | Should -Be 'fail'
        $r = & $script:Au017 (& $script:GroupsDir 'old-run' @(@{ targetType = 'group'; id = $script:Kept }) $null)
        $r.status | Should -Be 'notEvaluated' -Because 'a method only the beta policy lists could name a deleted group'
        $r.reason | Should -Match 'Collect Entra again'
    }

    It 'has no answer when the targets are there and null, or a target does not say which group it names' {
        $dir = & $script:GroupsDir 'null-targets' @() $null
        $beta = Get-Content -Raw -LiteralPath (Join-Path $dir '02-auth-system-preferred.json') | ConvertFrom-Json -AsHashtable
        $beta['MethodTargets'] = $null
        ConvertTo-Json -Depth 10 -InputObject $beta | Set-Content -LiteralPath (Join-Path $dir '02-auth-system-preferred.json')
        $r = & $script:Au017 $dir
        $r.status | Should -Be 'notEvaluated' -Because 'targets Graph sent as null are not a policy that names no group'
        $r.reason | Should -Match 'null'
        $r = & $script:Au017 (& $script:GroupsDir 'no-id' @() @((& $script:Target 'Fido2' $script:Kept), [ordered]@{ Method = 'QRCodePin'; TargetType = 'group' }))
        $r.status | Should -Be 'notEvaluated' -Because 'a target without an id could name a deleted group'
        $r = & $script:Au017 (& $script:GroupsDir 'empty-id' @() @((& $script:Target 'Fido2' $script:Kept), (& $script:Target 'QRCodePin' '')))
        $r.status | Should -Be 'notEvaluated' -Because 'an empty id says no more than one that is not there'
        $r.reason | Should -Match 'does not say which group'
        # The v1.0 policy, on a run made before the beta targets were saved.
        $r = & $script:Au017 (& $script:GroupsDir 'no-id-v1' @(@{ targetType = 'group'; id = $script:Kept }, @{ targetType = 'group' }) $null)
        $r.status | Should -Be 'notEvaluated' -Because 'a v1.0 target without an id is the same gap'
        $r.reason | Should -Match 'does not say which group'
    }

    It 'has no answer on a v1.0 method whose targets are <_>, and says so' -ForEach @('not there', 'null') {
        $dir = & $script:GroupsDir "v1-targets-$($_ -replace ' ')" @(@{ targetType = 'group'; id = $script:Kept }) $null
        $file = Join-Path $dir '02-authentication-methods-policy.json'
        $v1 = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable
        if ($_ -eq 'null') { $v1.authenticationMethodConfigurations[0]['includeTargets'] = $null }
        else { $v1.authenticationMethodConfigurations[0].Remove('includeTargets') }
        ConvertTo-Json -Depth 10 -InputObject $v1 | Set-Content -LiteralPath $file
        $r = & $script:Au017 $dir
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'A method in the authentication methods policy, or one of its targets, does not say which group it names'
    }

    It 'fails on a group known to be gone, and says what was not read, when <Name>' -ForEach @(
        @{ Name = 'a beta target came without an id' }, @{ Name = 'a beta row is null' }, @{ Name = 'a v1.0 target came without an id' }, @{ Name = 'a v1.0 method came without targets' }
    ) {
        $slug = $Name -replace '[ .]'
        $dir = switch ($Name) {
            'a beta target came without an id' { & $script:GroupsDir $slug @() @((& $script:Target 'Fido2' $script:Gone), [ordered]@{ Method = 'QRCodePin' }) }
            'a beta row is null' { & $script:GroupsDir $slug @() @((& $script:Target 'Fido2' $script:Gone), $null) }
            'a v1.0 target came without an id' { & $script:GroupsDir $slug @(@{ targetType = 'group'; id = $script:Gone }, @{ targetType = 'group' }) $null }
            default {
                $d = & $script:GroupsDir $slug @(@{ targetType = 'group'; id = $script:Gone }) $null
                $file = Join-Path $d '02-authentication-methods-policy.json'
                $v1 = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable
                $v1.authenticationMethodConfigurations[0].Remove('includeTargets')
                ConvertTo-Json -Depth 10 -InputObject $v1 | Set-Content -LiteralPath $file
                $d
            }
        }
        $r = & $script:Au017 $dir
        $r.status | Should -Be 'fail' -Because 'a group that is gone is a finding whatever the other methods name'
        @($r.affected.name) | Should -Be @($script:Gone)
        $r.reason | Should -Match 'does not say which group it names'
        $r.judgedOnPart | Should -Not -BeNullOrEmpty
    }

    # The group it names is there, so a null that vanished would leave another reason than this one.
    It 'has no answer on a v1.0 policy with a null <_>, and says so' -ForEach @('target alone', 'target beside a real one', 'method beside real ones') {
        $dir = & $script:GroupsDir "v1-$($_ -replace ' ')" @(@{ targetType = 'group'; id = $script:Kept }) $null
        $file = Join-Path $dir '02-authentication-methods-policy.json'
        $v1 = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable
        switch ($_) {
            'target alone' { $v1.authenticationMethodConfigurations[0]['includeTargets'] = @($null) }
            'target beside a real one' { $v1.authenticationMethodConfigurations[0]['includeTargets'] = @(@{ targetType = 'group'; id = 'all_users' }, $null) }
            default { $v1.authenticationMethodConfigurations = @($v1.authenticationMethodConfigurations) + @($null) }
        }
        ConvertTo-Json -Depth 10 -InputObject $v1 | Set-Content -LiteralPath $file
        Get-Content -Raw -LiteralPath $file | Should -Match '(?m)^\s*null\s*$' -Because 'the evidence must hold the null this test is about'
        $r = & $script:Au017 $dir
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'A method in the authentication methods policy, or one of its targets, does not say which group it names'
    }

    It 'has no answer on a null among the saved beta targets' {
        $r = & $script:Au017 (& $script:GroupsDir 'null-row' @() @((& $script:Target 'Fido2' $script:Kept), $null))
        $r.status | Should -Be 'notEvaluated' -Because 'a row that is null could be a deleted group'
        $r.reason | Should -Match 'does not say which group'
    }

    It 'still fails a missing group a v1.0 policy names when it lists methods and none is null' {
        (& $script:Au017 (& $script:GroupsDir 'v1-whole' @(@{ targetType = 'group'; id = $script:Gone }, @{ targetType = 'group'; id = 'all_users' }) $null)).status | Should -Be 'fail'
    }

    It 'has no answer on a v1.0 policy whose methods are <_>' -ForEach @('not there', 'null', 'a list of one null') {
        $dir = & $script:GroupsDir "v1-methods-$($_ -replace ' ')" @() $null
        $file = Join-Path $dir '02-authentication-methods-policy.json'
        $v1 = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable
        switch ($_) {
            'not there' { $v1.Remove('authenticationMethodConfigurations') }
            'null' { $v1.authenticationMethodConfigurations = $null }
            default { $v1.authenticationMethodConfigurations = @($null) }
        }
        ConvertTo-Json -Depth 10 -InputObject $v1 | Set-Content -LiteralPath $file
        (& $script:Au017 $dir).status | Should -Be 'notEvaluated'
    }

    It 'looks up a target that is not a group as well, as Maester does, and says it may be a user' {
        $user = [ordered]@{ Method = 'Fido2'; Id = $script:Gone; TargetType = 'user' }
        $r = & $script:Au017 (& $script:GroupsDir 'user-target' @() @($user))
        $r.status | Should -Be 'fail' -Because 'Maester looks every GUID up as a group, whatever its type'
        @($r.affected.detail) -join ' ' | Should -Match 'no such group or user'
        @($r.affected.detail) -join ' ' | Should -Match 'created after the groups were read'
    }

    It 'has no answer without the group list' {
        (& $script:Au017 (& $script:GroupsDir 'no-groups' @() @(& $script:Target 'Fido2' $script:Gone) -Groups $null)).status | Should -Be 'notEvaluated'
    }
}

# Before 2026-12-09 the identity reasons wrote every count with "(s)", as in "1 row(s) of 11-risky-users.json do not say".
Describe 'Identity reasons say one or several, with the verb that agrees' {
    BeforeAll {
        # A folder with only the files given, and the identity provider's answer on it.
        $script:AgreeFacts = {
            param([string] $Name, [hashtable] $Files)
            $folder = Join-Path $script:Root "agree-$Name"; New-Item -ItemType Directory -Path $folder -Force | Out-Null
            foreach ($k in $Files.get_Keys()) { ConvertTo-Json -Depth 5 -InputObject $Files[$k] | Set-Content -LiteralPath (Join-Path $folder "$k.json") }
            InModuleScope TenantKeep.Posture -Parameters @{ E = $folder; AsOf = $script:AsOf } { param($E, $AsOf) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureIdentityFact -Evidence $E -AsOf $AsOf }
        }
    }

    It 'ID-015 says one row or two do not say how risky' {
        $vague = { param([string] $Upn) [ordered]@{ UserPrincipalName = $Upn; RiskLevel = 'high' } }
        (& $script:AgreeFacts 'risk-one' @{ '11-risky-users' = @(& $vague 'a@contoso.example') }).notEvaluated['ID-015'] | Should -Match 'but 1 row of 11-risky-users\.json does not say how risky'
        (& $script:AgreeFacts 'risk-two' @{ '11-risky-users' = @((& $vague 'a@contoso.example'), (& $vague 'b@contoso.example')) }).notEvaluated['ID-015'] | Should -Match 'but 2 rows of 11-risky-users\.json do not say how risky'
    }

    It 'ID-043 and ID-010 name one secret and one expired credential, or several' {
        $app = { param([string] $Name, [int] $N) [ordered]@{ AppId = $Name; DisplayName = $Name; Secrets = $N; ExpiredCredentials = $N; LongestCertDays = 30; EarliestExpiry = '2020-01-01T00:00:00Z' } }
        $f = & $script:AgreeFacts 'secrets' @{ '10-app-registrations' = @((& $app 'One' 1), (& $app 'Two' 2)) }
        @($f.affected.appsWithSecrets | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('One: 1 client secret', 'Two: 2 client secrets')
        @($f.affected.appCredentialProblems | Where-Object { $_.detail -like '*expired*' } | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('One: 1 expired credential', 'Two: 2 expired credentials')
    }

    It 'ID-016 says one sign-in or several, and no number where the row does not say' {
        $f = & $script:AgreeFacts 'legacy' @{
            '06-signins-summary'      = @{ LegacySignIns = 4; LegacyUsers = 3; Days = 30 }
            '06-signins-legacy-users' = @(
                [ordered]@{ UserPrincipalName = 'one@contoso.example'; SignIns = 1; ClientApps = 'IMAP4'; LastSignIn = '2026-10-01T00:00:00Z' }
                [ordered]@{ UserPrincipalName = 'three@contoso.example'; SignIns = 3; ClientApps = 'IMAP4;POP3'; LastSignIn = '2026-10-02T00:00:00Z' }
                [ordered]@{ UserPrincipalName = 'unsaid@contoso.example'; ClientApps = 'SMTP'; LastSignIn = '2026-10-03T00:00:00Z' }
            )
        }
        @($f.affected.legacySignInUsers | ForEach-Object { $_.detail -replace ', last .*$' }) | Should -Be @('1 sign-in over IMAP4', '3 sign-ins over IMAP4, POP3', 'sign-ins over SMTP')
    }

    It 'ID-016 writes a count that is not a number as it came, and the last sign-in in UTC as the evidence has it' {
        # Before 2026-12-09 a SignIns that was not a number stopped the provider, and LastSignIn came out as
        # "10/01/2026 00:00:00", the date ConvertFrom-Json had made of it written in the invariant culture's US order.
        $f = & $script:AgreeFacts 'legacy-raw' @{
            '06-signins-summary'      = @{ LegacySignIns = 4; LegacyUsers = 3; Days = 30 }
            '06-signins-legacy-users' = @(
                [ordered]@{ UserPrincipalName = 'one@contoso.example'; SignIns = 1; ClientApps = 'IMAP4'; LastSignIn = '2026-10-01T08:30:00Z' }
                [ordered]@{ UserPrincipalName = 'odd@contoso.example'; SignIns = 'several'; ClientApps = 'POP3'; LastSignIn = '2026-10-02T00:00:00Z' }
                [ordered]@{ UserPrincipalName = 'undated@contoso.example'; SignIns = 2; ClientApps = 'SMTP' }
                [ordered]@{ UserPrincipalName = 'garbled@contoso.example'; SignIns = 2; ClientApps = 'SMTP'; LastSignIn = 'yesterday' }
            )
        }
        @($f.affected.legacySignInUsers | ForEach-Object { $_.detail }) | Should -Be @(
            '1 sign-in over IMAP4, last 2026-10-01T08:30:00Z'
            'several sign-ins over POP3, last 2026-10-02T00:00:00Z'
            '2 sign-ins over SMTP'
            '2 sign-ins over SMTP, last yesterday'
        )
    }
}
