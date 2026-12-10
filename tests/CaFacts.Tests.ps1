# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cafacts-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    InModuleScope TenantKeep.Posture -Parameters @{ S = $script:Sample } {
        $script:F = Get-PostureCaFact -Evidence $S -OrgProfile (Import-PostureProfile) -Thresholds @{}
    }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Get-PostureCaFact on the sample snapshot' {
    It 'is available and names its evidence' {
        InModuleScope TenantKeep.Posture {
            $script:F.available | Should -BeTrue
            $script:F.evidence | Should -Contain 'policies.json'
            $script:F.facts.policyCount | Should -Be 8
            $script:F.facts.enabledPolicyCount | Should -Be 5
        }
    }

    It 'computes <Fact> = <Expected>' -ForEach @(
        @{ Fact = 'legacyAuthBlockPolicies'; Expected = 1 }
        @{ Fact = 'mfaAllUsersPolicies'; Expected = 0 }
        @{ Fact = 'adminRolesTotal'; Expected = 14 }
        @{ Fact = 'adminRolesPhishingResistant'; Expected = 3 }
        @{ Fact = 'signInRiskPolicies'; Expected = 0 }
        @{ Fact = 'userRiskPolicies'; Expected = 0 }
        @{ Fact = 'devicePlatformsRequired'; Expected = 2 }
        @{ Fact = 'devicePlatformsWithCompliance'; Expected = 2 }
        @{ Fact = 'reportOnlyOverThreshold'; Expected = 2 }
        @{ Fact = 'exclusionGroupsOverThreshold'; Expected = 1 }
        @{ Fact = 'trustedLocationMfaBypass'; Expected = 1 }
        @{ Fact = 'adminRolesWithoutSessionControls'; Expected = 11 }   # p-001: three of the fourteen roles, sign-in frequency 4h, non-persistent browser
        @{ Fact = 'tokenProtectionPolicies'; Expected = 0 }
        @{ Fact = 'microsoftManagedPolicies'; Expected = 0 }
        @{ Fact = 'microsoftManagedDisabled'; Expected = 0 }
        @{ Fact = 'breakGlassIdentified'; Expected = $true }
        @{ Fact = 'policiesMissingBreakGlass'; Expected = 1 }
        @{ Fact = 'policiesWithDeletedReferences'; Expected = 2 }
        @{ Fact = 'disabledOverThreshold'; Expected = 1 }
        @{ Fact = 'namingPatternConfigured'; Expected = $false }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Fact = $Fact; Expected = $Expected } {
            $script:F.facts[$Fact] | Should -Be $Expected
        }
    }

    It 'lists the affected objects behind the facts' {
        InModuleScope TenantKeep.Posture {
            $script:F.affected.exclusionGroupsOverThreshold.name | Should -Be @('CA-Exclude-MFA-Legacy')
            $script:F.affected.exclusionGroupsOverThreshold[0].detail | Should -Match '341 members, excluded from: CA-002.*CA-005'
            $script:F.affected.mfaAllUsersWithExtraExclusions.name | Should -Be @('CA-002-Users-Require MFA for all cloud apps')
            $script:F.affected.mfaAllUsersWithExtraExclusions[0].detail | Should -Match 'CA-Exclude-ServiceAccounts'
            $script:F.affected.adminRolesWithoutPhishingResistant.name | Should -Contain 'Conditional Access Administrator'
            $script:F.affected.adminRolesWithoutPhishingResistant.name | Should -Not -Contain 'Global Administrator'
            @($script:F.affected.policiesMissingBreakGlass.name) | Should -Be @('Block legacy authentication') -Because 'CA-007 is for a user action, which is not a sign-in'
            $script:F.affected.trustedLocationMfaBypass[0].detail | Should -Match 'All trusted locations'
            $script:F.notEvaluated.ContainsKey('CA-015') | Should -BeFalse -Because 'without a pattern the names themselves are judged'
            $script:F.facts.namingConventionDetected | Should -BeFalse -Because 'six of eight sample names are structured, below eight in ten'
            $script:F.facts.namingNonConforming | Should -Be 2
        }
    }

    It 'honours thresholds, the profile break-glass list, platforms and a name pattern' {
        InModuleScope TenantKeep.Posture -Parameters @{ S = $script:Sample } {
            $p = Import-PostureProfile
            $p.breakGlass = @('breakglass01@contoso.example', 'breakglass02@contoso.example')
            $p.platforms = @('windows'); $p.licenses = @('P1', 'MDCA')
            $f = Get-PostureCaFact -Evidence $S -OrgProfile $p -Thresholds @{ maxExclusionGroupMembers = 500; reportOnlyMaxDays = 3650; namePattern = '^CA-\d{3}-' }
            $f.facts.exclusionGroupsOverThreshold | Should -Be 0
            $f.facts.reportOnlyOverThreshold | Should -Be 0
            $f.facts.devicePlatformsRequired | Should -Be 1
            $f.facts.namingPatternConfigured | Should -BeTrue
            $f.facts.namingNonConforming | Should -Be 2
            $f.notEvaluated.Count | Should -Be 0
            $f.facts.breakGlassIdentified | Should -BeTrue
        }
    }

    It 'reports unavailable for a folder without a snapshot' {
        InModuleScope TenantKeep.Posture -Parameters @{ R = $script:Root } {
            $f = Get-PostureCaFact -Evidence $R
            $f.available | Should -BeFalse
            $f.reason | Should -Match 'No Conditional Access snapshot'
        }
    }
}

Describe 'Invoke-PostureChecks on the sample snapshot (shipped catalog)' {
    BeforeAll {
        $script:Run = Invoke-PostureChecks -Evidence $script:Sample -Domain ca -OutputPath $script:Root -PassThru
        $script:By = @{}; foreach ($r in $script:Run.results) { $script:By[$r.id] = $r }
    }

    It 'evaluates all 40 CA checks against the shipped catalog version' {
        $script:Run.results.Count | Should -Be 40
        $script:Run.catalogVersion | Should -Match '^\d{4}\.'
        Join-Path $script:Root 'checks.json' | Should -Exist
    }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'CA-001'; Status = 'pass' }
        @{ Id = 'CA-002'; Status = 'fail' }
        @{ Id = 'CA-003'; Status = 'fail' }
        @{ Id = 'CA-004'; Status = 'fail' }
        @{ Id = 'CA-005'; Status = 'pass' }
        @{ Id = 'CA-006'; Status = 'fail' }
        @{ Id = 'CA-007'; Status = 'fail' }
        @{ Id = 'CA-008'; Status = 'fail' }
        @{ Id = 'CA-009'; Status = 'fail' }   # p-001 holds three of the fourteen administrator roles
        @{ Id = 'CA-010'; Status = 'fail' }
        @{ Id = 'CA-011'; Status = 'pass' }
        @{ Id = 'CA-012'; Status = 'fail' }
        @{ Id = 'CA-013'; Status = 'fail' }
        @{ Id = 'CA-014'; Status = 'fail' }
        @{ Id = 'CA-015'; Status = 'fail' }
        @{ Id = 'CA-017'; Status = 'pass' }   # p-007 blocks registration away from trusted locations
        @{ Id = 'CA-018'; Status = 'fail' }   # no policy blocks authentication transfer
        @{ Id = 'CA-019'; Status = 'pass' }
        @{ Id = 'CA-020'; Status = 'pass' }
        @{ Id = 'CA-021'; Status = 'fail' }
        @{ Id = 'CA-022'; Status = 'fail' }   # p-005's device filter is about ownership, not compliance
        @{ Id = 'CA-023'; Status = 'fail' }
        @{ Id = 'CA-024'; Status = 'pass' }   # p-007 names a user action, which is a target
        @{ Id = 'CA-032'; Status = 'fail' }   # p-001 asks phishing-resistant MFA of three admin roles, not of everyone
        @{ Id = 'CA-035'; Status = 'fail' }   # p-005 asks for a compliant device for Office 365 on Windows and macOS only
    ) {
        $script:By[$Id].status | Should -Be $Status
    }

    It 'carries affected objects and the evidence list' {
        $script:By['CA-007'].affectedCount | Should -Be 1
        $script:By['CA-007'].affected[0].name | Should -Be 'CA-Exclude-MFA-Legacy'
        $script:By['CA-003'].affectedCount | Should -Be 11
        $script:By['CA-015'].affectedCount | Should -Be 2
        $script:By['CA-001'].evidence | Should -Contain 'group-scope.json'
    }

    It 'accepts the oversized group through an object-level exception' {
        $ex = Join-Path $script:Root 'exceptions.json'
        @(@{ check = 'CA-007'; object = 'CA-Exclude-MFA-Legacy'; justification = 'Legacy app, decommission 2027'; owner = 'J. Smith'; approver = 'CISO'; expires = '2027-03-31' }) | ConvertTo-Json | Set-Content $ex
        $r = Invoke-PostureChecks -Evidence $script:Sample -Domain ca -Exceptions $ex -OutputPath (Join-Path $script:Root 'ex') -PassThru
        ($r.results | Where-Object id -eq 'CA-007').status | Should -Be 'acceptedRisk'
    }
}

Describe 'A policy that does not say when it was last changed (CA-006, CA-014)' {
    # How long a policy has been in report-only, or off, is counted from its last change. In the sample (read on
    # 2026-10-13) p-004 and p-008 are in report-only and p-006 is off, all three past the 90 days.
    BeforeAll {
        $script:Undated = {
            param([string] $Name, [scriptblock] $Change)
            $dir = Join-Path $script:Root "undated-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            foreach ($p in $list) { & $Change $p }
            ConvertTo-Json -InputObject $list -Depth 20 | Set-Content -LiteralPath $file
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $by = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $dir -Domain ca -OutputPath $dir -PassThru).results) { $by[$r.id] = $r }
            $by
        }
    }

    It 'has no answer when the date is <Case>' -ForEach @(
        @{ Case = 'gone'; Change = { param($p) $p.Remove('modifiedDateTime') } }
        @{ Case = 'gone, and the creation date with it'; Change = { param($p) $p.Remove('modifiedDateTime'); $p.Remove('createdDateTime') } }
        @{ Case = 'empty, and the creation date gone'; Change = { param($p) $p['modifiedDateTime'] = $null; $p.Remove('createdDateTime') } }
        @{ Case = 'empty, and the creation date too'; Change = { param($p) $p['modifiedDateTime'] = $null; $p['createdDateTime'] = $null } }
    ) {
        $by = & $script:Undated "all-$($Case -replace '\W', '-')" $Change
        $by['CA-006'].status | Should -Be 'notEvaluated'
        $by['CA-006'].reason | Should -Match '2 policies in report-only in policies\.json do not say when they were last changed \(modifiedDateTime\).*Sign-in risk: require MFA'
        $by['CA-014'].status | Should -Be 'notEvaluated'
        $by['CA-014'].reason | Should -Match '1 disabled policy in policies\.json does not say when it was last changed \(modifiedDateTime\).*CA-006-WorkloadIDs'
    }

    It 'counts from the creation date when the date is sent empty, which is a policy nobody changed since' {
        $by = & $script:Undated 'null' { param($p) $p['modifiedDateTime'] = $null }
        $by['CA-006'].status | Should -Be 'fail'
        @($by['CA-006'].affected.name | Sort-Object) | Should -Be @('CA-004-Guests-Require MFA and limit apps', 'Sign-in risk: require MFA (report-only pilot)')
        $by['CA-014'].status | Should -Be 'fail'
        @($by['CA-014'].affected.name) | Should -Be @('CA-006-WorkloadIDs-Block from untrusted locations')
        foreach ($id in 'CA-006', 'CA-014') { $by[$id].judgedOnPart | Should -BeNullOrEmpty -Because "$id knows how old each policy is" }
        # One dated and one sent empty: both are named.
        $by = & $script:Undated 'null-one' { param($p) if ($p['id'] -eq 'p-004') { $p['modifiedDateTime'] = $null } }
        $by['CA-006'].affectedCount | Should -Be 2
        $by = & $script:Undated 'null-young' { param($p) if ($p['state'] -ne 'enabled') { $p['modifiedDateTime'] = $null; $p['createdDateTime'] = '2026-09-20T09:00:00Z' } }
        foreach ($id in 'CA-006', 'CA-014') { $by[$id].status | Should -Be 'pass' -Because $id }
    }

    It 'keeps a fail found on a policy that says, and says what it was judged on' {
        $by = & $script:Undated 'one' { param($p) if ($p['id'] -eq 'p-004') { $p.Remove('modifiedDateTime') } }
        $by['CA-006'].status | Should -Be 'fail'
        @($by['CA-006'].affected.name) | Should -Be @('Sign-in risk: require MFA (report-only pilot)')
        $by['CA-006'].judgedOnPart | Should -Match '1 policy in report-only in policies\.json does not say when it was last changed \(modifiedDateTime\): CA-004-Guests'
        $by['CA-014'].status | Should -Be 'fail'
        $by['CA-014'].judgedOnPart | Should -BeNullOrEmpty -Because 'the disabled policy says when it was changed'
    }

    It 'has no answer, not a pass, when every policy that says is under the limit' {
        $by = & $script:Undated 'rest' { param($p) if ($p['id'] -eq 'p-004') { $p.Remove('modifiedDateTime') } elseif ($p['id'] -eq 'p-008') { $p['modifiedDateTime'] = '2026-10-01T09:00:00Z' } }
        $by['CA-006'].status | Should -Be 'notEvaluated'
    }

    It 'passes a policy without the date that was created within the limit' {
        # Changed after it was created, or not at all: it cannot have been in its state longer than it exists.
        $by = & $script:Undated 'young' { param($p) if ($p['state'] -ne 'enabled') { $p.Remove('modifiedDateTime'); $p['createdDateTime'] = '2026-09-20T09:00:00Z' } }
        foreach ($id in 'CA-006', 'CA-014') { $by[$id].status | Should -Be 'pass' -Because $id }
    }

    It 'asks nothing of a policy that is on' {
        $by = & $script:Undated 'on' { param($p) if ($p['state'] -eq 'enabled') { $p.Remove('modifiedDateTime') } else { $p['modifiedDateTime'] = '2026-10-01T09:00:00Z' } }
        foreach ($id in 'CA-006', 'CA-014') { $by[$id].status | Should -Be 'pass' -Because $id }
    }
}

Describe 'The readings CISA''s baseline sets through thresholds' {
    # The sample snapshot with one more policy, so that each reading has a policy that one setting moves in or out.
    BeforeAll {
        $script:Policy = {
            param([string] $Name, [scriptblock] $Change)
            $dir = Join-Path $script:Root "cisa-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -NoEnumerate)
            $p = [ordered]@{
                id = "p-$Name"; displayName = "Test $Name"; state = 'enabled'; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'
                conditions = [ordered]@{ users = [ordered]@{ includeUsers = @('All'); excludeUsers = @(); includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }; applications = [ordered]@{ includeApplications = @('All'); excludeApplications = @(); includeUserActions = @() }; clientAppTypes = @('all'); platforms = $null; locations = $null; signInRiskLevels = @(); userRiskLevels = @() }
                grantControls = [ordered]@{ operator = 'OR'; builtInControls = @('block'); customAuthenticationFactors = @(); termsOfUse = @() }
                sessionControls = $null
            }
            & $Change $p
            ConvertTo-Json -InputObject @($list + @($p)) -Depth 20 | Set-Content -LiteralPath $file
            $dir
        }
        $script:CaFacts = { param([string] $Dir, [hashtable] $Thresholds) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds } { Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds $T } }
    }

    It 'CA-004 counts a high-risk block for everyone under blockHigh, and not a password change, an MFA prompt or a combined policy' {
        $block = & $script:Policy 'risk-block' { param($p) $p.conditions.userRiskLevels = @('high') }
        $change = & $script:Policy 'risk-change' { param($p) $p.conditions.userRiskLevels = @('high'); $p.grantControls.builtInControls = @('mfa', 'passwordChange'); $p.grantControls.operator = 'AND' }
        $both = & $script:Policy 'risk-both' { param($p) $p.conditions.userRiskLevels = @('high'); $p.conditions.signInRiskLevels = @('high') }
        $medium = & $script:Policy 'risk-medium' { param($p) $p.conditions.signInRiskLevels = @('medium') }
        (& $script:CaFacts $block @{ riskPolicyControl = 'blockHigh' }).facts.userRiskPolicies | Should -Be 1
        (& $script:CaFacts $change @{}).facts.userRiskPolicies | Should -Be 1 -Because 'the standard reading counts a password change'
        (& $script:CaFacts $change @{ riskPolicyControl = 'blockHigh' }).facts.userRiskPolicies | Should -Be 0
        $f = & $script:CaFacts $both @{ riskPolicyControl = 'blockHigh' }
        $f.facts.userRiskPolicies | Should -Be 0 -Because 'a policy with both conditions acts only when both are met'
        $f.facts.signInRiskPolicies | Should -Be 0
        (& $script:CaFacts $medium @{}).facts.signInRiskPolicies | Should -Be 0 -Because 'the standard reading asks for the high level (Zero Trust 21799)'
        (& $script:CaFacts $medium @{ riskPolicyControl = 'blockHigh' }).facts.signInRiskPolicies | Should -Be 0
    }

    It 'CA-003 adds Hybrid Identity Administrator under microsoftAndCisa' {
        $dir = & $script:Policy 'roles' { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeRoles = @('194ae4cb-b126-40b2-bd5b-6091b380977d') }
        (& $script:CaFacts $dir @{}).facts.adminRolesTotal | Should -Be 14
        $f = & $script:CaFacts $dir @{ adminRoleList = 'microsoftAndCisa' }
        $f.facts.adminRolesTotal | Should -Be 15
        $f.affected.adminRolesWithoutPhishingResistant.name | Should -Contain 'Hybrid Identity Administrator'
    }

    It 'CA-005 asks for every cloud app on every platform under allAppsAllPlatforms' {
        $f = & $script:CaFacts $script:Sample @{ compliantDeviceScope = 'allAppsAllPlatforms' }
        $f.facts.devicePlatformsRequired | Should -Be 1
        $f.facts.devicePlatformsWithCompliance | Should -Be 0 -Because 'p-005 asks for a compliant device for Office 365 on Windows and macOS'
        $all = & $script:Policy 'device-all' { param($p) $p.grantControls.builtInControls = @('compliantDevice', 'domainJoinedDevice') }
        (& $script:CaFacts $all @{ compliantDeviceScope = 'allAppsAllPlatforms' }).facts.devicePlatformsWithCompliance | Should -Be 1
    }

    It 'CA-032 counts a phishing-resistant policy for everyone with nobody left out but break-glass' {
        $strength = { param($p) $p.grantControls.builtInControls = @(); $p.grantControls['authenticationStrength'] = [ordered]@{ id = '00000000-0000-0000-0000-000000000004'; displayName = 'Phishing-resistant MFA' } }
        $dir = & $script:Policy 'phish-all' $strength
        (& $script:CaFacts $dir @{}).facts.phishingResistantAllUsersPolicies | Should -Be 1
        $dir = & $script:Policy 'phish-group' { param($p) & $strength $p; $p.conditions.users.excludeGroups = @('22222222-2222-2222-2222-222222222201') }
        $f = & $script:CaFacts $dir @{}
        $f.facts.phishingResistantAllUsersPolicies | Should -Be 0
        $f.affected.phishingResistantAllUsersWithExclusions[0].detail | Should -Match 'excludes more than break-glass: CA-Exclude-ServiceAccounts'
        $f.facts.adminRolesPhishingResistant | Should -Be 3 -Because 'p-001''s three roles; the new policy leaves out a group, and an administrator can be in it'
    }
}

Describe 'CA-001: both legacy client types blocked for all users and all cloud apps' {
    # The sample's p-003 blocks Exchange ActiveSync and Other clients for everyone on every app. Each change below
    # leaves part of legacy authentication open, which Maester's MT.1009 and MT.1010 fail.
    BeforeAll {
        $script:Legacy = {
            param([string] $Name, [scriptblock] $Change)
            $dir = Join-Path $script:Root "legacy-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            & $Change @($list | Where-Object { $_.id -eq 'p-003' })[0]
            ConvertTo-Json -InputObject $list -Depth 20 | Set-Content -LiteralPath $file
            InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} }
        }
    }

    It 'names the legacy client type that no policy blocks' {
        $f = & $script:Legacy 'eas-only' { param($p) $p.conditions.clientAppTypes = @('exchangeActiveSync') }
        $f.facts.legacyAuthBlockPolicies | Should -Be 1
        $f.facts.legacyAuthClientTypesOpen | Should -Be 1
        @($f.affected.legacyAuthGaps.name) | Should -Be @('Other clients')
        $f = & $script:Legacy 'other-only' { param($p) $p.conditions.clientAppTypes = @('other') }
        @($f.affected.legacyAuthGaps.name) | Should -Be @('Exchange ActiveSync clients')
    }

    It 'does not count a block on some apps only' {
        $f = & $script:Legacy 'office-only' { param($p) $p.conditions.applications.includeApplications = @('Office365') }
        $f.facts.legacyAuthBlockPolicies | Should -Be 0
        $f.facts.legacyAuthClientTypesOpen | Should -Be 2
    }

    It 'counts nothing open on the sample, where one policy blocks both' {
        InModuleScope TenantKeep.Posture {
            $script:F.facts.legacyAuthClientTypesOpen | Should -Be 0
            @($script:F.affected.legacyAuthGaps) | Should -BeNullOrEmpty
        }
    }
}

Describe 'Policies held to the shape Microsoft''s Zero Trust Assessment reads' {
    # The sample snapshot with one more policy, as Graph sends it. Each case moves one setting that Microsoft's test
    # (release 3.1.0) reads, so the fact counts the policy or does not.
    BeforeAll {
        $script:Shaped = {
            param([string] $Name, [hashtable] $Conditions, [hashtable] $Grant, [hashtable] $Session, [string] $State = 'enabled', [hashtable] $Thresholds = @{})
            $dir = Join-Path $script:Root "zt-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            $p = [ordered]@{ id = "p-zt-$Name"; displayName = "Test $Name"; state = $State; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'; conditions = $Conditions; grantControls = $Grant; sessionControls = $Session }
            ConvertTo-Json -InputObject @($list + @($p)) -Depth 20 | Set-Content -LiteralPath $file
            InModuleScope TenantKeep.Posture -Parameters @{ D = $dir; T = $Thresholds } { Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds $T }
        }
        $script:Exo = '00000002-0000-0ff1-ce00-000000000000'
        $script:Spo = '00000003-0000-0ff1-ce00-000000000000'
        $script:Token = {
            param([string] $Name, [scriptblock] $Change, [string] $State = 'enabled')
            $c = @{ users = @{ includeUsers = @('All'); excludeUsers = @(); includeGroups = @(); excludeGroups = @() }; applications = @{ includeApplications = @($script:Exo, $script:Spo, 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe') }; clientAppTypes = @('mobileAppsAndDesktopClients'); platforms = @{ includePlatforms = @('windows') } }
            if ($Change) { & $Change $c }
            & $script:Shaped "token-$Name" $c $null @{ secureSignInSession = @{ isEnabled = $true } } $State
        }
        $script:Device = {
            param([string] $Name, [hashtable[]] $Platforms, [hashtable] $Grant, [string[]] $Apps = @('All'))
            $dir = Join-Path $script:Root "zt-device-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            $n = 0
            $added = foreach ($platform in $Platforms) {
                $n++
                [ordered]@{ id = "p-zt-device-$Name-$n"; displayName = "Test device $Name $n"; state = 'enabled'; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'
                    conditions = @{ users = @{ includeUsers = @('All'); excludeUsers = @() }; applications = @{ includeApplications = $Apps }; clientAppTypes = @('all'); platforms = $platform }
                    grantControls = $Grant; sessionControls = $null
                }
            }
            ConvertTo-Json -InputObject @($list + @($added)) -Depth 20 | Set-Content -LiteralPath $file
            InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} }
        }
    }

    It 'CA-010 counts token protection for all users on Windows desktop apps, for Exchange Online and SharePoint Online' {
        (& $script:Token 'microsoft').facts.tokenProtectionPolicies | Should -Be 1
        (& $script:Token 'trial' $null 'enabledForReportingButNotEnforced').facts.tokenProtectionPolicies | Should -Be 0 -Because 'a policy in report-only binds no token'
    }

    It 'CA-010 does not count token protection set up another way (<Case>)' -ForEach @(
        @{ Case = 'every resource'; Change = { param($c) $c.applications.includeApplications = @('All') } }
        @{ Case = 'Exchange Online alone'; Change = { param($c) $c.applications.includeApplications = @('00000002-0000-0ff1-ce00-000000000000') } }
        @{ Case = 'every client app'; Change = { param($c) $c.clientAppTypes = @('all') } }
        @{ Case = 'browsers too'; Change = { param($c) $c.clientAppTypes = @('browser', 'mobileAppsAndDesktopClients') } }
        @{ Case = 'macOS beside Windows'; Change = { param($c) $c.platforms.includePlatforms = @('windows', 'macOS') } }
        @{ Case = 'no platform condition'; Change = { param($c) $c.platforms = $null } }
        @{ Case = 'a group of users'; Change = { param($c) $c.users.includeUsers = @(); $c.users.includeGroups = @('22222222-2222-2222-2222-222222222201') } }
        @{ Case = 'two users'; Change = { param($c) $c.users.includeUsers = @('11111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111112') } }
    ) {
        $f = & $script:Token ($Case -replace '\W', '-') $Change
        $f.facts.tokenProtectionPolicies | Should -Be 0
        @($f.affected.tokenProtectionNotCounted.name) | Should -Contain "Test token-$($Case -replace '\W', '-')"
    }

    It 'CA-010 says a policy with no platform condition names none' {
        $f = & $script:Token 'unplatformed' { param($c) $c.platforms = $null }
        @($f.affected.tokenProtectionNotCounted)[0].detail | Should -Match 'names no device platform'
        @($f.affected.tokenProtectionNotCounted)[0].detail | Should -Not -Match 'other than Windows'
    }

    It 'CA-010 says a policy for all resources names all of them, not the two the guide names' {
        $f = & $script:Token 'all-resources' { param($c) $c.applications.includeApplications = @('All') }
        @($f.affected.tokenProtectionNotCounted)[0].detail | Should -Match 'names all resources, not Exchange Online and SharePoint Online'
        $f = & $script:Token 'exchange-alone' { param($c) $c.applications.includeApplications = @('00000002-0000-0ff1-ce00-000000000000') }
        @($f.affected.tokenProtectionNotCounted)[0].detail | Should -Match 'does not name Exchange Online and SharePoint Online'
    }

    It 'CA-010 passes with nothing affected beside a policy for Apple devices, and lists no Apple policy when it fails' {
        $windows = [ordered]@{ id = 'p-zt-tp-windows'; displayName = 'Token protection: Windows'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @($script:Exo, $script:Spo) }; clientAppTypes = @('mobileAppsAndDesktopClients'); platforms = @{ includePlatforms = @('windows') } }; grantControls = $null; sessionControls = @{ secureSignInSession = @{ isEnabled = $true } } }
        $apple = [ordered]@{ id = 'p-zt-tp-apple'; displayName = 'Token protection: Apple'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @($script:Exo, $script:Spo) }; clientAppTypes = @('mobileAppsAndDesktopClients'); platforms = @{ includePlatforms = @('iOS', 'macOS') } }; grantControls = $null; sessionControls = @{ secureSignInSession = @{ isEnabled = $true } } }
        $judge = {
            param([string] $Name, [object[]] $Add)
            $dir = Join-Path $script:Root "zt-tp-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            $file = Join-Path $dir 'policies.json'
            $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
            ConvertTo-Json -InputObject @($list + $Add) -Depth 20 | Set-Content -LiteralPath $file
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $run = Invoke-PostureChecks -Evidence $dir -Domain ca -OutputPath (Join-Path $script:Root "zt-tp-$Name-out") -PassThru
            @($run.results | Where-Object { $_.id -eq 'CA-010' })[0]
        }
        $both = & $judge 'both' @($windows, $apple)
        $both.status | Should -Be 'pass'
        @($both.affected | Where-Object { $_ }) | Should -BeNullOrEmpty -Because 'a check that passes names nothing to fix, and the Apple policy is the one the remediation asks for'
        $windows.conditions.users.includeUsers = @('11111111-1111-1111-1111-111111111111')
        $pilot = & $judge 'pilot' @($windows, $apple)
        $pilot.status | Should -Be 'fail'
        @($pilot.affected.name) | Should -Be @('Token protection: Windows') -Because 'the Apple policy is outside the check'
        @($pilot.affected)[0].detail | Should -Match 'is not for all users'
    }

    It 'CA-018 counts a block on authentication transfer only for all users and all resources' {
        $flows = @{ transferMethods = 'authenticationTransfer' }
        $block = @{ operator = 'OR'; builtInControls = @('block') }
        (& $script:Shaped 'transfer-all' @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') }; authenticationFlows = $flows } $block $null).facts.authTransferBlockPolicies | Should -Be 1
        (& $script:Shaped 'transfer-office' @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('Office365') }; authenticationFlows = $flows } $block $null).facts.authTransferBlockPolicies | Should -Be 0 -Because 'a block on some resources leaves the others open to it'
    }

    It 'CA-035 counts a compliant or hybrid joined device required of all users for all resources on every platform' {
        $either = @{ operator = 'OR'; builtInControls = @('compliantDevice', 'domainJoinedDevice') }
        $f = & $script:Device 'everywhere' @($null) $either
        $f.facts.managedDevicePlatformsRequired | Should -Be 4
        $f.facts.managedDevicePlatformsCovered | Should -Be 4
        $f = & $script:Device 'all-platforms' @(@{ includePlatforms = @('all'); excludePlatforms = @('linux') }) @{ operator = 'OR'; builtInControls = @('compliantDevice') }
        $f.facts.managedDevicePlatformsCovered | Should -Be 4 -Because 'Linux is not among the four platforms judged'
        $f = & $script:Device 'by-platform' @(@{ includePlatforms = @('windows', 'macOS') }, @{ includePlatforms = @('iOS', 'android') }) @{ operator = 'OR'; builtInControls = @('compliantDevice') }
        $f.facts.managedDevicePlatformsCovered | Should -Be 4 -Because 'two policies can share the platforms'
        (& $script:Device 'with-mfa' @($null) @{ operator = 'AND'; builtInControls = @('compliantDevice', 'mfa') }).facts.managedDevicePlatformsCovered | Should -Be 4
    }

    It 'CA-035 names the policies that fall short, and the platforms left open' {
        $f = & $script:Device 'office' @($null) @{ operator = 'OR'; builtInControls = @('compliantDevice') } @('Office365')
        $f.facts.managedDevicePlatformsCovered | Should -Be 0 -Because 'a policy for Office 365 leaves the other resources open'
        $f = & $script:Device 'or-mfa' @($null) @{ operator = 'OR'; builtInControls = @('compliantDevice', 'mfa') }
        $f.facts.managedDevicePlatformsCovered | Should -Be 0 -Because 'MFA alone lets an unmanaged device in'
        $short = @($f.affected.managedDevicePoliciesShort | Where-Object { $_.name -eq 'Test device or-mfa 1' })
        $short[0].detail | Should -Match 'offers the device beside a control that lets an unmanaged device in; still open: Windows, macOS, iOS, Android'
        $f = & $script:Device 'no-ios' @(@{ includePlatforms = @('all'); excludePlatforms = @('iOS') }) @{ operator = 'OR'; builtInControls = @('compliantDevice') }
        $f.facts.managedDevicePlatformsCovered | Should -Be 3
        @($f.affected.managedDevicePoliciesShort.name) | Should -Be @('CA-005-Users-Require compliant device for Windows and macOS', 'Test device no-ios 1') -Because 'the policies that ask for a managed device and fall short are named, the sample''s Office 365 one too'
        @($f.affected.managedDevicePoliciesShort | Where-Object { $_.name -eq 'Test device no-ios 1' })[0].detail | Should -Match 'on some platforms only; still open: iOS$'
        @($f.affected.managedDevicePoliciesShort | Where-Object { $_.name -like 'CA-005*' })[0].detail | Should -Match 'is not for all resources'
        $f = & $script:Device 'windows' @(@{ includePlatforms = @('windows') }) @{ operator = 'OR'; builtInControls = @('compliantDevice') }
        @($f.affected.managedDevicePoliciesShort | Where-Object { $_.name -eq 'Test device windows 1' })[0].detail | Should -Match 'still open: macOS, iOS, Android$'
        $f = & $script:Device 'everywhere-pass' @($null) @{ operator = 'OR'; builtInControls = @('compliantDevice') }
        @($f.affected.managedDevicePoliciesShort) | Should -BeNullOrEmpty -Because 'nothing is open, so nothing falls short'
    }

    It 'CA-035 has no answer when the grant''s operator is not in the snapshot and it would decide' {
        $f = & $script:Device 'unsaid' @($null) @{ builtInControls = @('compliantDevice', 'mfa') }
        $f.facts.managedDevicePlatformsCovered | Should -BeNullOrEmpty
        $f.notEvaluated['CA-035'] | Should -Match 'operator'
    }

    # Before 2026-12-09 the reasons said "policy(ies)" whatever the count.
    It 'CA-035 says one policy or two, with the verb that agrees' {
        $unsaid = @{ builtInControls = @('compliantDevice', 'mfa') }
        (& $script:Device 'one-unsaid' @($null) $unsaid).notEvaluated['CA-035'] | Should -Match '^1 enabled policy for all users and all resources asks for a managed device'
        (& $script:Device 'two-unsaid' @(@{ includePlatforms = @('windows', 'macOS') }, @{ includePlatforms = @('iOS', 'android') }) $unsaid).notEvaluated['CA-035'] | Should -Match '^2 enabled policies for all users and all resources ask for a managed device'
    }
}

Describe 'An excluded group whose members could not be read' {
    BeforeAll {
        # Export-PostureCaSnapshot keeps a group whose member read failed, marked error, with no count.
        $script:Unread = {
            param([string] $Name, [string[]] $Groups)
            $snap = Join-Path $script:Root $Name
            Copy-Item -Path $script:Sample -Destination $snap -Recurse
            $scope = @(Get-Content -Raw (Join-Path $snap 'group-scope.json') | ConvertFrom-Json -AsHashtable)
            foreach ($g in $scope) { if ($g.groupId -in $Groups) { $g.memberCount = $null; $g.memberHash = $null; $g.error = $true } }
            ConvertTo-Json -InputObject $scope -Depth 5 | Set-Content (Join-Path $snap 'group-scope.json')
            $run = Invoke-PostureChecks -Evidence $snap -Domain ca -OutputPath (Join-Path $script:Root "$Name-out") -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }; $by
        }
    }

    It 'is not under the threshold: a check that only it could fail has no answer' {
        # 203 is the one group the legacy block excludes; 202 is the group over the threshold.
        $by = & $script:Unread 'unread-both' @('22222222-2222-2222-2222-222222222203', '22222222-2222-2222-2222-222222222202')
        $by['CA-001'].status | Should -Be 'notEvaluated' -Because 'the only legacy block excludes a group of unknown size'
        $by['CA-001'].reason | Should -Match 'blocked by 1 policy that excludes a group whose members could not be read \(CA-Exclude-LegacyAuth-Printers\)'
        $by['CA-007'].status | Should -Be 'notEvaluated' -Because 'no group read is over the threshold, and two were not read'
        $by['CA-007'].reason | Should -Match '^No excluded group over the threshold among those whose members were read, but the members of 2 could not be read'
    }

    It 'leaves a group over the threshold that was read a finding, judged on part of the groups' {
        $by = & $script:Unread 'unread-one' @('22222222-2222-2222-2222-222222222203')
        $by['CA-007'].status | Should -Be 'fail'
        $by['CA-007'].affected[0].name | Should -Be 'CA-Exclude-MFA-Legacy'
        $by['CA-007'].judgedOnPart | Should -Match 'the members of 1 could not be read: CA-Exclude-LegacyAuth-Printers'
    }
}

Describe 'Multifactor authentication for device registration asked by Conditional Access (CA-036)' {
    # Microsoft's Zero Trust Assessment (21872): an enabled policy on the user action Register or join devices asks for
    # MFA, and the device setting that requires it is off, or Microsoft says the policy is not properly enforced, which
    # is Maester's MT.1061.
    BeforeAll {
        $script:Registration = {
            param([string] $Name, [string] $Mfa, [string] $State = 'enabled', [switch] $NoPolicy, [switch] $NoFile, [scriptblock] $Edit)
            $dir = Join-Path $script:Root "devreg-$Name"
            Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
            if (-not $NoPolicy) {
                $file = Join-Path $dir 'policies.json'
                $list = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -NoEnumerate)
                $p = [ordered]@{
                    id = "p-devreg-$Name"; displayName = 'Require MFA to register or join devices'; state = $State; createdDateTime = '2026-06-01T09:00:00Z'; modifiedDateTime = '2026-06-01T09:00:00Z'
                    conditions = [ordered]@{ users = [ordered]@{ includeUsers = @('All'); excludeUsers = @(); includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }; applications = [ordered]@{ includeApplications = @(); excludeApplications = @(); includeUserActions = @('urn:user:registerdevice') }; clientAppTypes = @('all'); platforms = $null; locations = $null; signInRiskLevels = @(); userRiskLevels = @() }
                    grantControls = [ordered]@{ operator = 'OR'; builtInControls = @('mfa'); customAuthenticationFactors = @(); termsOfUse = @() }
                    sessionControls = $null
                }
                if ($Edit) { & $Edit $p }
                ConvertTo-Json -InputObject @($list + @($p)) -Depth 20 | Set-Content -LiteralPath $file
            }
            if (-not $NoFile) {
                $reg = @{ id = 'deviceRegistrationPolicy'; azureADJoin = @{ allowedToJoin = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } } }
                if ($Mfa) { $reg.multiFactorAuthConfiguration = $Mfa }
                ConvertTo-Json -InputObject $reg -Depth 10 | Set-Content -LiteralPath (Join-Path $dir '02-device-registration-policy.json')
            }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $r = Invoke-PostureChecks -Evidence $dir -Domain ca -OutputPath (Join-Path $dir 'out') -PassThru
            @($r.results | Where-Object { $_.id -eq 'CA-036' })[0]
        }
    }

    It 'fails when the device setting requires MFA and an enabled policy targets registering devices' {
        $r = & $script:Registration 'both' 'required'
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'passes when only the policy asks for MFA' {
        $r = & $script:Registration 'ca-only' 'notRequired'
        $r.status | Should -Be 'pass' -Because $r.reason
        $r = & $script:Registration 'strength' 'notRequired' -Edit { param($p) $p.grantControls.builtInControls = @(); $p.grantControls.authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000002'; displayName = 'Multifactor authentication' } }
        $r.status | Should -Be 'pass' -Because $r.reason
        $r = & $script:Registration 'break-glass' 'notRequired' -Edit { param($p) $p.conditions.users.excludeUsers = @('11111111-1111-1111-1111-111111111111') }
        $r.status | Should -Be 'pass' -Because 'Microsoft''s page leaves the emergency accounts out'
    }

    It 'fails when <What>' -ForEach @(
        @{ What = 'only the device setting asks for MFA'; Name = 'setting-only'; Mfa = 'required'; State = 'enabled'; NoPolicy = $true; Edit = $null }
        @{ What = 'nothing asks for MFA'; Name = 'neither'; Mfa = 'notRequired'; State = 'enabled'; NoPolicy = $true; Edit = $null }
        @{ What = 'the policy is only in report-only'; Name = 'report-only'; Mfa = 'notRequired'; State = 'enabledForReportingButNotEnforced'; NoPolicy = $false; Edit = $null }
        @{ What = 'the policy asks for terms of use alone'; Name = 'terms'; Mfa = 'notRequired'; State = 'enabled'; NoPolicy = $false; Edit = { param($p) $p.grantControls.builtInControls = @(); $p.grantControls.termsOfUse = @('tou-1') } }
        @{ What = 'the policy is for a pilot group'; Name = 'pilot'; Mfa = 'notRequired'; State = 'enabled'; NoPolicy = $false; Edit = { param($p) $p.conditions.users.includeUsers = @(); $p.conditions.users.includeGroups = @('g-pilot') } }
        @{ What = 'the policy leaves out the trusted locations'; Name = 'trusted'; Mfa = 'notRequired'; State = 'enabled'; NoPolicy = $false; Edit = { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } } }
    ) {
        $r = & $script:Registration $Name $Mfa $State -NoPolicy:$NoPolicy -Edit $Edit
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'has no answer when the grant operator that decides is not in the snapshot' {
        $r = & $script:Registration 'operator' 'notRequired' -Edit { param($p) $p.grantControls.operator = $null; $p.grantControls.termsOfUse = @('tou-1') }
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'has no answer when the device registration policy was not collected, or does not say whether it requires MFA' {
        $r = & $script:Registration 'no-file' 'required' -NoFile
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match '02-device-registration-policy'
        $r = & $script:Registration 'no-mfa-value' ''
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }
}

Describe 'A policy in a state TenantKeep does not know' {
    It 'gives a check whose answer turns on it no answer with the cause caPolicyState, for the AI brief to ask about' {
        $dir = Join-Path $script:Root 'odd-state'
        Copy-Item -LiteralPath $script:Sample -Destination $dir -Recurse
        $file = Join-Path $dir 'policies.json'
        $policies = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 30)
        foreach ($p in $policies) { $p['state'] = 'enabledLaterThisYear' }
        ConvertTo-Json -InputObject $policies -Depth 30 | Set-Content -LiteralPath $file
        $alternatives = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { Clear-PostureEvidenceCache -Confirm:$false; (Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{}).alternatives }
        $alternatives.cause | Should -Be 'caPolicyState'
        $results = @((Invoke-PostureChecks -Evidence $dir -Domain ca -PassThru).results)
        $open = @($results | Where-Object { $_.status -eq 'notEvaluated' -and [string]$_.reason -match 'in a state TenantKeep does not know' })
        $open.Count | Should -BeGreaterThan 0
        @($open | Where-Object { $_.cause -ne 'caPolicyState' }).Count | Should -Be 0
    }
}
