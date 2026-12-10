# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Everyone who holds a role. A role is held directly, as eligible, or through a group; the assignments name the
# group and not its people. These tests hold every admin set to the same list (04-role-holders): an administrator
# who is only eligible, or only in a group, is counted, and a group nobody opened is never taken for "no one".
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-holders-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # A tenant that holds every licence: these folders have no subscription list, and the checks are judged on what
    # the role holders are, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }

    # A made-up tenant: two break-glass accounts and a group hold Global Administrator, Alice holds Exchange
    # Administrator, Erin is eligible for Global Administrator and nothing else. Tina and Tom are in the group.
    $script:People = [ordered]@{
        bg1   = @{ Id = 'u-bg1'; Upn = 'breakglass01@contoso.example'; Name = 'BreakGlass-01'; Methods = 'fido2'; Licenses = 0 }
        bg2   = @{ Id = 'u-bg2'; Upn = 'breakglass02@contoso.example'; Name = 'BreakGlass-02'; Methods = 'fido2'; Licenses = 0 }
        alice = @{ Id = 'u-alice'; Upn = 'alice.admin@contoso.example'; Name = 'Alice Admin'; Methods = 'passKeyDeviceBound'; Licenses = 0 }
        erin  = @{ Id = 'u-erin'; Upn = 'erin.eligible@contoso.example'; Name = 'Erin Eligible'; Methods = 'mobilePhone'; Licenses = 0 }
        tina  = @{ Id = 'u-tina'; Upn = 'tina.tier0@contoso.example'; Name = 'Tina Tier'; Methods = 'windowsHelloForBusiness'; Licenses = 1 }
        tom   = @{ Id = 'u-tom'; Upn = 'tom.tier0@contoso.example'; Name = 'Tom Tier'; Methods = 'mobilePhone'; Licenses = 0 }
    }
    $script:Group = @{ Id = 'g-tier0'; Name = 'SG-Tier0-Admins' }
    $script:Tenant = {
        param([string] $Name, [switch] $NoHolders, [string[]] $GroupsNotRead = @(), [string[]] $EligibleNotRead = @(), [hashtable] $Methods = @{}, [int] $ExtraGlobalAdmins = 0, [object[]] $GroupServicePrincipals = @(), [switch] $NoServicePrincipalRead, [switch] $ServicePrincipalsNotRead, [switch] $NoServicePrincipalList)
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        $p = $script:People; $g = $script:Group
        $assign = { param([string] $Role, [string] $Type, [hashtable] $Who, [string] $PrincipalType = 'user') [ordered]@{ Role = $Role; RoleDefinitionId = "r-$($Role -replace ' ', '')"; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = '/'; PrincipalType = $PrincipalType; PrincipalName = $Who.Name; PrincipalUpn = $Who.Upn; PrincipalSynced = $false; PrincipalId = $Who.Id } }
        $extra = @(1..[Math]::Max(1, $ExtraGlobalAdmins) | Where-Object { $_ -le $ExtraGlobalAdmins } | ForEach-Object { @{ Id = "u-x$_"; Upn = "extra$_@contoso.example"; Name = "Extra $_"; Methods = 'fido2'; Licenses = 0 } })
        $active = @(
            (& $assign 'Global Administrator' 'Assigned' $p.bg1), (& $assign 'Global Administrator' 'Assigned' $p.bg2)
            (& $assign 'Global Administrator' 'Assigned' @{ Id = $g.Id; Name = $g.Name; Upn = $null } 'group')
            (& $assign 'Exchange Administrator' 'Assigned' $p.alice)
        ) + @($extra | ForEach-Object { & $assign 'Global Administrator' 'Assigned' $_ })
        $eligible = @((& $assign 'Global Administrator' 'Eligible' $p.erin))
        & $script:Write $dir '04-role-assignments-active' $active
        & $script:Write $dir '04-role-assignments-pim-eligible' $eligible
        if (-not $NoHolders) {
            $row = { param($a, [hashtable] $Who, [string] $Held, [string] $Membership = '') [ordered]@{ UserId = $Who.Id; UserPrincipalName = $Who.Upn; DisplayName = $Who.Name; AccountEnabled = $true; Synced = $false; Role = $a.Role; RoleDefinitionId = $a.RoleDefinitionId; DirectoryScopeId = '/'; AssignmentType = $a.AssignmentType; Held = $Held; GroupId = $(if ($Membership) { $g.Id }); GroupName = $(if ($Membership) { $g.Name }); Membership = $Membership } }
            $opened = $g.Name -notin $GroupsNotRead
            $holders = @(foreach ($a in @($active) + @($eligible)) {
                    if ($a.PrincipalType -eq 'user') { & $row $a @{ Id = $a.PrincipalId; Upn = $a.PrincipalUpn; Name = $a.PrincipalName } $(if ($a.AssignmentType -eq 'Eligible') { 'Eligible' } else { 'Direct' }) }
                    elseif ($opened) { foreach ($who in $p.tina, $p.tom) { & $row $a $who 'Group' 'Member' } }
                })
            & $script:Write $dir '04-role-holders' $holders
            $summary = @{ Holders = @($holders | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique).Count; GroupsHoldingRoles = 1; GroupsRead = $(if ($opened) { 1 } else { 0 }); GroupsNotRead = @($GroupsNotRead); EligibleMembersNotRead = @($EligibleNotRead) }
            & $script:Write $dir '04-role-holders-summary' $summary
            # The service principals among the group's members, as the Role group service principals step writes them; a
            # collection from before that step has neither file. -ServicePrincipalsNotRead names the group as refused,
            # -NoServicePrincipalList leaves the list out of the summary.
            if (-not $NoServicePrincipalRead) {
                $refused = @(if ($ServicePrincipalsNotRead -or $g.Name -in $GroupsNotRead) { $g.Name })
                & $script:Write $dir '04-role-holders-service-principals' @(if (-not $refused) { $GroupServicePrincipals | ForEach-Object { [ordered]@{ ServicePrincipalId = $_.Id; AppId = "app-$($_.Id)"; DisplayName = $_.Name; AccountEnabled = $true; Role = 'Global Administrator'; RoleDefinitionId = 'r-GlobalAdministrator'; DirectoryScopeId = '/'; AssignmentType = 'Assigned'; Held = 'Group'; GroupId = $g.Id; GroupName = $g.Name } } })
                $spSummary = @{ GroupsHoldingRoles = 1; GroupsRead = 1 - $refused.Count }
                if (-not $NoServicePrincipalList) { $spSummary.ServicePrincipalGroupsNotRead = $refused }
                & $script:Write $dir '04-role-holders-service-principals-summary' $spSummary
            }
        }
        $everyone = @($p.get_Values()) + @($extra)
        & $script:Write $dir '05-auth-registration-admins' @($everyone | ForEach-Object { $m = $(if ($Methods.ContainsKey($_.Upn)) { $Methods[$_.Upn] } else { $_.Methods }); [ordered]@{ UserPrincipalName = $_.Upn; UserDisplayName = $_.Name; UserType = 'member'; IsAdmin = $false; IsMfaRegistered = $true; MethodsRegistered = $m } })
        & $script:Write $dir '06-users-admins' @($everyone | ForEach-Object { [ordered]@{ Id = $_.Id; UserPrincipalName = $_.Upn; DisplayName = $_.Name; AccountEnabled = $true; UserType = 'Member'; OnPremisesSyncEnabled = $false; LicenseCount = $_.Licenses } })
        & $script:Write $dir '06-users-breakglass-candidates' @($p.bg1, $p.bg2 | ForEach-Object { [ordered]@{ Id = $_.Id; UserPrincipalName = $_.Upn; DisplayName = $_.Name; AccountEnabled = $true; OnPremisesSyncEnabled = $false } })
        & $script:Write $dir '06-users-guests' @()
        & $script:Write $dir '06-users-summary' @{ Total = 40; Members = 40; Guests = 0 }
        $dir
    }
    $script:Checks = {
        param([string] $Dir)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $Dir -Domain auth, identity -ProfilePath $script:Licensed -PassThru
        $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
        @{ by = $by; auth = $run.domains['auth'].facts; identity = $run.domains['identity'].facts }
    }
    $script:Holders = { param([string] $Dir) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } { param($D) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureRoleHolder -Folder $D } }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Get-PostureRoleHolder' {
    It 'lists the people, how each holds each role, and nothing unread when every group was opened' {
        $h = & $script:Holders (& $script:Tenant 'helper')
        $h.available | Should -BeTrue
        $h.source | Should -Be 'holders'
        $h.people.get_Count() | Should -Be 6
        $h.upns.Contains('TINA.TIER0@contoso.example') | Should -BeTrue -Because 'names are matched whatever their case'
        $tina = $h.people['tina.tier0@contoso.example']
        $tina.roles[0].held | Should -Be 'Group'
        $tina.roles[0].groupName | Should -Be 'SG-Tier0-Admins'
        $h.people['erin.eligible@contoso.example'].roles[0].held | Should -Be 'Eligible'
        @($h.unread).Count | Should -Be 0
        InModuleScope TenantKeep.Posture -Parameters @{ H = $h } { param($H) Get-PostureRoleHolderGap -Holder $H | Should -BeNullOrEmpty }
    }

    It 'falls back to the people the assignments name on an older run, and says which groups it could not open' {
        $h = & $script:Holders (& $script:Tenant 'helper-old' -NoHolders)
        $h.source | Should -Be 'assignments'
        @($h.people.get_Keys()) | Should -Be @('breakglass01@contoso.example', 'breakglass02@contoso.example', 'alice.admin@contoso.example', 'erin.eligible@contoso.example')
        @($h.unread | ForEach-Object { "$($_.name)|$($_.missing)" }) | Should -Be @('SG-Tier0-Admins|members')
        InModuleScope TenantKeep.Posture -Parameters @{ H = $h } {
            param($H)
            Get-PostureRoleHolderGap -Holder $H | Should -Be '1 group(s) hold a role and this evidence is from before their members were read (SG-Tier0-Admins)'
            Get-PostureRoleHolderGap -Holder $H -Role 'Global Administrator' -Standing | Should -Match '1 group\(s\) hold Global Administrator'
            Get-PostureRoleHolderGap -Holder $H -Role 'Exchange Administrator' | Should -BeNullOrEmpty -Because 'the unopened group does not hold that role'
        }
    }

    It 'takes a row with a sign-in name and no principal type for a person, as older evidence wrote it' {
        $d = Join-Path $script:Root 'untyped'; New-Item -ItemType Directory -Path $d | Out-Null
        & $script:Write $d '04-role-assignments-active' @(@{ Role = 'Exchange Administrator'; PrincipalUpn = 'admin1@contoso.example' }, @{ Role = 'Global Administrator'; PrincipalName = 'Deleted principal'; PrincipalUpn = $null })
        $h = & $script:Holders $d
        @($h.people.get_Keys()) | Should -Be @('admin1@contoso.example')
    }

    It 'is not available without any role file' {
        $d = Join-Path $script:Root 'none'; New-Item -ItemType Directory -Path $d | Out-Null
        (& $script:Holders $d).available | Should -BeFalse
    }
}

Describe 'Administrators who hold a role as eligible only, or through a group' {
    BeforeAll { $script:T = & $script:Checks (& $script:Tenant 'whole') }

    It 'counts all six people as administrators' {
        $script:T.auth.admins | Should -Be 6 -Because 'two break-glass accounts, Alice, Erin (eligible only), Tina and Tom (through the group)'
    }

    It 'holds the eligible-only administrator and the one in the group to a phishing-resistant method (AU-008)' {
        $r = $script:T.by['AU-008']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('erin.eligible@contoso.example', 'tom.tier0@contoso.example')
        $r.reason | Should -BeNullOrEmpty -Because 'everyone was read'
    }

    It 'counts Global Administrators as people: the group''s two members, not the group as one, and the eligible one (ID-001)' {
        $r = $script:T.by['ID-001']
        $r.observed['globalAdminsHeld'] | Should -Be 5
        $r.observed['globalAdminsStandingPeople'] | Should -Be 4
        $r.status | Should -Be 'fail' -Because 'Microsoft asks for fewer than five, and an eligible one counts'
        @($r.affected | Where-Object { $_.name -eq 'Erin Eligible' })[0].detail | Should -Be 'user erin.eligible@contoso.example, Eligible'
        @($r.affected | Where-Object { $_.name -eq 'Tina Tier' })[0].detail | Should -Be 'user tina.tier0@contoso.example, through the group SG-Tier0-Admins'
    }

    It 'lists a permanent role held through a group among the permanent assignments (ID-002)' {
        @($script:T.by['ID-002'].affected | ForEach-Object { $_.name } | Sort-Object) | Should -Be @('Alice Admin: Exchange Administrator', 'Tina Tier: Global Administrator', 'Tom Tier: Global Administrator')
        @($script:T.by['ID-002'].affected | Where-Object { $_.name -like 'Tom*' })[0].detail | Should -Be 'permanent Global Administrator for tom.tier0@contoso.example through the group SG-Tier0-Admins'
    }

    It 'finds the licensed account among the people in the group (ID-004)' {
        @($script:T.by['ID-004'].affected | ForEach-Object { $_.name }) | Should -Be @('tina.tier0@contoso.example')
    }

    It 'shows them in the admins table with the group they hold the role through' {
        $rep = New-PostureReport -Evidence (Join-Path $script:Root 'whole') -OutputPath (Join-Path $script:Root 'whole-out') -Format Markdown -PassThru
        $tina = @($rep.Report.admins | Where-Object { $_.upn -eq 'tina.tier0@contoso.example' })[0]
        $tina.permanent | Should -Be @('Global Administrator (through SG-Tier0-Admins)')
        $tina.strongestMethod | Should -Be 'Windows Hello for Business'
        @($rep.Report.admins | Where-Object { $_.type -eq 'group' })[0].name | Should -Be 'SG-Tier0-Admins' -Because 'the group keeps its own row: what was assigned'
        $rep.Report.headline.permanentGlobalAdmins | Should -Be 4
    }
}

Describe 'Administrators when the role files are missing or read in part (AU-008)' {
    BeforeAll {
        # The registration report alone: Graph's own flag names one administrator. Who else holds a role, eligible or
        # through a group, is not in the folder.
        $script:FlagOnly = {
            param([string] $Name, [string] $Methods)
            $dir = Join-Path $script:Root $Name
            New-Item -ItemType Directory -Path $dir | Out-Null
            & $script:Write $dir '05-auth-registration' @(
                [ordered]@{ UserPrincipalName = 'flagged.admin@contoso.example'; UserDisplayName = 'Flagged Admin'; UserType = 'member'; IsAdmin = $true; IsMfaRegistered = $true; MethodsRegistered = $Methods }
                [ordered]@{ UserPrincipalName = 'someone@contoso.example'; UserDisplayName = 'Someone'; UserType = 'member'; IsAdmin = $false; IsMfaRegistered = $true; MethodsRegistered = 'mobilePhone' })
            $dir
        }
    }

    It 'has no answer without the role files when everyone Graph flags is fine' {
        $t = & $script:Checks (& $script:FlagOnly 'flag-fine' 'fido2')
        $t.by['AU-008'].status | Should -Be 'notEvaluated' -Because 'an eligible administrator or one in a group carries no flag, and nobody looked for them'
        $t.by['AU-008'].reason | Should -Match '^No administrator without a phishing-resistant method among the 1 that were read, but the role assignments were not collected'
    }

    It 'still fails on an administrator Graph flags, and says what it could not see' {
        $t = & $script:Checks (& $script:FlagOnly 'flag-weak' 'mobilePhone')
        $t.by['AU-008'].status | Should -Be 'fail'
        @($t.by['AU-008'].affected.name) | Should -Be @('flagged.admin@contoso.example')
        $t.by['AU-008'].reason | Should -Match '^Judged on the 1 administrators that were read; the role assignments were not collected'
        # The attack path chart leaves out the administrators' step rather than showing a count it does not have.
        $rep = New-PostureReport -Evidence (Join-Path $script:Root 'flag-weak') -OutputPath (Join-Path $script:Root 'flag-weak-out') -Format Markdown -PassThru
        @($rep.Report.story.funnel.steps.label) | Should -Be @('Members', 'Phishable members')
        $rep.Report.story.funnel.takeaway | Should -Match 'How many of them are administrators is not known'
    }

    It 'has no answer when a role file was read in part and everyone in it is fine' {
        $dir = & $script:Tenant 'holders-part' -Methods @{ 'erin.eligible@contoso.example' = 'fido2'; 'tom.tier0@contoso.example' = 'fido2' }
        (& $script:Checks $dir).by['AU-008'].status | Should -Be 'pass' -Because 'read whole, everyone has a phishing-resistant method'
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '04-role-holders'; collector = 'Entra'; step = 'Role holders'; why = 'Authorization_RequestDenied' }) }
        $t = & $script:Checks $dir
        $t.by['AU-008'].status | Should -Be 'notEvaluated'
        $t.by['AU-008'].reason | Should -Match '04-role-holders\.json was read in part'
    }
}

Describe 'A group that holds a role and was not opened' {
    Context 'evidence from before the members were read' {
        BeforeAll { $script:T = & $script:Checks (& $script:Tenant 'old' -NoHolders) }

        It 'still fails AU-008 on the administrator it saw, and says who it did not look at' {
            $r = $script:T.by['AU-008']
            $r.status | Should -Be 'fail'
            @($r.affected | ForEach-Object { $_.name }) | Should -Be @('erin.eligible@contoso.example')
            $r.reason | Should -Be 'Judged on the 4 administrators that were read; 1 group(s) hold a role and this evidence is from before their members were read (SG-Tier0-Admins).'
        }

        It 'has no count of Global Administrators: two and an eligible one were seen and the group''s people are unknown (ID-001)' {
            $r = $script:T.by['ID-001']
            $r.status | Should -Be 'notEvaluated' -Because 'three would pass, and the group could hold twenty more'
            $r.reason | Should -Match '^3 Global Administrators among the role holders that were read, but 1 group\(s\) hold Global Administrator'
            $r.reason | Should -Match "Resume-PostureRun -Path '.+' -Collector Entra"
        }

        It 'has no answer where it saw nothing wrong (ID-003), and a finding with a note where it did (ID-002)' {
            $script:T.by['ID-003'].status | Should -Be 'notEvaluated'
            $script:T.by['ID-003'].reason | Should -Match '^No administrator synced from on-premises AD among the role holders that were read, but 1 group'
            $script:T.by['ID-002'].status | Should -Be 'fail'
            $script:T.by['ID-002'].reason | Should -Match '^Judged on the role holders that were read; 1 group'
        }

        It 'keeps the floor out of the headline' {
            $rep = New-PostureReport -Evidence (Join-Path $script:Root 'old') -OutputPath (Join-Path $script:Root 'old-out') -Format Markdown -PassThru
            $rep.Report.headline.permanentGlobalAdmins | Should -BeNullOrEmpty -Because 'the check itself could not stand behind the number'
        }
    }

    It 'has no answer for AU-008 when everyone it saw is fine and a group is unopened' {
        $t = & $script:Checks (& $script:Tenant 'old-fine' -NoHolders -Methods @{ 'erin.eligible@contoso.example' = 'fido2' })
        $t.by['AU-008'].status | Should -Be 'notEvaluated' -Because 'a pass would speak for people nobody looked at'
        $t.by['AU-008'].reason | Should -Match '^No administrator without a phishing-resistant method among the 4 that were read, but 1 group'
    }

    It 'fails ID-001 on a floor that is already over the limit' {
        $t = & $script:Checks (& $script:Tenant 'old-many' -NoHolders -ExtraGlobalAdmins 5)
        $t.by['ID-001'].status | Should -Be 'fail'
        $t.by['ID-001'].reason | Should -Match '^At least 8: 1 group\(s\) hold Global Administrator'
    }

    It 'takes no group as read from a summary that does not carry the list (<_>)' -ForEach 'GroupsNotRead', 'EligibleMembersNotRead' {
        $dir = & $script:Tenant "summary-without-$_"
        $summary = Get-Content -Raw (Join-Path $dir '04-role-holders-summary.json') | ConvertFrom-Json -AsHashtable
        $summary.Remove($_)
        & $script:Write $dir '04-role-holders-summary' $summary
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        (& $script:Checks $dir).by['ID-003'].status | Should -Be 'notEvaluated' -Because 'a synced person in the group could have gone unread'
    }

    It 'takes no group as read when the holders'' summary is not there (<Id>)' -ForEach @{ Id = 'ID-001' }, @{ Id = 'ID-003' }, @{ Id = 'ID-062' } {
        $dir = & $script:Tenant "no-summary-$Id"
        # Without the eligible one, four hold the role, which would pass.
        & $script:Write $dir '04-role-assignments-pim-eligible' @()
        & $script:Write $dir '04-role-assignments-summary' @{ source = 'pim' }
        & $script:Write $dir '04-role-holders' @(@(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable) | Where-Object { $_.Held -ne 'Eligible' })
        & $script:Write $dir '04-role-privilege' @(@{ Id = 'r-GlobalAdministrator'; DisplayName = 'Global Administrator'; IsBuiltIn = $true; IsPrivileged = $true }, @{ Id = 'r-ExchangeAdministrator'; DisplayName = 'Exchange Administrator'; IsBuiltIn = $true; IsPrivileged = $false })
        $r = (& $script:Checks $dir).by[$Id]
        $r.status | Should -Be 'pass' -Because $r.reason
        Remove-Item -LiteralPath (Join-Path $dir '04-role-holders-summary.json')
        $r = (& $script:Checks $dir).by[$Id]
        $r.status | Should -Be 'notEvaluated' -Because 'nothing says the group was read'
        $r.reason | Should -Match 'SG-Tier0-Admins'
    }

    It 'ID-001 counts the service principals eligible for the role or in a group that holds it, and has no answer when the group''s were not read' {
        $with = {
            param([string] $Name, $Sp, [hashtable] $More = @{})
            $dir = & $script:Tenant $Name -GroupServicePrincipals $Sp @More
            & $script:Write $dir '04-role-assignments-pim-eligible' @()
            & $script:Write $dir '04-role-assignments-summary' @{ source = 'pim' }
            & $script:Write $dir '04-role-holders' @(@(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable) | Where-Object { $_.Held -ne 'Eligible' })
            (& $script:Checks $dir).by['ID-001']
        }
        (& $with 'sp-none' @()).status | Should -Be 'pass' -Because 'four people'
        $r = & $with 'sp-one' @(@{ Id = 'sp-in-group'; Name = 'Deploy Pipeline' })
        $r.status | Should -Be 'fail' -Because 'four people and an application'
        $r.observed['globalAdminsHeld'] | Should -Be 5
        $r = & $with 'sp-unread' @() @{ ServicePrincipalsNotRead = $true }
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'service principals among the members of 1 group'
        (& $with 'sp-old' @() @{ NoServicePrincipalRead = $true }).status | Should -Be 'notEvaluated'
    }

    It 'takes an eligible assignment that does not say what holds it, or which role, for unknown, not for an application (<_>)' -ForEach 'PrincipalType', 'Role' {
        $dir = & $script:Tenant "eligible-vague-$_"
        # Four people: the two break-glass accounts, Tom through the group, and Erin, eligible.
        & $script:Write $dir '04-role-holders' @(@(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable) | Where-Object { $_.UserId -ne 'u-tina' })
        (& $script:Checks $dir).by['ID-001'].status | Should -Be 'pass'
        $rows = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-pim-eligible.json') | ConvertFrom-Json -AsHashtable)
        $gone = $_
        foreach ($r in $rows) { $r.Remove($gone) }
        & $script:Write $dir '04-role-assignments-pim-eligible' $rows
        $t = & $script:Checks $dir
        foreach ($id in 'ID-001', 'ID-063') { $t.by[$id].status | Should -Be 'notEvaluated' -Because $id; $t.by[$id].reason | Should -Match 'eligible assignment' }
    }

    It 'holds the 67 Control Plane roles as Maester 2.3.0 carries them' {
        InModuleScope TenantKeep.Posture {
            # Microsoft Enterprise Access Model classification (EntraOps): a digest of the sorted ids, so that a role
            # taken out, added or mistyped fails here.
            $ids = [string[]]@($script:PostureControlPlaneRole | ForEach-Object { $_.ToLowerInvariant() })
            $ids.Count | Should -Be 67
            [array]::Sort($ids, [System.StringComparer]::Ordinal)
            $digest = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($ids -join "`n"))).ToLowerInvariant()
            $digest | Should -Be '57e791acb54d536949577676d12db823f9853eb435ea66ba7cd853aca33ca624'
        }
    }

    It 'says so in the collector''s own words when it could not open the group' {
        $t = & $script:Checks (& $script:Tenant 'denied' -GroupsNotRead 'SG-Tier0-Admins')
        $t.by['AU-008'].reason | Should -Be 'Judged on the 4 administrators that were read; the members of 1 group(s) that hold a role were not read (SG-Tier0-Admins).'
        $t.by['ID-001'].status | Should -Be 'notEvaluated'
    }

    It 'treats who can join a group as unknown for who is an administrator, not for who holds the role today' {
        $t = & $script:Checks (& $script:Tenant 'pim-denied' -EligibleNotRead 'SG-Tier0-Admins')
        $t.by['AU-008'].reason | Should -Match 'who can join 1 group\(s\) that hold a role through PIM for Groups was not read \(SG-Tier0-Admins\)'
        $t.by['ID-001'].status | Should -Be 'fail' -Because 'five were seen, and who can join the group can only add'
        $t.by['ID-001'].reason | Should -Match '^At least 5: who can join 1 group'
        $t.by['ID-002'].reason | Should -Not -Match 'who can join' -Because 'it asks who holds the role today'
    }

    It 'ID-063 counts every Global Administrator, eligible and through a group included, and fails above eight' {
        # Two break-glass accounts, the group's two members and Erin, who is only eligible: five, plus the extras.
        $t = & $script:Checks (& $script:Tenant 'ga-eight' -ExtraGlobalAdmins 3)
        $t.identity.globalAdminsAnyHold | Should -Be 8
        $t.by['ID-063'].status | Should -Be 'pass'
        $t = & $script:Checks (& $script:Tenant 'ga-nine' -ExtraGlobalAdmins 4)
        $t.identity.globalAdminsAnyHold | Should -Be 9
        $t.by['ID-063'].status | Should -Be 'fail' -Because 'Microsoft''s test fails more than eight, eligible ones counted'
        @($t.by['ID-063'].affected.name) | Should -Contain 'Erin Eligible'
    }

    It 'ID-063 counts a service principal that holds or is eligible for Global Administrator' {
        $dir = & $script:Tenant 'ga-sp' -ExtraGlobalAdmins 3
        $eligible = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-pim-eligible.json') | ConvertFrom-Json -AsHashtable)
        $eligible += [ordered]@{ Role = 'Global Administrator'; RoleDefinitionId = 'r-GlobalAdministrator'; AssignmentType = 'Eligible'; MemberType = 'Direct'; DirectoryScopeId = '/'; PrincipalType = 'servicePrincipal'; PrincipalName = 'Automation App'; PrincipalUpn = $null; PrincipalSynced = $false; PrincipalId = 'sp-auto' }
        & $script:Write $dir '04-role-assignments-pim-eligible' $eligible
        $t = & $script:Checks $dir
        $t.identity.globalAdminsAnyHold | Should -Be 9 -Because 'Microsoft''s test counts users and service principals'
        $t.by['ID-063'].status | Should -Be 'fail'
    }

    It 'ID-063 counts a service principal that is a member of a group that holds Global Administrator' {
        # Eight people, and a service principal in the group: nine for Microsoft's test, which reads a group's
        # service principal members as well as its users.
        $t = & $script:Checks (& $script:Tenant 'ga-group-sp' -ExtraGlobalAdmins 3 -GroupServicePrincipals @(@{ Id = 'sp-in-group'; Name = 'Deploy Pipeline' }))
        $t.identity.globalAdminsAnyHold | Should -Be 9
        $t.by['ID-063'].status | Should -Be 'fail'
        @($t.by['ID-063'].affected.name) | Should -Contain 'Deploy Pipeline'
        @($t.by['ID-001'].affected.name) | Should -Contain 'Deploy Pipeline' -Because 'it counts the service principals ID-063 does'
        $t.by['ID-001'].observed['globalAdminsHeld'] | Should -Be 9
    }

    It 'ID-063 has no answer on a collection from before the service principals in role groups were read, unless already over eight' {
        $t = & $script:Checks (& $script:Tenant 'ga-old-sp' -ExtraGlobalAdmins 3 -NoServicePrincipalRead)
        $t.by['ID-063'].status | Should -Be 'notEvaluated'
        $t.by['ID-063'].reason | Should -Match '^8 Global Administrators among the role holders that were read, but the service principals among the members of 1 group that holds Global Administrator were not read'
        $t = & $script:Checks (& $script:Tenant 'ga-old-sp-many' -ExtraGlobalAdmins 4 -NoServicePrincipalRead)
        $t.by['ID-063'].status | Should -Be 'fail'
        $t.by['ID-063'].reason | Should -Match '^At least 9: the service principals'
    }

    It 'ID-063 has no answer when the people were read and the group''s service principals were refused, unless already over eight' {
        $t = & $script:Checks (& $script:Tenant 'ga-sp-refused' -ExtraGlobalAdmins 3 -ServicePrincipalsNotRead)
        $t.by['ID-063'].status | Should -Be 'notEvaluated'
        $t.by['ID-063'].reason | Should -Match '^8 Global Administrators among the role holders that were read, but the service principals among the members of 1 group that holds Global Administrator could not be read \(SG-Tier0-Admins\)'
        $t.by['ID-001'].status | Should -Be 'fail' -Because 'eight people are over the limit, whoever else is in the group'
        $t = & $script:Checks (& $script:Tenant 'ga-sp-refused-many' -ExtraGlobalAdmins 4 -ServicePrincipalsNotRead)
        $t.by['ID-063'].status | Should -Be 'fail'
        $t.by['ID-063'].reason | Should -Match '^At least 9: the service principals among the members of 1 group that holds Global Administrator could not be read \(SG-Tier0-Admins\)'
    }

    It 'ID-063 has no answer when the service principal summary does not carry the list of groups not read' {
        $t = & $script:Checks (& $script:Tenant 'ga-sp-nolist' -ExtraGlobalAdmins 3 -NoServicePrincipalList)
        $t.by['ID-063'].status | Should -Be 'notEvaluated'
        $t.by['ID-063'].reason | Should -Match 'does not say which groups'' service principals were not read'
    }

    It 'ID-063 has no answer when a row of the group''s service principals does not say its role, unless already over eight' {
        # The row could be a Global Administrator, so it is a gap, as a row that does not say which service principal it is.
        foreach ($case in @{ Name = 'ga-sp-norole'; Extra = 3 }, @{ Name = 'ga-sp-norole-many'; Extra = 4 }) {
            $dir = & $script:Tenant $case.Name -ExtraGlobalAdmins $case.Extra -GroupServicePrincipals @(@{ Id = 'sp-unknown-role'; Name = 'Unknown Role App' })
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-holders-service-principals.json') | ConvertFrom-Json -AsHashtable)
            foreach ($r in $rows) { $r.Remove('Role') }
            & $script:Write $dir '04-role-holders-service-principals' $rows
            $t = & $script:Checks $dir
            if ($case.Extra -eq 3) {
                $t.by['ID-063'].status | Should -Be 'notEvaluated' -Because 'eight people were read and the row with no role may be a ninth'
                $t.by['ID-063'].reason | Should -Match '^8 Global Administrators among the role holders that were read, but a row of 04-role-holders-service-principals\.json does not say which role it holds'
            }
            else {
                $t.by['ID-063'].status | Should -Be 'fail'
                $t.by['ID-063'].reason | Should -Match '^At least 9: a row of 04-role-holders-service-principals\.json does not say which role it holds'
            }
        }
    }

    It 'ID-063 says each kind of gap in the group''s service principals once, however many rows have it' {
        $sps = @(1..4 | ForEach-Object { @{ Id = "sp-gap-$_"; Name = "Gap App $_" } })
        $dir = & $script:Tenant 'ga-sp-gaps' -ExtraGlobalAdmins 3 -GroupServicePrincipals $sps
        $rows = @(Get-Content -Raw (Join-Path $dir '04-role-holders-service-principals.json') | ConvertFrom-Json -AsHashtable)
        $rows.Count | Should -Be 4
        $rows[0].Remove('Role'); $rows[1].Remove('Role'); $rows[2].Remove('ServicePrincipalId'); $rows[3].Remove('ServicePrincipalId')
        & $script:Write $dir '04-role-holders-service-principals' $rows
        $t = & $script:Checks $dir
        $t.by['ID-063'].status | Should -Be 'notEvaluated'
        foreach ($clause in 'does not say which role it holds', 'does not say which service principal it is') {
            [regex]::Matches($t.by['ID-063'].reason, [regex]::Escape($clause)).Count | Should -Be 1 -Because "two rows have this gap, and the reason says it once: $($t.by['ID-063'].reason)"
        }
    }

    It 'ID-063 has no answer while a group that holds the role is unopened, unless those seen are already over eight' {
        $t = & $script:Checks (& $script:Tenant 'ga-unopened' -GroupsNotRead 'SG-Tier0-Admins' -ExtraGlobalAdmins 4)
        $t.by['ID-063'].status | Should -Be 'notEvaluated'
        $t.by['ID-063'].reason | Should -Match '^7 Global Administrators among the role holders that were read, but the members of 1 group'
        $t = & $script:Checks (& $script:Tenant 'ga-unopened-many' -GroupsNotRead 'SG-Tier0-Admins' -ExtraGlobalAdmins 6)
        $t.by['ID-063'].status | Should -Be 'fail'
        $t.by['ID-063'].reason | Should -Match '^At least 9: the members of 1 group'
    }
}

Describe 'The phishable administrators the attack path chart counts' {
    It 'counts a row as an administrator only when it is one of the role holders, as AU-008 does' {
        InModuleScope TenantKeep.Posture {
            $row = @{ UserPrincipalName = 'flagged@contoso.example'; UserType = 'member'; IsAdmin = $true; MethodsRegistered = 'mobilePhone' }
            $holders = [System.Collections.Generic.HashSet[string]]::new([string[]]@('holder@contoso.example'), [System.StringComparer]::OrdinalIgnoreCase)
            $t = @{ Users = 0; SsprEnabled = 0; Phishable = 0; PhishableAdmins = 0 }
            Add-PostureRegistrationTally -Tally $t -Row $row -AdminUpns $holders
            $t.Phishable | Should -Be 1
            $t.PhishableAdmins | Should -Be 0 -Because "Graph's flag alone is not a role holder, and AU-008 judges the role holders"
            Add-PostureRegistrationTally -Tally $t -Row @{ UserPrincipalName = 'HOLDER@contoso.example'; UserType = 'member'; IsAdmin = $false; MethodsRegistered = 'mobilePhone' } -AdminUpns $holders
            $t.PhishableAdmins | Should -Be 1 -Because 'a role holder Graph does not flag is an administrator'
            $none = @{ Users = 0; SsprEnabled = 0; Phishable = 0; PhishableAdmins = 0 }
            Add-PostureRegistrationTally -Tally $none -Row $row -AdminUpns $null
            $none.PhishableAdmins | Should -Be 0 -Because 'with no role holders given nothing is counted; the callers write the count as unknown'
        }
    }

    It 'has no count of phishable administrators from an older summary when the role files were not collected' {
        $summary = @{ Members = 4; Tally = @{ Users = 4; SsprEnabled = 2; Phishable = 3; PhishableAdmins = 2 } }
        $bare = Join-Path $script:Root 'tally-no-roles'
        New-Item -ItemType Directory -Path $bare | Out-Null
        & $script:Write $bare '05-auth-registration-summary' $summary
        $withRoles = & $script:Tenant 'tally-roles'
        & $script:Write $withRoles '05-auth-registration-summary' $summary
        InModuleScope TenantKeep.Posture -Parameters @{ Bare = $bare; Roles = $withRoles } {
            Clear-PostureEvidenceCache -Confirm:$false
            $t = Get-PostureRegistrationTally -Folder $Bare
            $t.Phishable | Should -Be 3
            $t.PhishableAdmins | Should -BeNullOrEmpty -Because 'a collector that had no role files counted the administrators from Graph''s flag alone'
            (Get-PostureRegistrationTally -Folder $Roles).PhishableAdmins | Should -Be 2
        }
    }
}

Describe 'Which roles count as privileged (04-role-privilege)' {
    BeforeAll {
        # A made-up tenant: two Global Administrators, a Helpdesk Administrator, someone eligible for User
        # Administrator, an Exchange Administrator (a role Entra does not mark privileged) and, unless left out, a
        # Security Administrator. Entra's flags are Microsoft's for those roles; 'Custom Approver' is a custom role.
        # The role definition ids are made up, but for the two readers, which ID-002 tells by their template id. A
        # person's RoleId sets the id; an empty one leaves the property out.
        $script:ReaderId = @{ 'Global Reader' = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'; 'Security Reader' = '5d6b6bb7-de71-4623-b4af-96380a352509' }
        $script:RoleIdOf = { param([string] $Role) $(if ($script:ReaderId.ContainsKey($Role)) { $script:ReaderId[$Role] } else { "r-$($Role -replace ' ', '')" }) }
        $script:WithRoleId = {
            param($Row, [hashtable] $Person)
            if (-not $Person.ContainsKey('RoleId')) { $Row.RoleDefinitionId = & $script:RoleIdOf $Person.Role }
            elseif ($Person.RoleId) { $Row.RoleDefinitionId = $Person.RoleId }
            else { $Row.Remove('RoleDefinitionId') }
            $Row
        }
        # Only the people named hold their role for good; everyone else is made eligible.
        $script:StandingOnly = {
            param([string] $Dir, [string[]] $Keep)
            $rows = @(Get-Content -Raw (Join-Path $Dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
            foreach ($r in $rows) { if ($r.UserPrincipalName -notin $Keep) { $r.AssignmentType = 'Eligible'; $r.Held = 'Eligible' } }
            & $script:Write $Dir '04-role-holders' $rows
        }
        $script:Priv = {
            param([string] $Name, [switch] $NoDefinitions, [switch] $NoSecurity, [hashtable] $UserType = @{}, [hashtable[]] $Extra = @(), [string[]] $NoPolicy = @(), [hashtable] $Flags = @{})
            $dir = Join-Path $script:Root $Name
            New-Item -ItemType Directory -Path $dir | Out-Null
            $people = @(
                @{ Id = 'p-g1'; Upn = 'ga1@contoso.example'; Name = 'GA One'; Role = 'Global Administrator'; Type = 'Assigned'; Held = 'Direct' }
                @{ Id = 'p-g2'; Upn = 'ga2@contoso.example'; Name = 'GA Two'; Role = 'Global Administrator'; Type = 'Assigned'; Held = 'Direct' }
                @{ Id = 'p-h1'; Upn = 'help@contoso.example'; Name = 'Help Desk'; Role = 'Helpdesk Administrator'; Type = 'Assigned'; Held = 'Direct' }
                @{ Id = 'p-u1'; Upn = 'users@contoso.example'; Name = 'User Admin'; Role = 'User Administrator'; Type = 'Eligible'; Held = 'Eligible' }
                @{ Id = 'p-x1'; Upn = 'mail@contoso.example'; Name = 'Mail Admin'; Role = 'Exchange Administrator'; Type = 'Assigned'; Held = 'Direct' }
            ) + @($(if (-not $NoSecurity) { @{ Id = 'p-s1'; Upn = 'sec@contoso.example'; Name = 'Sec Admin'; Role = 'Security Administrator'; Type = 'Assigned'; Held = 'Direct' } })) + @($Extra)
            $assign = { param($p) & $script:WithRoleId ([ordered]@{ Role = $p.Role; RoleDefinitionId = ''; AssignmentType = $p.Type; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01T00:00:00Z'; PrincipalType = 'user'; PrincipalName = $p.Name; PrincipalUpn = $p.Upn; PrincipalSynced = $false; PrincipalId = $p.Id }) $p }
            & $script:Write $dir '04-role-assignments-active' @($people | Where-Object { $_.Type -ne 'Eligible' } | ForEach-Object { & $assign $_ })
            & $script:Write $dir '04-role-assignments-pim-eligible' @($people | Where-Object { $_.Type -eq 'Eligible' } | ForEach-Object { & $assign $_ })
            & $script:Write $dir '04-role-assignments-summary' @{ source = 'pim'; active = 1; eligible = 1 }
            & $script:Write $dir '04-role-holders' @($people | ForEach-Object { & $script:WithRoleId ([ordered]@{ UserId = $_.Id; UserPrincipalName = $_.Upn; DisplayName = $_.Name; AccountEnabled = $true; Synced = $false; Role = $_.Role; RoleDefinitionId = ''; DirectoryScopeId = '/'; AssignmentType = $_.Type; Held = $_.Held; GroupId = $null; GroupName = $null; Membership = '' }) $_ })
            & $script:Write $dir '04-role-holders-summary' @{ Holders = $people.Count; GroupsHoldingRoles = 0; GroupsRead = 0; GroupsNotRead = @(); EligibleMembersNotRead = @() }
            & $script:Write $dir '06-users-admins' @($people | ForEach-Object {
                    $row = [ordered]@{ Id = $_.Id; UserPrincipalName = $_.Upn; DisplayName = $_.Name; AccountEnabled = $true; OnPremisesSyncEnabled = $false; LicenseCount = 0; UserType = 'Member' }
                    if ($UserType.ContainsKey($_.Upn)) { if ($null -eq $UserType[$_.Upn]) { $row.Remove('UserType') } else { $row.UserType = $UserType[$_.Upn] } }
                    $row
                })
            $flag = [ordered]@{ 'Global Administrator' = $true; 'Helpdesk Administrator' = $true; 'User Administrator' = $true; 'Security Administrator' = $true; 'Global Reader' = $true; 'Exchange Administrator' = $false; 'Custom Approver' = $null }
            foreach ($k in @($Flags.get_Keys())) { $flag[$k] = $Flags[$k] }
            if (-not $NoDefinitions) {
                & $script:Write $dir '04-role-privilege' @($flag.get_Keys() | ForEach-Object {
                        $row = [ordered]@{ Id = (& $script:RoleIdOf $_); DisplayName = $_; IsBuiltIn = ($_ -ne 'Custom Approver') }
                        if ($null -ne $flag[$_]) { $row.IsPrivileged = $flag[$_] }
                        $row
                    })
            }
            $policy = { param([string] $Role) [ordered]@{ Role = $Role; RoleDefinitionId = (& $script:RoleIdOf $Role); PolicyId = "p-$($Role -replace ' ', '')"; MaxActivationHours = 8; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationTicketRequired = $false; ApprovalRequired = $true; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 0 } }
            & $script:Write $dir '04-pim-role-policies' @(@($flag.get_Keys()) + @('Privileged Role Administrator', 'Conditional Access Administrator') | Where-Object { $_ -notin $NoPolicy } | ForEach-Object { & $policy $_ })
            $dir
        }
        $script:Id = { param([string] $Dir) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } { param($D) Clear-PostureEvidenceCache -Confirm:$false; $p = Import-PostureProfile; $p['licenses'] = @('P2'); Get-PostureIdentityFact -Evidence $D -OrgProfile $p -Thresholds @{} } }
    }

    It 'takes the roles Entra marks, keeps the catalog''s list beside them, and never reads an unclassified role as not privileged' {
        $dir = & $script:Priv 'priv-helper'
        InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } {
            param($D)
            Clear-PostureEvidenceCache -Confirm:$false
            $p = Get-PosturePrivilegedRole -Folder $D -List 'Exchange Administrator', 'Billing Administrator'
            $p.source | Should -Be 'definitions'
            $p.note | Should -BeNullOrEmpty
            Test-PosturePrivilegedRole -Privilege $p -Role 'Global Reader' | Should -BeTrue -Because 'Entra marks it, and it is not on the list'
            Test-PosturePrivilegedRole -Privilege $p -Role 'Exchange Administrator' | Should -BeTrue -Because 'a role on the list stays privileged though Entra does not mark it'
            Test-PosturePrivilegedRole -Privilege $p -Role 'Custom Approver' | Should -BeNullOrEmpty -Because 'the definition came back without the flag'
            Test-PosturePrivilegedRole -Privilege $p -Role 'Teams Administrator' | Should -BeNullOrEmpty -Because 'a role the file does not have is not known'
            $p.marked.Contains('Exchange Administrator') | Should -BeFalse
            $old = Get-PosturePrivilegedRole -Folder (Join-Path $D 'nowhere') -List 'Exchange Administrator'
            $old.source | Should -Be 'list'
            $old.note | Should -Match '^04-role-privilege\.json was not collected, so the roles Entra marks privileged were not read: only the 1 roles TenantKeep lists were judged'
            Test-PosturePrivilegedRole -Privilege $old -Role 'Global Reader' | Should -BeFalse -Because 'without the file the list is the answer, as before it existed'
        }
    }

    It 'ID-061 fails at half, counts only the roles Entra marks among the others, and passes under half' {
        $f = & $script:Id (& $script:Priv 'priv-half' -NoSecurity)
        $f.facts.globalAdminsAmongPrivileged | Should -Be 2
        $f.facts.otherPrivilegedRoleHolders | Should -Be 2 -Because 'Helpdesk and User Administrator; Exchange Administrator is not marked privileged'
        $f.facts.globalAdminSharePercent | Should -Be 50
        $f.notEvaluated.Contains('ID-061') | Should -BeFalse
        $r = (& $script:Checks (Join-Path $script:Root 'priv-half')).by['ID-061']
        $r.status | Should -Be 'fail' -Because 'Microsoft''s test fails at half exactly, and so does this check'
        $f = & $script:Id (& $script:Priv 'priv-under')
        $f.facts.globalAdminSharePercent | Should -Be 40
        @($f.affected.globalAdminSharePercent.name) | Should -Be @('GA One', 'GA Two')
    }

    It 'ID-061 counts a Global Administrator who also holds another privileged role in both, as Microsoft''s test does' {
        $f = & $script:Id (& $script:Priv 'priv-both' -NoSecurity -Extra @(@{ Id = 'p-g1'; Upn = 'ga1@contoso.example'; Name = 'GA One'; Role = 'Security Administrator'; Type = 'Eligible'; Held = 'Eligible' }))
        $f.facts.otherPrivilegedRoleHolders | Should -Be 3
        $f.facts.globalAdminSharePercent | Should -Be 40
    }

    It 'ID-061 leaves out someone who can only join a group eligible for a role, and has no answer when a row does not say which' {
        $join = @{ Id = 'p-j1'; Upn = 'joiner@contoso.example'; Name = 'Joiner'; Role = 'Security Administrator'; Type = 'Eligible'; Held = 'EligibleGroup' }
        $dir = & $script:Priv 'priv-join' -NoSecurity -Extra @($join)
        $rows = @(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
        foreach ($r in $rows) { if ($r.UserId -eq 'p-j1') { $r.Membership = 'EligibleMember' } }
        & $script:Write $dir '04-role-holders' $rows
        $f = & $script:Id $dir
        $f.facts.globalAdminSharePercent | Should -Be 50 -Because 'Microsoft''s test reads the members of a group, not who may join it'
        foreach ($r in $rows) { if ($r.UserId -eq 'p-j1') { $r.Remove('Membership') } }
        & $script:Write $dir '04-role-holders' $rows
        $f = & $script:Id $dir
        $f.notEvaluated['ID-061'] | Should -Match '1 holder of a role through a group eligible for it has rows of 04-role-holders\.json that do not say whether the holder is a member of the group or can join it \(joiner@contoso\.example\)'
    }

    It 'ID-061 has no answer without the file, or when a role it could not classify could lower a share at or over half' {
        $r = (& $script:Checks (& $script:Priv 'priv-nofile' -NoDefinitions)).by['ID-061']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '04-role-privilege\.json'
        $f = & $script:Id (& $script:Priv 'priv-unknown' -NoSecurity -Extra @(@{ Id = 'p-c1'; Upn = 'approver@contoso.example'; Name = 'Approver'; Role = 'Custom Approver'; Type = 'Assigned'; Held = 'Direct' }))
        $f.notEvaluated['ID-061'] | Should -Match '04-role-privilege\.json does not say whether Entra marks 1 role held here privileged \(Custom Approver\)'
        $f = & $script:Id (& $script:Priv 'priv-unknown-pass' -Extra @(@{ Id = 'p-c1'; Upn = 'approver@contoso.example'; Name = 'Approver'; Role = 'Custom Approver'; Type = 'Assigned'; Held = 'Direct' }))
        $f.notEvaluated.Contains('ID-061') | Should -BeFalse -Because 'one more holder of another role could only lower a share already under half'
        $f.notes['ID-061'] | Should -Match 'Custom Approver'
    }

    It 'ID-061 has no answer when a role on the catalog''s list does not say whether Entra marks it, or an unread group holds a role that does not' {
        # ID-061 counts only the roles Entra marks, so a role on the list without the flag is unknown to it too.
        $f = & $script:Id (& $script:Priv 'priv-unknown-listed' -NoSecurity -Flags @{ 'Helpdesk Administrator' = $null })
        $f.notEvaluated['ID-061'] | Should -Match '04-role-privilege\.json does not say whether Entra marks 1 role held here privileged \(Helpdesk Administrator\)'
        $f.facts.globalAdminSharePercent | Should -BeNullOrEmpty
        $f = & $script:Id (& $script:Priv 'priv-unknown-listed-pass' -Extra @(@{ Id = 'p-s2'; Upn = 'sec2@contoso.example'; Name = 'Sec Two'; Role = 'Security Administrator'; Type = 'Assigned'; Held = 'Direct' }) -Flags @{ 'Helpdesk Administrator' = $null })
        $f.notEvaluated.Contains('ID-061') | Should -BeFalse -Because 'one more holder of another role could only lower a share already under half'
        $f.notes['ID-061'] | Should -Match 'Helpdesk Administrator'
        # A group holds Custom Approver, which the file does not classify, and its members were not read.
        $dir = & $script:Priv 'priv-unknown-group' -NoSecurity
        $active = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-active.json') | ConvertFrom-Json -AsHashtable)
        $group = $active[0].Clone(); $group.Role = 'Custom Approver'; $group.PrincipalType = 'group'; $group.PrincipalName = 'Approvers'; $group.PrincipalUpn = $null; $group.PrincipalId = 'g-1'
        & $script:Write $dir '04-role-assignments-active' @($active + @($group))
        & $script:Write $dir '04-role-holders-summary' @{ Holders = 5; GroupsHoldingRoles = 1; GroupsRead = 0; GroupsNotRead = @('Approvers'); EligibleMembersNotRead = @() }
        (& $script:Id $dir).notEvaluated['ID-061'] | Should -Match 'Approvers' -Because 'its members could hold a role Entra marks, which would lower a share at half'
    }

    It 'ID-062 fails a guest in a privileged role, and has no answer when the account type is not said' {
        $f = & $script:Id (& $script:Priv 'priv-guest' -UserType @{ 'users@contoso.example' = 'Guest' })
        $f.facts.guestsWithPrivilegedRoles | Should -Be 1
        $f.affected.guestsWithPrivilegedRoles[0].detail | Should -Be 'guest users@contoso.example: User Administrator (Eligible)'
        (& $script:Id (& $script:Priv 'priv-members')).facts.guestsWithPrivilegedRoles | Should -Be 0
        $f = & $script:Id (& $script:Priv 'priv-guest-unsaid' -UserType @{ 'help@contoso.example' = $null })
        $f.notEvaluated['ID-062'] | Should -Match 'a row that does not say whether the account is a guest: help@contoso\.example'
        $f = & $script:Id (& $script:Priv 'priv-guest-custom' -UserType @{ 'approver@contoso.example' = 'Guest' } -Extra @(@{ Id = 'p-c1'; Upn = 'approver@contoso.example'; Name = 'Approver'; Role = 'Custom Approver'; Type = 'Assigned'; Held = 'Direct' }))
        $f.notEvaluated['ID-062'] | Should -Match 'Custom Approver' -Because 'a guest in a role whose privilege is unknown could be a finding'
    }

    It 'ID-062 fails a guest whose only privileged role is one Entra marks and the catalog''s list leaves out' {
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Eligible'; Held = 'Eligible' })
        $f = & $script:Id (& $script:Priv 'priv-guest-reader' -UserType @{ 'reader@contoso.example' = 'Guest' } -Extra $reader)
        $f.facts.guestsWithPrivilegedRoles | Should -Be 1
        $f.affected.guestsWithPrivilegedRoles[0].detail | Should -Be 'guest reader@contoso.example: Global Reader (Eligible)'
    }

    It 'ID-062 fails a guest in a Control Plane role Entra does not mark, by the role''s id, and has no answer without one' {
        $dir = & $script:Priv 'priv-guest-plane' -UserType @{ 'groups@contoso.example' = 'Guest' } -Extra @(@{ Id = 'p-g1'; Upn = 'groups@contoso.example'; Name = 'Partner'; Role = 'Groups Administrator'; Type = 'Assigned'; Held = 'Direct' })
        $rows = @(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
        $defs = @(Get-Content -Raw (Join-Path $dir '04-role-privilege.json') | ConvertFrom-Json -AsHashtable) + @(@{ Id = 'x'; DisplayName = 'Groups Administrator'; IsBuiltIn = $true; IsPrivileged = $false })
        & $script:Write $dir '04-role-privilege' $defs
        $judge = { param($RoleId) foreach ($r in $rows) { if ($r.UserPrincipalName -eq 'groups@contoso.example') { $r.RoleDefinitionId = $RoleId } }; & $script:Write $dir '04-role-holders' $rows; & $script:Id $dir }
        $f = & $judge 'fdd7a751-b60b-444a-984c-02652fe8fa1c'
        $f.facts.guestsWithPrivilegedRoles | Should -Be 1 -Because 'Maester''s MT.1025 fails a guest in it'
        $f.affected.guestsWithPrivilegedRoles[0].detail | Should -Be 'guest groups@contoso.example: Groups Administrator (Direct)'
        $f = & $judge '11111111-2222-3333-4444-555555555555'
        $f.facts.guestsWithPrivilegedRoles | Should -Be 0 -Because 'a custom role of the same name is not the built-in one'
        $f.notEvaluated.Contains('ID-062') | Should -BeFalse
        (& $judge $null).notEvaluated['ID-062'] | Should -Match '1 role held by a guest carries no id, so whether it is a Control Plane role is not known'
    }

    It 'ID-001 asks for two people who hold the role for good, whoever is eligible, and never takes none read for too few' {
        $ga = '62e90394-69f5-4237-9190-012177145e10'
        $dir = & $script:Priv 'ga-floor'
        $row = { param($Name, $Held, $Type) @{ UserId = $Name; UserPrincipalName = "$Name@contoso.example"; DisplayName = $Name; AccountEnabled = $true; Synced = $false; Role = 'Global Administrator'; RoleDefinitionId = $ga; AssignmentType = $Type; Held = $Held; GroupId = $null; GroupName = $null; Membership = '' } }
        $put = { param($Rows) & $script:Write $dir '04-role-assignments-active' @(); & $script:Write $dir '04-role-holders' $Rows; InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }; & $script:Checks $dir }
        (& $put @((& $row 'a' 'Direct' 'Assigned'), (& $row 'b' 'Eligible' 'Eligible'), (& $row 'c' 'Direct' 'Activated'))).by['ID-001'].status | Should -Be 'fail' -Because 'one person holds it for good'
        (& $put @((& $row 'a' 'Direct' 'Assigned'), (& $row 'b' 'Direct' 'Assigned'), (& $row 'c' 'Eligible' 'Eligible'), (& $row 'd' 'Eligible' 'Eligible'))).by['ID-001'].status | Should -Be 'pass' -Because 'four in all'
        (& $put @((& $row 'a' 'Direct' 'Assigned'), (& $row 'b' 'Direct' 'Assigned'), (& $row 'c' 'Eligible' 'Eligible'), (& $row 'd' 'Eligible' 'Eligible'), (& $row 'e' 'Eligible' 'Eligible'))).by['ID-001'].status | Should -Be 'fail'
        $r = (& $put @()).by['ID-001']
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'ID-062 has no answer without the file when a guest, or a holder whose account type is not said, holds a role off the list' {
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Custom Reader'; Type = 'Eligible'; Held = 'Eligible' })
        $f = & $script:Id (& $script:Priv 'priv-guest-reader-old' -NoDefinitions -UserType @{ 'reader@contoso.example' = 'Guest' } -Extra $reader)
        $f.facts.guestsWithPrivilegedRoles | Should -Be 0
        $f.notEvaluated['ID-062'] | Should -Match '04-role-privilege\.json was not collected, so whether 1 role held by guests is privileged is not known \(Custom Reader\)' -Because 'Entra may mark the role, and Microsoft''s test would fail the guest'
        $f = & $script:Id (& $script:Priv 'priv-type-reader-old' -NoDefinitions -UserType @{ 'reader@contoso.example' = $null } -Extra $reader)
        $f.notEvaluated['ID-062'] | Should -Match 'does not say whether the account is a guest: reader@contoso\.example'
        $f = & $script:Id (& $script:Priv 'priv-member-reader-old' -NoDefinitions -Extra $reader)
        $f.notEvaluated.Contains('ID-062') | Should -BeFalse -Because 'a member in a role off the list is no guest, whatever the role'
        $f.facts.guestsWithPrivilegedRoles | Should -Be 0
    }

    It 'ID-026 judges the assignment alerts of a role only Entra marks' {
        $dir = & $script:Priv 'priv-assign-alert'
        $rows = @(Get-Content -Raw (Join-Path $dir '04-pim-role-policies.json') | ConvertFrom-Json -AsHashtable)
        foreach ($r in $rows) { if ($r.Role -eq 'Global Reader') { $r.EligibleAlertToAdmins = $false } }
        & $script:Write $dir '04-pim-role-policies' $rows
        $f = & $script:Id $dir
        @($f.affected.pimAssignmentAlertGaps.name) | Should -Be @('Global Reader')
        Remove-Item -LiteralPath (Join-Path $dir '04-role-privilege.json')
        $f = & $script:Id $dir
        $f.facts.pimAssignmentAlertGaps | Should -Be 0 -Because 'without the file Global Reader is not one of the roles judged'
        $f.notes['ID-026'] | Should -Match '04-role-privilege\.json was not collected, so the roles Entra marks privileged were not read' -Because 'the check says it judged the catalog''s list only'
    }

    It 'ID-026 has no answer when a role the file does not classify has a policy and no gap is found' {
        # Every alert is on; Custom Approver's definition came back without the flag, and it has a policy.
        $f = & $script:Id (& $script:Priv 'priv-assign-unknown')
        $f.notEvaluated['ID-026'] | Should -Match 'does not say whether 1 role held here is privileged \(Custom Approver\)'
    }

    It 'ID-059 counts a stale holder of a role only Entra marks' {
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' })
        $dir = & $script:Priv 'priv-stale' -Extra $reader
        $rows = @(Get-Content -Raw (Join-Path $dir '06-users-admins.json') | ConvertFrom-Json -AsHashtable)
        foreach ($r in $rows) {
            $when = $(if ($r.UserPrincipalName -eq 'reader@contoso.example') { '2025-01-01T00:00:00Z' } else { '2026-11-20T00:00:00Z' })
            $r.LastInteractiveSignIn = $when; $r.LastNonInteractiveSignIn = $when; $r.LastSuccessfulSignIn = $when; $r.CreatedDateTime = '2024-01-01T00:00:00Z'
        }
        & $script:Write $dir '06-users-admins' $rows
        & $script:Write $dir '06-users-summary' @{ Total = 10; Members = 10; Guests = 0; SignInActivityAvailable = $true }
        $f = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { param($D) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureIdentityFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} -AsOf ([datetime]'2026-11-29T00:00:00Z') }
        @($f.affected.privilegedHoldersStale.name) | Should -Be @('Auditor')
    }

    Context 'ID-059 with a stale holder of a role the catalog''s list leaves out' {
        BeforeAll {
            $script:Stale = {
                param([string] $Name, [hashtable] $Who, [switch] $NoDefinitions)
                $dir = & $script:Priv $Name -Extra @($Who) -NoDefinitions:$NoDefinitions
                $rows = @(Get-Content -Raw (Join-Path $dir '06-users-admins.json') | ConvertFrom-Json -AsHashtable)
                foreach ($r in $rows) {
                    $when = $(if ($r.UserPrincipalName -eq $Who.Upn) { '2025-01-01T00:00:00Z' } else { '2026-11-20T00:00:00Z' })
                    $r.LastInteractiveSignIn = $when; $r.LastNonInteractiveSignIn = $when; $r.LastSuccessfulSignIn = $when; $r.CreatedDateTime = '2024-01-01T00:00:00Z'
                }
                & $script:Write $dir '06-users-admins' $rows
                & $script:Write $dir '06-users-summary' @{ Total = 10; Members = 10; Guests = 0; SignInActivityAvailable = $true }
                InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { param($D) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureIdentityFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} -AsOf ([datetime]'2026-11-29T00:00:00Z') }
            }
            $script:Approver = @{ Id = 'p-c1'; Upn = 'approver@contoso.example'; Name = 'Approver'; Role = 'Custom Approver'; Type = 'Assigned'; Held = 'Direct' }
        }

        It 'has no answer for a stale holder of a role the file does not classify' {
            $f = & $script:Stale 'priv-stale-unknown' $script:Approver
            $f.facts.privilegedHoldersStale | Should -Be 0
            $f.notEvaluated['ID-059'] | Should -Match 'does not say whether 1 role held here is privileged \(Custom Approver\)'
        }

        It 'has no answer without the file when no holder of a role on the catalog''s list is stale' {
            # Entra marks roles privileged beyond the catalog's sixteen: without the file a stale holder of one of them
            # could be there unseen.
            $f = & $script:Stale 'priv-stale-old' $script:Approver -NoDefinitions
            $f.facts.privilegedHoldersStale | Should -BeNullOrEmpty -Because 'none found on the list is not none'
            $f.notEvaluated['ID-059'] | Should -Match '04-role-privilege\.json was not collected, so the roles Entra marks privileged were not read'
        }

        It 'fails without the file on a stale holder of a role on the catalog''s list' {
            $f = & $script:Stale 'priv-stale-old-list' @{ Id = 'p-h2'; Upn = 'helper@contoso.example'; Name = 'Old Helper'; Role = 'Helpdesk Administrator'; Type = 'Assigned'; Held = 'Direct' } -NoDefinitions
            $f.facts.privilegedHoldersStale | Should -Be 1
            @($f.affected.privilegedHoldersStale.name) | Should -Be @('Old Helper')
            $f.notEvaluated.Contains('ID-059') | Should -BeFalse -Because 'a stale holder found on the list is a finding with or without the file'
            $f.notes['ID-059'] | Should -Match '04-role-privilege\.json was not collected'
        }
    }

    It 'ID-002 has no answer without the file when no permanent assignment on the catalog''s list is found, and fails on one that is' {
        # Without the file a permanent holder of a role Entra marks, off the catalog's list, could be there unseen. That
        # is so with or without a Global Reader among the holders.
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' })
        foreach ($extra in @(, @()) + @(, $reader)) {
            $dir = & $script:Priv "priv-perm-old-$($extra.Count)" -NoDefinitions -Extra $extra
            & $script:StandingOnly $dir @('reader@contoso.example')
            $f = & $script:Id $dir
            $f.facts.permanentPrivilegedOutsideBreakGlass | Should -BeNullOrEmpty
            $f.notEvaluated['ID-002'] | Should -Match '04-role-privilege\.json was not collected, so the roles Entra marks privileged were not read'
        }
        $dir = & $script:Priv 'priv-perm-old-list' -NoDefinitions -Extra $reader
        & $script:StandingOnly $dir @('help@contoso.example', 'reader@contoso.example')
        $f = & $script:Id $dir
        $f.facts.permanentPrivilegedOutsideBreakGlass | Should -Be 1 -Because 'a permanent Helpdesk Administrator is a finding with or without the file'
        $f.notEvaluated.Contains('ID-002') | Should -BeFalse
        $f.notes['ID-002'] | Should -Match '04-role-privilege\.json was not collected'
        $f.reasons['ID-002'] | Should -Match 'Global Reader, 1 account \(reader@contoso\.example\)' -Because 'the heads-up needs no mark from Entra'
    }

    Context 'ID-002 and the two reader roles' {
        BeforeAll {
            $script:GlobalReader = @{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' }
            $script:SecurityReader = @{ Id = 'p-r2'; Upn = 'watcher@contoso.example'; Name = 'Watcher'; Role = 'Security Reader'; Type = 'Assigned'; Held = 'Direct' }
            $script:Marks = @{ 'Security Reader' = $true }
            # Runs one tenant: -Keep names who holds a role for good.
            $script:Two = {
                param([string] $Name, [hashtable[]] $Extra, [string[]] $Keep, [hashtable] $Flags = $script:Marks)
                $dir = & $script:Priv $Name -Extra $Extra -Flags $Flags
                & $script:StandingOnly $dir $Keep
                $dir
            }
            $script:Readers = 'reader@contoso.example', 'watcher@contoso.example'
            # A group that holds a role for good and was not opened.
            $script:ClosedGroup = {
                param([string] $Dir, [string] $Role, $RoleId, [string] $Type = 'Assigned')
                $file = $(if ($Type -eq 'Eligible') { '04-role-assignments-pim-eligible' } else { '04-role-assignments-active' })
                $rows = @(Get-Content -Raw (Join-Path $Dir "$file.json") | ConvertFrom-Json -AsHashtable)
                $row = [ordered]@{ Role = $Role; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01T00:00:00Z'; PrincipalType = 'group'; PrincipalName = 'SG-Closed'; PrincipalUpn = $null; PrincipalSynced = $false; PrincipalId = 'g-closed' }
                if ($RoleId) { $row.RoleDefinitionId = $RoleId }
                & $script:Write $Dir $file (@($rows) + @($row))
                & $script:Write $Dir '04-role-holders-summary' @{ Holders = 1; GroupsHoldingRoles = 1; GroupsRead = 0; GroupsNotRead = @('SG-Closed'); EligibleMembersNotRead = @() }
            }
        }

        It 'passes with a heads-up that names the accounts and how many, when only readers are permanent' {
            $r = (& $script:Checks (& $script:Two 'rd-pass' @($script:GlobalReader, $script:SecurityReader) $script:Readers)).by['ID-002']
            $r.status | Should -Be 'pass'
            $r.reason | Should -Match '^Heads-up: 2 accounts hold permanent read access to security settings'
            $r.reason | Should -Match 'Global Reader, 1 account \(reader@contoso\.example\); Security Reader, 1 account \(watcher@contoso\.example\)'
            $r.reason | Should -Match 'through PIM'
            $r.reason | Should -Match 'BitLocker recovery keys'
            $r.reason | Should -Not -Match '\bsafe\b'
            $r.judgedOnPart | Should -BeNullOrEmpty -Because 'everything was read'
            $r.affectedCount | Should -Be 0
        }

        It 'fails on another permanent role, says so first and gives the heads-up after it' {
            $r = (& $script:Checks (& $script:Two 'rd-fail' @($script:GlobalReader) ($script:Readers + 'help@contoso.example'))).by['ID-002']
            $r.status | Should -Be 'fail'
            $r.reason | Should -Match '^1 permanent privileged assignment outside break-glass\. Heads-up: 1 account holds'
            @($r.affected.name) | Should -Be @('Help Desk: Helpdesk Administrator')
            $r.observed['permanentPrivilegedOutsideBreakGlass'] | Should -Be 1
        }

        It 'has no reason to give when nobody is a permanent reader, or only a break-glass account is' {
            $r = (& $script:Checks (& $script:Two 'rd-none' @() @('help@contoso.example'))).by['ID-002']
            $r.status | Should -Be 'fail'; $r.reason | Should -BeNullOrEmpty
            $bg = @{ Id = 'p-b'; Upn = 'breakglass01@contoso.example'; Name = 'BreakGlass-01'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' }
            $r = (& $script:Checks (& $script:Two 'rd-bg' @($bg) @('breakglass01@contoso.example'))).by['ID-002']
            $r.status | Should -Be 'pass'; $r.reason | Should -BeNullOrEmpty
        }

        It 'matches by template id: a custom role called Global Reader counts, and a reader under another name does not' {
            $custom = $script:GlobalReader.Clone(); $custom.RoleId = '11111111-2222-3333-4444-555555555555'
            $r = (& $script:Checks (& $script:Two 'rd-custom' @($custom) $script:Readers)).by['ID-002']
            $r.status | Should -Be 'fail'
            @($r.affected.name) | Should -Be @('Auditor: Global Reader')
            $both = $script:GlobalReader.Clone(); $both.RoleId = $custom.RoleId
            $r = (& $script:Checks (& $script:Two 'rd-custom-both' @($script:GlobalReader, $both) $script:Readers)).by['ID-002']
            $r.status | Should -Be 'fail' -Because 'the built-in role held beside it does not hide the custom one'
            $r.reason | Should -Match 'Heads-up: 1 account holds'
            $renamed = $script:GlobalReader.Clone(); $renamed.Role = 'Lecteur global'; $renamed.RoleId = $script:ReaderId['Global Reader'].ToUpperInvariant()
            $r = (& $script:Checks (& $script:Two 'rd-renamed' @($renamed) $script:Readers)).by['ID-002']
            $r.status | Should -Be 'pass'
        }

        It 'has no answer for a reader''s name with no id when nothing else fails, and keeps a fail with a note' {
            $noId = $script:GlobalReader.Clone(); $noId.RoleId = ''
            $r = (& $script:Checks (& $script:Two 'rd-noid' @($noId) $script:Readers)).by['ID-002']
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match 'named Global Reader or Security Reader'
            $r = (& $script:Checks (& $script:Two 'rd-noid-fail' @($noId) ($script:Readers + 'help@contoso.example'))).by['ID-002']
            $r.status | Should -Be 'fail' -Because 'the Helpdesk Administrator is a finding whatever the row is'
            $r.judgedOnPart | Should -Match 'named Global Reader or Security Reader'
            @($r.affected.name) | Should -Be @('Help Desk: Helpdesk Administrator')
            $r = (& $script:Checks (& $script:Two 'rd-noid-unmarked' @($noId) $script:Readers @{ 'Global Reader' = $false })).by['ID-002']
            $r.status | Should -Be 'pass' -Because 'no role of that name is privileged, so which one it is changes nothing'
        }

        It 'is never unanswerable because of a reader row: unclassified, incomplete, or held by a group that was not opened' {
            $unmarked = @{ 'Global Reader' = $null; 'Security Reader' = $null }
            $r = (& $script:Checks (& $script:Two 'rd-unclassified' @($script:GlobalReader, $script:SecurityReader) $script:Readers $unmarked)).by['ID-002']
            $r.status | Should -Be 'pass' -Because 'the readers do not count, whatever their mark'
            $dir = & $script:Two 'rd-group' @() @()
            & $script:ClosedGroup $dir 'Global Reader' $script:ReaderId['Global Reader']
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'
            $r.reason | Should -Match '^Heads-up: the members of 1 group that holds Global Reader or Security Reader for good were not read'
            $dir = & $script:Two 'rd-vague' @($script:GlobalReader) $script:Readers
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-active.json') | ConvertFrom-Json -AsHashtable)
            foreach ($x in $rows) { if ($x.Role -eq 'Global Reader') { $x.Remove('PrincipalType') } }
            & $script:Write $dir '04-role-assignments-active' $rows
            $holders = @(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
            foreach ($x in $holders) { if ($x.Role -eq 'Global Reader') { $x.Remove('UserPrincipalName') } }
            & $script:Write $dir '04-role-holders' $holders
            $t = & $script:Checks $dir
            $t.by['ID-002'].status | Should -Be 'pass' -Because 'a row that assigns a reader role cannot change the answer, whoever it names'
            $t.by['ID-001'].status | Should -Be 'notEvaluated' -Because 'the other checks read the incomplete rows as before'
        }

        It 'still has no answer for an unopened group that holds another privileged role, or a reader''s name with no id' {
            foreach ($case in @(@{ N = 'rd-group-ga'; Role = 'Global Administrator'; Id = 'r-GlobalAdministrator' }, @{ N = 'rd-group-noid'; Role = 'Global Reader'; Id = $null }, @{ N = 'rd-group-custom'; Role = 'Global Reader'; Id = '11111111-2222-3333-4444-555555555555' })) {
                $dir = & $script:Two $case.N @() @()
                & $script:ClosedGroup $dir $case.Role $case.Id
                (& $script:Checks $dir).by['ID-002'].status | Should -Be 'notEvaluated' -Because $case.N
            }
            $dir = & $script:Two 'rd-vague-other' @() @()
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-active.json') | ConvertFrom-Json -AsHashtable)
            $rows[0].Remove('PrincipalType'); & $script:Write $dir '04-role-assignments-active' $rows
            (& $script:Checks $dir).by['ID-002'].status | Should -Be 'notEvaluated'
        }

        It 'reads the role id from the assignments on a run from before the role holders' {
            $dir = & $script:Two 'rd-old' @($script:GlobalReader) $script:Readers
            Remove-Item (Join-Path $dir '04-role-holders.json'), (Join-Path $dir '04-role-holders-summary.json')
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-active.json') | ConvertFrom-Json -AsHashtable | Where-Object { $_.Role -eq 'Global Reader' })
            & $script:Write $dir '04-role-assignments-active' $rows
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'
            $r.reason | Should -Match 'Global Reader, 1 account \(reader@contoso\.example\)'
        }

        It 'fails <Role> held permanently, under its real template id<Cisa>' -ForEach @(
            # Microsoft's built-in roles page, read 2026-11-30. The first eight are CISA's highly privileged roles
            # (MS.AAD.7.4v1; ScubaGear v2.0.0, ScubaConfigDefaults.json privilegedRoles).
            @{ Role = 'Global Administrator'; Template = '62e90394-69f5-4237-9190-012177145e10'; Cisa = ' (CISA)' }
            @{ Role = 'Privileged Role Administrator'; Template = 'e8611ab8-c189-46e8-94e1-60213ab1f814'; Cisa = ' (CISA)' }
            @{ Role = 'User Administrator'; Template = 'fe930be7-5e62-47db-91af-98c3a49a38b1'; Cisa = ' (CISA)' }
            @{ Role = 'SharePoint Administrator'; Template = 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'; Cisa = ' (CISA)' }
            @{ Role = 'Exchange Administrator'; Template = '29232cdf-9323-42fd-ade2-1d097af3e4de'; Cisa = ' (CISA)' }
            @{ Role = 'Hybrid Identity Administrator'; Template = '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2'; Cisa = ' (CISA)' }
            @{ Role = 'Application Administrator'; Template = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'; Cisa = ' (CISA)' }
            @{ Role = 'Cloud Application Administrator'; Template = '158c047a-c907-4556-b7ef-446551a6b5f7'; Cisa = ' (CISA)' }
            @{ Role = 'Authentication Administrator'; Template = 'c4e39bd9-1100-46d3-8c65-fb160da0071f'; Cisa = '' }
            @{ Role = 'Billing Administrator'; Template = 'b0f54661-2d74-4c50-afa3-1ec803f12efe'; Cisa = '' }
            @{ Role = 'Conditional Access Administrator'; Template = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'; Cisa = '' }
            @{ Role = 'Helpdesk Administrator'; Template = '729827e3-9c14-49f7-bb1b-9608f156bbb8'; Cisa = '' }
            @{ Role = 'Password Administrator'; Template = '966707d0-3269-4727-9be2-8c3a10f19b9d'; Cisa = '' }
            @{ Role = 'Privileged Authentication Administrator'; Template = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'; Cisa = '' }
            @{ Role = 'Security Administrator'; Template = '194ae4cb-b126-40b2-bd5b-6091b380977d'; Cisa = '' }
            @{ Role = 'Intune Administrator'; Template = '3a2c62db-5318-420d-8d74-23affee5d9d5'; Cisa = '' }
        ) {
            $who = @{ Id = 'p-e'; Upn = 'holder@contoso.example'; Name = 'Holder'; Role = $Role; RoleId = $Template; Type = 'Assigned'; Held = 'Direct' }
            $r = (& $script:Checks (& $script:Two "rd-id-$Template" @($who, $script:GlobalReader) ($script:Readers + 'holder@contoso.example'))).by['ID-002']
            $r.status | Should -Be 'fail'
            @($r.affected.name) | Should -Be @("Holder: $Role")
        }

        It 'excepts exactly the two reader roles' {
            $ids = InModuleScope TenantKeep.Posture { @($script:PostureStandingReaderRole.get_Keys()) }
            @($ids | Sort-Object) | Should -Be @('5d6b6bb7-de71-4623-b4af-96380a352509', 'f2ef992c-3afb-46b9-b7cf-a126ee74c451')
        }

        It 'leaves ID-003 counting a synced person once, whatever ids the rows of one role name carry (<Case>)' -ForEach @(@{ Case = 'a custom role of the same name'; Other = '11111111-2222-3333-4444-555555555555' }, @{ Case = 'one row without an id'; Other = '' }) {
            $second = $script:GlobalReader.Clone(); $second.RoleId = $Other
            $dir = & $script:Two "rd-id003-$($Case.Length)" @($script:GlobalReader, $second) $script:Readers
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
            foreach ($x in $rows) { if ($x.UserPrincipalName -eq 'reader@contoso.example') { $x.Synced = $true } }
            & $script:Write $dir '04-role-holders' $rows
            $t = & $script:Checks $dir
            $t.identity.adminsSyncedFromOnPrem | Should -Be 1
            @($t.by['ID-003'].affected.name) | Should -Be @('Auditor: Global Reader')
            $t.by['ID-003'].status | Should -Be 'fail'
        }

        It 'counts an account with both roles once, and says how many more than five there are' {
            $both = $script:SecurityReader.Clone(); $both.Id = 'p-r1'; $both.Upn = 'reader@contoso.example'
            $r = (& $script:Checks (& $script:Two 'rd-both' @($script:GlobalReader, $both) $script:Readers)).by['ID-002']
            $r.reason | Should -Match '^Heads-up: 1 account holds'
            $r.reason | Should -Match 'Global Reader, 1 account \(reader@contoso\.example\); Security Reader, 1 account \(reader@contoso\.example\)'
            $r.reason | Should -Match 'Global Reader and Security Reader can both read BitLocker recovery keys'
            $seven = @(1..7 | ForEach-Object { $x = $script:GlobalReader.Clone(); $x.Id = "p-m$_"; $x.Upn = "r$_@contoso.example"; $x })
            $r = (& $script:Checks (& $script:Two 'rd-seven' $seven @($seven.Upn))).by['ID-002']
            $r.reason | Should -Match '^Heads-up: 7 accounts hold'
            $r.reason | Should -Match 'Global Reader, 7 accounts \(r1@contoso\.example, .*r5@contoso\.example and 2 more\)'
        }

        It 'says nothing of an unopened group that is only eligible for a reader role' {
            $dir = & $script:Two 'rd-group-eligible' @() @()
            & $script:ClosedGroup $dir 'Global Reader' $script:ReaderId['Global Reader'] -Type 'Eligible'
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'; $r.reason | Should -BeNullOrEmpty
        }

        It 'says in the heads-up that rows naming a reader role could not be read' {
            # In the role holders, with no sign-in name; beside another reader that was read.
            $dir = & $script:Two 'rd-unread-holders' @($script:GlobalReader, $script:SecurityReader) $script:Readers
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
            foreach ($x in $rows) { if ($x.Role -eq 'Global Reader') { $x.Remove('UserPrincipalName') } }
            & $script:Write $dir '04-role-holders' $rows
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'
            $r.reason | Should -Match 'Security Reader, 1 account \(watcher@contoso\.example\)\. There may be more: 1 row of 04-role-holders\.json that assigns Global Reader or Security Reader is incomplete\.'
            # The same rows, eligible: who may take the role up is not who holds it for good.
            foreach ($x in $rows) { if ($x.Role -eq 'Global Reader') { $x.Held = 'Eligible'; $x.AssignmentType = 'Eligible' } }
            & $script:Write $dir '04-role-holders' $rows
            (& $script:Checks $dir).by['ID-002'].reason | Should -Not -Match 'There may be more'
            # In the assignments alone, and nobody else a reader.
            $dir = & $script:Two 'rd-unread-active' @() @()
            $rows = @(Get-Content -Raw (Join-Path $dir '04-role-assignments-active.json') | ConvertFrom-Json -AsHashtable)
            $rows += [ordered]@{ Role = 'Global Reader'; RoleDefinitionId = $script:ReaderId['Global Reader']; AssignmentType = 'Assigned' }
            & $script:Write $dir '04-role-assignments-active' $rows
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'
            $r.reason | Should -Match '^Heads-up: 1 row of 04-role-assignments-active\.json that assigns Global Reader or Security Reader is incomplete\.'
        }

        It 'names both files for one broken assignment, so it does not read as two, and is true when the missing piece is the <Missing>' -ForEach @(
            @{ Missing = 'role''s name'; Holder = 'Role'; Assignment = 'Role' }
            @{ Missing = 'holder'; Holder = 'UserPrincipalName'; Assignment = 'PrincipalType' }
        ) {
            $dir = & $script:Two "rd-unread-both-$Holder" @($script:GlobalReader, $script:SecurityReader) $script:Readers
            foreach ($f in @{ name = '04-role-holders'; gone = $Holder }, @{ name = '04-role-assignments-active'; gone = $Assignment }) {
                $rows = @(Get-Content -Raw (Join-Path $dir "$($f.name).json") | ConvertFrom-Json -AsHashtable)
                foreach ($x in $rows) { if ($x.Role -eq 'Global Reader') { $x.Remove($f.gone) } }
                & $script:Write $dir $f.name $rows
            }
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'
            $r.reason | Should -Match 'There may be more: 1 row of 04-role-holders\.json and 1 row of 04-role-assignments-active\.json that assign Global Reader or Security Reader are incomplete \(one assignment can be in both\)\.'
            $r.reason | Should -Not -Match '2 row'
            $r.reason | Should -Not -Match 'do not say who holds it'
        }

        It 'says nothing of an unopened group whose reader assignment is activated, which ends by itself' {
            $dir = & $script:Two 'rd-group-activated' @() @()
            & $script:ClosedGroup $dir 'Global Reader' $script:ReaderId['Global Reader'] -Type 'Activated'
            $r = (& $script:Checks $dir).by['ID-002']
            $r.status | Should -Be 'pass'; $r.reason | Should -BeNullOrEmpty
        }

        It 'leaves ID-026, ID-027, ID-059, ID-061 and ID-062 judging <Role>' -ForEach @(@{ Role = 'Global Reader' }, @{ Role = 'Security Reader' }) {
            $who = @{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = $Role; Type = 'Assigned'; Held = 'Direct' }
            $n = "rd-five-$($Role -replace ' ')"
            $flags = @{ 'Security Reader' = $true; 'Custom Approver' = $false }
            $dir = & $script:Priv $n -NoSecurity -Extra @($who) -Flags $flags -UserType @{ 'reader@contoso.example' = 'Guest' }
            $rows = @(Get-Content -Raw (Join-Path $dir '06-users-admins.json') | ConvertFrom-Json -AsHashtable)
            foreach ($x in $rows) {
                $when = $(if ($x.UserPrincipalName -eq 'reader@contoso.example') { '2025-01-01T00:00:00Z' } else { [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') })
                $x.LastInteractiveSignIn = $when; $x.LastNonInteractiveSignIn = $when; $x.CreatedDateTime = '2024-01-01T00:00:00Z'
            }
            & $script:Write $dir '06-users-admins' $rows
            & $script:Write $dir '06-users-summary' @{ Total = 10; Members = 10; Guests = 0; SignInActivityAvailable = $true }
            $policies = @(Get-Content -Raw (Join-Path $dir '04-pim-role-policies.json') | ConvertFrom-Json -AsHashtable)
            foreach ($x in $policies) { if ($x.Role -eq $Role) { $x.EligibleAlertToAdmins = $false; $x.ActivationAlertToAdmins = $false } }
            & $script:Write $dir '04-pim-role-policies' $policies
            $t = & $script:Checks $dir
            @($t.by['ID-026'].affected.name) | Should -Be @($Role)
            @($t.by['ID-027'].affected.name) | Should -Be @($Role)
            @($t.by['ID-059'].affected.name) | Should -Be @('Auditor')
            $t.identity.otherPrivilegedRoleHolders | Should -Be 3 -Because 'ID-061 counts Helpdesk, User Administrator and the reader'
            $t.by['ID-061'].status | Should -Be 'pass'
            @($t.by['ID-062'].affected).Count | Should -Be 1
            $t.by['ID-062'].status | Should -Be 'fail'
        }
    }

    It 'ID-027 fails a role Entra marks privileged whose PIM policy did not come back, and asks nothing of a role it does not mark' {
        $f = & $script:Id (& $script:Priv 'priv-policy' -NoPolicy 'Global Reader', 'Exchange Administrator')
        @($f.affected.pimActivationAlertGaps.name) | Should -Be @('Global Reader')
        $f.affected.pimActivationAlertGaps[0].detail | Should -Match '^no PIM policy came back for this role'
        $f = & $script:Id (& $script:Priv 'priv-policy-old' -NoDefinitions -NoPolicy 'Global Reader')
        $f.facts.pimActivationAlertGaps | Should -BeNullOrEmpty -Because 'a role Entra marks may have no policy, or its alert off, and nothing read says'
        $f.notEvaluated['ID-027'] | Should -Match '04-role-privilege\.json was not collected, so the roles Entra marks privileged were not read'
        # Global Reader's activation alert off with no recipients, and no file: no answer, never a pass.
        $dir = & $script:Priv 'priv-alert-old' -NoDefinitions
        $rows = @(Get-Content -Raw (Join-Path $dir '04-pim-role-policies.json') | ConvertFrom-Json -AsHashtable)
        foreach ($r in $rows) { if ($r.Role -eq 'Global Reader') { $r.ActivationAlertToAdmins = $false } }
        & $script:Write $dir '04-pim-role-policies' $rows
        $r = (& $script:Checks $dir).by['ID-027']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '04-role-privilege\.json'
        # A gap on the catalog's list still fails without the file, with the note.
        foreach ($r in $rows) { if ($r.Role -eq 'Global Administrator') { $r.ActivationAlertToAdmins = $false } }
        & $script:Write $dir '04-pim-role-policies' $rows
        $f = & $script:Id $dir
        @($f.affected.pimActivationAlertGaps.name) | Should -Be @('Global Administrator')
        $f.notEvaluated.Contains('ID-027') | Should -BeFalse
        $f.notes['ID-027'] | Should -Match 'the roles Entra marks privileged were not read: only the 16 roles TenantKeep lists were judged'
    }
}
