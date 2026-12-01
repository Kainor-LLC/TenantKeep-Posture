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
        param([string] $Name, [switch] $NoHolders, [string[]] $GroupsNotRead = @(), [string[]] $EligibleNotRead = @(), [hashtable] $Methods = @{}, [int] $ExtraGlobalAdmins = 0)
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
            & $script:Write $dir '04-role-holders-summary' @{ Holders = @($holders | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique).Count; GroupsHoldingRoles = 1; GroupsRead = $(if ($opened) { 1 } else { 0 }); GroupsNotRead = @($GroupsNotRead); EligibleMembersNotRead = @($EligibleNotRead) }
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
        $run = Invoke-PostureChecks -Evidence $Dir -Domain auth, identity -PassThru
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

    It 'counts Global Administrators as people: the group''s two members, not the group as one (ID-001)' {
        $r = $script:T.by['ID-001']
        $r.observed['globalAdmins'] | Should -Be 4
        $r.status | Should -Be 'pass'
        @($r.affected | Where-Object { $_.name -eq 'Tina Tier' })[0].detail | Should -Be 'user tina.tier0@contoso.example (through the group SG-Tier0-Admins)'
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

        It 'has no count of Global Administrators: two were seen and the group''s people are unknown (ID-001)' {
            $r = $script:T.by['ID-001']
            $r.status | Should -Be 'notEvaluated' -Because 'two would pass, and the group could hold twenty more'
            $r.reason | Should -Match '^2 Global Administrator\(s\) among the role holders that were read, but 1 group\(s\) hold Global Administrator'
            $r.reason | Should -Match 'Resume-PostureRun -Collector Entra'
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
        $t.by['ID-001'].reason | Should -Match '^At least 7: 1 group\(s\) hold Global Administrator'
    }

    It 'says so in the collector''s own words when it could not open the group' {
        $t = & $script:Checks (& $script:Tenant 'denied' -GroupsNotRead 'SG-Tier0-Admins')
        $t.by['AU-008'].reason | Should -Be 'Judged on the 4 administrators that were read; the members of 1 group(s) that hold a role were not read (SG-Tier0-Admins).'
        $t.by['ID-001'].status | Should -Be 'notEvaluated'
    }

    It 'treats who can join a group as unknown for who is an administrator, not for who holds the role today' {
        $t = & $script:Checks (& $script:Tenant 'pim-denied' -EligibleNotRead 'SG-Tier0-Admins')
        $t.by['AU-008'].reason | Should -Match 'who can join 1 group\(s\) that hold a role through PIM for Groups was not read \(SG-Tier0-Admins\)'
        $t.by['ID-001'].status | Should -Be 'pass' -Because 'the members were read: the people who hold the role today are known'
        $t.by['ID-001'].reason | Should -BeNullOrEmpty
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
            $assign = { param($p) [ordered]@{ Role = $p.Role; RoleDefinitionId = "r-$($p.Role -replace ' ', '')"; AssignmentType = $p.Type; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01T00:00:00Z'; PrincipalType = 'user'; PrincipalName = $p.Name; PrincipalUpn = $p.Upn; PrincipalSynced = $false; PrincipalId = $p.Id } }
            & $script:Write $dir '04-role-assignments-active' @($people | Where-Object { $_.Type -ne 'Eligible' } | ForEach-Object { & $assign $_ })
            & $script:Write $dir '04-role-assignments-pim-eligible' @($people | Where-Object { $_.Type -eq 'Eligible' } | ForEach-Object { & $assign $_ })
            & $script:Write $dir '04-role-assignments-summary' @{ source = 'pim'; active = 1; eligible = 1 }
            & $script:Write $dir '04-role-holders' @($people | ForEach-Object { [ordered]@{ UserId = $_.Id; UserPrincipalName = $_.Upn; DisplayName = $_.Name; AccountEnabled = $true; Synced = $false; Role = $_.Role; RoleDefinitionId = "r-$($_.Role -replace ' ', '')"; DirectoryScopeId = '/'; AssignmentType = $_.Type; Held = $_.Held; GroupId = $null; GroupName = $null; Membership = '' } })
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
                        $row = [ordered]@{ Id = "r-$($_ -replace ' ', '')"; DisplayName = $_; IsBuiltIn = ($_ -ne 'Custom Approver') }
                        if ($null -ne $flag[$_]) { $row.IsPrivileged = $flag[$_] }
                        $row
                    })
            }
            $policy = { param([string] $Role) [ordered]@{ Role = $Role; RoleDefinitionId = "r-$($Role -replace ' ', '')"; PolicyId = "p-$($Role -replace ' ', '')"; MaxActivationHours = 8; ActivationExpirationRequired = $true; ActivationMfaRequired = $true; ActivationJustificationRequired = $true; ActivationTicketRequired = $false; ApprovalRequired = $true; EligibleAlertToAdmins = $true; EligibleAlertOtherRecipients = 0; ActiveAlertToAdmins = $true; ActiveAlertOtherRecipients = 0; ActivationAlertToAdmins = $true; ActivationAlertOtherRecipients = 0 } }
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
        $f.notEvaluated['ID-061'] | Should -Match 'do not say whether they are members of the group or can join it \(joiner@contoso\.example\)'
    }

    It 'ID-061 has no answer without the file, or when a role it could not classify could lower a share at or over half' {
        $r = (& $script:Checks (& $script:Priv 'priv-nofile' -NoDefinitions)).by['ID-061']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '04-role-privilege\.json'
        $f = & $script:Id (& $script:Priv 'priv-unknown' -NoSecurity -Extra @(@{ Id = 'p-c1'; Upn = 'approver@contoso.example'; Name = 'Approver'; Role = 'Custom Approver'; Type = 'Assigned'; Held = 'Direct' }))
        $f.notEvaluated['ID-061'] | Should -Match '04-role-privilege\.json does not say whether 1 role\(s\) held here are privileged \(Custom Approver\)'
        $f = & $script:Id (& $script:Priv 'priv-unknown-pass' -Extra @(@{ Id = 'p-c1'; Upn = 'approver@contoso.example'; Name = 'Approver'; Role = 'Custom Approver'; Type = 'Assigned'; Held = 'Direct' }))
        $f.notEvaluated.Contains('ID-061') | Should -BeFalse -Because 'one more holder of another role could only lower a share already under half'
        $f.notes['ID-061'] | Should -Match 'Custom Approver'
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

    It 'ID-062 has no answer without the file when a guest, or a holder whose account type is not said, holds a role off the list' {
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Eligible'; Held = 'Eligible' })
        $f = & $script:Id (& $script:Priv 'priv-guest-reader-old' -NoDefinitions -UserType @{ 'reader@contoso.example' = 'Guest' } -Extra $reader)
        $f.facts.guestsWithPrivilegedRoles | Should -Be 0
        $f.notEvaluated['ID-062'] | Should -Match '04-role-privilege\.json was not collected, so whether 1 role\(s\) held by guests are privileged is not known \(Global Reader\)' -Because 'Entra may mark the role, and Microsoft''s test would fail the guest'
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
        $f.notEvaluated['ID-026'] | Should -Match 'does not say whether 1 role\(s\) held here are privileged \(Custom Approver\)'
    }

    It 'ID-059 counts a stale holder of a role only Entra marks' {
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' })
        $dir = & $script:Priv 'priv-stale' -Extra $reader
        $rows = @(Get-Content -Raw (Join-Path $dir '06-users-admins.json') | ConvertFrom-Json -AsHashtable)
        foreach ($r in $rows) {
            $when = $(if ($r.UserPrincipalName -eq 'reader@contoso.example') { '2025-01-01T00:00:00Z' } else { '2026-11-20T00:00:00Z' })
            $r.LastInteractiveSignIn = $when; $r.LastNonInteractiveSignIn = $when; $r.CreatedDateTime = '2024-01-01T00:00:00Z'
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
                    $r.LastInteractiveSignIn = $when; $r.LastNonInteractiveSignIn = $when; $r.CreatedDateTime = '2024-01-01T00:00:00Z'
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
            $f.notEvaluated['ID-059'] | Should -Match 'does not say whether 1 role\(s\) held here are privileged \(Custom Approver\)'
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
        # ID-002 counts every role Entra marks privileged, Global Reader among them: without the file a permanent
        # holder of a role off the catalog's list could be there unseen.
        $standingOnly = {
            param([string] $Dir, [string[]] $Keep)
            $rows = @(Get-Content -Raw (Join-Path $Dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
            foreach ($r in $rows) { if ($r.UserPrincipalName -notin $Keep) { $r.AssignmentType = 'Eligible'; $r.Held = 'Eligible' } }
            & $script:Write $Dir '04-role-holders' $rows
        }
        $reader = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' })
        $dir = & $script:Priv 'priv-perm-old' -NoDefinitions -Extra $reader
        & $standingOnly $dir @('reader@contoso.example')
        $f = & $script:Id $dir
        $f.facts.permanentPrivilegedOutsideBreakGlass | Should -BeNullOrEmpty
        $f.notEvaluated['ID-002'] | Should -Match '04-role-privilege\.json was not collected, so the roles Entra marks privileged were not read'
        $dir = & $script:Priv 'priv-perm-new' -Extra $reader
        & $standingOnly $dir @('reader@contoso.example')
        $f = & $script:Id $dir
        @($f.affected.permanentPrivilegedOutsideBreakGlass.name) | Should -Be @('Auditor: Global Reader') -Because 'with the file Global Reader is a privileged role'
        $dir = & $script:Priv 'priv-perm-old-list' -NoDefinitions -Extra $reader
        & $standingOnly $dir @('help@contoso.example')
        $f = & $script:Id $dir
        $f.facts.permanentPrivilegedOutsideBreakGlass | Should -Be 1 -Because 'a permanent Helpdesk Administrator is a finding with or without the file'
        $f.notEvaluated.Contains('ID-002') | Should -BeFalse
    }

    It 'ID-002 counts a role Entra marks that is not on the catalog''s list, and says the list was used without the file' {
        $extra = @(@{ Id = 'p-r1'; Upn = 'reader@contoso.example'; Name = 'Auditor'; Role = 'Global Reader'; Type = 'Assigned'; Held = 'Direct' })
        $f = & $script:Id (& $script:Priv 'priv-reader' -Extra $extra)
        @($f.affected.permanentPrivilegedOutsideBreakGlass.name) | Should -Contain 'Auditor: Global Reader'
        $f = & $script:Id (& $script:Priv 'priv-reader-old' -NoDefinitions -Extra $extra)
        @($f.affected.permanentPrivilegedOutsideBreakGlass.name) | Should -Not -Contain 'Auditor: Global Reader'
        $f.notes['ID-002'] | Should -Match '04-role-privilege\.json was not collected'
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
