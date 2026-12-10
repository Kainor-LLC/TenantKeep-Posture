# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# How privileged roles are handed out, as CISA's MS.AAD.7.2 and MS.AAD.7.5 ask (ScubaGear v2.0.0,
# PowerShell/ScubaGear/Rego/AADConfig.rego):
#   ID-057: no more Global Administrators than people who hold a narrower privileged role and not Global
#           Administrator, every person who holds a role counted (no application), eligible and through a group included;
#   ID-058: no active assignment to a privileged role without a start time, which is how an assignment made
#           outside Privileged Identity Management reads in its schedule instance.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-provisioning-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Roles = @{
        'Global Administrator' = '62e90394-69f5-4237-9190-012177145e10'; 'Exchange Administrator' = '29232cdf-9323-42fd-ade2-1d097af3e4de'
        'User Administrator' = 'fe930be7-5e62-47db-91af-98c3a49a38b1'; 'Helpdesk Administrator' = '729827e3-9c14-49f7-bb1b-9608f156bbb8'
        'Application Administrator' = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'; 'Reports Reader' = '4a5d8f65-41da-4de4-8968-e035b65339cf'
    }
    # One assignment row as the collector writes it from a schedule instance; -Start $null is one with no start time.
    $script:Assign = {
        param([string] $Role, [string] $Type, [string] $Who, [string] $PrincipalType = 'user', [object] $Start = '2026-06-01T09:00:00Z')
        [ordered]@{
            Role = $Role; RoleDefinitionId = $script:Roles[$Role]; AssignmentType = $Type; MemberType = 'Direct'; DirectoryScopeId = '/'
            StartDateTime = $Start; EndDateTime = $null; PrincipalType = $PrincipalType; PrincipalName = $Who
            PrincipalUpn = $(if ($PrincipalType -eq 'user') { "$Who@contoso.example" }); PrincipalSynced = $false; PrincipalId = "id-$Who"
        }
    }
    $script:Copy = { param($Row) $c = [ordered]@{}; foreach ($k in @($Row.Keys)) { $c[$k] = $Row[$k] }; $c }
    # The role holders the collector writes from those rows: a person as the row names them, a group's people as given.
    $script:Tenant = {
        param([string] $Name, [object[]] $Active, [object[]] $Eligible = @(), [hashtable] $Members = @{}, [string[]] $GroupsNotRead = @(), [object] $Summary = 'pim', [switch] $NoEligibleFile)
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        $holders = @(foreach ($a in @($Active) + @($Eligible)) {
                $eligibleRow = $a['AssignmentType'] -eq 'Eligible'
                $people = $(if ($a['PrincipalType'] -eq 'user') { , @(@{ who = $a.PrincipalName; held = $(if ($eligibleRow) { 'Eligible' } else { 'Direct' }); membership = '' }) }
                    elseif ($a['PrincipalType'] -eq 'group' -and $a.PrincipalName -notin $GroupsNotRead) { , @(@($Members[$a.PrincipalName]) | ForEach-Object { @{ who = $_; held = $(if ($eligibleRow) { 'EligibleGroup' } else { 'Group' }); membership = 'Member' } }) }
                    else { , @() })
                foreach ($p in $people) {
                    [ordered]@{
                        UserId = "id-$($p.who)"; UserPrincipalName = "$($p.who)@contoso.example"; DisplayName = $p.who; AccountEnabled = $true; Synced = $false
                        Role = $a.Role; RoleDefinitionId = $a.RoleDefinitionId; DirectoryScopeId = '/'; AssignmentType = $a.AssignmentType; Held = $p.held
                        GroupId = $(if ($p.membership) { $a.PrincipalId }); GroupName = $(if ($p.membership) { $a.PrincipalName }); Membership = $p.membership
                    }
                }
            })
        $files = @{
            '04-role-assignments-active' = @($Active); '04-role-holders' = $holders
            '04-role-holders-summary' = @{ Holders = @($holders | ForEach-Object { $_.UserPrincipalName } | Sort-Object -Unique).Count; GroupsNotRead = @($GroupsNotRead); EligibleMembersNotRead = @() }
        }
        if (-not $NoEligibleFile) { $files['04-role-assignments-pim-eligible'] = @($Eligible) }
        if ($Summary) { $files['04-role-assignments-summary'] = @{ source = $Summary; active = @($Active).Count; eligible = @($Eligible).Count } }
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject $files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        $dir
    }
    $script:Facts = {
        param([string] $Dir, [hashtable] $Thresholds = @{}, [string[]] $Licenses = @())
        InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds; L = $Licenses } { Clear-PostureEvidenceCache -Confirm:$false; $p = Import-PostureProfile; $p['licenses'] = @($L); Get-PostureIdentityFact -Evidence $D -OrgProfile $p -Thresholds $T }
    }
    $script:Judge = {
        param([string] $Dir, [string] $Baseline = 'standard')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $Dir -Domain identity -Baseline $Baseline -ProfilePath $script:Licensed -OutputPath (Join-Path $Dir 'out') -PassThru
        $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
        $by
    }
    $a = $script:Assign
    # Two Global Administrators, one of them also Exchange Administrator; a narrower administrator of each kind.
    $script:Balanced = @(
        (& $a 'Global Administrator' 'Assigned' 'bg1'), (& $a 'Global Administrator' 'Assigned' 'gina')
        (& $a 'Exchange Administrator' 'Assigned' 'gina'), (& $a 'Exchange Administrator' 'Assigned' 'ed')
        (& $a 'Reports Reader' 'Assigned' 'rita')
    )
    $script:BalancedEligible = @((& $a 'User Administrator' 'Eligible' 'una'))
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Global Administrators against the holders of narrower privileged roles (ID-057, MS.AAD.7.2)' {
    It 'passes as many Global Administrators as narrower administrators, counting a person who holds both once, as a Global Administrator' {
        $dir = & $script:Tenant 'ratio-pass' $script:Balanced $script:BalancedEligible
        $f = & $script:Facts $dir
        $f.facts.globalAdminHolders | Should -Be 2
        $f.facts.narrowerRoleHolders | Should -Be 2 -Because 'ed and the eligible una; gina holds Global Administrator, and Reports Reader is not a privileged role'
        $f.facts.globalAdminsBeyondRatio | Should -Be 0
        $f.notEvaluated.Contains('ID-057') | Should -BeFalse
        (& $script:Judge $dir)['ID-057'].status | Should -Be 'pass'
    }

    It 'fails more Global Administrators than narrower administrators, an eligible one and one through a group counted, and lists them' {
        $active = @($script:Balanced) + @((& $script:Assign 'Global Administrator' 'Assigned' 'Tier0' 'group'))
        $eligible = @($script:BalancedEligible) + @((& $script:Assign 'Global Administrator' 'Eligible' 'eve'))
        $dir = & $script:Tenant 'ratio-fail' $active $eligible -Members @{ Tier0 = @('tom') }
        $f = & $script:Facts $dir
        $f.facts.globalAdminHolders | Should -Be 4
        $f.facts.narrowerRoleHolders | Should -Be 2
        $f.facts.globalAdminsBeyondRatio | Should -Be 2
        @($f.affected.globalAdminHolders | ForEach-Object { $_.name }) | Should -Be @('bg1', 'eve', 'gina', 'tom')
        $r = (& $script:Judge $dir)['ID-057']
        $r.status | Should -Be 'fail'
    }

    It 'counts people only: a service principal that holds a role is on neither side, as CISA counts users and ScubaGear reads only its privileged users' {
        $sp = @((& $script:Assign 'Global Administrator' 'Assigned' 'Sync App' 'servicePrincipal'), (& $script:Assign 'Application Administrator' 'Assigned' 'Mail App' 'servicePrincipal'))
        $f = & $script:Facts (& $script:Tenant 'ratio-sp' (@($script:Balanced) + $sp) $script:BalancedEligible)
        $f.facts.globalAdminHolders | Should -Be 2
        $f.facts.narrowerRoleHolders | Should -Be 2 -Because 'an application in a narrower role does not allow one more Global Administrator'
        @($f.affected.globalAdminHolders | ForEach-Object { $_.name }) | Should -Be @('bg1', 'gina')
        # Two Global Administrators against one person: an application in a narrower role does not even the count.
        $f = & $script:Facts (& $script:Tenant 'ratio-sp-fail' (@($script:Balanced | Where-Object { $_.PrincipalName -ne 'ed' }) + $sp) -Eligible @())
        $f.facts.narrowerRoleHolders | Should -Be 0
        $f.facts.globalAdminsBeyondRatio | Should -Be 2
    }

    It 'counts only CISA''s eight roles as narrower under narrowerRoleList cisa, and holds a looser ratio when one is set' {
        $active = @($script:Balanced | Where-Object { $_.PrincipalName -ne 'ed' }) + @((& $script:Assign 'Helpdesk Administrator' 'Assigned' 'hal'))
        $dir = & $script:Tenant 'ratio-cisa' $active $script:BalancedEligible
        (& $script:Facts $dir).facts.globalAdminsBeyondRatio | Should -Be 0 -Because 'Helpdesk Administrator is one of the catalog''s privileged roles'
        $cisa = & $script:Facts $dir @{ narrowerRoleList = 'cisa' }
        $cisa.facts.narrowerRoleHolders | Should -Be 1 -Because 'Helpdesk Administrator is not one of the eight roles CISA names'
        $cisa.facts.globalAdminsBeyondRatio | Should -Be 1
        (& $script:Facts $dir @{ narrowerRoleList = 'cisa'; maxGlobalAdminRatio = 2 }).facts.globalAdminsBeyondRatio | Should -Be 0
        (& $script:Judge $dir 'cisa-scuba')['ID-057'].status | Should -Be 'fail' -Because 'the CISA SCuBA baseline counts CISA''s eight roles'
    }

    It 'has no answer when a group whose people are unknown could change the result' {
        # Failing, and the unread group holds a narrower role: its people could even the count.
        $active = @($script:Balanced) + @((& $script:Assign 'Global Administrator' 'Assigned' 'bg2'), (& $script:Assign 'User Administrator' 'Assigned' 'Helpers' 'group'))
        $f = & $script:Facts (& $script:Tenant 'ratio-unread-narrow' $active $script:BalancedEligible -GroupsNotRead 'Helpers')
        $f.notEvaluated['ID-057'] | Should -Match '^3 Global Administrators and 2 holders of a narrower role among the role holders that were read, but the members of 1 group\(s\) that hold a role were not read \(Helpers\)'
        # Passing, and the unread group holds Global Administrator.
        $active = @($script:Balanced) + @((& $script:Assign 'Global Administrator' 'Assigned' 'Tier0' 'group'))
        $f = & $script:Facts (& $script:Tenant 'ratio-unread-ga' $active $script:BalancedEligible -GroupsNotRead 'Tier0')
        $f.notEvaluated['ID-057'] | Should -Match 'Tier0'
    }

    It 'stands by a result the unread group cannot change, and says so' {
        # Failing, and the unread group holds Global Administrator: its people can only add to it.
        $active = @($script:Balanced) + @((& $script:Assign 'Global Administrator' 'Assigned' 'bg2'), (& $script:Assign 'Global Administrator' 'Assigned' 'Tier0' 'group'))
        $f = & $script:Facts (& $script:Tenant 'ratio-unread-fail' $active $script:BalancedEligible -GroupsNotRead 'Tier0')
        $f.notEvaluated.Contains('ID-057') | Should -BeFalse
        $f.facts.globalAdminsBeyondRatio | Should -Be 1
        $f.notes['ID-057'] | Should -Match '^Judged on the role holders that were read; the members of 1 group\(s\) that hold Global Administrator were not read \(Tier0\)'
        # Passing, and the unread group holds a narrower role only.
        $active = @($script:Balanced) + @((& $script:Assign 'User Administrator' 'Assigned' 'Helpers' 'group'))
        $f = & $script:Facts (& $script:Tenant 'ratio-unread-pass' $active $script:BalancedEligible -GroupsNotRead 'Helpers')
        $f.notEvaluated.Contains('ID-057') | Should -BeFalse
        $f.facts.globalAdminsBeyondRatio | Should -Be 0
        $f.notes['ID-057'] | Should -Match 'Helpers'
    }

    It 'has no answer when who is eligible was not read and the tenant has PIM, or may have' {
        $dir = & $script:Tenant 'ratio-fallback' $script:Balanced -Summary 'roleAssignments'
        (& $script:Facts $dir @{} @('P1', 'P2')).notEvaluated['ID-057'] | Should -Match 'PIM was refused.*has Entra ID P2'
        (& $script:Facts $dir).notEvaluated['ID-057'] | Should -Match 'neither the profile''s licences nor the run''s subscriptions say'
        $p1 = & $script:Facts $dir @{} @('P1')
        $p1.notEvaluated.Contains('ID-057') | Should -BeFalse -Because 'without P2 or Governance nobody is eligible, so the empty list is the whole answer'
        $p1.facts.narrowerRoleHolders | Should -Be 1
        $p1.facts.globalAdminsBeyondRatio | Should -Be 1
        (& $script:Judge (& $script:Tenant 'ratio-noeligible' $script:Balanced -NoEligibleFile))['ID-057'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer when no Global Administrator was read, since every tenant has one' {
        $f = & $script:Facts (& $script:Tenant 'ratio-no-ga' @($script:Balanced | Where-Object { $_.Role -ne 'Global Administrator' }) $script:BalancedEligible)
        $f.facts.globalAdminHolders | Should -Be 0
        $f.notEvaluated['ID-057'] | Should -Match '^No Global Administrator among the role holders that were read'
    }

    It 'has no answer without the role assignments, with rows that do not say what they are, or with a ratio that is not a number' {
        $empty = Join-Path $script:Root 'ratio-empty'; New-Item -ItemType Directory -Path $empty | Out-Null
        (& $script:Facts $empty).notEvaluated['ID-057'] | Should -Match '04-role-assignments-active.json was not collected'
        $vague = @($script:Balanced) + @([ordered]@{ Role = 'Global Administrator'; PrincipalName = 'someone' })
        (& $script:Facts (& $script:Tenant 'ratio-vague' $vague $script:BalancedEligible)).notEvaluated['ID-057'] | Should -Match '^1 row of 04-role-assignments-active\.json does not say what holds the role'
        # A role holder's row that does not say which role: that person could be either kind.
        $dir = & $script:Tenant 'ratio-holder-unsaid' $script:Balanced $script:BalancedEligible
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $dir '04-role-holders.json') | ConvertFrom-Json -AsHashtable)
        $rows[0].Remove('Role')
        ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath (Join-Path $dir '04-role-holders.json')
        (& $script:Facts $dir).notEvaluated['ID-057'] | Should -Match '1 row\(s\) of 04-role-holders.json do not say who holds which role'
        $dir = & $script:Tenant 'ratio-threshold' $script:Balanced $script:BalancedEligible
        (& $script:Facts $dir @{ maxGlobalAdminRatio = 'one' }).notEvaluated['ID-057'] | Should -Match '^The threshold maxGlobalAdminRatio is set to ''one'''
        (& $script:Facts $dir @{ maxGlobalAdminRatio = 'Infinity' }).notEvaluated['ID-057'] | Should -Match '^The threshold maxGlobalAdminRatio is set to ''Infinity'', which is not a finite number'
        (& $script:Facts $dir @{ narrowerRoleList = 'all' }).notEvaluated['ID-057'] | Should -Match '^The threshold narrowerRoleList is set to ''all'', which is not one of'
    }
}

Describe 'The licence the PIM checks ask for (ID-026, ID-027, ID-058)' {
    It 'is Entra ID P2 or Entra ID Governance, which includes PIM and is sold on P1 or P2' {
        $dir = & $script:Tenant 'pim-licence' $script:Balanced $script:BalancedEligible
        $ask = {
            param([string[]] $Licence)
            $p = Join-Path $dir 'licence-profile.json'
            @{ version = 1; licenses = @($Licence) } | ConvertTo-Json | Set-Content -LiteralPath $p
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $p -OutputPath (Join-Path $dir 'out') -PassThru
            $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
            $by
        }
        foreach ($held in @('P1', 'P2'), @('P1', 'Governance'), @('P1', 'EntraSuite')) {
            $by = & $ask $held
            foreach ($id in 'ID-026', 'ID-027', 'ID-058') { [string]$by[$id].reason | Should -Not -Match '^Requires' -Because "$id on $($held -join ', ')" }
            $by['ID-058'].status | Should -Be 'pass'
        }
        $by = & $ask @('P1')
        foreach ($id in 'ID-026', 'ID-027', 'ID-058') { $by[$id].reason | Should -Be 'Requires P2 or Governance or EntraSuite.' }
    }
}

Describe 'Privileged roles assigned outside PIM (ID-058, MS.AAD.7.5)' {
    It 'passes when every active assignment to a privileged role has a start time' {
        $dir = & $script:Tenant 'pim-pass' $script:Balanced $script:BalancedEligible
        $f = & $script:Facts $dir
        $f.facts.privilegedAssignedOutsidePim | Should -Be 0
        (& $script:Judge $dir)['ID-058'].status | Should -Be 'pass'
    }

    It 'fails an active assignment with no start time, whoever holds it, and leaves alone a role that is not privileged' {
        $active = @($script:Balanced) + @(
            (& $script:Assign 'Exchange Administrator' 'Assigned' 'Mail Admins' 'group' $null)
            (& $script:Assign 'Application Administrator' 'Assigned' 'Sync App' 'servicePrincipal' $null)
            (& $script:Assign 'Reports Reader' 'Assigned' 'rob' 'user' $null)
        )
        $dir = & $script:Tenant 'pim-fail' $active $script:BalancedEligible -Members @{ 'Mail Admins' = @('ed') }
        $f = & $script:Facts $dir
        $f.facts.privilegedAssignedOutsidePim | Should -Be 2
        @($f.affected.privilegedAssignedOutsidePim | ForEach-Object { "$($_.name) | $($_.detail)" }) | Should -Be @(
            'Mail Admins: Exchange Administrator | group, assigned outside PIM: the assignment has no start time'
            'Sync App: Application Administrator | servicePrincipal, assigned outside PIM: the assignment has no start time'
        )
        (& $script:Judge $dir)['ID-058'].status | Should -Be 'fail'
    }

    It 'counts only CISA''s eight roles under pimRoleList cisa' {
        $active = @($script:Balanced) + @((& $script:Assign 'Helpdesk Administrator' 'Assigned' 'hal' 'user' $null))
        $dir = & $script:Tenant 'pim-cisa' $active $script:BalancedEligible
        (& $script:Facts $dir).facts.privilegedAssignedOutsidePim | Should -Be 1
        (& $script:Facts $dir @{ pimRoleList = 'cisa' }).facts.privilegedAssignedOutsidePim | Should -Be 0
        (& $script:Facts $dir @{ pimRoleList = 'some' }).notEvaluated['ID-058'] | Should -Match '^The threshold pimRoleList is set to ''some'''
    }

    It 'has no answer when the assignments were not read from PIM, since plain role assignments carry no start time' {
        $rows = @($script:Balanced | ForEach-Object { $r = & $script:Copy $_; $r.Remove('StartDateTime'); $r.Remove('EndDateTime'); $r })
        $f = & $script:Facts (& $script:Tenant 'pim-fallback' $rows -Summary 'roleAssignments')
        $f.notEvaluated['ID-058'] | Should -Match 'read as plain role assignments because PIM was refused'
        $f = & $script:Facts (& $script:Tenant 'pim-nosummary' $script:Balanced $script:BalancedEligible -Summary $null)
        $f.notEvaluated['ID-058'] | Should -Match '04-role-assignments-summary.json does not say the assignments were read from PIM'
        (& $script:Judge (& $script:Tenant 'pim-nosummary-judged' $script:Balanced $script:BalancedEligible -Summary $null))['ID-058'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer when a privileged row does not say its start time, and still fails on one that has none' {
        $unsaid = & $script:Copy (& $script:Assign 'User Administrator' 'Assigned' 'uma'); $unsaid.Remove('StartDateTime')
        $f = & $script:Facts (& $script:Tenant 'pim-unsaid' (@($script:Balanced) + @($unsaid)) $script:BalancedEligible)
        $f.notEvaluated['ID-058'] | Should -Match '^No privileged role assigned outside PIM among the assignments that say when they start, but 1 row of 04-role-assignments-active.json does not say'
        $f = & $script:Facts (& $script:Tenant 'pim-unsaid-fail' (@($script:Balanced) + @($unsaid) + @((& $script:Assign 'Global Administrator' 'Assigned' 'bg2' 'user' $null))) $script:BalancedEligible)
        $f.notEvaluated.Contains('ID-058') | Should -BeFalse
        $f.facts.privilegedAssignedOutsidePim | Should -Be 1
        $f.notes['ID-058'] | Should -Match '1 row of 04-role-assignments-active.json does not say'
        $empty = Join-Path $script:Root 'pim-empty'; New-Item -ItemType Directory -Path $empty | Out-Null
        (& $script:Facts $empty).notEvaluated['ID-058'] | Should -Match '04-role-assignments-active.json was not collected'
    }
}
