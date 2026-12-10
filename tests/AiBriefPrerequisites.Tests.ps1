# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# ai-brief.md: the state of each prerequisite the plan names, from the demo tenant's evidence altered one way at a
# time. Split from AiBrief.Tests.ps1, which says what else it holds the brief to, so that the gate can run them at once.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'AiBriefSetup.ps1')
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'The state of a prerequisite' {
    BeforeAll {
        # The facts of the demo run with its evidence and its results altered.
        $script:FactsOf = {
            param([scriptblock] $Change = {}, [hashtable] $Status = @{}, [scriptblock] $ProfileChange)
            $run = & $script:Copy
            & $Change $run.Evidence
            if ($ProfileChange) { & $script:EditProfile $run.Client $ProfileChange }
            $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
            $m['results'] = @($m['results'] | ForEach-Object { $x = [ordered]@{}; foreach ($k in $_.get_Keys()) { $x[$k] = $_[$k] }; if ($Status.ContainsKey([string]$x.id)) { $x.status = $Status[[string]$x.id] }; $x })
            InModuleScope TenantKeep.Posture -Parameters @{ R = $run; M = $m } {
                Clear-PostureEvidenceCache -Confirm:$false
                Get-PostureBriefFact -Evidence $R.Evidence -Catalog (Import-PostureCheckCatalog) -OrgProfile (Import-PostureProfile -Path (Join-Path $R.Client 'profile.json')) -Report $M
            }
        }
        $script:Need = { param($Facts, [string] $Name) @($Facts.facts.requires | Where-Object { $_.name -eq $Name })[0] }
        $script:EditSku = {
            param([string] $Evidence, [scriptblock] $Edit)
            $f = Join-Path $Evidence '01-subscribed-skus.json'
            $rows = @(Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10)
            & $Edit @($rows | Where-Object { $_['skuPartNumber'] -eq 'SPE_E5' })[0]
            ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath $f
        }
    }

    It 'is to confirm for a licence whose <Case>' -ForEach @(
        @{ Case = 'plan is not set up'; Say = 'lists the plan as not set up'; Edit = { param($s) foreach ($p in $s['servicePlans']) { if ($p['servicePlanName'] -like 'AAD_PREMIUM*') { $p['provisioningStatus'] = 'Disabled' } } } }
        @{ Case = 'plan waits to be set up'; Say = 'lists the plan as not set up'; Edit = { param($s) foreach ($p in $s['servicePlans']) { $p['provisioningStatus'] = 'PendingInput' } } }
        @{ Case = 'subscription is suspended'; Say = 'is not enabled'; Edit = { param($s) $s['capabilityStatus'] = 'Suspended' } }
        @{ Case = 'subscription is in its grace period'; Say = 'is not enabled'; Edit = { param($s) $s['capabilityStatus'] = 'Warning' } }
        @{ Case = 'subscription does not say its state'; Say = 'does not say whether it is enabled'; Edit = { param($s) $s.Remove('capabilityStatus') } }
        @{ Case = 'subscription has no licences in it'; Say = 'has no licences in it'; Edit = { param($s) $s['prepaidUnits']['enabled'] = 0 } }
        @{ Case = 'subscription does not say how many it holds'; Say = 'does not say how many'; Edit = { param($s) $s['prepaidUnits'].Remove('enabled') } }
        @{ Case = 'subscription lists no plans'; Say = 'does not list its service plans'; Edit = { param($s) $s.Remove('servicePlans') } }
        @{ Case = 'subscription lists its plans as none'; Say = 'does not list its service plans'; Edit = { param($s) $s['servicePlans'] = @() } }
        @{ Case = 'plan is not in the list of a suite that includes it'; Say = 'does not list the plan'; Edit = { param($s) $s['servicePlans'] = @($s['servicePlans'] | Where-Object { $_['servicePlanName'] -notlike 'AAD_PREMIUM*' }) } }
    ) {
        $edit = $Edit
        $p1 = & $script:Need (& $script:FactsOf { param($ev) & $script:EditSku $ev $edit }) 'Microsoft Entra ID P1'
        $p1.state | Should -Be 'unknown'
        $p1.evidence | Should -Match "SPE_E5 $Say"
    }

    It 'is to confirm for a suite with the wanted plan not set up, and held for one that has it' {
        $off = & $script:FactsOf { param($ev) & $script:EditSku $ev { param($s) foreach ($p in $s['servicePlans']) { if ($p['servicePlanName'] -like 'MIP_S_CLP2') { $p['provisioningStatus'] = 'Disabled' } } } }
        (& $script:Need $off 'An E5 plan or premium Purview Information Protection').state | Should -Be 'unknown'
        (& $script:Need $off 'Microsoft Entra ID P1').state | Should -Be 'held'
        (& $script:Need (& $script:FactsOf) 'An E5 plan or premium Purview Information Protection').state | Should -Be 'held'
    }

    It 'is to confirm for a suite when its subscription lists its plans as none, and for a licence no other subscription brings' {
        $f = & $script:FactsOf { param($ev) & $script:EditSku $ev { param($s) $s['servicePlans'] = @() } }
        $e5 = & $script:Need $f 'An E5 plan or premium Purview Information Protection'
        $e5.state | Should -Be 'unknown'
        $e5.evidence | Should -Match 'SPE_E5 does not list its service plans'
        # Nothing about the subscription says it has Workload ID, or that it has not.
        $other = & $script:Need $f 'Microsoft Entra Workload ID'
        $other.state | Should -Be 'unknown'
        $other.evidence | Should -Match 'a subscription in it does not list its service plans'
        @($f.answers.profile | Where-Object { $_.id -eq 'licenses' })[0].seen | Should -BeNullOrEmpty -Because 'the subscriptions do not say what the profile could be compared with'
    }

    # With no subscription list, what the profile lists is read as the licence gate reads it (Get-PostureHeldLicence):
    # a suite name brings its features and counts for its broad token, so Office 365 E5 is an E5 plan and does not
    # bring Entra ID P1, Microsoft 365 E5 brings it, and a hand-written E5 stays the broad token, which brings nothing.
    It 'says the profile <Say> <Need> when it lists <Listed> and the subscriptions were not read' -ForEach @(
        @{ Listed = 'O365E5'; Need = 'An E5 plan or premium Purview Information Protection'; Say = 'lists' }
        @{ Listed = 'O365E5'; Need = 'Microsoft Entra ID P1'; Say = 'does not list' }
        @{ Listed = 'M365E5'; Need = 'Microsoft Entra ID P1'; Say = 'lists' }
        @{ Listed = 'M365E5'; Need = 'An E5 plan or premium Purview Information Protection'; Say = 'lists' }
        @{ Listed = 'E5'; Need = 'Microsoft Entra ID P1'; Say = 'does not list' }
    ) {
        $listed = $Listed
        $all = @{}; foreach ($c in @($script:Demo.Model['results'])) { $all[[string]$c.id] = 'fail' }
        $f = & $script:FactsOf { param($ev) [System.IO.File]::WriteAllText((Join-Path $ev '01-subscribed-skus.json'), '[]') } -Status $all -ProfileChange { param($p) $p['licenses'] = @($listed) }
        $need = & $script:Need $f $Need
        $need.state | Should -Be 'unknown'
        $need.evidence | Should -BeExactly "01-subscribed-skus.json is empty; the profile $Say it."
    }

    # The licence gate gates no check out on a licence the profile cannot show (cannotShow in Get-PostureHeldLicence):
    # what a hand-written M365A5 or M365G5 brings is not in bundles.json, and a detected profile records in
    # licensesUnknown what its subscriptions could not show. The brief says so instead of "does not list it".
    It 'says the profile cannot say whether it holds <Need> when <Case>' -ForEach @(
        @{ Case = 'a hand-written profile lists M365A5'; Need = 'Microsoft Entra ID P1'; Change = { param($p) $p['licenses'] = @('M365A5'); $p.Remove('licensesUnknown') } }
        @{ Case = 'a hand-written profile lists M365G5'; Need = 'Microsoft Entra ID P2'; Change = { param($p) $p['licenses'] = @('M365G5'); $p.Remove('licensesUnknown') } }
        @{ Case = 'a detected profile records it as not known'; Need = 'Microsoft Entra ID P1'; Change = { param($p) $p['licenses'] = @('O365E5'); $p['licensesUnknown'] = @{ P1 = @('AAD_PREMIUM_GOV') } } }
    ) {
        $change = $Change
        $all = @{}; foreach ($c in @($script:Demo.Model['results'])) { $all[[string]$c.id] = 'fail' }
        $f = & $script:FactsOf { param($ev) [System.IO.File]::WriteAllText((Join-Path $ev '01-subscribed-skus.json'), '[]') } -Status $all -ProfileChange $change
        $need = & $script:Need $f $Need
        $need.state | Should -Be 'unknown'
        $need.evidence | Should -BeExactly '01-subscribed-skus.json is empty; the profile cannot say whether it holds it.'
    }

    It 'is held when one subscription is out and another brings the plan' {
        $f = & $script:FactsOf { param($ev)
            & $script:EditSku $ev { param($s) $s['capabilityStatus'] = 'Suspended' }
            $p = Join-Path $ev '01-subscribed-skus.json'
            $rows = @(Get-Content -Raw -LiteralPath $p | ConvertFrom-Json -AsHashtable -Depth 10) + @{ skuPartNumber = 'ZQ_UNHEARD_OF'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 5 }; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }
            ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath $p
        }
        $p1 = & $script:Need $f 'Microsoft Entra ID P1'
        $p1.state | Should -Be 'held'
        $p1.evidence | Should -Match 'ZQ_UNHEARD_OF'
        $p1.evidenceShared | Should -Not -Match 'ZQ_'
        $p1.evidenceShared | Should -Match 'a subscription this report does not know'
    }

    Context 'a role' {
        BeforeAll {
            # The role files of a run: who is assigned the two roles the plan names (a user, a group, an application),
            # the people the collector read behind them, and what it could not read.
            $script:RolesAre = {
                param([string] $Ev, [string[]] $Assigned = @(), [object[]] $People = @(), [string[]] $NotRead = @(), [string[]] $EligibleNotRead = @(), [object[]] $Users = @())
                $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 5 | Set-Content -LiteralPath (Join-Path $Ev "$Name.json") }
                $active = @(); $holders = @()
                foreach ($role in 'Global Administrator', 'Power Platform Administrator') {
                    $active += @($Assigned | ForEach-Object { [ordered]@{ Role = $role; RoleDefinitionId = 'r'; AssignmentType = 'Assigned'; PrincipalType = $_; PrincipalName = "zq $_"; PrincipalUpn = $(if ($_ -eq 'user') { 'zq@contoso.example' }); PrincipalId = "id-$_" } })
                    $holders += @($People | ForEach-Object { $h = [ordered]@{ Role = $role; RoleDefinitionId = 'r'; AssignmentType = 'Assigned' }; foreach ($k in $_.get_Keys()) { $h[$k] = $_[$k] }; $h })
                }
                & $w '04-role-assignments-active' $active
                & $w '04-role-assignments-pim-eligible' @()
                & $w '04-role-holders' $holders
                & $w '04-role-holders-summary' @{ GroupsNotRead = $NotRead; EligibleMembersNotRead = $EligibleNotRead }
                & $w '06-users-admins' $Users
            }
            # The rows as the collector writes them: one for a person assigned the role does not say whether the
            # account is on, one for a member of a group does.
            $script:Direct = @{ UserId = 'id-user'; UserPrincipalName = 'zq@contoso.example'; DisplayName = 'zq user'; Held = 'Direct'; Membership = '' }
            $script:Member = { param($Enabled, [string] $Held = 'Group') $m = @{ UserId = 'id-m'; UserPrincipalName = 'zqm@contoso.example'; DisplayName = 'zq member'; Held = $Held; GroupId = 'id-group'; GroupName = 'zq group'; Membership = 'Member' }; if ($null -ne $Enabled) { $m.AccountEnabled = $Enabled }; $m }
            $script:RoleNeed = {
                param([hashtable] $Roles, [string] $Name = 'Global Administrator')
                $r = $Roles
                & $script:Need (& $script:FactsOf { param($ev) & $script:RolesAre $ev @r } -Status @{ 'PP-006' = 'fail'; 'ID-034' = 'fail' }) $Name
            }
        }

        It 'is held when an enabled account has it: <Case>' -ForEach @(
            @{ Case = 'assigned'; Roles = { @{ Assigned = 'user'; People = @($script:Direct); Users = @(@{ UserPrincipalName = 'ZQ@contoso.example'; AccountEnabled = $true }) } } }
            @{ Case = 'through a group'; Roles = { @{ Assigned = 'group'; People = @(& $script:Member $true) } } }
            @{ Case = 'able to activate it through a group'; Roles = { @{ Assigned = 'group'; People = @(& $script:Member $true 'EligibleGroup') } } }
            @{ Case = 'assigned, beside a group that was not read'; Roles = { @{ Assigned = 'user', 'group'; People = @($script:Direct); NotRead = 'zq group'; Users = @(@{ UserPrincipalName = 'zq@contoso.example'; AccountEnabled = $true }) } } }
        ) {
            $set = & $Roles
            foreach ($name in 'Global Administrator', 'Power Platform Administrator') {
                $need = & $script:RoleNeed $set $name
                $need.state | Should -Be 'held' -Because $name
                $need.evidence | Should -Match ': 1 enabled account holds it or can activate it\.$'
                "$($need.evidence) $($need.evidenceShared)" | Should -Not -Match 'zq'
            }
        }

        It 'is to confirm, with the reason, when <Case>' -ForEach @(
            @{ Case = 'a group whose members were not read holds it'; Say = '1 group holds it and its members were not read'; Roles = { @{ Assigned = 'group'; NotRead = 'zq group' } } }
            @{ Case = 'a group holds it and who can join was not read'; Say = 'who can join 1 group that holds it was not read'; Roles = { @{ Assigned = 'group'; EligibleNotRead = 'zq group' } } }
            @{ Case = 'a group with nobody in it holds it'; Say = '1 group holds it and nobody was found in it'; Roles = { @{ Assigned = 'group' } } }
            @{ Case = 'only a disabled account is assigned it'; Say = '1 account holds it and is disabled'; Roles = { @{ Assigned = 'user'; People = @($script:Direct); Users = @(@{ UserPrincipalName = 'zq@contoso.example'; AccountEnabled = $false }) } } }
            @{ Case = 'only a disabled account has it through a group'; Say = '1 account holds it and is disabled'; Roles = { @{ Assigned = 'group'; People = @(& $script:Member $false) } } }
            @{ Case = 'nothing says whether the account is on'; Say = '1 account holds it and the evidence does not say whether it is enabled'; Roles = { @{ Assigned = 'user'; People = @($script:Direct) } } }
            @{ Case = 'nothing says whether the member is on'; Say = 'does not say whether it is enabled'; Roles = { @{ Assigned = 'group'; People = @(& $script:Member $null) } } }
            @{ Case = 'an application holds it'; Say = '1 application holds it'; Roles = { @{ Assigned = 'servicePrincipal' } } }
            @{ Case = 'a disabled account and a group not read hold it'; Say = 'is disabled; 1 group holds it and its members were not read'; Roles = { @{ Assigned = 'user', 'group'; People = @($script:Direct); NotRead = 'zq group'; Users = @(@{ UserPrincipalName = 'zq@contoso.example'; AccountEnabled = $false }) } } }
            @{ Case = 'nobody is seen to hold it'; Say = '^Not in what was collected\.$'; Roles = { @{} } }
        ) {
            $need = & $script:RoleNeed (& $Roles)
            $need.state | Should -Be 'unknown'
            $need.evidence | Should -Match $Say
            $need.evidence | Should -Not -Match 'zq'
        }

        It 'asks the reason in the brief, and lists the role nowhere as held' {
            $run = & $script:Copy
            & $script:RolesAre $run.Evidence -Assigned 'group' -NotRead 'zq group'
            $two = & $script:Section (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text 2
            $two | Should -Match 'Who can act with the Global Administrator role when it is needed\?.*1 group holds it and its members were not read'
            $two | Should -Not -Match '(?m)^\| Role: Global Administrator'
        }

        It 'is to confirm when <File> is <State>' -ForEach @(
            @{ File = '04-role-assignments-active'; State = 'read in part' }, @{ File = '04-role-assignments-pim-eligible'; State = 'from an earlier attempt' }
            @{ File = '04-role-holders'; State = 'from an earlier attempt' }, @{ File = '04-role-holders-summary'; State = 'from an earlier attempt' }
        ) {
            $name = $File
            if ($State -eq 'read in part') { Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = $name; step = 's'; why = 'w' }) } }
            else { Mock -ModuleName TenantKeep.Posture Get-PostureStaleEvidence { @($name) } }
            $need = & $script:Need (& $script:FactsOf -Status @{ 'ID-034' = 'fail' }) 'Global Administrator'
            $need.state | Should -Be 'unknown'
            $need.evidence | Should -Match 'not read whole'
        }

        It 'does not take whether an account is on from a user list left from an earlier attempt' {
            Mock -ModuleName TenantKeep.Posture Get-PostureStaleEvidence { @('06-users-admins') }
            $need = & $script:RoleNeed @{ Assigned = 'user'; People = @($script:Direct); Users = @(@{ UserPrincipalName = 'zq@contoso.example'; AccountEnabled = $true }) }
            $need.state | Should -Be 'unknown'
            $need.evidence | Should -Match 'does not say whether it is enabled'
        }

        It 'still counts the enabled people read when the role holders step stopped at another group' {
            Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @('04-role-holders', '04-role-holders-summary' | ForEach-Object { [ordered]@{ name = $_; step = 's'; why = 'w' } }) }
            (& $script:RoleNeed @{ Assigned = 'user', 'group'; People = @($script:Direct); NotRead = 'zq group'; Users = @(@{ UserPrincipalName = 'zq@contoso.example'; AccountEnabled = $true }) }).state | Should -Be 'held'
            (& $script:RoleNeed @{ Assigned = 'group'; NotRead = 'zq group' }).evidence | Should -Match '1 group holds it and its members were not read'
        }

        It 'reads a run from before the role holders were collected: the people it names, and no group opened' {
            $old = { param([string[]] $Assigned) $a = $Assigned; & $script:Need (& $script:FactsOf { param($ev)
                        & $script:RolesAre $ev -Assigned $a -Users @(@{ UserPrincipalName = 'zq@contoso.example'; AccountEnabled = $true })
                        foreach ($f in '04-role-holders', '04-role-holders-summary') { Remove-Item -LiteralPath (Join-Path $ev "$f.json") }
                    } -Status @{ 'ID-034' = 'fail' }) 'Global Administrator' }
            (& $old @('user')).state | Should -Be 'held'
            (& $old @('group')).state | Should -Be 'unknown'
            (& $old @('group')).evidence | Should -Match '1 group holds it and its members were not read'
        }
    }

    It 'is <Want> for an Azure subscription and Sentinel when the subscription is <State>' -ForEach @(@{ State = 'Enabled'; Want = 'held' }, @{ State = 'Disabled'; Want = 'unknown' }, @{ State = $null; Want = 'unknown' }) {
        $state = $State
        $f = & $script:FactsOf { param($ev)
            $row = [ordered]@{ SubscriptionId = 's1'; Name = 'zq' }; if ($state) { $row.State = $state }
            ConvertTo-Json -InputObject @($row) | Set-Content -LiteralPath (Join-Path $ev 'az-01-subscriptions.json')
            ConvertTo-Json -InputObject @(@{ Workspace = 'w'; SubscriptionId = 's1'; WorkspaceId = 'x'; Connectors = '' }) | Set-Content -LiteralPath (Join-Path $ev 'az-15-sentinel.json')
        } -Status @{ 'AZ-057' = 'fail' }
        (& $script:Need $f 'An Azure subscription').state | Should -Be $Want
        (& $script:Need $f 'Microsoft Sentinel').state | Should -Be $Want
        (& $script:Need $f 'An Azure subscription').evidence | Should -Match $(if ($Want -eq 'held') { '1 enabled subscription the run could read' } else { '1 listed, and none of them is said to be enabled' })
        @($f.answers.profile | Where-Object { $_.id -eq 'azure' })[0].state | Should -Be $(if ($Want -eq 'held') { 'contradicted' } else { 'given' })
    }

    # The demo's profile says azure: none, which is also what New-PostureProfile writes before anyone is asked, so it is
    # never taken as an answer: a subscription stays to confirm whatever the profile says.
    It 'is to confirm for an Azure subscription and Sentinel nothing was read of, when the profile <Case>' -ForEach @(
        @{ Case = 'does not say whether Azure is used'; Azure = $null }
        @{ Case = 'says Azure is a platform only'; Azure = 'platform' }
        @{ Case = 'says Azure holds workloads'; Azure = 'workloads' }
        @{ Case = 'says Azure is not used, which is also its default'; Azure = 'none' }
    ) {
        $azure = $Azure
        $f = & $script:FactsOf -Status @{ 'AZ-057' = 'fail' } -ProfileChange { param($p) if ($null -eq $azure) { $p.Remove('azure') } else { $p['azure'] = $azure } }
        (& $script:Need $f 'An Azure subscription').state | Should -Be 'unknown'
        (& $script:Need $f 'Microsoft Sentinel').state | Should -Be 'unknown'
        (& $script:Need $f 'An Azure subscription').profileSaysNone | Should -Be ($azure -eq 'none')
    }

    It 'says the profile''s none may be its default, and does not call a subscription missing on it' {
        $need = & $script:Need (& $script:FactsOf -Status @{ 'AZ-057' = 'fail' }) 'An Azure subscription'
        $need.evidence | Should -Match '^The profile says Azure is not used, which is also what it holds before anyone is asked; az-01-subscriptions\.json was not read\.$'
    }

    It 'keeps Sentinel to confirm when the profile says none and workspaces are listed with no subscription list' {
        $f = & $script:FactsOf { param($ev) ConvertTo-Json -InputObject @(@{ Workspace = 'w'; SubscriptionId = 's1'; WorkspaceId = 'x'; Connectors = '' }) | Set-Content -LiteralPath (Join-Path $ev 'az-15-sentinel.json') } -Status @{ 'AZ-057' = 'fail' }
        $sentinel = & $script:Need $f 'Microsoft Sentinel'
        $sentinel.state | Should -Be 'unknown'
        $sentinel.evidence | Should -Match 'az-15-sentinel\.json: 1 listed'
    }

    It 'stays to confirm when the profile says Azure is not used and a subscription is listed that is not said to be enabled' {
        $f = & $script:FactsOf { param($ev) ConvertTo-Json -InputObject @(@{ SubscriptionId = 's1'; Name = 'zq'; State = 'Disabled' }) | Set-Content -LiteralPath (Join-Path $ev 'az-01-subscriptions.json') } -Status @{ 'AZ-057' = 'fail' }
        (& $script:Need $f 'An Azure subscription').state | Should -Be 'unknown' -Because 'a listed subscription is evidence the profile''s none may be out of date'
    }
}
