# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Get-PostureAzureFact on evidence written here, one case at a time: orphaned role assignments (AZ-015), delete locks
# on vaults (AZ-007), orphaned resources (AZ-010) and the Front Door web application firewall (AZ-035, AZ-036).
# Every value is made up.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-azfacts-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Folder, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Folder "$Name.json") }
    # A folder with the one file the provider needs before it reads anything else.
    $script:Folder = {
        param([string] $Name)
        $f = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $f -Force | Out-Null
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        & $script:Write $f 'az-01-subscriptions' @(@{ SubscriptionId = 'sub-1'; Name = 'Prod'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null })
        $f
    }
    $script:Azure = { param([string] $Folder) InModuleScope TenantKeep.Posture -Parameters @{ E = $Folder } { param($E) Get-PostureAzureFact -Evidence $E -OrgProfile @{} -Thresholds @{} } }
    $script:Judge = {
        param([string] $Folder)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Join-Path $Folder 'profile.json'
        '{ "version": 1, "azure": "workloads" }' | Set-Content -LiteralPath $pf
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $Folder -Domain azure -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }; $by
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Orphaned role assignments (AZ-015)' {
    BeforeAll {
        $script:Assignment = { param([string] $Principal, [string] $Type) [ordered]@{ Id = "ra-$Principal"; PrincipalId = $Principal; PrincipalType = $Type; RoleName = 'Reader'; RoleDefinitionId = 'r'; Scope = '/subscriptions/sub-1'; ScopeLevel = 'subscription'; SubscriptionId = 'sub-1'; CreatedOn = '2026-01-01T00:00:00Z' } }
    }

    It 'has no answer without the user, group and service principal lists when Azure names no principal Unknown' {
        $f = & $script:Folder 'orphans-unknown'
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assignment 'u-gone' 'User'))
        $r = & $script:Azure $f
        $r.facts.orphanedRoleAssignments | Should -BeNullOrEmpty -Because 'a principal that cannot be looked up is not known to exist'
        $r.notEvaluated['AZ-015'] | Should -Match '06-users, 07-groups, 10-service-principals'
        (& $script:Judge $f)['AZ-015'].status | Should -Be 'notEvaluated'
    }

    It 'still fails on an assignment Azure itself names Unknown, and passes once every principal is found' {
        $f = & $script:Folder 'orphans-typed'
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assignment 'u-gone' 'User'), (& $script:Assignment 'x-deleted' 'Unknown'))
        (& $script:Azure $f).facts.orphanedRoleAssignments | Should -Be 1
        (& $script:Judge $f)['AZ-015'].status | Should -Be 'fail'
        $g = & $script:Folder 'orphans-none'
        & $script:Write $g 'az-05-role-assignments' @((& $script:Assignment 'u-1' 'User'))
        & $script:Write $g '06-users' @(@{ Id = 'u-1'; UserPrincipalName = 'a@contoso.example'; UserType = 'Member' })
        & $script:Write $g '07-groups' @()
        & $script:Write $g '10-service-principals' @()
        (& $script:Azure $g).facts.orphanedRoleAssignments | Should -Be 0
        (& $script:Judge $g)['AZ-015'].status | Should -Be 'pass'
    }
}

Describe 'Policy assignments by scope (AZ-002, AZ-008)' {
    It 'covers a subscription from the root, from itself, or from a management group above it, whatever the case of the name' {
        $f = & $script:Folder 'policy-scope'
        & $script:Write $f 'az-01-subscriptions' @(
            @{ SubscriptionId = 'sub-a'; Name = 'Alpha'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null; ManagementGroupNames = @('Corp') }
            @{ SubscriptionId = 'sub-b'; Name = 'Beta'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null; ManagementGroupNames = @('Corp', 'Tenant Root') }
            @{ SubscriptionId = 'sub-c'; Name = 'Gamma'; State = 'Enabled'; AtTenantRoot = $true; DetailRead = $true; DetailError = $null; ManagementGroupNames = @() }
        )
        & $script:Write $f 'az-03-policy-assignments' @(
            @{ Id = 'p1'; DisplayName = 'Benchmark on Alpha'; Scope = '/subscriptions/SUB-A'; IsMcsb = $true }
            @{ Id = 'p2'; DisplayName = 'Benchmark on Corp'; Scope = '/providers/Microsoft.Management/managementGroups/corp/'; IsMcsb = $true }
            @{ Id = 'p3'; DisplayName = 'Tags on Corp'; Scope = '/providers/Microsoft.Management/managementGroups/Corp'; IsMcsb = $false }
            # A resource group is under a subscription, and covers only itself.
            @{ Id = 'p4'; DisplayName = 'Tags on a group of Gamma'; Scope = '/subscriptions/sub-c/resourceGroups/rg'; IsMcsb = $false }
        )
        $r = & $script:Azure $f
        $r.facts.subscriptionsWithoutMcsb | Should -Be 1
        @($r.affected.subscriptionsWithoutMcsb | ForEach-Object { $_.name }) | Should -Be @('Gamma')
        $r.facts.subscriptionsWithoutOwnPolicy | Should -Be 1
        @($r.affected.subscriptionsWithoutOwnPolicy | ForEach-Object { $_.name }) | Should -Be @('Gamma')
        & $script:Write $f 'az-03-policy-assignments' @(@{ Id = 'p5'; DisplayName = 'Everything'; Scope = '/'; IsMcsb = $false })
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = & $script:Azure $f
        $r.facts.subscriptionsWithoutOwnPolicy | Should -Be 0 -Because 'an assignment at the root covers every subscription'
        $r.facts.subscriptionsWithoutMcsb | Should -Be 3
    }
}

Describe 'Delete locks on vaults (AZ-007)' {
    It 'counts a lock only for its own scope and what is under it, not a resource group whose name starts the same' {
        $f = & $script:Folder 'locks'
        & $script:Write $f 'az-06-vaults' @(
            @{ Id = '/subscriptions/sub-1/resourceGroups/app/providers/Microsoft.KeyVault/vaults/kv-app'; Name = 'kv-app'; Type = 'microsoft.keyvault/vaults' }
            @{ Id = '/subscriptions/sub-1/resourceGroups/app2/providers/Microsoft.KeyVault/vaults/kv-app2'; Name = 'kv-app2'; Type = 'microsoft.keyvault/vaults' }
            @{ Id = '/subscriptions/sub-1/resourceGroups/rg3/providers/Microsoft.RecoveryServices/vaults/rsv'; Name = 'rsv'; Type = 'microsoft.recoveryservices/vaults' })
        & $script:Write $f 'az-06-locks' @(
            @{ Id = 'l1'; Name = 'keep'; Level = 'CanNotDelete'; LockedScope = '/subscriptions/sub-1/resourceGroups/app' }
            @{ Id = 'l2'; Name = 'keep'; Level = 'CanNotDelete'; LockedScope = '/subscriptions/sub-1/resourceGroups/rg3/providers/Microsoft.RecoveryServices/vaults/rsv' })
        $r = & $script:Azure $f
        $r.facts.vaultsWithoutDeleteLock | Should -Be 1
        @($r.affected.vaultsWithoutDeleteLock.name) | Should -Be @('kv-app2') -Because 'the lock on resource group app does not reach app2'
    }
}

Describe 'Orphaned resources (AZ-010)' {
    It 'adds up to zero, not to nothing, when there is nothing orphaned' {
        $f = & $script:Folder 'orphaned-resources'
        & $script:Write $f 'az-06-resources-summary' @{ Resources = 12; TaggedOwnerAndEnvironment = 12; UnattachedDisks = 0; UnusedPublicIps = 0; NicsWithoutVm = 0; EmptyResourceGroups = 0 }
        $r = & $script:Azure $f
        $r.facts.orphanedResources | Should -Be 0
        $r.facts.orphanedResources | Should -BeOfType [int]
        (& $script:Judge $f)['AZ-010'].status | Should -Be 'pass'
    }
}

Describe 'Front Door web application firewall (AZ-035, AZ-036)' {
    BeforeAll {
        # A Front Door policy in use, set up as far as its tier allows. A test changes what it is about.
        $script:Waf = {
            param([string] $Sku, [hashtable] $Set = @{})
            $p = [ordered]@{
                Kind = 'FrontDoor'; Name = 'fd-edge'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg-edge'; Sku = $Sku; Attached = 1; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true
                DefaultRuleSet = ($Sku -ne 'Standard_AzureFrontDoor'); BotRuleSet = ($Sku -eq 'Premium_AzureFrontDoor'); HttpDdosRuleSet = $false; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1
            }
            foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }
            $p
        }
    }

    It 'can pass on the Standard tier, which offers no managed rule sets, and says what it judged there' {
        $f = & $script:Folder 'fd-standard'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor'))
        $by = & $script:Judge $f
        $by['AZ-035'].status | Should -Be 'pass' -Because 'Standard has no default rule set to assign'
        $by['AZ-035'].reason | Should -Match 'Standard tier'
        $by['AZ-035'].judgedOnPart | Should -BeNullOrEmpty -Because 'every policy was read; the tier decides what there is to judge, which is not an answer on part of the data'
        $by['AZ-036'].status | Should -Be 'pass' -Because 'bot protection is Premium only'
    }

    It 'can pass on Premium without an HTTP DDoS rule set, which Front Door does not offer' {
        $f = & $script:Folder 'fd-premium'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor'))
        $by = & $script:Judge $f
        $by['AZ-035'].status | Should -Be 'pass'
        $by['AZ-036'].status | Should -Be 'pass'
    }

    It 'still holds Premium to the default and bot rule sets, and each tier to both challenge rules' {
        $f = & $script:Folder 'fd-premium-gaps'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ DefaultRuleSet = $false; BotRuleSet = $false }))
        $by = & $script:Judge $f
        $by['AZ-035'].status | Should -Be 'fail'
        $by['AZ-035'].affected[0].detail | Should -Match '^no default rule set,'
        $by['AZ-036'].status | Should -Be 'fail'
        $by['AZ-036'].affected[0].detail | Should -Match '^no bot protection rule set,'
        $g = & $script:Folder 'fd-standard-gaps'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor' @{ CaptchaRules = 0 }))
        (& $script:Judge $g)['AZ-036'].affected[0].detail | Should -Match '^no CAPTCHA rule,' -Because 'the remediation asks for a JavaScript challenge rule and a CAPTCHA rule'
    }

    It 'has no answer on a rule set that depends on the tier when the policy does not say its tier' {
        $f = & $script:Folder 'fd-no-tier'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf '' @{ DefaultRuleSet = $false; BotRuleSet = $false }))
        $r = & $script:Azure $f
        $r.facts.frontDoorWafBasicGaps | Should -BeNullOrEmpty
        $r.facts.frontDoorWafFloodGaps | Should -BeNullOrEmpty
        # With the rule sets there, the tier does not matter.
        $g = & $script:Folder 'fd-no-tier-full'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf '' @{ DefaultRuleSet = $true; BotRuleSet = $true }))
        $s = & $script:Azure $g
        $s.facts.frontDoorWafBasicGaps | Should -Be 0
        $s.facts.frontDoorWafFloodGaps | Should -Be 0
    }
}
