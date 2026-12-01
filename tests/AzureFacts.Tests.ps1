# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Get-PostureAzureFact on evidence written here, one case at a time: orphaned role assignments (AZ-015), delete locks
# on vaults (AZ-007), orphaned resources (AZ-010) and the web application firewalls (AZ-034 to AZ-036, AZ-053).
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
        param([string] $Folder, [hashtable] $ThirdParty)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Join-Path $Folder 'profile.json'
        $answers = @{ version = 1; azure = 'workloads' }; if ($ThirdParty) { $answers.thirdParty = $ThirdParty }
        $answers | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $pf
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
                DefaultRuleSet = ($Sku -ne 'Standard_AzureFrontDoor'); BotRuleSet = ($Sku -eq 'Premium_AzureFrontDoor'); HttpDdosRuleSet = ($Sku -eq 'Premium_AzureFrontDoor'); RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1
            }
            foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }
            $p
        }
    }

    It 'gives no answer on the Standard tier, which cannot run the default rules, when nothing else fails' {
        $f = & $script:Folder 'fd-standard'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor'))
        $by = & $script:Judge $f
        $by['AZ-035'].status | Should -Be 'notEvaluated' -Because 'Standard has no default rule set to assign, and the title asks for it'
        $by['AZ-035'].reason | Should -Match 'Standard tier'
        $by['AZ-035'].reason | Should -Match 'fd-edge'
        (& $script:Azure $f).facts.frontDoorWafBasicGaps | Should -BeNullOrEmpty
        $by['AZ-036'].status | Should -Be 'notEvaluated' -Because 'Microsoft offers bot protection and both challenges on Premium only, and the title asks for a defence against bots'
        $by['AZ-036'].reason | Should -Match 'Standard tier'
        $by['AZ-036'].reason | Should -Match 'fd-edge'
        (& $script:Azure $f).facts.frontDoorWafFloodGaps | Should -BeNullOrEmpty
        # Beside a Premium policy that has everything, the Standard one still leaves no answer.
        $m = & $script:Folder 'fd-mixed'
        & $script:Write $m 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor'), (& $script:Waf 'Standard_AzureFrontDoor' @{ Name = 'fd-small' }))
        $both = & $script:Judge $m
        foreach ($mixed in $both['AZ-035'], $both['AZ-036']) {
            $mixed.status | Should -Be 'notEvaluated'
            $mixed.reason | Should -Match 'fd-small'
            $mixed.reason | Should -Not -Match 'fd-edge'
        }
    }

    It 'still fails a Standard policy on what it can do, and any policy beside one' {
        foreach ($set in @{ RequestBodyCheck = $false }, @{ Mode = 'Detection' }, @{ State = 'Disabled' }) {
            $f = & $script:Folder "fd-standard-$(@($set.get_Keys())[0])"
            & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor' $set))
            $r = (& $script:Judge $f)['AZ-035']
            $r.status | Should -Be 'fail' -Because "$(@($set.get_Keys())[0]) is wrong on any tier"
            $r.reason | Should -Match 'Standard tier'
            $r.judgedOnPart | Should -BeNullOrEmpty
            $r.affected[0].detail | Should -Not -Match 'default rule set'
        }
        $g = & $script:Folder 'fd-mixed-gap'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ DefaultRuleSet = $false }), (& $script:Waf 'Standard_AzureFrontDoor' @{ Name = 'fd-small' }))
        $r = (& $script:Judge $g)['AZ-035']
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('fd-edge')
        # A Standard policy that does not say something it can do: the ordinary no answer, not the tier's.
        $h = & $script:Folder 'fd-standard-unsaid'
        $p = & $script:Waf 'Standard_AzureFrontDoor'; $p.Remove('RequestBodyCheck')
        & $script:Write $h 'az-19-waf-policies' @(, $p)
        (& $script:Judge $h)['AZ-035'].status | Should -Be 'notEvaluated'
    }

    It 'holds Premium to the HTTP DDoS rule set, which no other Front Door tier offers' {
        $n = & $script:Folder 'fd-premium-no-ddos'
        & $script:Write $n 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ HttpDdosRuleSet = $false }), (& $script:Waf 'Classic_AzureFrontDoor' @{ Name = 'fd-classic'; HttpDdosRuleSet = $false }))
        $r = (& $script:Judge $n)['AZ-036']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('fd-edge: no HTTP DDoS rule set, Prod (sub-1)')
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
        $g = & $script:Folder 'fd-premium-captcha'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ CaptchaRules = 0 }))
        (& $script:Judge $g)['AZ-036'].affected[0].detail | Should -Match '^no CAPTCHA rule,' -Because 'the remediation asks for a JavaScript challenge rule and a CAPTCHA rule'
    }

    It 'holds Standard to the rate limit rule alone, the one of the four it offers' {
        # Microsoft's pages, read 2026-11-30: custom rules only on Standard, and the JavaScript challenge and CAPTCHA
        # actions on Premium only.
        $g = & $script:Folder 'fd-standard-gaps'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor' @{ CaptchaRules = 0; ChallengeRules = 0 }))
        (& $script:Judge $g)['AZ-036'].status | Should -Be 'notEvaluated'
        $h = & $script:Folder 'fd-standard-norate'
        & $script:Write $h 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor' @{ CaptchaRules = 0; ChallengeRules = 0; RateLimitRules = 0 }))
        $r = (& $script:Judge $h)['AZ-036']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match '^no rate limit rule, '
        $r.reason | Should -Match 'Standard tier'
        $r.judgedOnPart | Should -BeNullOrEmpty
        # What it cannot have need not be said; what it can, must.
        $p = & $script:Waf 'Standard_AzureFrontDoor'; $p.Remove('CaptchaRules'); $p.Remove('ChallengeRules'); $p['RateLimitRules'] = 0
        $k = & $script:Folder 'fd-standard-nochallenge'
        & $script:Write $k 'az-19-waf-policies' @(, $p)
        (& $script:Judge $k)['AZ-036'].status | Should -Be 'fail'
        $q = & $script:Waf 'Standard_AzureFrontDoor'; $q.Remove('RateLimitRules')
        $l = & $script:Folder 'fd-standard-ratenotsaid'
        & $script:Write $l 'az-19-waf-policies' @(, $q)
        $r = (& $script:Judge $l)['AZ-036']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Not -Match 'Nothing else is wrong'
    }

    It 'has no answer on a rule set that depends on the tier when the policy does not say its tier' {
        $f = & $script:Folder 'fd-no-tier'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf '' @{ DefaultRuleSet = $false; BotRuleSet = $false }))
        $r = & $script:Azure $f
        $r.facts.frontDoorWafBasicGaps | Should -BeNullOrEmpty
        $r.facts.frontDoorWafFloodGaps | Should -BeNullOrEmpty
        # With the rule sets there, the tier does not matter.
        $g = & $script:Folder 'fd-no-tier-full'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf '' @{ DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true }))
        $s = & $script:Azure $g
        $s.facts.frontDoorWafBasicGaps | Should -Be 0
        $s.facts.frontDoorWafFloodGaps | Should -Be 0
    }
}

Describe 'Web application firewalls that are off or only watching (AZ-034, AZ-036)' {
    BeforeAll {
        $script:FrontDoor = [ordered]@{ Kind = 'FrontDoor'; Name = 'fd-edge'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg-edge'; Sku = 'Standard_AzureFrontDoor'; Attached = 1; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true; DefaultRuleSet = $false; BotRuleSet = $false; HttpDdosRuleSet = $false; HttpDdosRulesOff = 0; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1; FrontDoorProfiles = @() }
        $script:Gateway = [ordered]@{ Kind = 'ApplicationGateway'; Name = 'waf-shop'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg-web'; Sku = ''; Attached = 1; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true; HttpDdosRulesOff = 0; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 0; FrontDoorProfiles = @() }
        $script:JudgeWaf = {
            param([string] $Name, [System.Collections.IDictionary[]] $Row, [string] $Id)
            $f = & $script:Folder $Name
            & $script:Write $f 'az-19-waf-policies' @($Row)
            (& $script:Judge $f)[$Id]
        }
        $script:With = { param($Base, [hashtable] $Set, [string[]] $Without = @()) $p = [ordered]@{}; foreach ($k in $Base.get_Keys()) { $p[$k] = $Base[$k] }; foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }; foreach ($k in $Without) { $p.Remove($k) }; $p }
    }

    It 'passes a gateway policy with everything on, and fails <Breaks> (Zero Trust <Item>)' -ForEach @(
        @{ Item = '26882'; Breaks = 'a policy that is off'; Set = @{ State = 'Disabled' }; Detail = 'the policy is off, Prod (sub-1)' }
        @{ Item = '27016'; Breaks = 'a policy in Detection'; Set = @{ Mode = 'Detection' }; Detail = 'mode Detection, Prod (sub-1)' }
        @{ Item = '26882'; Breaks = 'no bot protection'; Set = @{ BotRuleSet = $false }; Detail = 'no bot protection rule set, Prod (sub-1)' }
        @{ Item = '27015'; Breaks = 'no HTTP DDoS rule set'; Set = @{ HttpDdosRuleSet = $false }; Detail = 'no HTTP DDoS rule set, Prod (sub-1)' }
        @{ Item = '27015'; Breaks = 'every rule of the HTTP DDoS rule set turned off'; Set = @{ HttpDdosRulesOff = 2 }; Detail = 'every rule of the HTTP DDoS rule set turned off, Prod (sub-1)' }
        @{ Item = '27016'; Breaks = 'no rate limit rule'; Set = @{ RateLimitRules = 0 }; Detail = 'no rate limit rule, Prod (sub-1)' }
        @{ Item = '27017'; Breaks = 'no JavaScript challenge'; Set = @{ ChallengeRules = 0 }; Detail = 'no JavaScript challenge rule, Prod (sub-1)' }
    ) {
        (& $script:JudgeWaf 'agw-good' @($script:Gateway) 'AZ-034').status | Should -Be 'pass'
        $r = & $script:JudgeWaf "agw-$(@($Set.get_Keys())[0])-$Item" @((& $script:With $script:Gateway $Set)) 'AZ-034'
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be $Detail
    }

    It 'fails a Front Door policy, Standard included, that is off, in Detection or without a rate limit rule (Zero Trust 27018)' {
        $premium = & $script:With $script:FrontDoor @{ Sku = 'Premium_AzureFrontDoor'; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true }
        (& $script:JudgeWaf 'fdp-good' @($premium) 'AZ-036').status | Should -Be 'pass'
        (& $script:JudgeWaf 'fds-good' @($script:FrontDoor) 'AZ-036').status | Should -Be 'notEvaluated' -Because 'Standard offers no defence against bots, so nothing wrong there is no pass'
        foreach ($set in @{ State = 'Disabled' }, @{ Mode = 'Detection' }, @{ RateLimitRules = 0 }) {
            $name = @($set.get_Keys())[0]
            (& $script:JudgeWaf "fdp-$name" @((& $script:With $premium $set)) 'AZ-036').status | Should -Be 'fail' -Because $name
            $r = & $script:JudgeWaf "fds-$name" @((& $script:With $script:FrontDoor $set)) 'AZ-036'
            $r.status | Should -Be 'fail' -Because $name
            $r.reason | Should -Match 'Standard tier.*state, mode and rate limit rule only'
            $r.affected[0].detail | Should -Not -Match ';'
        }
    }

    It 'has no answer on <_> that a Front Door policy does not say, and still fails on a gap that is seen' -ForEach 'State', 'Mode', 'BotRuleSet', 'HttpDdosRuleSet', 'RateLimitRules', 'ChallengeRules', 'CaptchaRules' {
        $premium = & $script:With $script:FrontDoor @{ Sku = 'Premium_AzureFrontDoor'; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true }
        (& $script:JudgeWaf "fdp-no-$_" @((& $script:With $premium @{} @($_))) 'AZ-036').status | Should -Be 'notEvaluated'
        $other = $(if ($_ -eq 'RateLimitRules') { @{ BotRuleSet = $false } } else { @{ RateLimitRules = 0 } })
        (& $script:JudgeWaf "fdp-no-$_-gap" @((& $script:With $premium $other @($_))) 'AZ-036').status | Should -Be 'fail'
        # Standard: what it cannot have need not be said, and the tier's no answer says all is well only when all it can do was read.
        $r = & $script:JudgeWaf "fds-no-$_" @((& $script:With $script:FrontDoor @{} @($_))) 'AZ-036'
        $r.status | Should -Be 'notEvaluated'
        if ($_ -in 'State', 'Mode', 'RateLimitRules') { $r.reason | Should -Not -Match 'Nothing else is wrong' }
    }

    It 'has no answer on <_> that is not there, and still fails on a gap that is' -ForEach 'State', 'Mode', 'BotRuleSet', 'HttpDdosRuleSet', 'HttpDdosRulesOff', 'RateLimitRules', 'ChallengeRules' {
        (& $script:JudgeWaf "agw-no-$_" @((& $script:With $script:Gateway @{} @($_))) 'AZ-034').status | Should -Be 'notEvaluated'
        $other = $(if ($_ -eq 'RateLimitRules') { @{ BotRuleSet = $false } } else { @{ RateLimitRules = 0 } })
        $r = & $script:JudgeWaf "agw-no-$_-gap" @((& $script:With $script:Gateway $other @($_))) 'AZ-034'
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Not -Match ';' -Because 'what is not known is not listed as a gap'
    }

    It 'passes a policy with one rule of the HTTP DDoS rule set turned off, and says so as a heads-up, on a fail too' {
        (& $script:JudgeWaf 'agw-all-on' @($script:Gateway) 'AZ-034').reason | Should -BeNullOrEmpty
        $one = & $script:With $script:Gateway @{ HttpDdosRulesOff = 1 }
        $r = & $script:JudgeWaf 'agw-one-off' @($one) 'AZ-034'
        $r.status | Should -Be 'pass' -Because 'Microsoft''s 27015 fails only a set with every rule off'
        $r.reason | Should -Match '^Heads-up: 1 policy has one rule of the HTTP DDoS rule set turned off'
        $r = & $script:JudgeWaf 'agw-one-off-gap' @((& $script:With $one @{ RateLimitRules = 0 })) 'AZ-034'
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'no rate limit rule, Prod (sub-1)'
        $r.reason | Should -Match 'Heads-up: 1 policy has one rule'
        $r.reason | Should -Not -Match 'waf-shop'
        (& $script:JudgeWaf 'agw-two-off' @($one, (& $script:With $one @{ Name = 'waf-two' })) 'AZ-034').reason | Should -Match 'Heads-up: 2 policies have one rule'
        (& $script:JudgeWaf 'agw-one-off-unknown' @((& $script:With $one @{} @('RateLimitRules'))) 'AZ-034').status | Should -Be 'notEvaluated'
    }

    It 'asks about the rules turned off only where the policy has the HTTP DDoS rule set' {
        $r = & $script:JudgeWaf 'agw-old' @((& $script:With $script:Gateway @{ HttpDdosRuleSet = $false } @('HttpDdosRulesOff'))) 'AZ-034'
        $r.status | Should -Be 'fail' -Because 'evidence from before the count still shows that the rule set is missing'
    }
}

Describe 'A WAF that stops bots in front of every Front Door Premium profile (AZ-053, Zero Trust 26884)' {
    BeforeAll {
        $script:ProfileId = '/subscriptions/sub-1/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/fd1'
        $script:EdgeWaf = {
            param([hashtable] $Set = @{}, [string[]] $Without = @())
            $p = [ordered]@{ Kind = 'FrontDoor'; Name = 'fd-edge'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg-edge'; Sku = 'Premium_AzureFrontDoor'; Attached = 1; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true; HttpDdosRulesOff = 0; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1; FrontDoorProfiles = @($script:ProfileId) }
            foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }
            foreach ($k in $Without) { $p.Remove($k) }
            $p
        }
        $script:FrontDoorProfile = { param([string] $Name = 'fd1', [string] $Sku = 'Premium_AzureFrontDoor') [ordered]@{ Name = $Name; SubscriptionId = 'sub-1'; ResourceGroup = 'rg-edge'; Sku = $Sku; Id = "/subscriptions/sub-1/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/$Name" } }
        $script:JudgeEdge = {
            param([string] $Name, $Profiles, $Waf)
            $f = & $script:Folder $Name
            if ($null -ne $Profiles) { & $script:Write $f 'az-23-front-door-profiles' @($Profiles) }
            if ($null -ne $Waf) { & $script:Write $f 'az-19-waf-policies' @($Waf) }
            (& $script:Judge $f)['AZ-053']
        }
    }

    It 'passes a Premium profile with a working policy attached, whatever the case of its id' {
        (& $script:JudgeEdge 'edge-good' (& $script:FrontDoorProfile) (& $script:EdgeWaf)).status | Should -Be 'pass'
        (& $script:JudgeEdge 'edge-two' (& $script:FrontDoorProfile) @((& $script:EdgeWaf @{ Name = 'fd-watch'; Mode = 'Detection' }), (& $script:EdgeWaf))).status | Should -Be 'pass' -Because 'one working policy on the profile is what Microsoft''s test asks'
    }

    It 'fails a Premium profile <Because>' -ForEach @(
        @{ Because = 'whose policy is off'; Set = @{ State = 'Disabled' } }
        @{ Because = 'whose policy only detects'; Set = @{ Mode = 'Detection' } }
        @{ Because = 'whose policy has no bot protection'; Set = @{ BotRuleSet = $false } }
        @{ Because = 'whose policy is on the Standard tier'; Set = @{ Sku = 'Standard_AzureFrontDoor' } }
        @{ Because = 'that no policy is attached to'; Set = @{ FrontDoorProfiles = @() } }
    ) {
        $r = & $script:JudgeEdge "edge-$(@($Set.get_Keys())[0])" (& $script:FrontDoorProfile) (& $script:EdgeWaf $Set)
        $r.status | Should -Be 'fail'
        @($r.affected.name) | Should -Be @('fd1')
    }

    It 'fails a Premium profile in a tenant with no WAF policy at all, where AZ-036 has nothing to judge' {
        $f = & $script:Folder 'edge-none'
        & $script:Write $f 'az-23-front-door-profiles' @((& $script:FrontDoorProfile))
        & $script:Write $f 'az-19-waf-policies' @()
        $by = & $script:Judge $f
        $by['AZ-053'].status | Should -Be 'fail'
        $by['AZ-053'].affected[0].detail | Should -Match '^no WAF policy attached among those read in the subscriptions' -Because 'a policy in a subscription this run did not read could be attached'
        $by['AZ-036'].status | Should -Be 'notEvaluated'
    }

    It 'is not applicable without a Premium profile, and has no answer without either file or the attachment' {
        (& $script:JudgeEdge 'edge-standard' (& $script:FrontDoorProfile 'fd-small' 'Standard_AzureFrontDoor') @()).status | Should -Be 'notApplicable'
        (& $script:JudgeEdge 'edge-empty' @() @()).status | Should -Be 'notApplicable'
        (& $script:JudgeEdge 'edge-no-profiles' $null (& $script:EdgeWaf)).status | Should -Be 'notEvaluated'
        (& $script:JudgeEdge 'edge-no-waf' (& $script:FrontDoorProfile) $null).status | Should -Be 'notEvaluated'
        $old = & $script:JudgeEdge 'edge-old' (& $script:FrontDoorProfile) (& $script:EdgeWaf @{} @('FrontDoorProfiles'))
        $old.status | Should -Be 'notEvaluated'
        $old.reason | Should -Match 'FrontDoorProfiles'
        foreach ($name in 'Kind', 'Sku', 'State', 'Mode', 'BotRuleSet') { (& $script:JudgeEdge "edge-no-$name" (& $script:FrontDoorProfile) (& $script:EdgeWaf @{} @($name))).status | Should -Be 'notEvaluated' -Because $name }
        foreach ($name in 'Id', 'Sku') { $p = & $script:FrontDoorProfile; $p.Remove($name); (& $script:JudgeEdge "edge-profile-no-$name" $p (& $script:EdgeWaf)).status | Should -Be 'notEvaluated' -Because $name }
        $two = & $script:JudgeEdge 'edge-gap-stands' @((& $script:FrontDoorProfile), (& $script:FrontDoorProfile 'fd2')) (& $script:EdgeWaf @{} @('State'))
        $two.status | Should -Be 'fail' -Because 'no policy is attached to fd2, whatever the state of the one on fd1'
        @($two.affected.name) | Should -Be @('fd2')
    }
}

Describe 'Defender CSPM on every subscription (AZ-051) and Defender for AI Services where AI accounts are (AZ-052)' {
    BeforeAll {
        $script:TwoSubs = {
            param([string] $Name)
            $f = & $script:Folder $Name
            & $script:Write $f 'az-01-subscriptions' @(
                @{ SubscriptionId = 'sub-a'; Name = 'Alpha'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null }
                @{ SubscriptionId = 'sub-b'; Name = 'Beta'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null }
                @{ SubscriptionId = 'sub-c'; Name = 'Gone'; State = 'Disabled'; AtTenantRoot = $false; DetailRead = $false; DetailError = $null })
            $f
        }
        $script:Plan = { param([string] $Sub, [string] $Plan, [string] $Tier) @{ SubscriptionId = $Sub; Plan = $Plan; Tier = $Tier; SubPlan = $null } }
    }

    It 'fails a subscription without Defender CSPM even when another has it, which AZ-004 accepts' {
        $f = & $script:TwoSubs 'cspm-one'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Standard'), (& $script:Plan 'sub-b' 'CloudPosture' 'Free'))
        & $script:Write $f 'az-06-resources-by-type' @()
        $r = & $script:Azure $f
        $r.facts.subscriptionsWithoutDefenderCspm | Should -Be 1
        @($r.affected.subscriptionsWithoutDefenderCspm | ForEach-Object { $_.name }) | Should -Be @('Beta (sub-b)')
        $by = & $script:Judge $f
        $by['AZ-051'].status | Should -Be 'fail'
        $by['AZ-004'].status | Should -Be 'pass' -Because 'AZ-004 asks for the plan on one subscription'
    }

    It 'fails a subscription the plan list does not name, and passes when every enabled subscription has it' {
        $f = & $script:TwoSubs 'cspm-absent'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Standard'))
        & $script:Write $f 'az-06-resources-by-type' @()
        (& $script:Azure $f).facts.subscriptionsWithoutDefenderCspm | Should -Be 1
        $g = & $script:TwoSubs 'cspm-all'
        & $script:Write $g 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Standard'), (& $script:Plan 'sub-b' 'CloudPosture' 'Standard'))
        & $script:Write $g 'az-06-resources-by-type' @()
        (& $script:Azure $g).facts.subscriptionsWithoutDefenderCspm | Should -Be 0 -Because 'the disabled subscription is not judged'
        (& $script:Judge $g)['AZ-051'].status | Should -Be 'pass'
    }

    It 'is covered by a cloud security posture product the profile names, and AZ-003 and AZ-052 are not' {
        $f = & $script:TwoSubs 'cspm-vendor'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Free'), (& $script:Plan 'sub-b' 'CloudPosture' 'Free'))
        & $script:Write $f 'az-06-resources-by-type' @()
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 })
        $by = & $script:Judge $f @{ cspm = 'Wiz'; edr = 'none' }
        foreach ($id in 'AZ-051', 'AZ-004') {
            $by[$id].status | Should -Be 'coveredBy' -Because $id
            $by[$id].coveredBy | Should -Be 'cspm:Wiz'
            $by[$id].reason | Should -Match '^Covered by Wiz'
        }
        $by['AZ-052'].status | Should -Be 'fail' -Because 'a posture product does not detect attacks on an AI workload'
        $by['AZ-003'].status | Should -Not -Be 'coveredBy' -Because 'a posture product does not replace workload protection'
    }

    It 'is not covered by an endpoint product alone, by a posture answer of none, or in a profile written before the category existed' {
        $f = & $script:TwoSubs 'cspm-edr-alone'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Free'), (& $script:Plan 'sub-b' 'CloudPosture' 'Free'))
        & $script:Write $f 'az-06-resources-by-type' @()
        $plain = & $script:Judge $f
        $plain['AZ-051'].status | Should -Be 'fail'
        $plain['AZ-051'].severity | Should -Be 'Medium'
        foreach ($answer in @{ edr = 'CrowdStrike' }, @{ edr = 'CrowdStrike'; cspm = 'none' }, @{ email = 'none'; edr = 'none'; siem = 'Splunk' }) {
            $by = & $script:Judge $f $answer
            foreach ($id in 'AZ-051', 'AZ-004') { $by[$id].status | Should -Be $plain[$id].status -Because "$id with $($answer | ConvertTo-Json -Compress)" }
        }
    }

    It 'has no answer on Defender CSPM when a plan row does not say its tier' {
        $f = & $script:TwoSubs 'cspm-no-tier'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Standard'), @{ SubscriptionId = 'sub-b'; Plan = 'CloudPosture'; Tier = $null; SubPlan = $null })
        & $script:Write $f 'az-06-resources-by-type' @()
        (& $script:Azure $f).facts.subscriptionsWithoutDefenderCspm | Should -BeNullOrEmpty
        (& $script:Judge $f)['AZ-051'].status | Should -Be 'notEvaluated'
    }

    It 'is not applicable on Defender CSPM when the plan list is there and no subscription is enabled' {
        $f = & $script:Folder 'cspm-none-enabled'
        & $script:Write $f 'az-01-subscriptions' @(@{ SubscriptionId = 'sub-c'; Name = 'Gone'; State = 'Disabled'; AtTenantRoot = $false; DetailRead = $false; DetailError = $null })
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-c' 'CloudPosture' 'Free'))
        & $script:Write $f 'az-06-resources-by-type' @()
        (& $script:Azure $f).notApplicable['AZ-051'] | Should -Be 'No enabled subscription.'
        (& $script:Judge $f)['AZ-051'].status | Should -Be 'notApplicable' -Because 'no subscription without the plan, out of none, is not a pass'
    }

    It 'fails a subscription that holds an Azure OpenAI or AI Services account without Defender for AI Services, and only that one' {
        $f = & $script:TwoSubs 'ai-gap'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Free'), (& $script:Plan 'sub-b' 'AI' 'Free'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 2 }, @{ SubscriptionId = 'sub-b'; Kind = 'SpeechServices'; Count = 1 })
        $r = & $script:Azure $f
        $r.facts.defenderAiGaps | Should -Be 1
        @($r.affected.defenderAiGaps | ForEach-Object { $_.name }) | Should -Be @('Alpha (sub-a)')
        $r.affected.defenderAiGaps[0].detail | Should -Be '2 Azure OpenAI or AI Services accounts, and Defender for AI Services is Free'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'fail'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'pass' -Because 'the Speech account in sub-b is not a kind the plan is asked for'
    }

    It 'is not applicable where only other kinds of Azure AI account exist, or none' {
        $f = & $script:TwoSubs 'ai-speech-only'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Free'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'SpeechServices'; Count = 1 }, @{ SubscriptionId = 'sub-a'; Kind = 'TextTranslation'; Count = 1 }, @{ SubscriptionId = 'sub-b'; Kind = 'FormRecognizer'; Count = 1 })
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'notApplicable' -Because 'Microsoft''s test counts only the OpenAI and AIServices kinds'
        $g = & $script:TwoSubs 'ai-none'
        & $script:Write $g 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Free'))
        & $script:Write $g 'az-06-ai-accounts-by-kind' @()
        (& $script:Judge $g)['AZ-052'].status | Should -Be 'notApplicable' -Because 'none of something is not a pass'
    }

    It 'has no answer on Defender for AI Services without the count by kind, or when a row does not say its kind' {
        $f = & $script:TwoSubs 'ai-old-evidence'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Free'))
        & $script:Write $f 'az-06-resources-by-type' @(@{ SubscriptionId = 'sub-a'; Type = 'microsoft.cognitiveservices/accounts'; Count = 1 })
        (& $script:Azure $f).facts.defenderAiGaps | Should -BeNullOrEmpty -Because 'a collection from before the count by kind cannot say which kind the account is'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'notEvaluated'
        $g = & $script:TwoSubs 'ai-no-kind'
        & $script:Write $g 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        & $script:Write $g 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-b'; Kind = $null; Count = 1 })
        (& $script:Azure $g).facts.defenderAiGaps | Should -BeNullOrEmpty
        (& $script:Judge $g)['AZ-052'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer on Defender for AI Services when a subscription that is not Enabled holds an Azure OpenAI account, naming it and its state' {
        $f = & $script:TwoSubs 'ai-disabled-sub'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 }, @{ SubscriptionId = 'sub-c'; Kind = 'OpenAI'; Count = 1 })
        $r = & $script:Azure $f
        $r.facts.defenderAiGaps | Should -Be 0 -Because 'Gone is not judged as missing the plan'
        $r.notEvaluated['AZ-052'] | Should -Match 'Gone \(sub-c\), Disabled' -Because 'Microsoft''s test 61022 counts subscriptions that are not Enabled, and their plans are not read'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'notEvaluated' -Because 'a pass on the Enabled subscriptions alone would claim more than was read'
    }

    It 'still fails a gap on an Enabled subscription when one that is not Enabled holds an AI Services account, and says so' {
        $f = & $script:TwoSubs 'ai-disabled-sub-gap'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Free'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 }, @{ SubscriptionId = 'sub-c'; Kind = 'AIServices'; Count = 1 })
        $r = & $script:Azure $f
        $r.notes['AZ-052'] | Should -Match 'Gone \(sub-c\), Disabled'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'fail'
    }

    It 'has no answer on Defender for AI Services when an Azure OpenAI account is in a subscription the list does not name' {
        $f = & $script:TwoSubs 'ai-unlisted-sub'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 }, @{ SubscriptionId = 'sub-x'; Kind = 'OpenAI'; Count = 1 })
        $r = & $script:Azure $f
        $r.notEvaluated['AZ-052'] | Should -Match 'sub-x, not in az-01-subscriptions' -Because 'a subscription whose state is not known is treated as one that is not Enabled, whose plans are not read'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'notEvaluated'
    }

    It 'says a subscription''s state was not given when its row gives an empty one' {
        # A row with no State at all stops every Azure check (the provider has no answer); an empty one reaches here.
        $f = & $script:Folder 'ai-no-state'
        & $script:Write $f 'az-01-subscriptions' @(
            @{ SubscriptionId = 'sub-a'; Name = 'Alpha'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null }
            @{ SubscriptionId = 'sub-n'; Name = 'Nameless'; State = ''; AtTenantRoot = $false; DetailRead = $false; DetailError = $null })
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 }, @{ SubscriptionId = 'sub-n'; Kind = 'OpenAI'; Count = 1 })
        $r = & $script:Azure $f
        $r.notEvaluated['AZ-052'] | Should -Match 'Nameless \(sub-n\), state not given'
        $r.notEvaluated['AZ-052'] | Should -Not -Match 'Nameless \(sub-n\), ?[.;]'
    }

    It 'does not hold back an answer for another kind of AI account in a subscription that is not Enabled' {
        $f = & $script:TwoSubs 'ai-disabled-sub-speech'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 }, @{ SubscriptionId = 'sub-c'; Kind = 'SpeechServices'; Count = 1 })
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'pass'
    }
}

Describe 'AZ-051 and AZ-052 judge only the subscriptions that were read' {
    BeforeAll {
        # Alpha was read; Beta is enabled and its per-subscription reads were refused.
        $script:OneRead = {
            param([string] $Name)
            $f = & $script:Folder $Name
            & $script:Write $f 'az-01-subscriptions' @(
                @{ SubscriptionId = 'sub-a'; Name = 'Alpha'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true; DetailError = $null }
                @{ SubscriptionId = 'sub-b'; Name = 'Beta'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $false; DetailError = 'Forbidden' })
            & $script:Write $f 'az-06-resources-by-type' @()
            $f
        }
        $script:Plan = { param([string] $Sub, [string] $Plan, [string] $Tier) @{ SubscriptionId = $Sub; Plan = $Plan; Tier = $Tier; SubPlan = $null } }
    }

    It 'has no answer on Defender CSPM when the subscription read is sound and another was not read' {
        $f = & $script:OneRead 'cspm-refused-sound'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Standard'))
        $r = & $script:Azure $f
        $r.facts.subscriptionsWithoutDefenderCspm | Should -Be 0 -Because 'Beta is not judged as missing the plan'
        $r.notEvaluated['AZ-051'] | Should -Match 'the other 1 were not read'
        (& $script:Judge $f)['AZ-051'].status | Should -Be 'notEvaluated'
    }

    It 'fails Defender CSPM on the subscription read, lists only that one and says how many were judged' {
        $f = & $script:OneRead 'cspm-refused-gap'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'CloudPosture' 'Free'))
        $r = & $script:Azure $f
        @($r.affected.subscriptionsWithoutDefenderCspm | ForEach-Object { $_.name }) | Should -Be @('Alpha (sub-a)')
        $r.notes['AZ-051'] | Should -Match '^Judged on 1 of 2 subscriptions'
        (& $script:Judge $f)['AZ-051'].status | Should -Be 'fail'
    }

    It 'has no answer on Defender for AI Services when the subscription read is sound and another was not read' {
        $f = & $script:OneRead 'ai-refused-sound'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Standard'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'OpenAI'; Count = 1 }, @{ SubscriptionId = 'sub-b'; Kind = 'OpenAI'; Count = 1 })
        $r = & $script:Azure $f
        $r.facts.defenderAiGaps | Should -Be 0 -Because 'Beta is not judged as missing the plan'
        $r.notEvaluated['AZ-052'] | Should -Match 'the other 1 were not read'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'notEvaluated'
    }

    It 'fails Defender for AI Services on the subscription read, lists only that one and says how many were judged' {
        $f = & $script:OneRead 'ai-refused-gap'
        & $script:Write $f 'az-02-defender-pricings' @((& $script:Plan 'sub-a' 'AI' 'Free'))
        & $script:Write $f 'az-06-ai-accounts-by-kind' @(@{ SubscriptionId = 'sub-a'; Kind = 'AIServices'; Count = 1 }, @{ SubscriptionId = 'sub-b'; Kind = 'OpenAI'; Count = 1 })
        $r = & $script:Azure $f
        @($r.affected.defenderAiGaps | ForEach-Object { $_.name }) | Should -Be @('Alpha (sub-a)')
        $r.notes['AZ-052'] | Should -Match '^Judged on 1 of 2 subscriptions'
        (& $script:Judge $f)['AZ-052'].status | Should -Be 'fail'
    }
}
