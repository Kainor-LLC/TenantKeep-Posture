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
