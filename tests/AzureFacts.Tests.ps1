# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Get-PostureAzureFact on evidence written here, one case at a time: orphaned role assignments (AZ-015), delete locks
# on vaults (AZ-007), orphaned resources (AZ-010) and the web application firewalls (AZ-034 to AZ-036, AZ-053, AZ-056).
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
    # Every licence the catalog names: the folders have no subscription list, and the checks are judged on their facts.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:AllLicences = @(Get-TestLicenceToken)
    $script:Judge = {
        param([string] $Folder, [hashtable] $ThirdParty)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Join-Path $Folder 'profile.json'
        $answers = @{ version = 1; azure = 'workloads'; licenses = $script:AllLicences }; if ($ThirdParty) { $answers.thirdParty = $ThirdParty }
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
        & $script:Write $g 'az-05-role-assignments-inherited' @()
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
        & $script:Write $f 'az-06-management-locks' @(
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
                DefaultRuleSet = ($Sku -ne 'Standard_AzureFrontDoor'); BotRuleSet = ($Sku -eq 'Premium_AzureFrontDoor'); HttpDdosRuleSet = ($Sku -eq 'Premium_AzureFrontDoor'); HttpDdosRulesOff = 0; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1
            }
            foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }
            $p
        }
    }

    It 'fails a policy in use on the Standard tier, which offers no managed rules and no challenge (Zero Trust 27019, 27020)' {
        $f = & $script:Folder 'fd-standard'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor'))
        $by = & $script:Judge $f
        $by['AZ-035'].status | Should -Be 'fail' -Because 'the default rules the title asks for cannot run there'
        @($by['AZ-035'].affected.detail) | Should -Be @('the Standard tier, which offers no default rule set, Prod (sub-1)')
        $by['AZ-036'].status | Should -Be 'fail' -Because 'the title asks for a defence against bots'
        @($by['AZ-036'].affected.detail) | Should -Be @('the Standard tier, which offers no bot protection, JavaScript challenge or CAPTCHA, Prod (sub-1)') -Because 'the challenge rules it lists cannot run there either'
        # Beside a Premium policy that has everything, only the Standard one is listed.
        $m = & $script:Folder 'fd-mixed'
        & $script:Write $m 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor'), (& $script:Waf 'Standard_AzureFrontDoor' @{ Name = 'fd-small' }))
        $both = & $script:Judge $m
        foreach ($mixed in $both['AZ-035'], $both['AZ-036']) { @($mixed.affected.name) | Should -Be @('fd-small') }
    }

    It 'names what else is wrong on a Standard policy' {
        foreach ($set in @{ RequestBodyCheck = $false }, @{ Mode = 'Detection' }, @{ State = 'Disabled' }) {
            $f = & $script:Folder "fd-standard-$(@($set.get_Keys())[0])"
            & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Standard_AzureFrontDoor' $set))
            $r = (& $script:Judge $f)['AZ-035']
            $r.status | Should -Be 'fail'
            $r.affected[0].detail | Should -Match '^[^;]+; the Standard tier'
        }
        # One that does not say something else still fails on the tier, which is a gap that is seen.
        $h = & $script:Folder 'fd-standard-unsaid'
        $p = & $script:Waf 'Standard_AzureFrontDoor'; $p.Remove('RequestBodyCheck')
        & $script:Write $h 'az-19-waf-policies' @(, $p)
        (& $script:Judge $h)['AZ-035'].status | Should -Be 'fail'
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

    It 'fails a Premium policy with both rules of the HTTP DDoS rule set off, and gives a heads-up for one (Zero Trust 27024)' {
        $f = & $script:Folder 'fd-ddos-off'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ HttpDdosRulesOff = 2 }))
        $r = (& $script:Judge $f)['AZ-036']
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be 'every rule of the HTTP DDoS rule set turned off, Prod (sub-1)'
        $g = & $script:Folder 'fd-ddos-one'
        & $script:Write $g 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ HttpDdosRulesOff = 1 }))
        $r = (& $script:Judge $g)['AZ-036']
        $r.status | Should -Be 'pass'
        $r.reason | Should -Match '^Heads-up: 1 policy has one rule'
        $h = & $script:Folder 'fd-ddos-unsaid'
        $p = & $script:Waf 'Premium_AzureFrontDoor'; $p.Remove('HttpDdosRulesOff')
        & $script:Write $h 'az-19-waf-policies' @(, $p)
        $r = (& $script:Judge $h)['AZ-036']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'HttpDdosRulesOff.*Collect Azure again'
    }

    It 'has no answer for AZ-033 and AZ-034 on older evidence where a gateway policy may sit on a listener or a path rule, and no gap is seen' {
        $used = & $script:Waf 'Premium_AzureFrontDoor' @{ Kind = 'ApplicationGateway'; Sku = ''; AttachedForContainers = 0 }
        $maybe = & $script:Waf 'Premium_AzureFrontDoor' @{ Kind = 'ApplicationGateway'; Sku = ''; Name = 'maybe'; Attached = 0; Mode = 'Detection' }
        $f = & $script:Folder 'older-beside'; & $script:Write $f 'az-19-waf-policies' @($used, $maybe)
        $g = & $script:Folder 'older-alone'; & $script:Write $g 'az-19-waf-policies' @(, $maybe)
        foreach ($folder in $f, $g) {
            $by = & $script:Judge $folder
            foreach ($id in 'AZ-033', 'AZ-034') {
                $by[$id].status | Should -Be 'notEvaluated' -Because "$id in $(Split-Path -Leaf $folder)"
                $by[$id].reason | Should -Match 'listener or a path rule.*Collect Azure again'
            }
        }
        $used.Mode = 'Detection'
        $h = & $script:Folder 'older-gap'; & $script:Write $h 'az-19-waf-policies' @($used, $maybe)
        $by = & $script:Judge $h
        foreach ($id in 'AZ-033', 'AZ-034') { $by[$id].status | Should -Be 'fail'; @($by[$id].affected.name) | Should -Be @('fd-edge') }
        $used.Mode = 'Prevention'; $maybe.AttachedForContainers = 0
        $k = & $script:Folder 'newer-beside'; & $script:Write $k 'az-19-waf-policies' @($used, $maybe)
        $by = & $script:Judge $k
        foreach ($id in 'AZ-033', 'AZ-034') { $by[$id].status | Should -Be 'pass' }
    }

    It '<Id> fails on a gap that is seen where <Gone> is not there, and has no answer without one' -ForEach @(
        foreach ($id in 'AZ-033', 'AZ-035') { foreach ($gone in 'State', 'Mode', 'RequestBodyCheck', 'DefaultRuleSet') { @{ Id = $id; Gone = $gone } } }
        @{ Id = 'AZ-035'; Gone = 'Sku' }
    ) {
        $kind = $(if ($Id -eq 'AZ-033') { 'ApplicationGateway' } else { 'FrontDoor' })
        $row = & $script:Waf 'Premium_AzureFrontDoor' @{ Kind = $kind; AttachedForContainers = 0 }
        $row.Remove($Gone)
        $f = & $script:Folder "gap-none-$Id-$Gone"; & $script:Write $f 'az-19-waf-policies' @(, $row)
        (& $script:Judge $f)[$Id].status | Should -Be 'notEvaluated'
        if ($Gone -eq 'RequestBodyCheck') { $row.Mode = 'Detection' } else { $row.RequestBodyCheck = $false }
        $g = & $script:Folder "gap-seen-$Id-$Gone"; & $script:Write $g 'az-19-waf-policies' @(, $row)
        $r = (& $script:Judge $g)[$Id]
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Not -Match ';' -Because 'what is not known is not listed as a gap'
    }

    It 'leaves a policy attached to nothing to AZ-056' {
        foreach ($kind in 'FrontDoor', 'ApplicationGateway') {
            $f = & $script:Folder "idle-basics-$kind"
            & $script:Write $f 'az-19-waf-policies' @((& $script:Waf 'Premium_AzureFrontDoor' @{ Kind = $kind; Attached = 0; AttachedForContainers = 0; State = 'Disabled'; Mode = 'Detection' }))
            $by = & $script:Judge $f
            foreach ($id in $(if ($kind -eq 'FrontDoor') { 'AZ-035', 'AZ-036' } else { 'AZ-033', 'AZ-034' })) { $by[$id].reason | Should -Be $(if ($kind -eq 'FrontDoor') { 'No Front Door WAF policy in use in the subscriptions.' } else { 'No Application Gateway WAF policy in use in the subscriptions. A policy on an Application Gateway for Containers is not judged.' }) -Because $id }
            $by['AZ-056'].status | Should -Be 'fail'
        }
    }

    It 'AZ-056 asks a <Kind> policy attached to nothing to be on and in Prevention, and no more' -ForEach @(
        @{ Kind = 'FrontDoor'; Label = 'Front Door' }
        @{ Kind = 'ApplicationGateway'; Label = 'Application Gateway' }
    ) {
        $spare = & $script:Waf 'Standard_AzureFrontDoor' @{ Kind = $Kind; Name = 'spare'; Attached = 0; AttachedForContainers = 0; RequestBodyCheck = $false }
        $case = { param([string] $Name, [hashtable] $Set, [string[]] $Without = @()) $p = [ordered]@{}; foreach ($k in $spare.get_Keys()) { $p[$k] = $spare[$k] }; foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }; foreach ($k in $Without) { $p.Remove($k) }
            $f = & $script:Folder "idle-$Kind-$Name"; & $script:Write $f 'az-19-waf-policies' @(, $p); (& $script:Judge $f)['AZ-056'] }
        $r = & $case 'off' @{ State = 'Disabled' }
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be "$Label policy: the policy is off, Prod (sub-1)"
        $r = & $case 'detect' @{ Mode = 'Detection' }
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Be "$Label policy: mode Detection, Prod (sub-1)"
        (& $case 'good' @{}).status | Should -Be 'pass'
        (& $case 'used' @{ Attached = 1; State = 'Disabled' }).status | Should -Be 'notApplicable' -Because 'a policy in use is not this check''s'
        foreach ($gone in 'State', 'Mode', 'Attached', 'Kind') { (& $case "no-$gone" @{ Mode = 'Detection'; State = 'Disabled' } @($gone)).status | Should -Be $(if ($gone -in 'State', 'Mode') { 'fail' } else { 'notEvaluated' }) -Because $gone; (& $case "fine-no-$gone" @{} @($gone)).status | Should -Be 'notEvaluated' -Because $gone }
    }

    It 'AZ-056 leaves out a policy on an Application Gateway for Containers, and has no answer when that is not said' {
        $row = & $script:Waf '' @{ Kind = 'ApplicationGateway'; Attached = 0; AttachedForContainers = 1; Mode = 'Detection' }
        $f = & $script:Folder 'idle-containers'; & $script:Write $f 'az-19-waf-policies' @(, $row)
        (& $script:Judge $f)['AZ-056'].status | Should -Be 'notApplicable' -Because 'it is in use there, so removing it would open something'
        $row.Remove('AttachedForContainers')
        $g = & $script:Folder 'idle-containers-unsaid'; & $script:Write $g 'az-19-waf-policies' @(, $row)
        $r = (& $script:Judge $g)['AZ-056']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'AttachedForContainers.*Collect Azure again'
    }

    It 'has no answer on a rule set that depends on the tier when the policy does not say its tier' {
        $f = & $script:Folder 'fd-no-tier'
        & $script:Write $f 'az-19-waf-policies' @((& $script:Waf '' @{ DefaultRuleSet = $false; BotRuleSet = $false }))
        $r = & $script:Azure $f
        $r.facts.frontDoorWafBasicGaps | Should -Be 1 -Because 'without the default rule set it fails on any tier'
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

    It 'fails a Front Door policy that is off, in Detection or lacks a rule (Zero Trust 27018, 27019, 27020)' {
        $premium = & $script:With $script:FrontDoor @{ Sku = 'Premium_AzureFrontDoor'; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true }
        (& $script:JudgeWaf 'fdp-good' @($premium) 'AZ-036').status | Should -Be 'pass'
        foreach ($set in @{ State = 'Disabled' }, @{ Mode = 'Detection' }, @{ RateLimitRules = 0 }, @{ ChallengeRules = 0 }, @{ CaptchaRules = 0 }) {
            $name = @($set.get_Keys())[0]
            (& $script:JudgeWaf "fdp-$name" @((& $script:With $premium $set)) 'AZ-036').status | Should -Be 'fail' -Because $name
            (& $script:JudgeWaf "fdx-$name" @((& $script:With $premium (@{ Sku = '' } + $set))) 'AZ-036').status | Should -Be 'fail' -Because "$name, whatever the tier"
        }
    }

    It 'has no answer on <_> that a Front Door policy does not say, and still fails on a gap that is seen' -ForEach 'State', 'Mode', 'BotRuleSet', 'HttpDdosRuleSet', 'HttpDdosRulesOff', 'RateLimitRules', 'ChallengeRules', 'CaptchaRules' {
        $premium = & $script:With $script:FrontDoor @{ Sku = 'Premium_AzureFrontDoor'; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true }
        (& $script:JudgeWaf "fdp-no-$_" @((& $script:With $premium @{} @($_))) 'AZ-036').status | Should -Be 'notEvaluated'
        $other = $(if ($_ -eq 'RateLimitRules') { @{ BotRuleSet = $false } } else { @{ RateLimitRules = 0 } })
        (& $script:JudgeWaf "fdp-no-$_-gap" @((& $script:With $premium $other @($_))) 'AZ-036').status | Should -Be 'fail'
        (& $script:JudgeWaf "fds-no-$_" @((& $script:With $script:FrontDoor @{} @($_))) 'AZ-036').status | Should -Be 'fail' -Because 'the tier alone is a gap'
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
        $by['AZ-036'].status | Should -Be 'notApplicable' -Because 'with no Front Door WAF policy there is none to judge, and the profile without one is AZ-053''s finding'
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

Describe 'Delete locks from Resource Manager (AZ-007)' {
    BeforeAll {
        $script:Vault = { param([string] $Sub, [string] $Name) @{ Id = "/subscriptions/$Sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/$Name"; Name = $Name; Type = 'microsoft.keyvault/vaults' } }
    }

    It 'has no answer on evidence that asked Resource Graph, which lists no lock' {
        $f = & $script:Folder 'locks-old'
        & $script:Write $f 'az-06-vaults' @((& $script:Vault 'sub-1' 'kv'))
        & $script:Write $f 'az-06-locks' @()
        (& $script:Judge $f)['AZ-007'].status | Should -Be 'notEvaluated'
    }

    It 'counts a read-only lock, which stops a deletion, and fails a vault with none' {
        $f = & $script:Folder 'locks-readonly'
        & $script:Write $f 'az-06-vaults' @((& $script:Vault 'sub-1' 'kv'))
        & $script:Write $f 'az-06-management-locks' @(@{ Id = 'l1'; Name = 'keep'; Level = 'ReadOnly'; LockedScope = '/subscriptions/sub-1' })
        (& $script:Judge $f)['AZ-007'].status | Should -Be 'pass'
        & $script:Write $f 'az-06-management-locks' @()
        (& $script:Judge $f)['AZ-007'].status | Should -Be 'fail'
    }

    It 'does not judge a vault in a subscription that is not enabled, whose locks are not read' {
        $f = & $script:Folder 'locks-disabled'
        & $script:Write $f 'az-06-vaults' @((& $script:Vault 'sub-off' 'kv'))
        & $script:Write $f 'az-06-management-locks' @()
        $r = (& $script:Judge $f)['AZ-007']
        $r.status | Should -Be 'notEvaluated' -Because 'no vault was judged'
        $r.reason | Should -Match '^Every vault \(1\) is in a subscription that is not enabled'
        & $script:Write $f 'az-06-vaults' @((& $script:Vault 'sub-off' 'kv'), (& $script:Vault 'sub-1' 'kv1'))
        & $script:Write $f 'az-06-management-locks' @(@{ Id = 'l1'; Name = 'keep'; Level = 'CanNotDelete'; LockedScope = '/subscriptions/sub-1' })
        (& $script:Judge $f)['AZ-007'].status | Should -Be 'pass'
        (& $script:Azure $f).notes['AZ-007'] | Should -Match '^1 vault in a subscription that is not enabled was not judged'
    }
}

Describe 'What an unset property means (AZ-019, AZ-020, AZ-021)' {
    It 'fails a default storage account, whose shared key switch is unset, and the anonymous blobs beside it' {
        $f = & $script:Folder 'storage-null'
        & $script:Write $f 'az-07-storage' @(
            @{ Name = 'stdefault'; AllowSharedKeyAccess = $null; AllowBlobPublicAccess = $false; HttpsOnly = $true; MinimumTlsVersion = 'TLS1_2' }
            @{ Name = 'stopen'; AllowSharedKeyAccess = $false; AllowBlobPublicAccess = $true; HttpsOnly = $true; MinimumTlsVersion = 'TLS1_2' }
            @{ Name = 'stgood'; AllowSharedKeyAccess = $false; AllowBlobPublicAccess = $false; HttpsOnly = $true; MinimumTlsVersion = 'TLS1_2' })
        $r = (& $script:Judge $f)['AZ-020']
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('stdefault: shared key access on', 'stopen: anonymous blob access allowed')
    }

    It 'has no answer on a storage account <Case>, unless another gap is seen' -ForEach @(
        @{ Case = 'that does not carry the shared key switch'; Row = @{ Name = 'a'; AllowBlobPublicAccess = $false; HttpsOnly = $true; MinimumTlsVersion = 'TLS1_2' } }
        @{ Case = 'with anonymous access unset, which Microsoft''s pages read both ways'; Row = @{ Name = 'a'; AllowSharedKeyAccess = $false; AllowBlobPublicAccess = $null; HttpsOnly = $true; MinimumTlsVersion = 'TLS1_2' } }
    ) {
        $f = & $script:Folder "storage-$([guid]::NewGuid().ToString('n'))"
        & $script:Write $f 'az-07-storage' @($Row)
        (& $script:Judge $f)['AZ-020'].status | Should -Be 'notEvaluated'
        $weak = $Row.Clone(); $weak.HttpsOnly = $false
        & $script:Write $f 'az-07-storage' @($weak)
        (& $script:Judge $f)['AZ-020'].status | Should -Be 'fail'
    }

    It 'fails a vault that never set purge protection, and does not call an unset soft delete off' {
        $f = & $script:Folder 'kv-null'
        $good = @{ Name = 'kv'; RbacAuthorization = $true; PurgeProtection = $true; SoftDelete = $true; PublicNetworkAccess = 'Disabled'; DefaultAction = '' }
        $row = $good.Clone(); $row.PurgeProtection = $null
        & $script:Write $f 'az-07-keyvaults' @($row)
        $r = (& $script:Judge $f)['AZ-019']
        $r.status | Should -Be 'fail'; @($r.affected)[0].detail | Should -Be 'no purge protection'
        $row = $good.Clone(); $row.SoftDelete = $null
        & $script:Write $f 'az-07-keyvaults' @($row)
        (& $script:Judge $f)['AZ-019'].status | Should -Be 'notEvaluated'
        & $script:Write $f 'az-07-keyvaults' @($good)
        (& $script:Judge $f)['AZ-019'].status | Should -Be 'pass'
    }

    It 'fails a SQL server with no Entra sign-in beside one whose answer is not known' {
        $f = & $script:Folder 'sql-null'
        & $script:Write $f 'az-07-sql-servers' @(@{ Name = 'sql-passwords'; EntraOnlyAuthentication = $false }, @{ Name = 'sql-unknown'; EntraOnlyAuthentication = $null })
        $r = (& $script:Judge $f)['AZ-021']
        $r.status | Should -Be 'fail'; @($r.affected).name | Should -Be @('sql-passwords')
        & $script:Write $f 'az-07-sql-servers' @(@{ Name = 'sql-unknown'; EntraOnlyAuthentication = $null })
        (& $script:Judge $f)['AZ-021'].status | Should -Be 'notEvaluated'
    }
}

Describe 'Role assignments above the subscriptions (AZ-011, AZ-012, AZ-015)' {
    BeforeAll {
        $script:Role = { param([string] $Id, [string] $Role, [string] $Scope, [string] $Type = 'User', [hashtable] $More = @{}) $level = $(if ($Scope -eq '/') { 'root' } elseif ($Scope -match 'managementGroups') { 'managementGroup' } else { 'subscription' }); $r = @{ Id = $Id; PrincipalId = "p-$Id"; PrincipalType = $Type; RoleName = $Role; RoleDefinitionId = 'r'; Scope = $Scope; ScopeLevel = $level; SubscriptionId = $(if ($level -eq 'subscription') { 'sub-1' } else { $null }); CreatedOn = '2026-01-01' }; foreach ($k in $More.get_Keys()) { $r[$k] = $More[$k] }; $r }
        $script:Lists = { param([string] $Folder, [string[]] $Users) & $script:Write $Folder '06-users' @($Users | ForEach-Object { @{ Id = $_; UserPrincipalName = "$_@contoso.example"; UserType = 'Member'; OnPremisesSyncEnabled = $false } }); & $script:Write $Folder '07-groups' @(); & $script:Write $Folder '10-service-principals' @() }
    }

    It 'fails an elevated administrator at the root that Resource Graph left out' {
        $f = & $script:Folder 'above-root'
        & $script:Lists $f @('p-a', 'p-b')
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'a' 'Reader' '/subscriptions/sub-1'))
        & $script:Write $f 'az-05-role-assignments-inherited' @((& $script:Role 'b' 'User Access Administrator' '/'))
        $by = & $script:Judge $f
        $by['AZ-012'].status | Should -Be 'fail'
        $by['AZ-011'].status | Should -Be 'pass' -Because $by['AZ-011'].reason
    }

    It 'has no answer without that list where nothing was found, and keeps what was' {
        $f = & $script:Folder 'above-none'
        & $script:Lists $f @('p-a')
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'a' 'Reader' '/subscriptions/sub-1'))
        $by = & $script:Judge $f
        $by['AZ-012'].status | Should -Be 'notEvaluated'; $by['AZ-011'].status | Should -Be 'notEvaluated'
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'a' 'Owner' '/'))
        $by = & $script:Judge $f
        $by['AZ-012'].status | Should -Be 'fail'; $by['AZ-012'].reason | Should -Match 'there may be more'
        $by['AZ-011'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer for <Id> without that list, or with part of it, where nothing was found, and keeps what was' -ForEach @(
        @{ Id = 'AZ-013'; Bad = 'p-guest'; Type = 'User' }
        @{ Id = 'AZ-014'; Bad = 'p-app'; Type = 'ServicePrincipal' }
        @{ Id = 'AZ-015'; Bad = 'p-gone'; Type = 'User' }
    ) {
        $f = & $script:Folder "above-$Id"
        & $script:Write $f '06-users' @(@{ Id = 'p-a'; UserPrincipalName = 'a@contoso.example'; UserType = 'Member'; OnPremisesSyncEnabled = $false }, @{ Id = 'p-guest'; UserPrincipalName = 'g@contoso.example'; UserType = 'Guest'; OnPremisesSyncEnabled = $false })
        & $script:Write $f '07-groups' @(); & $script:Write $f '10-service-principals' @(@{ Id = 'p-app'; DisplayName = 'App' })
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'a' 'Reader' '/subscriptions/sub-1'))
        $by = & $script:Judge $f
        $by[$Id].status | Should -Be 'notEvaluated'
        $by[$Id].reason | Should -Match 'above the subscriptions were not all read'
        $by['AZ-018'].status | Should -Be 'pass' -Because 'an assignment on one resource is never above a subscription'
        & $script:Write $f 'az-05-role-assignments-inherited' @()
        (& $script:Judge $f)[$Id].status | Should -Be 'pass' -Because 'both lists were read'
        & $script:Write $f 'az-05-role-assignments-inherited' @((& $script:Role $Bad.Substring(2) 'Owner' '/' $Type))
        (& $script:Judge $f)[$Id].status | Should -Be 'fail' -Because 'the one at the root counts'
        Remove-Item -LiteralPath (Join-Path $f 'az-05-role-assignments-inherited.json')
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role $Bad.Substring(2) 'Owner' '/subscriptions/sub-1' $Type))
        $r = (& $script:Judge $f)[$Id]
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match 'there may be more'
    }

    It 'counts an assignment in both lists once, and every inherited owner of a subscription' {
        $f = & $script:Folder 'above-owners'
        & $script:Lists $f @('p-a', 'p-b', 'p-c', 'p-d')
        $mg = '/providers/Microsoft.Management/managementGroups/root'
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'a' 'Owner' '/subscriptions/sub-1'), (& $script:Role '/x/b' 'Owner' $mg))
        & $script:Write $f 'az-05-role-assignments-inherited' @((& $script:Role '/y/b' 'Owner' $mg), (& $script:Role 'c' 'Owner' $mg), (& $script:Role 'd' 'Owner' $mg))
        $by = & $script:Judge $f
        $by['AZ-012'].affectedCount | Should -Be 3
        $by['AZ-011'].status | Should -Be 'fail'; @($by['AZ-011'].affected)[0].detail | Should -Match '^4 owners'
    }

    It 'gives <Status> on a Role Based Access Control Administrator at the root <Case>' -ForEach @(
        @{ Case = 'with no condition'; More = @{ Conditional = $false }; Status = 'fail' }
        @{ Case = 'whose condition limits it, as Microsoft recommends'; More = @{ Conditional = $true }; Status = 'pass' }
        @{ Case = 'on a row that does not say'; More = @{}; Status = 'notEvaluated' }
    ) {
        $f = & $script:Folder "rbac-$([guid]::NewGuid().ToString('n'))"
        & $script:Write $f 'az-05-role-assignments' @()
        & $script:Write $f 'az-05-role-assignments-inherited' @((& $script:Role 'a' 'Role Based Access Control Administrator' '/' 'User' $More))
        (& $script:Judge $f)['AZ-012'].status | Should -Be $Status
    }

    It 'does not call a partner''s group or an agent deleted, which no list of this tenant holds' {
        $f = & $script:Folder 'orphan-types'
        & $script:Lists $f @()
        & $script:Write $f 'az-05-role-assignments-inherited' @()
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'a' 'Owner' '/subscriptions/sub-1' 'ForeignGroup'), (& $script:Role 'b' 'Reader' '/subscriptions/sub-1' 'AgentServicePrincipal'))
        (& $script:Judge $f)['AZ-015'].status | Should -Be 'pass'
        & $script:Write $f 'az-05-role-assignments' @((& $script:Role 'c' 'Owner' '/subscriptions/sub-1' 'Group'))
        (& $script:Judge $f)['AZ-015'].status | Should -Be 'fail'
    }
}

Describe 'Conditional Access over the Azure management plane (AZ-022)' {
    BeforeAll {
        # A policy that meets the check; a test changes one thing.
        $script:CaPolicy = {
            param([hashtable] $Conditions = @{}, $Grant = @{ builtInControls = @('mfa'); operator = 'OR' })
            $c = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('797f4846-ba00-4fd7-ba43-dac1f8f63013'); excludeApplications = @() }; clientAppTypes = @('all'); userRiskLevels = @(); signInRiskLevels = @(); platforms = $null; locations = $null }
            foreach ($k in $Conditions.get_Keys()) { $c[$k] = $Conditions[$k] }
            @{ id = 'p1'; displayName = 'Azure management'; state = 'enabled'; conditions = $c; grantControls = $Grant }
        }
        $script:CaAnswer = { param($Policy) $f = & $script:Folder "ca-$([guid]::NewGuid().ToString('n'))"; & $script:Write $f 'policies' @($Policy); (& $script:Judge $f)['AZ-022'].status }
    }

    It 'gives <Status> on a policy <Case>' -ForEach @(
        @{ Case = 'for all users that requires MFA'; C = @{}; G = $null; Status = 'pass' }
        @{ Case = 'for all resources with an authentication strength'; C = @{ applications = @{ includeApplications = @('All') } }; G = @{ builtInControls = @(); authenticationStrength = @{ id = 's'; requirementsSatisfied = 'mfa' }; operator = 'OR' }; Status = 'pass' }
        @{ Case = 'with MFA or a compliant device, Microsoft''s own template'; G = @{ builtInControls = @('mfa', 'compliantDevice', 'domainJoinedDevice'); operator = 'OR' }; C = @{}; Status = 'pass' }
        @{ Case = 'with MFA and terms of use'; G = @{ builtInControls = @('mfa'); termsOfUse = @('t'); operator = 'AND' }; C = @{}; Status = 'pass' }
        @{ Case = 'that leaves out named locations'; C = @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } }; G = $null; Status = 'pass' }
        @{ Case = 'with MFA or terms of use'; G = @{ builtInControls = @('mfa'); termsOfUse = @('t'); operator = 'OR' }; C = @{}; Status = 'fail' }
        @{ Case = 'with MFA or terms of use and no operator in the snapshot'; G = @{ builtInControls = @('mfa'); termsOfUse = @('t') }; C = @{}; Status = 'notEvaluated' }
        @{ Case = 'with a compliant device alone (MT.1008)'; G = @{ builtInControls = @('compliantDevice'); operator = 'OR' }; C = @{}; Status = 'fail' }
        @{ Case = 'for one group (MT.1008)'; C = @{ users = @{ includeUsers = @(); includeGroups = @('g') } }; G = $null; Status = 'fail' }
        @{ Case = 'at high sign-in risk only (MT.1008)'; C = @{ signInRiskLevels = @('high') }; G = $null; Status = 'fail' }
        @{ Case = 'for all resources but this one'; C = @{ applications = @{ includeApplications = @('All'); excludeApplications = @('797f4846-ba00-4fd7-ba43-dac1f8f63013') } }; G = $null; Status = 'fail' }
        @{ Case = 'for Windows only'; C = @{ platforms = @{ includePlatforms = @('windows') } }; G = $null; Status = 'fail' }
        @{ Case = 'with an authentication strength that does not say what it satisfies'; C = @{}; G = @{ builtInControls = @(); authenticationStrength = @{ id = 's' }; operator = 'OR' }; Status = 'notEvaluated' }
        @{ Case = 'with an authentication strength that does not satisfy MFA'; C = @{}; G = @{ builtInControls = @(); authenticationStrength = @{ id = 's'; requirementsSatisfied = 'none' }; operator = 'OR' }; Status = 'fail' }
        @{ Case = 'with MFA and a strength that does not say what it satisfies, both required'; C = @{}; G = @{ builtInControls = @('mfa'); authenticationStrength = @{ id = 's' }; operator = 'AND' }; Status = 'pass' }
        @{ Case = 'with MFA or a strength that does not say what it satisfies'; C = @{}; G = @{ builtInControls = @('mfa'); authenticationStrength = @{ id = 's' }; operator = 'OR' }; Status = 'notEvaluated' }
        @{ Case = 'for one group with an authentication strength that does not say what it satisfies, which no answer could make enough'; C = @{ users = @{ includeUsers = @(); includeGroups = @('g') } }; G = @{ builtInControls = @(); authenticationStrength = @{ id = 's' }; operator = 'OR' }; Status = 'fail' }
        @{ Case = 'for nobody'; C = @{ users = @{ includeUsers = @('None') } }; G = $null; Status = 'fail' }
        @{ Case = 'for legacy clients only'; C = @{ clientAppTypes = @('exchangeActiveSync', 'other') }; G = $null; Status = 'fail' }
    ) {
        $p = $(if ($null -ne $G) { & $script:CaPolicy $C $G } else { & $script:CaPolicy $C })
        & $script:CaAnswer $p | Should -Be $Status
    }

    It 'has no answer when the snapshot does not say whom the only such policy covers' {
        $p = & $script:CaPolicy; $p.conditions.Remove('users')
        & $script:CaAnswer $p | Should -Be 'notEvaluated'
    }
}

Describe 'The logs and metrics of network resources (AZ-037, AZ-055)' {
    BeforeAll {
        $script:Diag = { param([string] $Kind, [hashtable] $Set = @{}, [string[]] $Without = @()) $p = [ordered]@{ Kind = $Kind; Name = 'res-1'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; Read = $true; Settings = 1; LogsToDestination = $true; Destinations = 'Log Analytics'; MissingLogs = ''; Metrics = $true }; foreach ($k in $Set.get_Keys()) { $p[$k] = $Set[$k] }; foreach ($k in $Without) { $p.Remove($k) }; $p }
        $script:JudgeDiag = {
            param([string] $Name, [System.Collections.IDictionary[]] $Row, [hashtable] $Summary = @{ Resources = 1; Read = 1; NotRead = 0; BeyondLimit = 0; ProtectedUnattached = 0 }, [object] $Addresses = @())
            $f = & $script:Folder "diag-$Name"
            if ($null -ne $Addresses) { & $script:Write $f 'az-21-public-ip-ddos' @($Addresses) }
            & $script:Write $f 'az-20-network-diagnostics' @($Row)
            & $script:Write $f 'az-20-network-diagnostics-summary' $Summary
            & $script:Judge $f
        }
        $script:Ip = 'Public IP with DDoS protection'
    }

    It 'fails a Front Door profile that leaves out the firewall log (Zero Trust 26889), and a protected address that leaves out the notifications' {
        $by = & $script:JudgeDiag 'missing' @((& $script:Diag 'Front Door' @{ MissingLogs = 'FrontDoorWebApplicationFirewallLog' }), (& $script:Diag $script:Ip @{ Name = 'pip'; MissingLogs = 'DDoSProtectionNotifications' }))
        $by['AZ-037'].status | Should -Be 'fail'
        @($by['AZ-037'].affected.detail) | Should -Be @('not sent: FrontDoorWebApplicationFirewallLog, Prod (sub-1)', 'not sent: DDoSProtectionNotifications, Prod (sub-1)')
        (& $script:JudgeDiag 'good' @((& $script:Diag 'Front Door'), (& $script:Diag $script:Ip), (& $script:Diag 'Azure Firewall' @{} @('MissingLogs'))))['AZ-037'].status | Should -Be 'pass' -Because 'a firewall is asked for no log by name'
    }

    It 'has no answer for AZ-037 when <_> is not there or the missing logs are not known' -ForEach 'Kind', 'Read', 'LogsToDestination', 'MissingLogs' {
        $by = & $script:JudgeDiag "no-$_" @((& $script:Diag 'Front Door' @{} @($_)))
        $by['AZ-037'].status | Should -Be 'notEvaluated'
        if ($_ -eq 'MissingLogs') {
            $by['AZ-037'].reason | Should -Match 'Collect Azure again'
            $by = & $script:JudgeDiag 'unknown' @((& $script:Diag 'Front Door' @{ MissingLogs = $null })) @{ Resources = 2; Read = 1; NotRead = 1; BeyondLimit = 0 }
            $by['AZ-037'].status | Should -Be 'notEvaluated'
            $by['AZ-037'].reason | Should -Match 'category group other than all logs'
        }
    }

    It 'has no answer on older evidence, which left out an address with protection of its own attached to nothing' {
        $by = & $script:JudgeDiag 'older' @((& $script:Diag 'Azure Firewall' @{} @('MissingLogs', 'Metrics')))
        foreach ($id in 'AZ-037', 'AZ-055') { $by[$id].status | Should -Be 'notEvaluated' -Because $id; $by[$id].reason | Should -Match 'Collect Azure again' }
        $by = & $script:JudgeDiag 'older-empty' @() @{ Resources = 0; Read = 0; NotRead = 0; BeyondLimit = 0 }
        $by['AZ-055'].status | Should -Be 'notEvaluated'
        $by['AZ-055'].reason | Should -Match 'Collect Azure again'
        $by = & $script:JudgeDiag 'older-gap' @((& $script:Diag 'Azure Firewall' @{ LogsToDestination = $false } @('MissingLogs', 'Metrics')))
        $by['AZ-037'].status | Should -Be 'fail' -Because 'a gap that is seen stands'
    }

    It 'asks every protected address for its metrics (AZ-055, Zero Trust 26885)' {
        $by = & $script:JudgeDiag 'metrics-off' @((& $script:Diag $script:Ip @{ Metrics = $false; Name = 'pip' }), (& $script:Diag 'Azure Firewall' @{ Metrics = $false }))
        $by['AZ-055'].status | Should -Be 'fail'
        @($by['AZ-055'].affected.name) | Should -Be @('pip')
        $by['AZ-055'].affected[0].detail | Should -Be 'no metrics sent to a workspace, storage account or event hub, Prod (sub-1)'
        (& $script:JudgeDiag 'metrics-on' @((& $script:Diag $script:Ip)))['AZ-055'].status | Should -Be 'pass'
        $by = & $script:JudgeDiag 'metrics-none' @((& $script:Diag 'Azure Firewall' @{ Metrics = $false }))
        $by['AZ-055'].status | Should -Be 'notApplicable'
        $by = & $script:JudgeDiag 'metrics-empty' @()
        $by['AZ-055'].status | Should -Be 'notApplicable'
        $by = & $script:JudgeDiag 'metrics-refused' @((& $script:Diag $script:Ip @{ Read = $false; Metrics = $null }))
        $by['AZ-055'].status | Should -Be 'notEvaluated' -Because 'a refusal is not a missing setting'
        $by = & $script:JudgeDiag 'metrics-cut' @((& $script:Diag 'Azure Firewall')) @{ Resources = 230; Read = 200; NotRead = 0; BeyondLimit = 30 }
        $by['AZ-055'].status | Should -Be 'notEvaluated' -Because 'the 30 left out may be protected addresses'
        foreach ($gone in 'Metrics', 'Kind', 'Read') { (& $script:JudgeDiag "metrics-no-$gone" @((& $script:Diag $script:Ip @{} @($gone))))['AZ-055'].status | Should -Be 'notEvaluated' -Because $gone }
    }

    It 'has no answer for AZ-037 where an address may inherit protection and its network is not known, unless a gap is seen' {
        $address = { param($Protected) [ordered]@{ Id = 'x'; Name = 'pip-lost'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; ProtectionMode = 'VirtualNetworkInherited'; AttachedTo = 'load balancer'; VirtualNetwork = ''; Protected = $Protected } }
        $good = & $script:Diag 'Azure Firewall'
        foreach ($case in @(@{ name = 'beside'; rows = @($good) }, @{ name = 'alone'; rows = @() })) {
            $r = (& $script:JudgeDiag "logs-unplaced-$($case.name)" $case.rows -Addresses @((& $address $null)))['AZ-037']
            $r.status | Should -Be 'notEvaluated' -Because $case.name
            $r.reason | Should -Match '1 public IP address it is not known whether'
            $r.reason | Should -Not -Match 'DDoS-protected public IP in the subscriptions' -Because 'it may be one'
        }
        $gap = & $script:Diag 'Azure Firewall' @{ LogsToDestination = $false }
        $r = (& $script:JudgeDiag 'logs-unplaced-gap' @($gap) -Addresses @((& $address $null)))['AZ-037']
        $r.status | Should -Be 'fail'
        $r.judgedOnPart | Should -Match '1 public IP address it is not known'
        $r = (& $script:JudgeDiag 'logs-unplaced-cut' @($gap) @{ Resources = 230; Read = 200; NotRead = 0; BeyondLimit = 30; ProtectedUnattached = 0 } -Addresses @((& $address $null)))['AZ-037']
        $r.judgedOnPart | Should -Match '30 more resources were not read.*1 public IP address it is not known'
        foreach ($known in $true, $false) { (& $script:JudgeDiag "logs-placed-$known" @($good) -Addresses @((& $address $known)))['AZ-037'].status | Should -Be 'pass' -Because "Protected is $known" }
        $unsaid = & $address $true; $unsaid.Remove('Protected')
        (& $script:JudgeDiag 'logs-placed-unsaid' @($good) -Addresses @(, $unsaid))['AZ-037'].status | Should -Be 'notEvaluated'
        foreach ($case in @(@{ name = 'beside'; rows = @($good) }, @{ name = 'alone'; rows = @() })) {
            $r = (& $script:JudgeDiag "logs-no-addresses-$($case.name)" $case.rows -Addresses $null)['AZ-037']
            $r.status | Should -Be 'notEvaluated' -Because $case.name
            $r.reason | Should -Match 'az-21-public-ip-ddos\.json was not collected'
        }
        (& $script:JudgeDiag 'logs-no-addresses-gap' @($gap) -Addresses $null)['AZ-037'].status | Should -Be 'fail'
    }

    It 'has no answer for AZ-055 where an address may inherit protection and its network is not known, unless a gap is seen' {
        $address = { param($Protected) [ordered]@{ Id = 'x'; Name = 'pip-lost'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; ProtectionMode = 'VirtualNetworkInherited'; AttachedTo = 'load balancer'; VirtualNetwork = ''; Protected = $Protected } }
        $good = & $script:Diag $script:Ip
        foreach ($case in @(@{ name = 'beside'; rows = @($good) }, @{ name = 'alone'; rows = @() })) {
            $r = (& $script:JudgeDiag "unplaced-$($case.name)" $case.rows -Addresses @((& $address $null)))['AZ-055']
            $r.status | Should -Be 'notEvaluated' -Because $case.name
            $r.reason | Should -Match '1 public IP address it is not known whether'
        }
        $r = (& $script:JudgeDiag 'unplaced-gap' @((& $script:Diag $script:Ip @{ Metrics = $false })) -Addresses @((& $address $null)))['AZ-055']
        $r.status | Should -Be 'fail'
        $r.judgedOnPart | Should -Match '1 public IP address it is not known'
        foreach ($known in $true, $false) { (& $script:JudgeDiag "placed-$known" @($good) -Addresses @((& $address $known)))['AZ-055'].status | Should -Be 'pass' -Because "Protected is $known" }
        $unsaid = & $address $true; $unsaid.Remove('Protected')
        (& $script:JudgeDiag 'placed-unsaid' @($good) -Addresses @(, $unsaid))['AZ-055'].status | Should -Be 'notEvaluated'
        $r = (& $script:JudgeDiag 'no-addresses' @($good) -Addresses $null)['AZ-055']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'az-21-public-ip-ddos\.json was not collected'
        (& $script:JudgeDiag 'no-addresses-gap' @((& $script:Diag $script:Ip @{ Metrics = $false })) -Addresses $null)['AZ-055'].status | Should -Be 'fail'
    }

    # Before 2026-12-09 these said "1 public IP address(es)" and "1 more resource(s)" whatever the count.
    It 'says one address and one resource, or several, with the verb that agrees' {
        $address = { param([string] $Name) [ordered]@{ Id = $Name; Name = $Name; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; ProtectionMode = 'VirtualNetworkInherited'; AttachedTo = 'load balancer'; VirtualNetwork = ''; Protected = $null } }
        $gap = & $script:Diag 'Azure Firewall' @{ LogsToDestination = $false }
        $one = (& $script:JudgeDiag 'agree-one' @($gap) @{ Resources = 2; Read = 1; NotRead = 0; BeyondLimit = 1; ProtectedUnattached = 0 } -Addresses @((& $address 'pip-a')))['AZ-037']
        $one.judgedOnPart | Should -Match '^1 more resource was not read \(refused, or beyond the first 200\) and is not judged\. For 1 public IP address it is not known whether the virtual network it sits in protects it, so its logs are not judged'
        $two = (& $script:JudgeDiag 'agree-two' @($gap) @{ Resources = 3; Read = 1; NotRead = 0; BeyondLimit = 2; ProtectedUnattached = 0 } -Addresses @((& $address 'pip-a'), (& $address 'pip-b')))['AZ-037']
        $two.judgedOnPart | Should -Match '^2 more resources were not read \(refused, or beyond the first 200\) and are not judged\. For 2 public IP addresses it is not known whether the virtual network they sit in protects them, so their logs are not judged'
    }
}

Describe 'A subscription or a role assignment of a kind the code does not know' {
    # Such a row is never left out of what a check judges: it could be the row that fails. A check that fails on
    # the other rows still fails; one that would pass has no answer, naming the row and its value.
    BeforeAll {
        $script:Subs = { param([string] $Folder, [object[]] $Rows) & $script:Write $Folder 'az-01-subscriptions' @($Rows); & $script:Write $Folder 'az-01-management-groups' @(@{ Name = 'root' }) }
        $script:Sub = { param([string] $Id, [string] $State, [bool] $AtRoot) @{ SubscriptionId = $Id; Name = "Name of $Id"; State = $State; AtTenantRoot = $AtRoot; DetailRead = ($State -eq 'Enabled'); DetailError = $null } }
        $script:Assigned = { param([string] $Id, [string] $Role, [string] $Level, [string] $Type = 'User', [string] $Sub = $null) @{ Id = $Id; PrincipalId = "p-$Id"; PrincipalType = $Type; RoleName = $Role; RoleDefinitionId = 'r'; Scope = "/scope/$Id"; ScopeLevel = $Level; SubscriptionId = $Sub; CreatedOn = '2026-01-01' } }
    }

    It 'gives AZ-001 no answer for a subscription in a state it does not know, unless the answer holds whatever the state' {
        $f = & $script:Folder 'odd-state'
        & $script:Subs $f @((& $script:Sub 'sub-1' 'Enabled' $false), (& $script:Sub 'sub-9' 'Suspended' $true))
        $r = (& $script:Judge $f)['AZ-001']
        $r.status | Should -Be 'notEvaluated' -Because 'sub-9 may be in use, and it sits at the root'
        $r.reason | Should -Match "Name of sub-9 \(sub-9\): 'Suspended'"
        $r.cause | Should -Be 'subscriptionState' -Because 'the AI brief asks the person what the Azure portal shows for it'
        & $script:Subs $f @((& $script:Sub 'sub-1' 'Enabled' $false), (& $script:Sub 'sub-9' 'Suspended' $false))
        (& $script:Judge $f)['AZ-001'].status | Should -Be 'pass' -Because 'sub-9 is not at the root, whatever its state'
        & $script:Subs $f @((& $script:Sub 'sub-1' 'Enabled' $true), (& $script:Sub 'sub-9' 'Suspended' $true))
        (& $script:Judge $f)['AZ-001'].status | Should -Be 'fail' -Because 'sub-1 sits at the root, whatever sub-9 is'
        & $script:Subs $f @((& $script:Sub 'sub-1' 'Enabled' $false), (& $script:Sub 'sub-9' 'Disabled' $true))
        (& $script:Judge $f)['AZ-001'].status | Should -Be 'pass' -Because 'a disabled subscription is not judged'
    }

    It 'gives AZ-012 no answer for an assignment at a scope level it does not know, and keeps a fail beside one it knows' {
        $f = & $script:Folder 'odd-level'
        & $script:Write $f 'az-05-role-assignments-inherited' @()
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assigned 'ra-odd' 'Owner' 'tenantRootV2'))
        $r = (& $script:Judge $f)['AZ-012']
        $r.status | Should -Be 'notEvaluated' -Because 'an Owner at a level the code does not know may be at the root'
        $r.reason | Should -Match "ra-odd: scope level 'tenantRootV2'"
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assigned 'ra-odd' 'Owner' 'tenantRootV2'), (& $script:Assigned 'ra-root' 'Owner' 'root'))
        $r = (& $script:Judge $f)['AZ-012']
        $r.status | Should -Be 'fail'
        $r.reason | Should -Match "ra-odd: scope level 'tenantRootV2'"
    }

    It 'gives AZ-014 no answer for an assignment held by a kind of principal it does not know, and keeps a fail beside one it knows' {
        $f = & $script:Folder 'odd-type'
        & $script:Write $f 'az-05-role-assignments-inherited' @()
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assigned 'ra-odd' 'Contributor' 'subscription' 'AgentIdentity' 'sub-1'))
        $r = (& $script:Judge $f)['AZ-014']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match "ra-odd: principal type 'AgentIdentity'"
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assigned 'ra-odd' 'Contributor' 'subscription' 'AgentIdentity' 'sub-1'), (& $script:Assigned 'ra-app' 'Contributor' 'subscription' 'ServicePrincipal' 'sub-1'))
        (& $script:Judge $f)['AZ-014'].status | Should -Be 'fail'
    }

    It 'gives AZ-011 no answer for an owner at a subscription the list does not name, or of a role whose name was not found' {
        $f = & $script:Folder 'odd-owner'
        & $script:Write $f 'az-05-role-assignments-inherited' @()
        & $script:Write $f '06-users' @(@{ Id = 'p-a'; UserPrincipalName = 'a@contoso.example'; UserType = 'Member'; OnPremisesSyncEnabled = $false })
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assigned 'a' 'Owner' 'subscription' 'User' 'sub-1'), (& $script:Assigned 'b' 'Owner' 'subscription' 'User' 'sub-elsewhere'))
        $r = (& $script:Judge $f)['AZ-011']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'sub-elsewhere, which az-01-subscriptions.json does not list'
        $unresolved = & $script:Assigned 'c' '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' 'subscription' 'User' 'sub-1'
        $unresolved.RoleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
        & $script:Write $f 'az-05-role-assignments' @((& $script:Assigned 'a' 'Owner' 'subscription' 'User' 'sub-1'), $unresolved)
        $r = (& $script:Judge $f)['AZ-011']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'a role whose name was not found'
    }
}

# Before 2026-12-09 the Azure reasons wrote every count with "(s)", as in "1 vault(s) ... were not judged".
Describe 'Azure reasons say one or several, with the verb that agrees' {
    BeforeAll {
        $script:KeyVault = { param([string] $Sub, [string] $Name) @{ Id = "/subscriptions/$Sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/$Name"; Name = $Name; Type = 'microsoft.keyvault/vaults' } }
    }

    It 'AZ-007 says one vault or two were not judged' {
        $f = & $script:Folder 'agree-vault-one'
        & $script:Write $f 'az-06-vaults' @((& $script:KeyVault 'sub-off' 'kv'), (& $script:KeyVault 'sub-1' 'kv1'))
        & $script:Write $f 'az-06-management-locks' @(@{ Id = 'l1'; Name = 'keep'; Level = 'CanNotDelete'; LockedScope = '/subscriptions/sub-1' })
        (& $script:Azure $f).notes['AZ-007'] | Should -Be '1 vault in a subscription that is not enabled was not judged.'
        $f = & $script:Folder 'agree-vault-two'
        & $script:Write $f 'az-06-vaults' @((& $script:KeyVault 'sub-off' 'kv'), (& $script:KeyVault 'sub-off' 'kv2'), (& $script:KeyVault 'sub-1' 'kv1'))
        & $script:Write $f 'az-06-management-locks' @(@{ Id = 'l1'; Name = 'keep'; Level = 'CanNotDelete'; LockedScope = '/subscriptions/sub-1' })
        (& $script:Azure $f).notes['AZ-007'] | Should -Be '2 vaults in a subscription that is not enabled were not judged.'
    }
}

# M154: a check whose resource the read shows is not there has nothing to judge. That is not applicable, never a pass,
# and no longer "no answer", which would ask the customer for something there is no way to give. Where the file is not
# there, was read in part, or does not settle that the resource is absent, there is still no answer.
Describe 'A resource the read shows is not there (M154)' {
    BeforeAll {
        # The journal of a run whose step wrote the file and then failed (Get-PosturePartialEvidence).
        $script:InPart = {
            param([string] $Folder, [string] $File)
            $lines = @(
                @{ kind = 'step'; state = 'started'; collector = 'Azure'; step = 'Made-up step' }
                @{ kind = 'file'; name = "$File.json"; rows = 0; bytes = 2; collector = 'Azure'; step = 'Made-up step' }
                @{ kind = 'step'; state = 'failed'; collector = 'Azure'; step = 'Made-up step'; cause = 'permission'; message = 'Part of the list was refused.' }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }
            Set-Content -LiteralPath (Join-Path $Folder 'journal.jsonl') -Value $lines
        }
        # A folder that holds the files given, as the collector saves them.
        $script:With = {
            param([string] $Name, [System.Collections.IDictionary] $Files)
            $f = & $script:Folder "m154-$Name"
            foreach ($k in $Files.get_Keys()) { & $script:Write $f $k $Files[$k] }
            $f
        }
    }

    It '<Id> is not applicable on an empty list read whole, and has no answer when the list is missing or was read in part' -ForEach @(
        @{ Id = 'AZ-021'; File = 'az-07-sql-servers'; Reason = 'No Azure SQL servers in the subscriptions.' }
        @{ Id = 'AZ-026'; File = 'az-14-backup-vaults'; Reason = 'No backup vaults in the subscriptions.' }
        @{ Id = 'AZ-028'; File = 'az-16-entra-domain-services'; Reason = 'No Entra Domain Services in the subscriptions.' }
        @{ Id = 'AZ-038'; File = 'az-21-public-ip-ddos'; Reason = 'No public IP address attached to anything in the subscriptions.' }
    ) {
        $f = & $script:With "none-$Id" @{ $File = @() }
        $r = (& $script:Judge $f)[$Id]
        $r.status | Should -Be 'notApplicable'
        $r.reason | Should -Be $Reason
        $g = & $script:With "missing-$Id" @{}
        (& $script:Judge $g)[$Id].status | Should -Be 'notEvaluated' -Because 'a list that was not collected is not known to be empty'
        $h = & $script:With "part-$Id" @{ $File = @() }
        & $script:InPart $h $File
        $r = (& $script:Judge $h)[$Id]
        $r.status | Should -Be 'notEvaluated' -Because 'a list read in part is not known to be empty'
        $r.reason | Should -Match "$File was written by the step 'Made-up step', which then failed"
    }

    It 'AZ-031 and AZ-032 are not applicable with no firewall policy of their tier, and have no answer when a policy does not say its tier' {
        $by = & $script:Judge (& $script:With 'fw-none' @{ 'az-18-firewall-policies' = @() })
        $by['AZ-031'].status | Should -Be 'notApplicable'
        $by['AZ-031'].reason | Should -Be 'No Azure Firewall policy (Standard or Premium) in the subscriptions.'
        $by['AZ-032'].status | Should -Be 'notApplicable'
        $by['AZ-032'].reason | Should -Be 'No Azure Firewall Premium policy in the subscriptions; TLS inspection is a Premium feature.'
        $standard = @{ Name = 'fw'; SubscriptionId = 'sub-1'; Tier = 'Standard'; ThreatIntelMode = 'Deny'; IdpsMode = ''; TlsInspection = $false; Firewalls = 1 }
        $by = & $script:Judge (& $script:With 'fw-standard' @{ 'az-18-firewall-policies' = @($standard) })
        $by['AZ-031'].status | Should -Be 'pass'
        $by['AZ-032'].status | Should -Be 'notApplicable' -Because 'TLS inspection is a Premium feature and there is no Premium policy'
        $unsaid = $standard.Clone(); $unsaid.Tier = ''
        $by = & $script:Judge (& $script:With 'fw-tier-unsaid' @{ 'az-18-firewall-policies' = @($unsaid) })
        foreach ($id in 'AZ-031', 'AZ-032') { $by[$id].status | Should -Be 'notEvaluated' -Because "${id}: a policy of no stated tier could be Premium"; $by[$id].reason | Should -Match 'does not say its tier' }
        $gone = $standard.Clone(); $gone.Remove('Tier')
        $by = & $script:Judge (& $script:With 'fw-tier-gone' @{ 'az-18-firewall-policies' = @($gone) })
        foreach ($id in 'AZ-031', 'AZ-032') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
        $h = & $script:With 'fw-part' @{ 'az-18-firewall-policies' = @() }
        & $script:InPart $h 'az-18-firewall-policies'
        $by = & $script:Judge $h
        foreach ($id in 'AZ-031', 'AZ-032') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
    }

    It 'AZ-033 to AZ-036 are not applicable with no WAF policy of their kind in use, and have no answer when a policy does not say its kind or what it is on' {
        $by = & $script:Judge (& $script:With 'waf-none' @{ 'az-19-waf-policies' = @() })
        foreach ($id in 'AZ-033', 'AZ-034') { $by[$id].status | Should -Be 'notApplicable' -Because $id; $by[$id].reason | Should -Be 'No Application Gateway WAF policy in use in the subscriptions. A policy on an Application Gateway for Containers is not judged.' }
        foreach ($id in 'AZ-035', 'AZ-036') { $by[$id].status | Should -Be 'notApplicable' -Because $id; $by[$id].reason | Should -Be 'No Front Door WAF policy in use in the subscriptions.' }
        $frontDoor = [ordered]@{ Kind = 'FrontDoor'; Name = 'fd'; SubscriptionId = 'sub-1'; Sku = 'Premium_AzureFrontDoor'; Attached = 1; AttachedForContainers = 0; State = 'Enabled'; Mode = 'Prevention'; RequestBodyCheck = $true; DefaultRuleSet = $true; BotRuleSet = $true; HttpDdosRuleSet = $true; HttpDdosRulesOff = 0; RateLimitRules = 1; ChallengeRules = 1; CaptchaRules = 1; FrontDoorProfiles = @() }
        $by = & $script:Judge (& $script:With 'waf-front-door-only' @{ 'az-19-waf-policies' = @($frontDoor) })
        foreach ($id in 'AZ-033', 'AZ-034') { $by[$id].status | Should -Be 'notApplicable' -Because "${id}: a Front Door policy is not a gateway one" }
        foreach ($id in 'AZ-035', 'AZ-036') { $by[$id].status | Should -Be 'pass' -Because $id }
        foreach ($gone in 'Kind', 'Attached') {
            $row = [ordered]@{}; foreach ($k in $frontDoor.get_Keys()) { $row[$k] = $frontDoor[$k] }
            $row.Attached = 0; $row.Remove($gone)
            $by = & $script:Judge (& $script:With "waf-no-$gone" @{ 'az-19-waf-policies' = @($row) })
            foreach ($id in 'AZ-033', 'AZ-034', 'AZ-035', 'AZ-036') { $by[$id].status | Should -Be 'notEvaluated' -Because "${id}: a policy without $gone could be one in use" }
        }
        $h = & $script:With 'waf-part' @{ 'az-19-waf-policies' = @() }
        & $script:InPart $h 'az-19-waf-policies'
        $by = & $script:Judge $h
        foreach ($id in 'AZ-033', 'AZ-034', 'AZ-035', 'AZ-036') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
    }

    It 'AZ-037 is not applicable with nothing whose logs to keep, and leaves unprotected addresses to AZ-038' {
        $summary = @{ Resources = 0; Read = 0; NotRead = 0; BeyondLimit = 0; ProtectedUnattached = 0 }
        $noneText = 'No Azure Firewall, Application Gateway WAF, Front Door profile or DDoS-protected public IP in the subscriptions.'
        $by = & $script:Judge (& $script:With 'edge-none' @{ 'az-20-network-diagnostics' = @(); 'az-20-network-diagnostics-summary' = $summary; 'az-21-public-ip-ddos' = @() })
        $by['AZ-037'].status | Should -Be 'notApplicable'
        $by['AZ-037'].reason | Should -Be $noneText
        $bare = [ordered]@{ Id = 'pip'; Name = 'pip-web'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; ProtectionMode = 'VirtualNetworkInherited'; AttachedTo = 'network interface'; VirtualNetwork = 'vnet'; Protected = $false }
        $by = & $script:Judge (& $script:With 'edge-bare-ip' @{ 'az-20-network-diagnostics' = @(); 'az-20-network-diagnostics-summary' = $summary; 'az-21-public-ip-ddos' = @($bare) })
        $by['AZ-037'].status | Should -Be 'notApplicable' -Because 'there is no protection whose logs to keep'
        $by['AZ-037'].reason | Should -Be "$noneText AZ-038 asks whether the public IP addresses in use have DDoS protection."
        $by['AZ-038'].status | Should -Be 'fail' -Because 'the address with no protection is AZ-038''s finding'
        $older = @{ Resources = 0; Read = 0; NotRead = 0; BeyondLimit = 0 }
        $r = (& $script:Judge (& $script:With 'edge-older' @{ 'az-20-network-diagnostics' = @(); 'az-20-network-diagnostics-summary' = $older; 'az-21-public-ip-ddos' = @() }))['AZ-037']
        $r.status | Should -Be 'notEvaluated' -Because 'an older collection left out a protected address attached to nothing'
        $r.reason | Should -Match '^None is listed, but az-20-network-diagnostics\.json is from a collection'
        (& $script:Judge (& $script:With 'edge-no-summary' @{ 'az-20-network-diagnostics' = @(); 'az-21-public-ip-ddos' = @() }))['AZ-037'].status | Should -Be 'notEvaluated'
        $r = (& $script:Judge (& $script:With 'edge-no-addresses' @{ 'az-20-network-diagnostics' = @(); 'az-20-network-diagnostics-summary' = $summary }))['AZ-037']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'az-21-public-ip-ddos\.json was not collected'
        $unplaced = [ordered]@{}; foreach ($k in $bare.get_Keys()) { $unplaced[$k] = $bare[$k] }; $unplaced.Protected = $null; $unplaced.VirtualNetwork = ''
        (& $script:Judge (& $script:With 'edge-unplaced' @{ 'az-20-network-diagnostics' = @(); 'az-20-network-diagnostics-summary' = $summary; 'az-21-public-ip-ddos' = @($unplaced) }))['AZ-037'].status | Should -Be 'notEvaluated' -Because 'the address may be a protected one'
        $h = & $script:With 'edge-part' @{ 'az-20-network-diagnostics' = @(); 'az-20-network-diagnostics-summary' = $summary; 'az-21-public-ip-ddos' = @() }
        & $script:InPart $h 'az-20-network-diagnostics'
        (& $script:Judge $h)['AZ-037'].status | Should -Be 'notEvaluated'
    }

    Context 'Microsoft Sentinel' {
        BeforeAll {
            $script:SentinelAll = @('AZ-027') + @(39..50 | ForEach-Object { "AZ-0$_" }) + @('AZ-058', 'AZ-059')
            # No Sentinel workspace listed, and the onboarding state read for both Log Analytics workspaces with Sentinel on for neither.
            $script:NoneFiles = {
                [ordered]@{
                    'az-15-sentinel'                  = @()
                    'az-15-sentinel-summary'          = [ordered]@{ Read = 0; Total = 0; Truncated = $false; Limit = 50; LogWorkspaces = 2; DefaultWorkspaces = 0; OnboardedWorkspaces = 0; OnboardingNotRead = 0 }
                    'az-22-sentinel-settings'         = @()
                    'az-22-sentinel-settings-summary' = [ordered]@{ Read = 0; Total = 0; Truncated = $false; Limit = 50 }
                    'az-09-entra-diagnostic-settings' = @()
                    '10-agent-summary'                = @{ AgentIdentities = 3; NotRead = @() }
                    'pv-01-sensitivity-labels'        = @(@{ Name = 'Confidential' })
                }
            }
        }

        It 'does not apply the Sentinel configuration checks where the read shows no Sentinel, and AZ-057 and OP-001 still ask for a SIEM' {
            $f = & $script:With 'sentinel-none' (& $script:NoneFiles)
            $by = & $script:Judge $f @{ siem = 'none' }
            foreach ($id in $script:SentinelAll) {
                $by[$id].status | Should -Be 'notApplicable' -Because $id
                $by[$id].reason | Should -Be 'No Microsoft Sentinel workspace in the subscriptions; OP-001 and AZ-057 ask whether a SIEM receives the logs.' -Because $id
            }
            $by['AZ-057'].status | Should -Be 'fail' -Because 'log workspaces with neither Sentinel nor another SIEM over them'
            $pf = Join-Path $f 'profile.json'
            $ops = @((Invoke-PostureChecks -Evidence $f -Domain operations -ProfilePath $pf -PassThru).results | Where-Object id -eq 'OP-001')[0]
            $ops.status | Should -Be 'fail' -Because 'the profile says no SIEM is in place'
            $unanswered = & $script:Judge $f
            $unanswered['AZ-057'].status | Should -Be 'notEvaluated' -Because 'the profile does not answer the SIEM question'
            foreach ($id in $script:SentinelAll) { $unanswered[$id].status | Should -Be 'notApplicable' -Because "${id}: whether a SIEM is in place is AZ-057's question" }
        }

        It 'has no answer on the Sentinel configuration checks <Case>' -ForEach @(
            @{ Case = 'where the onboarding state was not read for a workspace'; Change = { param($x) $x['az-15-sentinel-summary'].OnboardingNotRead = 1 }; Match = 'whether Sentinel is on for every Log Analytics workspace was not read' }
            @{ Case = 'where the summary does not say how many workspaces Sentinel is on for'; Change = { param($x) $x['az-15-sentinel-summary'].Remove('OnboardedWorkspaces') }; Match = 'was not read' }
            @{ Case = 'without the summary'; Change = { param($x) $x.Remove('az-15-sentinel-summary') }; Match = 'was not read' }
            @{ Case = 'where Sentinel is on for a workspace the list does not show'; Change = { param($x) $x['az-15-sentinel-summary'].OnboardedWorkspaces = 1 }; Match = 'Microsoft Sentinel is on in the subscriptions, but' }
            @{ Case = 'where the list of Sentinel workspaces says it has more than it holds'; Change = { param($x) $x['az-15-sentinel-summary'].Total = 60; $x['az-22-sentinel-settings-summary'].Total = 60 }; Match = 'no answer for the tenant yet' }
        ) {
            $files = & $script:NoneFiles
            & $Change $files
            $by = & $script:Judge (& $script:With "sentinel-unknown-$([guid]::NewGuid().ToString('n').Substring(0, 8))" $files) @{ siem = 'none' }
            foreach ($id in $script:SentinelAll) {
                $by[$id].status | Should -Be 'notEvaluated' -Because $id
                $by[$id].reason | Should -Match $Match -Because $id
            }
        }

        It 'has no answer where the profile names Microsoft Sentinel and none is in the subscriptions this sign-in reads' {
            $by = & $script:Judge (& $script:With 'sentinel-named' (& $script:NoneFiles)) @{ siem = 'Microsoft Sentinel' }
            foreach ($id in $script:SentinelAll) {
                $by[$id].status | Should -Be 'notEvaluated' -Because $id
                $by[$id].reason | Should -Match 'It may be in a subscription or tenant this sign-in does not read' -Because $id
            }
        }

        It 'has no answer on the configuration checks without the Sentinel list, or with the settings read in part' {
            $files = & $script:NoneFiles; $files.Remove('az-15-sentinel'); $files.Remove('az-15-sentinel-summary')
            $by = & $script:Judge (& $script:With 'sentinel-no-list' $files) @{ siem = 'none' }
            foreach ($id in 39..50 | ForEach-Object { "AZ-0$_" }) { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
            $h = & $script:With 'sentinel-part' (& $script:NoneFiles)
            & $script:InPart $h 'az-22-sentinel-settings'
            $by = & $script:Judge $h @{ siem = 'none' }
            foreach ($id in 39..50 | ForEach-Object { "AZ-0$_" }) { $by[$id].status | Should -Be 'notEvaluated' -Because $id; $by[$id].reason | Should -Match "az-22-sentinel-settings was written by the step 'Made-up step', which then failed" }
        }
    }

    It 'AZ-004 fails where Defender CSPM is on no subscription and every one was read, and has no answer where that is not known' {
        $plan = @{ SubscriptionId = 'sub-1'; Plan = 'CloudPosture'; Tier = 'Free'; SubPlan = $null }
        $by = & $script:Judge (& $script:With 'cspm-off' @{ 'az-02-defender-pricings' = @($plan); 'az-06-resources-by-type' = @() })
        $by['AZ-004'].status | Should -Be 'fail' -Because 'the plan was not bought, as AZ-051 fails it'
        $by['AZ-051'].status | Should -Be 'fail'
        $noTier = $plan.Clone(); $noTier.Tier = $null
        $r = (& $script:Judge (& $script:With 'cspm-off-no-tier' @{ 'az-02-defender-pricings' = @($noTier); 'az-06-resources-by-type' = @() }))['AZ-004']
        $r.status | Should -Be 'notEvaluated' -Because 'a plan row with no tier could be the plan on'
        $r.reason | Should -Match 'does not say its subscription, plan or tier'
        $f = & $script:With 'cspm-off-unread' @{ 'az-02-defender-pricings' = @($plan); 'az-06-resources-by-type' = @() }
        & $script:Write $f 'az-01-subscriptions' @(@{ SubscriptionId = 'sub-1'; Name = 'Prod'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $true }, @{ SubscriptionId = 'sub-2'; Name = 'Dev'; State = 'Enabled'; AtTenantRoot = $false; DetailRead = $false })
        $r = (& $script:Judge $f)['AZ-004']
        $r.status | Should -Be 'notEvaluated' -Because 'the subscription that was not read may have it'
        $r.reason | Should -Match 'the other 1 were not read'
        $g = & $script:With 'cspm-no-sub' @{ 'az-02-defender-pricings' = @(); 'az-06-resources-by-type' = @() }
        & $script:Write $g 'az-01-subscriptions' @(@{ SubscriptionId = 'sub-9'; Name = 'Gone'; State = 'Disabled'; AtTenantRoot = $false; DetailRead = $false })
        $r = (& $script:Judge $g)['AZ-004']
        $r.status | Should -Be 'notApplicable'
        $r.reason | Should -Be 'No enabled subscription.'
        $h = & $script:With 'cspm-part' @{ 'az-02-defender-pricings' = @($plan); 'az-06-resources-by-type' = @() }
        & $script:InPart $h 'az-02-defender-pricings'
        (& $script:Judge $h)['AZ-004'].status | Should -Be 'notEvaluated'
    }
}
