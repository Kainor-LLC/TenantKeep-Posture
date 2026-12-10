# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    # Made-up tenants from a seed: SKUs held from the licensing data (a suite with companions and add-ons, add-ons
    # alone, or nothing), goals from none to all, products of other vendors for the categories the data knows, and
    # seat counts small, at the business suites' cap of 300, and large.
    # Tenants for corners the generator reaches seldom, run after the generated ones (case numbers from the count
    # on): a licence that needs another first (ID Governance needs Entra ID P1, the Intune Suite needs Intune), a base
    # that is a list (Office 365 E3 with EMS E3), an add-on plan without what another vendor covers, seats at the cap.
    $script:DirectedTenant = @(
        @{ sku = [string[]]@(); goals = [string[]]@('lifecycle'); tp = @{}; seats = 500 }
        @{ sku = [string[]]@(); goals = [string[]]@('admin-elevation'); tp = @{}; seats = 500 }
        @{ sku = [string[]]@(); goals = [string[]]@('lifecycle', 'admin-elevation', 'copilot'); tp = @{}; seats = 40 }
        @{ sku = [string[]]@('INTUNE_A'); goals = [string[]]@('admin-elevation', 'lifecycle'); tp = @{}; seats = 300 }
        @{ sku = [string[]]@('ENTERPRISEPACK', 'EMS'); goals = [string[]]@('risk-based-access', 'ad-threats', 'auto-labels'); tp = @{}; seats = 500 }
        @{ sku = [string[]]@('ENTERPRISEPACK', 'EMS'); goals = [string[]]@('lifecycle', 'insider-risk'); tp = @{ edr = 'CrowdStrike' }; seats = 301 }
        @{ sku = [string[]]@('SPE_E3'); goals = [string[]]@('vpn-replacement', 'web-filtering', 'lifecycle'); tp = @{ ztna = 'Zscaler' }; seats = 2000 }
        @{ sku = [string[]]@('SPB'); goals = [string[]]@('risk-based-access', 'ad-threats', 'edr'); tp = @{ edr = 'CrowdStrike' }; seats = 300 }
        # Generated case 39 of seed 20261129, kept here so the cheaper-swap check always has a case the price
        # comparison in the add-on search decides: without it the priced answer takes Defender for Business in place
        # of Defender for Endpoint, which adds more under the test's made-up prices.
        @{ sku = [string[]]@('Microsoft_365_Copilot', 'INFORMATION_PROTECTION_COMPLIANCE', 'DEFENDER_ENDPOINT_P1'); goals = [string[]]@(); tp = @{ email = 'Zscaler' }; seats = 300 }
    )
    $script:NewTenant = {
        param([int] $Seed, [int] $Count)
        $ld = InModuleScope TenantKeep.Posture { $d = Get-PostureLicensingData; @{ bundles = @($d.bundles); goals = @($d.goals.id); categories = @($d.features.Values | Where-Object { $_.Contains('coveredBy') } | ForEach-Object { [string]$_.coveredBy } | Sort-Object -Unique) } }
        $rng = [System.Random]::new($Seed)
        $pick = { param([object[]] $From, [int] $N) $pool = [System.Collections.Generic.List[object]]::new(); foreach ($x in $From) { $pool.Add($x) }; for ($k = 0; $k -lt $N -and $pool.Count; $k++) { $j = $rng.Next($pool.Count); $pool[$j]; $pool.RemoveAt($j) } }
        $suites = @($ld.bundles | Where-Object { $_.kind -eq 'suite' -and -not ($_.Contains('companion') -and $_.companion) } | ForEach-Object { [string]$_.sku })
        $companions = @($ld.bundles | Where-Object { $_.kind -eq 'suite' -and $_.Contains('companion') -and $_.companion } | ForEach-Object { [string]$_.sku })
        $addons = @($ld.bundles | Where-Object { $_.kind -eq 'addon' } | ForEach-Object { [string]$_.sku })
        $everySku = @($ld.bundles | ForEach-Object { [string]$_.sku })
        $vendors = 'CrowdStrike', 'Mimecast', 'Zscaler', 'Netskope', 'another product', 'none'
        $seatList = 0, 1, 12, 40, 150, 299, 300, 301, 500, 2000, 25000
        for ($n = 0; $n -lt $Count; $n++) {
            $roll = $rng.Next(10)
            $sku = @($(switch ($roll) {
                        0 { }
                        1 { & $pick $addons (1 + $rng.Next(3)) }
                        2 { & $pick $everySku (2 + $rng.Next(3)) }
                        default {
                            & $pick $suites 1
                            if ($rng.Next(3) -eq 0) { & $pick $companions 1 }
                            & $pick $addons $rng.Next(3)
                            if ($rng.Next(8) -eq 0) { & $pick $suites 1 }
                        }
                    }) | Select-Object -Unique)
            $goals = @(& $pick $ld.goals $(if ($rng.Next(8) -eq 0) { $ld.goals.Count } else { $rng.Next($ld.goals.Count + 1) }))
            $tp = @{}
            foreach ($cat in $ld.categories) { if ($rng.Next(4) -eq 0) { $tp[$cat] = $vendors[$rng.Next($vendors.Count)] } }
            @{ sku = [string[]]$sku; goals = [string[]]$goals; tp = $tp; seats = $seatList[$rng.Next($seatList.Count)] }
        }
    }
}

Describe 'Get-PostureLicenseAdvice' {
    BeforeAll {
        # The parts of an answer the page and the PowerShell must agree on, as one line of JSON.
        $script:Shape = {
            param($a)
            $r = $a['recommended']
            [ordered]@{
                met = [bool]$a['met']; missing = @($a['missing'] | ForEach-Object { @($_) -join '|' }); title = $(if ($r) { $r['title'] }); kind = $(if ($r) { $r['kind'] })
                licences = @($(if ($r) { $r['licences'] | ForEach-Object { "$($_['sku'])/$($_['role'])/$(@($_['covers']) -join ';')/$(@($_['brings']) -join ';')/$(@($_['neededBy']) -join ';')" } }))
                replaces = @($(if ($r) { $r['replaces'] | ForEach-Object { "$($_['name'])>$($_['by'])" } })); keeps = @($(if ($r) { $r['keeps'] })); noLonger = @($(if ($r) { $r['noLonger'] }))
                redundant = @($(if ($r) { $r['redundant'] | ForEach-Object { "$($_['name'])($($_['vendor']))" } })); also = @($(if ($r) { $r['alsoIncludes'] }))
                heldOverlap = @($a['heldOverlap'] | ForEach-Object { "$($_['licence'])<$($_['includedIn'])" }); prerequisite = @($a['prerequisite'] | Sort-Object)
                alternatives = @($a['alternatives'] | Where-Object { $_ } | ForEach-Object { "$($_['title'])=$(@($_['licences'] | ForEach-Object { "$($_['sku'])/$($_['role'])/$(@($_['covers']) -join ';')" }) -join ',')>$(@($_['replaces'] | ForEach-Object { $_['name'] }) -join ',')" })
            } | ConvertTo-Json -Depth 6 -Compress
        }
        # Each tenant through Get-PostureLicenseAdvice, and through templates/licensing.js under node on what
        # Get-PostureLicensePageData puts in the page; one node process for the lot. Returns a line for each tenant
        # whose two answers differ, naming the tenant (and the seed and case number for a generated one).
        $script:CompareWithPage = {
            param([string] $Node, [object[]] $Cases, $Seed = $null)
            $both = InModuleScope TenantKeep.Posture -Parameters @{ Cases = $Cases } {
                param($Cases)
                foreach ($c in $Cases) {
                    $owned = @(Get-PostureOwnedFeature -Sku @($c.sku | ForEach-Object { @{ SkuPartNumber = $_ } }))
                    @{ ps = (Get-PostureLicenseAdvice -Owned $owned -Goal $c.goals -Seats $c.seats -ThirdParty $c.tp -OwnedSku $c.sku).advice; page = (Get-PostureLicensePageData -Owned $owned -ThirdParty $c.tp -Seats $c.seats -Goal $c.goals -OwnedSku $c.sku) }
                }
            }
            $both = @($both)
            $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-licjs-$([guid]::NewGuid().ToString('n')).json"
            $js = Join-Path $PSScriptRoot '..' 'templates' 'licensing.js'
            try {
                $inputs = for ($i = 0; $i -lt $Cases.Count; $i++) { @{ data = $both[$i].page; state = @{ goals = @($Cases[$i].goals); thirdParty = $Cases[$i].tp; seats = $Cases[$i].seats } } }
                ConvertTo-Json -InputObject @($inputs) -Depth 12 -Compress | Set-Content -LiteralPath $tmp
                $pages = @(& $Node -e "const f=require(process.argv[1]); const d=JSON.parse(require('fs').readFileSync(process.argv[2],'utf8')); for (const x of d) { console.log(JSON.stringify(f(x.data,x.state))); }" $js $tmp | ForEach-Object { , ($_ | ConvertFrom-Json -AsHashtable -Depth 20) })
            }
            finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
            if ($pages.Count -ne $Cases.Count) { return "node gave $($pages.Count) answer(s) for $($Cases.Count) tenant(s)" }
            for ($i = 0; $i -lt $Cases.Count; $i++) {
                $p = & $script:Shape $pages[$i]; $s = & $script:Shape $both[$i].ps
                if ($p -ne $s) {
                    $tenant = [ordered]@{ sku = @($Cases[$i].sku); goals = @($Cases[$i].goals); tp = $Cases[$i].tp; seats = $Cases[$i].seats } | ConvertTo-Json -Depth 4 -Compress
                    # Only the first part of the answer that differs, so the message can be read.
                    $sp = $s | ConvertFrom-Json -AsHashtable; $pp = $p | ConvertFrom-Json -AsHashtable
                    $key = @($sp.get_Keys() | Where-Object { (ConvertTo-Json -InputObject $sp[$_] -Depth 6 -Compress) -ne (ConvertTo-Json -InputObject $pp[$_] -Depth 6 -Compress) } | Select-Object -First 1)[0]
                    "$(if ($null -ne $Seed) { "seed $Seed case $i" } else { "case $i" }): tenant $tenant`n  differs first in '$key'`n  PowerShell: $(ConvertTo-Json -InputObject $sp[$key] -Depth 6 -Compress)`n  page:       $(ConvertTo-Json -InputObject $pp[$key] -Depth 6 -Compress)"
                }
            }
        }
    }

    It 'recommends one combination for a Business Premium tenant on the core goals, with the reason each licence is in it' {
        InModuleScope TenantKeep.Posture {
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPB' }))
            $a = Get-PostureLicenseAdvice -Owned $owned -Seats 40 -OwnedSku 'SPB'
            $a.advice.goalSource | Should -Be 'core'
            $a.advice.met | Should -BeFalse
            $r = $a.advice.recommended
            $r.kind | Should -Be 'addons'
            $r.title | Should -Be 'Add Microsoft Entra ID P2 to Microsoft 365 Business Premium'
            @($r.licences.sku) | Should -Be @('AAD_PREMIUM_P2') -Because 'the smallest purchase that covers risk-based access and just-in-time admin'
            $r.licences[0].role | Should -Be 'add'
            @($r.licences[0].covers).Count | Should -Be 2 -Because 'both goals it is there for are named'
            $r.licences[0].brings | Should -Contain 'Microsoft Entra ID P2'
            @($r.replaces).Count | Should -Be 0
            $a.advice.Contains('options') | Should -BeFalse -Because 'the report states one combination, not a list to rank'
            ($a.goals | Where-Object id -EQ 'device-risk').met | Should -BeTrue -Because 'Defender for Business reports device risk'
            ($a.features | Where-Object id -EQ 'entraP2').status | Should -Be 'missing'
            $a.advice.note | Should -Match 'not licensing advice'
            $b = Get-PostureLicenseAdvice -Owned $owned -Seats 40 -OwnedSku 'SPB' -Goal 'risk-based-access', 'ad-threats', 'phishing-training'
            @($b.advice.recommended.licences.sku) | Should -Be @('DEFENDER_SUITE_FOR_BUSINESS_PREMIUM_NEW') -Because 'same features as E5 Security, and made for a business this size'
            $c = Get-PostureLicenseAdvice -Owned $owned -Seats 400 -OwnedSku 'SPB' -Goal 'risk-based-access', 'ad-threats', 'phishing-training'
            @($c.advice.recommended.licences.sku) | Should -Be @('IDENTITY_THREAT_PROTECTION') -Because 'above 300 users the business suite is not considered'
        }
    }

    It 'keeps the suite when add-ons do it in as few licences, and names what overlaps with another product' {
        InModuleScope TenantKeep.Posture {
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $a = Get-PostureLicenseAdvice -Owned $owned -Seats 2000 -Goal 'risk-based-access', 'lifecycle', 'auto-labels', 'dlp-devices', 'insider-risk', 'audit-year', 'edr', 'vpn-replacement' -ThirdParty @{ edr = 'CrowdStrike'; swg = 'Zscaler'; ztna = 'Zscaler' } -OwnedSku 'SPE_E3'
            ($a.goals | Where-Object id -EQ 'edr').met | Should -BeTrue -Because 'CrowdStrike covers it'
            ($a.features | Where-Object id -EQ 'mde2').status | Should -Be 'covered'
            $r = $a.advice.recommended
            @($r.licences.sku) | Should -Be @('INFORMATION_PROTECTION_COMPLIANCE', 'Microsoft_Entra_Suite') -Because 'two licences either way, and adding keeps the suite the tenant holds'
            $r.title | Should -Be 'Add Microsoft Purview Suite (was Microsoft 365 E5 Compliance) and Microsoft Entra Suite to Microsoft 365 E3'
            @($r.redundant.name) | Should -Contain 'Microsoft Entra Private Access'
            ($r.redundant | Where-Object name -EQ 'Microsoft Entra Private Access').vendor | Should -Be 'Zscaler'
            ($r.licences | Where-Object sku -EQ 'Microsoft_Entra_Suite').covers | Should -Contain 'Joiners, movers and leavers automated'
            @($r.licences.sku) | Should -Not -Contain 'PURVIEW_SUITE_FOR_BUSINESS' -Because 'the business suites are sold on Business Premium only'
            $small = Get-PostureLicenseAdvice -Owned $owned -Seats 120 -Goal 'auto-labels' -OwnedSku 'SPE_E3'
            @($small.advice.recommended.licences.sku) | Should -Be @('INFORMATION_PROTECTION_COMPLIANCE') -Because 'under 300 users an E3 tenant still buys the enterprise Purview Suite'
        }
    }

    It 'recommends the suite when it does in one licence what would take several, and says what it takes the place of' {
        InModuleScope TenantKeep.Posture {
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $r = (Get-PostureLicenseAdvice -Owned $owned -Seats 500 -Goal 'risk-based-access', 'auto-labels', 'dlp-devices', 'insider-risk', 'audit-year', 'edr', 'ad-threats' -OwnedSku 'SPE_E3').advice.recommended
            $r.kind | Should -Be 'suite'
            $r.title | Should -Be 'Move to Microsoft 365 E5'
            $r.licences[0].role | Should -Be 'moveTo'
            @($r.licences[0].covers).Count | Should -Be 7
            @($r.replaces.name) | Should -Be @('Microsoft 365 E3')
            $r.replaces[0].by | Should -Be 'Microsoft 365 E5'
            $r.alsoIncludes | Should -Contain 'Teams Phone'
        }
    }

    It 'brings what a licence needs first, and says which licence needs it' {
        InModuleScope TenantKeep.Posture {
            $a = Get-PostureLicenseAdvice -Owned @('mdo1') -Goal 'lifecycle', 'edr' -Seats 500
            $r = $a.advice.recommended
            @($r.licences.sku) | Should -Not -Contain 'MDE_SMB' -Because 'Defender for Business stops at 300 users'
            @($r.licences).Count | Should -BeLessOrEqual 2
            @($a.advice.prerequisite) | Should -BeNullOrEmpty -Because 'the combination brings Entra ID P1, which ID Governance needs'
            $a.advice.goalSource | Should -Be 'profile'
            # Governance alone needs Entra ID P1: with only that goal the licence that supplies P1 says why it is there.
            $g = (Get-PostureLicenseAdvice -Owned @() -Goal 'lifecycle' -Seats 500).advice.recommended
            $brought = @($g.licences | ForEach-Object { $_.brings })
            $brought | Should -Contain 'Microsoft Entra ID P1'
        }
    }

    It 'says met when the goals are covered, shows a feature switched on for only some users as partial, and names licences held twice over' {
        InModuleScope TenantKeep.Posture {
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E5' }, @{ SkuPartNumber = 'AAD_PREMIUM_P2' }))
            $a = Get-PostureLicenseAdvice -Owned $owned -LicensedUsers 100 -UsersByPlan @{ AAD_PREMIUM_P2 = 30; AAD_PREMIUM = 100 } -OwnedSku 'SPE_E5', 'AAD_PREMIUM_P2'
            $a.advice.met | Should -BeTrue
            $a.advice.recommended | Should -BeNullOrEmpty
            ($a.features | Where-Object id -EQ 'entraP2').status | Should -Be 'partial'
            ($a.features | Where-Object id -EQ 'entraP2').users | Should -Be 30
            ($a.features | Where-Object id -EQ 'entraP1').status | Should -Be 'owned'
            @($a.advice.heldOverlap).Count | Should -Be 1
            $a.advice.heldOverlap[0].licence | Should -Be 'Microsoft Entra ID P2'
            $a.advice.heldOverlap[0].includedIn | Should -Be 'Microsoft 365 E5'
        }
    }

    It 'knows Microsoft 365 E7, Agent 365 and what E5 gained in July 2026, and does not answer two gaps with everything' {
        InModuleScope TenantKeep.Posture {
            $data = Get-PostureLicensingData
            @($data.goals.id) | Should -Contain 'copilot'
            @($data.goals.id) | Should -Contain 'agent-governance'
            $e7 = @($data.bundles | Where-Object sku -EQ 'MICROSOFT_365_E7')[0]
            foreach ($f in 'copilot', 'agent365', 'governance', 'privateAccess', 'internetAccess', 'intuneSuite', 'mde2', 'purviewIp') { @($e7.features) | Should -Contain $f -Because 'E7 is E5 with Copilot, Entra Suite and Agent 365' }
            # E7 includes Microsoft 365 E5, so detection names it M365E5 (suite-tokens.json), and a check that asks for E5
            # is met by that name's suite (Get-PostureHeldLicence, gate).
            Get-PostureLicenseToken -Sku @(@{ SkuPartNumber = 'MICROSOFT_365_E7' }) | Should -Contain 'M365E5' -Because 'E7 includes Microsoft 365 E5'
            (Get-PostureHeldLicence -Evidence $TestDrive -OrgProfile @{ present = $true; licenses = @(Get-PostureLicenseToken -Sku @(@{ SkuPartNumber = 'MICROSOFT_365_E7' })) }).gate | Should -Contain 'E5' -Because 'a check that asks for E5 is met by E7'

            $e5 = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E5' }))
            $e5 | Should -Contain 'intuneSuite' -Because 'Endpoint Privilege Management came with Microsoft 365 E5 on 1 July 2026'
            $elevation = Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'admin-elevation' -OwnedSku 'SPE_E5'
            ($elevation.goals | Where-Object id -EQ 'admin-elevation').met | Should -BeTrue
            $elevation.advice.recommended | Should -BeNullOrEmpty -Because 'an E5 tenant was told to add the Intune Suite it already has'

            $e3 = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $e3 | Should -Contain 'intunePlan2' -Because 'E3 gained Remote Help, Advanced Analytics and Plan 2'
            $e3 | Should -Not -Contain 'intuneSuite' -Because 'Endpoint Privilege Management is in E5, not E3'
            @((Get-PostureLicenseAdvice -Owned $e3 -Seats 400 -Goal 'admin-elevation' -OwnedSku 'SPE_E3').advice.recommended.licences.sku) | Should -Be @('Microsoft_Intune_Suite')

            # E7 when every product it adds is wanted; add-ons when it would bring one nobody asked for.
            $all3 = (Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'copilot', 'agent-governance', 'vpn-replacement' -OwnedSku 'SPE_E5').advice.recommended
            $all3.title | Should -Be 'Move to Microsoft 365 E7'
            $two = (Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'agent-governance', 'vpn-replacement' -OwnedSku 'SPE_E5').advice.recommended
            @($two.licences.sku) | Should -Be @('Microsoft_Entra_Suite_Step_Up_for_Microsoft_Entra_ID_P2', 'AGENT_365') -Because 'E7 would bring Copilot, which no chosen goal needs'
            @((Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'agent-governance' -OwnedSku 'SPE_E5').advice.recommended.licences.sku) | Should -Be @('AGENT_365')
            $held = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E5' }, @{ SkuPartNumber = 'Microsoft_365_Copilot' }))
            (Get-PostureLicenseAdvice -Owned $held -Seats 400 -Goal 'agent-governance', 'vpn-replacement' -OwnedSku 'SPE_E5', 'Microsoft_365_Copilot').advice.recommended.title | Should -Be 'Move to Microsoft 365 E7' -Because 'Copilot is already held, so E7 brings nothing unasked'

            # An E3 tenant with two gaps is not sent to E7, and is not offered the add-on made for tenants with P2.
            $gaps = (Get-PostureLicenseAdvice -Owned $e3 -Seats 400 -Goal 'auto-labels', 'vpn-replacement' -OwnedSku 'SPE_E3').advice.recommended
            @($gaps.licences.sku) | Should -Be @('INFORMATION_PROTECTION_COMPLIANCE', 'Microsoft_Entra_Suite')
            (Get-PostureLicenseAdvice -Owned $e3 -Seats 400 -Goal 'risk-based-access', 'edr', 'auto-labels', 'insider-risk' -OwnedSku 'SPE_E3').advice.recommended.title | Should -Be 'Move to Microsoft 365 E5' -Because 'both products E5 adds are wanted, and E7 would add three that are not'
        }
    }

    It 'names up to two other combinations that cover the same goals, for a partner to compare, and none that makes no sense' {
        InModuleScope TenantKeep.Posture {
            $e5 = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E5' }))
            $a = (Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'agent-governance', 'vpn-replacement' -OwnedSku 'SPE_E5').advice
            $a.recommended.title | Should -Match '^Add Microsoft Entra Suite Add-on for Microsoft Entra ID P2 and Agent 365'
            @($a.alternatives.title) | Should -Be @('Move to Microsoft 365 E7') -Because 'E7 covers the same two goals: which is the better buy is for the customer and a partner to say'
            @($a.alternatives[0].licences.covers) | Should -Contain 'AI agents registered, governed and watched'
            @($a.alternatives[0].replaces.name) | Should -Be @('Microsoft 365 E5')

            $all = (Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'copilot', 'agent-governance', 'vpn-replacement' -OwnedSku 'SPE_E5').advice
            $all.recommended.title | Should -Be 'Move to Microsoft 365 E7'
            @($all.alternatives.licences.sku) | Should -Be @('Microsoft_Entra_Suite_Step_Up_for_Microsoft_Entra_ID_P2', 'Microsoft_365_Copilot', 'AGENT_365') -Because 'the three add-ons are the other way to the same place'

            $e3 = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $two = (Get-PostureLicenseAdvice -Owned $e3 -Seats 400 -Goal 'auto-labels', 'vpn-replacement' -OwnedSku 'SPE_E3').advice
            @($two.alternatives.title) | Should -Be @('Move to Microsoft 365 E5 with Microsoft Entra Suite Add-on for Microsoft Entra ID P2', 'Move to Microsoft 365 E7')
            @($two.alternatives.title) | Should -Not -Match 'Office 365' -Because 'a move from Microsoft 365 E3 to Office 365 E5 takes away what the tenant has'
            $every = (Get-PostureLicenseAdvice -Owned $e3 -Seats 400 -Goal @((Get-PostureLicensingData).goals.id) -OwnedSku 'SPE_E3').advice
            $every.recommended.title | Should -Be 'Move to Microsoft 365 E7'
            @($every.alternatives.title) | Should -Be @('Move to Microsoft 365 E5 with Microsoft Entra Suite Add-on for Microsoft Entra ID P2, Microsoft Copilot for Microsoft 365 and Agent 365') -Because 'E7 against E5 with the three add-ons is the comparison to make'

            # No licences at all: a suite that closes neither gap is not offered as a way to close them.
            $bare = (Get-PostureLicenseAdvice -Owned @() -Seats 500 -Goal 'lifecycle', 'edr').advice
            @($bare.alternatives.title) | Should -Not -Match 'Office 365 E3'
            # Covered goals: nothing to recommend and nothing beside it.
            $met = (Get-PostureLicenseAdvice -Owned $e5 -Seats 400 -Goal 'admin-elevation' -OwnedSku 'SPE_E5').advice
            $met.recommended | Should -BeNullOrEmpty
            @($met.alternatives).Count | Should -Be 0
        }
    }

    It 'offers the Defender Suite and the Purview Suite on Office 365 E3 only beside Enterprise Mobility + Security E3' {
        # Microsoft's Purview Suite trial page (learn.microsoft.com/purview/purview-trial, read 2026-11-28): "Have
        # Microsoft 365 E3, or Have Office 365 E3 and Enterprise Mobility and Security E3". The Defender service
        # description (read the same day) pairs the Defender Suite with Microsoft 365 E3 only.
        InModuleScope TenantKeep.Posture {
            $o365 = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'ENTERPRISEPACK' }))
            foreach ($case in @(@{ goals = @('risk-based-access', 'ad-threats'); sku = 'IDENTITY_THREAT_PROTECTION' }, @{ goals = @('insider-risk', 'auto-labels'); sku = 'INFORMATION_PROTECTION_COMPLIANCE' })) {
                $alone = (Get-PostureLicenseAdvice -Owned $o365 -Seats 500 -Goal $case.goals -OwnedSku 'ENTERPRISEPACK').advice
                # A move to Microsoft 365 E3 with the add-on is fair; the add-on on top of Office 365 E3 kept as it is is not.
                $kept = @(@($alone.recommended) + @($alone.alternatives) | Where-Object { $_ -and @($_.licences.role) -notcontains 'moveTo' })
                @($kept | ForEach-Object { @($_.licences.sku) }) | Should -Not -Contain $case.sku -Because 'Office 365 E3 alone is not a base for it'
                $withEms = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'ENTERPRISEPACK' }, @{ SkuPartNumber = 'EMS' }))
                @((Get-PostureLicenseAdvice -Owned $withEms -Seats 500 -Goal $case.goals -OwnedSku 'ENTERPRISEPACK', 'EMS').advice.recommended.licences.sku) | Should -Be @($case.sku) -Because 'Office 365 E3 with EMS E3 is a base for it'
            }
        }
    }

    It 'offers Agent 365 only on the licences Microsoft names as its prerequisite' {
        # Partner Center announcements, July 2026 (learn.microsoft.com/partner-center/announcements/2026-july, read
        # 2026-11-28): "customers must have one of the following prerequisite licenses: Microsoft 365
        # E5/A5/Business Premium; Microsoft Defender Suite and Microsoft Purview Suite". (verify: the Agent 365
        # overview names E5 alone, and its service description says only "eligible Microsoft 365 subscriptions".)
        InModuleScope TenantKeep.Posture {
            $e3 = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $onE3 = (Get-PostureLicenseAdvice -Owned $e3 -Seats 500 -Goal 'agent-governance' -OwnedSku 'SPE_E3').advice
            @(@($onE3.recommended) + @($onE3.alternatives) | Where-Object { $_ } | ForEach-Object { $_.title }) | Should -Not -Contain 'Add Agent 365 to Microsoft 365 E3' -Because 'Microsoft 365 E3 alone is not a prerequisite'
            $onE3.recommended.title | Should -Be 'Move to Microsoft 365 E5 with Agent 365'
            $pair = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }, @{ SkuPartNumber = 'IDENTITY_THREAT_PROTECTION' }, @{ SkuPartNumber = 'INFORMATION_PROTECTION_COMPLIANCE' }))
            (Get-PostureLicenseAdvice -Owned $pair -Seats 500 -Goal 'agent-governance' -OwnedSku 'SPE_E3', 'IDENTITY_THREAT_PROTECTION', 'INFORMATION_PROTECTION_COMPLIANCE').advice.recommended.title | Should -Be 'Add Agent 365 to Microsoft 365 E3' -Because 'the Defender Suite and the Purview Suite together are a prerequisite'
            $onlyOne = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }, @{ SkuPartNumber = 'IDENTITY_THREAT_PROTECTION' }))
            (Get-PostureLicenseAdvice -Owned $onlyOne -Seats 500 -Goal 'agent-governance' -OwnedSku 'SPE_E3', 'IDENTITY_THREAT_PROTECTION').advice.recommended.title | Should -Not -Be 'Add Agent 365 to Microsoft 365 E3' -Because 'the Defender Suite alone is not'
            $bp = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPB' }))
            (Get-PostureLicenseAdvice -Owned $bp -Seats 100 -Goal 'agent-governance' -OwnedSku 'SPB').advice.recommended.title | Should -Be 'Add Agent 365 to Microsoft 365 Business Premium'
        }
    }

    It 'knows the suites without Teams, and offers one only to a tenant that already has a suite without Teams' {
        # Microsoft's product names and service plan identifiers for licensing (CSV), read 2026-11-28.
        InModuleScope TenantKeep.Posture {
            $advise = { param([string[]] $Sku, [string[]] $Goal, [int] $Seats) (Get-PostureLicenseAdvice -Owned @(Get-PostureOwnedFeature -Sku @($Sku | ForEach-Object { @{ SkuPartNumber = $_ } })) -Seats $Seats -Goal $Goal -OwnedSku $Sku).advice }
            (& $advise 'Microsoft_365_ Business_ Premium_(no Teams)' @('risk-based-access', 'ad-threats', 'phishing-training') 40).recommended.title | Should -Be 'Add Microsoft Defender Suite for Business to Microsoft 365 Business Premium (no Teams)'
            $e3 = & $advise 'Microsoft_365_E3_(no_Teams)' @('risk-based-access', 'ad-threats') 500
            $e3.recommended.title | Should -Be 'Add Microsoft Defender Suite (was Microsoft 365 E5 Security) to Microsoft 365 E3 (no Teams)'
            @(@($e3.recommended) + @($e3.alternatives) | ForEach-Object { $_.title }) | Should -Not -Match 'Office 365' -Because 'a move from Microsoft 365 E3 to Office 365 E3 takes away what the tenant has'
            (& $advise 'Microsoft_365_E5_(no_Teams)' @('agent-governance') 500).recommended.title | Should -Be 'Add Agent 365 to Microsoft 365 E5 (no Teams)'
            $withTeams = & $advise 'SPE_E3' @((Get-PostureLicensingData).goals.id) 400
            @(@($withTeams.recommended) + @($withTeams.alternatives) | ForEach-Object { $_.title }) | Should -Not -Match 'no Teams' -Because 'a tenant with Teams is not told to move to a suite without it'
        }
    }

    It 'offers a tenant on a suite without Teams only the suites without Teams of its own region, EEA or worldwide' {
        # Microsoft's licensing CSV names the EEA versions "... EEA (no Teams)" and the worldwide ones "... (no Teams)"
        # (read 2026-11-28). The two versions of a suite are one product sold in two regions: a move from one to the
        # other's region is no move. Both directions, every goal on its own and all together, a small and a large tenant.
        InModuleScope TenantKeep.Posture {
            $ld = Get-PostureLicensingData
            $noTeams = @($ld.bundles | Where-Object { $_.kind -eq 'suite' -and $_.Contains('requiresBase') })
            $eea = @($noTeams | Where-Object { [string]$_.name -match '\bEEA\b' } | ForEach-Object { [string]$_.sku })
            $worldwide = @($noTeams | Where-Object { [string]$_.name -notmatch '\bEEA\b' } | ForEach-Object { [string]$_.sku })
            $eea.Count | Should -Be 5
            $worldwide.Count | Should -Be 4
            $goalSets = @(@($ld.goals.id | ForEach-Object { , [string[]]@($_) }) + , [string[]]@($ld.goals.id))
            $crossed = [System.Collections.Generic.List[string]]::new()
            $checked = 0
            foreach ($sku in @($eea) + @($worldwide)) {
                $other = $(if ($sku -in $eea) { $worldwide } else { $eea })
                $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = $sku }))
                foreach ($g in $goalSets) {
                    foreach ($seats in 40, 500) {
                        $a = (Get-PostureLicenseAdvice -Owned $owned -Seats $seats -Goal $g -OwnedSku $sku).advice
                        foreach ($card in @(@($a.recommended) + @($a.alternatives) | Where-Object { $_ })) {
                            $checked++
                            foreach ($l in @($card.licences | Where-Object { [string]$_.sku -in $other })) { $crossed.Add("$sku [$($g -join ',')/$seats]: $($card.title)") }
                        }
                    }
                }
            }
            $checked | Should -BeGreaterThan 100 -Because 'the tenants are given moves to judge'
            $crossed.Count | Should -Be 0 -Because "no tenant should be offered the other region's suites; these were:`n$(@($crossed | Select-Object -First 5) -join "`n")"
            # A tenant on an EEA suite is still offered the EEA suite above its own.
            $m3 = @($eea | Where-Object { $_ -match 'M3$' })[0]
            $onM3 = (Get-PostureLicenseAdvice -Owned @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = $m3 })) -Seats 500 -Goal 'insider-risk' -OwnedSku $m3).advice
            @(@($onM3.recommended) + @($onM3.alternatives) | Where-Object { $_ } | ForEach-Object { $_.title }) | Should -Contain 'Move to Microsoft 365 E5 EEA (no Teams)'
        }
    }

    It 'does not first tell a tenant on a suite without Teams to move to one with Teams, where anything else covers the goals' {
        InModuleScope TenantKeep.Posture {
            $ld = Get-PostureLicensingData
            $without = @($ld.bundles | Where-Object { $_.kind -eq 'suite' -and $_.Contains('requiresBase') })
            $goalSets = @(@($ld.goals.id | ForEach-Object { , [string[]]@($_) }) + , [string[]]@($ld.goals.id))
            $checked = 0; $only = 0
            $wrong = @(foreach ($b in $without) {
                    $sku = [string]$b.sku
                    $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = $sku }))
                    foreach ($g in $goalSets) {
                        foreach ($seats in 40, 500) {
                            $a = (Get-PostureLicenseAdvice -Owned $owned -Seats $seats -Goal $g -OwnedSku $sku).advice
                            if (-not $a.recommended) { continue }
                            $checked++
                            $toTeams = { param($card) @($card.licences | Where-Object { $_.role -eq 'moveTo' -and [string]$_.sku -notin @($without.sku) }).Count -gt 0 }
                            if (-not (& $toTeams $a.recommended)) { continue }
                            if (@($a.alternatives | Where-Object { $_ -and -not (& $toTeams $_) }).Count) { "$($b.name) [$($g -join ',')/$seats]: $($a.recommended.title)" } else { $only++ }
                        }
                    }
                })
            $checked | Should -BeGreaterThan 100
            $wrong.Count | Should -Be 0 -Because "these were:`n$(@($wrong | Select-Object -First 6) -join "`n")"
            # The same with prices that make every suite with Teams the cheapest way.
            $prices = @{}; foreach ($b in $ld.bundles) { $prices[[string]$b.sku] = [decimal]$(if ($b.kind -eq 'suite' -and -not $b.Contains('requiresBase')) { 1 } else { 900 }) }
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'Microsoft_365_E3_(no_Teams)' }))
            $rec = @{}
            (Get-PostureLicenseAdvice -Owned $owned -Seats 500 -Goal 'risk-based-access', 'ad-threats' -OwnedSku 'Microsoft_365_E3_(no_Teams)' -Price $prices -Record $rec).advice.recommended.title | Should -Match '\(no Teams\)'
            $rec.mode | Should -Be 'priced'
        }
    }

    It 'gives the same answer in the page (templates/licensing.js under node) as in PowerShell without prices' {
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { Set-ItResult -Skipped -Because 'node is not installed'; return }
        $cases = @(
            @{ sku = @('SPB'); goals = @(); tp = @{}; seats = 40 }
            @{ sku = @('SPB'); goals = @('risk-based-access', 'ad-threats', 'phishing-training'); tp = @{}; seats = 400 }
            @{ sku = @('SPE_E3'); goals = @('risk-based-access', 'lifecycle', 'auto-labels', 'dlp-devices', 'insider-risk', 'audit-year', 'edr', 'vpn-replacement'); tp = @{ edr = 'CrowdStrike'; swg = 'Zscaler'; ztna = 'Zscaler' }; seats = 2000 }
            @{ sku = @('SPE_E3'); goals = @('risk-based-access', 'auto-labels', 'dlp-devices', 'insider-risk', 'audit-year', 'edr', 'ad-threats'); tp = @{}; seats = 500 }
            @{ sku = @('SPE_E5', 'AAD_PREMIUM_P2'); goals = @(); tp = @{}; seats = 100 }
            @{ sku = @('ENTERPRISEPACK', 'EMS'); goals = @('device-gating', 'copilot-data', 'email-protection'); tp = @{ email = 'Mimecast' }; seats = 250 }
            @{ sku = @(); goals = @('lifecycle', 'edr'); tp = @{}; seats = 500 }
            @{ sku = @('SPE_E5'); goals = @('copilot', 'agent-governance', 'vpn-replacement'); tp = @{}; seats = 400 }
            @{ sku = @('SPE_E5'); goals = @('agent-governance', 'vpn-replacement'); tp = @{}; seats = 400 }
            @{ sku = @('SPE_E5', 'Microsoft_365_Copilot'); goals = @('agent-governance', 'vpn-replacement', 'lifecycle', 'web-filtering', 'admin-elevation'); tp = @{}; seats = 400 }
            @{ sku = @('SPE_E3'); goals = @('auto-labels', 'vpn-replacement'); tp = @{}; seats = 400 }
            @{ sku = @('SPE_E3'); goals = @('admin-elevation', 'agent-governance'); tp = @{ ztna = 'Zscaler' }; seats = 900 }
            @{ sku = @('ENTERPRISEPACK'); goals = @('risk-based-access', 'ad-threats', 'insider-risk'); tp = @{}; seats = 500 }
            @{ sku = @('ENTERPRISEPACK', 'EMS'); goals = @('risk-based-access', 'ad-threats', 'insider-risk'); tp = @{}; seats = 500 }
            @{ sku = @('SPE_E3', 'IDENTITY_THREAT_PROTECTION', 'INFORMATION_PROTECTION_COMPLIANCE'); goals = @('agent-governance'); tp = @{}; seats = 500 }
            @{ sku = @('Microsoft_365_E3_(no_Teams)'); goals = @('risk-based-access', 'ad-threats', 'agent-governance'); tp = @{}; seats = 500 }
            @{ sku = @('Microsoft_365_ Business_ Premium_(no Teams)'); goals = @('risk-based-access', 'ad-threats', 'phishing-training', 'agent-governance'); tp = @{}; seats = 40 }
            @{ sku = @('O365_w/o_Teams_Bundle_E3'); goals = @('insider-risk', 'edr'); tp = @{}; seats = 40 }
            @{ sku = @('Office_365_E3_(no_Teams)'); goals = @('auto-labels', 'shadow-it'); tp = @{}; seats = 500 }
        )
        $diffs = @(& $script:CompareWithPage $node.Source $cases)
        $diffs.Count | Should -Be 0 -Because "no case should differ; these did:`n$($diffs -join "`n")"
    }

    # M152 R1-1: Defender for Business servers is an add-on that brings no feature the advisor compares. A move to a
    # suite neither keeps nor replaces it, and its price is no credit against the move: the advice for Business
    # Premium with it is the advice for Business Premium alone, in PowerShell, with prices, and in the page.
    It 'gives Business Premium with Defender for Business servers the advice it gives Business Premium alone' {
        $goals = @('audit-year', 'phishing-training', 'auto-labels', 'dlp-teams', 'copilot-data')
        $out = InModuleScope TenantKeep.Posture -Parameters @{ Goals = $goals } {
            param($Goals)
            # Made-up numbers. The servers add-on is dear, so a credit for it would make any move the cheapest.
            $price = @{}; foreach ($b in (Get-PostureLicensingData).bundles) { $price[[string]$b.sku] = $(if ($b.kind -eq 'suite') { [decimal]7919.31 } else { [decimal]6.07 }) }
            $price['SPB'] = [decimal]22.01; $price['Defender_for_Business_servers'] = [decimal]99991.03
            $run = {
                param([string[]] $Sku)
                $owned = @(Get-PostureOwnedFeature -Sku @($Sku | ForEach-Object { @{ SkuPartNumber = $_ } }))
                $record = @{}
                @{
                    plain  = (Get-PostureLicenseAdvice -Owned $owned -Goal $Goals -Seats 50 -OwnedSku $Sku).advice
                    priced = (Get-PostureLicenseAdvice -Owned $owned -Goal $Goals -Seats 50 -OwnedSku $Sku -Price $price -Record $record).advice
                    record = $record
                    page   = (Get-PostureLicensePageData -Owned $owned -Seats 50 -Goal $Goals -OwnedSku $Sku)
                }
            }
            # M152 R2-1: the same tenant with a price file that prices everything but the servers add-on. Its price
            # enters no sum, so a missing one must not stop the comparison by price.
            $noServers = @{}; foreach ($k in $price.get_Keys()) { if ($k -ne 'Defender_for_Business_servers') { $noServers[$k] = $price[$k] } }
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPB' }, @{ SkuPartNumber = 'Defender_for_Business_servers' }))
            $unpriced = @{}
            $null = Get-PostureLicenseAdvice -Owned $owned -Goal $Goals -Seats 50 -OwnedSku 'SPB', 'Defender_for_Business_servers' -Price $noServers -Record $unpriced
            @{ alone = (& $run @('SPB')); with = (& $run @('SPB', 'Defender_for_Business_servers')); unpriced = $unpriced }
        }
        $out.with.record['mode'] | Should -Be 'priced' -Because 'every licence in the comparison has a price'
        $out.unpriced['mode'] | Should -Be 'priced' -Because "the servers add-on brings no feature compared, so its missing price is not one the comparison needs ($($out.unpriced['why']))"
        $moves = @(@($out.with.plain.recommended) + @($out.with.plain.alternatives) | Where-Object { $_ -and $_['kind'] -eq 'suite' })
        $moves.Count | Should -BeGreaterThan 0 -Because 'the case must hold a move to a suite for the test to mean anything'
        foreach ($m in $moves) { @($m['replaces'] | ForEach-Object { $_['name'] }) | Should -Not -Contain 'Microsoft Defender for Business servers' -Because "$($m['title']) does not onboard servers" }
        foreach ($k in 'plain', 'priced') { & $script:Shape $out.with[$k] | Should -Be (& $script:Shape $out.alone[$k]) -Because "the $k advice is the same with the servers add-on as without it" }
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { Set-ItResult -Skipped -Because 'node is not installed'; return }
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-licjs-$([guid]::NewGuid().ToString('n')).json"
        $js = Join-Path $PSScriptRoot '..' 'templates' 'licensing.js'
        try {
            $state = @{ goals = $goals; thirdParty = @{}; seats = 50 }
            ConvertTo-Json -InputObject @(@{ data = $out.alone.page; state = $state }, @{ data = $out.with.page; state = $state }) -Depth 12 -Compress | Set-Content -LiteralPath $tmp
            $pages = @(& $node.Source -e "const f=require(process.argv[1]); const d=JSON.parse(require('fs').readFileSync(process.argv[2],'utf8')); for (const x of d) { console.log(JSON.stringify(f(x.data,x.state))); }" $js $tmp | ForEach-Object { , ($_ | ConvertFrom-Json -AsHashtable -Depth 20) })
        }
        finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
        $pages.Count | Should -Be 2
        & $script:Shape $pages[1] | Should -Be (& $script:Shape $pages[0]) -Because 'the page gives the same answer with the servers add-on as without it'
        & $script:Shape $pages[1] | Should -Be (& $script:Shape $out.with.plain) -Because 'the page and PowerShell agree'
    }

    It 'gives the same answer in the page as in PowerShell on generated tenants without prices' {
        # Made-up tenants from a fixed seed, so a difference found here can be run again and written down as a case
        # above. TKP_ADVICE_SEED and TKP_ADVICE_CASES change the seed and the count for a longer run by hand.
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { Set-ItResult -Skipped -Because 'node is not installed'; return }
        $seed = $(if ($env:TKP_ADVICE_SEED) { [int]$env:TKP_ADVICE_SEED } else { 20261129 })
        $count = $(if ($env:TKP_ADVICE_CASES) { [int]$env:TKP_ADVICE_CASES } else { 200 })
        $cases = @(& $script:NewTenant $seed $count) + @($script:DirectedTenant)
        $cases.Count | Should -Be ($count + @($script:DirectedTenant).Count)
        @($cases | Where-Object { @($_.sku).Count -eq 0 }).Count | Should -BeGreaterThan 0 -Because 'a tenant that holds nothing is among them'
        @($cases | Where-Object { @($_.sku).Count -gt 1 }).Count | Should -BeGreaterThan 0 -Because 'overlapping holdings are among them'
        @($cases | Where-Object { @($_.sku) -match 'no.?Teams|w/o' }).Count | Should -BeGreaterThan 0 -Because 'the suites without Teams are among them'
        @($cases | Where-Object { $_.seats -in 299, 300, 301 }).Count | Should -BeGreaterThan 0 -Because 'seat counts at the business suites'' cap are among them'
        $diffs = @(& $script:CompareWithPage $node.Source $cases $seed)
        $diffs.Count | Should -Be 0 -Because "no generated tenant should differ; these did:`n$(@($diffs | Select-Object -First 3) -join "`n")"
    }
}

Describe 'Choosing with a price file' {
    # Every number here is made up and chosen to be easy to search for; none is a real price of anything.
    BeforeAll {
        $script:AllPrices = {
            param([decimal] $Suite, [decimal] $Addon, [hashtable] $Override = @{})
            InModuleScope TenantKeep.Posture -Parameters @{ S = $Suite; A = $Addon; O = $Override } {
                param($S, $A, $O)
                $p = @{}
                foreach ($b in (Get-PostureLicensingData).bundles) { $p[[string]$b.sku] = $(if ($O.ContainsKey([string]$b.sku)) { [decimal]$O[[string]$b.sku] } elseif ($b.kind -eq 'suite') { $S } else { $A }) }
                $p
            }
        }
    }

    It 'changes the choice between combinations that all work, and returns nothing that tells a price' {
        $cheapAddons = & $script:AllPrices 7919.31 6.07 @{ SPE_E3 = 4409.59; SPE_E5 = 9001.13 }
        $out = InModuleScope TenantKeep.Posture -Parameters @{ P = $cheapAddons } {
            param($P)
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $goals = 'risk-based-access', 'auto-labels', 'dlp-devices', 'insider-risk', 'audit-year', 'edr', 'ad-threats'
            $record = @{}
            $plain = Get-PostureLicenseAdvice -Owned $owned -Seats 500 -Goal $goals -OwnedSku 'SPE_E3'
            $priced = Get-PostureLicenseAdvice -Owned $owned -Seats 500 -Goal $goals -OwnedSku 'SPE_E3' -Price $P -Record $record
            @{ plain = $plain; priced = $priced; record = $record; page = (Get-PostureLicensePageData -Owned $owned -Seats 500 -Goal $goals -OwnedSku 'SPE_E3') }
        }
        $out.plain.advice.recommended.title | Should -Be 'Move to Microsoft 365 E5' -Because 'on function alone one licence beats several'
        $out.priced.advice.recommended.kind | Should -Be 'addons' -Because 'with these made-up prices the add-ons total far less than the move'
        $out.record['mode'] | Should -Be 'priced'
        @($out.record['withoutPrice']).Count | Should -Be 0
        # Nothing about price in what goes on to the report or the page.
        $text = (@($out.priced, $out.page) | ConvertTo-Json -Depth 20)
        $text | Should -Not -Match '7919|6\.07|4409|9001' -Because 'no price may leave the advisor'
        $text | Should -Not -Match '(?i)"(price|cost|total|rank|compare|erp|listPrice)[A-Za-z]*"\s*:'
        @($out.priced.advice.get_Keys()) | Should -Be @($out.plain.advice.get_Keys()) -Because 'the answer has the same shape whether or not prices were used'
    }

    It 'can favour the suite as well: the lower total wins, whichever kind it is' {
        $dearAddons = & $script:AllPrices 3301.07 5501.13 @{ SPB = 1001.01; SPE_E5 = 1051.02 }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ P = $dearAddons } {
            param($P)
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPB' }))
            (Get-PostureLicenseAdvice -Owned $owned -Seats 40 -OwnedSku 'SPB' -Price $P).advice.recommended
        }
        $r.title | Should -Be 'Move to Microsoft 365 E5' -Because 'the move adds less than any add-on at these made-up prices; without prices the answer is Entra ID P2'
        @($r.replaces.name) | Should -Be @('Microsoft 365 Business Premium')
    }

    It 'goes back to function alone when one licence in the comparison has no price, and records which' {
        $prices = & $script:AllPrices 7919.31 6.07 @{ SPE_E3 = 4409.59 }
        $prices.Remove('SPE_E5')
        $out = InModuleScope TenantKeep.Posture -Parameters @{ P = $prices } {
            param($P)
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $record = @{}
            $a = Get-PostureLicenseAdvice -Owned $owned -Seats 500 -Goal 'risk-based-access', 'auto-labels', 'dlp-devices', 'insider-risk', 'audit-year', 'edr', 'ad-threats' -OwnedSku 'SPE_E3' -Price $P -Record $record
            @{ a = $a; record = $record }
        }
        $out.a.advice.recommended.title | Should -Be 'Move to Microsoft 365 E5' -Because 'half a comparison is not used'
        $out.record['mode'] | Should -Be 'function'
        $out.record['withoutPrice'] | Should -Contain 'Microsoft 365 E5'
        $out.record['why'] | Should -Be '1 licence in the comparison has no price'
    }

    It 'does not ask for the price of a licence that cannot be part of any combination' {
        # The business add-ons are sold on Business Premium only: an E3 tenant's comparison never touches them.
        $prices = & $script:AllPrices 7919.31 6.07 @{ SPE_E3 = 4409.59; SPE_E5 = 9001.13 }
        foreach ($k in 'DEFENDER_SUITE_FOR_BUSINESS_PREMIUM_NEW', 'PURVIEW_SUITE_FOR_BUSINESS') { if ($prices.ContainsKey($k)) { $prices.Remove($k) } }
        $record = InModuleScope TenantKeep.Posture -Parameters @{ P = $prices } {
            param($P)
            $owned = @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E3' }))
            $rec = @{}
            $null = Get-PostureLicenseAdvice -Owned $owned -Seats 2000 -Goal 'risk-based-access', 'auto-labels' -OwnedSku 'SPE_E3' -Price $P -Record $rec
            $rec
        }
        $record['mode'] | Should -Be 'priced'
    }

    It 'records that there was nothing to choose when the goals are covered' {
        $record = InModuleScope TenantKeep.Posture -Parameters @{ P = (& $script:AllPrices 10 1) } {
            param($P)
            $rec = @{}
            $null = Get-PostureLicenseAdvice -Owned @(Get-PostureOwnedFeature -Sku @(@{ SkuPartNumber = 'SPE_E5' })) -OwnedSku 'SPE_E5' -Price $P -Record $rec
            $rec
        }
        $record['mode'] | Should -Be 'none'
    }

    It 'on generated tenants with gaps, chooses a combination that covers every chosen goal, adds no more than the one chosen without prices, and has no add-on to swap in for less' {
        # Made-up tenants and made-up prices from a fixed seed, none of them anything's real price. A licence that
        # includes more costs more (1000 for each feature and 1000 more, plus up to 999.99), so a move to a suite is
        # not always the lowest total and the price comparison in the add-on search decides cases. TKP_ADVICE_SEED and
        # TKP_ADVICE_CASES change the seed and count.
        $seed = $(if ($env:TKP_ADVICE_SEED) { [int]$env:TKP_ADVICE_SEED } else { 20261129 })
        $count = $(if ($env:TKP_ADVICE_CASES) { [int]$env:TKP_ADVICE_CASES } else { 200 })
        $ld = InModuleScope TenantKeep.Posture { Get-PostureLicensingData }
        $rng = [System.Random]::new($seed + 1)
        $prices = @{}
        foreach ($b in $ld.bundles) { $prices[[string]$b.sku] = [decimal](1000 * (1 + @($b.features).Count)) + [decimal]$rng.Next(0, 100000) / 100 }
        $cases = @(& $script:NewTenant $seed $count) + @($script:DirectedTenant)
        $runs = @(InModuleScope TenantKeep.Posture -Parameters @{ Cases = $cases; P = $prices } {
                param($Cases, $P)
                for ($i = 0; $i -lt $Cases.Count; $i++) {
                    $c = $Cases[$i]
                    $owned = @(Get-PostureOwnedFeature -Sku @($c.sku | ForEach-Object { @{ SkuPartNumber = $_ } }))
                    $plain = (Get-PostureLicenseAdvice -Owned $owned -Goal $c.goals -Seats $c.seats -ThirdParty $c.tp -OwnedSku $c.sku).advice
                    if ($plain.met) { continue }
                    $record = @{}
                    $priced = (Get-PostureLicenseAdvice -Owned $owned -Goal $c.goals -Seats $c.seats -ThirdParty $c.tp -OwnedSku $c.sku -Price $P -Record $record).advice
                    @{ i = $i; owned = $owned; plain = $plain; priced = $priced; record = $record }
                }
            })
        $runs.Count | Should -BeGreaterThan ($count / 4) -Because 'most generated tenants have a gap'
        @($runs | Where-Object { $_.plain.recommended }).Count | Should -BeGreaterThan 0
        $bySku = @{}; foreach ($b in $ld.bundles) { $bySku[[string]$b.sku] = $b }
        $skuOfName = @{}; foreach ($b in $ld.bundles) { $skuOfName[[string]$b.name] = [string]$b.sku }
        $added = { param($card) $t = [decimal]0; foreach ($l in @($card.licences)) { $t += $prices[[string]$l.sku] }; foreach ($r in @($card.replaces)) { $t -= $prices[$skuOfName[[string]$r.name]] }; $t }
        # What the tenant has after the combination, the way the advisor counts it: add-ons on what it holds, or the
        # suite moved to with the add-ons and what it keeps; with the other vendors' products either way.
        $after = {
            param($run, $card, $tp)
            $set = [System.Collections.Generic.HashSet[string]]::new()
            foreach ($f in $ld.features.Values) { if ($f.Contains('coveredBy') -and $tp.Contains([string]$f.coveredBy) -and $tp[[string]$f.coveredBy] -and $tp[[string]$f.coveredBy] -ne 'none') { $null = $set.Add([string]$f.id) } }
            if ($card.kind -eq 'addons') { foreach ($x in $run.owned) { $null = $set.Add([string]$x) } }
            foreach ($l in @($card.licences)) { foreach ($x in @($bySku[[string]$l.sku].features)) { $null = $set.Add([string]$x) } }
            foreach ($k in @($card.keeps)) { foreach ($x in @($bySku[$skuOfName[[string]$k]].features)) { $null = $set.Add([string]$x) } }
            , $set
        }
        # The cheapest, checked apart from the advisor: in an answer of add-ons, swapping one licence for another
        # add-on this tenant could buy (its seat cap and its base, as the advisor reads them) must not give a set
        # that still covers every chosen goal, brings what its licences need first, and adds less.
        $addonPool = @($ld.bundles | Where-Object { $_.kind -eq 'addon' })
        $sellable = {
            param($b, $c)
            if ($b.Contains('seatCap') -and $c.seats -gt [int]$b.seatCap) { return $false }
            if (-not $b.Contains('requiresBase')) { return $true }
            foreach ($base in @($b.requiresBase)) { if (@(@($base) | Where-Object { [string]$_ -notin @($c.sku) }).Count -eq 0) { return $true } }
            return $false
        }
        $cheaperSwap = {
            param($run, $card, $c)
            $inCard = @($card.licences | ForEach-Object { [string]$_.sku })
            $total = [decimal]0; foreach ($x in $inCard) { $total += $prices[$x] }
            $goalsChosen = @($ld.goals | Where-Object { $_.id -in @($run.priced.goals) })
            foreach ($out in $inCard) {
                foreach ($b in $addonPool) {
                    $sku = [string]$b.sku
                    if ($sku -in $inCard -or $sku -in @($c.sku) -or -not (& $sellable $b $c)) { continue }
                    $swap = @(@($inCard | Where-Object { $_ -ne $out }) + $sku)
                    $cost = [decimal]0; foreach ($x in $swap) { $cost += $prices[$x] }
                    if ($cost -ge $total) { continue }
                    $have = & $after $run @{ kind = 'addons'; licences = @($swap | ForEach-Object { @{ sku = $_ } }); keeps = @() } $c.tp
                    $short = @($goalsChosen | Where-Object { @(@($_.needs) | Where-Object { @(@($_) | Where-Object { $have.Contains([string]$_) }).Count -eq 0 }).Count })
                    if ($short.Count) { continue }
                    $lacking = @($swap | ForEach-Object { @($bySku[$_].features) } | Where-Object { $f = $ld.features[[string]$_]; $f.Contains('requires') -and @(@($f.requires) | Where-Object { -not $have.Contains([string]$_) }).Count })
                    if ($lacking.Count) { continue }
                    "'$($card.title)' adds $total; with $($bySku[$out].name) swapped for $($b.name) it adds $cost and still covers every goal"
                    return
                }
            }
        }
        $problems = foreach ($run in $runs) {
            $c = $cases[$run.i]
            $tenant = [ordered]@{ sku = @($c.sku); goals = @($c.goals); tp = $c.tp; seats = $c.seats } | ConvertTo-Json -Depth 4 -Compress
            $where = "seed $seed case $($run.i): tenant $tenant"
            $p = $run.priced; $u = $run.plain
            if ($run.record['mode'] -ne 'priced') { "${where}: chosen by $($run.record['mode']) ($($run.record['why'])), with every licence priced"; continue }
            if ((@($p.goals) -join ',') -ne (@($u.goals) -join ',') -or (@($p.missing | ForEach-Object { @($_) -join '|' }) -join ';') -ne (@($u.missing | ForEach-Object { @($_) -join '|' }) -join ';')) { "${where}: the goals or the gaps differ with prices"; continue }
            if ([bool]$p.recommended -ne [bool]$u.recommended) { "${where}: a recommendation $(if ($p.recommended) { 'only' } else { 'none' }) with prices"; continue }
            if (-not $p.recommended) { continue }
            foreach ($g in @($ld.goals | Where-Object { $_.id -in @($p.goals) })) {
                $have = & $after $run $p.recommended $c.tp
                $short = @(@($g.needs) | Where-Object { @(@($_) | Where-Object { $have.Contains([string]$_) }).Count -eq 0 })
                if ($short.Count) { "${where}: '$($p.recommended.title)' leaves goal $($g.id) without $(@($short | ForEach-Object { @($_) -join ' or ' }) -join '; ')" }
            }
            if (@($p.prerequisite).Count -gt @($u.prerequisite).Count) { "${where}: '$($p.recommended.title)' leaves out what its licences need first: $(@($p.prerequisite) -join ' ')" }
            $pc = & $added $p.recommended; $uc = & $added $u.recommended
            if ($pc -gt $uc) { "${where}: '$($p.recommended.title)' adds $pc, '$($u.recommended.title)' chosen without prices adds $uc" }
            if ($p.recommended.kind -eq 'addons') { foreach ($why in @(& $cheaperSwap $run $p.recommended $c)) { "${where}: $why" } }
            # A tenant on a suite without Teams is told of a move to one with Teams last, whatever it adds.
            $noTeams = @($c.sku | Where-Object { $bySku.ContainsKey([string]$_) -and $bySku[[string]$_].kind -eq 'suite' -and $bySku[[string]$_].Contains('requiresBase') }).Count -gt 0
            $toTeams = { param($card) @($card.licences | Where-Object { $_.role -eq 'moveTo' -and -not $bySku[[string]$_.sku].Contains('requiresBase') }).Count -gt 0 }
            foreach ($o in @($p.alternatives | Where-Object { $_ -and -not ($noTeams -and (& $toTeams $_) -and -not (& $toTeams $p.recommended)) })) { $oc = & $added $o; if ($oc -lt $pc) { "${where}: '$($o.title)' beside it adds $oc, less than '$($p.recommended.title)' at $pc" } }
        }
        $problems = @($problems)
        $problems.Count | Should -Be 0 -Because "the $($runs.Count) tenants with gaps should raise none; the first:`n$(@($problems | Select-Object -First 4) -join "`n")"
    }
}

Describe 'Read-PosturePriceFile' {
    # Made-up rows. The names are the advisor's own licence names; the numbers are invented.
    BeforeAll {
        $script:PriceDir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-price-$([guid]::NewGuid().ToString('n'))"
        $null = New-Item -ItemType Directory -Path $script:PriceDir
        $script:WritePrice = {
            param([string] $Name, [string[]] $Row, [string] $Header = 'SkuId,ProductName,Term,BillingCycle,Currency,Market,Erp,ListPrice,EffectiveDate,PartNumber', [hashtable] $Meta)
            $path = Join-Path $script:PriceDir "$Name.csv"
            Set-Content -LiteralPath $path -Value (@($Header) + @($Row))
            if ($Meta) { Set-Content -LiteralPath (Join-Path $script:PriceDir "$Name.meta.json") -Value ($Meta | ConvertTo-Json -Depth 5) }
            $path
        }
    }
    AfterAll { if (Test-Path $script:PriceDir) { Remove-Item -LiteralPath $script:PriceDir -Recurse -Force } }

    It 'takes the customer-side price of the assumed term and billing cycle, by part number or by name, and never the partner''s own' {
        $path = & $script:WritePrice 'basic' @(
            'X1:0001,Microsoft 365 E5,P1Y,Monthly,USD,US,7919.31,6007.77,2026-11-01,'
            'X1:0001,Microsoft 365 E5,P1Y,Annual,USD,US,88888.88,6007.77,2026-11-01,'
            'X1:0001,Microsoft 365 E5,P1M,Monthly,USD,US,99999.99,6007.77,2026-11-01,'
            'X2:0001,Some name the sheet uses,P1Y,Monthly,USD,US,5501.13,4409.59,2026-11-01,SPE_E3'
            'X3:0001,Microsoft Defender Suite,P1Y,Monthly,USD,US,3301.07,2203.91,2026-11-01,'
            'X4:0001,Microsoft 365 E5 Compliance,P1Y,Monthly,USD,US,2203.91,1101.01,2026-11-01,'
            'X5:0001,A product the advisor does not know,P1Y,Monthly,USD,US,1.23,1.00,2026-11-01,'
        ) -Meta @{ checkedUtc = '2026-11-20T09:17:00Z'; market = 'US'; currency = 'USD'; assume = @{ term = 'P1Y'; billingCycle = 'Monthly' } }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Path = $path } { param($Path) Read-PosturePriceFile -Path $Path -Now ([datetime]::new(2026, 11, 22, 0, 0, 0, [System.DateTimeKind]::Utc)) }
        $r.price['SPE_E5'] | Should -Be 7919.31d -Because 'the one-year term billed monthly, the customer-side column'
        $r.price['SPE_E3'] | Should -Be 5501.13d -Because 'the part number wins when the name in the sheet differs'
        $r.price['IDENTITY_THREAT_PROTECTION'] | Should -Be 3301.07d -Because 'the catalogue name without its "(was ...)" note'
        $r.price['INFORMATION_PROTECTION_COMPLIANCE'] | Should -Be 2203.91d -Because 'the old name inside the note'
        $r.price.get_Count() | Should -Be 4
        $r.basis['rowsRead'] | Should -Be 7
        $r.basis['ageDays'] | Should -Be 1
        $r.basis['stale'] | Should -BeFalse
        $r.basis['term'] | Should -Be 'P1Y'
        ($r.basis | ConvertTo-Json -Depth 5) | Should -Not -Match '7919|6007|5501|4409|3301|2203' -Because 'what the file says about itself holds no price'
    }

    It 'uses the latest row that has taken effect, skips one dated ahead, and gives no price when two rows disagree on one date' {
        $path = & $script:WritePrice 'dates' @(
            'X1:0001,Microsoft 365 E5,P1Y,Monthly,USD,US,7000.01,1,2026-01-01,'
            'X1:0001,Microsoft 365 E5,P1Y,Monthly,USD,US,7919.31,1,2026-11-01,'
            'X1:0001,Microsoft 365 E5,P1Y,Monthly,USD,US,8111.03,1,2026-12-01,'
            'X2:0001,Microsoft 365 E3,P1Y,Monthly,USD,US,5501.13,1,2026-11-01,'
            'X2:0002,Microsoft 365 E3,P1Y,Monthly,USD,US,5502.14,1,2026-11-01,'
            'X3:0001,Microsoft Entra ID P2,P1Y,Monthly,USD,US,not a number,1,2026-11-01,'
            'X4:0001,Microsoft Entra ID P1,P1Y,Monthly,EUR,DE,4409.59,1,2026-11-01,'
        ) -Meta @{ checkedUtc = '2026-11-20T09:17:00Z'; market = 'US'; currency = 'USD' }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Path = $path } { param($Path) Read-PosturePriceFile -Path $Path -Now ([datetime]::new(2026, 11, 22, 0, 0, 0, [System.DateTimeKind]::Utc)) }
        $r.price['SPE_E5'] | Should -Be 7919.31d
        $r.price.ContainsKey('SPE_E3') | Should -BeFalse
        $r.basis['ambiguous'] | Should -Contain 'Microsoft 365 E3'
        $r.price.ContainsKey('AAD_PREMIUM_P2') | Should -BeFalse -Because 'a price that is not a number is no price'
        $r.price.ContainsKey('AAD_PREMIUM') | Should -BeFalse -Because 'another market and currency than the file records'
    }

    It 'says when the prices are old, and when nothing says how old they are' {
        $old = & $script:WritePrice 'old' @('X1:0001,Microsoft 365 E5,P1Y,Monthly,USD,US,7919.31,1,2026-01-01,') -Meta @{ checkedUtc = '2026-10-01T00:00:00Z' }
        $none = & $script:WritePrice 'nometa' @('X1:0001,Microsoft 365 E5,P1Y,Monthly,USD,US,7919.31,1,2026-01-01,')
        $r = InModuleScope TenantKeep.Posture -Parameters @{ Old = $old; None = $none } { param($Old, $None) $now = [datetime]::new(2026, 11, 22, 0, 0, 0, [System.DateTimeKind]::Utc); @{ old = (Read-PosturePriceFile -Path $Old -Now $now); none = (Read-PosturePriceFile -Path $None -Now $now) } }
        $r.old.basis['ageDays'] | Should -Be 52
        $r.old.basis['stale'] | Should -BeTrue
        $r.none.basis['ageDays'] | Should -BeNullOrEmpty
        $r.none.basis['stale'] | Should -BeTrue
        $r.none.price['SPE_E5'] | Should -Be 7919.31d -Because 'the prices are still read; the warning is the caller''s to give'
    }

    It 'names a missing column and the columns it found, without quoting a row' {
        $path = & $script:WritePrice 'short' @('Microsoft 365 E5,P1Y,7919.31') -Header 'ProductName,Term,Erp'
        $said = $null
        try { InModuleScope TenantKeep.Posture -Parameters @{ Path = $path } { param($Path) Read-PosturePriceFile -Path $Path } } catch { $said = [string]$_.Exception.Message }
        $said | Should -Match 'has no column named BillingCycle, EffectiveDate'
        $said | Should -Match 'It has: ProductName, Term, Erp'
        $said | Should -Not -Match '7919'
    }
}

Describe 'The licensing section of a report' {
    BeforeAll {
        $script:LicRoot = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-licview-$([guid]::NewGuid().ToString('n'))"
        $script:LicEvidence = Join-Path $script:LicRoot 'evidence'
        $null = Initialize-CollectionFixture -Root $script:LicEvidence
        '[ { "skuPartNumber": "SPB", "skuId": "s1", "capabilityStatus": "Enabled", "consumedUnits": 38, "prepaidUnits": { "enabled": 40 }, "servicePlans": [ { "servicePlanName": "AAD_PREMIUM" }, { "servicePlanName": "INTUNE_A" }, { "servicePlanName": "MDE_SMB" }, { "servicePlanName": "ATP_ENTERPRISE" } ] } ]' | Set-Content (Join-Path $script:LicEvidence '01-subscribed-skus.json')
        '{ "LicensedEnabledUsers": 38, "UsersByServicePlan": { "AAD_PREMIUM": 38, "INTUNE_A": 20, "MDE_SMB": 38, "ATP_ENTERPRISE": 38 } }' | Set-Content (Join-Path $script:LicEvidence '06-users-license-plans.json')
        # A made-up price file: every licence the advisor knows, add-ons dear and one suite close to the one held, so
        # the choice with prices (a move) differs from the choice without (an add-on).
        $rows = InModuleScope TenantKeep.Posture {
            foreach ($b in (Get-PostureLicensingData).bundles) {
                $erp = $(switch ([string]$b.sku) { 'SPB' { '1001.01' } 'SPE_E5' { '1051.02' } default { if ($b.kind -eq 'suite') { '3301.07' } else { '5501.13' } } })
                "Z:1,`"$($b.name)`",P1Y,Monthly,USD,US,$erp,6007.77,2026-11-01,$($b.sku)"
            }
        }
        $script:LicPrices = Join-Path $script:LicRoot 'prices' 'licenses.csv'
        $null = New-Item -ItemType Directory -Path (Split-Path $script:LicPrices)
        Set-Content -LiteralPath $script:LicPrices -Value (@('SkuId,ProductName,Term,BillingCycle,Currency,Market,Erp,ListPrice,EffectiveDate,PartNumber') + @($rows))
        Set-Content -LiteralPath (Join-Path (Split-Path $script:LicPrices) 'licenses.meta.json') -Value (@{ checkedUtc = [datetime]::UtcNow.AddDays(-3).ToString('yyyy-MM-ddTHH:mm:ssZ'); market = 'US'; currency = 'USD'; assume = @{ term = 'P1Y'; billingCycle = 'Monthly' } } | ConvertTo-Json)
        # Words about money. Not 'saved' (the page says nothing a reader changes is saved) and not 'premium', which
        # is in Microsoft's own product names.
        $script:CostWords = '(?i)\b(price|prices|priced|pricing|cost|costs|costly|cheap|cheaper|cheapest|expensive|inexpensive|saves?|savings?|budget|discount|discounts|margin|afford|affordable|dollar|dollars|spend|fee|fees)\b|[$\u20AC\u00A3]\s?\d'
        $script:Sentinel = '1001\.01|1051\.02|3301\.07|5501\.13|6007\.77'
        $script:Section = { param([string] $Html) $i = $Html.IndexOf('<section class="view" id="licensing">'); if ($i -lt 0) { return '' }; $j = $Html.IndexOf('Seats Assigned', $i); if ($j -lt 0) { $j = [math]::Min($Html.Length, $i + 20000) }; ($Html.Substring($i, $j - $i) -replace '<[^>]+>', ' ') }
        $env:TENANTKEEP_PRICE_FILE = $null
    }
    AfterAll { if (Test-Path $script:LicRoot) { Remove-Item -LiteralPath $script:LicRoot -Recurse -Force } }

    It 'states one recommendation with its reasons, in the report, report.md and findings.json' {
        $null = New-PostureReport -Evidence $script:LicEvidence 6>$null 3>$null
        $html = Get-Content -Raw (Get-ChildItem $script:LicRoot -Recurse -Filter 'report.html' | Select-Object -First 1).FullName
        $html | Should -Match '<h3>What To Add</h3>'
        $html | Should -Match '<span class="chip">Recommended</span> Add Microsoft Entra ID P2 to Microsoft 365 Business Premium'
        $html | Should -Match 'Covers: [^<]*Administrator roles just in time'
        # The rendered card, not the page script's template for one: the script's copy is followed by a quote, not a title.
        @([regex]::Matches($html, 'class="advice-card advice-rec"><h4><span class="chip">Recommended</span> [A-Z]')).Count | Should -Be 1 -Because 'one combination, not a list to compare'
        $html | Should -Match 'Partly assigned</span> <span class="muted">20 of 38 users' -Because 'Intune is switched on for 20 of 38 licensed users'
        $html | Should -Match '2 paid seats are not assigned to anyone\.'
        $html | Should -Match 'id="goals-unmet-only"'
        [regex]::Match($html, '(?s)<script[^>]*id="data-licensing"[^>]*>(.*?)</script>').Groups[1].Value | Should -Match '"functionOnly":\s*false' -Because 'no price file was used'
        @([regex]::Matches($html, '<div class="advice-card"><h4><span class="chip">Also Covers Them</span> [A-Z]')).Count | Should -Be 0 -Because 'for this tenant every other way is a move that would take something away, and those are not offered'
        (& $script:Section $html) | Should -Not -Match $script:CostWords
        $md = Get-Content -Raw (Get-ChildItem $script:LicRoot -Recurse -Filter 'report.md' | Select-Object -First 1).FullName
        $md | Should -Match '## Licensing'
        $md | Should -Match 'Recommended: Add Microsoft Entra ID P2 to Microsoft 365 Business Premium\.'
        $md | Should -Not -Match 'Other ways to cover the same goals'
        $doc = Get-Content -Raw (Get-ChildItem $script:LicRoot -Recurse -Filter 'findings.json' | Select-Object -First 1).FullName | ConvertFrom-Json
        $doc.licensing.advice.recommended.licences[0].sku | Should -Be 'AAD_PREMIUM_P2'
        $doc.licensing.featuresPartlyAssigned | Should -Contain 'Microsoft Intune Plan 1'
        Get-ChildItem $script:LicRoot -Recurse -Filter 'licensing-basis.json' | Should -BeNullOrEmpty -Because 'no price file was named'
    }

    It 'keeps the licensing data''s notes for maintainers out of the report, its page data and findings.json' {
        # bundles.json carries a verify note on a licence for whoever keeps the data ("written before this review",
        # "(verify)"). The Defender Suite, recommended to this tenant, carries one; none of it is for the customer.
        $skuFile = Join-Path $script:LicEvidence '01-subscribed-skus.json'
        $before = Get-Content -Raw -LiteralPath $skuFile
        $maintainer = '(?i)\bverify\b|this review|\bTODO\b'
        try {
            InModuleScope TenantKeep.Posture { [string]@((Get-PostureLicensingData).bundles | Where-Object { [string]$_.sku -eq 'IDENTITY_THREAT_PROTECTION' })[0].verify } | Should -Not -BeNullOrEmpty -Because 'the test needs a recommended licence whose data carries a note'
            '[ { "skuPartNumber": "SPE_E3", "skuId": "s1", "capabilityStatus": "Enabled", "consumedUnits": 38, "prepaidUnits": { "enabled": 40 }, "servicePlans": [ { "servicePlanName": "AAD_PREMIUM" }, { "servicePlanName": "INTUNE_A" }, { "servicePlanName": "MDE_LITE" }, { "servicePlanName": "ATP_ENTERPRISE" } ] } ]' | Set-Content -LiteralPath $skuFile
            $out = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-licnotes-$([guid]::NewGuid().ToString('n'))"
            $null = New-PostureReport -Evidence $script:LicEvidence -OutputPath $out -Format Html, Markdown 6>$null 3>$null
            $html = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'report.html' | Select-Object -First 1).FullName
            $html | Should -Match '<span class="chip">Recommended</span> Add Microsoft Defender Suite \(was Microsoft 365 E5 Security\) to Microsoft 365 E3'
            $start = $html.IndexOf('<section class="view" id="licensing">')
            $start | Should -BeGreaterOrEqual 0
            $end = $html.IndexOf('</section>', $start)
            ($html.Substring($start, $end - $start) -replace '<[^>]+>', ' ') | Should -Not -Match $maintainer
            # The page's script draws the cards again when the reader changes a goal: neither its data nor its
            # template carries the note.
            $page = [regex]::Match($html, '(?s)<script[^>]*id="data-licensing"[^>]*>(.*?)</script>').Groups[1].Value
            $page | Should -Not -BeNullOrEmpty
            $page | Should -Not -Match $maintainer
            $html | Should -Not -Match '\(verify: '
            $md = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'report.md' | Select-Object -First 1).FullName
            [regex]::Match($md, '(?s)## Licensing.*?(?=\n## )').Value | Should -Not -Match $maintainer
            $doc = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'findings.json' | Select-Object -First 1).FullName
            # The whole licensing object, as findings.json carries it: every card, licence, goal and feature name.
            $licensing = ($doc | ConvertFrom-Json -AsHashtable -Depth 30).licensing
            $licensing | Should -Not -BeNullOrEmpty
            ($licensing | ConvertTo-Json -Depth 30) | Should -Not -Match $maintainer
        }
        finally { Set-Content -LiteralPath $skuFile -Value $before -NoNewline; if ($out -and (Test-Path -LiteralPath $out)) { Remove-Item -LiteralPath $out -Recurse -Force } }
    }

    It 'shows the other combinations that cover the same goals beside the recommended one, with no word about money' {
        $skuFile = Join-Path $script:LicEvidence '01-subscribed-skus.json'
        $before = Get-Content -Raw -LiteralPath $skuFile
        try {
            '[ { "skuPartNumber": "SPE_E3", "skuId": "s1", "capabilityStatus": "Enabled", "consumedUnits": 38, "prepaidUnits": { "enabled": 40 }, "servicePlans": [ { "servicePlanName": "AAD_PREMIUM" }, { "servicePlanName": "INTUNE_A" }, { "servicePlanName": "MDE_LITE" }, { "servicePlanName": "ATP_ENTERPRISE" } ] } ]' | Set-Content -LiteralPath $skuFile
            $out = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-licother-$([guid]::NewGuid().ToString('n'))"
            $null = New-PostureReport -Evidence $script:LicEvidence -OutputPath $out -Format Html, Markdown 6>$null 3>$null
            $html = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'report.html' | Select-Object -First 1).FullName
            $live = [regex]::Match($html, '<div id="advice-live">(.*?)<h4 class="adv-sub">Licences You Hold|<div id="advice-live">(.*?)<p class="hint">A starting point', 'Singleline').Value
            $live | Should -Match '<span class="chip">Recommended</span> Add Microsoft Defender Suite \(was Microsoft 365 E5 Security\) to Microsoft 365 E3'
            $live | Should -Match '<h4 class="adv-sub">Other Ways to Cover the Same Goals</h4><p class="hint">Each of these covers every goal chosen\.'
            @([regex]::Matches($live, '<div class="advice-card"><h4><span class="chip">Also Covers Them</span> [A-Z]')).Count | Should -Be 2
            $live | Should -Match 'Also Covers Them</span> Move to Microsoft 365 E5</h4>'
            @([regex]::Matches($live, 'advice-card advice-rec')).Count | Should -Be 1 -Because 'one is recommended; the others are beside it'
            (& $script:Section $html) | Should -Not -Match $script:CostWords
            $md = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'report.md' | Select-Object -First 1).FullName
            $md | Should -Match 'Other ways to cover the same goals, to compare with your Microsoft partner:'
            $md | Should -Match '- Move to Microsoft 365 E5: Microsoft 365 E5; takes the place of Microsoft 365 E3\.'
            $doc = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'findings.json' | Select-Object -First 1).FullName | ConvertFrom-Json -AsHashtable -Depth 20
            @($doc.licensing.advice.alternatives.title) | Should -Contain 'Move to Microsoft 365 E5'
        }
        finally { Set-Content -LiteralPath $skuFile -Value $before -NoNewline; if ($out -and (Test-Path -LiteralPath $out)) { Remove-Item -LiteralPath $out -Recurse -Force } }
    }

    It 'leaves a free licence out of the paid seats nobody uses: one it knows by name, and any with a million seats' {
        $skuFile = Join-Path $script:LicEvidence '01-subscribed-skus.json'
        $before = Get-Content -Raw -LiteralPath $skuFile
        try {
            $skus = @($before | ConvertFrom-Json -AsHashtable)
            $skus += @{ skuPartNumber = 'FLOW_FREE'; skuId = 's2'; capabilityStatus = 'Enabled'; consumedUnits = 3; prepaidUnits = @{ enabled = 10000 }; servicePlans = @() }
            $skus += @{ skuPartNumber = 'SOMETHING_NEW_VIRAL'; skuId = 's3'; capabilityStatus = 'Enabled'; consumedUnits = 0; prepaidUnits = @{ enabled = 1000000 }; servicePlans = @() }
            ConvertTo-Json -InputObject $skus -Depth 6 | Set-Content -LiteralPath $skuFile
            $out = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-licgiven-$([guid]::NewGuid().ToString('n'))"
            $null = New-PostureReport -Evidence $script:LicEvidence -OutputPath $out -Format Html 6>$null 3>$null
            $html = Get-Content -Raw (Get-ChildItem $out -Recurse -Filter 'report.html' | Select-Object -First 1).FullName
            $html | Should -Match '<p class="takeaway">2 paid seats are not assigned to anyone\. 2 free licences are left out of the count\.</p>' -Because 'ten thousand free Power Automate seats and a million of anything are not seats someone bought'
            $html | Should -Match '<span class="seat-name">Microsoft 365 Business Premium <code>SPB</code></span>'
            $html | Should -Match '<td>Microsoft Power Automate Free \(FLOW_FREE\)</td><td>10000</td><td>3</td><td>9997</td><td>free</td>'
            $html | Should -Match '<td>SOMETHING_NEW_VIRAL</td><td>1000000</td><td>0</td><td>1000000</td><td>free</td>' -Because 'a licence the list has never heard of is recognised by its million seats'
            $html | Should -Not -Match '<span class="seat-frac">\d+ of 10000</span>|<span class="seat-frac">\d+ of 1000000</span>'
        }
        finally { Set-Content -LiteralPath $skuFile -Value $before -NoNewline; if ($out -and (Test-Path -LiteralPath $out)) { Remove-Item -LiteralPath $out -Recurse -Force } }
    }

    It 'chooses with a price file and lets no price, total or cost word into anything it writes for the customer' {
        $said = New-PostureReport -Evidence $script:LicEvidence -PriceFile $script:LicPrices -Redact 6>&1 3>&1 | ForEach-Object { [string]$_ }
        $files = @(Get-ChildItem $script:LicRoot -Recurse -File | Where-Object { $_.FullName -notlike (Join-Path $script:LicRoot 'prices' '*') })
        $html = Get-Content -Raw ($files | Where-Object { $_.Name -eq 'report.html' -and $_.FullName -notmatch '[\\/]share[\\/]' } | Select-Object -First 1).FullName
        $html | Should -Match '<span class="chip">Recommended</span> Move to Microsoft 365 E5' -Because 'at these made-up prices the move adds less than the add-on'
        @([regex]::Matches($html, 'class="advice-card advice-rec"><h4><span class="chip">Recommended</span> [A-Z]')).Count | Should -Be 1
        (& $script:Section $html) | Should -Not -Match $script:CostWords
        # Every file of the run, the redacted copies and the logs included: none holds a number from the price file.
        foreach ($f in $files) { (Get-Content -Raw -LiteralPath $f.FullName) | Should -Not -Match $script:Sentinel -Because "$($f.Name) must hold no price" }
        # The page's own data: nothing to choose by price with.
        $page = [regex]::Match($html, '(?s)<script[^>]*id="data-licensing"[^>]*>(.*?)</script>').Groups[1].Value
        $page | Should -Not -BeNullOrEmpty
        $page | Should -Not -Match '(?i)"(price|cost|erp|listPrice)[A-Za-z]*"'
        ($page | ConvertFrom-Json).functionOnly | Should -BeTrue -Because 'the page works an answer out again without the price file, and says so'
        # What the page's script says then, and that it says nothing when no price file was used.
        $node = Get-Command node -ErrorAction SilentlyContinue
        if ($node) {
            $js = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'templates' 'report.js')
            $fn = [regex]::Match($js, '(?m)^\s*function adviceNotice\(d\) \{.*\}\s*$').Value.Trim()
            $fn | Should -Not -BeNullOrEmpty
            $js | Should -Match 'live\.innerHTML = adviceNotice\(licData\) \+' -Because 'the line is above every recommendation the page works out'
            $file = Join-Path $script:LicRoot 'notice.js'
            Set-Content -LiteralPath $file -Value ($fn + "`
process.stdout.write(adviceNotice({ functionOnly: true }) + '|' + adviceNotice({ functionOnly: false }) + '|' + adviceNotice({}));")
            (& $node.Source $file) -join '' | Should -Be '<p class="hint">Worked out again in this page without prices, so it can differ from the recommendation the report was built with.</p>||'
            Remove-Item -LiteralPath $file
        }
        # What the person running the report is told, and what the logs keep.
        ($said -join "`n") | Should -Match 'Licence prices: licenses\.csv, checked \d{4}-\d\d-\d\d \(3 days ago\), US USD, one-year term billed monthly; \d+ licences priced\.'
        ($said -join "`n") | Should -Match 'The licence recommendation was chosen with these prices\.'
        ($said -join "`n") | Should -Not -Match $script:Sentinel
        $basis = Get-Content -Raw ($files | Where-Object Name -EQ 'licensing-basis.json' | Select-Object -First 1).FullName | ConvertFrom-Json
        $basis.choice.mode | Should -Be 'priced'
        $basis.priceFile.term | Should -Be 'P1Y'
        $basis.priceFile.market | Should -Be 'US'
        ($files | Where-Object Name -EQ 'licensing-basis.json').FullName | Should -Not -Match '[\\/]share[\\/]'
        @($files | Where-Object { $_.FullName -match '[\\/]share[\\/]' -and $_.Name -eq 'licensing-basis.json' }) | Should -BeNullOrEmpty
    }

    It 'warns when the prices were last checked more than 35 days ago' {
        Set-Content -LiteralPath (Join-Path (Split-Path $script:LicPrices) 'licenses.meta.json') -Value (@{ checkedUtc = [datetime]::UtcNow.AddDays(-40).ToString('yyyy-MM-ddTHH:mm:ssZ'); market = 'US'; currency = 'USD' } | ConvertTo-Json)
        $warned = @()
        $null = New-PostureReport -Evidence $script:LicEvidence -PriceFile $script:LicPrices -WarningVariable warned -WarningAction SilentlyContinue 6>$null
        ($warned -join ' ') | Should -Match 'last checked 40 days ago, more than 35'
    }

    It 'reads the file named in TENANTKEEP_PRICE_FILE when no parameter is given, and keeps the record out of a folder that may be handed on' {
        $out = Join-Path $script:LicRoot 'handover'
        $env:TENANTKEEP_PRICE_FILE = $script:LicPrices
        try { $said = New-PostureReport -Evidence $script:LicEvidence -OutputPath $out 6>&1 3>&1 | ForEach-Object { [string]$_ } }
        finally { $env:TENANTKEEP_PRICE_FILE = $null }
        ($said -join "`n") | Should -Match 'Licence prices: licenses\.csv'
        Join-Path $out 'report.html' | Should -Exist
        Join-Path $out 'licensing-basis.json' | Should -Not -Exist
        foreach ($f in Get-ChildItem $out -Recurse -File) { (Get-Content -Raw -LiteralPath $f.FullName) | Should -Not -Match $script:Sentinel }
    }

    It 'says nothing of prices in the page when a price file was given and the recommendation was chosen without it' {
        # A price for the suite held and for nothing else: the comparison is not whole, so function alone decides.
        $few = Join-Path (Split-Path $script:LicPrices) 'few.csv'
        $all = @(Get-Content -LiteralPath $script:LicPrices)
        Set-Content -LiteralPath $few -Value (@($all[0]) + @($all | Where-Object { $_ -match ',SPB$' }))
        $out = Join-Path $script:LicRoot 'few'
        $said = New-PostureReport -Evidence $script:LicEvidence -PriceFile $few -OutputPath $out -Format Html 6>&1 3>&1 | ForEach-Object { [string]$_ }
        ($said -join "`n") | Should -Match 'The licence recommendation was chosen on function alone'
        $html = Get-Content -Raw -LiteralPath (Join-Path $out 'report.html')
        ([regex]::Match($html, '(?s)<script[^>]*id="data-licensing"[^>]*>(.*?)</script>').Groups[1].Value | ConvertFrom-Json).functionOnly | Should -BeFalse -Because 'the page works it out the way the report did'
    }
}
