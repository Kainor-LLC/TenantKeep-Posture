# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Dir = Join-Path $PSScriptRoot '..' 'licensing'
}

Describe 'Licensing data' {
    It 'resolves every licence token a check gates on to a feature or a bundle' {
        InModuleScope TenantKeep.Posture {
            $d = Get-PostureLicensingData
            $known = @(@($d.features.Values | ForEach-Object { $_.token }) + @($d.bundles | Where-Object { $_.Contains('token') } | ForEach-Object { $_.token }))
            foreach ($c in (Import-PostureCheckCatalog).checks) { foreach ($t in @($c.license)) { $known | Should -Contain $t -Because "$($c.id) gates on $t" } }
        }
    }

    It 'names only real features in bundles, goals, includes and prerequisites' {
        InModuleScope TenantKeep.Posture {
            $d = Get-PostureLicensingData
            $ids = @($d.features.Keys)
            foreach ($b in $d.bundles) { foreach ($f in @($b.features)) { $ids | Should -Contain $f -Because "$($b.sku) lists $f" } }
            foreach ($g in $d.goals) { foreach ($group in @($g.needs)) { foreach ($f in @($group)) { $ids | Should -Contain $f -Because "goal $($g.id) needs $f" } } }
            foreach ($f in $d.features.Values) { foreach ($k in 'includes', 'requires', 'impliedBy') { if ($f.Contains($k)) { foreach ($x in @($f[$k])) { $ids | Should -Contain $x -Because "$($f.id).$k names $x" } } } }
        }
    }

    It 'keeps bundles.json generated from bundle-list.json, with the same SKUs' {
        $list = Get-Content -Raw (Join-Path $script:Dir 'bundle-list.json') | ConvertFrom-Json
        $gen = Get-Content -Raw (Join-Path $script:Dir 'bundles.json') | ConvertFrom-Json
        @($gen.bundles.sku) | Should -Be @($list.skus.sku) -Because 'run build.ps1 -Task LicensingData after editing the list'
        $gen.reviewed | Should -Be $list.reviewed
    }

    It 'says the 300-seat cap is one limit across the Business family, and gives every Business suite it' {
        # Microsoft 365 and Office 365 plan options (learn.microsoft.com/office365/servicedescriptions/
        # office-365-platform-service-description/office-365-plan-options, read 2026-11-28): "Microsoft reserves the
        # right to enforce the tenant limit of 300 provisioned licenses across the Business family of plans."
        $list = Get-Content -Raw (Join-Path $script:Dir 'bundle-list.json') | ConvertFrom-Json
        $list.description | Should -Match "Microsoft's 300 is one limit across the Business family of plans together"
        foreach ($sku in 'O365_BUSINESS_ESSENTIALS', 'O365_BUSINESS_PREMIUM', 'SPB', 'Microsoft_365_ Business_ Premium_(no Teams)', 'Office_365_w/o_Teams_Bundle_Business_Premium') {
            @($list.skus | Where-Object sku -EQ $sku)[0].seatCap | Should -Be 300 -Because "$sku is in the Business family"
        }
    }

    It 'knows the suites without Teams by the part numbers in Microsoft''s licensing list, with the token of the suite each mirrors' {
        # Microsoft's product names and service plan identifiers for licensing (CSV), read 2026-11-28. Two part
        # numbers are written there with spaces, one of them no-break spaces; they are kept as Microsoft wrote them.
        # An E5 suite is named exactly (suite-tokens.json): Microsoft 365 E5 or Office 365 E5, never the bare E5.
        InModuleScope TenantKeep.Posture {
            $expect = [ordered]@{
                'Microsoft_365_E3_(no_Teams)' = 'E3'; "O365_w/o$([char]0xA0)Teams$([char]0xA0)Bundle_M3" = 'E3'
                'Microsoft_365_E5_(no_Teams)' = 'M365E5'; 'O365_w/o_Teams_Bundle_M5' = 'M365E5'
                'Microsoft_365_ Business_ Premium_(no Teams)' = 'BusinessPremium'; 'Office_365_w/o_Teams_Bundle_Business_Premium' = 'BusinessPremium'
                'Office_365_E3_(no_Teams)' = 'E3'; 'O365_w/o_Teams_Bundle_E3' = 'E3'; 'Office_365_w/o_Teams_Bundle_E5' = 'O365E5'
            }
            foreach ($sku in $expect.get_Keys()) {
                $b = @((Get-PostureLicensingData).bundles | Where-Object { [string]$_.sku -eq $sku })
                $b.Count | Should -Be 1 -Because "$sku is a suite Microsoft sells without Teams"
                $b[0].kind | Should -Be 'suite'
                Get-PostureLicenseToken -Sku @(@{ SkuPartNumber = $sku }) | Should -Contain $expect[$sku]
            }
        }
    }

    It 'names every suite name''s part numbers once, with a broad token bundles.json gives, and plans of features.json only outside it' {
        InModuleScope TenantKeep.Posture {
            $d = Get-PostureLicensingData
            $broad = @($d.bundles | Where-Object { $_.Contains('token') } | ForEach-Object { [string]$_.token })
            $tokens = @($d.features.Values | ForEach-Object { [string]$_.token }) + $broad
            $parts = @($d.suiteTokens | ForEach-Object { @($_.skus) })
            @($parts | Sort-Object -Unique).Count | Should -Be $parts.Count -Because 'a part number gives one suite name'
            $plans = @($d.features.Values | ForEach-Object { @($_.plans) })
            foreach ($t in $d.suiteTokens) {
                $tokens | Should -Not -Contain ([string]$t.token) -Because "$($t.token) is a name of its own, not a feature's or a bundle's"
                if ($t.Contains('suite')) { $broad | Should -Contain ([string]$t.suite) }
                foreach ($p in @($t.servicePlans)) { $plans | Should -Not -Contain $p -Because "$p is read by name outside features.json" }
                foreach ($sku in @($t.skus)) {
                    $b = @($d.bundles | Where-Object { [string]$_.sku -eq $sku })
                    if ($b.Count -eq 0) { [string]$t.verify | Should -Not -BeNullOrEmpty -Because "$sku is not in bundles.json, so the entry says what it brings" }
                    elseif ($t.Contains('suite')) { [string]$b[0].token | Should -Be ([string]$t.suite) -Because "$sku is one of the suites $($t.suite) stands for" }
                }
            }
        }
    }

    It 'names the free licences as Microsoft does today, and leaves out one that comes only with a purchase' {
        $free = (Get-Content -Raw (Join-Path $script:Dir 'free-licences.json') | ConvertFrom-Json).licences
        # Microsoft's licensing CSV, read 2026-11-28: CCIBOTS_PRIVPREV_VIRAL is "Microsoft Copilot Studio Viral Trial".
        @($free | Where-Object sku -EQ 'CCIBOTS_PRIVPREV_VIRAL')[0].name | Should -Be 'Microsoft Copilot Studio Viral Trial'
        # Set up Communication Credits (learn.microsoft.com/microsoftteams/set-up-communications-credits-for-your-organization,
        # read 2026-11-28): "Funding Communication Credits also adds Communication Credits licenses to your tenant".
        @($free.sku) | Should -Not -Contain 'MCOPSTNC' -Because 'Communications Credits licences come with a purchase of credits'
    }

    It 'has no em dash and was reviewed against Microsoft within 180 days' {
        $files = @(Get-ChildItem $script:Dir -Filter '*.json')
        $files.Count | Should -BeGreaterOrEqual 5
        @($files.Name) | Should -Contain 'bundle-list.json'
        foreach ($f in $files) { Get-Content -Raw $f.FullName | Should -Not -Match ([char]0x2014) }
        $stale = @(Get-ChildItem $script:Dir -Filter '*.json' | ForEach-Object { $j = Get-Content -Raw $_.FullName | ConvertFrom-Json; if ($j.PSObject.Properties['reviewed'] -and ([datetime]::UtcNow - [datetime]$j.reviewed).TotalDays -gt 180) { $_.Name } })
        if ($stale.Count) { Set-ItResult -Skipped -Because "review against Microsoft's service plan list and bump 'reviewed': $($stale -join ', ')" }
    }
}
