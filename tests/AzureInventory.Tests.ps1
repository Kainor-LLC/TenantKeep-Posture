# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# upkeep/azure-inventory.json lists every api-version the module pins on its Azure requests, by provider namespace,
# worked out by tests/Fixtures/AzureInventory.ps1, and the weekly upkeep looks each up in azure-rest-api-specs. These
# tests hold the committed file to the code, the generator to never passing over an address whose namespace it cannot
# read, and the specification check to what it reports from a file list in the providers' real layouts.
BeforeAll {
    Set-StrictMode -Version Latest
    $script:Repo = Join-Path $PSScriptRoot '..'
    . (Join-Path $PSScriptRoot 'Fixtures' 'AzureInventory.ps1')
    $script:Rules = Join-Path $script:Repo 'upkeep' 'azure-inventory-rules.json'
    $script:Committed = Join-Path $script:Repo 'upkeep' 'azure-inventory.json'
    $script:Now = Get-AzureInventory -ModuleRoot (Join-Path $script:Repo 'TenantKeep.Posture') -RulesPath $script:Rules
    $script:SpecPaths = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'azure-specs-paths.txt'))

    function Invoke-MadeUpInventory {
        param([string] $Code, [hashtable] $Rules = @{ unparsed = @(); notArm = @() })
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path (Join-Path $dir 'Private') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'Private' 'Read-MadeUp.ps1') -Value "function Read-MadeUp {`n$Code`n}"
        $rulesPath = Join-Path $dir 'rules.json'
        $Rules | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $rulesPath
        Get-AzureInventory -ModuleRoot $dir -RulesPath $rulesPath
    }
    function Get-Row {
        param($Result, [string] $Namespace, [string] $Version)
        @($Result.Document.versions | Where-Object { $_.namespace -eq $Namespace -and $_.version -eq $Version })
    }
    function Test-Spec {
        param([string[]] $Rows, [hashtable] $Rules = @{})
        $inventory = @{ versions = @($Rows | ForEach-Object { $ns, $v, $arm = $_ -split ' '; @{ namespace = $ns; version = $v; arm = ($arm -ne 'notArm'); paths = @("/providers/$ns/things"); files = @('Read-MadeUp.ps1') } }) }
        Test-AzureInventorySpec -Inventory $inventory -Paths $script:SpecPaths -Rules $Rules
    }
}

Describe 'upkeep/azure-inventory.json' {
    It 'is what build.ps1 -Task AzureInventory writes now' {
        $script:Now.Problems | Should -BeNullOrEmpty -Because 'every address whose namespace the code does not show is listed in upkeep/azure-inventory-rules.json with its reason'
        Test-Path -LiteralPath $script:Committed | Should -BeTrue -Because 'the inventory is generated: run ./build.ps1 -Task AzureInventory and commit upkeep/azure-inventory.json'
        ([System.IO.File]::ReadAllText($script:Committed) -replace "`r`n", "`n") | Should -BeExactly (ConvertTo-AzureInventoryJson -Document $script:Now.Document) -Because 'upkeep/azure-inventory.json is out of step with the api-versions the module pins: run ./build.ps1 -Task AzureInventory and commit the file'
    }

    It 'holds the versions the Azure collector pins, the session probe''s, and the Power Platform ones as not Resource Manager' {
        @(Get-Row $script:Now 'Microsoft.Authorization' '2015-06-01')[0].paths | Should -Be @('/subscriptions/{id}/providers/Microsoft.Authorization/classicAdministrators')
        @(Get-Row $script:Now 'Microsoft.Resources' '2022-12-01')[0].files | Should -Be @('Invoke-PostureAzureCommand.ps1') -Because 'Test-PostureAzureSession lists the subscriptions to prove the session'
        @(Get-Row $script:Now 'Microsoft.SecurityInsights' '2024-09-01')[0].paths | Should -Contain '{id}/alertRules' -Because '$si is set to the workspace''s Microsoft.SecurityInsights address in the same file'
        @(Get-Row $script:Now 'Microsoft.OperationalInsights' '2023-09-01').Count | Should -Be 1 -Because 'the workspace read is listed in the rules'
        @(Get-Row $script:Now 'Microsoft.Insights' '2021-05-01-preview').Count | Should -Be 1 -Because 'microsoft.insights and Microsoft.Insights are one namespace'
        @(Get-Row $script:Now 'Microsoft.BusinessAppPlatform' '2023-06-01')[0].arm | Should -BeFalse
        @(Get-Row $script:Now 'Microsoft.CostManagement' '2023-11-01')[0].arm | Should -BeTrue
        @($script:Now.Document.versions | Where-Object arm).Count | Should -BeGreaterThan 15
    }

    It 'goes stale when a pinned api-version changes in the code and the file is not written again' {
        $copy = Join-Path $TestDrive 'module'
        Copy-Item -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Destination $copy -Recurse
        $file = Join-Path $copy 'Private' 'Invoke-PostureAzureCollection.ps1'
        (Get-Content -Raw -LiteralPath $file) -replace 'Microsoft\.Security/pricings\?api-version=2024-01-01', 'Microsoft.Security/pricings?api-version=2025-01-01' | Set-Content -LiteralPath $file -NoNewline
        $after = Get-AzureInventory -ModuleRoot $copy -RulesPath $script:Rules
        $after.Problems | Should -BeNullOrEmpty
        @(Get-Row $after 'Microsoft.Security' '2025-01-01').Count | Should -Be 1
        (ConvertTo-AzureInventoryJson -Document $after.Document) | Should -Not -Be ([System.IO.File]::ReadAllText($script:Committed) -replace "`r`n", "`n")
    }
}

Describe 'The generator' {
    It 'reads the namespace from the address, from the variable it starts with, or as Microsoft.Resources, and leaves out a pattern' {
        $r = Invoke-MadeUpInventory -Code @'
    Invoke-PostureAzureRequest -Path "/subscriptions/$s/providers/Microsoft.Sql/servers?`$expand=administrators&api-version=2021-11-01"
    $si = "$id/providers/Microsoft.SecurityInsights"
    Invoke-PostureAzureRequest -Path "$si/watchlists?api-version=2024-09-01"
    Invoke-AzRestMethod -Method GET -Path '/subscriptions?api-version=2022-12-01'
    [ValidatePattern('^/x\?api-version=[0-9-]+$')] [string] $p = 'y'
'@
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Row $r 'Microsoft.Sql' '2021-11-01')[0].paths | Should -Be @('/subscriptions/{id}/providers/Microsoft.Sql/servers')
        @(Get-Row $r 'Microsoft.SecurityInsights' '2024-09-01')[0].paths | Should -Be @('{id}/watchlists')
        @(Get-Row $r 'Microsoft.Resources' '2022-12-01').Count | Should -Be 1
        @($r.Document.versions).Count | Should -Be 3 -Because 'a validation pattern pins no version'
    }

    It 'stops on an address whose namespace it cannot read, takes one listed in the rules, and stops on a stale rule' {
        $r = Invoke-MadeUpInventory -Code "    Invoke-PostureAzureRequest -Path `"`$(`$id)?api-version=2023-09-01`""
        ($r.Problems -join "`n") | Should -BeLike '*Read-MadeUp.ps1: the provider namespace of $($id)?api-version=2023-09-01 cannot be read*upkeep/azure-inventory-rules.json*'
        $rules = @{
            unparsed = @(
                @{ file = 'Read-MadeUp.ps1'; text = '$($id)?api-version=2023-09-01'; namespace = 'Microsoft.OperationalInsights'; reason = 'a workspace id' }
                @{ file = 'Read-MadeUp.ps1'; text = '$gone?api-version=2020-01-01'; namespace = 'Microsoft.Nothing'; reason = 'was here once' }
            )
            notArm   = @(@{ namespace = 'Microsoft.BusinessAppPlatform'; reason = 'not Resource Manager' })
        }
        $r = Invoke-MadeUpInventory -Rules $rules -Code "    Invoke-PostureAzureRequest -Path `"`$(`$id)?api-version=2023-09-01`""
        @(Get-Row $r 'Microsoft.OperationalInsights' '2023-09-01').Count | Should -Be 1
        ($r.Problems -join "`n") | Should -BeLike '*$gone?api-version=2020-01-01, which the code no longer holds*'
        ($r.Problems -join "`n") | Should -BeLike '*notArm Microsoft.BusinessAppPlatform matches nothing*'
    }
}

Describe 'The azure-rest-api-specs check' {
    It 'finds nothing to say about versions published under stable or preview, in either layout' {
        $r = Test-Spec 'Microsoft.Authorization 2015-06-01', 'Microsoft.Authorization 2022-04-01', 'Microsoft.Resources 2022-12-01', 'microsoft.authorization 2022-04-01'
        $r.Findings | Should -BeNullOrEmpty
        $r.Notes | Should -BeNullOrEmpty
    }

    It 'reports a version a namespace it has does not publish, and keeps a known one as a note with its reason' {
        $r = Test-Spec 'Microsoft.Authorization 2016-09-01', 'microsoft.intune 2017-04-01-preview'
        @($r.Findings) | Should -Be @(
            'azure-rest-api-specs has no Microsoft.Authorization 2016-09-01 (it publishes 2022-04-01, 2015-06-01). The version may be retired. Used by /providers/Microsoft.Authorization/things (Read-MadeUp.ps1).'
            'azure-rest-api-specs has no microsoft.intune 2017-04-01-preview (it publishes 2015-01-14-preview). The version may be retired. Used by /providers/microsoft.intune/things (Read-MadeUp.ps1).'
        )
        $r = Test-Spec 'microsoft.intune 2017-04-01-preview' -Rules @{ accepted = @(@{ namespace = 'Microsoft.Intune'; version = '2017-04-01-preview'; reason = 'never published there' }) }
        $r.Findings | Should -BeNullOrEmpty
        @($r.Notes) | Should -Be @('Known, and stands (never published there): azure-rest-api-specs has no microsoft.intune 2017-04-01-preview (it publishes 2015-01-14-preview). The version may be retired. Used by /providers/microsoft.intune/things (Read-MadeUp.ps1).')
    }

    It 'notes what it cannot judge: a namespace it does not have, an API that is not Resource Manager, and a preview with a newer stable version' {
        $r = Test-Spec 'Microsoft.ADHybridHealthService 2014-01-01', 'Microsoft.BusinessAppPlatform 2023-06-01 notArm', 'Microsoft.Security 2023-12-01-preview', 'Microsoft.Insights 2021-05-01-preview' -Rules @{ notArm = @(@{ namespace = 'Microsoft.BusinessAppPlatform'; reason = 'the Power Platform admin API' }) }
        $r.Findings | Should -BeNullOrEmpty
        @($r.Notes) | Should -Be @(
            'Not checked: azure-rest-api-specs has no resource-manager folder for Microsoft.ADHybridHealthService, so whether 2014-01-01 is still published cannot be told. Used by /providers/Microsoft.ADHybridHealthService/things (Read-MadeUp.ps1).'
            'Not checked: Microsoft.BusinessAppPlatform 2023-06-01 is not a Resource Manager API (the Power Platform admin API).'
            'Microsoft.Security 2023-12-01-preview is a preview; Microsoft.Security has a newer stable version, 2026-09-01, which may or may not cover the same resource type. Used by /providers/Microsoft.Security/things (Read-MadeUp.ps1).'
            'Microsoft.Insights 2021-05-01-preview is a preview; Microsoft.Insights has a newer stable version, 2026-03-01, which may or may not cover the same resource type. Used by /providers/Microsoft.Insights/things (Read-MadeUp.ps1).'
        )
    }

    It 'fails, rather than reporting every version gone, on a list with no specification in it' {
        { Test-AzureInventorySpec -Inventory @{ versions = @(@{ namespace = 'Microsoft.Sql'; version = '2021-11-01'; arm = $true; paths = @(); files = @() }) } -Paths @('README.md', '<html>') } | Should -Throw '*holds no resource-manager specification*'
    }
}
