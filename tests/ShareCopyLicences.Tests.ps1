# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Nothing of the customer's survives a copy made to share where a row of 01-subscribed-skus.json has a part number the
# report does not know: the part of ShareCopy.Tests.ps1 that renders the demo tenant again for each such row, in a file
# the gate runs beside it.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'ShareCopySetup.ps1')
}

AfterAll {
    Remove-Item Env:TKP_AZ_FIXTURE -ErrorAction SilentlyContinue
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'A copy made to share' {
    It 'hides the part number of a subscription the report does not know, where its row <Case>, in every file of the copy' -ForEach @(
        @{ Case = 'lists a plan without its id'; Says = 'lists a service plan without its id'; Edit = { param($s) $s['servicePlans'] = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) } }
        @{ Case = 'does not say its state'; Says = 'does not say its state'; Edit = { param($s) $s.Remove('capabilityStatus') } }
        @{ Case = 'lists no plans'; Says = 'does not list its service plans'; Edit = { param($s) $s.Remove('servicePlans') } }
        @{ Case = 'does not say how many it holds'; Says = 'does not say how many licences'; Edit = { param($s) $s['prepaidUnits'].Remove('enabled') } }
    ) {
        $run = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root "sku-$([guid]::NewGuid().ToString('n'))")
        $f = Join-Path $run.Evidence '01-subscribed-skus.json'
        $row = @{ skuPartNumber = 'ZQ_UNHEARD_OF'; skuId = 'x'; capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = @{ enabled = 5 }; servicePlans = @(@{ servicePlanId = 'efb87545-963c-4e0d-99df-69c6916d9eb0'; servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) }
        & $Edit $row
        $rows = @(Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10) + $row
        ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath $f
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $null = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Redact 6>$null 3>$null
        $reason = { param([string] $At) $doc = Get-Content -Raw -LiteralPath (Join-Path $At 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30; [string]@($doc['notEvaluated'] | Where-Object { $_['id'] -eq 'EM-043' })[0]['reason'] }
        & $reason $run.Path | Should -Match "ZQ_UNHEARD_OF $Says"
        [System.IO.File]::ReadAllText((Join-Path $run.Path 'report.md')) | Should -Match 'ZQ.{1,2}UNHEARD'
        # The demo's own licences the report does not know have a placeholder each too.
        $hidden = [string]@(Import-Csv -LiteralPath (Join-Path $run.Path 'logs' 'redaction-key.csv') | Where-Object { $_.Value -eq 'ZQ_UNHEARD_OF' }).Placeholder
        $hidden | Should -Match '^licence-\d{3}$'
        & $reason (Join-Path $run.Path 'share') | Should -Match "$hidden $Says"
        $files = @(Get-ChildItem -LiteralPath (Join-Path $run.Path 'share') -File)
        foreach ($name in 'report.html', 'report.md', 'findings.json', 'ai-brief.md') { $files.Name | Should -Contain $name }
        @($files | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match 'UNHEARD' } | ForEach-Object Name) | Should -BeNullOrEmpty
        # The page's licence advisor still has its data, as it was but for that name.
        $page = { param([string] $At) $x = [regex]::Match([System.IO.File]::ReadAllText((Join-Path $At 'report.html')), '(?s)<script type="application/json" id="data-licensing">(.*?)</script>').Groups[1].Value; $x | Should -Not -BeNullOrEmpty; $x }
        (& $page (Join-Path $run.Path 'share')).Replace($hidden, 'ZQ_UNHEARD_OF') | Should -BeExactly (& $page $run.Path)
        # A subscription the report knows is Microsoft's word, and stays.
        [System.IO.File]::ReadAllText((Join-Path $run.Path 'share' 'report.html')) | Should -Match 'SPE_E5'
    }
}
