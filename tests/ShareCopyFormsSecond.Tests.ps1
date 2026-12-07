# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The second half of ShareCopyForms.Tests.ps1, which says what it holds each form to: the last three forms of name.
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
    It 'holds none of them when every name is <Form>: the copy, the zip and the support blocks' -ForEach @(@{ Form = 'Three' }, @{ Form = 'Hyphen' }, @{ Form = 'Decimal' }) {
        $made = & $script:Make -Form $Form
        $private = @(Find-ShareCopyMarker -Text ($made.Private + "`n" + [System.IO.File]::ReadAllText((Join-Path $made.Run.Path 'findings.json'))) -Marker $made.Run.Markers)
        if ($Form -eq 'Three') { @($private | Where-Object Kind -EQ 'three digits').Count | Should -BeGreaterThan 100 -Because 'the private findings say them' }
        else { @($private | ForEach-Object { $_.Kind } | Sort-Object -Unique).Count | Should -BeGreaterThan 8 -Because 'the private report prints them' }
        foreach ($f in 'report.html', 'report.md', 'ai-brief.md', 'findings.json', 'run.json', 'imports.json', 'errors.jsonl') { $made.Files | Should -Contain $f }
        @($made.Left | ForEach-Object { "$($_.File) $($_.Kind): $($_.Value) x$($_.Count)" }) | Should -BeNullOrEmpty
    }
}
