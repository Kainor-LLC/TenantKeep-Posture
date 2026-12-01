# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The second half of EvidenceContract.Tests.ps1, which says what it holds every result to.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:ContractPart = 1
    . (Join-Path $PSScriptRoot 'Fixtures' 'EvidenceContractFixture.ps1')
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'The evidence contract, one missing file at a time' {
    It 'takes its part of the run''s files, every second one' {
        $script:ContractParts | Should -Be 2 -Because 'there is one test file for each part'
        $script:Contract.judged | Should -Be @(for ($i = $script:ContractPart; $i -lt $script:Contract.files.Count; $i += 2) { $script:Contract.files[$i] })
        $script:Contract.judged.Count | Should -BeGreaterThan 100
    }

    It 'judges no check without a file its evidence list requires' {
        & $script:Say 'judged without a file it needs' | Should -BeNullOrEmpty
    }

    It 'changes no pass or fail because of a file the check does not name' {
        & $script:Say 'changed by a file it does not name' | Should -BeNullOrEmpty
    }

    It 'turns no pass into a fail and no fail into a pass: a missing file takes an answer away, it never changes it' {
        & $script:Say 'answer changed' | Should -BeNullOrEmpty
    }

    It 'stops no provider: one missing file never takes a whole domain down' {
        # One line per file is enough to say which provider and why.
        @($script:Findings | Where-Object { $_.Rule -eq 'provider stopped' } | Group-Object File | ForEach-Object { "without $($_.Name): $($_.Group[0].Detail) ($($_.Count) checks)" }) | Should -BeNullOrEmpty
    }

    It 'never writes the run folder''s path into a reason' {
        @($script:Findings | Where-Object { $_.Rule -eq 'reason carries the folder path' } | Group-Object File | ForEach-Object { "without $($_.Name): $($_.Group[0].Check) and $($_.Count - 1) more" }) | Should -BeNullOrEmpty
    }
}
