# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Missing data must never read as pass or fail. This test takes the made-up demo run, removes one evidence file at a
# time, evaluates the real catalog with the real providers, and holds every result to the evidence contract:
#   1. a check is not judged without a file its evidence list requires;
#   2. a result that is still pass or fail did not change because of a file the check does not name;
#   3. no provider stops on one missing file (that would take its whole domain down with an error for a reason);
#   4. no reason carries the path of the run folder;
#   5. no result turns from pass to fail or from fail to pass: a missing file can take an answer away, never change it.
# It keeps the catalog's evidence lists true: a provider that starts reading a file a check does not name fails here.
# The run is the demo's hybrid half, the cloud tenant with an Active Directory domain beside it, so the hybrid
# provider and the Windows AD collector's files are held to the contract too; no check is applicable only to a
# cloud-only tenant, so nothing the cloud half judges is left out.
# The run's files are judged in two halves, every second file each, so that the gate can run them at once:
# this file and EvidenceContractSecond.Tests.ps1, both from Fixtures/EvidenceContractFixture.ps1.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:ContractPart = 0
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
