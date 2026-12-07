# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The cases of References.Tests.ps1's 'A covered reference item fails its checks when it fails', in three parts so
# that the gate can run them at once: this is the first, every third case from the first
# (tests/Fixtures/ReferenceViolationCases.ps1). For each item of CISA SCuBA, Maester or the Zero Trust Assessment that
# a check covers, its violation fixture breaks the item in the demo tenant's evidence and every check naming it must
# fail. References.Tests.ps1 holds what is said of all the cases: that each fixture is for a covered item, that each
# base passes every check its fixtures judge, and that every part has its file.
BeforeDiscovery {
    $script:ViolationPart = 0
    . (Join-Path $PSScriptRoot 'Fixtures' 'ReferenceViolationCases.ps1')
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
}

Describe 'A covered reference item fails its checks when it fails' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Fixtures' 'ReferenceViolationSetup.ps1')
    }

    AfterAll {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        & $script:AssertCatalogUnchanged
    }

    It 'fails <CheckList> when <Reference> <Id> is broken<Case>' -ForEach $script:ViolationPartCases {
        Test-Path -LiteralPath $File | Should -BeTrue -Because "a covered item has a violation fixture: tests/Fixtures/reference-violations/$Reference/$Id.json"
        $script:BaseRun.ContainsKey($Reference) | Should -BeTrue -Because "the fixtures of $Reference start from tests/Fixtures/reference-violations/$Reference/base.json"
        $fixture = Read-ReferenceViolationFixture -Path $File
        [string]$fixture['item'] | Should -Be $Id
        $run = Join-Path $TestDrive "$Reference-$([System.IO.Path]::GetFileNameWithoutExtension($File))"
        & $script:CopyRun $script:BaseRun[$Reference] $run
        Set-ReferenceViolationEdit -RunFolder $run -Fixture $fixture -Name "$Reference/$(Split-Path -Leaf $File)" -Confirm:$false
        $status = & $script:Evaluate $run $Reference $Checks
        $notFailing = @($Checks | Where-Object { -not $status.ContainsKey($_) -or $status[$_]['status'] -ne 'fail' } | ForEach-Object { "$_ is $(if ($status.ContainsKey($_)) { "$($status[$_]['status']) $($status[$_]['reason'])".Trim() } else { 'not in the baseline' })" })
        $notFailing | Should -BeNullOrEmpty -Because "$($fixture['breaks']) A check that names $Id and still passes holds a lower bar than the item"
    }
}
