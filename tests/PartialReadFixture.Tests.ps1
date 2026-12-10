# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A file read in part, on evidence written for one check. EvidenceDegradation.Tests.ps1 marks each file of the demo
# tenant read in part, but shows only the checks the demo judges: a check the demo leaves with no answer (EP-009, since
# a settings catalog policy in the demo does not say whom it reaches) is shown here instead, on a fixture of its own.
# For each file the check needs, marked in a made-up journal as written by a step that then failed:
#   - on evidence it fails on whole, a check that declares evidencePartial "findingsStand" keeps its fail and says it
#     was judged on part of the data; any other check has no answer;
#   - on evidence it passes on whole, it never passes.
# docs/accuracy.md reads the list of this test's -ForEach (tests/Fixtures/AccuracyCoverage.ps1) for its Read in part
# column, so a check taken off the list loses the claim there.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-partial-$([guid]::NewGuid().ToString('n'))"
    $script:Catalog = InModuleScope TenantKeep.Posture { Import-PostureCheckCatalog }

    # Each check's fixture: its domain, a profile, and the evidence it fails on and passes on, whole.
    $asrPolicy = [ordered]@{ Id = 'sc-asr'; Name = 'Windows ASR'; Platforms = 'windows10'; TemplateFamily = 'endpointSecurityAttackSurfaceReduction'; TemplateDisplayName = 'Attack Surface Reduction Rules'; Assignments = 1; Targets = @('group') }
    $asrRule = { param([string] $Setting, [string] $Value) [ordered]@{ PolicyId = 'sc-asr'; PolicyName = 'Windows ASR'; Platforms = 'windows10'; SettingDefinitionId = "device_vendor_msft_policy_config_defender_$Setting"; Value = $Value } }
    $script:Fixtures = @{
        'EP-009' = @{
            Domain  = 'endpoint'
            Profile = '{ "version": 1, "licenses": ["E5", "MDE2", "Intune"], "platforms": ["windows"] }'
            Fail    = @{ '09-intune-config-profiles-settings-catalog' = @(, $asrPolicy); '09-intune-policy-settings' = @(, (& $asrRule 'attacksurfacereductiononlyexclusions' 'C:\Tools\legacy.exe')) }
            Pass    = @{ '09-intune-config-profiles-settings-catalog' = @(, $asrPolicy); '09-intune-policy-settings' = @(, (& $asrRule 'attacksurfacereductionrules' 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockexecutionofpotentiallyobfuscatedscripts_block')) }
        }
    }

    # The check's result on the files given, with -Part marked read in part by a made-up journal.
    $script:Run = {
        param([string] $Id, [System.Collections.IDictionary] $Files, [string] $Part)
        $fx = $script:Fixtures[$Id]
        $d = Join-Path $script:Root ([guid]::NewGuid().ToString('n')); $null = New-Item -ItemType Directory -Force -Path $d
        foreach ($name in @($Files.get_Keys())) { ConvertTo-Json -InputObject @($Files[$name]) -Depth 8 | Set-Content -LiteralPath (Join-Path $d "$name.json") }
        $p = Join-Path $d 'profile.json'; Set-Content -LiteralPath $p -Value $fx.Profile
        if ($Part) {
            $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { (Get-PostureRunLayout -Folder $D).logs }
            $null = New-Item -ItemType Directory -Force -Path $logs
            @(
                @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'file'; name = $Part; rows = 1; bytes = 100; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = 'Made-up step'; cause = 'permission'; message = 'The settings of 1 of 3 policies could not be read: 403 Forbidden.' }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        @((Invoke-PostureChecks -Evidence $d -ProfilePath $p -Domain $fx.Domain -PassThru).results | Where-Object { $_.id -eq $Id })[0]
    }
}

AfterAll {
    if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    InModuleScope TenantKeep.Posture { foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
}

Describe 'A check on its own fixture, with a file it needs read in part' {
    It 'shows <_> on a file read in part: a fail stands only where its findings stand, and it never passes' -ForEach @('EP-009') {
        $id = $_
        $script:Fixtures.ContainsKey($id) | Should -BeTrue -Because "$id needs a fixture here"
        $check = @($script:Catalog['checks'] | Where-Object { [string]$_['id'] -eq $id })[0]
        $stands = [string]$(if ($check.Contains('evidencePartial')) { $check['evidencePartial'] }) -eq 'findingsStand'
        $fx = $script:Fixtures[$id]

        # Whole, the fixture fails and passes, so each case below rests on the file read in part alone.
        $r = & $script:Run $id $fx.Fail; $r.status | Should -Be 'fail' -Because "$id fails on its fixture whole: $($r.reason)"
        $r = & $script:Run $id $fx.Pass; $r.status | Should -Be 'pass' -Because "$id passes on its compliant fixture whole: $($r.reason)"

        $files = @(@($check['evidence']) | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' })
        $files.Count | Should -BeGreaterThan 0
        foreach ($file in $files) {
            $r = & $script:Run $id $fx.Fail $file
            if ($stands) {
                $r.status | Should -Be 'fail' -Because "$id declares its findings stand, with $file read in part: $($r.reason)"
                [string]$r.judgedOnPart | Should -BeLike "*Judged on part of the data: $file was written by the step 'Made-up step'*" -Because "$id says the fail was judged on part of $file"
            }
            else { $r.status | Should -Be 'notEvaluated' -Because "$id does not declare its findings stand, with $file read in part: $($r.reason)" }
            $r = & $script:Run $id $fx.Pass $file
            $r.status | Should -Be 'notEvaluated' -Because "$id never passes with $file read in part: $($r.reason)"
        }
    }
}
