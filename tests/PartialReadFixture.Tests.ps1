# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A file read in part, or gone, on evidence written for one check. EvidenceDegradation.Tests.ps1 marks each file of the
# demo tenant read in part, and takes each away, but shows only the checks the demo judges: a check the demo leaves
# with no answer (EP-009, since a settings catalog policy in the demo does not say whom it reaches) or does not
# apply to (EM-041, since Exchange Online does not return the notice to internal senders) is shown here instead, on a
# fixture of its own. For each file the check needs (in its evidence and not optional):
#   - marked in a made-up journal as written by a step that then failed: on evidence it fails on whole, a check that
#     declares evidencePartial "findingsStand" keeps its fail and says it was judged on part of the data, and any other
#     check has no answer; on evidence it passes on whole, it never passes;
#   - taken away: on evidence it fails on whole and on evidence it passes on whole, it has no answer, as
#     EvidenceDegradation.Tests.ps1 asks of a check the demo judges.
# A check with an evidenceAnyOf group is refused: one member of a group gone or read in part can leave the check
# another to judge on, which these cases do not show, so listing it would claim more than they prove.
# docs/accuracy.md reads the lists of this test's two -ForEach (tests/Fixtures/AccuracyCoverage.ps1) for its Read in
# part and File gone columns, so a check taken off a list loses that claim there.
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
        # The demo, shaped as Exchange Online returns its policies, leaves EM-041 not applicable: an anti-malware
        # policy here carries the notice to internal senders, as one kept from an older configuration may.
        'EM-041' = @{
            Domain  = 'email'
            Profile = '{ "version": 1, "licenses": ["E5"] }'
            Fail    = @{ 'exo-04-eop-malware' = @(, [ordered]@{ Identity = 'Default'; Name = 'Default'; IsDefault = $true; EnableInternalSenderNotifications = $true }) }
            Pass    = @{ 'exo-04-eop-malware' = @(, [ordered]@{ Identity = 'Default'; Name = 'Default'; IsDefault = $true; EnableInternalSenderNotifications = $false }) }
        }
    }

    # The files a check needs: in its evidence and not optional. A check with an any-of group is refused by each test.
    $script:Needed = {
        param([System.Collections.IDictionary] $Check)
        $optional = @($(if ($Check.Contains('evidenceOptional')) { $Check['evidenceOptional'] }) | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' })
        $files = @(@($Check['evidence']) | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' } | Where-Object { $_ -notin $optional })
        $files.Count | Should -BeGreaterThan 0 -Because "$($Check['id']) needs a file for this test to show anything"
        $files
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
    It 'shows <_> on a file read in part: a fail stands only where its findings stand, and it never passes' -ForEach @('EP-009', 'EM-041') {
        $id = $_
        $script:Fixtures.ContainsKey($id) | Should -BeTrue -Because "$id needs a fixture here"
        $check = @($script:Catalog['checks'] | Where-Object { [string]$_['id'] -eq $id })[0]
        ($check.Contains('evidenceAnyOf') -and @($check['evidenceAnyOf'] | Where-Object { $_ }).Count -gt 0) | Should -BeFalse -Because "$id has an evidenceAnyOf group, which this test does not show"
        $stands = [string]$(if ($check.Contains('evidencePartial')) { $check['evidencePartial'] }) -eq 'findingsStand'
        $fx = $script:Fixtures[$id]

        # Whole, the fixture fails and passes, so each case below rests on the file read in part alone.
        $r = & $script:Run $id $fx.Fail; $r.status | Should -Be 'fail' -Because "$id fails on its fixture whole: $($r.reason)"
        $r = & $script:Run $id $fx.Pass; $r.status | Should -Be 'pass' -Because "$id passes on its compliant fixture whole: $($r.reason)"

        $files = & $script:Needed $check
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

Describe 'A check on its own fixture, with a file it needs gone' {
    It 'shows <_> losing its answer when a file it needs is gone' -ForEach @('EP-009', 'EM-041') {
        $id = $_
        $script:Fixtures.ContainsKey($id) | Should -BeTrue -Because "$id needs a fixture here"
        $check = @($script:Catalog['checks'] | Where-Object { [string]$_['id'] -eq $id })[0]
        ($check.Contains('evidenceAnyOf') -and @($check['evidenceAnyOf'] | Where-Object { $_ }).Count -gt 0) | Should -BeFalse -Because "$id has an evidenceAnyOf group, which this test does not show"
        $fx = $script:Fixtures[$id]

        # Whole, the fixture fails and passes, so each case below rests on the file that is gone alone.
        $r = & $script:Run $id $fx.Fail; $r.status | Should -Be 'fail' -Because "$id fails on its fixture whole: $($r.reason)"
        $r = & $script:Run $id $fx.Pass; $r.status | Should -Be 'pass' -Because "$id passes on its compliant fixture whole: $($r.reason)"

        foreach ($file in (& $script:Needed $check)) {
            foreach ($case in @(@{ Name = 'fails'; Files = $fx.Fail }, @{ Name = 'passes'; Files = $fx.Pass })) {
                $without = [ordered]@{}; foreach ($k in @($case.Files.get_Keys())) { if ($k -ne $file) { $without[$k] = $case.Files[$k] } }
                $without.Contains($file) | Should -BeFalse
                $r = & $script:Run $id $without
                $r.status | Should -Be 'notEvaluated' -Because "$id has no answer with $file gone, on evidence it $($case.Name) on whole: $($r.reason)"
            }
        }
    }
}
