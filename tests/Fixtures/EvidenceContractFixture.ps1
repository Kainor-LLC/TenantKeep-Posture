# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The evidence contract of tests/EvidenceContract.Tests.ps1, which says what it holds every result to, for one part of
# the run's files. Each part is a test file of its own, so that the gate can run them at once. Dot-sourced in a
# BeforeAll after the module is imported and $script:ContractPart is set (0 for the first part).
$script:ContractParts = 2
$made = & (Join-Path $PSScriptRoot '..' '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill') -Hybrid
$ev = $made.Evidence
$hold = Join-Path $TestDrive 'hold'
New-Item -ItemType Directory -Path $hold | Out-Null

$script:Contract = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Hold = $hold; Part = $script:ContractPart; Parts = $script:ContractParts; ProfilePath = (Join-Path $made.Client 'profile.json') } {
    $catalog = Import-PostureCheckCatalog
    $baseline = Import-PostureBaseline -Baseline 'standard'
    $orgProfile = Import-PostureProfile -Path $ProfilePath
    $entitlement = Get-PostureEntitlement -Evidence $Ev
    $evaluate = { Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline $baseline -OrgProfile $orgProfile -Exception @() -Evidence $Ev -Entitlement $entitlement }
    $name = { param($x) ([string]$x) -replace '\.(json|csv)$', '' }
    $observed = { param($r) if ($r.observed) { (@($r.observed.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; ') } else { '' } }

    # What each check says it needs: every name, the optional ones, the any-of groups.
    $contract = @{}
    foreach ($c in $catalog.checks) {
        $groups = [System.Collections.Generic.List[object]]::new()
        if ($c.Contains('evidenceAnyOf') -and $null -ne $c['evidenceAnyOf']) { foreach ($g in [object[]]$c['evidenceAnyOf']) { $groups.Add(@(@($g) | ForEach-Object { & $name $_ })) } }
        $contract[[string]$c['id']] = @{
            names    = @($c['evidence'] | ForEach-Object { & $name $_ })
            optional = @($(if ($c.Contains('evidenceOptional')) { $c['evidenceOptional'] }) | ForEach-Object { & $name $_ })
            groups   = $groups
        }
    }

    $base = @{}
    foreach ($r in (& $evaluate).results) { $base[[string]$r.id] = @{ status = [string]$r.status; observed = (& $observed $r) } }
    $found = [System.Collections.Generic.List[object]]::new()
    $files = @(Get-ChildItem -LiteralPath $Ev -File | Where-Object { $_.Extension -in '.json', '.csv' -and $_.BaseName -ne 'collection' } | ForEach-Object { $_.BaseName } | Sort-Object -Unique)
    # Every file of the run is some part's: the first of two takes files 1, 3, 5 and so on.
    $mine = @(for ($i = 0; $i -lt $files.Count; $i++) { if ($i % $Parts -eq $Part) { $files[$i] } })
    foreach ($file in $mine) {
        $moved = @(Get-ChildItem -LiteralPath $Ev -File | Where-Object { $_.BaseName -eq $file -and $_.Extension -in '.json', '.csv' })
        foreach ($m in $moved) { Move-Item -LiteralPath $m.FullName -Destination $Hold }
        try { $run = & $evaluate }
        finally { foreach ($m in $moved) { Move-Item -LiteralPath (Join-Path $Hold $m.Name) -Destination $Ev } }
        foreach ($r in $run.results) {
            $id = [string]$r.id; $k = $contract[$id]; $judged = [string]$r.status -in 'pass', 'fail'
            $grouped = @(foreach ($g in $k.groups) { foreach ($n in $g) { $n } })
            $required = $file -in $k.names -and $file -notin $k.optional -and $file -notin $grouped
            # The last member of an any-of group left in the folder is required too.
            foreach ($g in $k.groups) { if ($file -in $g -and @($g | Where-Object { $_ -ne $file -and ((Test-Path -LiteralPath (Join-Path $Ev "$_.json")) -or (Test-Path -LiteralPath (Join-Path $Ev "$_.csv"))) }).Count -eq 0) { $required = $true } }
            if ($required -and $judged) { $found.Add([pscustomobject]@{ Rule = 'judged without a file it needs'; File = $file; Check = $id; Detail = "$($r.status), $(& $observed $r)" }) }
            if ($judged -and $file -notin $k.names -and ([string]$r.status -ne $base[$id].status -or (& $observed $r) -ne $base[$id].observed)) { $found.Add([pscustomobject]@{ Rule = 'changed by a file it does not name'; File = $file; Check = $id; Detail = "$($base[$id].status) [$($base[$id].observed)] to $($r.status) [$(& $observed $r)]" }) }
            if ($judged -and $base[$id].status -in 'pass', 'fail' -and [string]$r.status -ne $base[$id].status) { $found.Add([pscustomobject]@{ Rule = 'answer changed'; File = $file; Check = $id; Detail = "$($base[$id].status) to $($r.status), $(& $observed $r)" }) }
            if ([string]$r.reason -match 'Fact provider for') { $found.Add([pscustomobject]@{ Rule = 'provider stopped'; File = $file; Check = $id; Detail = [string]$r.reason }) }
            if ([string]$r.reason -like "*$Ev*") { $found.Add([pscustomobject]@{ Rule = 'reason carries the folder path'; File = $file; Check = $id; Detail = [string]$r.reason }) }
        }
    }
    @{ files = $files; judged = $mine; found = $found.ToArray() }
}
$script:Findings = @($script:Contract.found)
$script:Say = { param([string] $Rule) @($script:Findings | Where-Object { $_.Rule -eq $Rule } | ForEach-Object { "$($_.Check) without $($_.File): $($_.Detail)" }) }
