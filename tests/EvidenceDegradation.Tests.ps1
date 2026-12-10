# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Less evidence never makes a better answer. The evidence contract, held as a property of the whole engine rather than
# check by check: over a full tenant, taking away any one evidence file, or marking it read in part, only ever takes
# answers away. It never gives a check an answer it did not have, never turns a fail into a pass or a pass into a
# fail, and never raises the number of checks judged.
#
# The tenant is the demo with its Active Directory half (samples/demo -Hybrid), with the Azure collector's files from
# the made-up tenant of the Azure collection tests and a profile that runs workloads in Azure, so that the Azure
# checks are judged too. Global Secure Access is not in the demo: its checks are not applicable for the licence and
# stay so whatever is removed.
#
# 1. The baseline. The tenant is evaluated once, every check, with the recorder of PropertyContract.Tests.ps1 in the
#    module, so it is known which domain's fact provider read which file.
# 2. One file gone. Every evidence file in the folder (each name, its JSON and its CSV together) is taken away in
#    turn and the domains it can move are evaluated again: the domains whose provider read it, and the domains of
#    the checks that name it in evidence, evidenceOptional or evidenceAnyOf. Every other check keeps the baseline's
#    answer, because nothing it rests on changed. For each check:
#      - a pass stays a pass or loses its answer (notEvaluated);
#      - a fail stays a fail or loses its answer; never a pass, and never not applicable, which would hide it;
#      - not evaluated stays not evaluated: a missing file creates no verdict;
#      - not applicable stays so or loses its answer; covered by stays covered by;
#      - the number of checks judged (pass plus fail) does not rise.
#    'Which domains a file can move' rests on the recorder seeing every read. A provider that only asks whether a
#    file is there (Test-Path, a Get-ChildItem by prefix) is not recorded, so a test below takes, for each domain, every
#    file outside that set away at once and expects the provider's whole answer unchanged.
# 3. One file read in part. Every file is marked in a made-up journal as written by a step that then failed, and the
#    same domains are evaluated again, with the domains whose provider names the file in its source (a provider asks
#    Get-PosturePartialEvidence about files by name). No check that needs the file passes; one that declares
#    evidencePartial "findingsStand" may fail, and every other one that needs it has no answer. The rules of 2 hold
#    for every check as well. FailedReads.Tests.ps1 holds the engine's rule on a cached provider answer; here every
#    provider that can see the journal answers again.
# 4. The score. The report's score (ConvertTo-PostureReportModel) is a weighted pass rate over the checks judged, so
#    a failing check that loses its answer leaves the denominator and the score goes up. That is the design (decided
#    2026-12-04): every score is shown with its coverage, the checks judged out of those plus the checks not
#    evaluated, and below 90% it is labelled partial (ScoreCoverage.Tests.ps1). What must hold is that the points
#    earned and the points possible never rise, that the score, overall or for a domain, rises only when its coverage
#    falls, and that a score whose coverage falls below 90% is labelled partial. The score and the coverage are
#    worked out here with the model's own formulas, and a test holds them to what the model returns, on the baseline
#    and on the file whose loss raises the score most.
#
# Which files. Steps 2 and 3 cost one evaluation each per file, so by default (the gate, the pre-push hook, CI's test
# matrix) they take a fixed sample, chosen by rule from the catalog and this tenant so it is the same on every run:
# for each domain, the file the most of its checks need (on a tie, the first by name in ordinal order); the
# subscription list (01-subscribed-skus); the Azure subscription list (az-01-subscriptions), whose loss the score
# tests below rest on; and the list read a row at a time (Read-PostureEvidenceRow and its siblings) that the most
# checks need. With TKP_EVIDENCE_FULL=1 (build.ps1 -FullEvidence, as CI's property-contract job and the release
# workflow run it) every evidence file in the folder is taken. Every test below holds on either
# set; a count it expects is scaled to the share of the folder taken. The baseline, the check that the shortcut misses
# nothing, the no-licence case and the score tests run in both.
#
# All of the above is shown for a profile that states its licences, as the demo's does. With no licences in the
# profile, the engine takes them from 01-subscribed-skus, and losing that file leaves the licences not known: every
# check that names a licence is then not evaluated, and says so. 'The subscription list taken away, with a profile
# that names no licences' holds that case.
BeforeDiscovery {
    # Read again in BeforeAll; here only to name the run in a test's title.
    $script:FullRun = $env:TKP_EVIDENCE_FULL -eq '1'
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and stops on errors, and the suite inherits both.
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-degradation-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    # The tenant: the demo with Active Directory, the Azure collector's files from the made-up tenant of the Azure
    # collection tests, and a profile with workloads in Azure. Built by tests/Fixtures/AccuracyCoverage.ps1, which
    # docs/accuracy.md is generated from, so the page reports on this tenant and no other.
    . (Join-Path $PSScriptRoot 'Fixtures' 'AccuracyCoverage.ps1')
    $tenant = New-DegradationTenant -Path $script:Root
    $script:Ev = $tenant.Evidence
    $script:ProfilePath = $tenant.ProfilePath

    $script:Full = $env:TKP_EVIDENCE_FULL -eq '1'
    # The sample's pick from a count by name: the name with the highest count, and on a tie the first in ordinal
    # order, so the pick is the same whatever the culture of the machine running the test.
    $script:MostNeeded = {
        param([hashtable] $Count)
        $top = $null
        foreach ($k in @($Count.get_Keys())) {
            if ($null -eq $top -or $Count[$k] -gt $Count[$top] -or ($Count[$k] -eq $Count[$top] -and [string]::CompareOrdinal([string]$k, [string]$top) -lt 0)) { $top = $k }
        }
        $top
    }
    $script:Data = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Ev; ProfilePath = $script:ProfilePath; Root = $script:Root; Private = (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'); GetNeed = ${function:Get-EvidenceNeed}; Full = $script:Full; MostNeeded = $script:MostNeeded } {
        param($Ev, $ProfilePath, $Root, $Private, $GetNeed, $Full, $MostNeeded)
        $catalog = Import-PostureCheckCatalog
        $baseline = Import-PostureBaseline -Baseline 'standard'
        $orgProfile = Import-PostureProfile -Path $ProfilePath
        $entitlement = Get-PostureEntitlement -Evidence $Ev
        Clear-PostureEvidenceCache -Confirm:$false
        $journal = Join-Path (Get-PostureRunLayout -Folder $Ev).logs 'journal.jsonl'
        $resetJournalCache = { foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }

        # The providers, each answering as itself, every time it is asked. The last answer of each is kept, as
        # canonical text, for the test that the shortcut below misses nothing.
        $state = @{ domain = ''; answers = @{} }
        # A provider's answer as plain data. alternatives.describe is a script block (Get-PostureEndpointFact gives one
        # when a settings catalog policy does not say whom it reaches, as one in the demo does since 2026-12-09), and
        # ConvertTo-Json walks a script block's syntax tree and module to the depth given: gigabytes, and the process
        # killed. Its text says the same about the answer.
        $plainData = {
            param($Node)
            if ($Node -is [scriptblock]) { return "{$($Node.ToString())}" }
            if ($Node -is [System.Collections.IDictionary]) { $o = [ordered]@{}; foreach ($k in @($Node.get_Keys())) { $o[$k] = & $plainData $Node[$k] }; return $o }
            if ($Node -is [System.Collections.IList]) { $l = [System.Collections.Generic.List[object]]::new(); foreach ($i in $Node) { $l.Add((& $plainData $i)) }; return , $l.ToArray() }
            $Node
        }
        $providers = @{}
        # The file each provider was loaded from, as the module listed it: the source the journal test below reads. The
        # command is found by name as the engine finds it, which ignores letter case; the file name does not on Linux,
        # so it is taken from the command and never built from the domain.
        $sourceFile = @{}
        $domains = @($catalog.checks | ForEach-Object { [string]$_['domain'] } | Sort-Object -Unique)
        foreach ($d in $domains) {
            $cmd = Get-Command -Name "Get-Posture$($d.Substring(0, 1).ToUpperInvariant() + $d.Substring(1))Fact" -ErrorAction SilentlyContinue
            if ($cmd) {
                $sourceFile[$d] = [string]$cmd.ScriptBlock.File
                if (-not $sourceFile[$d]) { throw "The $d domain's provider $($cmd.Name) names no source file, so the test cannot read which evidence files it names." }
                $providers[$d] = {
                    param($Evidence, $OrgProfile, $Thresholds)
                    $state.domain = $d
                    $r = & $cmd -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds
                    $state.answers[$d] = ConvertTo-Json -InputObject (& $plainData $r) -Depth 30 -Compress
                    $r
                }.GetNewClosure()
            }
        }
        $subCatalog = {
            param([string[]] $Domain)
            $sub = [ordered]@{}
            foreach ($k in @($catalog.get_Keys())) { $sub[$k] = $catalog[$k] }
            $sub['checks'] = @($catalog.checks | Where-Object { [string]$_['domain'] -in $Domain })
            $sub
        }
        $evaluate = { param($Checks) @((Invoke-PostureCheckEvaluation -Catalog $Checks -Baseline $baseline -OrgProfile $orgProfile -Exception @() -Evidence $Ev -Entitlement $entitlement -FactProvider $providers).results) }

        # 1. The baseline, with the recorder: which domain read which file, whole or a row at a time.
        $reads = @{}
        $note = { param([string] $Name) if (-not $reads.ContainsKey($Name)) { $reads[$Name] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal) }; $null = $reads[$Name].Add($state.domain) }.GetNewClosure()
        $script:PostureReadRecorder = @{
            file = { param([string] $Name, $Parsed) & $note $Name }.GetNewClosure()
            row = { param([string] $Name, $Row) & $note $Name }.GetNewClosure()
            value = { param($Object, [string] $Path, [bool] $AbsentIsAnswer, [bool] $Presence) }
        }
        try { $baseRun = Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline $baseline -OrgProfile $orgProfile -Exception @() -Evidence $Ev -Entitlement $entitlement -FactProvider $providers }
        finally { $script:PostureReadRecorder = $null }
        $baseAnswers = @{} + $state.answers
        $base = @{}
        foreach ($r in @($baseRun.results)) { $base[[string]$r.id] = @{ status = [string]$r.status; domain = [string]$r.domain; severity = [string]$r.severity } }

        # Every evidence name in the folder, and what each check names and needs (the evidence contract's "needs": a
        # file in evidence that is neither optional nor in an any-of group, or the only member of a group that is there),
        # by the rule docs/accuracy.md uses (Get-EvidenceNeed).
        $files = @(Get-ChildItem -LiteralPath $Ev -File | Where-Object { $_.Extension -in '.json', '.csv' } | ForEach-Object { $_.BaseName } | Sort-Object -Unique)
        $namedBy = @{}; $needs = @{}; $needByDomain = @{}
        $need = & $GetNeed -Catalog $catalog -Files $files
        foreach ($c in $catalog.checks) {
            $n = $need[[string]$c['id']]
            $d = [string]$c['domain']
            if (-not $needByDomain.ContainsKey($d)) { $needByDomain[$d] = @{} }
            foreach ($x in $n.Needs) { if ($x -in $files) { $needByDomain[$d][$x] = 1 + $(if ($needByDomain[$d].ContainsKey($x)) { $needByDomain[$d][$x] } else { 0 }) } }
            foreach ($x in $n.Named) {
                if (-not $namedBy.ContainsKey($x)) { $namedBy[$x] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal) }
                $null = $namedBy[$x].Add([string]$c['domain'])
            }
            foreach ($x in $n.Needs) { if (-not $needs.ContainsKey($x)) { $needs[$x] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal) }; $null = $needs[$x].Add([string]$c['id']) }
        }
        $stands = @{}; foreach ($c in $catalog.checks) { $stands[[string]$c['id']] = ([string]$(if ($c.Contains('evidencePartial')) { $c['evidencePartial'] }) -eq 'findingsStand') }
        # The domains a file can move: those whose provider read it, and those of the checks that name it.
        $movedBy = {
            param([string] $File)
            @(@($(if ($reads.ContainsKey($File)) { $reads[$File] })) + @($(if ($namedBy.ContainsKey($File)) { $namedBy[$File] })) | Where-Object { $_ } | Select-Object -Unique)
        }
        # A provider asks Get-PosturePartialEvidence about files by name, so a provider whose source names the file
        # can move on the journal alone.
        $source = @{}
        foreach ($d in @($providers.Keys)) { $source[$d] = [System.IO.File]::ReadAllText($sourceFile[$d]) }

        # The files steps 2 and 3 take: every one in the full run; otherwise the fixed sample described at the top.
        $mostNeeded = $MostNeeded
        $pick = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($d in @($needByDomain.get_Keys())) { if ($needByDomain[$d].get_Count() -gt 0) { $null = $pick.Add((& $mostNeeded $needByDomain[$d])) } }
        foreach ($x in '01-subscribed-skus', 'az-01-subscriptions') { if ($x -in $files) { $null = $pick.Add($x) } }
        # The lists a provider reads a row at a time, by the reader its source calls. The demo writes no CSVs, so these
        # readers fall back to the list's JSON here; the file is still one a row reader is handed.
        $rowReads = @(foreach ($d in @($source.Keys)) { foreach ($m in [regex]::Matches($source[$d], "(Read-PostureEvidenceRow|Find-PostureEvidenceRow|Read-PostureEvidenceJsonRow)\b[^\r\n]*?-Name '([^']+)'")) { $m.Groups[2].Value } }) | Sort-Object -Unique
        $rowCount = @{}; foreach ($x in $rowReads) { if ($x -in $files) { $rowCount[$x] = $(if ($needs.ContainsKey($x)) { $needs[$x].Count } else { 0 }) } }
        if ($rowCount.get_Count() -gt 0) { $null = $pick.Add((& $mostNeeded $rowCount)) }
        $sample = @($pick)
        $taken = $(if ($Full) { $files } else { $sample })

        $held = Join-Path $Root 'held'
        New-Item -ItemType Directory -Path $held | Out-Null
        $takeAway = { param([string[]] $Names) foreach ($n in $Names) { foreach ($x in '.json', '.csv') { $p = Join-Path $Ev "$n$x"; if (Test-Path -LiteralPath $p) { [System.IO.File]::Move($p, (Join-Path $held "$n$x")) } } } }
        $putBack = { foreach ($f in @(Get-ChildItem -LiteralPath $held -File)) { [System.IO.File]::Move($f.FullName, (Join-Path $Ev $f.Name)) } }

        # 2. One file gone, each in turn.
        $removed = [System.Collections.Generic.List[object]]::new()
        foreach ($file in $taken) {
            $moved = @(& $movedBy $file)
            if ($moved.Count -eq 0) { $removed.Add([pscustomobject]@{ File = $file; Domains = @(); Results = @() }); continue }
            & $takeAway $file
            try { $now = & $evaluate (& $subCatalog $moved) }
            finally { & $putBack }
            $removed.Add([pscustomobject]@{ File = $file; Domains = $moved; Results = @($now | ForEach-Object { [pscustomobject]@{ Id = [string]$_.id; Status = [string]$_.status; Reason = [string]$_.reason } }) })
        }

        # 3. One file read in part, each in turn.
        $partial = [System.Collections.Generic.List[object]]::new()
        foreach ($file in $taken) {
            $moved = @(@(& $movedBy $file) + @($providers.Keys | Where-Object { $source[$_].Contains("'$file'") }) | Select-Object -Unique)
            if ($moved.Count -eq 0) { $partial.Add([pscustomobject]@{ File = $file; Domains = @(); Results = @() }); continue }
            $lines = @(
                @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'file'; name = $file; rows = 3; bytes = 100; collector = 'Made-up'; step = 'Made-up step' }
                @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = 'Made-up step'; cause = 'permission'; message = 'The settings of 1 of 3 policies could not be read: 403 Forbidden.' }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }
            Set-Content -LiteralPath $journal -Value $lines
            & $resetJournalCache
            try { $now = & $evaluate (& $subCatalog $moved) }
            finally { Remove-Item -LiteralPath $journal -Force; & $resetJournalCache }
            $partial.Add([pscustomobject]@{ File = $file; Domains = $moved; Results = @($now | ForEach-Object { [pscustomobject]@{ Id = [string]$_.id; Status = [string]$_.status; Reason = [string]$_.reason; OnPart = [string]$_.judgedOnPart } }) })
        }

        # The shortcut misses nothing: for each domain, every file outside what it read and what its checks name is
        # taken away at once, and the provider's whole answer is what it was.
        $unseen = [System.Collections.Generic.List[object]]::new()
        foreach ($d in @($providers.Keys | Sort-Object)) {
            $keep = @($files | Where-Object { $d -in @(& $movedBy $_) })
            $away = @($files | Where-Object { $_ -notin $keep })
            & $takeAway $away
            # A provider that throws records nothing: drop the answer an earlier evaluation left, so it reads as changed.
            $null = $state.answers.Remove($d)
            try { $null = & $evaluate (& $subCatalog @($d)) }
            finally { & $putBack }
            $unseen.Add([pscustomobject]@{ Domain = $d; Away = $away.Count; Same = ($state.answers[$d] -eq $baseAnswers[$d]) })
        }

        Clear-PostureEvidenceCache -Confirm:$false

        [pscustomobject]@{
            Base = $base; BaseResults = @($baseRun.results); Files = $files; Needs = $needs; Stands = $stands
            Removed = $removed.ToArray(); Partial = $partial.ToArray(); Unseen = $unseen.ToArray(); BaseRun = $baseRun
            CatalogNames = @($namedBy.Keys); Sample = $sample; Taken = @($taken); NeedByDomain = $needByDomain
            RowReads = @($rowReads | Where-Object { $_ -in $files }); SourceFile = $sourceFile; Providers = @($providers.Keys)
        }
    }

    # The share of the folder steps 2 and 3 take, for the counts the tests expect: 1 in the full run.
    $script:Share = @($script:Data.Taken).Count / @($script:Data.Files).Count
    Write-Information -InformationAction Continue "EvidenceDegradation: $(if ($script:Full) { 'every one' } else { 'a fixed sample' }) of $(@($script:Data.Files).Count) evidence files taken away and read in part, $(@($script:Data.Taken).Count) in all$(if (-not $script:Full) { ' (TKP_EVIDENCE_FULL=1 or build.ps1 -FullEvidence for every file)' }): $(@($script:Data.Taken) -join ', ')"

    # The report model's score, on a copy of the baseline run whose results are given.
    $script:ModelScore = {
        param($Results)
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Ev; ProfilePath = $script:ProfilePath; BaseRun = $script:Data.BaseRun; Results = @($Results) } {
            param($Ev, $ProfilePath, $BaseRun, $Results)
            $entitlement = Get-PostureEntitlement -Evidence $Ev
            $run = [ordered]@{} + $BaseRun
            $run.results = @($Results)
            $run.entitlement = ConvertTo-PostureEntitlementRecord -Entitlement $entitlement
            $model = ConvertTo-PostureReportModel -Run $run -Catalog (Import-PostureCheckCatalog) -Evidence $Ev -OrgProfile (Import-PostureProfile -Path $ProfilePath) -Brand (Import-PostureBrand) -Exception @() -Entitlement $entitlement
            Clear-PostureEvidenceCache -Confirm:$false
            [pscustomobject]@{
                Score = $model.score; Coverage = $model.score.coverage
                Domains = @($model.domains | ForEach-Object { [pscustomobject]@{ Key = [string]$_.key; Score = $_.score; Coverage = $_.coverage } })
                Html = (ConvertTo-PostureReportHtml -Report $model); Markdown = (ConvertTo-PostureReportMarkdown -Report $model)
            }
        }
    }
    # A copy of the baseline's results with one file's run laid over it, for the model.
    $script:ResultsWithout = {
        param($Run)
        $byId = @{}; foreach ($r in $Run.Results) { $byId[$r.Id] = $r.Status }
        @(foreach ($r in $script:Data.BaseResults) { $x = [ordered]@{} + $r; if ($byId.ContainsKey([string]$r.id)) { $x.status = $byId[[string]$r.id] }; $x })
    }
    # The answers a check may move to when evidence is taken away, from the answer it had.
    $script:Allowed = @{
        pass = @('pass', 'notEvaluated'); fail = @('fail', 'notEvaluated'); notEvaluated = @('notEvaluated')
        notApplicable = @('notApplicable', 'notEvaluated'); coveredBy = @('coveredBy'); acceptedRisk = @('acceptedRisk', 'notEvaluated')
    }
    $script:Moves = {
        param($Runs, [string] $How)
        @(foreach ($run in $Runs) {
                foreach ($r in $run.Results) {
                    $was = $script:Data.Base[$r.Id].status
                    if ($r.Status -notin $script:Allowed[$was]) { "$($r.Id) with $($run.File) $($How): $was became $($r.Status) ($($r.Reason))" }
                }
            })
    }
    # The whole set of statuses with one file gone: the baseline's, with the domains evaluated again laid over it.
    $script:StatusesWithout = {
        param($Run)
        $s = @{}; foreach ($k in $script:Data.Base.get_Keys()) { $s[$k] = $script:Data.Base[$k].status }
        foreach ($r in $Run.Results) { $s[$r.Id] = $r.Status }
        $s
    }
    # The report model's score: weighted pass rate over pass, fail and accepted risk (ConvertTo-PostureReportModel),
    # overall ('') and for each domain, in one pass; and its coverage (Get-PostureScoreCoverage): judged of judged plus
    # not evaluated, partial below 90%.
    $script:Weight = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }
    $script:Score = {
        param([hashtable] $Statuses)
        $sum = @{}
        foreach ($id in $Statuses.get_Keys()) {
            $b = $script:Data.Base[$id]
            if ($Statuses[$id] -eq 'notEvaluated') {
                foreach ($k in '', $b.domain) { if (-not $sum.ContainsKey($k)) { $sum[$k] = @{ Earned = 0; Possible = 0; Scored = 0; Unjudged = 0 } }; $sum[$k].Unjudged++ }
                continue
            }
            if ($Statuses[$id] -notin 'pass', 'fail', 'acceptedRisk') { continue }
            $w = $script:Weight[$b.severity]; if (-not $w) { $w = 1 }
            foreach ($k in '', $b.domain) {
                if (-not $sum.ContainsKey($k)) { $sum[$k] = @{ Earned = 0; Possible = 0; Scored = 0; Unjudged = 0 } }
                $sum[$k].Scored++; $sum[$k].Possible += $w; if ($Statuses[$id] -ne 'fail') { $sum[$k].Earned += $w }
            }
        }
        $out = @{}
        foreach ($k in $sum.get_Keys()) {
            $x = $sum[$k]; $total = $x.Scored + $x.Unjudged
            $out[$k] = [pscustomobject]@{
                Earned = $x.Earned; Possible = $x.Possible; Scored = $x.Scored; Value = $(if ($x.Possible -gt 0) { [Math]::Round(100.0 * $x.Earned / $x.Possible) } else { $null })
                Total = $total; Partial = ($total -gt 0 -and 100 * $x.Scored -lt 90 * $total)
            }
        }
        $out
    }
}

AfterAll {
    if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'The tenant the test degrades' {
    It 'has answers to take away: judged checks in every domain the demo collects, and Azure among them' {
        $judged = @($script:Data.Base.get_Values() | Where-Object { $_.status -in 'pass', 'fail' })
        $judged.Count | Should -BeGreaterThan 450
        @($judged | Where-Object { $_.status -eq 'fail' }).Count | Should -BeGreaterThan 100
        @($judged | Where-Object { $_.domain -eq 'azure' }).Count | Should -BeGreaterThan 20
        @($judged | Where-Object { $_.domain -eq 'hybrid' }).Count | Should -BeGreaterThan 20
    }

    It 'is the tenant docs/accuracy.md reports on: the page''s one evaluation gives every check the answer it has here' {
        # build.ps1 -Task Accuracy evaluates this tenant once (Get-AccuracyStatus) and marks a check covered here only
        # when it is judged here. The two must agree, or the page could claim what this test does not show.
        $status = Get-AccuracyStatus -Evidence $script:Ev -ProfilePath $script:ProfilePath
        $status.get_Count() | Should -Be $script:Data.Base.get_Count()
        @($script:Data.Base.get_Keys() | Where-Object { $status[$_] -ne $script:Data.Base[$_].status } | Sort-Object | ForEach-Object { "$_ is $($script:Data.Base[$_].status) here and $($status[$_]) for the page" }) | Should -BeNullOrEmpty
    }

    It 'has most evidence files the catalog names, to take away' {
        $missing = @($script:Data.CatalogNames | Where-Object { $_ -notin $script:Data.Files })
        # Names the catalog uses that are not evidence files in this tenant are absent already: nothing to take away.
        @($script:Data.CatalogNames | Where-Object { $_ -in $script:Data.Files }).Count | Should -BeGreaterThan 200
        $missing.Count | Should -BeLessThan @($script:Data.CatalogNames).Count
    }

    It 'reads each provider''s source from its file in Private/, letter case and all, as a case-sensitive file system needs' {
        # macOS ignores letter case in a path and Linux does not: a name that differs only in case from the file passes
        # here and fails CI. So each file read must be in Private/ under a name equal, ordinally, to one the directory lists.
        $private = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'))
        $listed = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-ChildItem -LiteralPath $private -File | ForEach-Object { $_.Name }), [System.StringComparer]::Ordinal)
        @($script:Data.Providers).Count | Should -BeGreaterThan 10
        @($script:Data.Providers | Sort-Object | ForEach-Object {
                $f = $(if ($script:Data.SourceFile.ContainsKey($_)) { [string]$script:Data.SourceFile[$_] } else { '' })
                if (-not $f -or [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($f)) -cne $private -or -not $listed.Contains([System.IO.Path]::GetFileName($f))) { "$_ read its source as '$f', which Private/ does not hold under that exact name" }
            }) | Should -BeNullOrEmpty
    }

    It 'misses no domain a file can move: every file a provider neither read nor shares a check with, taken away at once, leaves its answer as it was' {
        @($script:Data.Unseen | Where-Object { -not $_.Same } | ForEach-Object { "$($_.Domain) answered differently with $($_.Away) files it did not read taken away" }) | Should -BeNullOrEmpty
        @($script:Data.Unseen | Where-Object { $_.Away -gt 0 }).Count | Should -BeGreaterThan 10
    }
}

Describe 'Which evidence files the test takes away' {
    It $(if ($script:FullRun) { 'takes away and reads in part every evidence file in the folder (TKP_EVIDENCE_FULL=1)' } else { 'takes away and reads in part a fixed sample of the evidence files, much smaller than the folder (TKP_EVIDENCE_FULL=1 for every file)' }) {
        @($script:Data.Removed | ForEach-Object { $_.File }) | Should -Be @($script:Data.Taken)
        @($script:Data.Partial | ForEach-Object { $_.File }) | Should -Be @($script:Data.Taken)
        if ($script:Full) {
            @($script:Data.Taken) | Should -Be @($script:Data.Files)
        }
        else {
            @($script:Data.Taken) | Should -Be @($script:Data.Sample)
            # Much smaller: at most a tenth of the folder.
            (10 * @($script:Data.Taken).Count) | Should -BeLessOrEqual @($script:Data.Files).Count -Because "the sample is $(@($script:Data.Taken).Count) of $(@($script:Data.Files).Count) files"
        }
    }

    It 'samples every domain that needs evidence, the subscription lists and a list read a row at a time, in the same order every run' {
        $sample = @($script:Data.Sample)
        # A set in ordinal order, so nothing about a run (the order files are listed in, a random draw) changes it.
        @(for ($i = 1; $i -lt $sample.Count; $i++) { if ([string]::CompareOrdinal($sample[$i - 1], $sample[$i]) -ge 0) { "$($sample[$i - 1]) before $($sample[$i])" } }) | Should -BeNullOrEmpty
        foreach ($x in $sample) { $x | Should -BeIn $script:Data.Files }
        @(foreach ($d in @($script:Data.NeedByDomain.get_Keys() | Sort-Object)) {
                $wanted = @($script:Data.NeedByDomain[$d].get_Keys())
                if ($wanted.Count -and -not @($sample | Where-Object { $_ -in $wanted }).Count) { "the sample has no file a $d check needs" }
            }) | Should -BeNullOrEmpty
        @($script:Data.NeedByDomain.get_Keys() | Where-Object { $script:Data.NeedByDomain[$_].get_Count() -gt 0 }).Count | Should -BeGreaterThan 10
        $sample | Should -Contain '01-subscribed-skus'
        $sample | Should -Contain 'az-01-subscriptions'
        @($script:Data.RowReads).Count | Should -BeGreaterThan 2 -Because 'the providers read lists a row at a time'
        @($sample | Where-Object { $_ -in $script:Data.RowReads }).Count | Should -BeGreaterThan 0 -Because 'a list read a row at a time is taken away too'
    }

    It 'breaks a tie by ordinal order, the same in every culture: <Why>' -ForEach @(
        # Ordinal order compares character codes: an upper-case letter before every lower-case one, and a hyphen
        # before a letter. A culture-aware comparison puts 'a' before 'B'.
        @{ Why = 'an upper-case name before a lower-case one'; Count = @{ 'a' = 2; 'B' = 2; 'c' = 1 }; Expected = 'B' }
        @{ Why = 'a hyphen before a letter'; Count = @{ 'aa' = 3; 'a-b' = 3 }; Expected = 'a-b' }
        @{ Why = 'the highest count first, whatever its name'; Count = @{ 'a' = 1; 'z' = 4; 'B' = 4; 'm' = 5 }; Expected = 'm' }
    ) {
        & $script:MostNeeded $Count | Should -BeExactly $Expected
    }
}

Describe 'One evidence file taken away, each in turn' {
    It 'evaluates again the checks each file can move' {
        @($script:Data.Removed | Where-Object { $_.Results.Count -gt 0 }).Count | Should -BeGreaterThan ([Math]::Floor(200 * $script:Share))
    }

    It 'never gives a check an answer it did not have, never turns a fail into a pass or a pass into a fail, and hides no fail as not applicable' {
        & $script:Moves $script:Data.Removed 'gone' | Should -BeNullOrEmpty
    }

    It 'takes answers away: a check that needs the file and was judged has no answer without it' {
        $kept = @(foreach ($run in $script:Data.Removed) {
                if (-not $script:Data.Needs.ContainsKey($run.File)) { continue }
                foreach ($r in $run.Results) {
                    if ($script:Data.Needs[$run.File].Contains($r.Id) -and $script:Data.Base[$r.Id].status -in 'pass', 'fail' -and $r.Status -in 'pass', 'fail') { "$($r.Id) kept $($r.Status) with $($run.File) gone" }
                }
            })
        $kept | Should -BeNullOrEmpty
    }

    It 'never raises the number of checks judged' {
        $before = @($script:Data.Base.get_Values() | Where-Object { $_.status -in 'pass', 'fail' }).Count
        @(foreach ($run in $script:Data.Removed) {
                $s = & $script:StatusesWithout $run
                $after = @($s.get_Values() | Where-Object { $_ -in 'pass', 'fail' }).Count
                if ($after -gt $before) { "$($run.File) gone: $after judged, $before before" }
            }) | Should -BeNullOrEmpty
    }
}

Describe 'One evidence file read in part, each in turn' {
    It 'passes no check that needs a file read in part, and leaves every one that does not say its findings stand with no answer' {
        @(foreach ($run in $script:Data.Partial) {
                if (-not $script:Data.Needs.ContainsKey($run.File)) { continue }
                foreach ($r in $run.Results) {
                    if (-not $script:Data.Needs[$run.File].Contains($r.Id)) { continue }
                    if ($r.Status -eq 'pass') { "$($r.Id) passed with $($run.File) read in part" }
                    elseif ($r.Status -eq 'fail' -and -not $script:Data.Stands[$r.Id]) { "$($r.Id) failed with $($run.File) read in part, and does not say its findings stand" }
                    elseif ($r.Status -eq 'fail' -and $r.OnPart -notlike "*Judged on part of the data: $($run.File) was written by the step 'Made-up step'*") { "$($r.Id) failed with $($run.File) read in part and does not say so" }
                }
            }) | Should -BeNullOrEmpty
    }

    It 'had checks of both kinds to judge' {
        $rows = @(foreach ($run in $script:Data.Partial) { if ($script:Data.Needs.ContainsKey($run.File)) { foreach ($r in $run.Results) { if ($script:Data.Needs[$run.File].Contains($r.Id)) { [pscustomobject]@{ Id = $r.Id; Was = $script:Data.Base[$r.Id].status; Now = $r.Status } } } } })
        @($rows | Where-Object { $_.Was -eq 'pass' }).Count | Should -BeGreaterThan ([Math]::Floor(200 * $script:Share))
        @($rows | Where-Object { $script:Data.Stands[$_.Id] -and $_.Was -eq 'fail' -and $_.Now -eq 'fail' }).Count | Should -BeGreaterThan 0 -Because 'the demo has checks whose findings stand on part of the data'
    }

    It 'holds every other check to the same rules as a file taken away' {
        & $script:Moves $script:Data.Partial 'read in part' | Should -BeNullOrEmpty
    }
}

# The tenant above has a profile that names its licences, so the engine never takes them from the subscription list.
# With a profile that names none, it does, and taking 01-subscribed-skus away leaves the licences not known. Until
# 2026-12-04 that lifted the licence gate, and a check that was not applicable for the licence came back with a
# verdict (CA-026 and CA-027 failed, GV-005 and ID-087 passed, on this tenant): a feature the tenant may not hold read
# as a finding or a pass. Connor's decision that day: "Missing licence data gives notEvaluated for licence-gated
# checks." So no check that names a licence keeps or gains a verdict, each such check that was judged or not
# applicable for the licence says the licences are not known, and the checks that name none keep their answer.
Describe 'The subscription list taken away, with a profile that names no licences' {
    BeforeAll {
        $tenant = New-DegradationTenant -Path (Join-Path $script:Root 'no-licences')
        $doc = Get-Content -Raw -LiteralPath $tenant.ProfilePath | ConvertFrom-Json -AsHashtable
        $doc['licenses'] = @()
        [System.IO.File]::WriteAllText($tenant.ProfilePath, (ConvertTo-Json -InputObject $doc -Depth 10))
        $script:NoLicence = @{ With = (Get-AccuracyStatus -Evidence $tenant.Evidence -ProfilePath $tenant.ProfilePath) }
        $held = Join-Path $script:Root 'no-licences-held'
        New-Item -ItemType Directory -Path $held | Out-Null
        $gone = @(foreach ($x in '.json', '.csv') { $p = Join-Path $tenant.Evidence "01-subscribed-skus$x"; if (Test-Path -LiteralPath $p) { [System.IO.File]::Move($p, (Join-Path $held "01-subscribed-skus$x")); $x } })
        $script:NoLicence.Gone = $gone
        # The results whole, for the reasons, evaluated as Get-AccuracyStatus evaluates.
        $script:NoLicence.Without = & (Get-Module TenantKeep.Posture) {
            param([string] $Ev, [string] $ProfilePath)
            $was = Get-Variable -Scope Script -Name PostureEntitlementOverride -ValueOnly -ErrorAction SilentlyContinue
            $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
            try {
                Clear-PostureEvidenceCache -Confirm:$false
                $run = Invoke-PostureCheckEvaluation -Catalog (Import-PostureCheckCatalog) -Baseline (Import-PostureBaseline -Baseline 'standard') -OrgProfile (Import-PostureProfile -Path $ProfilePath) -Exception @() -Evidence $Ev -Entitlement (Get-PostureEntitlement -Evidence $Ev)
                $by = @{}
                # A domain whose provider could not answer keeps its own reason (Global Secure Access, not in this
                # tenant, is not read without its subscriptions): the licence sentence is for checks with facts.
                foreach ($r in @($run.results)) { $r['domainAvailable'] = [bool]$run.domains[[string]$r.domain].available; $by[[string]$r.id] = $r }
                $by
            }
            finally { Clear-PostureEvidenceCache -Confirm:$false; $script:PostureEntitlementOverride = $was }
        } $tenant.Evidence $tenant.ProfilePath
        $script:NoLicence.Needs = & (Get-Module TenantKeep.Posture) { $n = @{}; foreach ($c in @((Import-PostureCheckCatalog).checks)) { $n[[string]$c['id']] = @(@($c['license']) | Where-Object { $_ }) }; $n }
    }

    It 'takes the path: the file was there, and checks not applicable for the licence or judged lose their answer for want of the licences' {
        $script:NoLicence.Gone | Should -Contain '.json'
        $lost = @($script:NoLicence.With.get_Keys() | Where-Object { $script:NoLicence.With[$_] -in 'notApplicable', 'pass', 'fail' -and $script:NoLicence.Without[$_].status -eq 'notEvaluated' -and [string]$script:NoLicence.Without[$_].reason -like 'Licences not known: *' })
        @($lost | Where-Object { $script:NoLicence.With[$_] -eq 'notApplicable' }).Count | Should -BeGreaterThan 0 -Because 'otherwise this test no longer exercises the subscription list as the licence source'
        @($lost | Where-Object { $script:NoLicence.With[$_] -in 'pass', 'fail' }).Count | Should -BeGreaterThan 0 -Because 'a check judged on a licence the subscriptions showed has no answer without them'
    }

    It 'gives no check that names a licence a verdict, and says why for each one that had an answer or was not applicable for the licence' {
        @($script:NoLicence.With.get_Keys() | Sort-Object | ForEach-Object {
                $now = $script:NoLicence.Without[$_]
                if ($script:NoLicence.Needs[$_].Count -eq 0) { return }
                if ($now.status -in 'pass', 'fail') { "$_ needs $($script:NoLicence.Needs[$_] -join ' or ') and is $($now.status) with the licences not known" }
                elseif ($script:NoLicence.With[$_] -in 'pass', 'fail' -or ($script:NoLicence.With[$_] -eq 'notApplicable' -and $now.status -ne 'notApplicable')) {
                    if ($now.status -ne 'notEvaluated') { "$_ was $($script:NoLicence.With[$_]) and is $($now.status): $($now.reason)" }
                    elseif ($now.domainAvailable -and [string]$now.reason -notlike 'Licences not known: *01-subscribed-skus.json was not collected, and the profile names none. Name the tenant''s licences in the profile (New-PostureProfile -Licenses), or collect again: *') { "$_ was $($script:NoLicence.With[$_]) and is not evaluated without saying the licences are not known: $($now.reason)" }
                }
            }) | Should -BeNullOrEmpty
    }

    It 'turns no fail into a pass and no pass into a fail' {
        @($script:NoLicence.With.get_Keys() | Sort-Object | ForEach-Object {
                $was = $script:NoLicence.With[$_]; $now = $script:NoLicence.Without[$_].status
                if (($was -eq 'fail' -and $now -eq 'pass') -or ($was -eq 'pass' -and $now -eq 'fail')) { "$_ was $was and is $now with 01-subscribed-skus gone" }
            }) | Should -BeNullOrEmpty
    }
}

Describe 'The score when evidence is taken away' {
    BeforeAll {
        $script:BaseScores = & $script:Score (& $script:StatusesWithout ([pscustomobject]@{ Results = @() }))
        $script:BaseScore = $script:BaseScores['']
        $script:Scores = @(foreach ($run in $script:Data.Removed) {
                $s = & $script:StatusesWithout $run
                $all = & $script:Score $s
                [pscustomobject]@{ File = $run.File; Run = $run; Overall = $all['']; ByDomain = $all }
            })
    }

    It 'is worked out here as the report model works it out, on the baseline and on the file whose loss raises it most' {
        $model = & $script:ModelScore $script:Data.BaseResults
        $model.Score.value | Should -Be $script:BaseScore.Value
        $model.Score.evaluated | Should -Be $script:BaseScore.Scored
        $model.Score.earned | Should -Be $script:BaseScore.Earned
        $model.Score.possible | Should -Be $script:BaseScore.Possible
        foreach ($d in $model.Domains) { $d.Score | Should -Be $script:BaseScores[$d.Key].Value -Because "the $($d.Key) scorecard" }
        $model.Coverage.judged | Should -Be $script:BaseScore.Scored
        $model.Coverage.total | Should -Be $script:BaseScore.Total
        foreach ($d in $model.Domains) { $d.Coverage.total | Should -Be $script:BaseScores[$d.Key].Total -Because "the $($d.Key) scorecard's coverage"; $d.Coverage.partial | Should -Be $script:BaseScores[$d.Key].Partial -Because "the $($d.Key) scorecard's coverage" }

        $worst = @($script:Scores | Sort-Object { $_.Overall.Value } -Descending)[0]
        $worst.Overall.Value | Should -BeGreaterThan $script:BaseScore.Value -Because 'losing a file whose checks fail leaves them out of the score'
        $model = & $script:ModelScore (& $script:ResultsWithout $worst.Run)
        $model.Score.value | Should -Be $worst.Overall.Value
        $model.Score.evaluated | Should -Be $worst.Overall.Scored
        $model.Coverage.judged | Should -Be $worst.Overall.Scored
        $model.Coverage.total | Should -Be $worst.Overall.Total
        $model.Coverage.partial | Should -Be $worst.Overall.Partial
        foreach ($d in $model.Domains) {
            $d.Score | Should -Be $(if ($worst.ByDomain.ContainsKey($d.Key)) { $worst.ByDomain[$d.Key].Value }) -Because "the $($d.Key) scorecard"
            $d.Coverage.partial | Should -Be $worst.ByDomain[$d.Key].Partial -Because "the $($d.Key) scorecard's coverage"
        }
    }

    It 'never raises the points earned or the points possible, overall or for a domain' {
        @(foreach ($x in $script:Scores) {
                foreach ($k in $x.ByDomain.get_Keys()) {
                    $was = $script:BaseScores[$k]; $now = $x.ByDomain[$k]; $where = $(if ($k) { "the $k scorecard" } else { 'overall' })
                    if ($null -eq $was) { "$($x.File) gone: $where has a score it did not have"; continue }
                    if ($now.Earned -gt $was.Earned) { "$($x.File) gone: $where earned $($now.Earned) points, $($was.Earned) before" }
                    if ($now.Possible -gt $was.Possible) { "$($x.File) gone: $where had $($now.Possible) points possible, $($was.Possible) before" }
                }
            }) | Should -BeNullOrEmpty
    }

    # The score is over the checks judged, so it goes up when a failing check loses its answer. The report prints the
    # number of checks scored beside it ("N checks scored"). What must hold is that a higher score always comes with
    # fewer checks scored, overall and on every domain's scorecard.
    It 'rises, overall or for a domain, only when fewer checks were scored' {
        @(foreach ($x in $script:Scores) {
                foreach ($k in $x.ByDomain.get_Keys()) {
                    $was = $script:BaseScores[$k]; $now = $x.ByDomain[$k]; $where = $(if ($k) { "the $k score" } else { 'the score' })
                    if ($null -ne $was -and $null -ne $now.Value -and $null -ne $was.Value -and $now.Value -gt $was.Value -and $now.Scored -ge $was.Scored) { "$($x.File) gone: $where rose from $($was.Value) to $($now.Value) with $($now.Scored) checks scored" }
                }
            }) | Should -BeNullOrEmpty
    }

    # The coverage printed beside the score is what tells the reader the score rose on less. A check that loses its
    # answer stays in the coverage's denominator (a judged check becomes not evaluated, and a not applicable one that
    # loses its answer joins it), so a rise always shows as a smaller share judged.
    It 'rises, overall or for a domain, only when its coverage falls' {
        $rose = 0
        @(foreach ($x in $script:Scores) {
                foreach ($k in $x.ByDomain.get_Keys()) {
                    $was = $script:BaseScores[$k]; $now = $x.ByDomain[$k]; $where = $(if ($k) { "the $k score" } else { 'the score' })
                    if ($null -eq $was -or $null -eq $now.Value -or $null -eq $was.Value -or $now.Value -le $was.Value) { continue }
                    $rose++
                    # judged now / total now < judged before / total before, without rounding.
                    if ($now.Scored * $was.Total -ge $was.Scored * $now.Total) { "$($x.File) gone: $where rose from $($was.Value) to $($now.Value) and its coverage did not fall ($($was.Scored) of $($was.Total) to $($now.Scored) of $($now.Total))" }
                }
            }) | Should -BeNullOrEmpty
        $rose | Should -BeGreaterThan 0 -Because 'losing a file whose checks fail raises a score somewhere in this tenant'
    }

    It 'is labelled partial, overall or for a domain, wherever its coverage falls below 90%, and nowhere it does not' {
        # Every scope (overall and each domain) with each file gone, by the module's own coverage, against the rule
        # worked out here: partial exactly when fewer than 90% are judged, with a label that says so.
        $sets = [System.Collections.Generic.List[object]]::new()
        $crossed = 0
        # The baseline, and each file that moved anything: overall and the domains it was evaluated again for (every
        # other domain is the baseline's).
        $runs = @([pscustomobject]@{ File = '(nothing)'; Run = [pscustomobject]@{ Results = @(); Domains = @($script:BaseScores.get_Keys() | Where-Object { $_ }) }; ByDomain = $script:BaseScores }) + @($script:Scores | Where-Object { $_.Run.Results.Count -gt 0 })
        foreach ($x in $runs) {
            $s = & $script:StatusesWithout $x.Run
            foreach ($k in $x.ByDomain.get_Keys()) {
                if ($k -and $k -notin $x.Run.Domains) { continue }
                $was = $script:BaseScores[$k]; $now = $x.ByDomain[$k]
                if ($null -ne $was -and -not $was.Partial -and $now.Partial) { $crossed++ }
                $rows = @(foreach ($id in $s.get_Keys()) { if (-not $k -or $script:Data.Base[$id].domain -eq $k) { [pscustomobject]@{ id = $id; title = $id; status = $s[$id]; severity = $script:Data.Base[$id].severity } } })
                $sets.Add([pscustomobject]@{ File = $x.File; Key = $k; Partial = $now.Partial; Rows = $rows })
            }
        }
        $crossed | Should -BeGreaterThan 0 -Because 'taking away the Azure subscription list leaves Azure below 90%'
        InModuleScope TenantKeep.Posture -Parameters @{ Sets = $sets.ToArray() } {
            param($Sets)
            @(foreach ($x in $Sets) {
                    $c = Get-PostureScoreCoverage -Result $x.Rows
                    $where = $(if ($x.Key) { $x.Key } else { 'overall' })
                    if ([bool]$c.partial -ne [bool]$x.Partial) { "$($x.File) gone: $where at $($c.text) is $(if ($c.partial) { '' } else { 'not ' })labelled partial" }
                    elseif ($c.partial -and (Format-PosturePartialScore -Coverage $c) -notlike "Partial score: $($c.pct)% of checks could be judged.*") { "$($x.File) gone: $where is partial with no label" }
                }) | Should -BeNullOrEmpty
        }
    }

    It 'labels the score partial with a serious check it could not judge when the Azure subscription list is gone' {
        $run = @($script:Data.Removed | Where-Object { $_.File -eq 'az-01-subscriptions' })[0]
        $results = & $script:ResultsWithout $run
        $statusNow = @{}; foreach ($r in $results) { $statusNow[[string]$r.id] = [string]$r.status }
        $model = & $script:ModelScore $results
        $az = @($model.Domains | Where-Object { $_.Key -eq 'azure' })
        # With the subscription list gone every Azure check may lose its answer, and the domain is then listed as not
        # collected with no score; the overall score carries the label then.
        $where, $cov = $(if ($az.Count -and $az[0].Coverage.partial) { 'azure', $az[0].Coverage } else { 'overall', $model.Coverage })
        $cov.partial | Should -BeTrue -Because "the score shown for $where rests on $($cov.text)"
        @($cov.missing).Count | Should -BeGreaterThan 0
        foreach ($m in @($cov.missing)) {
            $m.severity | Should -BeIn 'Critical', 'High'
            $statusNow[$m.id] | Should -Be 'notEvaluated'
        }
        @($script:Data.Base.get_Keys() | Where-Object { $_ -like 'AZ-*' -and $script:Data.Base[$_].status -in 'pass', 'fail' -and $statusNow[$_] -eq 'notEvaluated' -and $script:Data.Base[$_].severity -in 'Critical', 'High' }).Count | Should -BeGreaterThan 0 -Because 'serious Azure checks that were judged lose their answer'
        $first = @($cov.missing)[0]
        $label = [System.Net.WebUtility]::HtmlDecode([regex]::Match($model.Html, "<p class=`"banner warn partial-score`" data-partial-for=`"$where`">([^<]*)</p>").Groups[1].Value)
        $label | Should -BeLike "Partial score: $($cov.pct)% of checks could be judged. Not judged, of critical or high severity: $($first.id) (*"
        $model.Markdown | Should -Match ([regex]::Escape("**Partial score: $($cov.pct)% of checks could be judged."))
    }
}
