# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureCheckEvaluation {
    <#
    .SYNOPSIS
        The check engine: runs a catalog against evidence with a baseline, a profile and exceptions, one result per check in scope.
    .DESCRIPTION
        Facts come from one provider per domain, Get-Posture<Domain>Fact, called once per domain as
        -Evidence <folder> -OrgProfile <profile> -Thresholds <merged domain thresholds>. -FactProvider overrides providers by domain (tests).
        Statuses: pass, fail, notEvaluated (reason: data missing, provider failed, licences not known), notApplicable
        (profile, or a licence the tenant does not hold), acceptedRisk (exception), coveredBy (third-party control in
        the profile).

        The licence gate: a check whose license list names nothing the tenant holds is notApplicable, with the reason
        "Requires <tokens>.", and counts in no score. The tenant's licences are known when the profile lists them, or
        else when 01-subscribed-skus was read whole (every row says its state and its service plans), read through
        Get-PostureLicenseToken. When they are not known (the profile names none, and 01-subscribed-skus is not there,
        was read in part, or does not say every subscription's state and plans), a check whose license list names
        any licence is notEvaluated, with a reason that names the cause and the fix (decided 2026-12-04): its facts
        could fail or read empty only because the tenant does not hold the licence. A check with an empty license
        list needs none and is judged. A provider that sees in the evidence that a check's
        feature is not held (no enabled subscription carries its service plan) names it in notLicensed[<check id>]
        with the reason, and the check is notApplicable whatever the profile lists and whichever of its files is
        missing. That holds when the licences are not known too, as does a provider that could not run, whose own
        reason is kept.

        The evidence contract: a check's evidence list is what it needs. A file in it that is not in the folder makes
        the check notEvaluated and names the file, before the pass expression runs, unless the check lists the file
        in evidenceOptional (it can be judged without it) or in a group of evidenceAnyOf (one of the group is
        enough: the same data from two collectors, or a slim file and the full list it replaced). A fact with no
        value has the same effect inside the expression. Missing data never reads as pass or fail.

        A file read in part (Get-PosturePartialEvidence: its step wrote it and then failed) is there, and the
        providers read it, but what it lacks is unknown. A check that needs it is not evaluated, with the step's
        message, unless the check says its findings stand on part of the data (evidencePartial "findingsStand": a
        weak setting seen in a policy that was read is a finding whatever the unread policies hold). Such a check
        keeps a fail, saying it was judged on part of the data, and has no answer where it would pass. "Needs" is the
        evidence contract's: a file in evidence that is not optional, or the only files of an any-of group there.

        A provider that has a plain reason for a pass or a fail, on data it read whole (a setting whose meaning
        Microsoft says can differ by organisation, a count that is a floor), gives it in reasons[<check id>]. It
        becomes the reason of the result, before any note on part of the data, and Run Health does not list it.

        Coverage: a provider that judged a check on part of the data (the collector read 200 of 1,500 subscriptions)
        says so in notes[<check id>], which becomes the reason of a pass or fail; when nothing failed in the part it
        saw, it names the check in notEvaluated instead. A provider that cannot tell which of the two it is (it
        does not judge the check itself) declares partial[<check id>] = @{ note; noAnswer } and the engine applies
        the same rule to the outcome: a fail keeps its answer with the note, a pass becomes not evaluated with the
        noAnswer sentence. A provider that keeps only the first rows of an affected
        list gives the true number in affectedCounts[<affected key>]: affectedCount is that number, and
        affectedListed how many rows the result carries.
        Threshold precedence: catalog default, then profile.thresholds by key, then baseline.thresholds[check id].
        A target the organisation chooses (a share of devices, a count of Linux machines) has no value in the catalog:
        any default would pass every tenant. Until the profile or a baseline sets it, a pass expression that needs
        it has no answer, and the reason says that no target was set and how to set one. A missing target is not
        missing evidence, so the reason never says the data is missing.

        A provider that finds nothing for a check to judge (no update ring, no app protection policy for phones)
        names it in notApplicable[<check id>] with the reason: none of something is not a pass.

        A row whose kind or state the provider does not know (a Conditional Access policy in a state Microsoft added
        after this version) is not left out of what a check judges. The provider works its facts out once for each
        value the row could have and gives them as alternatives = @{ reason; results = @( @{ facts; notEvaluated;
        notApplicable; partial }, ... ) }, beside its own facts, which leave the row out. An answer stands only when
        every alternative gives the same one: a fail that holds whatever the row is stays a fail, and anything that
        turns on what the row is has no answer, with the provider's reason, which names the row and its value.
        A fail that stands adds the provider's notJudged sentence to its reason (which rows were left out), and an
        exception for the rows it lists does not accept it. A check the provider finds nothing to judge is not
        applicable only when every alternative finds nothing as well; otherwise it has no answer, with the reason.
        A provider whose unknown rows bear on some of its checks only names them in alternatives.checks; every other
        check of the domain is judged on the provider's own facts alone, with no notJudged sentence. With no list,
        the alternatives bear on every check of the domain.
        A provider with several unknown rows can say which of them bear on each check: alternatives.sources lists
        each row (or group of rows) as @{ name; results }, its results worked out with that one counted each way and
        the rest left out, and alternatives.describe is a script block that takes the sources that bear on a check
        and returns @{ reason; notJudged } naming them alone. A source bears on a check when counting it changes a
        fact the check's pass expression reads, the list the check names as affected, or whether the check is ruled
        out. A check no source bears on is judged on the provider's own facts, with no notJudged sentence.

        A fail that stands keeps the notJudged sentence in its reason and in notJudged, a field of its own. A no answer
        can carry a cause the person can settle, so that the AI brief groups the checks by it without reading their
        reasons: a provider names it in causes[<check id>] beside notEvaluated, as cause in alternatives, or as cause
        in a partial declaration, and the engine copies it to the result's cause. The engine sets licencesUnknown
        itself. Without one, cause is $null.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Baseline,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $OrgProfile,
        [AllowEmptyCollection()] [object[]] $Exception = @(),
        [Parameter(Mandatory)] [string] $Evidence,
        [string[]] $Domain,
        [hashtable] $FactProvider = @{},
        [datetime] $AsOf = [datetime]::UtcNow,
        [System.Collections.IDictionary] $Entitlement
    )

    $ErrorActionPreference = 'Stop'

    # 1. Scope from the baseline, then the optional domain filter.
    $all = @($Catalog.checks)
    # Selection entries: '*', a check id, 'domain:<slug>', or 'framework:<key>' (every check that carries a reference for that framework).
    $selectors = @($Baseline.checks | ForEach-Object { [string]$_ })
    $selected = if ($selectors -contains '*') { $all } else {
        @($all | Where-Object {
                $c = $_
                ($c['id'] -in $selectors) -or
                (@($selectors | Where-Object { $_ -like 'domain:*' } | ForEach-Object { $_.Substring(7) }) -contains [string]$c['domain']) -or
                (@($selectors | Where-Object { $_ -like 'framework:*' } | ForEach-Object { $_.Substring(10) } | Where-Object { $c['frameworks'] -and $c['frameworks'].Contains($_) -and [string]$c['frameworks'][$_] }).Count -gt 0)
            })
    }
    $selected = @($selected | Where-Object { $_['id'] -notin @($Baseline.exclude) })
    if ($Domain) { $selected = @($selected | Where-Object { [string]$_['domain'] -in $Domain }) }

    # 2. Effective thresholds per check, and merged per domain for the providers.
    $effective = @{}
    $domainThresholds = @{}
    foreach ($c in $selected) {
        $t = [ordered]@{}
        foreach ($k in @($c['thresholds'].Keys)) { $t[$k] = $c['thresholds'][$k] }
        foreach ($k in @($t.Keys)) { if ($OrgProfile.thresholds -and $OrgProfile.thresholds.Contains($k)) { $t[$k] = $OrgProfile.thresholds[$k] } }
        $override = $Baseline.thresholds[$c['id']]
        if ($override) { foreach ($k in @($override.Keys)) { $t[$k] = $override[$k] } }
        $effective[$c['id']] = $t
        $d = [string]$c['domain']
        if (-not $domainThresholds.ContainsKey($d)) { $domainThresholds[$d] = @{} }
        foreach ($k in @($t.Keys)) { $domainThresholds[$d][$k] = $t[$k] }
    }

    # 3. Facts per domain.
    $domainFacts = @{}
    # Entitlement (Get-PostureEntitlement): domains outside the licensed set get no facts, so their checks read as not evaluated with the licence reason.
    $licensedDomains = $null; $unlicensedReason = $null
    if ($Entitlement -and $Entitlement.Contains('domains') -and -not ($Entitlement['domains'] -is [string] -and $Entitlement['domains'] -eq '*')) {
        $licensedDomains = @($Entitlement['domains']); $unlicensedReason = "Not licensed. $($Entitlement['reason'])"
    }
    # The providers share what they make from a large list for this evaluation only (PostureEvaluationShared,
    # Read-PostureEvidenceFile.ps1): the first to ask makes it, and it is gone when the last has answered.
    $outerShared = $script:PostureEvaluationShared
    $script:PostureEvaluationShared = @{}
    try {
        foreach ($d in @($domainThresholds.Keys)) {
            if ($null -ne $licensedDomains -and $d -notin $licensedDomains) { $domainFacts[$d] = @{ available = $false; reason = $unlicensedReason }; continue }
            $provider = $FactProvider[$d]
            if (-not $provider) {
                $name = "Get-Posture$($d.Substring(0, 1).ToUpperInvariant() + $d.Substring(1))Fact"
                $cmd = Get-Command -Name $name -ErrorAction SilentlyContinue
                if ($cmd) { $provider = $cmd }
            }
            if (-not $provider) { $domainFacts[$d] = @{ available = $false; reason = "No fact provider for domain '$d'." }; continue }
            try {
                $r = & $provider -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $domainThresholds[$d]
                if (-not $r.Contains('available')) { $r['available'] = $true }
                if (-not $r.Contains('affected')) { $r['affected'] = @{} }
                if (-not $r.Contains('evidence')) { $r['evidence'] = @() }
                $domainFacts[$d] = $r
            }
            catch { $domainFacts[$d] = @{ available = $false; reason = "Fact provider for '$d' failed: $($_.Exception.Message)" } }
        }
    }
    finally { $script:PostureEvaluationShared = $outerShared }

    # What is in the folder, by evidence name (the JSON or the CSV), and what was still being written when a run stopped.
    $present = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @(Get-ChildItem -LiteralPath $Evidence -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.json', '.csv' })) { $null = $present.Add($f.BaseName) }
    $unfinished = @(Get-PostureUnfinishedEvidence -Folder $Evidence)
    # Files left from an earlier attempt (the journal says their step ran again and did not write them) are not there.
    $stale = @(Get-PostureStaleEvidence -Folder $Evidence)
    foreach ($n in $stale) { $null = $present.Remove($n) }
    # Files a step wrote and then failed: there, and read, but part of what the step set out to read.
    $partialFiles = @{}
    foreach ($p in @(Get-PosturePartialEvidence -Folder $Evidence)) { if ($present.Contains([string]$p.name)) { $partialFiles[[string]$p.name] = $p } }
    $evidenceName = { param($x) ([string]$x) -replace '\.(json|csv)$', '' }

    # The licences the tenant holds, for the licence gate: the profile's list when it states one; else what the
    # subscriptions carry, when 01-subscribed-skus was read whole (Get-PostureHeldLicence, which the providers that
    # weigh a licence read too). Otherwise not known ($null), and a check that needs a licence is not evaluated. From
    # the subscriptions, a check that names a licence they cannot show (SAM, or a suite token beside a suite the report
    # does not know) is not gated: the facts decide.
    $heldLicences = $null; $unshowable = @()
    $held = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
    # gate is held with the broad token of each suite name in it: a check gated on E5 is judged for M365E5 or O365E5.
    if ($held) { $heldLicences = @($(if ($held.Contains('gate')) { $held.gate } else { $held.held })); $unshowable = @($held.cannotShow) }
    # Why the licences are not known, said once for every check that needs one: what became of the subscription
    # list (in the words the evidence contract uses for a missing file), and what the profile says.
    $licencesUnknown = $null
    if ($null -eq $heldLicences) {
        $skuName = '01-subscribed-skus'
        $skuEmpty = $false
        $skuSays = $(if ($skuName -in $unfinished) { "$skuName was still being written when the run stopped" }
            elseif ($skuName -in $stale) { "$skuName is left from an earlier attempt and the step that writes it did not write it again" }
            elseif (-not $present.Contains($skuName)) { "$skuName.json was not collected" }
            elseif ($partialFiles.ContainsKey($skuName)) { $null }
            # Read whole and empty: Graph listed no subscription. Collecting again reads the same list, so only the
            # profile can say which licences the tenant holds.
            elseif (@(@($(Read-PostureEvidenceFile -Folder $Evidence -Name $skuName)) | Where-Object { $null -ne $_ }).Count -eq 0) { $skuEmpty = $true; "$skuName.json was read and lists no subscription" }
            else { "$skuName.json does not say the state and service plans of every subscription" })
        $licencesUnknown = @{ subscriptions = $skuSays; retry = -not $skuEmpty; profile = $(if ($OrgProfile.present) { 'the profile names none' } else { 'there is no profile to name them' }) }
    }
    # The sentences for the files a check needs and does not have, and the names of every file it reads that is absent.
    $evidenceGap = {
        param($Check)
        $names = @($Check['evidence'] | ForEach-Object { & $evidenceName $_ } | Where-Object { $_ })
        $optional = @($(if ($Check.Contains('evidenceOptional')) { $Check['evidenceOptional'] }) | ForEach-Object { & $evidenceName $_ } | Where-Object { $_ })
        # A list, filled by a foreach statement: a pipeline or a subexpression would unroll a single group into its file names.
        $groups = [System.Collections.Generic.List[object]]::new()
        if ($Check.Contains('evidenceAnyOf') -and $null -ne $Check['evidenceAnyOf']) { foreach ($g in [object[]]$Check['evidenceAnyOf']) { $groups.Add(@(@($g) | ForEach-Object { & $evidenceName $_ })) } }
        $grouped = @(foreach ($g in $groups) { foreach ($n in $g) { $n } })
        $say = { param([string] $n) if ($n -in $unfinished) { "$n was still being written when the run stopped" } elseif ($n -in $stale) { "$n is left from an earlier attempt and the step that writes it did not write it again" } else { "$n.json was not collected" } }
        $required = @(foreach ($n in $names) { if ($n -notin $optional -and $n -notin $grouped -and -not $present.Contains($n)) { & $say $n } })
        foreach ($g in $groups) { if (@($g | Where-Object { $present.Contains($_) }).Count -eq 0) { $required += "none of $(@($g | ForEach-Object { "$_.json" }) -join ', ') was collected" } }
        # Files it needs that are there but were read in part: a required one, or every member of a group that is
        # there (one whole member is enough, as one present member is).
        $inPart = @(foreach ($n in $names) { if ($n -notin $optional -and $n -notin $grouped -and $partialFiles.ContainsKey($n)) { $n } })
        foreach ($g in $groups) {
            $here = @($g | Where-Object { $present.Contains($_) })
            if ($here.Count -gt 0 -and @($here | Where-Object { -not $partialFiles.ContainsKey($_) }).Count -eq 0) { $inPart += $here }
        }
        @{ required = @($required); absent = @($names | Where-Object { -not $present.Contains($_) }); partial = @($inPart | Select-Object -Unique) }
    }
    # What a file read in part lacks, in the step's own words.
    # The step's message is text the module stored, and is filled in before it goes into a sentence of its own: once
    # its closing dots are off, a folder it was cut inside could not be told from what follows.
    $partialSay = { param([string[]] $Names) @(foreach ($n in $Names) { $p = $partialFiles[$n]; "$n was written by the step '$($p.step)', which then failed: $((Resolve-PostureResumeCommand -Text ([string]$p.why) -Folder $Evidence -Stored).TrimEnd('.', ' '))" }) -join '; ' }

    # The command that collects again into this run (Get-PostureResumeCommand). With no collector named it retries
    # what failed; for a check whose files are all there it names the collectors that write them (the catalog's
    # completion block), since nothing failed for it to retry.
    $resumeAll = Get-PostureResumeCommand -Folder $Evidence
    # A snapshot alone (Export-PostureCaSnapshot) is not a run: Resume-PostureRun refuses a folder with neither run.json
    # nor collection.json, so a file that only a collection writes is not collected "again" into it.
    $snapshotAlone = $present.Contains('policies') -and $present.Contains('metadata') -and -not $present.Contains('collection') -and -not (Test-Path -LiteralPath (Join-Path (Get-PostureRunLayout -Folder $Evidence).logs 'run.json'))
    $completionCollectors = @($(if ($Catalog.Contains('completion')) { $Catalog['completion'] }) | Where-Object { $_ -and $_.Contains('collector') -and $_['collector'] })
    $resumeFor = {
        param($Check)
        $names = @($Check['evidence'] | ForEach-Object { & $evidenceName $_ } | Where-Object { $_ })
        $by = @(foreach ($e in $completionCollectors) {
                foreach ($pattern in @($e['evidence'])) {
                    $pt = [string]$pattern
                    if (@($names | Where-Object { ($pt.EndsWith('-') -and $_.StartsWith($pt, [System.StringComparison]::OrdinalIgnoreCase)) -or $_ -eq $pt }).Count -gt 0) { [string]$e['collector']; break }
                }
            })
        Get-PostureResumeCommand -Collector @($by | Select-Object -Unique) -Folder $Evidence
    }

    # 4. Evaluate.
    $results = foreach ($c in $selected) {
        $id = [string]$c['id']; $d = [string]$c['domain']
        $thresholds = $effective[$id]
        $severity = if ($Baseline.severity -and $Baseline.severity[$id]) { [string]$Baseline.severity[$id] } else { [string]$c['severityDefault'] }
        $result = [ordered]@{
            id = $id; domain = $d; title = [string]$c['title']; status = $null; severity = $severity; reason = $null
            thresholds = $thresholds; observed = $null; affected = @(); affectedCount = 0; affectedListed = 0; evidence = @($c['evidence']); exception = $null
            coveredBy = $null; custom = [bool]$c['custom']; checkedUtc = $AsOf.ToString('o')
            # Set on a pass or a fail that was judged on part of the data: the sentence that says how much.
            judgedOnPart = $null
            # Set on a fail that stands whatever the rows the provider does not know are: the sentence that names them,
            # which the reason carries too. The AI brief writes it whole, apart from the reason it cuts.
            notJudged = $null
            # Set on a no answer whose cause the provider or the engine names, so that the AI brief groups the checks
            # by it without reading the reason: licencesUnknown, unknownReach, asrSettings, mtdConnector, caPolicyState,
            # subscriptionState.
            cause = $null
        }

        # Applicability against the profile: a key the profile knows with no overlap means not applicable.
        $na = $null
        foreach ($k in @($c['applicableWhen'].Keys)) {
            $wanted = @($c['applicableWhen'][$k])
            if ($wanted.Count -eq 0 -or -not $OrgProfile.Contains($k)) { continue }
            $have = @(@($OrgProfile[$k]) | Where-Object { $null -ne $_ -and $_ -ne '' })
            if ($have.Count -eq 0) { continue }
            if (@($wanted | Where-Object { $_ -in $have }).Count -eq 0) { $na = "Profile: $k is $($have -join ', '), check applies to $($wanted -join ', ')."; break }
        }
        if ($na) { $result.status = 'notApplicable'; $result.reason = $na; $result; continue }

        # Third-party coverage.
        $covered = $null
        # The SIEM question is read one way everywhere (Get-PostureSiemAnswer): "no" is none, and an answer that names no
        # product (n/a, unknown, a dash) covers nothing.
        $siemCovers = (Get-PostureSiemAnswer -OrgProfile $OrgProfile).state -in 'sentinel', 'other'
        foreach ($cb in @($c['coveredBy'])) {
            $cat, $vendor = ([string]$cb).Split(':', 2)
            if ($cat -eq 'siem' -and -not $siemCovers) { continue }
            if ($OrgProfile.thirdParty -and $OrgProfile.thirdParty.Contains($cat)) {
                $have = [string]$OrgProfile.thirdParty[$cat]
                if ($have -and $have -ne 'none' -and ($vendor -eq '*' -or $vendor -eq $have)) { $covered = "$cat`:$have"; break }
            }
        }
        if ($covered) { $result.status = 'coveredBy'; $result.coveredBy = $covered; $result.reason = "Covered by $($covered.Split(':')[1]) per the profile; verify there."; $result; continue }

        # License gate: not applicable when the tenant's licences are known and none the check names is held.
        $needs = @($c['license'] | Where-Object { $_ })
        if ($null -ne $heldLicences -and $needs.Count -gt 0 -and @($needs | Where-Object { $_ -in $heldLicences -or $_ -in $unshowable }).Count -eq 0) {
            $result.status = 'notApplicable'; $result.reason = "Requires $($needs -join ' or ')."; $result; continue
        }
        $df = $domainFacts[$d]
        # Licences not known and the check needs one: no answer, since its facts could fail or read empty only for want
        # of the licence. A provider that could not run keeps its own reason, and one that sees the feature is not held
        # (notLicensed, below) keeps its answer.
        if ($null -ne $licencesUnknown -and $needs.Count -gt 0 -and $df -and $df['available'] -and -not ($df.Contains('notLicensed') -and $df['notLicensed'] -and $df['notLicensed'].Contains($id))) {
            $skuSays = $(if ($null -ne $licencesUnknown.subscriptions) { $licencesUnknown.subscriptions } else { & $partialSay @('01-subscribed-skus') })
            $result.status = 'notEvaluated'
            # A snapshot on its own is taken again, not resumed: Export-PostureCaSnapshot reads the subscription list too.
            $again = $(if (-not $licencesUnknown.retry) { '' } elseif ($snapshotAlone) { ', or take the snapshot again (Export-PostureCaSnapshot), which reads the subscription list too' } else { ", or collect again: $resumeAll" })
            $result.reason = "Licences not known: this check needs $($needs -join ' or '), and $skuSays, and $($licencesUnknown.profile). Name the tenant's licences in the profile (New-PostureProfile -Licenses)$again."
            $result.cause = 'licencesUnknown'
            $result; continue
        }

        # Facts.
        if (-not $df -or -not $df['available']) { $result.status = 'notEvaluated'; $result.reason = $(if ($df) { [string]$df['reason'] } else { 'No facts for this domain.' }); $result; continue }
        # The rows the provider does not know (alternatives) bear on the checks it names in alternatives.checks, and on
        # every check of the domain when it names none.
        $alt = $(if ($df.Contains('alternatives') -and $df['alternatives'] -and (-not $df['alternatives'].Contains('checks') -or @($df['alternatives']['checks']) -contains $id)) { $df['alternatives'] } else { $null })
        # Of the unknown rows, those that bear on this check (alternatives.sources), and the sentences that name them.
        if ($alt -and $alt.Contains('sources') -and $alt['sources'] -and $alt.Contains('describe') -and $alt['describe'] -is [scriptblock]) {
            $bearing = @(Get-PostureAlternativeSource -Check $c -Facts $df -Sources @($alt['sources']) -Combined @($alt['results']))
            if ($bearing.Count -eq 0) { $alt = $null }
            else {
                $said = & $alt['describe'] $bearing
                $narrowed = @{}; foreach ($k in @($alt.Keys)) { $narrowed[$k] = $alt[$k] }
                $narrowed['reason'] = [string]$said['reason']; $narrowed['notJudged'] = [string]$said['notJudged']
                $alt = $narrowed
            }
        }
        $result.evidence = @(@($c['evidence']) + @($df['evidence']) | Select-Object -Unique)
        # A provider that sees the tenant does not hold what the check needs, whatever the profile lists.
        if ($df.Contains('notLicensed') -and $df['notLicensed'] -and $df['notLicensed'].Contains($id)) {
            $result.status = 'notApplicable'; $result.reason = [string]$df['notLicensed'][$id]; $result; continue
        }
        # A provider may rule a specific check out with a reason (for example: no naming pattern configured).
        if ($df.Contains('notEvaluated') -and $df['notEvaluated'] -and $df['notEvaluated'].Contains($id)) {
            $result.status = 'notEvaluated'; $result.reason = [string]$df['notEvaluated'][$id]
            if ($df.Contains('causes') -and $df['causes'] -and $df['causes'].Contains($id)) { $result.cause = [string]$df['causes'][$id] }
            $result; continue
        }
        # The evidence contract: a file the check needs is not there.
        $gap = & $evidenceGap $c
        if ($gap.required.Count -gt 0) {
            # File names stay as they are written, first letter included.
            $next = $(if ($snapshotAlone) { 'This folder holds a Conditional Access snapshot alone. The check needs a collection run, which takes a snapshot too: Start-PostureRun.' } else { "Run Health says which step failed; $resumeAll collects it again." })
            $result.status = 'notEvaluated'; $result.reason = "Not enough evidence: $($gap.required -join '; '). $next"; $result; continue
        }
        # A file it needs was read in part. Only a check whose findings stand on part of the data goes on.
        $onPart = $null
        if ($gap.partial.Count -gt 0) {
            $onPart = & $partialSay $gap.partial
            if ([string]$(if ($c.Contains('evidencePartial')) { $c['evidencePartial'] }) -ne 'findingsStand') {
                $result.status = 'notEvaluated'; $result.reason = "Read in part: $onPart. Run Health says why; $resumeAll collects it again."; $result; continue
            }
        }
        # A provider may find nothing for a check to judge: not applicable, with its reason. Only on files that are
        # there and whole: "none" in a file that is missing or was read in part is not known to be none.
        if ($gap.partial.Count -eq 0 -and $df.Contains('notApplicable') -and $df['notApplicable'] -and $df['notApplicable'].Contains($id)) {
            # Nothing to judge only because a row the provider does not know was left out is not known to be
            # nothing: it stands only when every alternative finds nothing to judge as well.
            if ($alt) {
                $alsoNone = @(@($alt['results']) | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('notApplicable') -and $_['notApplicable'] -and $_['notApplicable'].Contains($id)) })
                if ($alsoNone.Count -gt 0) { $result.status = 'notEvaluated'; $result.reason = [string]$alt['reason']; $result.cause = $(if ($alt.Contains('cause')) { [string]$alt['cause'] }); $result; continue }
            }
            $result.status = 'notApplicable'; $result.reason = [string]$df['notApplicable'][$id]; $result; continue
        }
        try {
            $passed = Invoke-PostureExpression -Expression ([string]$c['pass']) -Context @{ facts = $df['facts']; thresholds = $thresholds }
        }
        catch {
            # A target nobody set: the expression met a threshold with no value. That is a choice still to make, not
            # data that is missing.
            if ($_.Exception.Message -match '^thresholds\.([A-Za-z0-9_]+) has no value') {
                $key = $Matches[1]
                $labels = $(if ($Catalog.Contains('labels') -and $Catalog['labels'] -and $Catalog['labels']['thresholds']) { $Catalog['labels']['thresholds'] } else { @{} })
                $named = $(if ($labels.Contains($key)) { "the target ($([string]$labels[$key]))" } else { "the target $key" })
                $result.status = 'notEvaluated'
                $result.reason = "No target set: this check compares with $named, which is for the organisation to choose, and neither the profile nor the baseline sets it. Add ""$key"": <your target> under thresholds in profile.json, or under $id in the thresholds of a baseline."
                $result; continue
            }
            # A fact with no value, or not there at all: say which of the check's files are absent, when any is. With
            # every file there the cause is not known here (a property not in a file, a lookup that failed, a run from
            # an older version), so the sentence names none.
            $why = $(if ($gap.absent.Count -gt 0) { " Not collected: $(@($gap.absent | ForEach-Object { "$_.json" }) -join ', ')." } else { " The files this check reads are there, and the value is not known from them. A run collected by an older version of TenantKeep may lack it; $(& $resumeFor $c) collects again." })
            $result.status = 'notEvaluated'; $result.reason = "Data missing: $($_.Exception.Message)$why"; $result; continue
        }
        # A row the provider does not know the kind or state of: the answer stands only when it is the same whatever
        # the row is. An alternative that has no answer of its own (ruled out, or a fact with no value) is not the same.
        if ($alt) {
            $settled = $true
            foreach ($other in @($alt['results'])) {
                $names = { param([string] $Key) $other -is [System.Collections.IDictionary] -and $other.Contains($Key) -and $other[$Key] -and $other[$Key].Contains($id) }
                $answer = $null
                if ($other -is [System.Collections.IDictionary] -and $other['available'] -ne $false -and -not (& $names 'notEvaluated') -and -not (& $names 'notApplicable')) {
                    try { $answer = [bool](Invoke-PostureExpression -Expression ([string]$c['pass']) -Context @{ facts = $other['facts']; thresholds = $thresholds }) }
                    catch { $answer = $null }
                    # A pass the alternative itself says it judged on part of the data is no answer there either.
                    if ($answer -and (& $names 'partial')) { $answer = $null }
                }
                if ($null -eq $answer -or $answer -ne [bool]$passed) { $settled = $false; break }
            }
            if (-not $settled) { $result.status = 'notEvaluated'; $result.reason = [string]$alt['reason']; $result.cause = $(if ($alt.Contains('cause')) { [string]$alt['cause'] }); $result; continue }
        }
        # A fail that stands whatever the odd row is: the row was still not judged, so the reason says so, and an
        # exception for the rows that were judged does not accept it (the row left out could be affected too).
        $notJudged = $null
        if ($alt -and -not $passed) {
            $notJudged = $(if ($alt.Contains('notJudged') -and $alt['notJudged']) { [string]$alt['notJudged'] } else { 'Some rows were not judged: TenantKeep does not know their state. The check fails whichever state they are in.' })
        }

        # The rows the provider kept, and how many there are in all when it kept only the first of them.
        $declared = 0
        if ($c.Contains('affected') -and $c['affected']) {
            $key = ([string]$c['affected']) -replace '^facts\.', ''
            if ($df['affected'].Contains($key)) { $result.affected = @($df['affected'][$key]) }
            if ($df.Contains('affectedCounts') -and $df['affectedCounts'] -and $df['affectedCounts'].Contains($key)) { $declared = [int]$df['affectedCounts'][$key] }
        }
        $listedBefore = @($result.affected).Count
        # Affected objects the provider counted and did not list: no exception can be matched against them.
        $unlisted = [Math]::Max(0, $declared - $listedBefore)
        $result.status = if ($passed) { 'pass' } else { 'fail' }
        # A plain reason for the answer (reasons[<id>]): why it is what it is, on data that was read whole. It is
        # the result's reason, first, and Run Health does not list it as judged on part (a pass that carries one is
        # listed under its own heading, since the static page shows a pass by its title only).
        $plain = $(if ($df.Contains('reasons') -and $df['reasons'] -and $df['reasons'].Contains($id)) { [string]$df['reasons'][$id] } else { '' })
        $joined = { param([string[]] $Text) $t = (@($Text | Where-Object { $_ }) -join ' '); $(if ($t) { $t } else { $null }) }
        # Judged on part of the data: the provider says how much (notes[<id>]), and Run Health lists it.
        $part = $(if ($df.Contains('notes') -and $df['notes'] -and $df['notes'].Contains($id)) { [string]$df['notes'][$id] } else { '' })
        $result.reason = & $joined $plain, $part, $notJudged
        $result.judgedOnPart = & $joined $part
        $result.notJudged = $notJudged
        # Judged on part of the data, as the provider declares for this check (partial[<id>] with a note and a
        # noAnswer sentence). What was read and failed is a finding, and says how much was read. What was read and
        # passed is no answer: the part that was not read could hold the gap.
        if ($df.Contains('partial') -and $df['partial'] -and $df['partial'].Contains($id)) {
            $partDeclared = $df['partial'][$id]
            if ($passed) { $result.status = 'notEvaluated'; $result.reason = [string]$partDeclared['noAnswer']; $result.affected = @(); $unlisted = 0; $result.judgedOnPart = $null; $result.cause = $(if ($partDeclared.Contains('cause')) { [string]$partDeclared['cause'] }) }
            else { if (-not $part) { $part = [string]$partDeclared['note'] }; $result.reason = & $joined $plain, $part, $notJudged; $result.judgedOnPart = & $joined $part }
        }
        # Judged on a file read in part, by a check whose findings stand on part of the data: the same rule.
        if ($onPart -and $result.status -eq 'pass') { $result.status = 'notEvaluated'; $result.reason = "No answer yet: nothing failed in what was read, and $onPart. $resumeAll collects it again."; $result.affected = @(); $unlisted = 0; $result.judgedOnPart = $null }
        elseif ($onPart -and $result.status -eq 'fail') { $part = & $joined $part, "Judged on part of the data: $onPart."; $result.reason = & $joined $plain, $part, $notJudged; $result.judgedOnPart = $part }
        # The values the pass expression judged, so the report says what was found in this tenant: scalars as they
        # are, a list as its count.
        $observed = [ordered]@{}
        foreach ($m in [regex]::Matches([string]$c['pass'], 'facts\.([A-Za-z0-9_]+)')) {
            $k = $m.Groups[1].Value
            if ($observed.Contains($k) -or -not $df['facts'].Contains($k)) { continue }
            $val = $df['facts'][$k]
            if ($null -eq $val -or $val -is [string] -or $val -is [bool] -or $val -is [ValueType]) { $observed[$k] = $val }
            elseif ($val -is [System.Collections.IEnumerable] -and $val -isnot [System.Collections.IDictionary]) { $observed[$k] = @($val).Count }
        }
        $result.observed = $observed

        # Exceptions.
        $mine = @($Exception | Where-Object { $_.check -eq $id })
        $active = @($mine | Where-Object { -not $_.expired })
        $expiredOnes = @($mine | Where-Object { $_.expired })
        if ($result.status -eq 'fail' -and $active.Count -gt 0) {
            $checkLevel = @($active | Where-Object { -not $_.object })
            $objectLevel = @($active | Where-Object { $_.object })
            if ($checkLevel.Count -gt 0) {
                $e = $checkLevel[0]
                $result.status = 'acceptedRisk'; $result.exception = $e
                $result.reason = "Accepted risk: $($e.justification) (owner $($e.owner), approver $($e.approver), until $(if ($e.expires) { $e.expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { 'no expiry' }))."
            }
            elseif ($result.affected.Count -gt 0) {
                $names = @($objectLevel | ForEach-Object { $_.object })
                $label = { param($o) if ($o -is [System.Collections.IDictionary]) { [string]$o['name'] } elseif ($o.PSObject.Properties['name']) { [string]$o.name } else { [string]$o } }
                $remaining = @($result.affected | Where-Object { (& $label $_) -notin $names })
                $excepted = @($result.affected | Where-Object { (& $label $_) -in $names })
                # A provider that names the checks its unknown rows bear on (alternatives.checks) lists what each of
                # its alternatives affects too: a fail that holds whatever those rows are is accepted when the
                # exceptions cover what every alternative lists as well. Without the list, as before, it is not.
                $coveredEverywhere = $false
                if ($notJudged -and $alt -and $alt.Contains('checks') -and $c.Contains('affected') -and $c['affected']) {
                    $key = ([string]$c['affected']) -replace '^facts\.', ''
                    $coveredEverywhere = $true
                    foreach ($other in @($alt['results'])) {
                        $theirs = @(if ($other -is [System.Collections.IDictionary] -and $other['affected'] -and $other['affected'].Contains($key)) { $other['affected'][$key] })
                        $theirCount = $(if ($other -is [System.Collections.IDictionary] -and $other['affectedCounts'] -and $other['affectedCounts'].Contains($key)) { [int]$other['affectedCounts'][$key] } else { 0 })
                        if (@($theirs | Where-Object { (& $label $_) -notin $names }).Count -gt 0 -or $theirCount -gt $theirs.Count) { $coveredEverywhere = $false }
                    }
                }
                if ($excepted.Count -gt 0) {
                    $result.affected = $remaining
                    if ($remaining.Count -eq 0 -and $unlisted -eq 0 -and (-not $notJudged -or $coveredEverywhere)) {
                        $result.status = 'acceptedRisk'; $result.exception = $objectLevel
                        $result.reason = "Accepted risk for $(Format-PostureCount $excepted.Count 'object' 'objects'): $(@($objectLevel | ForEach-Object { "$($_.object): $($_.justification)" }) -join '; ')."
                    }
                    else { $result.reason = (@($result.reason, "$(Format-PostureCount $excepted.Count 'object' 'objects') accepted by exception; $($remaining.Count + $unlisted) $(if ($remaining.Count + $unlisted -eq 1) { 'remains' } else { 'remain' }).") | Where-Object { $_ }) -join ' ' }
                }
            }
        }
        if ($expiredOnes.Count -gt 0 -and $result.status -ne 'acceptedRisk') {
            $result.reason = (@($result.reason, "$(Format-PostureCount $expiredOnes.Count 'expired exception' 'expired exceptions') ignored.") | Where-Object { $_ }) -join ' '
        }
        # Objects accepted by exception leave the list and the count alike.
        $result.affectedListed = @($result.affected).Count
        $result.affectedCount = $result.affectedListed + $unlisted
        $result
    }

    # A provider's sentences say Resume-PostureRun -Path {run}: it is this run, and the folder is filled in here. Only
    # the literal {run}: the rest of a reason can be a name from the tenant.
    foreach ($x in @($results)) {
        foreach ($k in 'reason', 'judgedOnPart') { if ($x.Contains($k) -and $x[$k] -is [string]) { $x[$k] = Resolve-PostureResumeCommand -Text $x[$k] -Folder $Evidence } }
    }

    $counts = [ordered]@{}
    foreach ($s in 'pass', 'fail', 'notEvaluated', 'notApplicable', 'acceptedRisk', 'coveredBy') { $counts[$s] = @($results | Where-Object { $_.status -eq $s }).Count }

    # Per-domain facts travel with the run so a report can show headline numbers from the same evaluation.
    $domains = [ordered]@{}
    foreach ($d in ($domainFacts.Keys | Sort-Object)) {
        $df = $domainFacts[$d]
        $domains[$d] = [ordered]@{
            available = [bool]$df['available']
            reason    = $(if ($df.Contains('reason')) { Resolve-PostureResumeCommand -Text ([string]$df['reason']) -Folder $Evidence } else { $null })
            facts     = $(if ($df['available']) { $df['facts'] } else { @{} })
            evidence  = @($(if ($df.Contains('evidence')) { $df['evidence'] } else { @() }))
        }
    }

    return [ordered]@{
        catalogVersion = $Catalog.version
        baseline       = $Baseline.name
        profile        = $(if ($OrgProfile.present) { $OrgProfile.path } else { 'none (licences from the subscription list, or not known)' })
        evidence       = $Evidence
        evaluatedUtc   = $AsOf.ToString('o')
        counts         = $counts
        domains        = $domains
        results        = @($results)
    }
}
