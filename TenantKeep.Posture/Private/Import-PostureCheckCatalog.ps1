# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Import-PostureCheckCatalog {
    <#
    .SYNOPSIS
        Loads and validates the check catalog: every checks/*.json plus optional custom check folders.
    .DESCRIPTION
        Each file holds { "domain": "ca", "checks": [ ... ] }. Every check must carry the fields docs/conventions.md lists;
        a bad check fails the load with the file, id and missing field named, so a broken catalog never ships.
        catalog.json in the folder gives the catalog version, chains.json the control chains
        (Import-PostureControlChain), facts.json the plain labels for facts and thresholds (returned as labels) and
        attack.json the MITRE ATT&CK techniques the checks name, with names and tactics (returned as attack, generated
        by build.ps1 -Task AttackData); none is a domain file. Custom checks are tagged custom = true.

        remediation is a string or an array of steps. Every check comes back with both: steps (one or more) and
        remediation as one string, so a reader that wants text (CSV, the CA document, the public catalog) never
        sees an array. effort (S, M, L) is optional; category is fix or improve, fix when absent; userImpact is
        what users notice when the fix lands: a level (none, low, medium, high) and a sentence. attack is optional: the
        ATT&CK technique ids (T1078.004) the check helps stop or detect. noAttack is the reason, in a sentence, why a
        check names none; a check has one of the two, never both. Every shipped check has one or the other (a catalog
        test), a custom check needs neither.
        references is optional: other tools' ids for the same setting, by kind. secureScore lists the Microsoft Secure
        Score control ids (BlockLegacyAuthentication) the check overlaps, so the report can say which of Microsoft's
        open actions a check here also judges. scuba lists CISA SCuBA policy ids the check covers beyond the one in
        frameworks.cisa-scuba. checks/references/ holds each public reference's full list (returned as references).
        code is optional: the commands and patterns in the steps or the narrative (Set-OrganizationConfig -X $true,
        _dmarc.<domain>), each word for word, which report.md writes as code and not as escaped text.
        evidencePartial is optional, and its one value is findingsStand: the check's findings stand on part of the
        data (a weak setting seen in a policy that was read), so on a file its step wrote and then failed it can
        still fail, never pass (Invoke-PostureCheckEvaluation).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [string] $Path,
        [string[]] $CustomPath = @()
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path) { $Path = Get-PostureDataFolder -Name 'checks' }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "Check catalog folder not found: $Path" }

    $version = 'unversioned'
    $domainList = [ordered]@{}
    $changes = @()
    $completion = @()
    $versionFile = Join-Path $Path 'catalog.json'
    if (Test-Path -LiteralPath $versionFile) {
        $cj = Get-Content -Raw -LiteralPath $versionFile | ConvertFrom-Json -AsHashtable
        $version = [string]$cj.version
        foreach ($d in @($(if ($cj.Contains('domains')) { $cj['domains'] }))) { $domainList[[string]$d['key']] = [string]$d['label'] }
        # What changed in each catalog version: the checks that can move for a tenant that did not, and why.
        $changes = @($(if ($cj.Contains('changes')) { $cj['changes'] }) | Where-Object { $_ })
        foreach ($entry in $changes) {
            if (-not ($entry -is [System.Collections.IDictionary]) -or -not $entry['version'] -or -not $entry['summary'] -or -not ($entry['checks'] -is [System.Collections.IDictionary])) { throw 'catalog.json: every entry of changes needs a version, a summary and checks (check id to what changed).' }
        }
    }

    # The pieces of an assessment that can be missing from a run, for the report's "To complete this assessment":
    # which evidence each provides (a name, or a prefix ending in a dash), who adds it, where and how.
    if ((Test-Path -LiteralPath $versionFile) -and $cj.Contains('completion')) {
        $completion = @($cj['completion'] | Where-Object { $_ })
        $completionIds = @{}
        foreach ($entry in $completion) {
            if (-not ($entry -is [System.Collections.IDictionary])) { throw 'catalog.json: every entry of completion is an object.' }
            foreach ($field in 'id', 'title', 'who', 'where', 'get') { if (-not $entry.Contains($field) -or -not [string]$entry[$field]) { throw "catalog.json: a completion entry ($([string]$entry['id'])) has no $field." } }
            if (@($entry['evidence'] | Where-Object { $_ }).Count -eq 0) { throw "catalog.json: the completion entry $($entry['id']) names no evidence." }
            # shared: files of this entry that another step also writes (Export-PostureCaSnapshot writes 01-subscribed-skus),
            # so finding one does not show this entry's collector ran (Get-PostureCompletion, Get-PostureSourceStatus).
            foreach ($name in @($(if ($entry.Contains('shared')) { $entry['shared'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })) {
                if (@($entry['evidence'] | Where-Object { $p = [string]$_; ($p.EndsWith('-') -and $name.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)) -or $name -eq $p }).Count -eq 0) { throw "catalog.json: the completion entry $($entry['id']) shares $name, which is not among its evidence." }
            }
            if ($completionIds.ContainsKey([string]$entry['id'])) { throw "catalog.json: two completion entries are called $($entry['id'])." }
            $completionIds[[string]$entry['id']] = $true
        }
    }

    $required = 'id', 'domain', 'title', 'severityDefault', 'license', 'applicableWhen', 'coveredBy', 'thresholds', 'evidence', 'pass', 'remediation', 'learn', 'deepLink', 'narrative', 'frameworks'
    $severities = 'Critical', 'High', 'Medium', 'Low'
    $efforts = 'S', 'M', 'L'
    $categories = 'fix', 'improve'
    $userImpacts = 'none', 'low', 'medium', 'high'
    $referenceKinds = @('secureScore', 'scuba', 'maester', 'zeroTrust')
    $checks = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $files = @()

    # Listed as the integrity check lists (Get-PostureFolderFile, TenantKeep.Posture.psm1), so a sibling folder whose
    # name differs only in case is never read instead. Hidden and dot-named files are never read as catalog files
    # (Test-PostureLoadableFile): the integrity check counts them, and on Windows a leading dot does not hide a file.
    $load = {
        param([string] $Folder, [bool] $Custom)
        foreach ($file in (Get-PostureFolderFile -Path $Folder -Filter '*.json' | Sort-Object -Property Name -Culture ([cultureinfo]::InvariantCulture) | Where-Object { (Test-PostureLoadableFile -File $_) -and $_.Name -notin 'attack.json', 'catalog.json', 'chains.json', 'facts.json', 'journeys.json', 'layers.json', 'outcomes.json', 'projects.json' })) {
            $doc = Get-Content -Raw -LiteralPath $file.FullName | ConvertFrom-Json -AsHashtable -Depth 20
            $domain = [string](Get-PostureValue $doc 'domain')
            $list = if ($doc -is [System.Collections.IDictionary]) { @($doc['checks']) } else { @($doc) }
            foreach ($c in $list) {
                if (-not ($c -is [System.Collections.IDictionary])) { throw "$($file.Name): a check is not an object." }
                $missing = @($required | Where-Object { -not $c.Contains($_) })
                if ($missing.Count -gt 0) { throw "$($file.Name): check '$(Get-PostureValue $c 'id')' is missing: $($missing -join ', ')" }
                if (-not $c['domain'] -and $domain) { $c['domain'] = $domain }
                if ([string]$c['severityDefault'] -notin $severities) { throw "$($file.Name): check '$($c['id'])' has severityDefault '$($c['severityDefault'])'; expected $($severities -join ', ')" }
                if ([string]::IsNullOrWhiteSpace([string]$c['pass'])) { throw "$($file.Name): check '$($c['id'])' has an empty pass expression" }
                if ($c['id'] -notmatch '^[A-Z]{2,6}-\d{3}$') { throw "$($file.Name): check id '$($c['id'])' must look like CA-001" }
                $steps = @($c['remediation'] | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
                if ($steps.Count -eq 0) { throw "$($file.Name): check '$($c['id'])' has no remediation" }
                $c['steps'] = $steps
                $c['remediation'] = $steps -join ' '
                if ($c.Contains('code')) {
                    $badCode = @(@($c['code']) | Where-Object { -not ($_ -is [string]) -or -not $_ -or $_ -match '[`\r\n]' -or (-not $c['remediation'].Contains($_) -and -not ([string]$c['narrative']).Contains($_)) })
                    if (-not ($c['code'] -is [array]) -or $badCode.Count) { throw "$($file.Name): check '$($c['id'])' code must be a list of commands or patterns as they stand in its remediation or narrative, with no backtick or line break ($($badCode -join ', '))" }
                }
                # The evidence contract (Invoke-PostureCheckEvaluation): evidenceOptional and evidenceAnyOf only name files the evidence list has.
                $evidenceNames = @($c['evidence'] | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' })
                foreach ($n in @($(if ($c.Contains('evidenceOptional')) { $c['evidenceOptional'] }))) { if ((([string]$n) -replace '\.(json|csv)$', '') -notin $evidenceNames) { throw "$($file.Name): check '$($c['id'])' lists '$n' in evidenceOptional but not in evidence" } }
                # Read without a subexpression: one group in the list would be unrolled into its file names.
                $anyOf = @(); if ($c.Contains('evidenceAnyOf') -and $null -ne $c['evidenceAnyOf']) { $anyOf = [object[]]$c['evidenceAnyOf'] }
                foreach ($g in $anyOf) {
                    if (@($g).Count -lt 2) { throw "$($file.Name): check '$($c['id'])' has an evidenceAnyOf group with fewer than two files" }
                    foreach ($n in @($g)) { if ((([string]$n) -replace '\.(json|csv)$', '') -notin $evidenceNames) { throw "$($file.Name): check '$($c['id'])' lists '$n' in evidenceAnyOf but not in evidence" } }
                }
                # On a file its step wrote and then failed: findingsStand is the one value, a check that can then fail and never pass.
                if ($c.Contains('evidencePartial') -and -not ($c['evidencePartial'] -is [string] -and $c['evidencePartial'] -ceq 'findingsStand')) { throw "$($file.Name): check '$($c['id'])' has evidencePartial '$($c['evidencePartial'])'; the one value is findingsStand (what it finds in part of the data stands: it can fail, never pass)" }
                if ($c.Contains('effort') -and [string]$c['effort'] -notin $efforts) { throw "$($file.Name): check '$($c['id'])' has effort '$($c['effort'])'; expected $($efforts -join ', ')" }
                if ($c.Contains('impact')) { throw "$($file.Name): check '$($c['id'])' has impact, which became userImpact (level and text) on 2026-11-20" }
                if ($c.Contains('userImpact')) {
                    $ui = $c['userImpact']
                    if (-not ($ui -is [System.Collections.IDictionary]) -or [string]$ui['level'] -notin $userImpacts -or [string]::IsNullOrWhiteSpace([string]$ui['text'])) { throw "$($file.Name): check '$($c['id'])' userImpact needs a level ($($userImpacts -join ', ')) and text" }
                }
                if ($c.Contains('attack')) {
                    $bad = @(@($c['attack']) | Where-Object { -not ($_ -is [string]) -or $_ -notmatch '^T\d{4}(\.\d{3})?$' })
                    if (-not ($c['attack'] -is [array]) -or $bad.Count) { throw "$($file.Name): check '$($c['id'])' attack must be a list of ATT&CK technique ids like T1078.004" }
                }
                if ($c.Contains('noAttack')) {
                    if (-not ($c['noAttack'] -is [string]) -or [string]::IsNullOrWhiteSpace($c['noAttack'])) { throw "$($file.Name): check '$($c['id'])' noAttack must be text: why the check names no ATT&CK technique" }
                    if ($c.Contains('attack')) { throw "$($file.Name): check '$($c['id'])' has both attack and noAttack; a check names techniques or says why it names none" }
                }
                if ($c.Contains('references')) {
                    # Other tools' ids for the same setting. secureScore: Microsoft Secure Score control ids. scuba: CISA SCuBA
                    # policy ids beyond the one in frameworks.cisa-scuba.
                    $refs = $c['references']
                    if (-not ($refs -is [System.Collections.IDictionary])) { throw "$($file.Name): check '$($c['id'])' references must be an object, for example { `"secureScore`": [`"BlockLegacyAuthentication`"] }" }
                    foreach ($kind in @($refs.get_Keys())) {
                        if ([string]$kind -notin $referenceKinds) { throw "$($file.Name): check '$($c['id'])' references names '$kind'; expected $($referenceKinds -join ', ')" }
                        $badRef = @(@($refs[$kind]) | Where-Object { -not ($_ -is [string]) -or $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{1,79}$' })
                        if (-not ($refs[$kind] -is [array]) -or @($refs[$kind]).Count -eq 0 -or $badRef.Count) { throw "$($file.Name): check '$($c['id'])' references.$kind must be a list of ids" }
                    }
                }
                if (-not $c.Contains('category') -or -not $c['category']) { $c['category'] = 'fix' }
                elseif ([string]$c['category'] -notin $categories) { throw "$($file.Name): check '$($c['id'])' has category '$($c['category'])'; expected $($categories -join ', ')" }
                if ($seen.ContainsKey($c['id'])) { throw "Duplicate check id '$($c['id'])' in $($file.Name) and $($seen[$c['id']])" }
                $seen[$c['id']] = $file.Name
                $c['custom'] = $Custom
                $c['source'] = $file.Name
                $checks.Add($c)
            }
            $files += $file.FullName
        }
    }
    & $load $Path $false
    foreach ($cp in $CustomPath) {
        if (-not (Test-Path -LiteralPath $cp -PathType Container)) { throw "Custom check folder not found: $cp" }
        & $load $cp $true
    }

    $labels = @{ facts = @{}; thresholds = @{} }
    $labelFile = Join-Path $Path 'facts.json'
    if (Test-Path -LiteralPath $labelFile) {
        $doc = Get-Content -Raw -LiteralPath $labelFile | ConvertFrom-Json -AsHashtable
        foreach ($k in 'facts', 'thresholds') { if ($doc[$k]) { $labels[$k] = $doc[$k] } }
    }

    # The ATT&CK techniques by id, in tactic order; a custom check may name one the file lacks and shows the id alone.
    $attack = $null
    $attackFile = Join-Path $Path 'attack.json'
    if (Test-Path -LiteralPath $attackFile) {
        $doc = Get-Content -Raw -LiteralPath $attackFile | ConvertFrom-Json -AsHashtable
        $byId = [ordered]@{}; foreach ($t in @($doc['techniques'])) { $byId[[string]$t['id']] = $t }
        $attack = [ordered]@{ version = [string]$doc['version']; tactics = @($doc['tactics']); techniques = $byId; notice = [string]$doc['notice'] }
    }

    foreach ($entry in $changes) {
        foreach ($k in $entry['checks'].get_Keys()) { if (-not $seen.ContainsKey([string]$k)) { throw "catalog.json: changes for $($entry['version']) names '$k', which is not a check in the catalog." } }
    }

    # The public references the catalog is measured against (checks/references/*.json): every item of each, and the
    # ones no check covers with the reason. Get-PostureReferenceCoverage joins them to the checks.
    $references = [ordered]@{}
    $referenceFolder = Join-Path $Path 'references'
    if (Test-Path -LiteralPath $referenceFolder -PathType Container) {
        foreach ($file in (Get-PostureFolderFile -Path $referenceFolder -Filter '*.json' | Where-Object { Test-PostureLoadableFile -File $_ } | Sort-Object -Property Name -Culture ([cultureinfo]::InvariantCulture))) {
            $doc = Get-Content -Raw -LiteralPath $file.FullName | ConvertFrom-Json -AsHashtable
            $name = [string]$doc['name']
            if (-not $name -or -not ($doc['items'] -is [System.Collections.IDictionary]) -or -not ($doc['checkKeys'] -is [System.Collections.IDictionary])) { throw "references/$($file.Name): needs name, items and checkKeys." }
            if (-not $doc.Contains('notCovered') -or -not $doc['notCovered']) { $doc['notCovered'] = [ordered]@{} }
            $references[$name] = $doc
        }
    }

    return [ordered]@{
        version = $version
        changes = $changes
        references = $references
        completion = $completion
        domains = $domainList
        labels  = $labels
        attack  = $attack
        path    = $Path
        checks  = @($checks | Sort-Object { $_['id'] })
    }
}
