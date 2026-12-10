# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureCompletion {
    <#
    .SYNOPSIS
        What an assessment still lacks, as rows someone can act on: each missing piece with how many checks wait for
        it, who can add it, where, the command, and the command that brings it back.
    .DESCRIPTION
        The rows come from the completion block of checks/catalog.json, matched by evidence name, so a new check
        or a new collector adds data there and nothing here or in the renderers. A piece is listed when checks are
        not evaluated because evidence it provides is not in the run:
          - a piece collected elsewhere (Active Directory, the SharePoint admin read, the site permissions
            report), whenever a check waits for its files;
          - one of the module's own collectors, only when it did not run at all (skipped when the run started, not
            finished, or none of its files are there; a file the entry's shared list names, which another step also
            writes, is not one of its files on its own). A step that failed inside a collector that ran is Run
            Health's to explain, and gets one row here that points to it.
        A check that needs a licence the tenant does not hold is not applicable (Invoke-PostureCheckEvaluation)
        and waits for nothing; one an older run left not evaluated for that reason is not counted either.
        {run}, {client} and {imports} in the catalog's commands become this run's paths.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [AllowEmptyCollection()] [object[]] $Result = @(),
        [Parameter(Mandatory)] [string] $Evidence,
        [System.Collections.IDictionary] $Plan,
        [System.Collections.IDictionary] $Collection,
        [AllowEmptyCollection()] [object[]] $Failure = @()
    )

    $entries = @($(if ($Catalog.Contains('completion')) { $Catalog['completion'] }) | Where-Object { $_ })
    if ($entries.Count -eq 0) { return @() }
    $layout = Get-PostureRunLayout -Folder $Evidence
    $present = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @(Get-ChildItem -LiteralPath $layout.evidence -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.json', '.csv' })) { $null = $present.Add($f.BaseName) }
    foreach ($n in @(Get-PostureStaleEvidence -Folder $Evidence)) { $null = $present.Remove($n) }
    $provides = { param([System.Collections.IDictionary] $Entry, [string] $Name) foreach ($pattern in @($Entry['evidence'])) { $p = [string]$pattern; if (($p.EndsWith('-') -and $Name.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)) -or $Name -eq $p) { return $true } }; return $false }
    # The files of an entry in the folder. A file another step also writes (the entry's shared list: Export-PostureCaSnapshot
    # writes 01-subscribed-skus as the Entra collector does) does not show the entry's collector ran, so it counts only
    # beside one that does.
    $filesOf = {
        param([System.Collections.IDictionary] $Entry)
        $shared = @($(if ($Entry.Contains('shared')) { $Entry['shared'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $mine = @($present | Where-Object { & $provides $Entry $_ })
        if (@($mine | Where-Object { $_ -notin $shared }).Count -eq 0) { return @() }
        $mine
    }
    $entryFor = { param([string] $Name) foreach ($e in $entries) { if (& $provides $e $Name) { return $e } } }

    # The files read in part (their step wrote them and then failed): the engine takes a group of evidenceAnyOf as
    # answered only by a member that is there whole, so one of these stands in for no other member.
    $inPart = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name } | Where-Object { $present.Contains($_) }), [System.StringComparer]::OrdinalIgnoreCase)
    # The checks that wait for each piece: not evaluated, not for a licence, and naming a file that is not there.
    $byId = @{}; foreach ($c in @($Catalog.checks)) { $byId[[string]$c['id']] = $c }
    $waiting = @{}
    foreach ($r in $Result) {
        if ([string]$r.status -ne 'notEvaluated' -or [string]$r.reason -match '^Requires ') { continue }
        $check = $byId[[string]$r.id]
        if (-not $check) { continue }
        $optional = @($(if ($check.Contains('evidenceOptional')) { $check['evidenceOptional'] }) | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' })
        # A file in a group of evidenceAnyOf of which another member is here whole: one member is enough for the
        # engine, so the check is not counted against this one only when its reason names one of the check's own files
        # and not this one (ID-088 says it lacks the Entra summary, which Azure would not bring). A reason that names
        # none of them (CL-002 with Graph's SharePoint settings alone: "It needs the SharePoint admin read") still
        # counts, as it did before. A member that is here but read in part stands in for nothing: the check waits for
        # it to be read again or for this one, whatever its reason names. The groups go in a list, filled by a foreach
        # statement, as in the engine: a pipeline or a subexpression would unroll a single group into its file names.
        $groups = [System.Collections.Generic.List[object]]::new()
        if ($check.Contains('evidenceAnyOf') -and $null -ne $check['evidenceAnyOf']) { foreach ($g in [object[]]$check['evidenceAnyOf']) { $groups.Add(@(@($g) | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' })) } }
        $mentioned = @(@($check['evidence']) | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' } | Where-Object { $_ -and [string]$r.reason -match "(?<![\w-])$([regex]::Escape($_))\.(json|csv)\b" })
        foreach ($file in @($check['evidence'])) {
            $name = ([string]$file) -replace '\.(json|csv)$', ''
            if (-not $name -or $name -in $optional -or $present.Contains($name)) { continue }
            $covered = $false
            foreach ($g in $groups) { if ($name -in $g -and @($g | Where-Object { $_ -ne $name -and $present.Contains($_) -and -not $inPart.Contains($_) }).Count -gt 0) { $covered = $true } }
            if ($covered -and $mentioned.Count -gt 0 -and $name -notin $mentioned) { continue }
            $entry = & $entryFor $name
            if (-not $entry) { continue }
            $id = [string]$entry['id']
            if (-not $waiting.ContainsKey($id)) { $waiting[$id] = [System.Collections.Generic.HashSet[string]]::new() }
            $null = $waiting[$id].Add([string]$r.id)
        }
    }

    $client = [string]$(if ($Plan -and $Plan.Contains('client') -and $Plan['client']) { $Plan['client'] })
    $fill = {
        param([string] $Text)
        $Text.Replace('{run}', (ConvertTo-PostureQuotedText -Text ([string]$layout.root))).Replace('{client}', $(if ($client) { ConvertTo-PostureQuotedText -Text $client } else { '<the client folder>' })).Replace('{imports}', $(if ($client) { Join-Path $client 'imports' } else { 'the client folder''s imports folder' }))
    }
    $skipped = $(if ($Plan -and $Plan.Contains('skipped') -and $Plan['skipped'] -is [System.Collections.IDictionary]) { $Plan['skipped'] } else { @{} })
    $finished = @($(try { Get-PostureFinishedCollector -Folder $Evidence -Manifest @($(if ($Collection -and $Collection.Contains('collectors')) { $Collection['collectors'] })) } catch { @() }))

    $rows = [System.Collections.Generic.List[object]]::new()
    $order = 0
    foreach ($e in $entries) {
        $order++
        $id = [string]$e['id']
        $count = $(if ($waiting.ContainsKey($id)) { $waiting[$id].Count } else { 0 })
        $collector = [string]$(if ($e.Contains('collector')) { $e['collector'] })
        $note = ''
        if ($collector) {
            # One of the module's own collectors: a row only when it did not run at all.
            $wasSkipped = $skipped.Contains($collector)
            $anyFile = @(& $filesOf $e).Count -gt 0
            if (-not $wasSkipped -and ($collector -in $finished -or $anyFile)) { continue }
            # A partial or hand-made run can hold files of a collector the plan skipped (the demo holds
            # az-11-m365-backup.json beside a plan that skipped Azure): the note says both, that the plan skipped it and
            # which of its files are in the evidence, as ai-brief.md does. Only files that are whole or read in part
            # are named: one left from an earlier attempt is not in $present. The Azure subscription list read whole
            # is said as read, since the Azure checks stand on it. $inPart, read once above, holds the files read in
            # part that are here, which are the only ones $held can name.
            $held = @(& $filesOf $e | Sort-Object -Culture '')
            $wereRead = $(if ($collector -eq 'Azure' -and 'az-01-subscriptions' -in $held -and -not $inPart.Contains('az-01-subscriptions')) { 'az-01-subscriptions.json is in the evidence and was read' })
            $others = @($held | Where-Object { -not ($wereRead -and $_ -eq 'az-01-subscriptions') })
            $named = @($others | Select-Object -First 5 | ForEach-Object { "$_.$(if (Test-Path -LiteralPath (Join-Path $layout.evidence "$_.json")) { 'json' } else { 'csv' })$(if ($inPart.Contains($_)) { ' (read in part)' })" })
            $list = $(if ($others.Count -gt 5) { "$($named -join ', ') and $($others.Count - 5) more" } elseif ($named.Count -gt 1) { "$($named[0..($named.Count - 2)] -join ', ') and $($named[-1])" } elseif ($named.Count -eq 1) { $named[0] })
            $alsoHeld = $(if ($others.Count -eq 1) { "$list is in the evidence" } elseif ($others.Count -gt 1) { "$list are in the evidence" })
            $yet = $(if ($wereRead -and $alsoHeld) { "$wereRead, and $alsoHeld" } elseif ($wereRead) { $wereRead } else { $alsoHeld })
            $why = $(if ($wasSkipped) { (Resolve-PostureResumeCommand -Text ([string]$skipped[$collector]) -Folder $layout.root -Stored).Trim() })
            # Azure left out because the profile says the tenant has none: the checks wait on that answer, which only
            # the admin can change, so the row says how rather than calling the domain not applicable.
            $profileNone = $wasSkipped -and $collector -eq 'Azure' -and [string]$skipped[$collector] -match '(?i)^\s*(the )?profile says azure: none'
            $afterNone = 'If the tenant has Azure, set azure in the profile to platform or workloads, then run the command here.'
            if ($profileNone -and $yet) { $note = "The run plan says Azure was skipped as the profile says azure: none, yet $yet. $afterNone" }
            elseif ($profileNone) { $note = "Waiting on the profile, which says azure: none, so Azure was not read. $afterNone" }
            elseif ($wasSkipped -and $yet) { $note = "The run plan says $collector was skipped when the run started ($($why.TrimEnd('.'))), yet $yet." }
            elseif ($wasSkipped) { $note = "Skipped when the run started: $why" } elseif ($count -eq 0) { continue } else { $note = 'Not collected in this run.' }
        }
        elseif ($count -eq 0) { continue }
        # checkIds: which checks wait, so a reader that names checks of its own (ai-brief.md) can tell the same checks from
        # the same count.
        $rows.Add([ordered]@{ id = $id; title = [string]$e['title']; checks = $count; checkIds = @($(if ($waiting.ContainsKey($id)) { $waiting[$id] | Sort-Object -Culture '' })); who = [string]$e['who']; where = [string]$e['where']; get = (& $fill ([string]$e['get'])); bring = (& $fill ([string]$(if ($e.Contains('bring')) { $e['bring'] }))); note = $note; order = $order })
    }

    # Steps that failed inside a collector that ran: one row, and Run Health has the detail. Permissions the
    # sign-in does not carry are named, since granting them is the whole of the fix.
    $failed = @($Failure | Where-Object { $_ -and [string]$_['cause'] -in 'permission', 'token', 'throttled', 'network', 'module', 'unknown' })
    if ($failed.Count -gt 0) {
        $granted = @($(if ($Collection -and $Collection.Contains('scopes')) { $Collection['scopes'] }) | ForEach-Object { [string]$_ })
        $missing = @($failed | Where-Object { [string]$_['cause'] -eq 'permission' } | ForEach-Object { @($_['scopes']) } | Where-Object { $_ -and [string]$_ -notin $granted } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        $appOnly = $Collection -and $Collection.Contains('authType') -and (Test-PostureAppOnlySignIn -AuthType ([string]$Collection['authType']))
        $resume = Get-PostureResumeCommand -Folder $layout.root
        $rows.Add([ordered]@{
                id = 'failed-steps'; title = "$($failed.Count) step$(if ($failed.Count -ne 1) { 's' }) that could not be read"; checks = $null
                who = $(if ($missing.Count -gt 0) { 'A Global Administrator, for the permissions; then the admin who ran the assessment' } else { 'The admin who ran the assessment, once Run Health''s advice is followed' })
                where = 'Run Health in this report says what each step needs'
                # The grant script is for the scheduled run's managed identity; an app registration of the
                # organisation's own signing in as itself (AppOnly, EnvironmentVariable) is given the permission on its
                # registration. An application's run is collected again by its own job: the resume command signs a
                # person in (Start-PostureRun, Connect-PostureSession), never as the application.
                get = $(if ($missing.Count -eq 0 -and $appOnly) { 'Start the job again once Run Health''s advice is followed' } elseif ($missing.Count -eq 0) { $resume } elseif ($appOnly -and [string]$Collection['authType'] -eq 'ManagedIdentity') { "Grant the identity $($missing -join ', ') (deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture), then start the job again" } elseif ($appOnly) { "Add $($missing -join ', ') to the app registration the run signs in as, with admin consent, then start the job again" } else { "Consent again so the sign-in carries $($missing -join ', '), then: $resume" })
                bring = 'Nothing to bring back: it collects into the run and rebuilds the report.'
                note = $(if ($missing.Count -gt 0) { "The sign-in does not carry: $($missing -join ', ')." } else { '' }); order = 1000
            })
    }
    return @($rows | Sort-Object { - [int]$_.checks }, { $_.order } | ForEach-Object { $_.Remove('order'); $_ })
}

function Get-PostureSourceStatus {
    <#
    .SYNOPSIS
        Every source an assessment can draw on and where this run stands with each: collected, not collected, or
        not needed here. Run Health shows the rows whether or not anything is missing.
    .DESCRIPTION
        "To complete this assessment" lists a piece only when a check waits for it. A run that lacks nothing then
        says nothing, and a reader cannot tell "not needed for this tenant" from "nobody told me". This lists every
        entry of the completion block of checks/catalog.json, so the rows are data like the rest:
          - not collected, when the completion rows name it (with what they say);
          - collected, when the run holds evidence it provides (how many files, and how many of its steps could not
            be read), other than a file of its shared list alone;
          - not needed here, when neither: no check in this run waits for it. neededBy in the catalog says which
            tenants would need it.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [Parameter(Mandatory)] [string] $Evidence,
        [AllowEmptyCollection()] [object[]] $Completion = @(),
        [AllowEmptyCollection()] [object[]] $Failure = @()
    )

    $entries = @($(if ($Catalog.Contains('completion')) { $Catalog['completion'] }) | Where-Object { $_ })
    if ($entries.Count -eq 0) { return @() }
    $layout = Get-PostureRunLayout -Folder $Evidence
    $present = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @(Get-ChildItem -LiteralPath $layout.evidence -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.json', '.csv' })) { $null = $present.Add($f.BaseName) }
    foreach ($n in @(Get-PostureStaleEvidence -Folder $Evidence)) { $null = $present.Remove($n) }
    $provides = { param([System.Collections.IDictionary] $Entry, [string] $Name) foreach ($pattern in @($Entry['evidence'])) { $p = [string]$pattern; if (($p.EndsWith('-') -and $Name.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)) -or $Name -eq $p) { return $true } }; return $false }
    # The files of an entry in the folder. A file another step also writes (the entry's shared list: Export-PostureCaSnapshot
    # writes 01-subscribed-skus as the Entra collector does) does not show the entry's collector ran, so it counts only
    # beside one that does.
    $filesOf = {
        param([System.Collections.IDictionary] $Entry)
        $shared = @($(if ($Entry.Contains('shared')) { $Entry['shared'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $mine = @($present | Where-Object { & $provides $Entry $_ })
        if (@($mine | Where-Object { $_ -notin $shared }).Count -eq 0) { return @() }
        $mine
    }
    $lacking = @{}; foreach ($row in @($Completion | Where-Object { $_ })) { $lacking[[string]$row['id']] = $row }
    $rank = @{ collected = 0; notCollected = 1; notNeeded = 2 }

    $rows = [System.Collections.Generic.List[object]]::new()
    # The catalog lists what is collected apart from the run first; read the other way round, the run's own domains
    # come first, which is the order a reader looks for them in.
    $order = 0
    for ($i = $entries.Count - 1; $i -ge 0; $i--) {
        $e = $entries[$i]
        $order++
        $id = [string]$e['id']
        $collector = [string]$(if ($e.Contains('collector')) { $e['collector'] })
        $files = @(& $filesOf $e).Count
        $failed = $(if ($collector) { @($Failure | Where-Object { $_ -and [string]$_['collector'] -eq $collector }).Count } else { 0 })
        if ($lacking.ContainsKey($id)) {
            $row = $lacking[$id]
            $waits = [int]$(if ($null -ne $row['checks']) { $row['checks'] } else { 0 })
            $note = ([string]$row['note']).Trim(); if ($note -and $note -notmatch '[.!?]$') { $note += '.' }
            $detail = @($note, $(if ($waits -gt 0) { "$waits check$(if ($waits -ne 1) { 's wait' } else { ' waits' }) for it." }), '"To Complete This Assessment" on the Overview says who can add it and how.' | Where-Object { $_ }) -join ' '
            $state = 'notCollected'
        }
        elseif ($files -gt 0) {
            $detail = "$files file$(if ($files -ne 1) { 's' })." + $(if ($failed -gt 0) { " $failed step$(if ($failed -ne 1) { 's' }) could not be read; the list on this page says why." } else { '' })
            $state = 'collected'
        }
        else {
            $neededBy = [string]$(if ($e.Contains('neededBy')) { $e['neededBy'] })
            $detail = 'No check in this run waits for it.' + $(if ($neededBy) { " Needed by: $neededBy" } else { '' })
            $state = 'notNeeded'
        }
        $rows.Add([ordered]@{ id = $id; title = [string]$e['title']; state = $state; files = $files; detail = $detail; order = $order })
    }
    return @($rows | Sort-Object { $rank[[string]$_.state] }, { $_.order } | ForEach-Object { $_.Remove('order'); $_ })
}

