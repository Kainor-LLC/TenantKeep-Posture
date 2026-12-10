# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The run's journal: logs/journal.jsonl, one line for everything a collection did, in the order it happened. A step
# started, finished or failed; a file was written, with its rows and bytes; a collector finished. It is appended
# under the folder's lock, so the processes that collect into one folder at the same time share it.
#
# What reads it:
#   - Resume-PostureRun: a collector the journal says finished is not collected again, even when the process that
#     ran it died before it wrote collection.json.
#   - The evidence readers: a file left from an earlier attempt, whose step ran again and did not write it, is not
#     read as this attempt's evidence (Get-PostureStaleEvidence).
#   - The check engine: a file a step wrote and then failed is read in part (Get-PosturePartialEvidence), so the
#     checks that need it have no answer, or can only fail where their findings stand on part of the data.
#   - Run Health: what was started and never finished, and what was not attempted.
# A run folder without a journal (made before 2026-11-21, or by a collector run on its own outside
# Invoke-PostureCollection) is read as before: every file in it is taken as it is.
$script:PostureJournalFolder = $null
$script:PostureCurrentStep = $null
$script:PostureStaleCache = @{}
$script:PosturePartialCache = @{}
# Invoke-PostureCollection -StepCompleted: the caller's block, the files written since the last call to it, and
# whether a failure of the block has been said (it is said once).
$script:PostureStepCompleted = $null
$script:PostureStepFiles = [System.Collections.Generic.List[string]]::new()
$script:PostureStepCompletedWarned = $false

function Add-PostureStepFile {
    <#
    .SYNOPSIS
        Notes a finished evidence file for the -StepCompleted block. Does nothing when a collection has none.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [AllowNull()] [string[]] $Path)

    if (-not $script:PostureStepCompleted) { return }
    foreach ($p in @($Path)) { if ($p) { $script:PostureStepFiles.Add($p) } }
}

function Invoke-PostureStepCompleted {
    <#
    .SYNOPSIS
        Calls the block given to Invoke-PostureCollection -StepCompleted with what a step, or a collector, has just
        closed: @{ folder; root; collector; step; state; files; record }.
    .DESCRIPTION
        files are the evidence files finished since -From (their final names, JSON and CSV; never a .part file).
        record are the run's own records as they stand now: the journal, errors.txt and errors.jsonl. The block is
        the caller's: the Automation runbook uploads both lists to the customer's storage, so a job that is started
        again finds what the last one read. The module does nothing with them and sends them nowhere. A block
        that throws never stops the collection; the first failure is a warning.
    .PARAMETER From
        Where in the list of noted files this step began. A step inside another hands over its own files.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [string] $Step = '',
        [Parameter(Mandatory)] [ValidateSet('done', 'failed', 'collector')] [string] $State,
        [int] $From = 0
    )

    if (-not $script:PostureStepCompleted) { return }
    $noted = $script:PostureStepFiles
    $from = [Math]::Min([Math]::Max(0, $From), $noted.Count)
    $closed = @($noted.GetRange($from, $noted.Count - $from) | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $noted.RemoveRange($from, $noted.Count - $from)
    $layout = Get-PostureRunLayout -Folder $Folder
    $record = @((Join-Path $layout.logs 'journal.jsonl'), (Join-Path $layout.errors 'errors.txt'), (Join-Path $layout.errors 'errors.jsonl') | Where-Object { Test-Path -LiteralPath $_ })
    $completed = [ordered]@{ folder = [string]$layout.evidence; root = [string]$layout.root; collector = [string]$script:PostureCurrentCollector; step = $Step; state = $State; files = [string[]]$closed; record = [string[]]$record }
    try { $null = & $script:PostureStepCompleted $completed }
    catch {
        if (-not $script:PostureStepCompletedWarned) { Write-Warning "The -StepCompleted block failed after '$(if ($Step) { $Step } else { $completed.collector })': $((([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim()) The collection carries on, and says this once." }
        $script:PostureStepCompletedWarned = $true
    }
}

function Write-PostureJournal {
    <#
    .SYNOPSIS
        Appends one entry to the run's journal. Does nothing when no collection has opened a journal for the folder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Entry
    )

    if (-not $script:PostureJournalFolder) { return }
    $layout = Get-PostureRunLayout -Folder $Folder
    if ($layout.evidence -ne (Get-PostureRunLayout -Folder $script:PostureJournalFolder).evidence) { return }
    $line = [ordered]@{ timeUtc = [datetime]::UtcNow.ToString('o'); process = $PID }
    foreach ($k in $Entry.get_Keys()) { $line[[string]$k] = $Entry[$k] }
    $text = (ConvertTo-Json -InputObject $line -Compress -Depth 6) + "`n"
    # A journal that cannot be written must never stop the collection it describes, and a line it drops is a step or
    # a file Resume-PostureRun and the evidence readers never hear of. The other process reads the journal outside
    # the lock (every evidence read asks Get-PostureStaleEvidence), and Windows refuses an open that a handle already
    # on the file does not share. So the line is written through a handle that shares reading and writing, and
    # Read-PostureJournal opens the file the same way.
    try {
        Invoke-PostureFolderLock -Folder $Folder -Script {
            $stream = [System.IO.FileStream]::new((Join-Path $layout.logs 'journal.jsonl'), [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            try { $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($text); $stream.Write($bytes, 0, $bytes.Length) }
            finally { $stream.Dispose() }
        }
    }
    catch { Write-Verbose "Journal entry not written: $($_.Exception.Message)" }
}

function Read-PostureJournal {
    <#
    .SYNOPSIS
        The journal's entries in order, each a dictionary. Empty when the run has no journal; a line that does not
        parse (a process killed while writing it) is left out.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [string] $Folder)

    $path = Join-Path (Get-PostureRunLayout -Folder $Folder).logs 'journal.jsonl'
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $entries = [System.Collections.Generic.List[object]]::new()
    # Shared for reading and writing: another process may be appending a line now (see Write-PostureJournal). On
    # Windows an open that does not share writing fails while that process holds the file, and while it is open
    # that process cannot write.
    $reader = [System.IO.StreamReader]::new([System.IO.FileStream]::new($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite), [System.Text.UTF8Encoding]::new($false))
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if (-not $line.Trim()) { continue }
            try { $entries.Add((ConvertFrom-Json -InputObject $line -AsHashtable -Depth 6)) } catch { Write-Verbose 'A journal line did not parse and is left out.' }
        }
    }
    finally { $reader.Dispose() }
    return $entries.ToArray()
}

function Get-PostureJournalState {
    <#
    .SYNOPSIS
        What the journal adds up to: present, the latest state of every step (state, attempt start, cause), the
        collectors that finished, and for every evidence file the step that wrote it last and when in the order.
        A step's attempt and attemptMessage say how its latest attempt ended (started, done, failed, or skipped
        because a step it reads from failed); a skip for an ended sign-in is no attempt and leaves them as they were.
        An attempt that ended "unreached" (this sign-in could not reach the source, nothing was read, and
        Invoke-PostureStep found an earlier read to keep) puts back the attempt before it, done, with what it wrote:
        its files stay current. unreached then holds when that attempt was made, its message and when the kept read
        was made (readUtc); before holds the done attempt a new attempt could fall back on.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Folder)

    $state = @{ present = $false; steps = @{}; collectors = @{}; files = @{} }
    $entries = @(Read-PostureJournal -Folder $Folder)
    if ($entries.Count -eq 0) { return $state }
    $state.present = $true
    for ($i = 0; $i -lt $entries.Count; $i++) {
        $e = $entries[$i]
        switch ([string]$e['kind']) {
            'step' {
                $key = "$([string]$e['collector'])|$([string]$e['step'])"
                if (-not $state.steps.ContainsKey($key)) { $state.steps[$key] = @{ collector = [string]$e['collector']; step = [string]$e['step']; state = $null; started = -1; cause = $null; message = $null; doneUtc = $null; key = $null; attempt = $null; attemptMessage = $null; files = [System.Collections.Generic.List[object]]::new(); before = $null; unreached = $null } }
                $s = $state.steps[$key]
                # A step that was kept (done in an earlier attempt, its files as it left them) is still done, when it was done.
                if ([string]$e['state'] -eq 'kept') { continue }
                # This sign-in could not reach the source and the attempt read nothing: the done attempt before it is
                # put back whole, so its files are not left from an earlier attempt. Without one to put back (a
                # journal edited, or two processes at the step), it is the failure it would otherwise have been.
                if ([string]$e['state'] -eq 'unreached') {
                    $b = $s.before
                    if ($b -and $s.state -eq 'started' -and $s.files.Count -eq 0) {
                        $s.state = 'done'; $s.started = $b.started; $s.doneUtc = $b.doneUtc; $s.key = $b.key; $s.files = $b.files
                        $s.attempt = 'done'; $s.attemptMessage = $null; $s.cause = $null; $s.message = $null
                        $s.unreached = @{ timeUtc = [string]$e['timeUtc']; message = [string]$e['message']; readUtc = $b.doneUtc }
                        continue
                    }
                    $e['state'] = 'failed'
                }
                $wasDone = $s.attempt -eq 'done'
                $s.state = [string]$e['state']
                # A step not attempted because an earlier step it reads from failed is an attempt that wrote
                # nothing: what an attempt before it wrote is left from then, as when a step runs and writes nothing.
                $attempt = $s.state -eq 'started' -or ($s.state -eq 'skipped' -and [string]$e['cause'] -eq 'dependency')
                if ($attempt) {
                    $s.before = $(if ($wasDone) { @{ started = $s.started; doneUtc = $s.doneUtc; key = $s.key; files = $s.files } } else { $null })
                    $s.unreached = $null
                    $s.started = $i; $s.cause = $null; $s.message = $null; $s.doneUtc = $null; $s.key = $null; $s.attempt = $s.state; $s.attemptMessage = $null; $s.files = [System.Collections.Generic.List[object]]::new()
                }
                if ($s.state -in 'failed', 'skipped') { $s.cause = [string]$e['cause']; $s.message = [string]$e['message'] }
                elseif ($s.state -eq 'done') { $s.doneUtc = [string]$e['timeUtc']; $s.key = [string]$e['key'] }
                # How the latest attempt ended, apart from the latest entry: a step skipped because the sign-in had
                # ended was not attempted, and what its last attempt wrote and failed is still read in part.
                if ($s.state -in 'done', 'failed') { $s.attempt = $s.state; $s.attemptMessage = $(if ($s.state -eq 'failed') { [string]$e['message'] }) }
                elseif ($attempt -and $s.state -eq 'skipped') { $s.attemptMessage = [string]$e['message'] }
            }
            'collector' { $state.collectors[[string]$e['collector']] = @{ state = [string]$e['state']; at = $i; timeUtc = [string]$e['timeUtc'] } }
            'file' {
                $state.files[[string]$e['name']] = @{ step = [string]$e['step']; collector = [string]$e['collector']; at = $i; rows = $e['rows']; bytes = $e['bytes'] }
                # Under its step too, for the attempt that is running: what a done step wrote is what must still be there to keep it.
                $owner = "$([string]$e['collector'])|$([string]$e['step'])"
                if ($e['step'] -and $state.steps.ContainsKey($owner)) { $state.steps[$owner].files.Add(@{ name = [string]$e['name']; rows = $e['rows']; bytes = $e['bytes'] }) }
            }
        }
    }
    return $state
}

function Get-PostureFinishedCollector {
    <#
    .SYNOPSIS
        The collectors of a run that finished: the ones its manifest lists and the ones its journal says are done,
        less any the journal says were started again and did not finish.
    .DESCRIPTION
        The manifest keeps a collector from the attempt that first finished it. When a later attempt at the same
        collector stops part way (the process dies, the sign-in ends), the journal's last word on it is "started"
        or "stopped", and it is not finished: the failures the attempt set out to retry were cleared when it began.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Manifest = @()
    )

    $state = Get-PostureJournalState -Folder $Folder
    $done = @($state.collectors.get_Keys() | Where-Object { $state.collectors[$_].state -eq 'done' })
    $unfinished = @($state.collectors.get_Keys() | Where-Object { $state.collectors[$_].state -ne 'done' })
    return [string[]]@(@($Manifest) + $done | Where-Object { $_ -and $_ -notin $unfinished } | ForEach-Object { [string]$_ } | Select-Object -Unique)
}

function Get-PostureCaSnapshotState {
    <#
    .SYNOPSIS
        Where a run's Conditional Access snapshot stands: done, incomplete or stopped.
    .DESCRIPTION
        stopped: the journal's last word on the snapshot is that it started (or stopped), so the process ended in
        it. incomplete: it ran to its end with a read that failed or a group whose members were not read (the
        journal says failed), or one of its seven files is missing. done: the seven files are there and the journal,
        when the run has one that names the snapshot, says it finished. A run from before the journal is judged on
        its files alone. Start-PostureRun takes the snapshot again into a run unless it is done, and
        Resume-PostureRun collects it again when it is stopped, or incomplete for a reason a second attempt can fix.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Folder)

    $evidence = (Get-PostureRunLayout -Folder $Folder).evidence
    $journal = Get-PostureJournalState -Folder $Folder
    $last = $(if ($journal.collectors.ContainsKey('ConditionalAccess')) { [string]$journal.collectors['ConditionalAccess'].state } else { '' })
    if ($last -in 'started', 'stopped') { return 'stopped' }
    $missing = @('policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata' | Where-Object { -not (Test-Path -LiteralPath (Join-Path $evidence "$_.json")) })
    if ($missing.Count -gt 0 -or $last -eq 'failed') { return 'incomplete' }
    return 'done'
}

function Get-PostureKeptStep {
    <#
    .SYNOPSIS
        Whether a long step's earlier result in this run can be kept instead of reading it again: the record of
        what it wrote (files, when it finished), or nothing.
    .DESCRIPTION
        A step is kept when all of this holds:
          - a collection is running into this folder and its journal says the step's latest attempt finished;
          - it finished under the same key (-Key: what the step's result depends on besides the tenant, such as
            who holds a role or how many days count as stale);
          - it finished less than a day ago ($script:PostureKeepHours), so a run never mixes last week's list
            with today's;
          - every file it wrote is still there, the length it was when written.
        Otherwise the step runs again. A run with no journal keeps nothing.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Label,
        [string] $Key = ''
    )

    if (-not $script:PostureJournalFolder) { return $null }
    $layout = Get-PostureRunLayout -Folder $Folder
    if ($layout.evidence -ne (Get-PostureRunLayout -Folder $script:PostureJournalFolder).evidence) { return $null }
    $step = (Get-PostureJournalState -Folder $Folder).steps["$([string]$script:PostureCurrentCollector)|$Label"]
    if (-not $step -or $step.state -ne 'done' -or [string]$step.key -ne $Key -or $step.files.Count -eq 0) { return $null }
    $done = [datetime]::MinValue
    if (-not [datetime]::TryParse([string]$step.doneUtc, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$done)) { return $null }
    if (([datetime]::UtcNow - $done).TotalHours -gt $script:PostureKeepHours) { return $null }
    # The last record of each name: a step may write a file twice.
    $latest = [ordered]@{}
    foreach ($f in $step.files) { $latest[[string]$f.name] = $f }
    foreach ($f in $latest.get_Values()) {
        $item = Get-Item -LiteralPath (Join-Path $layout.evidence "$([string]$f.name).json") -ErrorAction SilentlyContinue
        if (-not $item -or $item.Length -ne [long]$f.bytes) { return $null }
    }
    return @{ step = $Label; doneUtc = $done; files = @($latest.get_Values()) }
}

function Get-PostureEarlierRead {
    <#
    .SYNOPSIS
        The read of a step made earlier in this run that its attempt now running can fall back on: when it finished
        and what it wrote, or nothing.
    .DESCRIPTION
        Asked by Invoke-PostureStep when an attempt fails because this sign-in cannot reach the source at all
        (Test-PostureSignInModeError). There is one to fall back on when all of this holds:
          - a collection is running into this folder, and its journal says the step's attempt before this one
            finished (Get-PostureJournalState, before);
          - the attempt now running has written nothing;
          - every file the earlier attempt wrote is still there, the length it was when written.
        Unlike Get-PostureKeptStep there is no limit on its age: the choice is between that read and no answer, and
        Run Health says when it was made.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Label
    )

    if (-not $script:PostureJournalFolder) { return $null }
    $layout = Get-PostureRunLayout -Folder $Folder
    if ($layout.evidence -ne (Get-PostureRunLayout -Folder $script:PostureJournalFolder).evidence) { return $null }
    $step = (Get-PostureJournalState -Folder $Folder).steps["$([string]$script:PostureCurrentCollector)|$Label"]
    if (-not $step -or $step.state -ne 'started' -or -not $step.before -or $step.files.Count -gt 0) { return $null }
    $done = [datetime]::MinValue
    if (-not [datetime]::TryParse([string]$step.before.doneUtc, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$done)) { return $null }
    $latest = [ordered]@{}
    foreach ($f in $step.before.files) { $latest[[string]$f.name] = $f }
    foreach ($f in $latest.get_Values()) {
        $item = Get-Item -LiteralPath (Join-Path $layout.evidence "$([string]$f.name).json") -ErrorAction SilentlyContinue
        if (-not $item -or $item.Length -ne [long]$f.bytes) { return $null }
    }
    return @{ step = $Label; doneUtc = $done; files = @($latest.get_Values()) }
}

function Get-PostureStaleEvidence {
    <#
    .SYNOPSIS
        The evidence files in the folder that are left from an earlier attempt: names (no extension) whose step ran
        again later and did not write them. Empty for a run with no journal.
    .DESCRIPTION
        A step that ran and failed leaves the file its earlier attempt wrote. Read as it is, that file answers
        today's checks with last week's tenant, or with the tenant before the permission was taken away. A file
        is current when it was written during the latest attempt of its step, whether or not the step then
        finished (a step may write what it could read and then fail on purpose, saying what it could not).
        Cached by the journal's size and time, because every evidence read asks.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Folder)

    $layout = Get-PostureRunLayout -Folder $Folder
    $path = Join-Path $layout.logs 'journal.jsonl'
    $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if (-not $item) { return @() }
    $key = "$($item.FullName)|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)"
    if ($script:PostureStaleCache.ContainsKey($key)) { return $script:PostureStaleCache[$key] }
    $state = Get-PostureJournalState -Folder $Folder
    $stale = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $state.files.get_Keys()) {
        $file = $state.files[$name]
        if (-not $file.step) { continue }
        $step = $state.steps["$($file.collector)|$($file.step)"]
        if ($step -and $step.started -gt $file.at) { $stale.Add(($name -replace '\.(json|csv)$', '')) }
    }
    $result = [string[]]@($stale | Sort-Object -Unique)
    $script:PostureStaleCache.Clear()
    $script:PostureStaleCache[$key] = $result
    return $result
}

function Get-PosturePartialEvidence {
    <#
    .SYNOPSIS
        The evidence files in the folder that hold part of what their step set out to read: one entry for each, with
        name (no extension), collector, step and why (the step's own message). Empty for a run with no journal.
    .DESCRIPTION
        A step that reads many things (the settings of every assigned policy, the plans of every subscription) writes
        what it could read and then fails, saying what it could not. The file is this attempt's evidence, and the
        readers read it, but it is part of the answer: a policy whose settings were refused is not in it. A file is
        read in part when it was written during the latest attempt of its step and that attempt did not finish:
        it failed, or the run stopped before it ended. The journal is the record of both, in that order, so a run
        collected before this function existed reads the same way.

        Invoke-PostureCheckEvaluation makes every check that needs such a file not evaluated with the step's message,
        unless the check says its findings stand on part of the data (evidencePartial "findingsStand" in the
        catalog): then a gap it finds in what was read fails it, and finding none is no answer. Cached by the
        journal's size and time, like Get-PostureStaleEvidence.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [string] $Folder)

    $layout = Get-PostureRunLayout -Folder $Folder
    $path = Join-Path $layout.logs 'journal.jsonl'
    $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if (-not $item) { return @() }
    $key = "$($item.FullName)|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)"
    if ($script:PosturePartialCache.ContainsKey($key)) { return $script:PosturePartialCache[$key] }
    $state = Get-PostureJournalState -Folder $Folder
    $partial = [System.Collections.Generic.List[object]]::new()
    foreach ($name in @($state.files.get_Keys() | Sort-Object)) {
        $file = $state.files[$name]
        if (-not $file.step) { continue }
        $step = $state.steps["$($file.collector)|$($file.step)"]
        # How the attempt that wrote it ended, not the latest entry: a later skip for an ended sign-in leaves it so.
        if (-not $step -or $step.started -gt $file.at -or $step.attempt -notin 'failed', 'started') { continue }
        $why = $(if ($step.attempt -eq 'failed') { $(if ($step.attemptMessage) { [string]$step.attemptMessage } else { 'the step failed' }) } else { 'the run stopped before the step finished' })
        $partial.Add([ordered]@{ name = ($name -replace '\.(json|csv)$', ''); collector = [string]$file.collector; step = [string]$file.step; why = $why })
    }
    $result = $partial.ToArray()
    $script:PosturePartialCache.Clear()
    $script:PosturePartialCache[$key] = $result
    return $result
}
