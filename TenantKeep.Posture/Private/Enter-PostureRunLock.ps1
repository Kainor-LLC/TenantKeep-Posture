# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# One collection per run folder. Two collections into one folder at the same time can break the rule that evidence
# is written whole: the second opens a list the first is still writing, deletes the first one's .part file, and the
# first then renames the second one's half-written list into the final name. The run lock prevents that.
#
# The lock is logs/.tenantkeep-run.lock in the run folder (the folder itself for a one-folder run): JSON with an id,
# the process id, the machine, the command, when it was taken, the second process Start-PostureRun starts (its id and
# start time, under processes) and a heartbeat refreshed every minute while the collection runs. A second collection
# refuses while the lock is live:
#   - from this machine: the process that took it, or its second process, is running and started no later than the
#     lock said (a process id the system has since given to another program is not the lock's, and a process that
#     has ended but is still listed until its parent collects it, a zombie on macOS and Linux, is not running); when
#     a start time cannot be read, the heartbeat decides. A lock that names this very process but that this process
#     does not hold was left by an earlier command in this session, and is not live;
#   - from another machine (a shared folder): its heartbeat is less than ten minutes old.
# A lock that is not live (the process was killed, the machine went away) is taken over with a warning. -Force takes a
# live one over, with a warning. The lock is removed when the collection ends, whether it finished or failed.
#
# This is not the folder lock in Invoke-PostureFolderLock.ps1, which keeps two writes of one shared file (errors.txt,
# collection.json) from interleaving while Start-PostureRun's two processes collect into one run. Those two
# processes are one run: the second is handed the lock's id and joins it.

# The run locks this process holds, by path: id, depth (an entry point called by another that holds it), the
# heartbeat (its job and the signal that ends it), and whether it was joined (the second process of a run, which
# neither refreshes nor removes it).
$script:PostureRunLocks = @{}
# The lock id a second process of the same run is handed by Start-PostureRun (Invoke-PostureChildCollection).
$script:PostureRunLockJoin = $null
# How often the heartbeat is refreshed, and how old it is when a lock no process on this machine answers for is stale.
$script:PostureRunLockHeartbeatSeconds = 60
$script:PostureRunLockStaleMinutes = 10

function Write-PostureRunLockFile {
    <#
    .SYNOPSIS
        Writes the lock through a temporary file and a rename, so the lock is never half written. With -NoClobber the
        rename fails when a lock is there already, which is what makes taking it a single step. Returns whether it
        was written.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Lock,
        [switch] $NoClobber
    )

    $ErrorActionPreference = 'Stop'
    $tmp = "$Path.tmp-$([guid]::NewGuid().ToString('n'))"
    try {
        [System.IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Lock), [System.Text.UTF8Encoding]::new($false))
        for ($attempt = 1; ; $attempt++) {
            try { [System.IO.File]::Move($tmp, $Path, (-not $NoClobber)); return $true }
            catch [System.IO.IOException], [System.UnauthorizedAccessException] {
                if ($NoClobber -and (Test-Path -LiteralPath $Path)) { return $false }
                # Windows refuses to replace a file another process has open for reading this moment.
                if ($attempt -ge 10) { throw }
                Start-Sleep -Milliseconds 50
            }
        }
    }
    finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }
}

function Read-PostureRunLockFile {
    <#
    .SYNOPSIS
        The lock as a dictionary, or $null when there is none or it cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    # Read again after a pause before giving up: on Windows a read can meet the heartbeat replacing the file.
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        if ($attempt -gt 1) { Start-Sleep -Milliseconds 200 }
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $lock = $(try { [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { $null })
        if ($lock -is [hashtable] -and $lock.ContainsKey('pid') -and $lock.ContainsKey('machine')) { return $lock }
    }
    return $null
}

function Format-PostureRunLockTime {
    <#
    .SYNOPSIS
        A time from the lock as people read it, in UTC, or "an unknown time".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter()] [AllowNull()] [object] $Value)

    $utc = $(try { if ($null -ne $Value -and "$Value") { ConvertTo-PostureUtcDateTime $Value } } catch { $null })
    if ($null -eq $utc) { return 'an unknown time' }
    return "$($utc.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC"
}

# Where Linux lists its processes (Test-PostureProcessZombie). A test points it at a folder of its own.
$script:PostureProcRoot = '/proc'

function Test-PostureProcessZombie {
    <#
    .SYNOPSIS
        Whether a process has ended and is only waiting for its parent to collect it (a zombie, on macOS and Linux).
        The system still lists it, so Get-Process finds it, but it runs nothing and writes nothing; macOS gives no
        start time for it. False on Windows, which has no zombies, and whenever the state cannot be read.
    .DESCRIPTION
        On Linux the state is read from /proc/<pid>/stat. Linux also shows Z there for a process whose main thread
        has ended while its other threads run on (verify: not seen on a live Linux system from here), so Z counts
        only when /proc/<pid>/task lists one thread, the main one; with more, or with no list to read, the process is
        taken as running and its start time and heartbeat decide. Elsewhere ps gives the state. The caller's
        $LASTEXITCODE, which running ps would set, is left as it was.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [int] $ProcessId)

    if ($IsWindows) { return $false }
    # Linux: the state is the field after the command name in /proc/<pid>/stat, which ends at the last ')'
    # (the name may hold one). Z is a zombie, X a process being removed.
    $stat = Join-Path $script:PostureProcRoot "$ProcessId" 'stat'
    if (Test-Path -LiteralPath $stat) {
        $text = $(try { [System.IO.File]::ReadAllText($stat) } catch { '' })
        $close = $text.LastIndexOf(')')
        if ($close -ge 0) {
            $state = $text.Substring($close + 1).TrimStart()
            if ($state -match '^X') { return $true }
            if ($state -notmatch '^Z') { return $false }
            # A Z with threads still listed is a main thread that ended in a process that runs on.
            $threads = @(Get-ChildItem -LiteralPath (Join-Path $script:PostureProcRoot "$ProcessId" 'task') -Directory -ErrorAction SilentlyContinue)
            return ($threads.Count -eq 1)
        }
    }
    # macOS (and a Linux without /proc): ps gives the state letters, a zombie's starting with Z. ps sets
    # $LASTEXITCODE in the caller's session, which is put back as it was.
    $ps = Get-Command -Name ps -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $ps) { return $false }
    # The value, not the variable: the variable is the same object ps then writes to.
    $had = $null -ne (Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue)
    $exit = $(if ($had) { (Get-Variable -Name LASTEXITCODE -Scope Global).Value })
    try { $state = $(try { [string](& $ps.Source -o 'stat=' -p "$ProcessId" 2>$null | Select-Object -First 1) } catch { '' }) }
    finally {
        if ($had) { Set-Variable -Name LASTEXITCODE -Scope Global -Value $exit }
        else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
    }
    # Nothing from ps (no such process) is no state.
    return ("$state".Trim() -like 'Z*')
}

function Test-PostureRunLockProcess {
    <#
    .SYNOPSIS
        Whether a process the lock names is the one it named: alive, gone (not running, or ended and not yet
        collected by its parent), reused (the id now belongs to a process started later) or unknown (its start time
        cannot be read). With the reason, for the warning.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [int] $ProcessId,
        [Parameter()] [AllowNull()] [object] $StartedUtc
    )

    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $process) { return @{ state = 'gone'; reason = 'that process is no longer running' } }
    # A run killed a moment ago can still be listed until its parent collects it. It writes nothing any more, and
    # its last heartbeat is fresh: judged by the heartbeat, its lock would hold for ten minutes after the kill.
    if (Test-PostureProcessZombie -ProcessId $ProcessId) { return @{ state = 'gone'; reason = 'that process is no longer running' } }
    $started = $(try { ConvertTo-PostureUtcDateTime $StartedUtc } catch { $null })
    # Process start times are read from the system with some rounding: a few seconds either way are the same moment.
    $processStart = $(try { $process.StartTime.ToUniversalTime() } catch { $null })
    if ($null -eq $processStart -or $null -eq $started) { return @{ state = 'unknown'; reason = '' } }
    if ($processStart -gt $started.AddSeconds(5)) { return @{ state = 'reused'; reason = "the process now using that id was started at $(Format-PostureRunLockTime $processStart), after the lock was taken" } }
    return @{ state = 'alive'; reason = '' }
}

function Test-PostureRunLockLive {
    <#
    .SYNOPSIS
        Whether a process that holds a lock is still collecting: @{ live; reason }. The reason says why a lock
        that is not live was let go, for the warning. Not asked about a lock this process holds.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [hashtable] $Lock)

    $holderPid = $(try { [int]$Lock['pid'] } catch { 0 })
    if ([string]::Equals([string]$Lock['machine'], [Environment]::MachineName, [System.StringComparison]::OrdinalIgnoreCase) -and $holderPid -gt 0) {
        # This process, which does not hold it (the caller asked the table first): left by an earlier command whose
        # cleanup did not run, or by a run whose second process could not be stopped, which the loop below still asks
        # about. The table is per runspace: a second runspace of this process collecting into the same folder (a
        # thread job) would see its own process id here and take the lock over. Nothing in the module does that.
        $states = [System.Collections.Generic.List[hashtable]]::new()
        if ($holderPid -eq $PID) { $states.Add(@{ state = 'gone'; reason = 'it was left by an earlier command in this PowerShell session' }) }
        else { $states.Add((Test-PostureRunLockProcess -ProcessId $holderPid -StartedUtc $Lock['startedUtc'])) }
        # The second process of the run (Start-PostureRun's Exchange and Purview) keeps the run alive on its own: it
        # can still be writing after the process that took the lock was killed.
        foreach ($other in @($(if ($Lock.ContainsKey('processes')) { $Lock['processes'] }))) {
            if ($other -isnot [System.Collections.IDictionary]) { continue }
            $otherPid = $(try { [int]$other['pid'] } catch { 0 })
            if ($otherPid -gt 0 -and $otherPid -ne $PID) { $states.Add((Test-PostureRunLockProcess -ProcessId $otherPid -StartedUtc $other['startedUtc'])) }
        }
        if (@($states | Where-Object { $_.state -eq 'alive' }).Count -gt 0) { return @{ live = $true; reason = '' } }
        if (@($states | Where-Object { $_.state -eq 'unknown' }).Count -eq 0) {
            $reason = $states[0].reason
            if ($states.Count -gt 1) { $reason += ', and neither is the second process it started' }
            return @{ live = $false; reason = $reason }
        }
        # A start time could not be read (another user's process, on some systems): the heartbeat decides.
    }
    $beat = $(try { ConvertTo-PostureUtcDateTime $Lock['heartbeatUtc'] } catch { $null })
    if ($null -ne $beat -and ([datetime]::UtcNow - $beat).TotalMinutes -lt $script:PostureRunLockStaleMinutes) { return @{ live = $true; reason = '' } }
    return @{ live = $false; reason = "its last heartbeat was at $(Format-PostureRunLockTime $beat), more than $($script:PostureRunLockStaleMinutes) minutes ago" }
}

function Start-PostureRunLockHeartbeat {
    <#
    .SYNOPSIS
        Refreshes the lock's heartbeat on a timer, in a thread of this process, until it is told to end or the lock is
        no longer this one (another process took it with -Force). Returns @{ job; stop } for
        Stop-PostureRunLockHeartbeat, or $null where thread jobs are not available; the lock then holds its first
        heartbeat, and only a collection from another machine reads it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [hashtable] $Lock
    )

    if (-not (Get-Command Start-ThreadJob -ErrorAction SilentlyContinue)) { Write-Verbose 'Start-ThreadJob is not available; the run lock''s heartbeat is not refreshed.'; return $null }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Refresh the run lock''s heartbeat')) { return $null }
    # The thread has none of the module's functions: it reads and writes the file with .NET alone. $Lock is the same
    # synchronized dictionary this process changes (Add-PostureRunLockProcess), so a beat never writes an older copy.
    # It waits on $Stop rather than sleeping, so that it ends of its own accord the moment it is told to: see
    # Stop-PostureRunLockHeartbeat for why the job is never stopped from outside.
    $beat = {
        param([string] $Path, [hashtable] $Lock, [int] $Seconds, [System.Threading.ManualResetEvent] $Stop)
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        while (-not $Stop.WaitOne([timespan]::FromSeconds($Seconds))) {
            try {
                $current = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json -AsHashtable
                if ([string]$current['id'] -ne [string]$Lock['id']) { return }
                $Lock['heartbeatUtc'] = [datetime]::UtcNow.ToString('o')
                $tmp = "$Path.tmp-$([guid]::NewGuid().ToString('n'))"
                [System.IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Lock), $utf8)
                try {
                    # Told to end since the id was read (a write that stalled past Stop-PostureRunLockHeartbeat's
                    # wait): the lock may be removed already, and this beat must not put it back.
                    if ($Stop.WaitOne(0)) { return }
                    [System.IO.File]::Move($tmp, $Path, $true)
                }
                finally { if ([System.IO.File]::Exists($tmp)) { [System.IO.File]::Delete($tmp) } }
            }
            # Not there this moment (another process is taking over a lock and has moved it aside): the next beat looks again.
            catch { Write-Verbose "Heartbeat not written this time: $($_.Exception.Message)" }
        }
    }
    # A heartbeat left in this session by an earlier run (its job was queued, or had not ended when it was told to)
    # has ended since: its job is removed now. A heartbeat still running, another lock's, is left alone.
    Get-Job -Name 'TenantKeep run lock' -ErrorAction SilentlyContinue | Where-Object { $_.State -in 'Completed', 'Failed' } | Remove-Job -Force -ErrorAction SilentlyContinue
    $stop = [System.Threading.ManualResetEvent]::new($false)
    $job = Start-ThreadJob -Name 'TenantKeep run lock' -ScriptBlock $beat -ArgumentList $Path, $Lock, ([Math]::Max(1, $script:PostureRunLockHeartbeatSeconds)), $stop
    return @{ job = $job; stop = $stop }
}

function Stop-PostureRunLockHeartbeat {
    <#
    .SYNOPSIS
        Ends the heartbeat's thread by telling it to end and waiting for it, and removes its job once it has ended.
    .DESCRIPTION
        The job is never stopped with Stop-Job. Stop-Job stops a thread job from threads of PowerShell's own (one
        from the thread pool, and one more it starts for the job's pipeline), and can return before the last of them
        has finished; the Remove-Job that follows disposes the job under them, and the exception that raises in one
        of those threads is unhandled and ends the whole process (exit code 134 on macOS and Linux). A job that has
        ended of its own accord has no such thread left, and removing it is safe. A beat that has not ended within
        the wait (a file system that does not answer), or whose job is still queued behind other thread jobs of this
        session, is left to end by itself and its job is not removed now; the next Start-PostureRunLockHeartbeat
        removes it once it has ended.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter()] [AllowNull()] [hashtable] $Heartbeat)

    if (-not $Heartbeat -or -not $Heartbeat['job']) { return }
    if (-not $PSCmdlet.ShouldProcess([string]$Heartbeat['job'].Name, 'End the run lock''s heartbeat')) { return }
    $job = $Heartbeat['job']
    $null = $Heartbeat['stop'].Set()
    # A job not started yet ends the moment it starts, the signal being set. It is given a second, which a job just
    # started needs; one queued behind other thread jobs of this session (as many as it allows are running) is not
    # waited for longer, and the next Start-PostureRunLockHeartbeat removes it.
    $null = Wait-Job -Job $job -Timeout $(if ([string]$job.State -eq 'NotStarted') { 1 } else { 10 })
    # Stopped is left too: only a stop from outside the module ends it that way, and its threads may still be at work.
    if ($job.State -notin 'Completed', 'Failed') {
        Write-Verbose "The run lock's heartbeat has not ended of its own accord (job $($job.Id), $($job.State)); its job is left in this session."
        return
    }
    Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    $Heartbeat['stop'].Dispose()
}

function Enter-PostureRunLock {
    <#
    .SYNOPSIS
        Takes the run folder's lock before a collection writes into it, or refuses because another process is
        collecting there. Returns the lock's path, for Exit-PostureRunLock.
    .DESCRIPTION
        Called by every entry point that writes evidence into a run folder. An entry point called by another that
        already holds the lock in this process (Start-PostureRun calling Invoke-PostureCollection) shares it. The
        second process of Start-PostureRun's run is handed the lock's id and joins it. A lock that is not live is
        taken over with a warning; a live one refuses unless -Force, which takes it over with a warning. Nothing in
        the folder is written before the lock is taken.
    .PARAMETER Folder
        The run folder or its evidence folder.
    .PARAMETER Command
        The entry point taking the lock, recorded in it and named to whoever is refused.
    .PARAMETER Force
        Take the lock even when another process holds it and is alive.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Command,
        [switch] $Force
    )

    $ErrorActionPreference = 'Stop'
    $layout = Get-PostureRunLayout -Folder $Folder
    $null = New-PosturePrivateFolder -Path $layout.logs -Confirm:$false
    $path = Join-Path $layout.logs '.tenantkeep-run.lock'
    if ($script:PostureRunLocks.ContainsKey($path)) { $script:PostureRunLocks[$path].depth++; return $path }

    $now = [datetime]::UtcNow.ToString('o')
    # Synchronized: the heartbeat thread writes the same dictionary this process adds the second process to.
    $mine = [hashtable]::Synchronized(@{
            id = [guid]::NewGuid().ToString('n'); pid = $PID; machine = [Environment]::MachineName; command = $Command
            startedUtc = $now; heartbeatUtc = $now; moduleVersion = [string]$script:ModuleVersion; processes = @()
        })
    $taken = $false
    for ($attempt = 1; $attempt -le 3 -and -not $taken; $attempt++) {
        if (Write-PostureRunLockFile -Path $path -Lock $mine -NoClobber) { $taken = $true; break }
        $held = Read-PostureRunLockFile -Path $path
        # Removed between the two reads: the holder finished. Try again.
        if (-not $held -and -not (Test-Path -LiteralPath $path)) { continue }
        if ($held -and $script:PostureRunLockJoin -and [string]$held['id'] -eq [string]$script:PostureRunLockJoin) {
            $script:PostureRunLocks[$path] = @{ id = [string]$held['id']; depth = 1; heartbeat = $null; joined = $true; lock = $null }
            return $path
        }
        $who = $(if ($held) { "process $($held['pid']) on $($held['machine']), started $(Format-PostureRunLockTime $held['startedUtc'])$(if ($held['command']) { " by $($held['command'])" })" })
        $warning = $(if (-not $held) { "The run lock $path could not be read; taking it over." })
        if ($held) {
            $state = Test-PostureRunLockLive -Lock $held
            if ($state.live -and -not $Force) {
                throw "Another collection is writing into $($layout.root): $who, last heartbeat $(Format-PostureRunLockTime $held['heartbeatUtc']). A second collection into the same folder can replace a list the first is still writing with a half-written one. Wait for it to finish or stop it. If it is not running any more, run this again with -Force. The lock is $path."
            }
            $warning = $(if ($state.live) { "-Force: collecting into $($layout.root) although $who holds its run lock and looks alive. If it is still collecting, lists either of you writes may be incomplete." } else { "Taking over the run lock left by $who, because $($state.reason). The lock is $path." })
        }
        # Taken over in one step: the lock that was judged is renamed out of the way, which only one process can do,
        # and then this one is written as if there were none. A process that lost the rename, or renamed a newer lock
        # than the one it judged, goes round again and judges what is there now.
        $aside = "$path.old-$([guid]::NewGuid().ToString('n'))"
        $claimed = $false
        try { [System.IO.File]::Move($path, $aside, $false); $claimed = $true }
        catch { Write-Verbose "Another process moved the run lock first: $($_.Exception.Message)" }
        if (-not $claimed) { continue }
        $moved = Read-PostureRunLockFile -Path $aside
        $same = $(if ($held) { $moved -and [string]$moved['id'] -eq [string]$held['id'] } else { -not $moved })
        if (-not $same) {
            # Not the lock that was judged: it goes back, unless yet another has been written meanwhile.
            try { [System.IO.File]::Move($aside, $path, $false) }
            catch {
                # A third process wrote its lock in between: the one moved aside is lost. Said, and not left in logs/.
                Write-Warning "Three collections reached the run lock $path at the same moment, and the lock of $(if ($moved) { "process $($moved['pid']) on $($moved['machine'])" } else { 'another process' }) could not be put back. If that process is still collecting, stop one of them."
                Remove-Item -LiteralPath $aside -Force -ErrorAction SilentlyContinue
            }
            continue
        }
        Remove-Item -LiteralPath $aside -Force -ErrorAction SilentlyContinue
        if (Write-PostureRunLockFile -Path $path -Lock $mine -NoClobber) { Write-Warning $warning; $taken = $true }
    }
    if (-not $taken) { throw "The run lock $path could not be taken; another process keeps writing it. Try again in a minute." }
    $heartbeat = Start-PostureRunLockHeartbeat -Path $path -Lock $mine
    $script:PostureRunLocks[$path] = @{ id = $mine.id; depth = 1; heartbeat = $heartbeat; joined = $false; lock = $mine }
    return $path
}

function Add-PostureRunLockProcess {
    <#
    .SYNOPSIS
        Records in a lock this process holds a second process of the same run (Start-PostureRun's Exchange and
        Purview), so the lock stays live while that process is collecting, even if this one is killed.
    #>
    [CmdletBinding()]
    param(
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $Path,
        [Parameter(Mandatory)] [System.Diagnostics.Process] $Process
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path -or -not $script:PostureRunLocks.ContainsKey($Path)) { return }
    $entry = $script:PostureRunLocks[$Path]
    if ($entry.joined -or -not $entry.lock) { return }
    $processId = $(try { [int]$Process.Id } catch { 0 })
    if ($processId -le 0) { return }
    $started = $(try { $Process.StartTime.ToUniversalTime().ToString('o') } catch { [datetime]::UtcNow.ToString('o') })
    $entry.lock['processes'] = @(@($entry.lock['processes']) + @([ordered]@{ pid = $processId; startedUtc = $started }))
    $null = Write-PostureRunLockFile -Path $Path -Lock $entry.lock
}

function Exit-PostureRunLock {
    <#
    .SYNOPSIS
        Lets go of a run lock Enter-PostureRunLock took: the outermost entry point stops the heartbeat and removes the
        file, when it is still this process's. A joined lock is left for the run that took it. Safe to call with no path.
    .PARAMETER KeepFile
        Let go of the lock in this session at once, whatever the depth, and leave the file: the run's second process,
        which it names, could not be stopped and may still be writing. Every collection, this session's included, then
        judges the file by that process.
    #>
    [CmdletBinding()]
    param(
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $Path,
        [switch] $KeepFile
    )

    if (-not $Path -or -not $script:PostureRunLocks.ContainsKey($Path)) { return }
    $entry = $script:PostureRunLocks[$Path]
    $entry.depth--
    if ($KeepFile) {
        $script:PostureRunLocks.Remove($Path)
        Stop-PostureRunLockHeartbeat -Heartbeat $entry.heartbeat -Confirm:$false
        return
    }
    if ($entry.depth -gt 0) { return }
    $script:PostureRunLocks.Remove($Path)
    Stop-PostureRunLockHeartbeat -Heartbeat $entry.heartbeat -Confirm:$false
    if ($entry.joined) { return }
    $held = Read-PostureRunLockFile -Path $Path
    if ($held -and [string]$held['id'] -eq $entry.id) { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue }
}
