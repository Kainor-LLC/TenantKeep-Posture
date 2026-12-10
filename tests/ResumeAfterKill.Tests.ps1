# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A run killed part-way and carried on with Resume-PostureRun, end to end. Each run is a real PowerShell process
# started from tests/Fixtures/KilledRunHarness.ps1, which answers every Microsoft call from a made-up tenant (no
# sign-in, no network). The harness stops at a named place in a long list and says so in hung.json; the test kills
# the process there with Stop-Process -Force (SIGKILL on macOS and Linux, TerminateProcess on Windows), so no finally
# block runs. The kill is timed by that signal, never by a wait.
#
# What a resume promises, checked against a run of the same made-up tenant that was never killed:
#   - every collector that finished is kept, and not read again (the calls each process made, by collector);
#   - the collector that was killed is read again, and its files end up whole and the same as the unkilled run's;
#   - no file is left half-written, and none is read as whole before it is;
#   - the dead run's lock does not stop the resume, and a live run's lock stops a second collection;
#   - the manifest, the run plan, the journal and Run Health end as the unkilled run's do, with no failure.
#
# Comparing files: JSON and CSV are compared as data, with every object's keys sorted. Two things are put aside,
# because they differ between any two runs, killed or not: times taken from the clock (ISO 8601 text with a
# fraction of a second: when a file or the run was written, and the fixture's "two hours ago") and the "seconds"
# a collector took. Rows are compared as a set, except in the three long lists, where their order is compared too:
# the fixture's dictionaries come out in a different order in each process, and so do summary rows that tie.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-killed-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Harness = Join-Path $PSScriptRoot 'Fixtures' 'KilledRunHarness.ps1'
    # A time from the run lock, which ConvertFrom-Json may already have made a DateTime. One that cannot be read is
    # the earliest time there is, so no process counts as the one it names.
    function ConvertTo-PostureTestUtc {
        param($Value)
        if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
        $t = [datetime]::MinValue
        if ([datetime]::TryParse([string]$Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { return $t }
        return [datetime]::MinValue
    }
    $script:Pwsh = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    # When Defender's connector was last heard from, the same instant in every process: one read from the clock differs
    # between two processes on either side of midnight UTC, and so would the files that are compared.
    $now = [datetime]::UtcNow
    $script:Heartbeat = [datetime]::new($now.Year, $now.Month, $now.Day, $now.Hour, $now.Minute, $now.Second, [System.DateTimeKind]::Utc).AddHours(-2)
    # The processes this file started, as objects: cleanup asks each whether it has ended, never a bare id.
    $script:Launched = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
    $script:Collectors = 'Intune,Exchange,Purview'
    # The three long lists, whose row order is the tenant's and is compared.
    $script:Ordered = @('09-intune-managed-devices', 'exo-09-mailboxes', 'exo-10-cas-mailboxes')

    # A harness process with its own folder for signals and call logs. The environment is the way in: the second
    # process Start-PostureRun starts inherits it.
    $script:Start = {
        param([string] $Control, [string[]] $Arguments, [string] $Hang = '')
        New-Item -ItemType Directory -Path $Control -Force | Out-Null
        $saved = @{ TKP_KILL_CONTROL = $env:TKP_KILL_CONTROL; TKP_KILL_HANG = $env:TKP_KILL_HANG; TKP_KILL_HOME = $env:TKP_KILL_HOME; TKP_FIXTURE_HEARTBEAT = $env:TKP_FIXTURE_HEARTBEAT }
        $env:TKP_KILL_CONTROL = $Control; $env:TKP_KILL_HANG = $Hang; $env:TKP_KILL_HOME = (Join-Path $script:Root 'home'); $env:TKP_FIXTURE_HEARTBEAT = $script:Heartbeat.ToString('yyyy-MM-ddTHH:mm:ssZ')
        try {
            $quoted = @(@('-NoProfile', '-NonInteractive', '-File', $script:Harness) + $Arguments | ForEach-Object { '"' + ([string]$_) + '"' }) -join ' '
            $p = Start-Process -FilePath $script:Pwsh -ArgumentList $quoted -RedirectStandardOutput (Join-Path $Control 'out.log') -RedirectStandardError (Join-Path $Control 'err.log') -NoNewWindow -PassThru
        }
        finally { foreach ($k in $saved.Keys) { if ($null -eq $saved[$k]) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } else { Set-Item "Env:$k" $saved[$k] } } }
        $script:Launched.Add($p)
        $p
    }
    # resume.json is where a resume's harness writes the error it caught, which neither log holds.
    $script:Log = { param([string] $Control) ConvertTo-PlainText (@('out.log', 'err.log', 'resume.json' | ForEach-Object { $f = Join-Path $Control $_; if (Test-Path -LiteralPath $f) { Get-Content -Raw -LiteralPath $f } }) -join "`n") }
    # Waits for a condition to hold, checking ten times a second. A process that ends first, or a condition that does
    # not hold in five minutes, fails the test with what the process printed. The file takes under a minute on a quiet
    # machine and about three beside the rest of the suite; the limits leave room for a slower runner.
    $script:WaitFor = {
        param([scriptblock] $Condition, [string] $What, [System.Diagnostics.Process] $Process, [string] $Control)
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not (& $Condition)) {
            if ($Process -and $Process.HasExited) { throw "The harness ended (exit $($Process.ExitCode)) before $What.`n$(& $script:Log $Control)" }
            if ($clock.Elapsed.TotalSeconds -gt 300) { throw "Timed out waiting for $What.`n$(& $script:Log $Control)" }
            Start-Sleep -Milliseconds 100
        }
    }
    $script:WaitExit = {
        param([System.Diagnostics.Process] $Process, [string] $Control)
        if (-not $Process.WaitForExit(600000)) { throw "The harness did not finish in ten minutes.`n$(& $script:Log $Control)" }
        $Process.WaitForExit()
        $Process.ExitCode
    }
    # A process this file started, killed hard if it is still running.
    $script:Kill = {
        param([System.Diagnostics.Process] $Process)
        if ($Process.HasExited) { return }
        Stop-Process -InputObject $Process -Force -ErrorAction SilentlyContinue
        $null = $Process.WaitForExit(30000)
    }
    # A process known only by its id, from a file a harness wrote (hung.json, the run lock): the one running under that
    # id when it started no later than -StartedBy, the time the file says or was written. An id the system has since
    # given to another program, or a start time that cannot be read, gives nothing, so nothing else is ever killed.
    $script:Running = {
        param([int] $Id, [datetime] $StartedBy)
        $p = Get-Process -Id $Id -ErrorAction SilentlyContinue
        if (-not $p) { return }
        $started = $(try { $p.StartTime.ToUniversalTime() } catch { $null })
        if ($null -eq $started -or $started -gt $StartedBy.ToUniversalTime().AddSeconds(5)) { return }
        $p
    }
    $script:KillById = {
        param([int] $Id, [datetime] $StartedBy)
        $p = & $script:Running $Id $StartedBy
        if ($p) { & $script:Kill $p }
    }
    # hung.json, with when it was written: the process it names had started by then.
    $script:Hung = {
        param([string] $Control)
        $f = Join-Path $Control 'hung.json'
        if (-not (Test-Path -LiteralPath $f)) { return }
        try { $h = Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable; $h['writtenUtc'] = (Get-Item -LiteralPath $f).LastWriteTimeUtc; $h } catch { $null }
    }
    # Every call the harness answered under -Control, from every process: collector, kind (graph, exo, dns, connect) and target.
    $script:Calls = {
        param([string] $Control)
        @(Get-ChildItem -LiteralPath $Control -Filter 'calls-*.log' -File | ForEach-Object { Get-Content -LiteralPath $_.FullName } | Where-Object { $_ } | ForEach-Object {
                $c, $k, $t = $_ -split "`t", 3
                [pscustomobject]@{ Collector = $c; Kind = $k; Target = $t }
            })
    }
    $script:Journal = { param([string] $Run) InModuleScope TenantKeep.Posture -Parameters @{ Run = $Run } { Get-PostureJournalState -Folder $Run } }
    # Read while other processes write: a read that meets a write (Windows refuses to share a file being appended to)
    # is "not yet", and the next look sees it.
    $script:JournalLine = {
        param([string] $Run, [string] $Kind, [string] $State, [string] $Collector)
        try { @(InModuleScope TenantKeep.Posture -Parameters @{ Run = $Run } { Read-PostureJournal -Folder $Run }) | Where-Object { $_['kind'] -eq $Kind -and $_['state'] -eq $State -and $_['collector'] -eq $Collector } } catch { $null }
    }
    $script:ReadLock = { param([string] $Run) InModuleScope TenantKeep.Posture -Parameters @{ Run = $Run } { Read-PostureRunLockFile -Path (Join-Path $Run 'logs' '.tenantkeep-run.lock') } }

    # A file as data, the same text for the same data (see the top of this file).
    $script:Canonical = {
        param($Value, [bool] $Ordered)
        if ($Value -is [System.Collections.IDictionary]) {
            $out = [ordered]@{}
            foreach ($k in @($Value.get_Keys() | ForEach-Object { [string]$_ } | Sort-Object)) { $out[$k] = $(if ($k -eq 'seconds') { '<seconds>' } else { & $script:Canonical $Value[$k] $Ordered }) }
            return $out
        }
        if ($Value -is [System.Collections.IList]) {
            $items = @(foreach ($i in $Value) { , (& $script:Canonical $i $Ordered) })
            if (-not $Ordered) { $items = @($items | Sort-Object { ConvertTo-Json -InputObject $_ -Depth 30 -Compress }) }
            return , $items
        }
        if ($Value -is [string] -and $Value -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+') { return '<time>' }
        return $Value
    }
    $script:FileData = {
        param([string] $Path)
        $name = [System.IO.Path]::GetFileNameWithoutExtension($Path)
        $ordered = $name -in $script:Ordered
        $data = $(if ($Path.EndsWith('.csv')) { , @(Import-Csv -LiteralPath $Path | ForEach-Object { $row = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $row[$p.Name] = $p.Value }; $row }) }
            else { InModuleScope TenantKeep.Posture -Parameters @{ Text = [System.IO.File]::ReadAllText($Path) } { ConvertFrom-PostureJsonExact -Json $Text } })
        ConvertTo-Json -InputObject (& $script:Canonical $data $ordered) -Depth 30 -Compress
    }
    # The evidence files of two runs that differ: a name in one and not the other, or the same name with other data.
    $script:EvidenceDiff = {
        param([string] $Expected, [string] $Actual)
        $a = @(Get-ChildItem -LiteralPath $Expected -File | ForEach-Object { $_.Name } | Sort-Object)
        $b = @(Get-ChildItem -LiteralPath $Actual -File | ForEach-Object { $_.Name } | Sort-Object)
        @(Compare-Object $a $b | ForEach-Object { "$($_.InputObject) is only in the $(if ($_.SideIndicator -eq '<=') { 'unkilled' } else { 'resumed' }) run" })
        foreach ($n in @($a | Where-Object { $_ -in $b -and $_ -match '\.(json|csv)$' })) {
            if ((& $script:FileData (Join-Path $Expected $n)) -ne (& $script:FileData (Join-Path $Actual $n))) { "$n differs" }
        }
    }
    # Run Health, as the report builds it from the folder.
    $script:RunHealth = {
        param([string] $Run, [string] $Out)
        (New-PostureReport -Evidence $Run -OutputPath $Out -Format Markdown -PassThru 6>$null).Report.runHealth
    }
    $script:Errors = {
        param([string] $Run)
        @('errors.jsonl', 'errors.txt' | ForEach-Object { $f = Join-Path $Run 'errors' $_; if (Test-Path -LiteralPath $f) { Get-Content -LiteralPath $f | Where-Object { $_.Trim() } } })
    }

    # The manifest, the run plan and the journal of a resumed run, against the unkilled run's.
    $script:SameEnd = {
        param([string] $Run, [string] $Resumed)
        $m = Get-Content -Raw -LiteralPath (Join-Path $Run 'evidence' 'collection.json') | ConvertFrom-Json
        $ref = Get-Content -Raw -LiteralPath (Join-Path $script:Reference 'evidence' 'collection.json') | ConvertFrom-Json
        @($m.collectors | Sort-Object) | Should -Be @($ref.collectors | Sort-Object)
        @($m.files) | Should -Be @($ref.files)
        $m.errorCount | Should -Be 0
        $plan = Get-Content -Raw -LiteralPath (Join-Path $Run 'logs' 'run.json') | ConvertFrom-Json
        @($plan.planned) | Should -Be @((Get-Content -Raw -LiteralPath (Join-Path $script:Reference 'logs' 'run.json') | ConvertFrom-Json).planned)
        @($plan.resumes).Count | Should -Be 1
        @($plan.resumes[0].collectors) | Should -Be @($Resumed)
        $j = & $script:Journal $Run; $jr = & $script:Journal $script:Reference
        foreach ($c in @($jr.collectors.get_Keys())) { $j.collectors[$c].state | Should -Be 'done' -Because "$c is done in the unkilled run" }
        @($j.collectors.get_Keys() | Sort-Object) | Should -Be @($jr.collectors.get_Keys() | Sort-Object)
        @($j.steps.get_Values() | Where-Object { $_.state -ne 'done' } | ForEach-Object { "$($_.collector)|$($_.step) $($_.state)" }) | Should -BeNullOrEmpty
        @($j.steps.get_Keys() | Sort-Object) | Should -Be @($jr.steps.get_Keys() | Sort-Object)
        # By name, so a failure says which file one journal has and the other does not.
        @(Compare-Object @($jr.files.get_Keys() | Sort-Object) @($j.files.get_Keys() | Sort-Object) | ForEach-Object { "$($_.InputObject) is only in the $(if ($_.SideIndicator -eq '<=') { 'unkilled' } else { 'resumed' }) run's journal" }) | Should -BeNullOrEmpty
        foreach ($f in @($jr.files.get_Keys())) { $j.files[$f].rows | Should -Be $jr.files[$f].rows -Because "$f has the rows the unkilled run wrote" }
    }
    $script:Healthy = {
        param([string] $Run, [string] $Out)
        $h = & $script:RunHealth $Run $Out
        @($h.notFinished) | Should -BeNullOrEmpty
        @($h.stoppedIn) | Should -BeNullOrEmpty
        @($h.cutShort) | Should -BeNullOrEmpty
        @($h.stale) | Should -BeNullOrEmpty
        @($h.notAttempted) | Should -BeNullOrEmpty
        @($h.failures) | Should -BeNullOrEmpty
    }
    # A copy of a run folder as the kill left it, for the checks of that state: the resume changes the folder.
    $script:Snapshot = {
        param([string] $Run, [string] $Into)
        Copy-Item -LiteralPath $Run -Destination $Into -Recurse -Force
        $Into
    }

    # The three runs start at once, each in folders of its own: the one that is never killed, and two that are.
    $arguments = { param([string] $Name) @('-Mode', 'Run', '-Client', (Join-Path $script:Root "client-$Name"), '-OutRoot', (Join-Path $script:Root "runs-$Name"), '-Name', 'run', '-Collector', $script:Collectors) }
    $refControl = Join-Path $script:Root 'ctl-reference'
    $reference = & $script:Start $refControl (& $arguments 'reference')
    $script:Reference = Join-Path $script:Root 'runs-reference' 'run'
    $controlA = Join-Path $script:Root 'ctl-a-killed'
    $runA = & $script:Start $controlA (& $arguments 'a') -Hang 'exo:Get-EXOMailbox:150'
    $script:RunA = Join-Path $script:Root 'runs-a' 'run'
    $controlB = Join-Path $script:Root 'ctl-b-killed'
    $runB = & $script:Start $controlB (& $arguments 'b') -Hang 'graph:managedDevices:12'
    $script:RunB = Join-Path $script:Root 'runs-b' 'run'

    # A: the second process has handed over 149 mailboxes and waits before the 150th, and the main process has
    # finished Intune and is waiting for it. The whole run is killed, as a stopped job or a closed laptop kills it:
    # the main process first, so it cannot stop the second one itself, then the second.
    & $script:WaitFor { (& $script:Hung $controlA) -and (& $script:JournalLine $script:RunA 'collector' 'done' 'Intune') } 'the second process to stop in the mailbox list' $runA $controlA
    $script:MainA = $runA.Id
    $hungA = & $script:Hung $controlA
    $script:ChildA = [int]$hungA['pid']
    $childProcessA = & $script:Running $script:ChildA $hungA['writtenUtc']
    if (-not $childProcessA) { throw "The second process ($($script:ChildA)) that wrote hung.json is not running.`n$(& $script:Log $controlA)" }
    & $script:Kill $runA
    & $script:Kill $childProcessA
    $script:AliveA = @(@($runA, $childProcessA) | Where-Object { -not $_.HasExited } | ForEach-Object { $_.Id })
    $script:KilledA = & $script:Snapshot $script:RunA (Join-Path $script:Root 'killed-a')
    $script:ResumeControlA = Join-Path $script:Root 'ctl-a-resume'
    $resumeA = & $script:Start $script:ResumeControlA @('-Mode', 'Resume', '-Folder', $script:RunA)

    # B: page 12 of the 14 pages of Intune devices is being asked for, after the cursor of page 10 was saved and page
    # 11 written past it, and the second process has finished Exchange and Purview and ended.
    & $script:WaitFor { (& $script:Hung $controlB) -and (& $script:JournalLine $script:RunB 'collector' 'done' 'Exchange') -and (& $script:JournalLine $script:RunB 'collector' 'done' 'Purview') } 'the main process to stop in the device list' $runB $controlB
    $script:MainB = $runB.Id
    $lockB = & $script:ReadLock $script:RunB
    if (-not $lockB) { throw "The run lock of $($script:RunB) could not be read while the run was alive.`n$(& $script:Log $controlB)" }
    $childB = @($lockB['processes'] | Where-Object { $_ } | ForEach-Object { @{ pid = [int]$_['pid']; started = (ConvertTo-PostureTestUtc $_['startedUtc']) } })
    & $script:WaitFor { @($childB | Where-Object { & $script:Running $_.pid $_.started }).Count -eq 0 } 'the second process to end' $runB $controlB
    # While the run is alive, a second collection into its folder, which its lock must stop before anything changes.
    $script:JournalBeforeRefusal = @(Get-Content -LiteralPath (Join-Path $script:RunB 'logs' 'journal.jsonl')).Count
    $script:RefusedControl = Join-Path $script:Root 'ctl-b-refused'
    $refused = & $script:Start $script:RefusedControl @('-Mode', 'Resume', '-Folder', $script:RunB)
    $script:RefusedExit = & $script:WaitExit $refused $script:RefusedControl
    $script:Refused = Get-Content -Raw -LiteralPath (Join-Path $script:RefusedControl 'resume.json') | ConvertFrom-Json -AsHashtable
    $script:JournalAfterRefusal = @(Get-Content -LiteralPath (Join-Path $script:RunB 'logs' 'journal.jsonl')).Count
    & $script:Kill $runB
    $script:AliveB = -not $runB.HasExited
    $script:KilledB = & $script:Snapshot $script:RunB (Join-Path $script:Root 'killed-b')
    $script:ResumeControlB = Join-Path $script:Root 'ctl-b-resume'
    $resumeB = & $script:Start $script:ResumeControlB @('-Mode', 'Resume', '-Folder', $script:RunB)

    # The resume of A is refused by the run lock if a process of the killed run was still listed when it started:
    # its failure names them, beside the error resume.json holds.
    $aliveNote = $(if ($script:AliveA.Count) { " Processes of run A not exited after the kill: $($script:AliveA -join ', ')." } else { ' Both processes of run A had exited after the kill.' })
    foreach ($run in @(@($reference, $refControl, 'The unkilled run', ''), @($resumeA, $script:ResumeControlA, 'The resume of A', $aliveNote), @($resumeB, $script:ResumeControlB, 'The resume of B', ''))) {
        $exit = & $script:WaitExit $run[0] $run[1]
        if ($exit -ne 0) { throw "$($run[2]) failed (exit $exit).$($run[3])`n$(& $script:Log $run[1])" }
    }
    $script:ResumedA = Get-Content -Raw -LiteralPath (Join-Path $script:ResumeControlA 'resume.json') | ConvertFrom-Json -AsHashtable
    $script:ResumedB = Get-Content -Raw -LiteralPath (Join-Path $script:ResumeControlB 'resume.json') | ConvertFrom-Json -AsHashtable
}

AfterAll {
    # Nothing left running: every process this file started, and any second process one of them started.
    # The second processes are known by id only, from the files; each is killed only if it is still the process the
    # file named (see Running).
    foreach ($p in @($script:Launched)) { & $script:Kill $p }
    foreach ($signal in @(Get-ChildItem -LiteralPath $script:Root -Recurse -Filter 'hung.json' -File -ErrorAction SilentlyContinue)) {
        $h = $(try { Get-Content -Raw -LiteralPath $signal.FullName | ConvertFrom-Json } catch { $null })
        if ($h) { & $script:KillById ([int]$h.pid) $signal.LastWriteTimeUtc }
    }
    foreach ($lock in @(Get-ChildItem -LiteralPath $script:Root -Recurse -Force -Filter '.tenantkeep-run.lock' -File -ErrorAction SilentlyContinue)) {
        $l = $(try { Get-Content -Raw -LiteralPath $lock.FullName | ConvertFrom-Json -AsHashtable } catch { $null })
        foreach ($other in @($(if ($l -and $l.ContainsKey('processes')) { $l['processes'] }))) { if ($other) { & $script:KillById ([int]$other['pid']) (ConvertTo-PostureTestUtc $other['startedUtc']) } }
    }
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'The unkilled run the others are compared with' {
    It 'collected every planned collector with no failure, so a difference after a resume is the resume''s' {
        & $script:Errors $script:Reference | Should -BeNullOrEmpty
        @(Get-ChildItem -LiteralPath (Join-Path $script:Reference 'evidence') -Filter '*.part' -File).Count | Should -Be 0
        $m = Get-Content -Raw -LiteralPath (Join-Path $script:Reference 'evidence' 'collection.json') | ConvertFrom-Json
        @($m.collectors | Sort-Object) | Should -Be @('ConditionalAccess', 'Exchange', 'Intune', 'Purview')
        $connector = Get-Content -Raw -LiteralPath (Join-Path $script:Reference 'evidence' '09-intune-mde-connector.json') | ConvertFrom-Json -AsHashtable
        ConvertTo-PostureTestUtc @($connector)[0].LastHeartbeatDateTime | Should -Be $script:Heartbeat -Because 'every process answers the same heartbeat, whichever side of midnight it runs on'
        @(Get-ChildItem -LiteralPath (Join-Path $script:Root 'ctl-reference') -Filter 'unexpected-*.log' -File).Count | Should -Be 0 -Because 'every request the run made was one the made-up tenant answers'
    }
}

Describe 'A run killed while the second process writes the mailbox list' {
    BeforeAll {
        $script:AfterKillA = @{ Files = @(Get-ChildItem -LiteralPath (Join-Path $script:KilledA 'evidence') -File | ForEach-Object { $_.Name }); Journal = (& $script:Journal $script:KilledA); Lock = (& $script:ReadLock $script:KilledA) }
    }

    Context 'what the kill left' {
        It 'left the mailbox list as a .part file only, never under its final name' {
            $script:AfterKillA.Files | Should -Contain 'exo-09-mailboxes.json.part'
            $script:AfterKillA.Files | Should -Not -Contain 'exo-09-mailboxes.json'
            $script:AfterKillA.Files | Should -Not -Contain 'exo-09-mailboxes.csv'
            $script:AfterKillA.Files | Should -Not -Contain 'exo-10-cas-mailboxes.json' -Because 'the step after it never started'
        }

        It 'left the journal saying the mailbox step and Exchange started and did not finish, and the rest finished' {
            $j = $script:AfterKillA.Journal
            $j.steps['Exchange|Mailboxes'].state | Should -Be 'started'
            $j.collectors['Exchange'].state | Should -Be 'started'
            foreach ($c in 'ConditionalAccess', 'Intune', 'Purview') { $j.collectors[$c].state | Should -Be 'done' -Because "$c finished before the kill" }
        }

        It 'left the lock in place, naming both processes, neither of them running' {
            $script:AfterKillA.Lock | Should -Not -BeNullOrEmpty
            [int]$script:AfterKillA.Lock['pid'] | Should -Be $script:MainA
            @($script:AfterKillA.Lock['processes'] | ForEach-Object { [int]$_['pid'] }) | Should -Contain $script:ChildA
            $script:AliveA | Should -BeNullOrEmpty
        }

        It 'had Run Health say Exchange did not finish, where it stopped and which file was cut short' {
            $h = & $script:RunHealth $script:KilledA (Join-Path $script:Root 'report-a-killed')
            @($h.notFinished) | Should -Be @('Exchange')
            @($h.stoppedIn | ForEach-Object { "$($_.collector)|$($_.step)" }) | Should -Be @('Exchange|Mailboxes')
            @($h.cutShort) | Should -Contain 'exo-09-mailboxes.json.part'
        }
    }

    Context 'the resume' {
        It 'took over the dead run''s lock, said so, and let go of it at the end' {
            $script:ResumedA.error | Should -BeNullOrEmpty
            @($script:ResumedA.warnings | Where-Object { $_ -match "Taking over the run lock left by process $($script:MainA) " -and $_ -match 'no longer running' }).Count | Should -Be 1
            & $script:ReadLock $script:RunA | Should -BeNullOrEmpty
        }

        It 'collected Exchange again and nothing that had finished' {
            @($script:ResumedA.recollected) | Should -Be @('Exchange')
            $calls = & $script:Calls $script:ResumeControlA
            @($calls | Where-Object { $_.Kind -in 'graph', 'exo', 'dns' } | ForEach-Object { $_.Collector } | Sort-Object -Unique) | Should -Be @('Exchange') -Because 'the snapshot, Intune and Purview finished before the kill'
            @($calls | Where-Object { $_.Target -eq 'Get-EXOMailbox' }).Count | Should -Be 1 -Because 'the mailbox list is read again from the start, once'
        }

        It 'ended with the evidence of the run that was never killed' {
            & $script:EvidenceDiff (Join-Path $script:Reference 'evidence') (Join-Path $script:RunA 'evidence') | Should -BeNullOrEmpty
            @(Get-Content -Raw -LiteralPath (Join-Path $script:RunA 'evidence' 'exo-09-mailboxes.json') | ConvertFrom-Json).Count | Should -Be 300
        }

        It 'left no .part file' {
            @(Get-ChildItem -LiteralPath (Join-Path $script:RunA 'evidence') -Filter '*.part' -File).Count | Should -Be 0
        }

        It 'ended with the manifest, run plan and journal of the unkilled run' {
            & $script:SameEnd $script:RunA 'Exchange'
        }

        It 'left Run Health with nothing unfinished and no failure' {
            & $script:Healthy $script:RunA (Join-Path $script:Root 'report-a')
        }

        It 'reports no failure for the kill, then or now' {
            & $script:Errors $script:RunA | Should -BeNullOrEmpty
            Join-Path $script:RunA 'errors' 'errors-previous.jsonl' | Should -Not -Exist -Because 'a killed process writes no failure, so the resume had none to move aside'
        }
    }
}

Describe 'A run killed in the Intune device list, in the main process' {
    BeforeAll {
        $script:AfterKillB = @{
            Files = @(Get-ChildItem -LiteralPath (Join-Path $script:KilledB 'evidence') -File | ForEach-Object { $_.Name }); Journal = (& $script:Journal $script:KilledB); Lock = (& $script:ReadLock $script:KilledB)
            Cursor = $(try { Get-Content -Raw -LiteralPath (Join-Path $script:KilledB 'logs' 'cursor-09-intune-managed-devices.json') | ConvertFrom-Json } catch { $null })
        }
    }

    Context 'while the run was alive' {
        It 'refused a second collection into the folder, naming the process, and changed nothing' {
            $script:RefusedExit | Should -Be 1
            $script:Refused.error | Should -Match "Another collection is writing into .*process $($script:MainB) "
            @(& $script:Calls $script:RefusedControl).Count | Should -Be 0 -Because 'it is refused before it signs in or reads anything'
            $script:JournalAfterRefusal | Should -Be $script:JournalBeforeRefusal
            Join-Path $script:KilledB 'errors' 'errors-previous.jsonl' | Should -Not -Exist
        }
    }

    Context 'what the kill left' {
        It 'left the device list as .part files with a cursor at page 10, never under its final name' {
            $script:AfterKillB.Files | Should -Contain '09-intune-managed-devices.json.part'
            $script:AfterKillB.Files | Should -Contain '09-intune-managed-devices.csv.part'
            $script:AfterKillB.Files | Should -Not -Contain '09-intune-managed-devices.json'
            $script:AfterKillB.Files | Should -Not -Contain '09-intune-managed-devices.csv'
            $script:AfterKillB.Cursor.pages | Should -Be 10
            # Page 11 reached the disk after the cursor: the resume has to cut it off before it carries on.
            $mark = @($script:AfterKillB.Cursor.streams)[0]
            (Get-Item -LiteralPath (Join-Path $script:KilledB 'evidence' '09-intune-managed-devices.json.part')).Length | Should -BeGreaterThan ([long]$mark.jsonBytes)
            (Get-Item -LiteralPath (Join-Path $script:KilledB 'evidence' '09-intune-managed-devices.csv.part')).Length | Should -BeGreaterThan ([long]$mark.csvBytes)
        }

        It 'left the journal saying the device step and Intune started and did not finish' {
            $j = $script:AfterKillB.Journal
            $j.steps['Intune|Intune managed devices'].state | Should -Be 'started'
            $j.collectors['Intune'].state | Should -Be 'started'
            foreach ($c in 'ConditionalAccess', 'Exchange', 'Purview') { $j.collectors[$c].state | Should -Be 'done' -Because "$c finished before the kill" }
        }

        It 'left the lock of a process that is not running' {
            [int]$script:AfterKillB.Lock['pid'] | Should -Be $script:MainB
            $script:AliveB | Should -BeFalse
        }

        It 'had Run Health say Intune did not finish, where it stopped and which files were cut short' {
            $h = & $script:RunHealth $script:KilledB (Join-Path $script:Root 'report-b-killed')
            @($h.notFinished) | Should -Be @('Intune')
            @($h.stoppedIn | ForEach-Object { "$($_.collector)|$($_.step)" }) | Should -Be @('Intune|Intune managed devices')
            @($h.cutShort) | Should -Be @('09-intune-managed-devices.csv.part', '09-intune-managed-devices.json.part')
        }
    }

    Context 'the resume' {
        It 'took over the dead run''s lock and let go of it at the end' {
            $script:ResumedB.error | Should -BeNullOrEmpty
            @($script:ResumedB.warnings | Where-Object { $_ -match "Taking over the run lock left by process $($script:MainB) " }).Count | Should -Be 1
            & $script:ReadLock $script:RunB | Should -BeNullOrEmpty
        }

        It 'collected Intune again and nothing that had finished' {
            @($script:ResumedB.recollected) | Should -Be @('Intune')
            $calls = & $script:Calls $script:ResumeControlB
            @($calls | Where-Object { $_.Kind -in 'graph', 'exo', 'dns' } | ForEach-Object { $_.Collector } | Sort-Object -Unique) | Should -Be @('Intune') -Because 'the snapshot, Exchange and Purview finished before the kill'
        }

        It 'carried the device list on from its cursor, asking for pages 11 to 14 only' {
            $pages = @(& $script:Calls $script:ResumeControlB | Where-Object { $_.Target -like 'deviceManagement/managedDevices`?*' } | ForEach-Object { if ($_.Target -match 'skiptoken=page(\d+)') { [int]$Matches[1] } else { 1 } })
            $pages | Should -Be @(11..14)
        }

        It 'ended with the evidence of the run that was never killed' {
            & $script:EvidenceDiff (Join-Path $script:Reference 'evidence') (Join-Path $script:RunB 'evidence') | Should -BeNullOrEmpty
            @(Get-Content -Raw -LiteralPath (Join-Path $script:RunB 'evidence' '09-intune-managed-devices.json') | ConvertFrom-Json).Count | Should -Be 56
            @(Import-Csv -LiteralPath (Join-Path $script:RunB 'evidence' '09-intune-managed-devices.csv')).Count | Should -Be 56
        }

        It 'left no .part file and no cursor' {
            @(Get-ChildItem -LiteralPath (Join-Path $script:RunB 'evidence') -Filter '*.part' -File).Count | Should -Be 0
            Join-Path $script:RunB 'logs' 'cursor-09-intune-managed-devices.json' | Should -Not -Exist
        }

        It 'ended with the manifest, run plan and journal of the unkilled run' {
            & $script:SameEnd $script:RunB 'Intune'
        }

        It 'left Run Health with nothing unfinished and no failure' {
            & $script:Healthy $script:RunB (Join-Path $script:Root 'report-b')
        }

        It 'reports no failure for the kill, then or now' {
            & $script:Errors $script:RunB | Should -BeNullOrEmpty
            Join-Path $script:RunB 'errors' 'errors-previous.jsonl' | Should -Not -Exist
        }
    }
}
