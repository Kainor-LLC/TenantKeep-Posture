# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# One collection per run folder. A second collection into a folder another process is collecting into could delete
# the first one's open .part file and leave its own half-written list to be renamed as whole (the review's C3). The
# run lock (logs/.tenantkeep-run.lock) makes the second refuse while the first is alive.
BeforeAll {
    $script:Psd1 = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1'
    Import-Module $script:Psd1 -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-runlock-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Tid = '66666666-6666-6666-6666-666666666666'

    # A run folder in the layout Start-PostureRun makes: evidence/, errors/, logs/.
    $script:NewRun = {
        param([string] $Name)
        $f = Join-Path $script:Root $Name
        foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $f $p) -Force | Out-Null }
        $f
    }
    $script:LockOf = { param([string] $Run) Join-Path $Run 'logs' '.tenantkeep-run.lock' }
    $script:ReadLock = { param([string] $Run) Get-Content -Raw -LiteralPath (& $script:LockOf $Run) | ConvertFrom-Json -AsHashtable }
    # A lock as another process leaves it: what the file says, written by hand.
    $script:WriteLock = {
        param([string] $Run, [hashtable] $Fields)
        $doc = [ordered]@{ id = [guid]::NewGuid().ToString('n'); pid = 999999; machine = 'OTHER-HOST'; command = 'Start-PostureRun'; startedUtc = [datetime]::UtcNow.AddMinutes(-5).ToString('o'); heartbeatUtc = [datetime]::UtcNow.ToString('o') }
        foreach ($k in $Fields.Keys) { $doc[$k] = $Fields[$k] }
        Set-Content -LiteralPath (& $script:LockOf $Run) -Value ($doc | ConvertTo-Json)
        $doc
    }

    # A second PowerShell process that is collecting into a run folder: the module's own Invoke-PostureCollection,
    # with an Entra collector that says it has started and then takes its time, as a long list does.
    $script:StartHolder = {
        param([string] $Run)
        $marker = Join-Path $Run 'holder-started.txt'
        $q = { param([string] $s) "'" + ($s -replace "'", "''") + "'" }
        $command = @"
`$ErrorActionPreference = 'Stop'
Import-Module $(& $q $script:Psd1) -Force
& (Get-Module TenantKeep.Posture) {
    function script:Assert-PostureGraphScope { [pscustomobject]@{ TenantId = '$script:Tid'; Account = 'reader@contoso.example'; AuthType = 'AppOnly'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
    function script:Invoke-PostureEntraCollection { Set-Content -LiteralPath $(& $q $marker) -Value `$PID; Start-Sleep -Seconds 120 }
    Invoke-PostureCollection -OutputFolder $(& $q (Join-Path $Run 'evidence')) -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue | Out-Null
} *> $(& $q (Join-Path $script:Root "holder-$([guid]::NewGuid().ToString('n')).log"))
"@
        $psi = [System.Diagnostics.ProcessStartInfo]::new([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
        foreach ($a in '-NoProfile', '-NonInteractive', '-Command', $command) { $psi.ArgumentList.Add($a) }
        $psi.UseShellExecute = $false
        $process = [System.Diagnostics.Process]::Start($psi)
        $script:Holders.Add($process)
        $deadline = [datetime]::UtcNow.AddSeconds(60)
        while (-not (Test-Path -LiteralPath $marker) -and -not $process.HasExited -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
        if (-not (Test-Path -LiteralPath $marker)) { throw "The holding process did not start collecting (exited: $($process.HasExited))." }
        $process
    }
    $script:Holders = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
    # A process that does nothing but stay alive, for a lock that names it.
    $script:StartSleeper = {
        $psi = [System.Diagnostics.ProcessStartInfo]::new([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
        foreach ($a in '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 120') { $psi.ArgumentList.Add($a) }
        $psi.UseShellExecute = $false
        $process = [System.Diagnostics.Process]::Start($psi)
        $script:Holders.Add($process)
        $process
    }
    # What a takeover leaves in logs/ besides the lock: nothing.
    $script:LockLeftovers = { param([string] $Run) @(Get-ChildItem -LiteralPath (Join-Path $Run 'logs') -Force -File | Where-Object { $_.Name -like '.tenantkeep-run.lock?*' }) }

    Mock -ModuleName TenantKeep.Posture Assert-PostureGraphScope { [pscustomobject]@{ TenantId = '66666666-6666-6666-6666-666666666666'; Account = 'reader@contoso.example'; AuthType = 'AppOnly'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureEntraCollection { $null }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest { @() }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Write-Host { }
}

AfterAll {
    foreach ($p in $script:Holders) { try { if (-not $p.HasExited) { $p.Kill($true); $null = $p.WaitForExit(10000) } } catch { Write-Verbose "Holder already gone: $($_.Exception.Message)" }; $p.Dispose() }
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Two processes collecting into one run folder' {
    BeforeAll {
        $script:Run = & $script:NewRun 'shared'
        @{ tenantId = $script:Tid; client = $script:Root; planned = @('Entra', 'Exchange'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $script:Run 'logs' 'run.json')
        Set-Content -LiteralPath (Join-Path $script:Run 'errors' 'errors.jsonl') -Value (@{ collector = 'Exchange'; step = 'Mailboxes'; cause = 'network'; message = 'The remote server did not answer.' } | ConvertTo-Json -Compress)
        Set-Content -LiteralPath (Join-Path $script:Run 'errors' 'errors.txt') -Value 'Mailboxes :: The remote server did not answer.'
        $script:Holder = & $script:StartHolder $script:Run
    }

    It 'refuses the second collection while the first is alive, naming the process, its machine and -Force, and collects nothing' {
        { Invoke-PostureCollection -OutputFolder (Join-Path $script:Run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue } |
            Should -Throw "*process $($script:Holder.Id) on $([Environment]::MachineName)*-Force*"
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 0 -Exactly
        (& $script:ReadLock $script:Run)['pid'] | Should -Be $script:Holder.Id -Because 'the first process keeps its lock'
        @(Get-Content -LiteralPath (Join-Path $script:Run 'logs' 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'run' }).Count | Should -Be 1 -Because 'only the first collection recorded a start'
    }

    It 'refuses Resume-PostureRun before it signs in or moves the failures it would retry' {
        Mock -ModuleName TenantKeep.Posture Start-PostureRun { [pscustomobject]@{ Folder = $Folder } }
        $before = Get-Content -Raw -LiteralPath (Join-Path $script:Run 'errors' 'errors.jsonl')
        { Resume-PostureRun -Path $script:Run -Confirm:$false } | Should -Throw "*process $($script:Holder.Id)*"
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 0 -Exactly
        Get-Content -Raw -LiteralPath (Join-Path $script:Run 'errors' 'errors.jsonl') | Should -Be $before
        Join-Path $script:Run 'errors' 'errors-previous.jsonl' | Should -Not -Exist
    }

    It 'refuses the Conditional Access snapshot into the folder before it reads anything' {
        { Export-PostureCaSnapshot -OutputFolder (Join-Path $script:Run 'evidence') } | Should -Throw "*process $($script:Holder.Id)*"
        Should -Invoke Invoke-PostureGraphRequest -ModuleName TenantKeep.Posture -Times 0 -Exactly
    }

    It 'refuses Import-PostureEvidence into the folder before it copies anything' {
        $source = Join-Path $script:Root 'ad-source'
        New-Item -ItemType Directory -Path $source -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $source 'ad-01-forest.json') -Value '{ "Name": "corp.contoso.example" }'
        { Import-PostureEvidence -Path $source -Run $script:Run -NoReport -Confirm:$false -WarningAction SilentlyContinue } | Should -Throw "*process $($script:Holder.Id)*"
        # -Force on the import is about the files; it never takes a live run's lock.
        { Import-PostureEvidence -Path $source -Run $script:Run -NoReport -Force -Confirm:$false -WarningAction SilentlyContinue } | Should -Throw "*process $($script:Holder.Id)*"
        Join-Path $script:Run 'evidence' 'ad-01-forest.json' | Should -Not -Exist
        (& $script:ReadLock $script:Run)['pid'] | Should -Be $script:Holder.Id
    }

    It 'takes the lock over, with a warning, once the first process is gone, and leaves none behind' {
        $deadPid = $script:Holder.Id
        $script:Holder.Kill($true); $null = $script:Holder.WaitForExit(10000)
        Test-Path -LiteralPath (& $script:LockOf $script:Run) | Should -BeTrue -Because 'a killed process leaves its lock'
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $script:Run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like "*process $deadPid*no longer running*" }).Count | Should -Be 1
        & $script:LockOf $script:Run | Should -Not -Exist
        @(& $script:LockLeftovers $script:Run).Count | Should -Be 0
    }
}

Describe 'The run lock' {
    It 'is not there before or after a collection into a folder that never had one' {
        $run = & $script:NewRun 'plain'
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        & $script:LockOf $run | Should -Not -Exist
        @($w | Where-Object { "$_" -like '*lock*' }).Count | Should -Be 0
        Join-Path $run 'evidence' 'collection.json' | Should -Exist
    }

    It 'is held while the collection runs, with this process, this machine and a heartbeat that moves' {
        $run = & $script:NewRun 'heartbeat'
        $script:Seen = $null
        Mock -ModuleName TenantKeep.Posture Invoke-PostureEntraCollection {
            $path = Join-Path (Split-Path $Folder -Parent) 'logs' '.tenantkeep-run.lock'
            $first = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable
            $deadline = [datetime]::UtcNow.AddSeconds(10)
            do { Start-Sleep -Milliseconds 200; $now = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable }
            while (([datetime]$now['heartbeatUtc']).ToUniversalTime() -le ([datetime]$first['heartbeatUtc']).ToUniversalTime() -and [datetime]::UtcNow -lt $deadline)
            $script:Seen = @{ first = $first; now = $now }
        }
        InModuleScope TenantKeep.Posture { $script:PostureRunLockHeartbeatSeconds = 1 }
        try { $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue }
        finally { InModuleScope TenantKeep.Posture { $script:PostureRunLockHeartbeatSeconds = 60 } }
        $script:Seen.first['pid'] | Should -Be $PID
        $script:Seen.first['machine'] | Should -Be ([Environment]::MachineName)
        $script:Seen.first['command'] | Should -Be 'Invoke-PostureCollection'
        ([datetime]$script:Seen.now['heartbeatUtc']).ToUniversalTime() | Should -BeGreaterThan ([datetime]$script:Seen.first['heartbeatUtc']).ToUniversalTime() -Because 'the heartbeat is refreshed on a timer while the collection runs'
        & $script:LockOf $run | Should -Not -Exist
    }

    It 'lets the heartbeat''s thread end of its own accord and removes its job only once it has ended, never with Stop-Job' {
        # Stop-Job on a thread job leaves threads of PowerShell's own finishing the stop, and the Remove-Job after it
        # disposes the job under them: an unhandled exception there ends the whole process (a gate run of the
        # collection tests ended with exit code 134 that way). A job that ended by itself has no such thread left.
        $run = & $script:NewRun 'heartbeat-ends'
        $script:RemovedStates = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName TenantKeep.Posture Stop-Job { }
        Mock -ModuleName TenantKeep.Posture Remove-Job {
            foreach ($j in $Job) { $script:RemovedStates.Add([string]$j.State) }
            Microsoft.PowerShell.Core\Remove-Job -Job $Job -Force
        }
        $before = @(Get-Job -Name 'TenantKeep run lock' -ErrorAction SilentlyContinue | ForEach-Object Id)
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue
        $clock.Stop()
        Should -Invoke Stop-Job -ModuleName TenantKeep.Posture -Times 0 -Exactly
        @($script:RemovedStates | Where-Object { $_ -ne 'Completed' }) | Should -BeNullOrEmpty -Because 'only a heartbeat that ended by itself is removed'
        # On a slow machine the heartbeat may not have started within the second a job not yet started is given:
        # then it is left in the session, and ends by itself the moment it starts.
        $left = @(Get-Job -Name 'TenantKeep run lock' -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin $before })
        ($script:RemovedStates.Count + $left.Count) | Should -Be 1 -Because 'the collection''s one heartbeat was either removed or left to end'
        foreach ($j in $left) {
            $j.Finished.WaitOne(30000) | Should -BeTrue
            [string]$j.State | Should -Be 'Completed' -Because 'a heartbeat left behind ends of its own accord, never stopped'
            Microsoft.PowerShell.Core\Remove-Job -Job $j -Force
        }
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 30 -Because 'a heartbeat of a minute ends the moment it is told to, without waiting for its next beat'
        & $script:LockOf $run | Should -Not -Exist
    }

    It 'does not put the lock back when a beat that stalled past the end of the collection resumes' {
        # A value whose reading waits for the test: the beat's ConvertTo-Json of the lock stops on it, after the beat
        # has read the lock's id and before it writes the file, as a write to a file system that does not answer would.
        if (-not ('TenantKeepTests.StalledValue' -as [type])) {
            Add-Type -TypeDefinition @'
namespace TenantKeepTests {
    public sealed class StalledValue {
        private readonly System.Threading.ManualResetEvent entered;
        private readonly System.Threading.ManualResetEvent release;
        public StalledValue(System.Threading.ManualResetEvent entered, System.Threading.ManualResetEvent release) { this.entered = entered; this.release = release; }
        public string Value { get { entered.Set(); release.WaitOne(60000); return "stalled"; } }
    }
}
'@
        }
        $run = & $script:NewRun 'heartbeat-stalled'
        $entered = [System.Threading.ManualResetEvent]::new($false)
        $release = [System.Threading.ManualResetEvent]::new($false)
        InModuleScope TenantKeep.Posture -Parameters @{ Path = (& $script:LockOf $run); Entered = $entered; Release = $release } {
            $seconds = $script:PostureRunLockHeartbeatSeconds
            $script:PostureRunLockHeartbeatSeconds = 1
            $lock = [hashtable]::Synchronized(@{ id = 'stalled-beat'; pid = $PID; machine = [Environment]::MachineName; heartbeatUtc = [datetime]::UtcNow.ToString('o') })
            $null = Write-PostureRunLockFile -Path $Path -Lock $lock -NoClobber
            $lock['stalled'] = [TenantKeepTests.StalledValue]::new($Entered, $Release)
            $heartbeat = $null
            try {
                $heartbeat = Start-PostureRunLockHeartbeat -Path $Path -Lock $lock -Confirm:$false
                $script:PostureRunLocks[$Path] = @{ id = 'stalled-beat'; depth = 1; heartbeat = $heartbeat; joined = $false; lock = $lock }
                $Entered.WaitOne(30000) | Should -BeTrue -Because 'the first beat reached the write'
                # The collection ends while the beat is stalled: the wait for the beat runs out (made instant here),
                # and the lock is removed.
                Mock Wait-Job { }
                Exit-PostureRunLock -Path $Path
                $Path | Should -Not -Exist
                [string]$heartbeat.job.State | Should -Be 'Running' -Because 'the beat is still stalled in its write'
                $null = $Release.Set()
                $heartbeat.job.Finished.WaitOne(30000) | Should -BeTrue -Because 'the beat ends once its write returns'
                $Path | Should -Not -Exist -Because 'a beat told to end before its write landed does not put the removed lock back'
                @(Get-ChildItem -LiteralPath (Split-Path $Path -Parent) -Force -File | Where-Object { $_.Name -like '.tenantkeep-run.lock?*' }) | Should -BeNullOrEmpty
            }
            finally {
                $null = $Release.Set()
                $script:PostureRunLockHeartbeatSeconds = $seconds
                $null = $script:PostureRunLocks.Remove($Path)
                if ($heartbeat -and $heartbeat.job.Finished.WaitOne(30000)) { Microsoft.PowerShell.Core\Remove-Job -Job $heartbeat.job -Force }
            }
        }
    }

    It 'leaves a heartbeat that has not ended within the wait, neither stopped nor removed' {
        InModuleScope TenantKeep.Posture {
            # A beat that does not answer the signal: it ends only when the test lets it.
            $release = [System.Threading.ManualResetEvent]::new($false)
            $job = Start-ThreadJob -Name 'TenantKeep run lock' -ScriptBlock { $null = ($using:release).WaitOne(60000) }
            $deadline = [datetime]::UtcNow.AddSeconds(30)
            while ([string]$job.State -eq 'NotStarted' -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
            $stop = [System.Threading.ManualResetEvent]::new($false)
            Mock Wait-Job { }
            Mock Stop-Job { }
            Mock Remove-Job { }
            try {
                Stop-PostureRunLockHeartbeat -Heartbeat @{ job = $job; stop = $stop } -Confirm:$false
                Should -Invoke Wait-Job -Times 1 -Exactly
                Should -Invoke Stop-Job -Times 0 -Exactly
                Should -Invoke Remove-Job -Times 0 -Exactly
                $stop.WaitOne(0) | Should -BeTrue -Because 'the beat was told to end'
                [string]$job.State | Should -Be 'Running'
            }
            # Left to end by itself; the next test's heartbeat removes it.
            finally { $null = $release.Set(); $null = $job.Finished.WaitOne(30000) }
        }
    }

    It 'removes, when the next heartbeat starts, a heartbeat left behind that has ended since, and leaves one still running' {
        InModuleScope TenantKeep.Posture {
            $ended = Start-ThreadJob -Name 'TenantKeep run lock' -ScriptBlock { 'done' }
            $release = [System.Threading.ManualResetEvent]::new($false)
            $running = Start-ThreadJob -Name 'TenantKeep run lock' -ScriptBlock { $null = ($using:release).WaitOne(60000) }
            $deadline = [datetime]::UtcNow.AddSeconds(30)
            while (([string]$ended.State -ne 'Completed' -or [string]$running.State -ne 'Running') -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
            try {
                $next = Start-PostureRunLockHeartbeat -Path (Join-Path $TestDrive 'next.lock') -Lock ([hashtable]::Synchronized(@{ id = 'next' })) -Confirm:$false
                Get-Job -Id $ended.Id -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because 'a heartbeat that has ended is removed'
                Get-Job -Id $running.Id -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because 'another lock''s heartbeat, still running, is left alone'
                Stop-PostureRunLockHeartbeat -Heartbeat $next -Confirm:$false
                # Removed, or (not started within its second on a slow machine) left to end by itself.
                $left = Get-Job -Id $next.job.Id -ErrorAction SilentlyContinue
                if ($left) { $left.Finished.WaitOne(30000) | Should -BeTrue; [string]$left.State | Should -Be 'Completed'; Remove-Job -Job $left -Force }
            }
            finally {
                $null = $release.Set()
                if ($running.Finished.WaitOne(30000)) { Remove-Job -Job $running -Force }
            }
        }
    }

    It 'waits only a second for a heartbeat whose job is still queued, and leaves it to end when it starts' {
        InModuleScope TenantKeep.Posture {
            # The session already runs as many thread jobs as it allows: the beat's job waits its turn.
            $release = [System.Threading.ManualResetEvent]::new($false)
            $blockers = [System.Collections.Generic.List[object]]::new()
            $stop = $null
            $queued = $null
            # Thread jobs of earlier tests that are still ending would free a slot under the queued one.
            $deadline = [datetime]::UtcNow.AddSeconds(30)
            while (@(Get-Job | Where-Object { [string]$_.State -in 'NotStarted', 'Running' }).Count -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
            $script:QueuedRemoved = [System.Collections.Generic.List[string]]::new()
            Mock Remove-Job { foreach ($j in $Job) { $script:QueuedRemoved.Add([string]$j.State) } }
            try {
                while ($blockers.Count -lt 50 -and -not $queued) {
                    $blockers.Add((Start-ThreadJob -ScriptBlock { $null = ($using:release).WaitOne(60000) }))
                    # Each probe has a signal of its own, so that telling the queued one to end frees no slot.
                    $own = [System.Threading.ManualResetEvent]::new($false)
                    $probe = Start-ThreadJob -Name 'TenantKeep run lock' -ScriptBlock { $null = [System.Threading.WaitHandle]::WaitAny(@($using:own, $using:release), 60000) }
                    # Queued, and still queued a while later: no job of an earlier test is about to free a slot.
                    Start-Sleep -Milliseconds 300
                    if ([string]$probe.State -eq 'NotStarted') { Start-Sleep -Milliseconds 1500 }
                    if ([string]$probe.State -eq 'NotStarted') { $queued = $probe; $stop = $own } else { $blockers.Add($probe) }
                }
                [string]$queued.State | Should -Be 'NotStarted'
                $clock = [System.Diagnostics.Stopwatch]::StartNew()
                Stop-PostureRunLockHeartbeat -Heartbeat @{ job = $queued; stop = $stop } -Confirm:$false
                $clock.Elapsed.TotalSeconds | Should -BeLessThan 5 -Because 'a queued job is given a second, not the full wait'
                # A probe that was only slow to start, not queued, may have started and ended within its second:
                # removing that one is right. A job that has not ended is never removed.
                @($script:QueuedRemoved | Where-Object { $_ -ne 'Completed' }) | Should -BeNullOrEmpty
                if ([string]$queued.State -ne 'Completed') { $script:QueuedRemoved.Count | Should -Be 0 }
                $stop.WaitOne(0) | Should -BeTrue -Because 'the beat ends the moment it starts'
            }
            finally {
                $null = $release.Set()
                foreach ($j in @($blockers) + @($queued)) { if ($j -and $j.Finished.WaitOne(30000)) { Microsoft.PowerShell.Core\Remove-Job -Job $j -Force } }
            }
        }
    }

    It 'is gone after a collection that ended in an error' {
        $run = & $script:NewRun 'failed'
        # The collector fails while the lock is held: the lock was there, and the failure does not leave it behind.
        Mock -ModuleName TenantKeep.Posture Invoke-PostureEntraCollection { if (-not (Test-Path -LiteralPath (Join-Path (Split-Path $Folder -Parent) 'logs' '.tenantkeep-run.lock'))) { throw 'no run lock was held' }; throw 'the collector broke' }
        { Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue } | Should -Throw '*the collector broke*'
        & $script:LockOf $run | Should -Not -Exist
    }

    It 'refuses while another machine''s heartbeat is recent' {
        $run = & $script:NewRun 'other-live'
        $held = & $script:WriteLock $run @{}
        { Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue } | Should -Throw '*process 999999 on OTHER-HOST*-Force*'
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 0 -Exactly
        (& $script:ReadLock $run)['id'] | Should -Be $held.id
    }

    It 'takes over another machine''s lock whose heartbeat stopped, with a warning' {
        $run = & $script:NewRun 'other-stale'
        $null = & $script:WriteLock $run @{ heartbeatUtc = [datetime]::UtcNow.AddMinutes(-30).ToString('o') }
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like '*process 999999 on OTHER-HOST*heartbeat*' }).Count | Should -Be 1
        & $script:LockOf $run | Should -Not -Exist
    }

    It 'takes over a lock whose process id now belongs to a process started after it' {
        $run = & $script:NewRun 'reused'
        $sleeper = & $script:StartSleeper
        $null = & $script:WriteLock $run @{ pid = $sleeper.Id; machine = [Environment]::MachineName; startedUtc = [datetime]::UtcNow.AddHours(-1).ToString('o'); heartbeatUtc = [datetime]::UtcNow.AddHours(-1).ToString('o') }
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like "*process $($sleeper.Id)*started*after*" }).Count | Should -Be 1
    }

    # A run killed a moment ago whose parent has not reaped it yet: the system still lists the process, as a zombie,
    # with no start time macOS will give (Linux may give one). The heartbeat is fresh because it was beating until
    # the kill. Resume-PostureRun straight after the crash must take the lock over, not wait ten minutes.
    It 'takes over at once a lock whose process was killed but not yet reaped (a zombie), though its heartbeat is fresh' -Skip:$IsWindows {
        $run = & $script:NewRun 'zombie'
        # sh starts a short sleep in the background and then becomes a long sleep, which never waits for its
        # child: the short sleep ends and stays a zombie until the long one is killed.
        $psi = [System.Diagnostics.ProcessStartInfo]::new('/bin/sh')
        foreach ($a in '-c', 'sleep 0.1 & echo $!; exec sleep 120') { $psi.ArgumentList.Add($a) }
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $parent = [System.Diagnostics.Process]::Start($psi)
        $script:Holders.Add($parent)
        $zombie = [int](ConvertTo-PlainText $parent.StandardOutput.ReadLine())
        $taken = [datetime]::UtcNow.ToString('o')
        $deadline = [datetime]::UtcNow.AddSeconds(30)
        # The program by its path: a bare ps is the Get-Process alias on Windows, which the analyzer there refuses.
        while (-not ("$(& /bin/ps -o stat= -p $zombie)".Trim() -like 'Z*') -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 50 }
        "$(& /bin/ps -o stat= -p $zombie)".Trim() | Should -BeLike 'Z*' -Because 'the test needs a real zombie'
        Get-Process -Id $zombie -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because 'the system still lists a zombie'
        $null = & $script:WriteLock $run @{ pid = $zombie; machine = [Environment]::MachineName; startedUtc = $taken; heartbeatUtc = [datetime]::UtcNow.ToString('o') }
        try { $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue }
        finally { $parent.Kill($true); $null = $parent.WaitForExit(10000) }
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like "*process $zombie*no longer running*" }).Count | Should -Be 1
        & $script:LockOf $run | Should -Not -Exist
    }

    It 'leaves the heartbeat to decide when a running process''s start time cannot be read' {
        $run = & $script:NewRun 'start-unreadable'
        $sleeper = & $script:StartSleeper
        $sleeperId = $sleeper.Id
        # A running process the system will not give a start time for (another user's, on some systems).
        Mock -ModuleName TenantKeep.Posture Get-Process { [pscustomobject]@{ Id = $Id; StartTime = $null } } -ParameterFilter { $Id -eq $sleeperId }
        # Taken an hour before the sleeper started: read, its start time would say the id was reused, and the lock
        # would be let go. Unread, only the heartbeat can say, and it is fresh.
        $null = & $script:WriteLock $run @{ pid = $sleeperId; machine = [Environment]::MachineName; startedUtc = [datetime]::UtcNow.AddHours(-1).ToString('o'); heartbeatUtc = [datetime]::UtcNow.ToString('o') }
        try {
            { Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue } | Should -Throw "*process $sleeperId*-Force*"
            Should -Invoke Get-Process -ModuleName TenantKeep.Posture -ParameterFilter { $Id -eq $sleeperId } -Times 1
            Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 0 -Exactly
        }
        finally { $sleeper.Kill($true); $null = $sleeper.WaitForExit(10000) }
    }

    It 'takes over a lock that names this process but that this process does not hold' {
        $run = & $script:NewRun 'own-session'
        $null = & $script:WriteLock $run @{ pid = $PID; machine = [Environment]::MachineName; startedUtc = (Get-Process -Id $PID).StartTime.ToUniversalTime().AddSeconds(1).ToString('o') }
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like "*process $PID*earlier command in this PowerShell session*" }).Count | Should -Be 1
    }

    It 'stays live while it names this process but its second process is alive (a run whose second process could not be stopped)' {
        $run = & $script:NewRun 'own-session-second-alive'
        $sleeper = & $script:StartSleeper
        $null = & $script:WriteLock $run @{ pid = $PID; machine = [Environment]::MachineName; processes = @(@{ pid = $sleeper.Id; startedUtc = $sleeper.StartTime.ToUniversalTime().ToString('o') }) }
        { Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue } | Should -Throw "*process $PID*-Force*"
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 0 -Exactly
        $sleeper.Kill($true); $null = $sleeper.WaitForExit(10000)
    }

    It 'stays live while the run''s second process is alive after the first was killed, and is taken over once both are gone' {
        $run = & $script:NewRun 'second-alive'
        $sleeper = & $script:StartSleeper
        $sleeperStart = $sleeper.StartTime.ToUniversalTime().ToString('o')
        $null = & $script:WriteLock $run @{ pid = 999999; machine = [Environment]::MachineName; heartbeatUtc = [datetime]::UtcNow.AddHours(-1).ToString('o'); processes = @(@{ pid = $sleeper.Id; startedUtc = $sleeperStart }) }
        { Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue } | Should -Throw '*process 999999*-Force*'
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 0 -Exactly
        $sleeper.Kill($true); $null = $sleeper.WaitForExit(10000)
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like '*process 999999*no longer running*second process*' }).Count | Should -Be 1
    }

    It 'takes over a lock it cannot read, with a warning' {
        $run = & $script:NewRun 'unreadable'
        Set-Content -LiteralPath (& $script:LockOf $run) -Value 'not json {'
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like '*could not be read*' }).Count | Should -Be 1
    }

    It '-Force collects while another process holds the lock, with a warning naming it' {
        $run = & $script:NewRun 'forced'
        $null = & $script:WriteLock $run @{}
        $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -Force -WarningVariable w -WarningAction SilentlyContinue
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like '*-Force*process 999999 on OTHER-HOST*' }).Count | Should -Be 1
        & $script:LockOf $run | Should -Not -Exist
    }

    It 'lets the second process of the same run in, and leaves the run''s lock to the run' {
        $run = & $script:NewRun 'joined'
        $held = & $script:WriteLock $run @{}
        InModuleScope TenantKeep.Posture -Parameters @{ Id = $held.id } { $script:PostureRunLockJoin = $Id }
        try { $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningVariable w -WarningAction SilentlyContinue }
        finally { InModuleScope TenantKeep.Posture { $script:PostureRunLockJoin = $null } }
        Should -Invoke Invoke-PostureEntraCollection -ModuleName TenantKeep.Posture -Times 1 -Exactly
        @($w | Where-Object { "$_" -like '*lock*' }).Count | Should -Be 0
        (& $script:ReadLock $run)['id'] | Should -Be $held.id -Because 'the process that started the run removes the lock when the run ends'
    }

    It 'is taken once by a run that collects through several entry points in one process' {
        $run = & $script:NewRun 'nested'
        $script:Inner = $null
        Mock -ModuleName TenantKeep.Posture Invoke-PostureEntraCollection { $script:Inner = Get-Content -Raw -LiteralPath (Join-Path (Split-Path $Folder -Parent) 'logs' '.tenantkeep-run.lock') | ConvertFrom-Json -AsHashtable }
        $lock = InModuleScope TenantKeep.Posture -Parameters @{ Run = $run } { Enter-PostureRunLock -Folder $Run -Command 'Start-PostureRun' }
        try {
            $outer = & $script:ReadLock $run
            $null = Invoke-PostureCollection -OutputFolder (Join-Path $run 'evidence') -Collector Entra -SkipCaSnapshot -WarningAction SilentlyContinue
            $script:Inner['id'] | Should -Be $outer['id']
            $lock | Should -Exist -Because 'the inner collection does not remove the run''s lock'
        }
        finally { InModuleScope TenantKeep.Posture -Parameters @{ Lock = $lock } { Exit-PostureRunLock -Path $Lock } }
        $lock | Should -Not -Exist
    }
}

# M143 items 9 and 10: what Test-PostureProcessZombie reads, on a /proc of the test's own making, and what it leaves
# behind in the caller's session.
Describe 'Test-PostureProcessZombie' {
    BeforeAll {
        $script:FakeProc = Join-Path $script:Root 'proc'
        # A process listed under the fake /proc: its stat line (a command name that holds a ')' too) and its threads.
        $script:NewProc = {
            param([int] $ProcessId, [string] $State, [int[]] $Thread)
            $dir = Join-Path $script:FakeProc "$ProcessId"
            if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'stat') -Value "$ProcessId (pwsh (x)) $State 1 $ProcessId $ProcessId 0 -1"
            if ($null -ne $Thread) {
                New-Item -ItemType Directory -Path (Join-Path $dir 'task') -Force | Out-Null
                foreach ($t in $Thread) { New-Item -ItemType Directory -Path (Join-Path $dir 'task' "$t") -Force | Out-Null }
            }
        }
        $script:AskZombie = {
            param([int] $ProcessId, [string] $ProcRoot)
            InModuleScope TenantKeep.Posture -Parameters @{ P = $ProcessId; R = $ProcRoot } {
                param($P, $R)
                $was = $script:PostureProcRoot
                $script:PostureProcRoot = $R
                try { Test-PostureProcessZombie -ProcessId $P } finally { $script:PostureProcRoot = $was }
            }
        }
    }

    # Linux shows Z for a process whose main thread has ended while its other threads run on: it is still running,
    # and its threads are still listed under /proc/<pid>/task. A zombie has nothing left there but its main thread.
    It 'calls a process whose state is Z a zombie only when it has one thread left: <Case>' -Skip:$IsWindows -ForEach @(
        @{ Case = 'the main thread alone'; State = 'Z'; Thread = @(4242); Zombie = $true }
        @{ Case = 'the main thread ended, two more running'; State = 'Z'; Thread = @(4242, 4243, 4244); Zombie = $false }
        @{ Case = 'no list of threads to read'; State = 'Z'; Thread = $null; Zombie = $false }
        @{ Case = 'a process being removed'; State = 'X'; Thread = @(4242); Zombie = $true }
        @{ Case = 'a running process'; State = 'S'; Thread = @(4242); Zombie = $false }
    ) {
        & $script:NewProc 4242 $State $Thread
        & $script:AskZombie 4242 $script:FakeProc | Should -Be $Zombie
    }

    # ps is a program of its own: running it sets $LASTEXITCODE in the caller's session, which a script that runs
    # the module and then reads its own last program's exit code would read wrong.
    It 'leaves the caller''s $LASTEXITCODE as it was, set or not' -Skip:$IsWindows {
        $before = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        try {
            Set-Variable -Name LASTEXITCODE -Scope Global -Value 42
            # A process id nobody holds, so not under /proc either: ps answers with an exit code of 1.
            InModuleScope TenantKeep.Posture { Test-PostureProcessZombie -ProcessId 999999 } | Should -BeFalse
            (Get-Variable -Name LASTEXITCODE -Scope Global).Value | Should -Be 42
            Remove-Variable -Name LASTEXITCODE -Scope Global
            InModuleScope TenantKeep.Posture { Test-PostureProcessZombie -ProcessId 999999 } | Should -BeFalse
            Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        }
        finally {
            if ($before) { Set-Variable -Name LASTEXITCODE -Scope Global -Value $before.Value } else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
        }
    }
}
