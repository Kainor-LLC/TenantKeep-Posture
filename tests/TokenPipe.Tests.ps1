# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The token service (Start-PostureTokenServer) answers one request per connection on a named pipe, and the second
# collection process may ask again the moment it has its answer. A connection that reaches the pipe while the
# service is still finishing with the one before it must be answered in its turn, never dropped. These tests run the
# service as Start-PostureRun does, in a thread of its own, and ask it from this one.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it.
    Set-StrictMode -Version Latest
}

Describe 'The token service between one request and the next' {
    BeforeEach {
        InModuleScope TenantKeep.Posture {
            $script:SavedSession = $script:PostureSession
            $script:PostureSession = @{ clientId = 'c'; tenantId = 't'; tenantName = 'contoso'; account = 'a'; refreshToken = 'refresh-stays-here'; tokens = @{ exchange = @{ accessToken = 'exo-token'; expiresUtc = [datetime]::UtcNow.AddHours(1); scope = '' } } }
            $script:TestServer = Start-PostureTokenServer -Resource exchange -Confirm:$false
            # The service's thread imports the module before it listens; the first answer says it is up.
            (Request-PosturePipeMessage -Pipe $script:TestServer.pipe -Message "$($script:TestServer.secret) exchange" -TimeoutMs 20000).accessToken | Should -Be 'exo-token'
        }
    }

    AfterEach {
        InModuleScope TenantKeep.Posture {
            Stop-PostureTokenServer -Server $script:TestServer -Confirm:$false
            $script:PostureSession = $script:SavedSession
        }
    }

    It 'answers a request that connected while the one before it was being answered' {
        InModuleScope TenantKeep.Posture {
            $pipe = $script:TestServer.pipe; $secret = $script:TestServer.secret
            $open = {
                $client = [System.IO.Pipes.NamedPipeClientStream]::new('.', $pipe, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::CurrentUserOnly)
                $client.Connect(10000)
                $client
            }
            $ask = {
                param($client, $line)
                $writer = [System.IO.StreamWriter]::new($client); $writer.AutoFlush = $true
                $reader = [System.IO.StreamReader]::new($client)
                $writer.WriteLine($line)
                $reader.ReadLine()
            }
            # Both connect before either has asked, so the second is waiting on the pipe for the whole time the
            # service reads and answers the first: the moment a quick second request lands in.
            $first = & $open
            $second = $null
            try {
                $second = & $open
                (& $ask $first "$secret exchange" | ConvertFrom-Json -AsHashtable).accessToken | Should -Be 'exo-token'
                $first.Dispose()
                (& $ask $second "$secret exchange" | ConvertFrom-Json -AsHashtable).accessToken | Should -Be 'exo-token' -Because 'a connection waiting while the service answered another is answered next'
            }
            finally {
                $first.Dispose()
                if ($second) { $second.Dispose() }
            }
        }
    }

    It 'answers every one of many requests sent straight after one another, and refuses the wrong secret each time' {
        InModuleScope TenantKeep.Posture {
            $answers = foreach ($i in 1..200) {
                $message = $(if ($i % 2) { "$($script:TestServer.secret) exchange" } else { 'wrong-secret exchange' })
                $answer = Request-PosturePipeMessage -Pipe $script:TestServer.pipe -Message $message -TimeoutMs 10000
                $(if ($answer.ContainsKey('accessToken')) { $answer['accessToken'] } else { $answer['error'] })
            }
            @($answers | Where-Object { $_ -eq 'exo-token' }).Count | Should -Be 100
            @($answers | Where-Object { $_ -eq 'refused' }).Count | Should -Be 100
        }
    }
}

Describe 'Stopping a token service the stop message did not reach' {
    It 'leaves its job running, neither stopped nor removed, and removes a service that has ended' {
        InModuleScope TenantKeep.Posture {
            # A service that does not answer: removing it with -Force would stop the thread job, from threads of
            # PowerShell's own that can meet it disposed.
            $release = [System.Threading.ManualResetEvent]::new($false)
            $job = Start-ThreadJob -ScriptBlock { $null = ($using:release).WaitOne(60000) }
            Mock Request-PosturePipeMessage { throw 'The operation has timed out.' }
            Mock Wait-Job { }
            Mock Stop-Job { }
            Mock Remove-Job { }
            # The thread's copy of the session, as Start-PostureTokenServer makes it, with all three sign-ins.
            $copy = [hashtable]::Synchronized(@{ refreshToken = 'refresh-main'; services = @{ clientId = 'c2'; refreshToken = 'refresh-services' }; sharepoint = @{ clientId = 'c3'; refreshToken = 'refresh-sharepoint' }; tokens = @{ exchange = @{ accessToken = 'exo-token'; expiresUtc = [datetime]::UtcNow.AddHours(1) } }; serviceThread = $true })
            try {
                Stop-PostureTokenServer -Server @{ pipe = "tenantkeep-test-$([guid]::NewGuid().ToString('n'))"; secret = 's'; job = $job; session = $copy } -Confirm:$false
                Should -Invoke Stop-Job -Times 0 -Exactly
                Should -Invoke Remove-Job -Times 0 -Exactly
                [string]$job.State | Should -BeIn @('NotStarted', 'Running')
                # Nothing in this window refers to the copy any more: the thread left running can renew nothing.
                $copy['refreshToken'] | Should -BeNullOrEmpty
                $copy.Contains('services') | Should -BeFalse
                $copy.Contains('sharepoint') | Should -BeFalse
                $copy['tokens'].get_Count() | Should -Be 0
                $copy['ended'] | Should -BeTrue
            }
            finally { $null = $release.Set() }
            $null = $job.Finished.WaitOne(30000)
            # Once it has ended, stopping it removes its job.
            Stop-PostureTokenServer -Server @{ pipe = "tenantkeep-test-$([guid]::NewGuid().ToString('n'))"; secret = 's'; job = $job } -Confirm:$false
            Should -Invoke Remove-Job -Times 1 -Exactly
            Microsoft.PowerShell.Core\Remove-Job -Job $job -Force
        }
    }

    It 'is emptied when the stop did not land, and the service ends by itself within seconds, serving no one' {
        InModuleScope TenantKeep.Posture {
            $saved = $script:PostureSession
            $server = $null
            try {
                $script:PostureSession = @{ clientId = 'c'; tenantId = 't'; tenantName = 'contoso'; account = 'a'; refreshToken = 'refresh-stays-here'; tokens = @{ exchange = @{ accessToken = 'exo-token'; expiresUtc = [datetime]::UtcNow.AddHours(1); scope = '' } } }
                $server = Start-PostureTokenServer -Resource exchange -Confirm:$false
                (Request-PosturePipeMessage -Pipe $server.pipe -Message "$($server.secret) exchange" -TimeoutMs 20000).accessToken | Should -Be 'exo-token'
                # The stop message does not land (here: it carries a secret the service refuses, and the service
                # goes on listening), and the wait gives up at once.
                Mock Wait-Job { }
                # The service ends within about a second of its copy being marked ended, so under load it can have
                # ended before Stop looks at the job, and then Stop removes it, which is right. What must never
                # happen is the removal of a job still running: the mock records each job's state as it is removed.
                $script:TokenPipeRemoved = [System.Collections.Generic.List[string]]::new()
                Mock Remove-Job { foreach ($j in $Job) { $script:TokenPipeRemoved.Add([string]$j.State) } }
                Stop-PostureTokenServer -Server @{ pipe = $server.pipe; secret = 'not-the-secret'; job = $server.job; session = $server.session } -Confirm:$false
                @($script:TokenPipeRemoved | Where-Object { $_ -notin 'Completed', 'Failed' }) | Should -BeNullOrEmpty -Because 'only a job that has ended may be removed'
                $server.session['refreshToken'] | Should -BeNullOrEmpty
                $server.session['tokens'].get_Count() | Should -Be 0
                # Nobody connects again: the service sees the mark and ends by itself.
                $server.job.Finished.WaitOne(10000) | Should -BeTrue -Because 'a service let go of ends within seconds, not at the next connection'
                [string]$server.job.State | Should -Be 'Completed'
                { Request-PosturePipeMessage -Pipe $server.pipe -Message "$($server.secret) exchange" -TimeoutMs 1000 } | Should -Throw -Because 'nothing listens on the pipe any more'
                $server.session['refreshToken'] | Should -BeNullOrEmpty
            }
            finally {
                # A failure above must not leave a service listening: it would hold this process open.
                if ($server) {
                    try { $null = Request-PosturePipeMessage -Pipe $server.pipe -Message "$($server.secret) stop" -TimeoutMs 1000 } catch { Write-Verbose "Already stopped: $($_.Exception.Message)" }
                    if ($server.job.Finished.WaitOne(10000)) { Microsoft.PowerShell.Core\Remove-Job -Job $server.job -Force }
                }
                $script:PostureSession = $saved
            }
        }
    }

    It 'does not let a PowerShell process wait on a service whose stop did not land when it exits' {
        # In a process of its own: a service thread left listening would keep that process from ending.
        $script:ChildDir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-tokenexit-$([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $script:ChildDir | Out-Null
        $psd1 = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1'
        $marker = Join-Path $script:ChildDir 'done.txt'
        $q = { param([string] $s) "'" + ($s -replace "'", "''") + "'" }
        $script = Join-Path $script:ChildDir 'child.ps1'
        Set-Content -LiteralPath $script -Value @"
`$ErrorActionPreference = 'Stop'
Import-Module $(& $q $psd1) -Force
& (Get-Module TenantKeep.Posture) {
    `$script:PostureSession = @{ clientId = 'c'; tenantId = 't'; tenantName = 'contoso'; account = 'a'; refreshToken = 'r'; tokens = @{ exchange = @{ accessToken = 'exo-token'; expiresUtc = [datetime]::UtcNow.AddHours(1); scope = '' } } }
    `$server = Start-PostureTokenServer -Resource exchange -Confirm:`$false
    `$null = Request-PosturePipeMessage -Pipe `$server.pipe -Message "`$(`$server.secret) exchange" -TimeoutMs 20000
    Stop-PostureTokenServer -Server @{ pipe = `$server.pipe; secret = 'not-the-secret'; job = `$server.job; session = `$server.session } -Confirm:`$false
}
Set-Content -LiteralPath $(& $q $marker) -Value 'stopped'
"@
        $psi = [System.Diagnostics.ProcessStartInfo]::new([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
        foreach ($argument in '-NoProfile', '-NonInteractive', '-File', $script) { $psi.ArgumentList.Add($argument) }
        $psi.UseShellExecute = $false
        $child = [System.Diagnostics.Process]::Start($psi)
        try {
            $child.WaitForExit(90000) | Should -BeTrue -Because 'the process ends once its script has, with no service thread left waiting'
            $marker | Should -Exist
        }
        finally {
            if (-not $child.HasExited) { $child.Kill($true); $null = $child.WaitForExit(10000) }
            $child.Dispose()
            Remove-Item -LiteralPath $script:ChildDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'A renewal in flight when the main window lets go of the token service' {
    BeforeEach {
        InModuleScope TenantKeep.Posture {
            $script:SavedSession = $script:PostureSession
            $script:RenewPipe = "tenantkeep-$([guid]::NewGuid().ToString('n'))"
            $script:RenewCopy = [hashtable]::Synchronized(@{ clientId = 'c'; tenantId = 't'; tenantName = 'contoso'; account = 'a'; refreshToken = 'refresh-1'; tokens = @{}; serviceThread = $true })
        }
    }
    AfterEach { InModuleScope TenantKeep.Posture { $script:PostureSession = $script:SavedSession } }

    It 'empties the copy again after a renewal that <Case>, and answers the caller with no token' -ForEach @(
        @{ Case = 'put a new refresh token back'; Throws = $false }
        @{ Case = 'put a new refresh token back and then failed'; Throws = $true }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Throws = $Throws } {
            param([bool] $Throws)
            # The renewal, in the service's own session: the main window marks the copy ended while it is in
            # flight, and the identity platform's answer carries a new refresh token (Get-PostureToken keeps it).
            $script:RenewThrows = $Throws
            Mock Get-PostureToken {
                $script:RenewCopy['ended'] = $true
                $script:RenewCopy['refreshToken'] = 'refresh-2'
                $script:RenewCopy['tokens'] = @{ exchange = @{ accessToken = 'exo-token'; expiresUtc = [datetime]::UtcNow.AddHours(1) } }
                if ($script:RenewThrows) { throw 'the renewed token was refused' }
                'exo-token'
            }
            # The caller, in a thread of its own; the service runs here, so the mock is the one it calls.
            $pipe = $script:RenewPipe
            $client = Start-ThreadJob -ScriptBlock {
                $c = [System.IO.Pipes.NamedPipeClientStream]::new('.', $using:pipe, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::CurrentUserOnly)
                try {
                    $c.Connect(20000)
                    $w = [System.IO.StreamWriter]::new($c); $w.AutoFlush = $true
                    $w.WriteLine('secret-1 exchange')
                    [System.IO.StreamReader]::new($c).ReadLine()
                }
                finally { $c.Dispose() }
                # A service that went on serving after the renewal (the fault these cases look for) is stopped, so
                # that the test fails rather than waits; one that ended has nothing listening, and this does nothing.
                $s = [System.IO.Pipes.NamedPipeClientStream]::new('.', $using:pipe, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::CurrentUserOnly)
                try { $s.Connect(2000); $sw = [System.IO.StreamWriter]::new($s); $sw.AutoFlush = $true; $sw.WriteLine('secret-1 stop'); $null = [System.IO.StreamReader]::new($s).ReadLine() }
                catch { $null = $_ }
                finally { $s.Dispose() }
            }
            try { Invoke-PostureTokenService -Session $script:RenewCopy -Pipe $pipe -Secret 'secret-1' -Resource exchange }
            finally { $null = $client.Finished.WaitOne(30000) }
            $answer = @(Receive-Job -Job $client)[0] | ConvertFrom-Json -AsHashtable
            Remove-Job -Job $client -Force
            Should -Invoke Get-PostureToken -Times 1 -Exactly
            $answer.ContainsKey('accessToken') | Should -BeFalse
            $script:RenewCopy['refreshToken'] | Should -BeNullOrEmpty
            $script:RenewCopy['tokens'].get_Count() | Should -Be 0
        }
    }
}
