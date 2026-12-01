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
