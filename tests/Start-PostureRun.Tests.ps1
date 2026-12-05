# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-run-$([guid]::NewGuid().ToString('n'))"
    $script:OutRoot = Join-Path $script:Root 'evidence'
    $script:Client = Join-Path $script:Root 'clients' 'contoso'
    New-Item -ItemType Directory -Path $script:OutRoot | Out-Null
    $script:Tid = '33333333-3333-3333-3333-333333333333'
    # The home folder is a temporary one for every test here, so a default client folder or licence never reaches a
    # real one.
    $script:FakeHome = Join-Path $script:Root 'home'
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
}

AfterAll {
    Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Start-PostureRun' {
    BeforeAll {
        InModuleScope TenantKeep.Posture -Parameters @{ outRoot = $script:OutRoot; tid = $script:Tid } {
            $script:TestOutRoot = $outRoot
            $script:TestTid = $tid
            $script:Calls = [System.Collections.Generic.List[string]]::new()
            # The second app's manifest with a client id, whether or not the shipped one carries its own yet.
            $script:TestManifests = @{ main = (Get-PostureAppManifest); sharepoint = (Get-PostureAppManifest -Name sharepoint); services = (Get-PostureAppManifest -Name services) }
            $script:TestManifests.services['clientId'] = 'cccccccc-0000-0000-0000-000000000003'
            Mock Get-PostureAppManifest { $script:TestManifests[$(if ($Name) { $Name } else { 'main' })] }
            Mock Test-PostureServicesAccess { @{ status = 'present'; reason = '' } }
            # The sign-in answers as the shipped app does: consent links and skip reasons name the registration in use.
            Mock Connect-PostureSession { if ($SharePoint) { $script:Calls.Add('signin:sharepoint'); return @{} }; if ($Services) { $script:Calls.Add('signin:services'); return @{} }; $script:Calls.Add('signin'); @{ tenantId = $script:TestTid; tenantName = 'contoso'; tenantDisplayName = 'Contoso Ltd'; account = 'admin@contoso.example'; clientId = 'e5b148e7-9689-40b2-9b09-9d0bef133049'; scopes = @('Policy.Read.All'); expiresUtc = [datetime]::UtcNow.AddHours(1) } }
            Mock Assert-PostureGraphScope { @{ TenantId = $script:TestTid; Account = 'admin@contoso.example'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'ThreatHunting.Read.All') } }
            Mock Connect-PostureService { $script:Calls.Add("connect:$Name") }
            # The size of the tenant, asked before collecting: a large one, so the preview has something to say.
            Mock Get-PostureTenantSize { @{ users = 312400; devices = 48200; groups = $null } }
            Mock Get-Module { $true } -ParameterFilter { $ListAvailable }
            Mock Get-Module { @() } -ParameterFilter { -not $ListAvailable }   # nothing loaded: the run manifest records the installed version
            $script:NextStamp = '20261022-1200'
            Mock New-PostureRunFolder { $f = Join-Path $script:TestOutRoot $script:NextStamp; foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $f $p) -Force | Out-Null }; Get-PostureRunLayout -Folder $f }
            Mock Invoke-PostureCollection {
                $script:Calls.Add("collect:$($Collector -join '+')")
                # Three lines in errors.txt from the processes that wrote into the folder. The count reported is the file's.
                if ($Collector -contains 'Entra' -and $script:NextStamp -eq '20261022-1200') { Add-Content -LiteralPath (Join-Path (Get-PostureRunLayout -Folder $OutputFolder).errors 'errors.txt') -Value 'A :: one', 'B :: two', 'C :: three' }
                [pscustomobject]@{ Folder = $OutputFolder; Errors = @('one'); Files = @() }
            }
            Mock Get-PostureToken { 'tok' }
            Mock Get-PostureSharePointClientId { 'bbbbbbbb-0000-0000-0000-000000000002' }
            Mock Test-PostureSharePointAccess { @{ status = 'granted'; reason = '' } }
            Mock Start-PostureChildCollection { $script:Calls.Add("child:$($Request['collectors'] -join '+')"); $script:ChildRequest = $Request; $script:ChildNoWait = [bool]$NoWait; [System.Diagnostics.Process]::new() }
            Mock Wait-PostureChildCollection { $script:Calls.Add('wait'); 0 }
            Mock Enable-PostureKeepAwake { $script:Calls.Add('awake'); @{ method = 'test'; process = $null } }
            Mock Disable-PostureKeepAwake { $script:Calls.Add('sleep-ok') }
            Mock Write-Progress { }
            Mock Test-PostureRoleCoverage { @() }
            Mock New-PostureProfile { $script:Calls.Add('profile'); Set-Content -LiteralPath $Path -Value (@{ tenantId = $script:TestTid; clientName = $ClientName } | ConvertTo-Json) }
            Mock New-PostureReport {
                # Previous is the earlier run's logs/checks.json: report the run's folder name.
                $script:Calls.Add("report:$(if ($Previous) { Split-Path (Split-Path (Split-Path $Previous -Parent) -Parent) -Leaf } else { 'none' })")
                $l = Get-PostureRunLayout -Folder $Evidence
                $html = Join-Path $l.root 'report.html'; Set-Content -LiteralPath $html -Value '<html>'
                Set-Content -LiteralPath (Join-Path $l.logs 'checks.json') -Value '[]'
                [pscustomobject]@{ Files = @($html); Report = @{} }
            }
            Mock Export-PostureFindings { $script:Calls.Add('findings') }
            Mock Start-Process { $script:Calls.Add("open:$(Split-Path $FilePath -Leaf)") }
            Mock Get-PostureLicense { [pscustomobject]@{ Valid = $false; Tier = 'none'; Reason = 'No licence file found.' } }
            $script:PostureSession = @{ tokens = @{ graph = @{ accessToken = 'g'; expiresUtc = [datetime]::UtcNow.AddHours(1) }; exchange = @{ accessToken = 'e'; expiresUtc = [datetime]::UtcNow.AddHours(1) }; purview = @{ accessToken = 'p'; expiresUtc = [datetime]::UtcNow.AddHours(1) } } }
        }
    }
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureSession = $null } }

    It 'runs the whole cycle in order from one sign-in and opens the report' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -PassThru 6>$null
            $result.Folder | Should -Be (Join-Path $script:TestOutRoot '20261022-1200')
            $result.Evidence | Should -Be (Join-Path $script:TestOutRoot '20261022-1200' 'evidence')
            Join-Path $result.Folder 'README.txt' | Should -Exist
            Join-Path $result.Folder 'logs' 'run.json' | Should -Exist
            $result.Client | Should -Be $client
            $result.Report | Should -Match 'report\.html$'
            $result.Errors | Should -Be 3
            @($script:Calls) | Should -Be @('signin', 'signin:services', 'connect:azure', 'signin:sharepoint', 'awake', 'child:Exchange+Purview', 'collect:Entra+SignIns+Intune+Defender+Azure+PowerBI+PowerPlatform', 'connect:sharepoint', 'connect:teams', 'collect:SharePoint+Teams', 'wait', 'profile', 'report:none', 'findings', 'sleep-ok', 'open:report.html') -Because 'Exchange and Purview start first so the Purview sign-in comes in the first minute, and the machine is let sleep before the report opens'
            $script:ChildNoWait | Should -BeTrue
            $script:ChildRequest['progressFile'] | Should -Be (Join-Path $result.Folder 'logs' '.progress-child.json')
            @($script:ChildRequest['tokens'].Keys) | Should -Be @('graph') -Because 'Exchange and Purview sign in through the Exchange module in that process'
            $script:ChildRequest['purviewSignIn'] | Should -Be 'browser'
            $script:ChildRequest['tokens']['graph']['accessToken'] | Should -Be 'g'
            $script:ChildRequest.Keys | Should -Not -Contain 'refreshToken'
            $script:ChildRequest['runLockId'] | Should -Match '^[0-9a-f]{32}$' -Because 'the second process joins the run''s lock rather than refusing it'
            Join-Path $result.Folder 'logs' '.tenantkeep-run.lock' | Should -Not -Exist -Because 'the run lets go of its lock when it ends'
            Test-Path (Join-Path $client 'profile.json') | Should -BeTrue
            Test-Path (Join-Path $client 'imports') | Should -BeTrue
            Should -Invoke New-PostureProfile -Times 1 -Exactly -ParameterFilter { $NonInteractive -and $ClientName -eq 'Contoso Ltd' -and $TenantId -eq $script:TestTid }
        }
    }

    It 'refuses to collect into a run another process is collecting into, before it writes anything there' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $into = Join-Path $script:TestOutRoot 'busy-run'
            foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $into $p) -Force | Out-Null }
            $lock = Join-Path $into 'logs' '.tenantkeep-run.lock'
            @{ id = 'a1'; pid = 4242; machine = 'OTHER-HOST'; command = 'Resume-PostureRun'; startedUtc = [datetime]::UtcNow.AddMinutes(-20).ToString('o'); heartbeatUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json | Set-Content -LiteralPath $lock
            { Start-PostureRun -Client $client -Folder $into -Collector Entra, Exchange -NoBrowser -AllowSleep 6>$null } | Should -Throw '*process 4242 on OTHER-HOST*-Force*'
            @($script:Calls | Where-Object { $_ -like 'collect:*' -or $_ -like 'child:*' }).Count | Should -Be 0
            Join-Path $into 'logs' 'run.json' | Should -Not -Exist
            (Get-Content -Raw -LiteralPath $lock | ConvertFrom-Json).id | Should -Be 'a1' -Because 'the refused run leaves the other process''s lock alone'
        }
    }

    It 'stops the second process before it lets go of the lock when the run fails while that process is collecting' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $script:NextStamp = '20261023-1200'
            # A real second process that is still collecting when this one fails.
            $psi = [System.Diagnostics.ProcessStartInfo]::new([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
            foreach ($a in '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 120') { $psi.ArgumentList.Add($a) }
            $psi.UseShellExecute = $false
            $script:SecondProcess = [System.Diagnostics.Process]::Start($psi)
            $script:SecondPid = $script:SecondProcess.Id
            Mock Start-PostureChildCollection { $script:SecondProcess }
            Mock Invoke-PostureCollection { $script:LockDuring = Get-Content -Raw -LiteralPath (Join-Path (Get-PostureRunLayout -Folder $OutputFolder).logs '.tenantkeep-run.lock') | ConvertFrom-Json -AsHashtable; throw 'the main collection broke' }
            try {
                { Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, Exchange -NoBrowser -AllowSleep -WarningVariable script:RunWarnings -WarningAction SilentlyContinue 6>$null } | Should -Throw '*the main collection broke*'
                @($script:LockDuring['processes'] | ForEach-Object { [int]$_['pid'] }) | Should -Be @($script:SecondPid) -Because 'the lock names the second process while it collects'
                Get-Process -Id $script:SecondPid -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because 'nothing may write into the folder after its lock is gone'
                @($script:RunWarnings | Where-Object { "$_" -like "*second process*$($script:SecondPid)*stopped*" }).Count | Should -Be 1
                Join-Path $script:TestOutRoot '20261023-1200' 'logs' '.tenantkeep-run.lock' | Should -Not -Exist
            }
            finally { Get-Process -Id $script:SecondPid -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
        }
    }

    It 'stops the second process when the lock cannot be told about it' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $script:NextStamp = '20261023-1230'
            $psi = [System.Diagnostics.ProcessStartInfo]::new([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
            foreach ($a in '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 120') { $psi.ArgumentList.Add($a) }
            $psi.UseShellExecute = $false
            $script:SecondProcess = [System.Diagnostics.Process]::Start($psi)
            $script:SecondPid = $script:SecondProcess.Id
            Mock Start-PostureChildCollection { $script:SecondProcess }
            # As when Write-PostureRunLockFile gives up after its ten replaces.
            Mock Add-PostureRunLockProcess { throw 'the lock file could not be replaced' }
            try {
                { Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, Exchange -NoBrowser -AllowSleep -WarningAction SilentlyContinue 6>$null } | Should -Throw '*the lock file could not be replaced*'
                Get-Process -Id $script:SecondPid -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because 'the lock is let go, so the process that collects into the folder is stopped first'
            }
            finally { Get-Process -Id $script:SecondPid -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
        }
    }

    It 'stops the second process, and lets go of the lock, when the run is stopped while it waits for that process' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $script:NextStamp = '20261023-1300'
            $psi = [System.Diagnostics.ProcessStartInfo]::new([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
            foreach ($a in '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 120') { $psi.ArgumentList.Add($a) }
            $psi.UseShellExecute = $false
            $script:SecondProcess = [System.Diagnostics.Process]::Start($psi)
            $script:SecondPid = $script:SecondProcess.Id
            Mock Start-PostureChildCollection { $script:SecondProcess }
            # What the module's own Wait-PostureChildCollection does when it is interrupted: its finally disposes the process.
            Mock Wait-PostureChildCollection { try { throw 'stopped while waiting' } finally { $Process.Dispose() } }
            try {
                { Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, Exchange -NoBrowser -AllowSleep -WarningAction SilentlyContinue 6>$null } | Should -Throw '*stopped while waiting*'
                $lockThere = Test-Path -LiteralPath (Join-Path $script:TestOutRoot '20261023-1300' 'logs' '.tenantkeep-run.lock')
                $alive = [bool](Get-Process -Id $script:SecondPid -ErrorAction SilentlyContinue)
                "second process alive: $alive; lock still there: $lockThere" | Should -Be 'second process alive: False; lock still there: False'
                $script:PostureRunLocks.get_Count() | Should -Be 0 -Because 'the session holds no lock after the run'
            }
            finally { Get-Process -Id $script:SecondPid -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
        }
    }

    It 'on the next run keeps the profile, finds the previous run for the trend, copies hybrid files and honours azure: none' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $p = Join-Path $client 'profile.json'
            Set-Content -LiteralPath $p -Value (@{ tenantId = $script:TestTid; clientName = 'Contoso Ltd'; azure = 'none' } | ConvertTo-Json)
            Set-Content -LiteralPath (Join-Path $client 'hybrid' 'ad-01-forest.json') -Value '{}'
            $script:NextStamp = '20261122-1200'
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, Azure, Exchange -NoBrowser -AllowSleep -PassThru 6>$null
            @($script:Calls) | Should -Be @('signin', 'child:Exchange', 'collect:Entra', 'wait', 'profile', 'report:20261022-1200', 'findings', 'sleep-ok') -Because '-AllowSleep never asks the system to stay awake'
            $result.Skipped['Azure'] | Should -Match 'azure: none'
            Test-Path (Join-Path $result.Evidence 'ad-01-forest.json') | Should -BeTrue
            Should -Invoke New-PostureProfile -Times 1 -Exactly -ParameterFilter { $ProfilePath -eq $null -and -not $PSBoundParameters.ContainsKey('ClientName') }
            Should -Invoke Start-Process -Times 0 -Exactly
        }
    }

    It 'says before collecting how big the tenant is and what that means for the run' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $script:NextStamp = '20261124-1200'
            $said = @(Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra -NoBrowser -AllowSleep 6>&1 | ForEach-Object { [string]$_ })
            $said | Should -Contain 'Tenant size:   312,400 users, 48,200 devices, an unknown number of groups.'
            @($said | Where-Object { $_ -match 'The user list is about 625 requests and the registration report about 313' }).Count | Should -Be 1
            @($said | Where-Object { $_ -match 'Per-user MFA is read for a sample' }).Count | Should -Be 1
            @($said | Where-Object { $_ -match 'At this size the run takes hours\. It can be stopped and resumed' }).Count | Should -Be 1
            # Said before the collection starts.
            $sizeAt = [array]::IndexOf($said, 'Tenant size:   312,400 users, 48,200 devices, an unknown number of groups.')
            $sizeAt | Should -BeGreaterThan -1
            Should -Invoke Get-PostureTenantSize -Times 1 -Exactly
        }
    }

    It 'does not use Active Directory evidence in the client folder that fails its checks, and says why' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $hybrid = Join-Path $client 'hybrid'
            Get-ChildItem -LiteralPath $hybrid -File | Remove-Item -Force
            # A collector folder whose file was changed after it was collected.
            Set-Content -LiteralPath (Join-Path $hybrid 'ad-01-forest-domain.json') -Value '{"ForestFunctionalLevel":"Windows2016Forest"}'
            @{ kind = 'ad'; collector = 'Get-ADBaseline.ps1'; schema = 1; domain = 'corp.contoso.local'; files = @(@{ name = 'ad-01-forest-domain.json'; sha256 = ('0' * 64) }) } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $hybrid 'bundle.json')
            $script:NextStamp = '20261123-1200'
            try {
                $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra -NoBrowser -AllowSleep -PassThru 6>$null 3>$null
                Test-Path (Join-Path $result.Evidence 'ad-01-forest-domain.json') | Should -BeFalse -Because 'a file that does not match its bundle is not evidence'
                $errors = Get-Content (Join-Path (Get-PostureRunLayout -Folder $result.Evidence).errors 'errors.txt')
                @($errors | Where-Object { $_ -match '^Active Directory evidence :: .*was not used: .*changed after collection' }).Count | Should -Be 1
            }
            finally { Get-ChildItem -LiteralPath $hybrid -File | Remove-Item -Force }
        }
    }

    It 'collects into an existing run folder without a new Conditional Access snapshot, and records the resume in run.json' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $existing = Join-Path $script:TestOutRoot '20261022-1200'
            # The whole snapshot: every one of its seven files.
            foreach ($n in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { Set-Content -LiteralPath (Join-Path $existing 'evidence' "$n.json") -Value '[]' }
            $result = Start-PostureRun -Client $client -Folder $existing -Collector Entra -NoBrowser -AllowSleep -PassThru 6>$null
            $result.Folder | Should -Be $existing
            Should -Invoke New-PostureRunFolder -Times 0 -Exactly -Scope It
            Should -Invoke Invoke-PostureCollection -Times 1 -Exactly -Scope It -ParameterFilter { $SkipCaSnapshot -and $OutputFolder -eq (Join-Path $existing 'evidence') }
            $plan = Get-Content -Raw (Join-Path $existing 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
            @($plan.resumes).Count | Should -BeGreaterOrEqual 1
            @($plan.resumes)[-1].collectors | Should -Be @('Entra')
        }
    }

    It 'takes the Conditional Access snapshot again when the existing one has a file missing' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $existing = Join-Path $script:TestOutRoot '20261022-1300'
            foreach ($part in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $existing $part) -Force | Out-Null }
            # The named locations read was refused, so the snapshot has six of its seven files.
            foreach ($n in 'policies', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { Set-Content -LiteralPath (Join-Path $existing 'evidence' "$n.json") -Value '[]' }
            $null = Start-PostureRun -Client $client -Folder $existing -Collector Entra -NoBrowser -AllowSleep -PassThru 6>$null
            Should -Invoke Invoke-PostureCollection -Times 1 -Exactly -Scope It -ParameterFilter { -not $SkipCaSnapshot -and $OutputFolder -eq (Join-Path $existing 'evidence') }
        }
    }

    It 'takes the snapshot again when its seven files are there but the journal says it was read in part' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $existing = Join-Path $script:TestOutRoot '20261022-1400'
            foreach ($part in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $existing $part) -Force | Out-Null }
            # A group's members could not be read: every file is written, and the journal says the snapshot failed.
            foreach ($n in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { Set-Content -LiteralPath (Join-Path $existing 'evidence' "$n.json") -Value '[]' }
            Set-Content -LiteralPath (Join-Path $existing 'logs' 'journal.jsonl') -Value @(
                (@{ kind = 'collector'; state = 'started'; collector = 'ConditionalAccess' } | ConvertTo-Json -Compress)
                (@{ kind = 'collector'; state = 'failed'; collector = 'ConditionalAccess'; notRead = @(); readInPart = @('group-scope.json') } | ConvertTo-Json -Compress)
            )
            $null = Start-PostureRun -Client $client -Folder $existing -Collector Entra -NoBrowser -AllowSleep -PassThru 6>$null
            Should -Invoke Invoke-PostureCollection -Times 1 -Exactly -Scope It -ParameterFilter { -not $SkipCaSnapshot -and $OutputFolder -eq (Join-Path $existing 'evidence') }
        }
    }

    It 'takes only the snapshot into an existing run when no collector is named, and nothing when the snapshot is whole' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $existing = Join-Path $script:TestOutRoot '20261022-1500'
            foreach ($part in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $existing $part) -Force | Out-Null }
            Set-Content -LiteralPath (Join-Path $existing 'logs' 'journal.jsonl') -Value (@{ kind = 'collector'; state = 'started'; collector = 'ConditionalAccess' } | ConvertTo-Json -Compress)
            # What Resume-PostureRun asks for when the snapshot is all that is left to collect.
            $null = Start-PostureRun -Client $client -Folder $existing -Collector @() -NoBrowser -AllowSleep -PassThru 6>$null
            Should -Invoke Invoke-PostureCollection -Times 1 -Exactly -Scope It -ParameterFilter { -not $SkipCaSnapshot -and @($Collector).Count -eq 0 -and $OutputFolder -eq (Join-Path $existing 'evidence') }

            $whole = Join-Path $script:TestOutRoot '20261022-1600'
            foreach ($part in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $whole $part) -Force | Out-Null }
            foreach ($n in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { Set-Content -LiteralPath (Join-Path $whole 'evidence' "$n.json") -Value '[]' }
            $null = Start-PostureRun -Client $client -Folder $whole -Collector @() -NoBrowser -AllowSleep -PassThru 6>$null
            Should -Invoke Invoke-PostureCollection -Times 0 -Exactly -Scope It -ParameterFilter { $OutputFolder -eq (Join-Path $whole 'evidence') }
        }
    }

    It 'refuses a client folder that belongs to another tenant before anything is read' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $other = Join-Path $root 'clients' 'other'
            New-Item -ItemType Directory -Path $other -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $other 'profile.json') -Value (@{ tenantId = '44444444-4444-4444-4444-444444444444' } | ConvertTo-Json)
            { Start-PostureRun -Client $other -OutRoot $script:TestOutRoot 6>$null } | Should -Throw '*belongs to tenant 44444444*'
            Should -Invoke Invoke-PostureCollection -Times 0 -Exactly -Scope It
        }
    }

    It 'skips what is not installed with a note that says how to install it, and names the default client folder after the tenant' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $script:Calls.Clear()
            Mock Get-Module { $false } -ParameterFilter { $ListAvailable }
            $result = Start-PostureRun -OutRoot $script:TestOutRoot -SkipReport -NoBrowser -PassThru 6>$null
            $result.Client | Should -Be (Join-Path $root 'home' 'tenantkeep' 'clients' 'contoso-ltd')
            $result.Skipped['Exchange'] | Should -Match 'Install-Module ExchangeOnlineManagement'
            $result.Skipped['SharePoint'] | Should -Match 'Install-Module PnP.PowerShell'
            $result.Skipped['Azure'] | Should -Match 'Az.Accounts'
            $result.Report | Should -BeNullOrEmpty
            @($script:Calls) | Should -Be @('signin', 'signin:services', 'awake', 'collect:Entra+SignIns+Intune+Defender+PowerBI+PowerPlatform', 'profile', 'sleep-ok') -Because 'Power Platform needs no module, so the second sign-in is still made for it'
        }
    }

    It 'skips Azure, Teams and Power Platform with the link, and opens no second sign-in, when the organisation has not approved the second app' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            Mock Test-PostureServicesAccess { @{ status = 'absent'; reason = 'This organisation has not approved TenantKeep Posture for Azure, Teams and Power Platform, the app they are read through. An administrator approves it once, here: https://login.microsoftonline.com/organizations/v2.0/adminconsent?client_id=cccccccc-0000-0000-0000-000000000003' } }
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -SkipReport -NoBrowser -PassThru 6>$null
            foreach ($name in 'Azure', 'Teams', 'PowerPlatform') { $result.Skipped[$name] | Should -Match 'not read: This organisation has not approved .*adminconsent\?client_id=' -Because $name }
            $result.Skipped['PowerPlatform'] | Should -Match '^Power Platform not read'
            @($script:Calls) | Should -Not -Contain 'signin:services' -Because 'a tenant that never approved the app sees no second browser window'
            @($script:Calls) | Should -Not -Contain 'connect:azure'
            @($script:Calls) | Should -Not -Contain 'connect:teams'
            @($script:Calls | Where-Object { $_ -like 'collect:Entra*' }) | Should -Be @('collect:Entra+SignIns+Intune+Defender+PowerBI') -Because 'Power BI is on the main app, and the rest of the run is the same'
            @($script:Calls) | Should -Contain 'collect:SharePoint'
            Mock Test-PostureServicesAccess { @{ status = 'present'; reason = '' } }
        }
    }

    It 'makes no second sign-in for a run that reads none of the three, and says why when that sign-in fails' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            $null = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, PowerBI -SkipReport -NoBrowser -PassThru 6>$null
            @($script:Calls) | Should -Not -Contain 'signin:services'
            Should -Invoke Test-PostureServicesAccess -Times 0 -Exactly -Scope It
            @($script:Calls) | Should -Contain 'collect:Entra+PowerBI'
            $script:Calls.Clear()
            Mock Connect-PostureSession { throw 'A Conditional Access policy blocked the sign-in to TenantKeep Posture for Azure, Teams and Power Platform (app id cccccccc-0000-0000-0000-000000000003).' } -ParameterFilter { $Services }
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, Azure, Teams -SkipReport -NoBrowser -PassThru 6>$null
            $result.Skipped['Azure'] | Should -Match '^Azure not read: A Conditional Access policy blocked the sign-in'
            $result.Skipped['Teams'] | Should -Match '^Teams not read: A Conditional Access policy'
            @($script:Calls) | Should -Not -Contain 'connect:azure'
            @($script:Calls) | Should -Contain 'collect:Entra' -Because 'the rest of the run is the same'
        }
    }

    It 'gives the link for one API when the organisation approved the second app without it' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            Mock Connect-PostureService { throw 'Sign-in failed (invalid_grant): AADSTS65001: The user or administrator has not consented to use the application.' } -ParameterFilter { $Name -eq 'azure' }
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -Collector Entra, Azure, Teams -SkipReport -NoBrowser -PassThru 6>$null
            $result.Skipped['Azure'] | Should -Match '^Azure not read: this organisation has not approved the Azure read\. An administrator approves it once, here: https://login\.microsoftonline\.com/.+client_id=cccccccc-0000-0000-0000-000000000003'
            [uri]::UnescapeDataString($result.Skipped['Azure']) | Should -Match 'User\.Read https://management\.core\.windows\.net//user_impersonation&' -Because 'the link names Azure and what signing in needs, and no other API'
            @($script:Calls) | Should -Contain 'collect:Teams' -Because 'Teams was approved and is read'
        }
    }

    It 'reads SharePoint through Graph alone, with no second sign-in, when the SharePoint app is not granted to the admin' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            Mock Test-PostureSharePointAccess { @{ status = 'notGranted'; reason = 'The SharePoint app is in this tenant but not granted to the account signed in.' } }
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -SkipReport -NoBrowser -PassThru 6>$null
            $result.Skipped['SharePoint'] | Should -Match 'not granted to the account signed in'
            @($script:Calls) | Should -Not -Contain 'signin:sharepoint'
            @($script:Calls) | Should -Contain 'collect:Teams'
            Mock Test-PostureSharePointAccess { @{ status = 'granted'; reason = '' } }
        }
    }

    It 'leaves Power BI and Power Platform out, each with its own consent link, when the tenant has not approved them' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            # The broker's answer for a permission nobody approved: only for the two optional resources.
            Mock Get-PostureToken { throw 'invalid_grant: AADSTS65001: The user or administrator has not consented to use the application.' } -ParameterFilter { $Resource -in 'powerbi', 'powerplatform' }
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -SkipReport -NoBrowser -PassThru 6>$null
            foreach ($name in 'PowerBI', 'PowerPlatform') {
                $result.Skipped[$name] | Should -Match 'has not approved' -Because $name
                $result.Skipped[$name] | Should -Match 'v2\.0/adminconsent\?client_id=' -Because 'the reason carries the link that fixes it'
            }
            $result.Skipped['PowerBI'] | Should -Match 'client_id=e5b148e7-9689-40b2-9b09-9d0bef133049' -Because 'Power BI has a read-only permission, which is on the main app'
            $result.Skipped['PowerPlatform'] | Should -Match 'client_id=cccccccc-0000-0000-0000-000000000003' -Because 'Power Platform has none, so it is approved on the second app'
            [uri]::UnescapeDataString($result.Skipped['PowerBI']) | Should -Not -Match 'powerapps'
            [uri]::UnescapeDataString($result.Skipped['PowerPlatform']) | Should -Not -Match 'powerbi|user_impersonation' -Because 'each link names one optional API'
            @($script:Calls) | Should -Contain 'signin:services' -Because 'the second app is in the tenant; only Power Platform was not approved on it'
            @($script:Calls | Where-Object { $_ -like 'collect:*' -and $_ -match 'PowerBI|PowerPlatform' }).Count | Should -Be 0
            @($script:Calls | Where-Object { $_ -like 'collect:Entra*' }).Count | Should -Be 1 -Because 'the rest of the run is the same'
            Mock Get-PostureToken { 'tok' }
        }
    }

    It 'warns once when a module is older than the tested version and still runs its collector' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = $script:Client } {
            $script:Calls.Clear()
            Mock Get-Module { [pscustomobject]@{ Name = $Name; Version = [version]'1.0.0' } } -ParameterFilter { $ListAvailable }
            $result = Start-PostureRun -Client $client -OutRoot $script:TestOutRoot -SkipReport -NoBrowser -PassThru -WarningVariable warn 6>$null
            $result.Skipped.Keys | Should -Not -Contain 'SharePoint' -Because "$($result.Skipped['SharePoint'])"
            @($script:Calls) | Should -Contain 'collect:SharePoint+Teams'
            @($script:Calls) | Should -Contain 'child:Exchange+Purview'
            @($warn | Where-Object { "$_" -match '^PnP\.PowerShell 1\.0\.0 is older' }).Count | Should -Be 1
            @($warn | Where-Object { "$_" -match '^Az\.Accounts 1\.0\.0 is older' }).Count | Should -Be 1
            @($warn | Where-Object { "$_" -match '^ExchangeOnlineManagement 1\.0\.0 is older' }).Count | Should -Be 1
        }
    }

    It 'prints a command to collect again that finds this run: by the client''s name under its own root, by the folder under another -OutRoot' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            # A client of the default clients folder, as "-Client kainor" names one. The run folder is made under
            # whatever root Start-PostureRun was given, as New-PostureRunFolder does.
            $client = Join-Path $root 'home' 'tenantkeep' 'clients' 'kainor'
            New-Item -ItemType Directory -Path $client -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $client 'profile.json') -Value (@{ tenantId = $script:TestTid; clientName = 'Kainor' } | ConvertTo-Json)
            Mock New-PostureRunFolder { $f = Join-Path $OutRoot $script:NextStamp; foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $f $p) -Force | Out-Null }; Get-PostureRunLayout -Folder $f }
            # The collection writes three failures whose cause a second attempt can change (errors.txt, see BeforeAll).
            $stamp = $script:NextStamp; $script:NextStamp = '20261022-1200'
            try {
                $hint = { param($Lines) @($Lines | ForEach-Object { "$_" } | Where-Object { $_ -match 'Then collect only what failed' }) }

                # Under the client's own output root (no -OutRoot, no outputRoot in the profile): the name finds it.
                $own = Join-Path $root 'home' 'tenantkeep' 'evidence' '20261022-1200'
                $lines = Start-PostureRun -Client kainor -Collector Entra -SkipReport -NoBrowser -AllowSleep 6>&1
                $said = @(& $hint $lines)
                $said.Count | Should -Be 1
                $said[0] | Should -Match ([regex]::Escape('Resume-PostureRun -Client kainor') + '$')
                Find-PostureLatestRun -Client kainor | Should -Be $own -Because 'the command printed resumes this run'

                # Under another -OutRoot: -Client would look in the client's own root and not find it, so the folder.
                $elsewhere = Join-Path $root 'audit' 'evidence'
                $lines = Start-PostureRun -Client kainor -OutRoot $elsewhere -Collector Entra -SkipReport -NoBrowser -AllowSleep 6>&1
                $said = @(& $hint $lines)
                $said.Count | Should -Be 1
                $said[0] | Should -Match ([regex]::Escape("Resume-PostureRun -Path '$(Join-Path $elsewhere '20261022-1200')'") + '$')
                Find-PostureLatestRun -Client kainor | Should -Not -Be (Join-Path $elsewhere '20261022-1200') -Because '-Client kainor does not find a run under another root'
            }
            finally { $script:NextStamp = $stamp }
        }
    }

    Context 'the organisation''s own app registration' {
        BeforeAll {
            InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
                $script:OwnClient = Join-Path $root 'clients' 'own-app'
                New-Item -ItemType Directory -Path $script:OwnClient -Force | Out-Null
                $script:OwnProfile = Join-Path $script:OwnClient 'profile.json'
                # The sign-in answers with the app it was asked for, as the real one does.
                Mock Connect-PostureSession {
                    if ($SharePoint) { $script:Calls.Add('signin:sharepoint'); return @{} }
                    if ($Services) { $script:Calls.Add('signin:services'); return @{ account = 'admin@contoso.example'; clientId = $(if ($ClientId) { $ClientId } else { 'cccccccc-0000-0000-0000-000000000003' }); allowedPermissions = @($AllowPermission) } }
                    $script:Calls.Add('signin')
                    @{ tenantId = $script:TestTid; tenantName = 'contoso'; tenantDisplayName = 'Contoso Ltd'; account = 'admin@contoso.example'; clientId = $(if ($ClientId) { $ClientId } else { 'e5b148e7-9689-40b2-9b09-9d0bef133049' }); allowedPermissions = @($AllowPermission); scopes = @('Policy.Read.All'); expiresUtc = [datetime]::UtcNow.AddHours(1) }
                }
            }
        }

        It 'signs in with the profile''s clientId and servicesClientId, and records which registration each sign-in used' {
            InModuleScope TenantKeep.Posture {
                $script:Calls.Clear()
                Set-Content -LiteralPath $script:OwnProfile -Value (@{ tenantId = $script:TestTid; clientId = '11111111-aaaa-bbbb-cccc-000000000001'; servicesClientId = '11111111-aaaa-bbbb-cccc-000000000002' } | ConvertTo-Json)
                $script:NextStamp = '20261204-0900'
                $result = Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra, Azure -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { -not $Services -and -not $SharePoint -and $ClientId -eq '11111111-aaaa-bbbb-cccc-000000000001' }
                Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { $Services -and $ClientId -eq '11111111-aaaa-bbbb-cccc-000000000002' }
                Should -Invoke Test-PostureServicesAccess -Times 1 -Exactly -Scope It -ParameterFilter { $ClientId -eq '11111111-aaaa-bbbb-cccc-000000000002' } -Because 'whether the organisation has the app is asked of the app the run will sign in to'
                $plan = Get-Content -Raw (Join-Path $result.Folder 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
                $plan['runAs']['signIn']['main']['clientId'] | Should -Be '11111111-aaaa-bbbb-cccc-000000000001'
                $plan['runAs']['signIn']['main']['registration'] | Should -Be 'own'
                $plan['runAs']['signIn']['services']['clientId'] | Should -Be '11111111-aaaa-bbbb-cccc-000000000002'
                $plan['runAs']['signIn']['services']['registration'] | Should -Be 'own'
                @($plan['runAs']['signIn']['namedPermissions']).Count | Should -Be 0
            }
        }

        It 'lets -ClientId and -ServicesClientId win over the profile, and passes -AllowPermission to both sign-ins' {
            InModuleScope TenantKeep.Posture {
                $script:Calls.Clear()
                $script:NextStamp = '20261204-0910'
                $result = Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra, Azure -ClientId '22222222-aaaa-bbbb-cccc-000000000001' -ServicesClientId '22222222-aaaa-bbbb-cccc-000000000002' -AllowPermission 'Mail.Send' -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { -not $Services -and -not $SharePoint -and $ClientId -eq '22222222-aaaa-bbbb-cccc-000000000001' -and @($AllowPermission) -join ',' -eq 'Mail.Send' }
                Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { $Services -and $ClientId -eq '22222222-aaaa-bbbb-cccc-000000000002' -and @($AllowPermission) -join ',' -eq 'Mail.Send' }
                $plan = Get-Content -Raw (Join-Path $result.Folder 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
                $plan['runAs']['signIn']['main']['clientId'] | Should -Be '22222222-aaaa-bbbb-cccc-000000000001'
                @($plan['runAs']['signIn']['namedPermissions']) | Should -Be @('Mail.Send') -Because 'a run that named a permission that can write says so'
                $plan['runAs']['signIn'].Contains('allowedPermissions') | Should -BeFalse -Because 'what was named is not recorded as what a token carried'
            }
        }

        It 'records each permission the manifest names that its own registration''s token lacks, and nothing for the shipped app' {
            InModuleScope TenantKeep.Posture {
                $b64 = { param($o) [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
                $jwt = { param($claims) "$(& $b64 @{ alg = 'none' }).$(& $b64 $claims).sig" }
                $graph = @((Get-PostureAppManifest)['byName']['graph']['scopes'] | Where-Object { $_ -notin 'openid', 'profile', 'offline_access' -and $_ -ne 'AuditLog.Read.All' })
                $saved = $script:PostureSession
                $script:PostureSession = @{ tokens = @{ graph = @{ accessToken = (& $jwt @{ aud = 'https://graph.microsoft.com'; scp = ($graph -join ' ') }); expiresUtc = [datetime]::UtcNow.AddHours(1) } } }
                try {
                    $script:Calls.Clear()
                    Set-Content -LiteralPath $script:OwnProfile -Value (@{ tenantId = $script:TestTid; clientId = '11111111-aaaa-bbbb-cccc-000000000001' } | ConvertTo-Json)
                    $script:NextStamp = '20261204-0915'
                    $result = Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                    $plan = Get-Content -Raw (Join-Path $result.Folder 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
                    $missing = @($plan['runAs']['signIn']['main']['missing'])
                    $missing.Count | Should -Be 1
                    $missing[0]['scope'] | Should -Be 'AuditLog.Read.All'
                    $missing[0]['label'] | Should -Be 'Microsoft Graph'
                    $missing[0]['neededBy'] | Should -Match 'Entra: '

                    # The shipped app, with the same token: no comparison.
                    Set-Content -LiteralPath $script:OwnProfile -Value (@{ tenantId = $script:TestTid } | ConvertTo-Json)
                    $script:NextStamp = '20261204-0916'
                    $result = Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                    $plan = Get-Content -Raw (Join-Path $result.Folder 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
                    $plan['runAs']['signIn']['main'].Contains('missing') | Should -BeFalse
                }
                finally { $script:PostureSession = $saved }
            }
        }

        It 'gives Power BI, Power Platform and Azure the Entra admin center step for its own registrations, with no TenantKeep website' {
            InModuleScope TenantKeep.Posture {
                $script:Calls.Clear()
                Set-Content -LiteralPath $script:OwnProfile -Value (@{ tenantId = $script:TestTid; clientId = '11111111-aaaa-bbbb-cccc-000000000001'; servicesClientId = '11111111-aaaa-bbbb-cccc-000000000002' } | ConvertTo-Json)
                Mock Get-PostureToken { throw 'invalid_grant: AADSTS65001: The user or administrator has not consented to use the application.' } -ParameterFilter { $Resource -in 'powerbi', 'powerplatform' }
                Mock Connect-PostureService { throw 'AADSTS65001: The user or administrator has not consented to use the application.' } -ParameterFilter { $Name -eq 'azure' }
                try {
                    $script:NextStamp = '20261204-0917'
                    $result = Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra, Azure, PowerBI, PowerPlatform -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                    $result.Skipped['PowerBI'] | Should -Match 'All applications > 11111111-aaaa-bbbb-cccc-000000000001 > API permissions'
                    $result.Skipped['PowerPlatform'] | Should -Match 'All applications > 11111111-aaaa-bbbb-cccc-000000000002 > API permissions'
                    $result.Skipped['Azure'] | Should -Match 'All applications > 11111111-aaaa-bbbb-cccc-000000000002 > API permissions'
                    foreach ($name in 'PowerBI', 'PowerPlatform', 'Azure') {
                        $result.Skipped[$name] | Should -Not -Match 'e5b148e7-9689-40b2-9b09-9d0bef133049|cccccccc-0000-0000-0000-000000000003' -Because "$name was signed in through the organisation's own registration"
                        $result.Skipped[$name] | Should -Not -Match 'tenantkeep\.app|v2\.0/adminconsent' -Because 'an organisation''s own registration involves no TenantKeep website'
                        $result.Skipped[$name] | Should -Match "New-PostureOwnApp\.ps1 -TenantId $([regex]::Escape($script:TestTid))"
                    }
                }
                finally { Mock Get-PostureToken { 'tok' }; Mock Connect-PostureService { $script:Calls.Add("connect:$Name") } }
            }
        }

        It 'signs in through the shipped apps when neither the parameters nor the profile name one, and records them as shipped' {
            InModuleScope TenantKeep.Posture {
                $script:Calls.Clear()
                Set-Content -LiteralPath $script:OwnProfile -Value (@{ tenantId = $script:TestTid } | ConvertTo-Json)
                $script:NextStamp = '20261204-0920'
                $result = Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra, Azure -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { -not $Services -and -not $SharePoint -and -not $ClientId }
                Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { $Services -and -not $ClientId }
                $plan = Get-Content -Raw (Join-Path $result.Folder 'logs' 'run.json') | ConvertFrom-Json -AsHashtable
                $plan['runAs']['signIn']['main']['registration'] | Should -Be 'shipped'
                $plan['runAs']['signIn']['main']['clientId'] | Should -Be 'e5b148e7-9689-40b2-9b09-9d0bef133049'
                $plan['runAs']['signIn']['services']['registration'] | Should -Be 'shipped'
            }
        }

        It 'finds the profile by -TenantId before the sign-in when no -Client is given' {
            InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
                param($root)
                $script:Calls.Clear()
                # A home folder of its own: other tests leave client folders for the same tenant in the shared one.
                $script:OwnHome = Join-Path $root 'home-by-tenant'
                Mock Get-PostureHomeRoot { $script:OwnHome }
                $named = Join-Path $script:OwnHome 'tenantkeep' 'clients' 'contoso-own'
                New-Item -ItemType Directory -Path $named -Force | Out-Null
                Set-Content -LiteralPath (Join-Path $named 'profile.json') -Value (@{ tenantId = $script:TestTid; clientId = '33333333-aaaa-bbbb-cccc-000000000001' } | ConvertTo-Json)
                $script:NextStamp = '20261204-0930'
                try {
                    $result = Start-PostureRun -TenantId $script:TestTid -OutRoot $script:TestOutRoot -Collector Entra -SkipReport -NoBrowser -AllowSleep -PassThru 6>$null
                    Should -Invoke Connect-PostureSession -Times 1 -Exactly -Scope It -ParameterFilter { -not $Services -and $ClientId -eq '33333333-aaaa-bbbb-cccc-000000000001' }
                    $result.Client | Should -Be $named
                }
                finally { Remove-Item -LiteralPath $named -Recurse -Force }
            }
        }

        It 'refuses, before collecting, a client folder found only after the sign-in whose profile names another registration' {
            InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
                param($root)
                $script:Calls.Clear()
                # No -Client and no -TenantId: the folder is named after the tenant, so its profile is read after the sign-in.
                $default = Join-Path $root 'home' 'tenantkeep' 'clients' 'contoso-ltd'
                New-Item -ItemType Directory -Path $default -Force | Out-Null
                Set-Content -LiteralPath (Join-Path $default 'profile.json') -Value (@{ tenantId = $script:TestTid; clientId = '44444444-aaaa-bbbb-cccc-000000000001' } | ConvertTo-Json)
                try {
                    { Start-PostureRun -OutRoot $script:TestOutRoot -Collector Entra -SkipReport -NoBrowser -AllowSleep 6>$null } | Should -Throw '*44444444-aaaa-bbbb-cccc-000000000001*-Client*'
                    Should -Invoke Invoke-PostureCollection -Times 0 -Exactly -Scope It
                }
                finally { Remove-Item -LiteralPath (Join-Path $default 'profile.json') -Force }
            }
        }

        It 'keeps refusing a client folder that belongs to another tenant, whatever registration its profile names' {
            InModuleScope TenantKeep.Posture {
                Set-Content -LiteralPath $script:OwnProfile -Value (@{ tenantId = '44444444-4444-4444-4444-444444444444'; clientId = '11111111-aaaa-bbbb-cccc-000000000001' } | ConvertTo-Json)
                { Start-PostureRun -Client $script:OwnClient -OutRoot $script:TestOutRoot -Collector Entra -NoBrowser -AllowSleep 6>$null } | Should -Throw '*belongs to tenant 44444444*'
                Should -Invoke Invoke-PostureCollection -Times 0 -Exactly -Scope It
            }
        }
    }
}

Describe 'Start-PostureRun and the trial' {
    It 'prints the trial link with the tenant id when there is no Full licence, and stays quiet with one, without any web request' {
        InModuleScope TenantKeep.Posture -Parameters @{ client = (Join-Path $script:Client 'trial') ; outRoot = $script:OutRoot; tid = $script:Tid } {
            Mock Connect-PostureSession { @{ tenantId = $tid; tenantName = 'contoso'; tenantDisplayName = 'Contoso Ltd'; account = 'admin@contoso.example'; clientId = 'x' } }
            Mock Assert-PostureGraphScope { @{ TenantId = $tid; Scopes = @('Policy.Read.All') } }
            Mock Get-PostureTenantSize { @{ users = 40; devices = 12; groups = 9 } }
            Mock Get-Module { $false } -ParameterFilter { $ListAvailable }
            Mock Get-Module { @() } -ParameterFilter { -not $ListAvailable }
            Mock New-PostureRunFolder { $f = Join-Path $outRoot '20261027-0900'; foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $f $p) -Force | Out-Null }; Get-PostureRunLayout -Folder $f }
            Mock Invoke-PostureCollection { [pscustomobject]@{ Folder = $OutputFolder; Errors = @(); Files = @() } }
            Mock Enable-PostureKeepAwake { $null }
            Mock Write-Progress { }
            Mock New-PostureProfile { }
            Mock Invoke-WebRequest { throw 'no web requests' }
            Mock Invoke-RestMethod { throw 'no web requests' }
            Mock Get-PostureLicense { [pscustomobject]@{ Valid = $false; Tier = 'none'; Reason = 'No licence file found.' } }
            $out = Start-PostureRun -Client $client -OutRoot $outRoot -Collector Entra -SkipReport -NoBrowser 6>&1 | Out-String
            $out | Should -Match ([regex]::Escape("https://tenantkeep.app/trial/?tenant=$tid"))
            Mock Get-PostureLicense { [pscustomobject]@{ Valid = $true; Tier = 'full'; Reason = 'Valid.' } }
            $out = Start-PostureRun -Client $client -OutRoot $outRoot -Collector Entra -SkipReport -NoBrowser 6>&1 | Out-String
            $out | Should -Not -Match 'tenantkeep\.app/trial'
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly -Scope It
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly -Scope It
        }
    }
}

Describe 'The child process hand-off' {
    It 'passes the request over standard input to a fresh PowerShell and returns its exit code' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $echo = Join-Path $root 'stdin.json'
            $code = Start-PostureChildCollection -Request @{ collectors = @('Exchange'); tokens = @{ exchange = @{ accessToken = 'secret-token' } } } -Command "[Console]::In.ReadToEnd() | Set-Content -LiteralPath '$echo'; exit 3"
            $code | Should -Be 3
            $seen = Get-Content -Raw -LiteralPath $echo | ConvertFrom-Json -AsHashtable
            $seen['tokens']['exchange']['accessToken'] | Should -Be 'secret-token'
        }
    }

    It 'starts a child whose module is in a folder with a quote of any kind in its name' {
        # Not the real module: one of the same name, in a folder PowerShell would read a quote out of.
        $folder = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-child o$([char]0x2019)b'rien $([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $folder | Out-Null
        'function Invoke-PostureChildCollection { 7 }' | Set-Content -LiteralPath (Join-Path $folder 'TenantKeep.Posture.psm1')
        New-ModuleManifest -Path (Join-Path $folder 'TenantKeep.Posture.psd1') -RootModule 'TenantKeep.Posture.psm1' -FunctionsToExport 'Invoke-PostureChildCollection'
        try {
            $code = InModuleScope TenantKeep.Posture -Parameters @{ Folder = $folder } {
                $was = $script:ModuleRoot
                try {
                    $script:ModuleRoot = $Folder
                    $p = Start-PostureChildCollection -Request @{ collectors = @('Exchange') } -NoWait -Confirm:$false
                    if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'the child did not end' }
                    $p.ExitCode
                }
                finally { $script:ModuleRoot = $was }
            }
            $code | Should -Be 7
        }
        finally { Remove-Item -LiteralPath $folder -Recurse -Force }
    }

    It 'the child side opens Graph and each named service with the tokens it was given, never a refresh token, and counts failures' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $script:ChildCalls = [System.Collections.Generic.List[string]]::new()
            Mock Connect-PostureService { $script:ChildCalls.Add("connect:$Name"); if ($Name -eq 'purview') { throw 'no purview for you' } }
            # The collection lists each file as it writes it. In the second process that list must not reach the console.
            Mock Invoke-PostureCollection { $script:ChildCalls.Add("collect:$($Collector -join '+'):$(Split-Path $OutputFolder -Leaf)"); Write-Information 'exo-01-orgconfig.json                            1' -InformationAction Continue }
            $exp = [datetime]::UtcNow.AddMinutes(50).ToString('o')
            $json = @{ clientId = 'c'; tenantId = 't'; tenantName = 'contoso'; account = 'a@b'; folder = (Join-Path $root 'run1'); profilePath = ''; collectors = @('Exchange', 'Purview'); purviewSignIn = 'device'; tokens = @{ graph = @{ accessToken = 'g'; expiresUtc = $exp }; exchange = @{ accessToken = 'e'; expiresUtc = $exp } } } | ConvertTo-Json -Depth 10
            New-Item -ItemType Directory -Path (Join-Path $root 'run1') -Force | Out-Null
            $all = @(Invoke-PostureChildCollection -InputJson $json 6>&1)
            $failed = @($all | Where-Object { $_ -is [int] })[0]
            $failed | Should -Be 1
            @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and "$_" -match '\.json\s+\d' }) | Should -BeNullOrEmpty -Because 'the main process draws its progress on the same console, and a line written from here lands on top of it'
            @($script:ChildCalls) | Should -Be @('connect:graph', 'connect:purview', 'connect:exchange', 'collect:Exchange:run1') -Because 'Purview signs in first, while the admin is still at the screen'
            Get-Content -Raw (Join-Path $root 'run1' 'errors.txt') | Should -Match 'Purview collector :: no purview for you'
            $script:PostureSession['refreshToken'] | Should -Be ''
            $script:PostureSession['purviewSignIn'] | Should -Be 'device'
            (Get-PostureToken -Resource exchange) | Should -Be 'e'
            { Invoke-PostureChildCollection -InputJson ($json -replace [regex]::Escape($exp), [datetime]::UtcNow.AddMinutes(-1).ToString('o')) 6>$null } | Should -Throw '*already expired*'
            $script:PostureSession = $null
        }
    }
}

Describe 'Run conveniences' {
    It 'keeps a Mac awake with caffeinate tied to this process, and lets it go' {
        InModuleScope TenantKeep.Posture {
            Mock Get-Command { [pscustomobject]@{ Name = 'caffeinate' } } -ParameterFilter { $Name -eq 'caffeinate' }
            $fake = [pscustomobject]@{ HasExited = $true }
            Mock Start-Process { $fake }
            $h = Enable-PostureKeepAwake -Platform macOS
            $h.method | Should -Be 'caffeinate'
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq 'caffeinate' -and ($ArgumentList -join ' ') -eq "-i -s -w $PID" }
            { Disable-PostureKeepAwake -Handle $h } | Should -Not -Throw
            Mock Get-Command { $null } -ParameterFilter { $Name -eq 'caffeinate' }
            Enable-PostureKeepAwake -Platform macOS | Should -BeNullOrEmpty -Because 'no keep-awake tool means none, not an error'
        }
    }

    It 'estimates the time left from the last run of the same tenant and from the pace of the phase under way' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $out = Join-Path $root 'estimate'
            $old = Join-Path $out '20261101-0900'; New-Item -ItemType Directory -Path $old -Force | Out-Null
            @{ tenantId = 't1'; timings = @{ Entra = @{ seconds = 600; steps = 20 }; Intune = @{ seconds = 300; steps = 10 } } } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $old 'collection.json')
            $e = Get-PostureRunEstimate -OutRoot $out -TenantId 't1'
            $e.Entra.seconds | Should -Be 600
            (Get-PostureRunEstimate -OutRoot $out -TenantId 'other').Count | Should -Be 0
            Mock Write-Progress { }
            Start-PostureProgress -Phase 'Entra', 'Intune' -Estimate $e -Confirm:$false
            Set-PostureProgressPhase -Name 'Entra' -Confirm:$false
            $s = Get-PostureProgressState
            $s.remaining | Should -BeGreaterThan 850 -Because 'all of Entra and Intune are still ahead'
            $s.phase | Should -Be 'Entra ID'
            Set-PostureProgressPhase -Name 'Intune' -Confirm:$false
            (Get-PostureProgressState).remaining | Should -BeLessOrEqual 300
            Complete-PostureProgress -Confirm:$false
            $script:PostureProgress | Should -BeNullOrEmpty
            { Step-PostureProgress -Label 'after the run' -Confirm:$false } | Should -Not -Throw -Because 'outside a run the hooks do nothing'
        }
    }

    It 'merges the manifest of two processes writing into one folder: collectors, API versions, scopes and timings' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $f = Join-Path $root 'merge'; New-Item -ItemType Directory -Path $f -Force | Out-Null
            @{ collectors = @('Purview'); graphApiVersions = @('beta'); scopes = @('X.Read'); timings = @{ Purview = @{ seconds = 12; steps = 1 } }; timestampUtc = '2026-11-20T10:00:00Z' } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $f 'collection.json')
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; Scopes = @('Y.Read', 'Policy.Read.All', 'Directory.Read.All', 'Group.Read.All') } }
            Mock Invoke-PostureEntraCollection { $null = $script:GraphApiVersionsUsed.Add('v1.0'); @{ files = @() } }
            $r = Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -OutputFolder $f -PassThru -WarningAction SilentlyContinue
            $m = Get-Content -Raw (Join-Path $f 'collection.json') | ConvertFrom-Json -AsHashtable
            @($m.collectors) | Should -Be @('Purview', 'Entra')
            @($m.graphApiVersions) | Should -Be @('beta', 'v1.0') -Because 'each process records the versions it used and neither overwrites the other'
            @($m.scopes) | Should -Contain 'X.Read'
            $m.timings.Purview.seconds | Should -Be 12
            $m.timings.Entra.steps | Should -BeGreaterOrEqual 1
            @($r.Collectors) | Should -Contain 'Entra'
        }
    }

    It 'serialises writers on the folder lock' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $f = Join-Path $root 'lock'; New-Item -ItemType Directory -Path $f -Force | Out-Null
            $held = [System.IO.File]::Open((Join-Path $f '.tenantkeep.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            try { $clock = [System.Diagnostics.Stopwatch]::StartNew(); Invoke-PostureFolderLock -Folder $f -TimeoutSeconds 1 -Script { 'ran' } | Should -Be 'ran'; $clock.Elapsed.TotalSeconds | Should -BeGreaterOrEqual 0.9 -Because 'it waited for the holder, then wrote rather than lose the line' }
            finally { $held.Dispose() }
            Invoke-PostureFolderLock -Folder $f -Script { 'free' } | Should -Be 'free'
        }
    }

    It 'lets a block that holds the lock ask for it again without waiting' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            $f = Join-Path $root 'lock-again'; New-Item -ItemType Directory -Path $f -Force | Out-Null
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            Invoke-PostureFolderLock -Folder $f -TimeoutSeconds 5 -Script { Invoke-PostureFolderLock -Folder $f -TimeoutSeconds 5 -Script { 'inner' } } | Should -Be 'inner'
            $clock.Elapsed.TotalSeconds | Should -BeLessThan 2 -Because 'the manifest writer holds the lock while its file write adds a line to the journal'
            $script:PostureLocksHeld.Count | Should -Be 0
            # And the lock is free afterwards for anyone else.
            $held = [System.IO.File]::Open((Join-Path $f '.tenantkeep.lock'), 'OpenOrCreate', 'ReadWrite', 'None'); $held.Dispose()
        }
    }
}
