# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The run's journal (logs/journal.jsonl): steps, files and finished collectors as they happen. Resume reads it to
# know what finished, and the evidence readers read it so a file left from an earlier attempt is never taken for
# this attempt's evidence.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-journal-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    Mock -ModuleName TenantKeep.Posture Write-Host { }
    Mock -ModuleName TenantKeep.Posture Step-PostureProgress { }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null; $script:PostureJournalFolder = $null; $script:PostureCurrentStep = $null }
}

Describe 'The journal of a collection' {
    It 'records a step that finished and one that failed, the files each wrote, and nothing when no collection opened it' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'run1'; New-Item -ItemType Directory -Path $f | Out-Null
            # Outside a collection: nothing is written.
            $null = Invoke-PostureStep -Label 'Quiet' -Folder $f -Script { $null = Write-PostureEvidence -Folder $f -Name 'q' -InputObject @{ a = 1 } -Quiet }
            Join-Path $f 'journal.jsonl' | Should -Not -Exist

            $script:PostureJournalFolder = $f; $script:PostureCurrentCollector = 'Entra'
            try {
                $null = Invoke-PostureStep -Label 'Users' -Folder $f -Script {
                    $null = Write-PostureEvidence -Folder $f -Name '06-users-summary' -InputObject @{ Total = 3 } -Quiet
                    $s = Open-PostureEvidenceStream -Folder $f -Name '06-users' -Csv -Confirm:$false
                    foreach ($i in 1..3) { Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = $i }) }
                    $null = Close-PostureEvidenceStream -Stream $s -Quiet
                }
                $null = Invoke-PostureStep -Label 'Risky users' -Folder $f -Script { throw 'Authorization_RequestDenied: Insufficient privileges' } -WarningAction SilentlyContinue
            }
            finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }

            $entries = @(Read-PostureJournal -Folder $f)
            @($entries | ForEach-Object { "$($_['kind'])/$($_['state'])/$($_['step'])$($_['name'])" }) | Should -Be @('step/started/Users', 'file//Users06-users-summary', 'file//Users06-users', 'step/done/Users', 'step/started/Risky users', 'step/failed/Risky users')
            $file = @($entries | Where-Object { $_['name'] -eq '06-users' })[0]
            $file['rows'] | Should -Be 3
            $file['bytes'] | Should -BeGreaterThan 0
            $file['collector'] | Should -Be 'Entra'
            @($entries | Where-Object { $_['state'] -eq 'failed' })[0]['cause'] | Should -Be 'permission'
            $state = Get-PostureJournalState -Folder $f
            $state.present | Should -BeTrue
            $state.steps['Entra|Users'].state | Should -Be 'done'
            $state.steps['Entra|Risky users'].state | Should -Be 'failed'
        }
    }

    It 'gives a step inside another its own label, and the outer step its label back' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'nested'; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureJournalFolder = $f; $script:PostureCurrentCollector = 'SignIns'
            try {
                $null = Invoke-PostureStep -Label 'Outer' -Folder $f -Script {
                    $null = Invoke-PostureStep -Label 'Inner' -Folder $f -Script { $null = Write-PostureEvidence -Folder $f -Name 'inner' -InputObject @{ a = 1 } -Quiet }
                    $null = Write-PostureEvidence -Folder $f -Name 'outer' -InputObject @{ a = 1 } -Quiet
                }
            }
            finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            $state = Get-PostureJournalState -Folder $f
            $state.files['inner'].step | Should -Be 'Inner'
            $state.files['outer'].step | Should -Be 'Outer'
            $script:PostureCurrentStep | Should -BeNullOrEmpty
        }
    }
}

# Two processes collect into one run folder, and each reads the journal while the other writes it: the writer holds
# the folder's lock, the reader does not. Windows refuses to open a file in a way a handle already on it does not
# share. The reader opened the file sharing reading only, so it failed while the other process wrote, and while it
# read, the other process's line could not be written and was dropped. That is the likely reason the resumed runs of
# tests/ResumeAfterKill.Tests.ps1 ended with one file more in the journal than the unkilled run, on windows-latest
# only (CI, 2026-12-03; which line was dropped is (verify)). A handle in this process is refused the same way as one
# in another. macOS and Linux do not enforce these sharing modes, so there these tests pass either way; Windows is
# where they hold the module to it.
Describe 'A journal shared by two processes' {
    It '<Why>' -ForEach @(
        @{ Why = 'is read while another process holds it open to add a line'; Access = 'Write' }
        @{ Why = 'takes a line while another process holds it open to read it'; Access = 'Read' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Access = $Access } {
            param($Root, $Access)
            $f = Join-Path $Root "shared-$Access"; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureJournalFolder = $f; $script:PostureCurrentCollector = 'Exchange'
            try {
                Write-PostureJournal -Folder $f -Entry ([ordered]@{ kind = 'step'; state = 'started'; collector = 'Exchange'; step = 'Mailboxes' })
                $path = Join-Path $f 'journal.jsonl'
                # The other process's handle, opened as the module opens the journal for that use.
                $other = $(if ($Access -eq 'Write') { [System.IO.FileStream]::new($path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite) }
                    else { [System.IO.FileStream]::new($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite) })
                try {
                    if ($Access -eq 'Write') { @(Read-PostureJournal -Folder $f).Count | Should -Be 1 }
                    else { Write-PostureJournal -Folder $f -Entry ([ordered]@{ kind = 'file'; name = 'exo-09-mailboxes'; collector = 'Exchange'; step = 'Mailboxes'; rows = 3 }) }
                }
                finally { $other.Dispose() }
            }
            finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            $expected = $(if ($Access -eq 'Write') { @('step/started') } else { @('step/started', 'file/exo-09-mailboxes') })
            @(Read-PostureJournal -Folder $f | ForEach-Object { "$($_['kind'])/$($_['state'])$($_['name'])" }) | Should -Be $expected
        }
    }
}

Describe 'A file left from an earlier attempt' {
    BeforeAll {
        # First attempt: both steps write their file. Second attempt: one step fails before writing, the other
        # writes what it could read and then fails on purpose (as the Azure and role holder steps do).
        $script:Run = Join-Path $script:Root 'stale'
        New-Item -ItemType Directory -Path $script:Run | Out-Null
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Run } {
            param($F)
            $script:PostureJournalFolder = $F; $script:PostureCurrentCollector = 'Test'
            try {
                $null = Invoke-PostureStep -Label 'Refused later' -Folder $F -Script { $null = Write-PostureEvidence -Folder $F -Name 'e' -InputObject @(@{ old = $true }) -AsArray -Quiet }
                $null = Invoke-PostureStep -Label 'Partial later' -Folder $F -Script { $null = Write-PostureEvidence -Folder $F -Name 'p' -InputObject @(@{ attempt = 1 }) -AsArray -Quiet }
                $null = Invoke-PostureStep -Label 'Untouched' -Folder $F -Script { $null = Write-PostureEvidence -Folder $F -Name 'u' -InputObject @(@{ attempt = 1 }) -AsArray -Quiet }
                $null = Invoke-PostureStep -Label 'Refused later' -Folder $F -Script { throw 'Authorization_RequestDenied: the role was taken away' } -WarningAction SilentlyContinue
                $null = Invoke-PostureStep -Label 'Partial later' -Folder $F -Script { $null = Write-PostureEvidence -Folder $F -Name 'p' -InputObject @(@{ attempt = 2 }) -AsArray -Quiet; throw 'one subscription refused' } -WarningAction SilentlyContinue
            }
            finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
        }
    }

    It 'is named as stale, and only that one' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Run } { param($F) @(Get-PostureStaleEvidence -Folder $F) | Should -Be @('e') }
    }

    It 'is not read by any reader, while a file written in the attempt that failed and one never tried again are' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Run } {
            param($F)
            Clear-PostureEvidenceCache -Confirm:$false
            Join-Path $F 'e.json' | Should -Exist -Because 'the file is still on disk; it is the reading that stops'
            Read-PostureEvidenceFile -Folder $F -Name 'e' | Should -BeNullOrEmpty
            Read-PostureEvidenceRow -Folder $F -Name 'e' -OnRow { throw 'a stale file was read' } | Should -BeFalse
            Find-PostureEvidenceRow -Folder $F -Name 'e' -Key 'old' -Value 'True' | Should -BeNullOrEmpty
            $p = Read-PostureEvidenceFile -Folder $F -Name 'p'
            @($p)[0]['attempt'] | Should -Be 2 -Because 'what a step wrote before it failed is this attempt''s evidence'
            $u = Read-PostureEvidenceFile -Folder $F -Name 'u'
            @($u)[0]['attempt'] | Should -Be 1
        }
    }

    It 'makes a check that needs it not evaluated, and says the file is left from an earlier attempt' {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CheckEngineFixture.ps1')
        $fx = Initialize-CheckEngineFixture -Root (Join-Path $script:Root 'fx')
        InModuleScope TenantKeep.Posture -Parameters @{ Fx = $fx; Ev = $script:Run } {
            param($Fx, $Ev)
            $catalog = Import-PostureCheckCatalog -Path $Fx.Checks
            $run = Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline (Import-PostureBaseline -Baseline (Join-Path $Fx.Baselines 'standard.json')) -OrgProfile (Import-PostureProfile) -Evidence $Ev -FactProvider @{ test = $Fx.Provider }
            $r = @($run.results | Where-Object { $_.id -eq 'TS-001' })[0]
            $r.status | Should -Be 'notEvaluated' -Because 'TS-001 names e.json as its evidence'
            $r.reason | Should -Match 'e is left from an earlier attempt and the step that writes it did not write it again'
        }
    }

    It 'names the file a step wrote and then failed as read in part, with the step''s own message, and only that one' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Run } {
            param($F)
            $partial = @(Get-PosturePartialEvidence -Folder $F)
            @($partial | ForEach-Object { $_.name }) | Should -Be @('p') -Because 'e is stale, u was written by a step that finished'
            $partial[0].step | Should -Be 'Partial later'
            $partial[0].collector | Should -Be 'Test'
            $partial[0].why | Should -Be 'one subscription refused'
        }
    }

    It 'still names it as read in part when the step is later skipped because the sign-in ended' {
        # A resume reaches the step after the sign-in ended: it is not attempted, so what it wrote and failed stands.
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'partial-then-skipped'; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureJournalFolder = $f; $script:PostureCurrentCollector = 'Test'
            try {
                $null = Invoke-PostureStep -Label 'Partial later' -Folder $f -Script { $null = Write-PostureEvidence -Folder $f -Name 'p' -InputObject @(@{ attempt = 1 }) -AsArray -Quiet; throw 'one subscription refused' } -WarningAction SilentlyContinue
                $script:PostureSessionEnded['main'] = @{ utc = [datetime]::UtcNow; reason = 'the test ended it' }
                $null = Invoke-PostureStep -Label 'Partial later' -Folder $f -Script { throw 'not run: the sign-in had ended' }
            }
            finally { $script:PostureSessionEnded.Remove('main'); $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            (Get-PostureJournalState -Folder $f).steps['Test|Partial later'].state | Should -Be 'skipped'
            $partial = @(Get-PosturePartialEvidence -Folder $f)
            @($partial | ForEach-Object { $_.name }) | Should -Be @('p')
            $partial[0].why | Should -Be 'one subscription refused'
            @(Get-PostureStaleEvidence -Folder $f) | Should -BeNullOrEmpty -Because 'the skip was no attempt, so the file is this run''s'
        }
    }

    It 'is nothing at all in a folder with no journal' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'nojournal'; New-Item -ItemType Directory -Path $f | Out-Null
            @(Get-PostureStaleEvidence -Folder $f).Count | Should -Be 0
            @(Get-PosturePartialEvidence -Folder $f).Count | Should -Be 0
            (Get-PostureJournalState -Folder $f).present | Should -BeFalse
        }
    }
}

Describe 'A step that reads what an earlier step returned' {
    It 'is not attempted when that step failed, says so in the journal, and leaves an earlier attempt''s file unread' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'depends'; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureJournalFolder = $f; $script:PostureCurrentCollector = 'Azure'
            $needs = @{ 'List' = 'the list was not read' }
            try {
                # First attempt: the list is read and the step that reads it writes its file.
                $list = @(Invoke-PostureStep -Label 'List' -Folder $f -Script { @('a', 'b') })
                $null = Invoke-PostureStep -Label 'Per item' -Folder $f -DependsOn $needs -Script { $null = Write-PostureEvidence -Folder $f -Name 'per-item' -InputObject @($list) -AsArray -Quiet }
                (Get-PostureJournalState -Folder $f).steps['Azure|Per item'].state | Should -Be 'done'
                # Second attempt: the list is refused. Run over nothing, the next step would write an empty file.
                $list = @(Invoke-PostureStep -Label 'List' -Folder $f -Script { throw 'Authorization_RequestDenied: Insufficient privileges' } -WarningAction SilentlyContinue)
                $ran = @{ n = 0 }
                $null = Invoke-PostureStep -Label 'Per item' -Folder $f -DependsOn $needs -Script { $ran.n++; $null = Write-PostureEvidence -Folder $f -Name 'per-item' -InputObject @($list) -AsArray -Quiet }
                $ran.n | Should -Be 0 -Because 'the step is not run'
            }
            finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            $step = (Get-PostureJournalState -Folder $f).steps['Azure|Per item']
            $step.state | Should -Be 'skipped'
            $step.cause | Should -Be 'dependency'
            $step.message | Should -Be 'Not attempted: the list was not read.'
            @(Get-PostureStaleEvidence -Folder $f) | Should -Be @('per-item') -Because 'the file is the first attempt''s, and this attempt did not write it'
            @(Get-Content -LiteralPath (Join-Path $f 'errors.txt')) | Should -Be @('List :: Authorization_RequestDenied: Insufficient privileges') -Because 'the step that failed is the one to grant or collect again'
        }
    }

    It 'runs when the step it reads from finished, and when a step names no dependency it runs as before' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'depends-ok'; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureCurrentCollector = 'Azure'
            try {
                $null = Invoke-PostureStep -Label 'List' -Folder $f -Script { 1 }
                Invoke-PostureStep -Label 'Per item' -Folder $f -DependsOn @{ 'List' = 'the list was not read' } -Script { 'ran' } | Should -Be 'ran'
                Invoke-PostureStep -Label 'Other' -Folder $f -DependsOn @{ 'Never run' = 'that was not read' } -Script { 'ran' } | Should -BeNullOrEmpty -Because 'a step that never ran did not finish'
            }
            finally { $script:PostureCurrentCollector = $null }
        }
    }
}

# Seen live: the Teams app reads were done in a resume with -TeamsAppSignIn, then a later resume without it failed
# them with "Not readable with this sign-in", and that failure made the good read stale. A failure that says only
# that this sign-in cannot reach the source, with nothing read, leaves the earlier read standing. One that can mean
# the tenant changed (a permission taken away, a read that started and failed part way) still supersedes it.
Describe 'A step this sign-in cannot reach, read earlier in the run' {
    BeforeEach {
        $script:Reach = Join-Path $script:Root "reach-$([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $script:Reach | Out-Null
        # One attempt at the step, in a collection's journal. read: it writes its file. signInMode: this sign-in cannot
        # reach the source, before anything is read. signInModeAfterWrite: the same marker after the step wrote a
        # file. forbidden: the permission was taken away. Returns the warnings the attempt gave.
        $script:Attempt = {
            param([string] $How)
            InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Reach; How = $How } {
                param($F, $How)
                $script:PostureJournalFolder = $F; $script:PostureCurrentCollector = 'Teams'
                $warned = $null
                try {
                    $null = Invoke-PostureStep -Label 'App settings' -Folder $F -Script {
                        if ($How -in 'read', 'signInModeAfterWrite') { $null = Write-PostureEvidence -Folder $F -Name 'app-settings' -InputObject @(@{ attempt = $How }) -AsArray -Quiet }
                        if ($How -like 'signInMode*') { throw (ConvertTo-PostureSignInModeError -Message 'Not readable with this sign-in: the test''s source needs another sign-in. Start-PostureRun -TeamsAppSignIn reads it.') }
                        if ($How -eq 'forbidden') { throw 'Authorization_RequestDenied: Insufficient privileges to complete the operation.' }
                    } -WarningVariable warned -WarningAction SilentlyContinue
                }
                finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
                Clear-PostureEvidenceCache -Confirm:$false
                @($warned | ForEach-Object { [string]$_ })
            }
        }
    }

    It 'keeps the earlier read, writes no failure, and says in the journal and at the console when it was read' {
        $null = & $script:Attempt 'read'
        $warned = @(& $script:Attempt 'signInMode')
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Reach; Warned = $warned } {
            param($F, $Warned)
            $entries = @(Read-PostureJournal -Folder $F | Where-Object { $_['kind'] -eq 'step' })
            $read = @($entries | Where-Object { $_['state'] -eq 'done' })[0]['timeUtc']
            $entries[-1]['state'] | Should -Be 'unreached'
            $step = (Get-PostureJournalState -Folder $F).steps['Teams|App settings']
            $step.state | Should -Be 'done' -Because 'the earlier read stands'
            $step.attempt | Should -Be 'done'
            $step.unreached.readUtc | Should -Be ([string]$read) -Because 'the time of the done entry the kept read is from'
            $step.unreached.message | Should -Match '^Not readable with this sign-in'
            @(Get-PostureStaleEvidence -Folder $F) | Should -BeNullOrEmpty
            @(Get-PosturePartialEvidence -Folder $F) | Should -BeNullOrEmpty
            @(Read-PostureEvidenceFile -Folder $F -Name 'app-settings')[0]['attempt'] | Should -Be 'read'
            Join-Path $F 'errors.jsonl' | Should -Not -Exist -Because 'nothing is wrong with the evidence the run holds'
            Join-Path $F 'errors.txt' | Should -Not -Exist
            $Warned.Count | Should -Be 1
            $Warned[0] | Should -Match '^App settings was not read again: Not readable with this sign-in: '
            $Warned[0] | Should -Match 'The read made earlier in this run, at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC, is kept\.$'
        }
    }

    It 'keeps the first read through a second attempt that cannot reach it either' {
        $null = & $script:Attempt 'read'
        $null = & $script:Attempt 'signInMode'
        $null = & $script:Attempt 'signInMode'
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Reach } {
            param($F)
            $read = @(Read-PostureJournal -Folder $F | Where-Object { $_['state'] -eq 'done' })[0]['timeUtc']
            $step = (Get-PostureJournalState -Folder $F).steps['Teams|App settings']
            $step.state | Should -Be 'done'
            $step.unreached.readUtc | Should -Be ([string]$read) -Because 'the time of the done entry the kept read is from'
            @(Get-PostureStaleEvidence -Folder $F) | Should -BeNullOrEmpty
        }
    }

    It 'lets a failure that may reflect a change supersede the earlier read: <Why>' -ForEach @(
        @{ Why = 'a permission taken away'; How = 'forbidden'; Stale = @('app-settings'); Partial = @(); Cause = 'permission' }
        @{ Why = 'a read that started and failed part way'; How = 'signInModeAfterWrite'; Stale = @(); Partial = @('app-settings'); Cause = 'notReadable' }
    ) {
        $null = & $script:Attempt 'read'
        $warned = @(& $script:Attempt $How)
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Reach; Stale = $Stale; Partial = $Partial; Cause = $Cause; Warned = $warned } {
            param($F, $Stale, $Partial, $Cause, $Warned)
            $step = (Get-PostureJournalState -Folder $F).steps['Teams|App settings']
            $step.state | Should -Be 'failed'
            $step.unreached | Should -BeNullOrEmpty
            @(Get-PostureStaleEvidence -Folder $F) | Should -Be $Stale
            @(Get-PosturePartialEvidence -Folder $F | ForEach-Object { $_.name }) | Should -Be $Partial
            @(Read-PostureRunFailure -Folder $F | ForEach-Object { "$($_['step'])/$($_['cause'])" }) | Should -Be @("App settings/$Cause")
            $Warned[0] | Should -Match '^App settings failed: '
        }
    }

    It 'fails as before when <Why>' -ForEach @(
        @{ Why = 'the run holds no earlier read'; Before = { } }
        @{ Why = 'the earlier read''s file is no longer the length it was'; Before = { $null = & $script:Attempt 'read'; Add-Content -LiteralPath (Join-Path $script:Reach 'app-settings.json') -Value ' ' } }
        @{ Why = 'the earlier read''s file is gone'; Before = { $null = & $script:Attempt 'read'; Remove-Item -LiteralPath (Join-Path $script:Reach 'app-settings.json') } }
    ) {
        & $Before
        $null = & $script:Attempt 'signInMode'
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Reach } {
            param($F)
            (Get-PostureJournalState -Folder $F).steps['Teams|App settings'].state | Should -Be 'failed'
            @(Read-PostureRunFailure -Folder $F | ForEach-Object { "$($_['step'])/$($_['cause'])" }) | Should -Be @('App settings/notReadable')
        }
    }

    It 'reads the marker from the exception, never from the message' {
        InModuleScope TenantKeep.Posture {
            $marked = $null; try { throw (ConvertTo-PostureSignInModeError -Message 'anything') } catch { $marked = $_ }
            $plain = $null; try { throw 'Not readable with this sign-in: the same words, with no marker.' } catch { $plain = $_ }
            Test-PostureSignInModeError -ErrorRecord $marked | Should -BeTrue
            Test-PostureSignInModeError -ErrorRecord $plain | Should -BeFalse
        }
    }
}

Describe 'A long step that already finished in this run' {
    BeforeEach {
        $script:Keep = Join-Path $script:Root "keep-$([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $script:Keep | Out-Null
        # Runs the step inside a collection's journal; returns whether its script ran and what -WhenKept was handed.
        $script:Step = {
            param([string] $Key = 'k1', [switch] $Fail, [switch] $NoJournal, [switch] $RefuseKept)
            InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Keep; Key = $Key; Fail = [bool]$Fail; NoJournal = [bool]$NoJournal; RefuseKept = [bool]$RefuseKept } {
                param($F, $Key, $Fail, $NoJournal, $RefuseKept)
                $seen = @{ ran = $false; kept = $null }
                if (-not $NoJournal) { $script:PostureJournalFolder = $F }
                $script:PostureCurrentCollector = 'Entra'
                try {
                    $null = Invoke-PostureStep -Label 'Users' -Folder $F -KeepDone -KeepKey $Key -WhenKept { param($kept) if ($RefuseKept) { throw 'cannot put it back' }; $seen.kept = $kept } -Script {
                        $seen.ran = $true
                        $null = Write-PostureEvidence -Folder $F -Name '06-users' -InputObject @(@{ Id = 'u1' }, @{ Id = 'u2' }) -AsArray -Csv -Quiet
                        $null = Write-PostureEvidence -Folder $F -Name '06-users-summary' -InputObject @{ Total = 2 } -Quiet
                        if ($Fail) { throw 'The operation has timed out.' }
                    } -WarningAction SilentlyContinue
                }
                finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
                $seen
            }
        }
    }

    It 'is kept: its script does not run, and what it wrote is handed over' {
        (& $script:Step).ran | Should -BeTrue
        $second = & $script:Step
        $second.ran | Should -BeFalse
        @($second.kept.files | ForEach-Object { [string]$_.name }) | Should -Be @('06-users', '06-users-summary')
        @($second.kept.files)[0].rows | Should -Be 2
        $third = & $script:Step
        $third.ran | Should -BeFalse -Because 'a kept step is still done the next time'
    }

    It 'runs again when <Why>' -ForEach @(
        @{ Why = 'it was recorded under another key'; Change = { }; Key = 'k2' }
        @{ Why = 'a file it wrote is gone'; Change = { Remove-Item -LiteralPath (Join-Path $script:Keep '06-users-summary.json') }; Key = 'k1' }
        @{ Why = 'a file it wrote is not the length it was'; Change = { Add-Content -LiteralPath (Join-Path $script:Keep '06-users.json') -Value ' ' }; Key = 'k1' }
        @{ Why = 'it finished more than a day ago'; Change = { $p = Join-Path $script:Keep 'journal.jsonl'; Set-Content -LiteralPath $p -Value @(Get-Content -LiteralPath $p | ForEach-Object { $_ -replace '"timeUtc":"[^"]+"', ('"timeUtc":"' + [datetime]::UtcNow.AddHours(-25).ToString('o') + '"') }) }; Key = 'k1' }
    ) {
        (& $script:Step).ran | Should -BeTrue
        & $Change
        (& $script:Step -Key $Key).ran | Should -BeTrue
    }

    It 'runs again when its last attempt failed, even though its files are there' {
        (& $script:Step -Fail).ran | Should -BeTrue
        Join-Path $script:Keep '06-users.json' | Should -Exist
        (& $script:Step).ran | Should -BeTrue
    }

    It 'runs when what later steps need from it cannot be put back' {
        (& $script:Step).ran | Should -BeTrue
        (& $script:Step -RefuseKept).ran | Should -BeTrue
    }

    It 'is never kept outside a collection' {
        (& $script:Step).ran | Should -BeTrue
        (& $script:Step -NoJournal).ran | Should -BeTrue -Because 'without a journal nothing says the files are from this run'
    }
}

Describe 'Run Health for a collection that stopped' {
    It 'says which domain did not finish, the step it stopped in, the file left from an earlier attempt and the write that was cut short' {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'stopped-run')
        @{ tenantId = '11111111-1111-1111-1111-111111111111'; client = $script:Root; planned = @('Entra', 'Defender'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $ev 'run.json')
        $lines = @(
            @{ kind = 'run'; state = 'started'; collectors = @('Entra', 'Defender') }
            @{ kind = 'collector'; state = 'started'; collector = 'Entra' }
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Users' }, @{ kind = 'file'; collector = 'Entra'; step = 'Users'; name = '06-users.json'; rows = 7; bytes = 900 }, @{ kind = 'step'; state = 'done'; collector = 'Entra'; step = 'Users' }
            @{ kind = 'collector'; state = 'done'; collector = 'Entra' }
            # A second attempt at the users, refused: the file from the first is still on disk.
            @{ kind = 'collector'; state = 'started'; collector = 'Entra' }
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Users' }, @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Users'; cause = 'permission'; message = 'Forbidden' }
            @{ kind = 'collector'; state = 'done'; collector = 'Entra' }
            @{ kind = 'collector'; state = 'started'; collector = 'Defender' }
            @{ kind = 'step'; state = 'started'; collector = 'Defender'; step = 'Defender devices' }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 }
        Set-Content -LiteralPath (Join-Path $ev 'journal.jsonl') -Value $lines
        Set-Content -LiteralPath (Join-Path $ev 'mde-01-devices.csv.part') -Value 'DeviceId,DeviceName'
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }

        $r = New-PostureReport -Evidence $ev -PassThru
        $rh = $r.Report.runHealth
        @($rh.notFinished) | Should -Be @('Defender')
        @($rh.stoppedIn | ForEach-Object { "$($_.collector): $($_.step)" }) | Should -Be @('Defender: Defender devices')
        @($rh.stale | ForEach-Object { "$($_.file) ($($_.step))" }) | Should -Be @('06-users (Users)')
        @($rh.cutShort) | Should -Be @('mde-01-devices.csv.part')
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match 'The collection stopped before the end\.</strong> Defender did not finish'
        $html | Should -Match 'Where the Collection Stopped'
        $html | Should -Match '<td>Defender</td><td>Defender devices</td>'
        $html | Should -Match '<code>06-users</code></td><td>Entra</td><td>Users</td>'
        $html | Should -Match '<code>mde-01-devices\.csv\.part</code>'
        $html | Should -Not -Match 'Every collection step ran'
        $md = Get-Content -Raw (@($r.Files) -like '*.md')[0]
        $md | Should -Match '### Where the collection stopped'
        $md | Should -Match 'Did not finish: Defender'
        # The users file is on disk and is not read: no check that requires it has an answer from it.
        $needUsers = @($r.Report.results | Where-Object { $_.id -in 'UX-009', 'UX-010', 'UX-020', 'ID-004', 'ID-005' })
        $needUsers.Count | Should -Be 5
        @($needUsers | Where-Object { $_.status -ne 'notEvaluated' }).Count | Should -Be 0 -Because 'a file left from an earlier attempt answers no check'
    }

    It 'leaves a snapshot that ran to its end and read in part to the failed steps, with a command that takes it again' {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'ca-in-part')
        Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' '*.json') -Destination $ev
        @{ tenantId = '11111111-1111-1111-1111-111111111111'; client = $script:Root; planned = @('Entra'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $ev 'run.json')
        $lines = @(
            @{ kind = 'run'; state = 'started'; collectors = @('Entra') }
            @{ kind = 'collector'; state = 'started'; collector = 'ConditionalAccess' }
            @{ kind = 'step'; state = 'started'; collector = 'ConditionalAccess'; step = 'Group members g1' }, @{ kind = 'step'; state = 'failed'; collector = 'ConditionalAccess'; step = 'Group members g1'; cause = 'permission'; message = 'Insufficient privileges to complete the operation.' }
            @{ kind = 'collector'; state = 'failed'; collector = 'ConditionalAccess'; notRead = @(); readInPart = @('group-scope.json') }
            @{ kind = 'collector'; state = 'started'; collector = 'Entra' }, @{ kind = 'collector'; state = 'done'; collector = 'Entra' }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 }
        Set-Content -LiteralPath (Join-Path $ev 'journal.jsonl') -Value $lines
        Set-Content -LiteralPath (Join-Path $ev 'errors.jsonl') -Value (@{ collector = 'ConditionalAccess'; step = 'Group members g1'; cause = 'permission'; message = 'Insufficient privileges to complete the operation.' } | ConvertTo-Json -Compress)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }

        $r = New-PostureReport -Evidence $ev -PassThru
        $rh = $r.Report.runHealth
        @($rh.notFinished).Count | Should -Be 0 -Because 'no process stopped: the snapshot ran to its end and one read failed'
        @($rh.failures | ForEach-Object { "$($_.collector): $($_.step)" }) | Should -Contain 'ConditionalAccess: Group members g1'
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Not -Match 'The collection stopped before the end'
        $html | Should -Not -Match 'The process stopped before the end'
        $html | Should -Match 'id="cmd-resume">Resume-PostureRun -Path ' -Because 'the failure is one a second attempt can fix, and Resume-PostureRun now takes the snapshot again'
        $md = Get-Content -Raw (@($r.Files) -like '*.md')[0]
        $md | Should -Not -Match 'Did not finish'
    }

    It 'says the snapshot did not finish when the process stopped in it' {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'ca-stopped')
        @{ tenantId = '11111111-1111-1111-1111-111111111111'; client = $script:Root; planned = @('Entra'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $ev 'run.json')
        $lines = @(
            @{ kind = 'run'; state = 'started'; collectors = @('Entra') }
            @{ kind = 'collector'; state = 'started'; collector = 'ConditionalAccess' }
            @{ kind = 'step'; state = 'started'; collector = 'ConditionalAccess'; step = 'Named locations' }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 }
        Set-Content -LiteralPath (Join-Path $ev 'journal.jsonl') -Value $lines
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }

        $r = New-PostureReport -Evidence $ev -PassThru
        @($r.Report.runHealth.notFinished) | Should -Contain 'ConditionalAccess'
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match 'The collection stopped before the end\.</strong> [^<]*ConditionalAccess[^<]* did not finish'
        $html | Should -Match 'id="cmd-resume-stopped">Resume-PostureRun -Path '
    }

    It 'says a step this sign-in could not reach again kept its earlier read, with both times, and lists no failure for it' {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'kept-earlier')
        @{ tenantId = '11111111-1111-1111-1111-111111111111'; client = $script:Root; planned = @('Teams'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $ev 'run.json')
        ConvertTo-Json -InputObject @(@{ SettingName = 'GlobalApp'; SettingValue = 'None' }) | Set-Content -LiteralPath (Join-Path $ev 'teams-app-settings.json')
        $lines = @(
            @{ timeUtc = '2026-12-10T13:40:12.0000000Z'; kind = 'collector'; state = 'started'; collector = 'Teams' }
            @{ timeUtc = '2026-12-10T13:40:12.5000000Z'; kind = 'step'; state = 'started'; collector = 'Teams'; step = 'Teams org-wide app settings' }
            @{ timeUtc = '2026-12-10T13:40:13.0000000Z'; kind = 'file'; collector = 'Teams'; step = 'Teams org-wide app settings'; name = 'teams-app-settings'; rows = 1; bytes = 60 }
            @{ timeUtc = '2026-12-10T13:40:13.0000000Z'; kind = 'step'; state = 'done'; collector = 'Teams'; step = 'Teams org-wide app settings' }
            @{ timeUtc = '2026-12-10T13:40:14.0000000Z'; kind = 'collector'; state = 'done'; collector = 'Teams' }
            @{ timeUtc = '2026-12-10T15:02:00.0000000Z'; kind = 'collector'; state = 'started'; collector = 'Teams' }
            @{ timeUtc = '2026-12-10T15:02:01.0000000Z'; kind = 'step'; state = 'started'; collector = 'Teams'; step = 'Teams org-wide app settings' }
            @{ timeUtc = '2026-12-10T15:02:02.0000000Z'; kind = 'step'; state = 'unreached'; collector = 'Teams'; step = 'Teams org-wide app settings'; cause = 'notReadable'; message = 'Not readable with this sign-in: the Teams module reads Get-M365UnifiedTenantSettings with a Microsoft 365 token (substrate.office.com) that a session opened with access tokens does not carry. Start-PostureRun -TeamsAppSignIn reads it: Teams then asks for a sign-in of its own.'; readUtc = '2026-12-10T13:40:13.0000000Z' }
            @{ timeUtc = '2026-12-10T15:02:03.0000000Z'; kind = 'collector'; state = 'done'; collector = 'Teams' }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 }
        Set-Content -LiteralPath (Join-Path $ev 'journal.jsonl') -Value $lines
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }

        $r = New-PostureReport -Evidence $ev -PassThru
        $rh = $r.Report.runHealth
        @($rh.keptEarlier | ForEach-Object { "$($_.collector): $($_.step), read $($_.readUtc), tried $($_.triedUtc)" }) | Should -Be @('Teams: Teams org-wide app settings, read 2026-12-10T13:40:13Z, tried 2026-12-10T15:02:02Z')
        @($rh.keptEarlier)[0].message | Should -Match '^Not readable with this sign-in: .+Start-PostureRun -TeamsAppSignIn reads it'
        @($rh.failures | Where-Object { $_.step -eq 'Teams org-wide app settings' }) | Should -BeNullOrEmpty
        @($rh.stale) | Should -BeNullOrEmpty
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match 'Kept From an Earlier Read'
        $html | Should -Match '<td>Teams</td><td>Teams org-wide app settings</td><td>2026-12-10 13:40 UTC</td><td>2026-12-10 15:02 UTC</td><td>Not readable with this sign-in: [^<]+Start-PostureRun -TeamsAppSignIn reads it[^<]*</td>'
        $md = Get-Content -Raw (@($r.Files) -like '*.md')[0]
        $md | Should -Match '### Kept from an earlier read'
        $md | Should -Match '\| Teams \| Teams org-wide app settings \| 2026-12-10 13:40 UTC \| 2026-12-10 15:02 UTC \| Not readable with this sign-in: [^|]+Start-PostureRun -TeamsAppSignIn reads it[^|]* \|'
    }

    It 'lists the checks judged on part of the data, each with how much was read' {
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'part-run')
        $r = New-PostureReport -Evidence $ev -PassThru
        $r.Report.runHealth.Contains('judgedOnPart') | Should -BeTrue
        # The same report with one answer marked as judged on part, through both renderers.
        $r.Report.runHealth.judgedOnPart = @([ordered]@{ id = 'AZ-014'; title = 'Storage accounts refuse public access'; status = 'fail'; note = 'Judged on 200 of 260 subscriptions; the other 60 were not read.' })
        InModuleScope TenantKeep.Posture -Parameters @{ Report = $r.Report } {
            param($Report)
            $html = ConvertTo-PostureReportHtml -Report $Report
            $html | Should -Match 'Judged on Part of the Data'
            $html | Should -Match '<code>AZ-014</code></td><td>Storage accounts refuse public access</td><td><span class="status fail">Fail</span></td><td>Judged on 200 of 260 subscriptions; the other 60 were not read\.</td>'
            $md = ConvertTo-PostureReportMarkdown -Report $Report
            $md | Should -Match '### Judged on part of the data'
            $md | Should -Match '\| AZ-014 \| Storage accounts refuse public access \| Fail \| Judged on 200 of 260 subscriptions; the other 60 were not read\. \|'
        }
    }
}
