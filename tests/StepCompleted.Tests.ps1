# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Invoke-PostureCollection -StepCompleted and -SkipFinished: what a caller that keeps a copy of the run as it goes
# (the Automation runbook) is handed, and how a run it continues leaves finished domains alone.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-stepdone-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    Mock -ModuleName TenantKeep.Posture Write-Host { }

    # A collection of two domains with made-up steps; -Fail makes one step fail after writing a file.
    $script:Collect = {
        param([string] $Folder, [scriptblock] $StepCompleted, [switch] $SkipFinished, [string[]] $Collector = @('Entra', 'Intune'))
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $Folder; StepCompleted = $StepCompleted; SkipFinished = [bool]$SkipFinished; Collector = $Collector } {
            param($Folder, $StepCompleted, $SkipFinished, $Collector)
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'AppOnly'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All') } }
            Mock Start-Transcript { }
            Mock Stop-Transcript { }
            Mock Invoke-PostureEntraCollection {
                $script:TestRan.Add('Entra')
                $null = Invoke-PostureStep -Label 'Organization' -Folder $Folder -Script { $null = Write-PostureEvidence -Folder $Folder -Name '01-organization' -InputObject @(@{ id = 't' }) -AsArray -Quiet }
                $null = Invoke-PostureStep -Label 'Users' -Folder $Folder -Script {
                    $s = Open-PostureEvidenceStream -Folder $Folder -Name '06-users' -Csv -Confirm:$false
                    Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = 'u1' })
                    $null = Close-PostureEvidenceStream -Stream $s -Quiet
                    # A step inside the step hands over its own file.
                    $null = Invoke-PostureStep -Label 'Users summary' -Folder $Folder -Script { $null = Write-PostureEvidence -Folder $Folder -Name '06-users-summary' -InputObject @{ Total = 1 } -Quiet }
                    $null = Write-PostureEvidence -Folder $Folder -Name '06-users-admins' -InputObject @(@{ Id = 'u1' }) -AsArray -Csv -Quiet
                }
                $null = Invoke-PostureStep -Label 'Risky users' -Folder $Folder -Script {
                    $null = Write-PostureEvidence -Folder $Folder -Name '11-risky-users-summary' -InputObject @{ Read = $false } -Quiet
                    throw 'Authorization_RequestDenied: Insufficient privileges'
                } -WarningAction SilentlyContinue
                @{ files = @() }
            }
            Mock Invoke-PostureIntuneCollection {
                $script:TestRan.Add('Intune')
                $null = Invoke-PostureStep -Label 'Intune apps' -Folder $Folder -Script { $null = Write-PostureEvidence -Folder $Folder -Name '09-intune-apps' -InputObject @() -AsArray -Quiet }
                @{ files = @() }
            }
            $script:TestRan = [System.Collections.Generic.List[string]]::new()
            $more = @{}; if ($StepCompleted) { $more.StepCompleted = $StepCompleted }
            $null = Invoke-PostureCollection -Collector $Collector -SkipCaSnapshot -OutputFolder $Folder -SkipFinished:$SkipFinished -PassThru -WarningAction SilentlyContinue @more
            $ran = @($script:TestRan); Remove-Variable -Name TestRan -Scope Script
            $ran
        }
    }
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Invoke-PostureCollection -StepCompleted' {
    BeforeAll {
        $script:Run = Join-Path $script:Root 'run'; New-Item -ItemType Directory -Path $script:Run | Out-Null
        $script:Seen = [System.Collections.Generic.List[object]]::new()
        # The block is the caller's: it reads the caller's variables, as the runbook's reads its storage helpers.
        $null = & $script:Collect $script:Run { param($done) $script:Seen.Add([pscustomobject]@{ collector = $done.collector; step = $done.step; state = $done.state; files = @($done.files | ForEach-Object { Split-Path $_ -Leaf }); record = @($done.record | ForEach-Object { Split-Path $_ -Leaf }); folder = $done.folder; exists = (@($done.files | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -eq 0) }) }
        $script:By = { param([string] $Step) @($script:Seen | Where-Object { $_.step -eq $Step }) }
    }

    It 'is called once for each step, with the files that step closed, JSON and CSV' {
        (& $script:By 'Organization').files | Should -Be @('01-organization.json')
        (& $script:By 'Users summary').files | Should -Be @('06-users-summary.json')
        (& $script:By 'Users').files | Should -Be @('06-users.json', '06-users.csv', '06-users-admins.json', '06-users-admins.csv') -Because 'the file of the step inside it was handed over by that step'
        (& $script:By 'Intune apps').files | Should -Be @('09-intune-apps.json')
        @($script:Seen | Where-Object { $_.step }).Count | Should -Be 5
        @($script:Seen | Where-Object { -not $_.exists }).Count | Should -Be 0 -Because 'only finished files are handed over, under their final names'
        @($script:Seen | ForEach-Object { $_.files } | Where-Object { $_ -match '\.part$' }).Count | Should -Be 0
    }

    It 'hands over what a step wrote before it failed, and says the step failed' {
        $risky = & $script:By 'Risky users'
        $risky.state | Should -Be 'failed'
        $risky.files | Should -Be @('11-risky-users-summary.json')
        $risky.record | Should -Contain 'errors.txt'
        $risky.record | Should -Contain 'errors.jsonl'
        (& $script:By 'Organization').state | Should -Be 'done'
    }

    It 'is called when a domain finishes, with the manifest, and always with the journal' {
        $ends = @($script:Seen | Where-Object { $_.state -eq 'collector' })
        $ends.Count | Should -BeGreaterOrEqual 2
        @($ends | Where-Object { $_.files -contains 'collection.json' }).Count | Should -BeGreaterOrEqual 2
        @($script:Seen | Where-Object { $_.record -notcontains 'journal.jsonl' }).Count | Should -Be 0
        @($script:Seen | ForEach-Object { $_.folder } | Sort-Object -Unique) | Should -Be @($script:Run)
        @($script:Seen | Where-Object { $_.step -eq 'Organization' })[0].collector | Should -Be 'Entra'
    }

    It 'never stops the collection when the block throws' {
        $f = Join-Path $script:Root 'throws'; New-Item -ItemType Directory -Path $f | Out-Null
        & $script:Collect $f { throw 'the storage account said no' } | Should -Be @('Entra', 'Intune')
        Join-Path $f '09-intune-apps.json' | Should -Exist
        (Get-Content -Raw (Join-Path $f 'collection.json') | ConvertFrom-Json).collectors | Should -Be @('Entra', 'Intune')
    }

    It 'says once that the block failed, however many steps follow' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $f = Join-Path $Root 'warn-once'; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureStepCompleted = { throw 'the storage account said no' }; $script:PostureStepCompletedWarned = $false
            try {
                $warnings = @(foreach ($step in 'A', 'B', 'C') { Invoke-PostureStepCompleted -Folder $f -Step $step -State done 3>&1 })
                $warnings.Count | Should -Be 1
                [string]$warnings[0] | Should -Match "The -StepCompleted block failed after 'A': the storage account said no The collection carries on"
            }
            finally { $script:PostureStepCompleted = $null; $script:PostureStepCompletedWarned = $false; $script:PostureStepFiles.Clear() }
        }
    }

    It 'leaves nothing behind for the next collection, and costs nothing without a block' {
        InModuleScope TenantKeep.Posture { $script:PostureStepCompleted | Should -BeNullOrEmpty; $script:PostureStepFiles.Count | Should -Be 0 }
        $f = Join-Path $script:Root 'plain'; New-Item -ItemType Directory -Path $f | Out-Null
        $null = & $script:Collect $f
        InModuleScope TenantKeep.Posture { $script:PostureStepFiles.Count | Should -Be 0 }
    }
}

Describe 'Invoke-PostureCollection -SkipFinished' {
    It 'does not collect again a domain the run records as finished, and collects the rest' {
        $f = Join-Path $script:Root 'continue'; New-Item -ItemType Directory -Path $f | Out-Null
        & $script:Collect $f $null -Collector Entra | Should -Be @('Entra')
        & $script:Collect $f $null -SkipFinished | Should -Be @('Intune') -Because 'Entra finished in the first collection'
        & $script:Collect $f $null -SkipFinished | Should -BeNullOrEmpty
        & $script:Collect $f $null | Should -Be @('Entra', 'Intune') -Because 'without the switch a named domain is collected'
    }

    It 'collects again a domain that was started again and did not finish' {
        $f = Join-Path $script:Root 'unfinished'; New-Item -ItemType Directory -Path $f | Out-Null
        $null = & $script:Collect $f
        # A later attempt at Intune began and the job was stopped: the journal's last word on it is "started".
        Add-Content -LiteralPath (Join-Path $f 'journal.jsonl') -Value (@{ timeUtc = [datetime]::UtcNow.ToString('o'); kind = 'collector'; state = 'started'; collector = 'Intune' } | ConvertTo-Json -Compress)
        & $script:Collect $f $null -SkipFinished | Should -Be @('Intune')
    }
}

Describe 'Invoke-PostureCollection and the Conditional Access snapshot' {
    BeforeAll {
        # The snapshot runs for real; only the Graph wrapper is stood in for. $env:TKP_TEST_CA says what Graph does
        # tonight: 'whole' answers every read with an empty list, 'refused' refuses the policies read with a 403,
        # 'members-refused' answers one policy that names a group whose members are refused. Every policies read is
        # counted, so a test can say whether the snapshot was taken.
        $script:CollectCa = {
            param([string] $Folder, [switch] $SkipFinished, [string] $Before = '')
            InModuleScope TenantKeep.Posture -Parameters @{ Folder = $Folder; SkipFinished = [bool]$SkipFinished; Before = $Before } {
                param($Folder, $SkipFinished, $Before)
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'AppOnly'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
                Mock Start-Transcript { }
                Mock Stop-Transcript { }
                Mock Invoke-PostureEntraCollection { @{ files = @() } }
                Mock Invoke-PostureGraphRequest {
                    if ($Uri -eq 'identity/conditionalAccess/policies') {
                        $script:TestPolicyReads++
                        if ($env:TKP_TEST_CA -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). [GET https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies] Insufficient privileges to complete the operation.' }
                        if ($env:TKP_TEST_CA -eq 'members-refused') { return @(@{ id = 'p1'; displayName = 'Require MFA'; state = 'enabled'; conditions = @{ users = @{ includeGroups = @('00000000-0000-0000-0000-0000000000g1') } } }) }
                    }
                    @()
                }
                if ($env:TKP_TEST_CA -eq 'members-refused') {
                    Mock Resolve-PostureCaName { @{ '00000000-0000-0000-0000-0000000000g1' = @{ type = 'group'; displayName = 'MFA users'; deleted = $false } } }
                    Mock Get-PostureGroupScope { throw 'Response status code does not indicate success: Forbidden (Forbidden). Insufficient privileges to complete the operation.' }
                }
                $script:TestPolicyReads = 0
                # What an earlier collection in the same process leaves behind, as the posture runbook's phases do.
                if ($Before) { $script:PostureCurrentCollector = $Before }
                $null = Invoke-PostureCollection -Collector Entra -OutputFolder $Folder -SkipFinished:$SkipFinished -PassThru -WarningAction SilentlyContinue
                $reads = $script:TestPolicyReads; Remove-Variable -Name TestPolicyReads -Scope Script
                $reads
            }
        }
        $script:CaJournal = { param([string] $Folder) @(Get-Content -LiteralPath (Join-Path $Folder 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable } | Where-Object { $_['kind'] -eq 'collector' -and $_['collector'] -eq 'ConditionalAccess' }) }
    }
    AfterEach { Remove-Item Env:TKP_TEST_CA -ErrorAction SilentlyContinue }

    It 'records an incomplete snapshot as failed, so a continuation with -SkipFinished takes it again' {
        $f = Join-Path $script:Root 'ca-incomplete'; New-Item -ItemType Directory -Path $f | Out-Null
        $env:TKP_TEST_CA = 'refused'
        & $script:CollectCa $f | Should -Be 1
        $last = @(& $script:CaJournal $f)[-1]
        $last['state'] | Should -Be 'failed' -Because 'the policies were not read'
        $last['notRead'] | Should -Be @('policies.json', 'resolved-names.json', 'group-scope.json')
        (Get-Content -Raw -LiteralPath (Join-Path $f 'collection.json') | ConvertFrom-Json).collectors | Should -Not -Contain 'ConditionalAccess'

        $env:TKP_TEST_CA = 'whole'
        & $script:CollectCa $f -SkipFinished | Should -Be 1 -Because 'the snapshot did not finish, so the continuation takes it again'
        Join-Path $f 'policies.json' | Should -Exist
        @(& $script:CaJournal $f)[-1]['state'] | Should -Be 'done'
    }

    It 'records a snapshot read in part as failed, with the file read in part, though every file is written' {
        $f = Join-Path $script:Root 'ca-in-part'; New-Item -ItemType Directory -Path $f | Out-Null
        $env:TKP_TEST_CA = 'members-refused'
        & $script:CollectCa $f | Should -Be 1
        foreach ($n in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { Join-Path $f "$n.json" | Should -Exist }
        $last = @(& $script:CaJournal $f)[-1]
        $last['state'] | Should -Be 'failed' -Because 'the members of a group the policy names were not read'
        @($last['readInPart']) | Should -Be @('group-scope.json')
        @($last['notRead']).Count | Should -Be 0
        (Get-Content -Raw -LiteralPath (Join-Path $f 'collection.json') | ConvertFrom-Json).collectors | Should -Not -Contain 'ConditionalAccess'
    }

    It 'leaves a whole snapshot alone in a continuation with -SkipFinished' {
        $f = Join-Path $script:Root 'ca-whole'; New-Item -ItemType Directory -Path $f | Out-Null
        $env:TKP_TEST_CA = 'whole'
        & $script:CollectCa $f | Should -Be 1
        @(& $script:CaJournal $f)[-1]['state'] | Should -Be 'done'
        (Get-Content -Raw -LiteralPath (Join-Path $f 'collection.json') | ConvertFrom-Json).collectors | Should -Contain 'ConditionalAccess'
        & $script:CollectCa $f -SkipFinished | Should -Be 0 -Because 'the snapshot finished whole'
    }

    It 'records a failure in the snapshot under the snapshot''s own name, not the collector before it' {
        $f = Join-Path $script:Root 'ca-name'; New-Item -ItemType Directory -Path $f | Out-Null
        $env:TKP_TEST_CA = 'refused'
        $null = & $script:CollectCa $f -Before 'Defender'
        $failure = @(Get-Content -LiteralPath (Join-Path $f 'errors.jsonl') | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable } | Where-Object { $_['step'] -eq 'CA policies' })
        $failure.Count | Should -Be 1
        $failure[0]['collector'] | Should -Be 'ConditionalAccess'
        $steps = @(Get-Content -LiteralPath (Join-Path $f 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable } | Where-Object { $_['kind'] -eq 'step' -and $_['step'] -eq 'CA policies' })
        @($steps | ForEach-Object { $_['collector'] } | Sort-Object -Unique) | Should -Be @('ConditionalAccess')
        InModuleScope TenantKeep.Posture { $script:PostureCurrentCollector | Should -Be 'Defender' -Because 'the collection gives back the name it found' ; $script:PostureCurrentCollector = $null }
    }
}
