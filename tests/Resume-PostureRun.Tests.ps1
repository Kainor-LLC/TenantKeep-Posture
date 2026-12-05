# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-resume-$([guid]::NewGuid().ToString('n'))"
    $script:Client = Join-Path $script:Root 'clients' 'contoso'
    New-Item -ItemType Directory -Path $script:Client -Force | Out-Null
    $script:Tid = '55555555-5555-5555-5555-555555555555'
    @{ tenantId = $script:Tid } | ConvertTo-Json | Set-Content (Join-Path $script:Client 'profile.json')
    $script:NewRun = {
        param([string] $Name)
        $f = Join-Path $script:Root 'evidence' $Name
        New-Item -ItemType Directory -Path $f -Force | Out-Null
        @{ tenantId = $script:Tid; client = $script:Client; planned = @('Entra', 'Intune', 'Exchange', 'Purview'); skipped = @{ Azure = 'Az.Accounts and Az.ResourceGraph are not installed.' }; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $f 'run.json')
        @{ tenantId = $script:Tid; collectors = @('ConditionalAccess', 'Entra', 'Intune', 'Purview') } | ConvertTo-Json | Set-Content (Join-Path $f 'collection.json')
        $lines = @(
            (@{ collector = 'Purview'; step = 'DLP policies'; cause = 'permission'; roles = @('View-Only DLP Compliance Management (role)'); scopes = @(); licence = ''; note = ''; message = 'Get-DlpCompliancePolicy is not available; import ExchangeOnlineManagement and connect first.' } | ConvertTo-Json -Compress)
            (@{ collector = 'Intune'; step = 'Apple VPP tokens'; cause = 'licence'; roles = @(); scopes = @(); licence = 'Intune'; note = ''; message = 'You do not have the required license to perform this operation.' } | ConvertTo-Json -Compress)
        )
        Set-Content -LiteralPath (Join-Path $f 'errors.jsonl') -Value $lines
        Set-Content -LiteralPath (Join-Path $f 'errors.txt') -Value 'DLP policies :: Get-DlpCompliancePolicy is not available; import ExchangeOnlineManagement and connect first.', 'Apple VPP tokens :: You do not have the required license to perform this operation.'
        $f
    }
    Mock Write-Host {} -ModuleName TenantKeep.Posture
    Mock Start-PostureRun -ModuleName TenantKeep.Posture { $script:RunArgs = $PSBoundParameters; [pscustomobject]@{ Folder = $Folder; Report = (Join-Path $Folder 'report.html') } }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Resume-PostureRun' {
    It 'collects again what never finished and what failed for a reason a retry fixes, and leaves facts about the tenant alone' {
        $f = & $script:NewRun '20261120-0930'
        $r = Resume-PostureRun -Path $f -PassThru -Confirm:$false
        @($r.Recollected | Sort-Object) | Should -Be @('Exchange', 'Purview') -Because 'Exchange never finished and Purview was refused a role; Intune is not licensed, which a retry would not change'
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -ParameterFilter { $Folder -eq $f -and $TenantId -eq $script:Tid -and $Client -eq $script:Client }
    }

    It 'collects again only the collector a dead process was in, from the journal, when no manifest was written' {
        # The process died in Defender, its last collector, before collection.json existed. The journal has the rest.
        $f = Join-Path $script:Root 'evidence' '20261119-0900'; New-Item -ItemType Directory -Path $f | Out-Null
        @{ tenantId = $script:Tid; client = $script:Client; planned = @('Entra', 'SignIns', 'Intune', 'Azure', 'Defender'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $f 'run.json')
        $lines = @(
            @{ timeUtc = '2026-11-21T09:00:00Z'; kind = 'run'; state = 'started'; collectors = @('Entra', 'SignIns', 'Intune', 'Azure', 'Defender') }
            @{ timeUtc = '2026-11-21T09:00:01Z'; kind = 'collector'; state = 'started'; collector = 'Entra' }, @{ timeUtc = '2026-11-21T09:40:00Z'; kind = 'collector'; state = 'done'; collector = 'Entra' }
            @{ timeUtc = '2026-11-21T09:40:01Z'; kind = 'collector'; state = 'started'; collector = 'SignIns' }, @{ timeUtc = '2026-11-21T11:00:00Z'; kind = 'collector'; state = 'done'; collector = 'SignIns' }
            @{ timeUtc = '2026-11-21T11:00:01Z'; kind = 'collector'; state = 'started'; collector = 'Intune' }, @{ timeUtc = '2026-11-21T11:30:00Z'; kind = 'collector'; state = 'done'; collector = 'Intune' }
            @{ timeUtc = '2026-11-21T11:30:01Z'; kind = 'collector'; state = 'started'; collector = 'Azure' }, @{ timeUtc = '2026-11-21T11:50:00Z'; kind = 'collector'; state = 'done'; collector = 'Azure' }
            @{ timeUtc = '2026-11-21T11:50:01Z'; kind = 'collector'; state = 'started'; collector = 'Defender' }
            @{ timeUtc = '2026-11-21T11:50:02Z'; kind = 'step'; state = 'started'; collector = 'Defender'; step = 'Defender devices' }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 }
        Set-Content -LiteralPath (Join-Path $f 'journal.jsonl') -Value $lines
        $r = Resume-PostureRun -Path $f -PassThru -Confirm:$false
        $r.Recollected | Should -Be @('Defender') -Because 'four collectors finished, which the journal says; hours of collection are not done again for the one that did not'
    }

    It 'signs in through the registrations the run recorded, the newest attempt''s first, unless the parameters name others' {
        $f = & $script:NewRun '20261101-1000'
        $plan = Get-Content -Raw (Join-Path $f 'run.json') | ConvertFrom-Json -AsHashtable
        $plan['runAs'] = @{ account = 'admin@contoso.example'; signIn = @{ main = @{ clientId = '11111111-aaaa-bbbb-cccc-000000000001'; registration = 'own' }; services = @{ clientId = 'a686cc9b-9c27-46ac-8138-055836506946'; registration = 'shipped' }; namedPermissions = @('Mail.Send') } }
        $plan | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $f 'run.json')
        $null = Resume-PostureRun -Path $f -PassThru -Confirm:$false
        # A shipped registration is not passed on: the profile, else the shipped app, decides. A permission that can
        # write is allowed again only by naming it again.
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -Scope It -ParameterFilter { $ClientId -eq '11111111-aaaa-bbbb-cccc-000000000001' -and -not $PesterBoundParameters.ContainsKey('ServicesClientId') -and -not $PesterBoundParameters.ContainsKey('AllowPermission') }

        # A resume that signed in through other registrations: the newest attempt is the one that worked last.
        $plan['resumes'] = @(@{ startedUtc = '2026-12-04T11:00:00Z'; collectors = @('Exchange'); runAs = @{ signIn = @{ main = @{ clientId = '22222222-aaaa-bbbb-cccc-000000000001'; registration = 'own' }; services = @{ clientId = '22222222-aaaa-bbbb-cccc-000000000002'; registration = 'own' } } } })
        $plan | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $f 'run.json')
        $null = Resume-PostureRun -Path $f -PassThru -Confirm:$false
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -Scope It -ParameterFilter { $ClientId -eq '22222222-aaaa-bbbb-cccc-000000000001' -and $ServicesClientId -eq '22222222-aaaa-bbbb-cccc-000000000002' }

        $null = Resume-PostureRun -Path $f -ClientId '33333333-aaaa-bbbb-cccc-000000000001' -ServicesClientId '33333333-aaaa-bbbb-cccc-000000000002' -AllowPermission 'Mail.Send' -PassThru -Confirm:$false
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -Scope It -ParameterFilter { $ClientId -eq '33333333-aaaa-bbbb-cccc-000000000001' -and $ServicesClientId -eq '33333333-aaaa-bbbb-cccc-000000000002' -and (@($AllowPermission) -join ',') -eq 'Mail.Send' }
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 3 -Exactly -Scope It
    }

    It 'passes no registration on for a run that recorded none' {
        $f = & $script:NewRun '20261101-1100'
        $null = Resume-PostureRun -Path $f -PassThru -Confirm:$false
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -Scope It -ParameterFilter { -not $PesterBoundParameters.ContainsKey('ClientId') -and -not $PesterBoundParameters.ContainsKey('ServicesClientId') }
    }

    Context 'the Conditional Access snapshot' {
        BeforeAll {
            # A run whose one planned collector finished, with the snapshot as -Snapshot says: 'readInPart' (it ran to
            # its end, a group's members unread, all seven files there) or 'stopped' (the process died in it).
            $script:CaRun = {
                param([string] $Name, [string] $Snapshot, [string] $Cause = 'permission')
                $f = Join-Path $script:Root 'evidence' $Name; New-Item -ItemType Directory -Path $f | Out-Null
                @{ tenantId = $script:Tid; client = $script:Client; planned = @('Entra'); skipped = @{}; resumes = @() } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $f 'run.json')
                @{ tenantId = $script:Tid; collectors = @('Entra') } | ConvertTo-Json | Set-Content (Join-Path $f 'collection.json')
                $lines = @(@{ kind = 'run'; state = 'started'; collectors = @('Entra') }, @{ kind = 'collector'; state = 'started'; collector = 'ConditionalAccess' })
                if ($Snapshot -eq 'readInPart') {
                    foreach ($n in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { Set-Content -LiteralPath (Join-Path $f "$n.json") -Value '[]' }
                    $lines += @{ kind = 'collector'; state = 'failed'; collector = 'ConditionalAccess'; notRead = @(); readInPart = @('group-scope.json') }
                    Set-Content -LiteralPath (Join-Path $f 'errors.jsonl') -Value (@{ collector = 'ConditionalAccess'; step = 'Group members g1'; cause = $Cause; message = $(if ($Cause -eq 'licence') { 'You do not have the required license to perform this operation.' } else { 'Insufficient privileges to complete the operation.' }) } | ConvertTo-Json -Compress)
                    $lines += @{ kind = 'collector'; state = 'started'; collector = 'Entra' }, @{ kind = 'collector'; state = 'done'; collector = 'Entra' }
                }
                Set-Content -LiteralPath (Join-Path $f 'journal.jsonl') -Value @($lines | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 })
                $f
            }
        }

        It 'takes the snapshot again when it alone was read in part, with no domain collected again, and moves its failure out' {
            $f = & $script:CaRun '20261110-0900' 'readInPart'
            $r = Resume-PostureRun -Path $f -PassThru -Confirm:$false
            $r | Should -Not -BeNullOrEmpty -Because 'Run Health offers this command for the failure, so it must not answer "Nothing to collect again"'
            $r.Recollected | Should -Be @('ConditionalAccess')
            Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -ParameterFilter { $Folder -eq $f -and @($Collector).Count -eq 0 }
            @(Get-Content (Join-Path $f 'errors-previous.jsonl') | ForEach-Object { ($_ | ConvertFrom-Json).step }) | Should -Be @('Group members g1')
            @(Get-Content (Join-Path $f 'errors.jsonl') | Where-Object { $_.Trim() }).Count | Should -Be 0
        }

        It 'takes the snapshot again when the process stopped in it' {
            $f = & $script:CaRun '20261110-1000' 'stopped'
            $r = Resume-PostureRun -Path $f -PassThru -Confirm:$false
            @($r.Recollected) | Should -Contain 'ConditionalAccess'
            Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 1 -Exactly -ParameterFilter { $Folder -eq $f -and 'ConditionalAccess' -notin @($Collector) }
        }

        It 'leaves a snapshot read in part only for a reason a second attempt would not change' {
            $f = & $script:CaRun '20261110-1100' 'readInPart' 'licence'
            Resume-PostureRun -Path $f -Confirm:$false | Should -BeNullOrEmpty
            Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 0 -Exactly -ParameterFilter { $Folder -eq $f }
        }
    }

    It 'moves the retried failures out of the live files and keeps the rest' {
        $f = & $script:NewRun '20261120-1000'
        $null = Resume-PostureRun -Path $f -Confirm:$false
        $live = @(Get-Content (Join-Path $f 'errors.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
        $live.collector | Should -Be @('Intune')
        @(Get-Content (Join-Path $f 'errors.txt')) | Should -Be @('Apple VPP tokens :: You do not have the required license to perform this operation.')
        (Get-Content (Join-Path $f 'errors-previous.jsonl') | ConvertFrom-Json).step | Should -Be 'DLP policies'
    }

    It 'takes -Collector as given, and stops with a note when nothing a retry can fix is left' {
        $f = & $script:NewRun '20261120-1030'
        $r = Resume-PostureRun -Path $f -Collector Azure -PassThru -Confirm:$false
        $r.Recollected | Should -Be @('Azure')
        $done = Join-Path $script:Root 'evidence' '20261120-1100'; New-Item -ItemType Directory -Path $done | Out-Null
        @{ tenantId = $script:Tid; client = $script:Client; planned = @('Entra'); skipped = @{} } | ConvertTo-Json | Set-Content (Join-Path $done 'run.json')
        @{ tenantId = $script:Tid; collectors = @('Entra') } | ConvertTo-Json | Set-Content (Join-Path $done 'collection.json')
        Resume-PostureRun -Path $done -Confirm:$false | Should -BeNullOrEmpty
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 0 -Exactly -ParameterFilter { $Folder -eq $done }
    }

    It 'leaves a domain whose only failures are not available to the account or licence, however an older version recorded them' {
        $f = Join-Path $script:Root 'evidence' '20261120-1200'; New-Item -ItemType Directory -Path $f | Out-Null
        @{ tenantId = $script:Tid; client = $script:Client; planned = @('Purview'); skipped = @{} } | ConvertTo-Json | Set-Content (Join-Path $f 'run.json')
        @{ tenantId = $script:Tid; collectors = @('Purview') } | ConvertTo-Json | Set-Content (Join-Path $f 'collection.json')
        Set-Content (Join-Path $f 'errors.jsonl') -Value (@{ collector = 'Purview'; step = 'Auto-labeling policies'; cause = 'unknown'; message = "Get-AutoSensitivityLabelPolicy is not in this session: the signed-in roles or the tenant's licences do not expose it." } | ConvertTo-Json -Compress)
        Resume-PostureRun -Path $f -Confirm:$false | Should -BeNullOrEmpty
        Should -Invoke Start-PostureRun -ModuleName TenantKeep.Posture -Times 0 -Exactly -ParameterFilter { $Folder -eq $f }
    }

    It 'finds the newest run without a path, for every client or for one by name' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root; client = $script:Client } {
            param($root, $client)
            $clients = Split-Path $client -Parent
            $other = Join-Path $clients 'fabrikam'; New-Item -ItemType Directory -Path $other -Force | Out-Null
            $otherRoot = Join-Path $root 'fabrikam-runs'
            @{ tenantId = '66666666-6666-6666-6666-666666666666'; outputRoot = $otherRoot } | ConvertTo-Json | Set-Content (Join-Path $other 'profile.json')
            $p = Join-Path $client 'profile.json'; $d = Get-Content -Raw $p | ConvertFrom-Json -AsHashtable; $d.outputRoot = (Join-Path $root 'evidence'); $d | ConvertTo-Json | Set-Content $p
            $newest = Join-Path $otherRoot '20261121-0800'; New-Item -ItemType Directory -Path $newest -Force | Out-Null
            @{ tenantId = '66666666-6666-6666-6666-666666666666'; client = $other; planned = @('Entra') } | ConvertTo-Json | Set-Content (Join-Path $newest 'run.json')
            # Across every client the search also takes in the folder runs go to by default, ~/tenantkeep/evidence. On
            # a machine that makes real runs that folder has newer ones, so the search is kept inside this test's.
            $none = Join-Path $root 'no-default-runs'; New-Item -ItemType Directory -Path $none -Force | Out-Null
            # $PesterBoundParameters, not $Client: this block has a $client of its own, and a variable's name ignores case.
            Mock Get-PostureOutputRoot { if ($PesterBoundParameters.ContainsKey('Client')) { [string](Get-Content -Raw (Join-Path $PesterBoundParameters['Client'] 'profile.json') | ConvertFrom-Json -AsHashtable)['outputRoot'] } else { $none } }
            Find-PostureLatestRun -ClientsRoot $clients | Should -Be $newest -Because 'the newest run of any client'
            Should -Invoke Get-PostureOutputRoot -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters.Count -eq 0 } -Because 'the default folder is part of the search, and here it is the empty one'
            Find-PostureLatestRun -Client 'contoso' -ClientsRoot $clients | Should -Be (Join-Path $root 'evidence' '20261120-1200') -Because 'the newest of that client, found by name'
            { Find-PostureLatestRun -Client 'nobody' -ClientsRoot $clients } | Should -Throw '*No client folder named nobody*'
        }
    }

    It 'refuses a folder that is not a run' {
        $empty = Join-Path $script:Root 'not-a-run'; New-Item -ItemType Directory -Path $empty | Out-Null
        { Resume-PostureRun -Path $empty -Confirm:$false } | Should -Throw '*not a run folder*'
    }
}

Describe 'The run plan a resume adds to' {
    It 'keeps the dates already in run.json as the text they were' {
        # A resume reads run.json and writes it back with one more entry; a date read as a DateTime would come back
        # in another form.
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Tid = $script:Tid; Client = $script:Client } {
            param($Root, $Tid, $Client)
            $run = New-PostureRunFolder -OutRoot (Join-Path $Root 'plan-dates') -Name 'r' -Confirm:$false
            $path = Join-Path $run.logs 'run.json'
            [ordered]@{ tenantId = $Tid; client = $Client; startedUtc = '2026-11-15T02:03:22+02:00'; planned = @('Entra'); skipped = @{}; resumes = @([ordered]@{ startedUtc = '2026-11-16T02:03:22Z'; collectors = @('Entra') }) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
            Write-PostureRunPlan -Folder $run.root -TenantId $Tid -Client $Client -Collector 'Intune' -Resume -Confirm:$false
            $raw = Get-Content -Raw -LiteralPath $path
            $raw | Should -Match ([regex]::Escape('"startedUtc": "2026-11-15T02:03:22+02:00"'))
            $raw | Should -Match ([regex]::Escape('"startedUtc": "2026-11-16T02:03:22Z"'))
            @((Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable)['resumes']).Count | Should -Be 2 -Because 'the resume was recorded'
        }
    }
}
