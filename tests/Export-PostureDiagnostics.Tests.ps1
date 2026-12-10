# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    # A made-up home folder: the zip must take it out of everything it copies.
    $script:FakeHome = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-diag-home-$([guid]::NewGuid().ToString('n'))"
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
    # A run as Start-PostureRun leaves it, with one failed step recorded the way Invoke-PostureStep records it.
    $script:NewRun = {
        param([string] $Root)
        foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $Root $p) -Force | Out-Null }
        @{ tenantId = '0b1c2d3e-0000-4000-8000-000000000001'; client = (Join-Path $script:FakeHome 'tenantkeep' 'clients' 'contoso-ltd'); planned = @('Entra', 'Intune'); skipped = @{ SharePoint = 'not granted' }; runAs = @{ account = 'jane.admin@contoso.example'; roles = @('Global Reader'); checkedUtc = '2026-11-20T14:00:00Z'; coverage = @() } } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $Root 'logs' 'run.json')
        @(@{ displayName = 'Contoso Ltd' }) | ConvertTo-Json | Set-Content (Join-Path $Root 'evidence' '01-organization.json')
        @{ users = 'a list of users' } | ConvertTo-Json | Set-Content (Join-Path $Root 'evidence' 'evidence-sample.json')
        # The prompt line names the home folder with no path after it: the zip takes it out all the same.
        @("Transcript: signed in as jane.admin@contoso.example to Contoso Ltd (0b1c2d3e-0000-4000-8000-000000000001), files in $($script:FakeHome)/tenantkeep", "PS $($script:FakeHome)> Start-PostureRun") | Set-Content (Join-Path $Root 'logs' 'transcript.txt')
        '{"results":[]}' | Set-Content (Join-Path $Root 'logs' 'checks.json')
        $Root
    }
}

Describe 'Export-PostureDiagnostics' {
    It 'records where a failed step stopped and the request it was making' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run1')
        InModuleScope TenantKeep.Posture -Parameters @{ Run = $run } {
            $null = Invoke-PostureStep -Label 'Group Policy analytics' -Folder $Run -Script {
                Add-PostureCallRecord -Service graph -Method GET -Target 'https://graph.microsoft.com/beta/deviceManagement/groupPolicyMigrationReports?$top=999'
                throw 'Forbidden: Application is not authorized to perform this operation for user jane.admin@contoso.example in tenant contoso.onmicrosoft.com.'
            } 3>$null
        }
        $f = Get-Content (Join-Path $run 'errors' 'errors.jsonl') | ConvertFrom-Json
        $f.request | Should -Be 'graph GET beta/deviceManagement/groupPolicyMigrationReports'
        @($f.where).Count | Should -BeGreaterThan 0
        $f.powershell | Should -Not -BeNullOrEmpty
    }

    It 'zips the logs with the tenant''s names taken out, and none of the evidence, the report or checks.json' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run2')
        InModuleScope TenantKeep.Posture -Parameters @{ Run = $run } {
            $null = Invoke-PostureStep -Label 'Autopilot profiles' -Folder $Run -Script { Add-PostureCallRecord -Service graph -Method GET -Target 'https://graph.microsoft.com/beta/deviceManagement/windowsAutopilotDeploymentProfiles'; throw 'Forbidden for jane.admin@contoso.example (request-id 11111111-2222-3333-4444-555555555555) from 203.0.113.9' } 3>$null
            $null = Save-PostureCallLedger -Folder $Run -Confirm:$false
        }
        $r = Export-PostureDiagnostics -Run $run
        $r.Path | Should -Match 'share[\\/]diagnostics-\d{8}-\d{4}\.zip$'
        $r.Failures | Should -Be 1
        $out = Join-Path $TestDrive 'unzipped'
        Expand-Archive -LiteralPath $r.Path -DestinationPath $out
        @(Get-ChildItem $out -Name | Sort-Object) | Should -Be @('calls.json', 'errors.jsonl', 'errors.txt', 'run.json', 'summary.txt', 'transcript.txt')
        $all = (Get-ChildItem $out -File | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n"
        foreach ($leak in 'jane.admin@contoso.example', 'Contoso Ltd', 'contoso-ltd', '0b1c2d3e-0000-4000-8000-000000000001', '11111111-2222-3333-4444-555555555555', '203.0.113.9', $script:FakeHome) { $all | Should -Not -Match ([regex]::Escape($leak)) -Because "$leak names the tenant or the machine" }
        $summary = Get-Content -Raw (Join-Path $out 'summary.txt')
        $summary | Should -Match 'Step: Autopilot profiles'
        $summary | Should -Match 'Request: graph GET beta/deviceManagement/windowsAutopilotDeploymentProfiles'
        $summary | Should -Match 'Skipped SharePoint: not granted'
        $summary | Should -Match 'Where:'
    }

    It 'names neither the account nor any folder above a run outside the home folder, in any file of the zip' {
        # M138b: a run folder outside the home folder keeps its whole path, and a folder above it can name the account
        # (/private/tmp/claude-502/-Users-<account>-Developer-...). An id-shaped folder above the run would leave the
        # rest of the path standing once the id is taken out.
        $base = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-diag-out-$([guid]::NewGuid().ToString('n'))"
        try {
            $account = 'qzvowner'
            $idFolder = '3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90'
            $run = & $script:NewRun (Join-Path $base "-Users-$account-Developer-tool" $idFolder 'run-07')
            # Two scripts outside the module and outside the home folder: one in a folder above the run, one in a
            # folder beside those, which names the account. A failed step's Where: lines name them.
            $above = Join-Path $base "-Users-$account-Developer-tool" 'Get-Above.ps1'
            $elsewhere = Join-Path $base "$account-scripts" 'Get-Elsewhere.ps1'
            New-Item -ItemType Directory -Path (Split-Path $elsewhere -Parent) -Force | Out-Null
            Set-Content -LiteralPath $above -Value "throw 'Could not read $(Join-Path $run 'evidence' 'x.json') in $(Split-Path $run -Parent)'"
            Set-Content -LiteralPath $elsewhere -Value "& '$above'"
            Add-Content -LiteralPath (Join-Path $run 'logs' 'transcript.txt') -Value "PS $run> Export-PostureDiagnostics -Run $run"
            InModuleScope TenantKeep.Posture -Parameters @{ Run = $run; ScriptPath = $elsewhere } {
                $null = Invoke-PostureStep -Label 'Directory roles' -Folder $Run -Script { & $ScriptPath } 3>$null
            }
            (Get-Content -Raw (Join-Path $run 'errors' 'errors.jsonl')) | Should -Match ([regex]::Escape($account)) -Because 'the run''s own log names the scripts, which is what the zip must take out'
            $r = Export-PostureDiagnostics -Run $run
            $out = Join-Path $TestDrive 'unzipped-outside'
            Expand-Archive -LiteralPath $r.Path -DestinationPath $out
            foreach ($file in Get-ChildItem $out -File) {
                $said = Get-Content -Raw $file.FullName
                foreach ($part in $account, $idFolder, 'tkp-diag-out-', [System.IO.Path]::GetTempPath().TrimEnd('/', '\')) {
                    [regex]::Match($said, ".{0,60}$([regex]::Escape($part)).{0,60}", 'IgnoreCase').Value | Should -BeNullOrEmpty -Because "$part is a folder of this machine's, in $($file.Name)"
                }
            }
            $summary = Get-Content -Raw (Join-Path $out 'summary.txt')
            $summary | Should -Match ([regex]::Escape("Message: Could not read <run folder>$([System.IO.Path]::DirectorySeparatorChar)evidence$([System.IO.Path]::DirectorySeparatorChar)x.json in <a folder of this machine>"))
            $summary | Should -Match '(?m)^  at <ScriptBlock>, <a folder of this machine>[\\/]Get-Above\.ps1: line 1$' -Because 'a script in a folder above the run is written by that folder'
            $summary | Should -Match '(?m)^  at <ScriptBlock>, <a folder of this machine>[\\/]Get-Elsewhere\.ps1: line 1$' -Because 'the folders between a folder above the run and the script can name the account too'
            # This test file, outside the made-up home folder: by its file name, or under a folder above the run when the
            # repository is in the temporary folder too.
            $summary | Should -Match '(?m)^  at <ScriptBlock>, (<a folder of this machine>[\\/])?Export-PostureDiagnostics\.Tests\.ps1: line \d+$' -Because 'any other script outside the home folder is written by its file name'
        }
        finally { if (Test-Path $base) { Remove-Item -LiteralPath $base -Recurse -Force } }
    }

    It 'writes the client folder outside the home folder by its placeholder in every file of the zip (M138b R1-2)' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run-client')
        $client = '/opt/qzvowner-data/clients/acme-co'
        @{ tenantId = '0b1c2d3e-0000-4000-8000-000000000001'; client = $client; planned = @('Entra'); note = "profile at $client/profile.json" } | ConvertTo-Json | Set-Content (Join-Path $run 'logs' 'run.json')
        Add-Content -LiteralPath (Join-Path $run 'logs' 'transcript.txt') -Value "Profile: $client/profile.json"
        InModuleScope TenantKeep.Posture -Parameters @{ Run = $run; Client = $client } {
            param($Run, $Client)
            $null = Invoke-PostureStep -Label 'Client profile' -Folder $Run -Script { throw "Could not read $Client/profile.json" } 3>$null
        }
        $r = Export-PostureDiagnostics -Run $run
        $out = Join-Path $TestDrive 'unzipped-client'
        Expand-Archive -LiteralPath $r.Path -DestinationPath $out
        foreach ($name in 'summary.txt', 'run.json', 'transcript.txt', 'errors.jsonl') {
            $said = Get-Content -Raw (Join-Path $out $name)
            $said | Should -Not -Match 'qzvowner' -Because "the folders above the client folder can name the account, in $name"
            $said | Should -Match '<the client folder>/profile\.json|\\u003cthe client folder\\u003e/profile\.json' -Because "$name names the file in the client folder"
        }
    }

    It 'writes the account, the machine and the command line of a transcript''s header as placeholders (M138b R1-1)' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run-transcript')
        $transcript = Join-Path $run 'logs' 'transcript.txt'
        Remove-Item -LiteralPath $transcript
        # A real header, as Start-PostureRun's Start-Transcript writes it, from a process of its own. Its command runs
        # over several lines (M138b R2-2), which the header's Host Application holds whole, and the body names the
        # account and the machine as the header gives them (R2-5).
        $command = "Start-Transcript -Path '$transcript' | Out-Null`n# run for qzvowner on box`n'/opt/qzvowner tools/x y.txt' | Out-Null`n'collecting'`n`"signed in as `$([System.Environment]::UserName) on `$([System.Environment]::MachineName)`"`nStop-Transcript | Out-Null"
        & (Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })) -NoProfile -NonInteractive -Command $command | Out-Null
        $original = Get-Content -Raw -LiteralPath $transcript
        $original | Should -Match '(?m)^Username: .+\\' -Because 'the header names the account as Start-Transcript writes it'
        $r = Export-PostureDiagnostics -Run $run
        $out = Join-Path $TestDrive 'unzipped-transcript'
        Expand-Archive -LiteralPath $r.Path -DestinationPath $out
        $said = Get-Content -Raw (Join-Path $out 'transcript.txt')
        $said | Should -Match '(?m)^Username: \{user\}\r?$'
        $said | Should -Match '(?m)^RunAs User: \{user\}\r?$'
        $said | Should -Match '(?m)^Machine: \{machine\}\r?$'
        $said | Should -Match '(?m)^Host Application: \{command\}\r?$'
        $said | Should -Match '(?m)^Configuration Name: \r?$' -Because 'an empty value names nothing and stays empty'
        $said | Should -Match '(?m)^PSVersion: \d' -Because 'the versions help support and name nobody'
        $said | Should -Match '(?m)^collecting\r?$'
        $said | Should -Not -Match 'qzvowner' -Because 'the rest of a command over several lines is the command line too'
        $said | Should -Match '(?m)^Host Application: \{command\}\r?\nProcess ID: \d+'
        # The names the module leaves in the body: too short, or an ordinary word (Hide-PostureTranscriptHeader).
        $kept = InModuleScope TenantKeep.Posture { $script:PostureOrdinaryAccountName }
        foreach ($who in [System.Environment]::UserName, [System.Environment]::MachineName | Where-Object { $_.Length -ge 3 -and $_ -notin $kept }) {
            $said | Should -Not -Match "(?<![\p{L}\p{N}])$([regex]::Escape($who))(?![\p{L}\p{N}])" -Because "$who names this machine or its account"
        }
    }

    It 'reads a Windows PowerShell header too, and leaves a name too short or too ordinary in the body (M138b R2-5, R2-6)' {
        $text = @(
            '**********************', 'Windows PowerShell transcript start', 'Start time: 20261209063153', 'Username: QZVBOX\qzvowner', 'RunAs User: QZVBOX\qzvowner'
            'Configuration Name: ', 'Machine: QZVBOX (Microsoft Windows NT 10.0.26100.0)', 'Host Application: C:\Windows\powershell.exe -File C:\Users\qzvowner\run.ps1', 'Process ID: 4242', 'PSVersion: 5.1.26100.1'
            '**********************', 'Signed in as qzvowner on QZVBOX; qzvowners stays.'
            '**********************', 'PowerShell transcript start', 'Username: AB\admin', 'Machine: ab (Unix 27.2.1)', 'Host Application: pwsh', 'Process ID: 1', '**********************'
            'The admin center on ab.'
        ) -join "`n"
        $said = InModuleScope TenantKeep.Posture -Parameters @{ T = $text } { param($T) Hide-PostureTranscriptHeader -Text $T }
        $said | Should -Match '(?m)^Username: \{user\}$'
        $said | Should -Match '(?m)^Machine: \{machine\}$'
        $said | Should -Match '(?m)^Host Application: \{command\}$'
        $said | Should -Match '(?m)^Signed in as \{user\} on \{machine\}; qzvowners stays\.$' -Because 'the account and the machine are found as whole words'
        $said | Should -Match '(?m)^The admin center on ab\.$' -Because 'admin is an ordinary word and ab too short to take out of the body'
    }

    It 'takes the account and the machine the transcript''s header and this process give out of every file of the zip (M138b R3-1)' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run-names')
        $header = @('**********************', 'PowerShell transcript start', 'Username: QZVBOX\qzvowner', 'RunAs User: QZVBOX\qzvowner', 'Machine: QZVBOX (Unix 27.2.1)', 'Host Application: pwsh', 'Process ID: 1', '**********************', 'collecting') -join "`n"
        Set-Content -LiteralPath (Join-Path $run 'logs' 'transcript.txt') -Value $header
        $own = @(InModuleScope TenantKeep.Posture { @((Get-PostureLocalAccountName).get_Keys()) })
        InModuleScope TenantKeep.Posture -Parameters @{ Run = $run; Own = ($own -join ' and ') } {
            param($Run, $Own)
            $null = Invoke-PostureStep -Label 'Directory roles' -Folder $Run -Script { throw "Could not read $(Join-Path $Run 'evidence' 'x.json') as qzvowner on QZVBOX, and as $Own" } 3>$null
        }
        $r = Export-PostureDiagnostics -Run $run
        $out = Join-Path $TestDrive 'unzipped-names'
        Expand-Archive -LiteralPath $r.Path -DestinationPath $out
        foreach ($file in Get-ChildItem $out -File) {
            $said = Get-Content -Raw $file.FullName
            foreach ($n in @('qzvowner', 'QZVBOX') + $own) { $said | Should -Not -Match "(?<![\p{L}\p{N}])$([regex]::Escape($n))(?![\p{L}\p{N}])" -Because "$n names this machine or its account, in $($file.Name)" }
        }
        Get-Content -Raw (Join-Path $out 'summary.txt') | Should -Match 'as \{user\} on \{machine\}'
    }

    It 'finds an address whole before it takes the account or the domain out of it (M138b R4-1)' -ForEach @(
        @{ Text = 'User jsmith@contoso.com was not found'; Shown = 'User {user} was not found' }
        @{ Text = 'User alice.jones@contoso.com was not found'; Shown = 'User {user} was not found' }
        @{ Text = 'Site https://contoso.sharepoint.com/sites/x refused'; Shown = 'Site https://{site} refused' }
        @{ Text = 'jsmith on CONTOSO'; Shown = '{user} on {domain}' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text } {
            param($T)
            ConvertTo-PostureSupportText -Text $T -LocalName ([ordered]@{ jsmith = '{user}'; CONTOSO = '{domain}' })
        } | Should -BeExactly $Shown
    }

    It 'takes an address naming the transcript''s account whole, in the zip''s transcript (M138b R4-1)' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run-address')
        $header = @('**********************', 'PowerShell transcript start', 'Username: CONTOSO\jsmith', 'RunAs User: CONTOSO\jsmith', 'Machine: QZVBOX (Unix 27.2.1)', 'Host Application: pwsh', 'Process ID: 1', '**********************', 'Signed in as jsmith@contoso.com to https://contoso.sharepoint.com/sites/Secret-Project/x') -join "`n"
        Set-Content -LiteralPath (Join-Path $run 'logs' 'transcript.txt') -Value $header
        $r = Export-PostureDiagnostics -Run $run
        $out = Join-Path $TestDrive 'unzipped-address'
        Expand-Archive -LiteralPath $r.Path -DestinationPath $out
        Get-Content -Raw (Join-Path $out 'transcript.txt') | Should -Match '(?m)^Signed in as \{user\} to https://\{site\}\r?$'
    }

    It 'takes no built-in domain word for a name: AzureAD, WORKGROUP, NT AUTHORITY (M138b R3-2)' {
        $text = @('**********************', 'PowerShell transcript start', 'Username: AzureAD\qzvowner', 'RunAs User: NT AUTHORITY\SYSTEM', 'Machine: QZVBOX (Microsoft Windows NT 10.0.26100.0)', 'Host Application: pwsh', 'Process ID: 1', '**********************', 'Connect-AzureAD failed; module AzureAD, group WORKGROUP, NT AUTHORITY, qzvowner.') -join "`n"
        $said = InModuleScope TenantKeep.Posture -Parameters @{ T = $text } { param($T) Hide-PostureTranscriptHeader -Text $T }
        $said | Should -Match '(?m)^Connect-AzureAD failed; module AzureAD, group WORKGROUP, NT AUTHORITY, \{user\}\.$'
    }

    It 'puts a Copy for Support block per failure in Run Health' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run3')
        Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' '*.json') -Destination (Join-Path $run 'evidence')
        InModuleScope TenantKeep.Posture -Parameters @{ Run = $run } {
            $null = Invoke-PostureStep -Label 'Directory settings' -Folder $Run -Script { throw 'Forbidden' } 3>$null
        }
        $rep = New-PostureReport -Evidence (Join-Path $run 'evidence') -OutputPath (Join-Path $TestDrive 'out3') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' })
        $html | Should -Match 'Send a Failure for Support'
        $html | Should -Match 'data-copy="support-1"'
        $html | Should -Match 'Export-PostureDiagnostics -Run'
        $html | Should -Not -Match 'jane\.admin@contoso\.example(?![^<]*</td>)' -Because 'the support blocks carry no account names'
    }

    It 'takes the home folder out of <Why>, where the report would leave it' -ForEach @(
        @{ Why = 'a file address'; Folder = '/Users/made-up'; Text = 'Could not load file or assembly file:///Users/made-up/.local/share/x.dll'; Shown = 'Could not load file or assembly file://~/.local/share/x.dll' }
        @{ Why = 'a prompt'; Folder = '/Users/made-up'; Text = 'PS /Users/made-up> Start-PostureRun'; Shown = 'PS ~> Start-PostureRun' }
        @{ Why = 'a message that puts a colon after it'; Folder = '/Users/made-up'; Text = 'Access to /Users/made-up: denied'; Shown = 'Access to ~: denied' }
        @{ Why = 'a JSON line with a line break escaped before the path'; Folder = '/Users/made-up'; Text = '{"message":"first line\n/Users/made-up/tenantkeep/run/x was not found"}'; Shown = '{"message":"first line\n~/tenantkeep/run/x was not found"}' }
        @{ Why = 'a folder beside it whose name starts with the same letters: better too much than too little'; Folder = '/Users/made-up'; Text = 'Moved to /Users/made-up2/run'; Shown = 'Moved to ~2/run' }
        @{ Why = 'a Windows path in a JSON file, in another case'; Folder = 'C:\Users\Made-Up'; Text = '{"client":"c:\\users\\made-up\\tenantkeep\\clients"}'; Shown = '{"client":"~\\tenantkeep\\clients"}' }
    ) {
        $script:CaseHome = $Folder
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:CaseHome }
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text } { ConvertTo-PostureSupportText -Text $T } | Should -Be $Shown
    }

    It 'changes nothing when the home folder is a root' {
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { '/' }
        InModuleScope TenantKeep.Posture { ConvertTo-PostureSupportText -Text 'PS /Users/made-up> /tmp/run' } | Should -Be 'PS /Users/made-up> /tmp/run'
    }

    It 'honours -WhatIf and refuses a folder that is not a run' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run4')
        $null = Export-PostureDiagnostics -Run $run -WhatIf
        Join-Path $run 'share' | Should -Not -Exist
        { Export-PostureDiagnostics -Run $TestDrive } | Should -Throw '*not a run folder*'
    }
}
