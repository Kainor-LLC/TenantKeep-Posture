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

    It 'finds an address whole before the tenant''s name can cut into it: <Why> (M140 R5-5)' -ForEach @(
        @{ Why = 'a site''s address'; Text = 'Site https://contoso.sharepoint.com/sites/Secret-Project/x refused'; Shown = 'Site https://{site} refused' }
        @{ Why = 'a sign-in name'; Text = 'User jsmith@contoso.com refused'; Shown = 'User {user} refused' }
        @{ Why = 'an onmicrosoft.com name'; Text = 'Tenant contoso.onmicrosoft.com refused'; Shown = 'Tenant {tenant}.onmicrosoft.com refused' }
        @{ Why = 'a mail onmicrosoft.com name'; Text = 'Routing contoso.mail.onmicrosoft.com refused'; Shown = 'Routing {tenant}.onmicrosoft.com refused' }
        @{ Why = 'a personal site''s address'; Text = 'Files https://contoso-my.sharepoint.com/personal/jsmith_contoso_com/Documents/x refused'; Shown = 'Files https://{site} refused' }
        @{ Why = 'a Graph address holding a sign-in name'; Text = 'GET https://graph.microsoft.com/v1.0/users/jsmith@contoso.com/messages refused'; Shown = 'GET https://graph.microsoft.com/v1.0/users/{user}/messages refused' }
        @{ Why = 'a Graph address holding a sign-in name with its @ encoded'; Text = 'GET https://graph.microsoft.com/v1.0/users/jsmith%40contoso.com/messages refused'; Shown = 'GET https://graph.microsoft.com/v1.0/users/{user}/messages refused' }
        @{ Why = 'the name on its own, which is still hidden'; Text = 'Contoso refused, and CONTOSO too'; Shown = '{name} refused, and {name} too' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text } {
            param($T)
            ConvertTo-PostureSupportText -Text $T -Name 'Contoso' -LocalName ([ordered]@{})
        } | Should -BeExactly $Shown
    }

    It 'takes a machine whose name holds the tenant''s name whole, before the tenant''s name cuts it (M140 R5-3)' {
        InModuleScope TenantKeep.Posture {
            ConvertTo-PostureSupportText -Text 'Run on CONTOSO-PC01 (CONTOSO-PC01.contoso.local) for Contoso by jsmith@contoso.com' -Name 'Contoso' -LocalName ([ordered]@{ 'CONTOSO-PC01' = '{machine}'; jsmith = '{user}' })
        } | Should -BeExactly 'Run on {machine} ({machine}.{name}.local) for {name} by {user}'
    }

    It 'takes a longer name that holds the account or the machine whole: <Why> (M140 R1-1)' -ForEach @(
        @{ Why = 'a tenant name holding the account'; Text = 'Run for Jane Doe Consulting failed'; Names = @('Jane Doe Consulting'); Evidence = @(); Local = @{ jane = '{user}' }; Shown = 'Run for {name} failed' }
        @{ Why = 'a tenant name holding the account, last'; Text = 'Run for Smith Dental Group failed'; Names = @('Smith Dental Group'); Evidence = @(); Local = @{ smith = '{user}' }; Shown = 'Run for {name} failed' }
        @{ Why = 'names of the evidence holding the account'; Text = 'Policy for Jane Doe refused; group Jane Doe Admins'; Names = @(); Evidence = @('Jane Doe', 'Jane Doe Admins'); Local = @{ jane = '{user}' }; Shown = 'Policy for {name} refused; group {name}' }
        @{ Why = 'a device of the evidence holding the machine'; Text = 'Device LAPTOP-QZV Finance Kiosk is not compliant, on LAPTOP-QZV'; Names = @(); Evidence = @('LAPTOP-QZV Finance Kiosk'); Local = @{ 'LAPTOP-QZV' = '{machine}' }; Shown = 'Device {name} is not compliant, on {machine}' }
        @{ Why = 'a device of the evidence holding a machine that holds the tenant''s name (M140 R2-2)'; Text = 'Device CONTOSO-PC01 Finance Kiosk is not compliant, on CONTOSO-PC01'; Names = @('Contoso'); Evidence = @('CONTOSO-PC01 Finance Kiosk'); Local = @{ 'CONTOSO-PC01' = '{machine}' }; Shown = 'Device {name} is not compliant, on {machine}' }
        @{ Why = 'a tenant name holding a machine that holds another of its names (M140 R2-2)'; Text = 'Run for Contoso Labs CONTOSO-PC01 Group on CONTOSO-PC01'; Names = @('Contoso', 'Contoso Labs CONTOSO-PC01 Group'); Evidence = @(); Local = @{ 'CONTOSO-PC01' = '{machine}' }; Shown = 'Run for {name} on {machine}' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text; N = $Names; E = $Evidence; L = $Local } {
            param($T, $N, $E, $L)
            $index = $null
            if ($E.Count) { $d = [System.Collections.Generic.Dictionary[string, string]]::new(); foreach ($x in $E) { $d[$x] = 'object' }; $index = New-PostureNameIndex -Name $d }
            $local = [ordered]@{}; foreach ($k in $L.get_Keys()) { $local[$k] = $L[$k] }
            ConvertTo-PostureSupportText -Text $T -Name $N -Index $index -LocalName $local
        } | Should -BeExactly $Shown
    }

    It 'keeps an id and an IP address whole when a name or a local name is a part of one (M140 R1-2)' {
        $said = InModuleScope TenantKeep.Posture {
            @(
                ConvertTo-PostureSupportText -Text 'Object 11111111-2222-abba-4444-555555555555 from 10.20.30.101' -LocalName ([ordered]@{ abba = '{user}'; '101' = '{machine}' })
                ConvertTo-PostureSupportText -Text 'Object 11111111-2222-cafe-4444-555555555555 from 10.42.30.101, for Cafe' -Name 'Cafe', '42' -LocalName ([ordered]@{})
            )
        }
        $said[0] | Should -BeExactly 'Object {id} from {ip}'
        $said[1] | Should -BeExactly 'Object {id} from {ip}, for {name}'
    }

    It 'writes an id that is no part of an Azure path {id} before the names of the evidence can cut it (M140 R2-5)' {
        $said = InModuleScope TenantKeep.Posture {
            $d = [System.Collections.Generic.Dictionary[string, string]]::new(); $d['cafe'] = 'object'
            $index = New-PostureNameIndex -Name $d
            @(
                ConvertTo-PostureSupportText -Text 'Object a3fa85f6-5717-cafe-b3fc-2c963f66afa6 and cafe' -Index $index -LocalName ([ordered]@{})
                # A hex digit next to it, so the shape the evidence's names are searched beside does not find the id.
                ConvertTo-PostureSupportText -Text 'Key 0a3fa85f6-5717-cafe-b3fc-2c963f66afa6 and cafe' -Index $index -LocalName ([ordered]@{})
            )
        }
        $said[0] | Should -BeExactly 'Object {id} and {name}'
        $said[1] | Should -BeExactly 'Key 0{id} and {name}' -Because 'R3-2: the id is written before the names, not cut by cafe'
    }

    It 'leaves characters shaped like its own tokens as they are, without failing (M140 R2-6)' {
        $odd = "x $([char]0xE0FF)$([char]0xE100)$([char]0xE105) and $([char]0xE0FD)$([char]0xE100)$([char]0xE100) y"
        InModuleScope TenantKeep.Posture -Parameters @{ T = "$odd 11111111-2222-3333-4444-555555555555" } { param($T) ConvertTo-PostureSupportText -Text $T -Name 'Contoso' -LocalName ([ordered]@{ 'CONTOSO-PC01' = '{machine}' }) } |
            Should -BeExactly "$odd {id}"
    }

    It 'works out which local names go first once for the same names, not once for every text (M140 R2-8)' {
        $calls = InModuleScope TenantKeep.Posture {
            $script:PostureEarlyLocalCache = $null
            $d = [System.Collections.Generic.Dictionary[string, string]]::new(); $d['Finance Kiosk'] = 'object'
            $index = New-PostureNameIndex -Name $d
            $local = [ordered]@{ qzvbox = '{machine}' }
            # The text as it came: what is counted is how often each is asked for, not the answer.
            Mock Hide-PostureName { $Text }
            foreach ($x in 1..3) { $null = ConvertTo-PostureSupportText -Text "field $x on qzvbox" -Index $index -LocalName $local }
            Should -Invoke Hide-PostureName -ParameterFilter { $Text -ceq 'qzvbox' } -Times 1 -Exactly
            Should -Invoke Hide-PostureName -ParameterFilter { $Text -like 'field * on qzvbox' } -Times 3 -Exactly
            $true
        }
        $calls | Should -BeTrue
    }

    It 'finds an address of every cloud whole, to its end: <Why> (M140 R1-5)' -ForEach @(
        @{ Why = 'a SharePoint dogfood address'; Text = 'Site https://contoso.sharepoint-df.com/sites/Secret/x refused'; Shown = 'Site https://{site} refused' }
        @{ Why = 'a SharePoint address of the US government''s DoD cloud'; Text = 'Site https://contoso.sharepoint-mil.us/sites/Secret/x refused'; Shown = 'Site https://{site} refused' }
        @{ Why = 'a SharePoint address of 21Vianet'; Text = 'Site https://contoso.sharepoint.cn/sites/Secret/x refused'; Shown = 'Site https://{site} refused' }
        @{ Why = 'an onmicrosoft.us name'; Text = 'Tenant contoso.onmicrosoft.us refused'; Shown = 'Tenant {tenant}.onmicrosoft.us refused' }
        @{ Why = 'a 21Vianet name'; Text = 'Tenant contoso.partner.onmschina.cn refused'; Shown = 'Tenant {tenant}.partner.onmschina.cn refused' }
        @{ Why = 'a site path with %20'; Text = 'Read https://contoso.sharepoint.com/sites/x/Shared%20Documents/Secret%20Plan.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a site path with a space that goes on'; Text = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents/Secret Plan/Q3.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a site path ending in Shared Documents'; Text = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents'; Shown = 'Read https://{site}' }
        @{ Why = 'a site address in quotes, to its closing quote (M140 R2-3)'; Text = "Read 'https://contoso.sharepoint.com/sites/x/Shared Documents/Secret Plan.docx' and `"https://contoso.sharepoint.com/sites/x/Board notes`" today"; Shown = "Read 'https://{site}' and `"https://{site}`" today" }
        @{ Why = 'an address in single quotes with an apostrophe in a folder (M140 R4-1)'; Text = "Site 'https://contoso.sharepoint.com/sites/x/Bob's Files/y.docx' refused"; Shown = "Site 'https://{site}' refused" }
        @{ Why = 'an address in single quotes with a plural''s apostrophe (M140 R4-1)'; Text = "Site 'https://contoso.sharepoint.com/sites/Directors' Files/y.docx' refused"; Shown = "Site 'https://{site}' refused" }
        @{ Why = 'an address in single quotes with an apostrophe in a name (M140 R4-1)'; Text = "Site 'https://contoso.sharepoint.com/sites/O'Brien' refused"; Shown = "Site 'https://{site}' refused" }
        @{ Why = 'an address in a JSON string''s escaped quotes, the backslash kept (M140 R4-2)'; Text = 'Site \"https://contoso.sharepoint.com/sites/x\" not found'; Shown = 'Site \"https://{site}\" not found' }
        @{ Why = 'an address in quotes with a space, another address after it (M140 R5-1)'; Text = "Moved 'https://contoso.sharepoint.com/sites/a/Old Plans' https://graph.microsoft.com/v1.0/sites/root done"; Shown = "Moved 'https://{site}' https://graph.microsoft.com/v1.0/sites/root done" }
        @{ Why = 'an address in quotes with a space, words with a slash after it (M140 R5-1)'; Text = "Moved 'https://contoso.sharepoint.com/sites/a/Old Plans' to/from the archive"; Shown = "Moved 'https://{site}' to/from the archive" }
        @{ Why = 'an address ending in an escaped backslash in a JSON string, which stays JSON (M140 R5-2)'; Text = '{"url":"https://contoso.sharepoint.com/sites/x\\","n":1}'; Shown = '{"url":"https://{site}","n":1}' }
        @{ Why = 'a last file name with spaces, before more words (M140 R2-3)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents/Secret Plan.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a page and a macro workbook (M140 R3-4)'; Text = 'Read https://contoso.sharepoint.com/sites/x/SitePages/Board meeting.aspx and https://contoso.sharepoint.com/sites/x/Plans/Q3 budget.xlsm today'; Shown = 'Read https://{site} and https://{site} today' }
        @{ Why = 'a last file name with spaces, ending a sentence (M140 R2-3)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/Q3 budget final.xlsx. Then stop.'; Shown = 'Read https://{site}. Then stop.' }
        @{ Why = 'prose after the address, which stays (M140 R2-3)'; Text = 'Read https://contoso.sharepoint.com/sites/x and then stop'; Shown = 'Read https://{site} and then stop' }
        @{ Why = 'an address in single quotes with a plural''s apostrophe before a file name (M143 item 3)'; Text = "Site 'https://contoso.sharepoint.com/sites/Directors' Minutes.docx' refused"; Shown = "Site 'https://{site}' refused" }
        @{ Why = 'a last file name of ten words (M143 item 4)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/One two three four five six seven eight nine ten.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a status code after the address, which stays (M143 item 4)'; Text = 'Site https://contoso.sharepoint.com/sites/x returned 403 for plan.json'; Shown = 'Site https://{site} returned 403 for plan.json' }
        @{ Why = 'a web address straight after the address, which stays (M143 item 4)'; Text = 'Site https://contoso.sharepoint.com/sites/x https://graph.microsoft.com/v1.0/sites/root.json done'; Shown = 'Site https://{site} https://graph.microsoft.com/v1.0/sites/root.json done' }
        @{ Why = 'a document name that holds a number like a status (M143 R1-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Fortune 500 customers.xlsx was read'; Shown = 'Read https://{site} was read' }
        @{ Why = 'a document name that holds 500 in its middle (M143 R1-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/Top 500 Acquisition Targets.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name that holds 401 (M143 R1-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/HR/Form 401 k rollover.pdf today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name after Shared Documents that holds 450 (M143 R1-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents/Layoffs 450 people.xlsx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a sentence''s end before a file name, which stays (M143 R1-2)'; Text = 'Site https://contoso.sharepoint.com/sites/x was not read. Run Resume-PostureRun -Path <run folder> and see run.json'; Shown = 'Site https://{site} was not read. Run Resume-PostureRun -Path <run folder> and see run.json' }
        @{ Why = 'a clause''s end before a file name, which stays (M143 R1-2)'; Text = 'Site https://contoso.sharepoint.com/sites/x could not be read, so check the file errors.json'; Shown = 'Site https://{site} could not be read, so check the file errors.json' }
        @{ Why = 'an address in quotes, a quoted file name after it, which stays (M143 R1-2)'; Text = "Site 'https://contoso.sharepoint.com/sites/a' to 'b.docx' moved"; Shown = "Site 'https://{site}' to 'b.docx' moved" }
        @{ Why = 'a document name with a full stop on a word (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/HR/Acme Inc. merger terms.pdf today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name with a comma (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/HR/Offer letter, John Smith.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name with a comma and a year (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Board Minutes, March 2026.pdf today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name that holds code and a number like a status (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/Area code 415 clients.xlsx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name that holds code 401 (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/Tax code 401 k summary.pdf today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a list name with a comma (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Customer list, EMEA.csv today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name with a comma on its second word (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/Q3 Plan, final.docx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'a document name with a status word on its second word (M143 R2-1)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Plans/Budget error 500 fix.xlsx today'; Shown = 'Read https://{site} today' }
        @{ Why = 'an address in single quotes with a plural''s apostrophe before a name with a comma (M143 R2-1)'; Text = "Site 'https://contoso.sharepoint.com/sites/Directors' Smith, John.docx' refused"; Shown = "Site 'https://{site}' refused" }
        @{ Why = 'a last part with spaces and no extension, whose later words stay: they cannot be told from prose (M143 item 4)'; Text = 'Read https://contoso.sharepoint.com/sites/x/Board notes today'; Shown = 'Read https://{site} notes today' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text } { param($T) ConvertTo-PostureSupportText -Text $T -Name 'Contoso' -LocalName ([ordered]@{}) } | Should -BeExactly $Shown
    }

    It 'takes no placeholder word or product name for this machine''s name, from a header or this process (M140 R5-1, R4-2)' {
        $header = @('**********************', 'PowerShell transcript start', 'Username: folder\machine', 'RunAs User: EXCHANGE\Graph', 'Machine: site (Unix 27.2.1)', 'Host Application: pwsh', 'Process ID: 1', 'PSVersion: 7.4.0', '**********************') -join "`n"
        $words = 'machine', 'domain', 'site', 'name', 'tenant', 'client', 'command', 'resource', 'folder', 'module', 'run', 'EXCHANGE', 'azure', 'graph', 'Teams', 'SharePoint', 'Intune', 'Defender', 'Entra'
        $found = InModuleScope TenantKeep.Posture -Parameters @{ T = $header } { param($T) @((Get-PostureLocalAccountName -Transcript $T).get_Keys()) }
        foreach ($w in $words) { $found | Should -Not -Contain $w -Because "$w is a word of the module's own text" }
        $body = 'Wrote <a folder of this machine>/x.json and {machine}; Connect-ExchangeOnline to Exchange, Azure, Graph, Teams, SharePoint, Intune, Defender and Entra.'
        $said = InModuleScope TenantKeep.Posture -Parameters @{ T = "$header`n$body" } { param($T) Hide-PostureTranscriptHeader -Text $T }
        $said | Should -Match ('(?m)^' + [regex]::Escape($body) + '$')
    }

    It 'gives the same text when it is taken through twice, a placeholder word passed as a name included (M140 R5-1)' {
        $once = InModuleScope TenantKeep.Posture {
            $local = [ordered]@{ jsmith = '{user}'; machine = '{machine}'; folder = '{machine}' }
            $first = ConvertTo-PostureSupportText -Text 'jsmith on the machine read <a folder of this machine>/x and <run folder>/y as {user} on {machine}' -Name 'name', 'user', 'site' -LocalName $local
            @($first, (ConvertTo-PostureSupportText -Text $first -Name 'name', 'user', 'site' -LocalName $local))
        }
        $once[0] | Should -BeExactly '{user} on the {machine} read <a folder of this machine>/x and <run folder>/y as {user} on {machine}'
        $once[1] | Should -BeExactly $once[0]
    }

    It 'skips a header value already written as a placeholder, so a transcript taken through twice stays the same (M140 R5-4)' {
        $header = @('**********************', 'PowerShell transcript start', 'Username: {domain}\{user}', 'RunAs User: {user}', 'Machine: {machine}', 'Host Application: {command}', 'Process ID: 1', 'PSVersion: 7.4.0', '**********************', 'Done by {user} on {machine}.') -join "`n"
        $result = InModuleScope TenantKeep.Posture -Parameters @{ T = $header } {
            param($T)
            @{ keys = @((Get-PostureLocalAccountName -Transcript $T).get_Keys()); once = (Hide-PostureTranscriptHeader -Text $T) }
        }
        $result.keys | Where-Object { $_.StartsWith('{') } | Should -BeNullOrEmpty
        $twice = InModuleScope TenantKeep.Posture -Parameters @{ T = $result.once } { param($T) Hide-PostureTranscriptHeader -Text $T }
        $twice | Should -BeExactly $result.once
        $twice | Should -Match '(?m)^Done by \{user\} on \{machine\}\.$'
    }

    It 'takes the Mac''s own names out too: the local host name, the computer name whole and its owner''s possessive (M140 R5-2)' {
        $said = InModuleScope TenantKeep.Posture {
            Mock Get-PostureMacMachineName { [ordered]@{ LocalHostName = 'Qzvs-MacBook-Pro'; ComputerName = "Qzv$([char]0x2019)s MacBook Pro" } }
            $names = Get-PostureLocalAccountName
            @{
                keys = @($names.get_Keys())
                text = ConvertTo-PostureSupportText -Text "Sent from Qzv$([char]0x2019)s MacBook Pro (Qzvs-MacBook-Pro.local), Qzv's MacBook Pro and Qzv's iPhone. Qzv is a word left." -LocalName $names
            }
        }
        $said.keys | Should -Contain 'Qzvs-MacBook-Pro'
        $said.keys | Should -Contain "Qzv$([char]0x2019)s MacBook Pro"
        $said.text | Should -BeExactly 'Sent from {machine} ({machine}.local), {machine} and {user} iPhone. Qzv is a word left.'
    }

    It 'reads no Mac name where scutil is not there, without failing, and reads them once' {
        $got = InModuleScope TenantKeep.Posture {
            $saved = $script:PostureMacMachineName
            try {
                $script:PostureMacMachineName = $null
                Mock Get-Command { $null } -ParameterFilter { $Name -eq 'scutil' }
                $first = Get-PostureMacMachineName
                $second = Get-PostureMacMachineName
                @{ first = $first.get_Count(); second = $second.get_Count() }
            }
            finally { $script:PostureMacMachineName = $saved }
        }
        $got.first | Should -Be 0
        $got.second | Should -Be 0
        Should -Invoke -ModuleName TenantKeep.Posture Get-Command -ParameterFilter { $Name -eq 'scutil' } -Times $(if ($IsMacOS) { 1 } else { 0 }) -Exactly
    }

    # M143: scutil is a program of its own, and running it set $LASTEXITCODE in the caller's session. A stand-in that
    # answers with an exit code of 0 shows both: the name is read on that code, and the caller's 42 is put back.
    It 'leaves the caller''s $LASTEXITCODE as it was after reading the Mac''s names, set or not' -Skip:(-not $IsMacOS) {
        $fake = Join-Path $TestDrive 'scutil'
        Set-Content -LiteralPath $fake -Value "#!/bin/sh`necho Qzv-Box`nexit 0"
        & chmod +x $fake
        $before = Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
        $beforeValue = $(if ($before) { $before.Value })
        try {
            foreach ($start in 42, $null) {
                if ($null -ne $start) { Set-Variable -Name LASTEXITCODE -Scope Global -Value $start } else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
                $got = InModuleScope TenantKeep.Posture -Parameters @{ Fake = $fake } {
                    param($Fake)
                    $saved = $script:PostureMacMachineName
                    try {
                        $script:PostureMacMachineName = $null
                        Mock Get-Command { [pscustomobject]@{ Source = $Fake } } -ParameterFilter { $Name -eq 'scutil' }
                        Get-PostureMacMachineName
                    }
                    finally { $script:PostureMacMachineName = $saved }
                }
                $got['LocalHostName'] | Should -Be 'Qzv-Box' -Because 'the name is read on scutil''s own exit code'
                if ($null -ne $start) { (Get-Variable -Name LASTEXITCODE -Scope Global).Value | Should -Be 42 }
                else { Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue | Should -BeNullOrEmpty }
            }
        }
        finally {
            if ($before) { Set-Variable -Name LASTEXITCODE -Scope Global -Value $beforeValue } else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
        }
    }

    It 'ends Host Application at the header''s own Process ID, past a command that holds one and a line of asterisks (M140 R3-4)' {
        $text = @(
            '**********************', 'PowerShell transcript start', 'Username: QZVBOX\qzvowner', 'Machine: QZVBOX (Unix 27.2.1)'
            'Host Application: pwsh -Command "first line', 'Process ID: 9', '**********************', 'Username: nobody', 'secret qzvplan tail"'
            'Process ID: 4242', 'PSVersion: 7.4.0', 'PSEdition: Core', 'OS: Darwin 27.2.0', '**********************', 'collecting'
        ) -join "`n"
        $said = InModuleScope TenantKeep.Posture -Parameters @{ T = $text } { param($T) Hide-PostureTranscriptHeader -Text $T }
        $said | Should -Match '(?m)^Host Application: \{command\}\nProcess ID: 4242$'
        $said | Should -Not -Match 'qzvplan' -Because 'the rest of the command is the command line too'
        $said | Should -Match '(?m)^collecting$'
    }

    It 'honours -WhatIf and refuses a folder that is not a run' {
        $run = & $script:NewRun (Join-Path $TestDrive 'run4')
        $null = Export-PostureDiagnostics -Run $run -WhatIf
        Join-Path $run 'share' | Should -Not -Exist
        { Export-PostureDiagnostics -Run $TestDrive } | Should -Throw '*not a run folder*'
    }
}
