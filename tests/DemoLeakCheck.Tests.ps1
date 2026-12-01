# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# build.ps1 -Task Demo writes the sample report that is published, and stops if a path from a machine is left in it.
# The report writes the home folder as ~ (ConvertTo-PostureTildePath), so the check has to tell the paths a sample is
# meant to show (~/tenantkeep/clients/fernquill) from this machine's own folders written from ~, and from a home
# folder however it is spelled. The task itself needs a browser and writes screenshots, so its check is loaded from
# build.ps1's text and called with made-up folders.
BeforeAll {
    $script:Build = Join-Path $PSScriptRoot '..' 'build.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Build, [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Find-DemoPathLeak' }, $true)
    $fn | Should -Not -BeNullOrEmpty -Because 'build.ps1 defines the demo''s leak check as a function of its own'
    . ([scriptblock]::Create($fn.Extent.Text))
    $script:Demo = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-Demo' }, $true)
    $script:Mac = @{ HomeFolder = '/Users/fern'; Folder = @('/Users/fern', '/Users/fern/src/tenantkeep-posture', '/var/folders/ab/cd/T/') }
    $script:Win = @{ HomeFolder = 'C:\Users\Fern'; Folder = @('C:\Users\Fern', 'C:\Users\Fern\src\tenantkeep-posture', 'C:\Users\Fern\AppData\Local\Temp\') }
}

Describe 'The demo''s leak check' {
    It 'is what Invoke-Demo runs on every file it publishes' {
        @($script:Demo.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Find-DemoPathLeak' }, $true)).Count | Should -Be 1
    }

    It 'lets through <Why>' -ForEach @(
        @{ Why = 'a client folder written from ~'; Text = '<tr><th>Profile</th><td>~/tenantkeep/clients/fernquill/profile.json</td></tr>' }
        @{ Why = 'a command with ~ in it, as the page and the Markdown write it'; Text = "Resume-PostureRun -Path &#39;~/tenantkeep/evidence/2026-11-16-0900&#39; and Resume-PostureRun -Path '\~/tenantkeep/evidence/2026-11-16-0900'" }
        @{ Why = 'the portal''s own links'; Text = 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies' }
        @{ Why = 'a Graph address and a web page with users and home in them'; Text = 'GET /v1.0/users/abc?$select=id and https://example.com/home/page' }
        @{ Why = 'a placeholder for a home folder'; Text = 'C:\Users\<name>\Downloads and /Users/<name>/Downloads' }
    ) {
        Find-DemoPathLeak -Text $Text @script:Mac | Should -BeNullOrEmpty
        Find-DemoPathLeak -Text $Text @script:Win | Should -BeNullOrEmpty
    }

    It 'stops on <Why> on macOS and Linux' -ForEach @(
        @{ Why = 'the home folder'; Text = '<td>/Users/fern/tenantkeep/evidence/run</td>' }
        @{ Why = 'the repository written from ~, as the report writes it'; Text = '<td>~/src/tenantkeep-posture/out/demo/fernquill/evidence</td>' }
        @{ Why = 'the repository written from \~, as the Markdown writes it'; Text = '| Evidence folder | \~/src/tenantkeep-posture/out/demo/fernquill |' }
        @{ Why = 'the temporary folder'; Text = 'could not read /var/folders/ab/cd/T/tkp-1/x.json' }
        @{ Why = 'another account''s home folder'; Text = 'built on /home/runner/work/tenantkeep-posture' }
        @{ Why = 'a home folder after file://'; Text = 'file:///Users/someone/report.html' }
    ) {
        Find-DemoPathLeak -Text $Text @script:Mac | Should -Not -BeNullOrEmpty
    }

    It 'stops on <Why> on Windows' -ForEach @(
        @{ Why = 'the home folder'; Text = 'C:\Users\Fern\tenantkeep\evidence\run' }
        @{ Why = 'the home folder as JSON writes it'; Text = '{"evidence":"C:\\Users\\Fern\\tenantkeep\\run"}' }
        @{ Why = 'the home folder with forward slashes and in another case'; Text = 'c:/users/fern/tenantkeep/run' }
        @{ Why = 'the repository written from ~'; Text = '~\src\tenantkeep-posture\out\demo' }
        @{ Why = 'the repository written from ~ as JSON writes it'; Text = '{"path":"~\\src\\tenantkeep-posture\\out"}' }
        @{ Why = 'another account''s home folder'; Text = 'D:\a\x and C:\Users\runneradmin\AppData\x' }
    ) {
        Find-DemoPathLeak -Text $Text @script:Win | Should -Not -BeNullOrEmpty
    }
}
