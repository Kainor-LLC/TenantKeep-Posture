# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeDiscovery {
    $script:ModuleRoot = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture'
    $script:PublicNames = @(Get-ChildItem -Path (Join-Path $script:ModuleRoot 'Public') -Filter '*.ps1' -ErrorAction SilentlyContinue |
            ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
    # Every script of the repository, the hidden folders (.githooks, .github) included through -Force. Not the
    # repository's own .git, the local .claude, the build output or the planning docs. The scans below and the test
    # of what they read both take this one list.
    $root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:SourceFiles = @(Get-ChildItem -Path $root -Recurse -Force -Include '*.ps1', '*.psm1', '*.psd1' |
            Where-Object { $_.FullName -notmatch '[\\/](out|docs|\.git|\.claude)[\\/]' } |
            ForEach-Object { @{ Name = $_.FullName.Substring($root.Length + 1).Replace('\', '/'); Path = $_.FullName } })
}

BeforeAll {
    $script:ModuleRoot = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture'
    $script:ManifestPath = Join-Path $script:ModuleRoot 'TenantKeep.Posture.psd1'
    Import-Module $script:ManifestPath -Force
}

Describe 'Module manifest' {
    It 'passes Test-ModuleManifest' {
        { Test-ModuleManifest -Path $script:ManifestPath -ErrorAction Stop } | Should -Not -Throw
    }

    It 'requires Microsoft.Graph.Authentication' {
        $data = Import-PowerShellDataFile -Path $script:ManifestPath
        @($data.RequiredModules | ForEach-Object { $_.ModuleName }) | Should -Contain 'Microsoft.Graph.Authentication'
    }

    It 'exports exactly the Public/ basenames' {
        $expected = @(Get-ChildItem -Path (Join-Path $script:ModuleRoot 'Public') -Filter '*.ps1' | Select-Object -ExpandProperty BaseName | Sort-Object)
        $actual = @((Get-Module TenantKeep.Posture).ExportedFunctions.Keys | Sort-Object)
        $actual | Should -Be $expected
        $manifestList = @((Import-PowerShellDataFile -Path $script:ManifestPath).FunctionsToExport | Sort-Object)
        $manifestList | Should -Be $expected -Because 'FunctionsToExport must match Public/ so Import-Module from the repo works'
    }

    It 'points at the Kainor-LLC repository' {
        $data = (Import-PowerShellDataFile -Path $script:ManifestPath).PrivateData.PSData
        $data.ProjectUri | Should -Be 'https://github.com/Kainor-LLC/TenantKeep-Posture'
        $data.LicenseUri | Should -Be 'https://github.com/Kainor-LLC/TenantKeep-Posture/blob/main/LICENSE.md'
        $data.ReleaseNotes | Should -Match 'CHANGELOG\.md'
    }

    It 'names the same release as the README and a dated CHANGELOG heading' {
        # A release changes the version in three places. One left behind tells the Gallery page, the README and the
        # release notes different stories, so the three are held together here.
        $data = Import-PowerShellDataFile -Path $script:ManifestPath
        $data.PrivateData.PSData.Prerelease | Should -Not -BeNullOrEmpty -Because 'every release so far is a pre-release'
        $release = '{0}-{1}' -f $data.ModuleVersion, $data.PrivateData.PSData.Prerelease
        $repo = Join-Path $PSScriptRoot '..'
        $readme = Get-Content -Raw -LiteralPath (Join-Path $repo 'README.md')
        $readme | Should -Match ('(?m)^Pre-release {0} on the ' -f [regex]::Escape($release)) -Because 'the README''s status line names the version on the Gallery'
        $changelog = Get-Content -Raw -LiteralPath (Join-Path $repo 'CHANGELOG.md')
        $changelog | Should -Match ('(?m)^## {0} \(\d{{4}}-\d{{2}}-\d{{2}}\)\r?$' -f [regex]::Escape($release)) -Because 'the CHANGELOG has a section for the version, dated the day it was released'
    }

    It 'targets PowerShell 7.4 Core only' {
        $data = Import-PowerShellDataFile -Path $script:ManifestPath
        $data.PowerShellVersion | Should -Be '7.4'
        $data.CompatiblePSEditions | Should -Be @('Core')
    }
}

Describe 'What the file scans read' -ForEach @(@{ SourceFiles = $script:SourceFiles }) {
    # The scans below run once per file found. A path or a filter gone wrong finds fewer files, or none, and every
    # test of a file that was not found is a test that never ran: so the lists are held to what they must hold.
    It 'finds every script of the repository for the per-file tests, the module''s, the tests'' and the setup scripts among them' {
        # The list the per-file tests run on, as discovery made it.
        $files = @($SourceFiles | ForEach-Object { $_.Name })
        $files.Count | Should -BeGreaterThan 250
        foreach ($expected in '.githooks/Test-StagedSecrets.ps1', 'build.ps1', 'TenantKeep.Posture/TenantKeep.Posture.psd1', 'TenantKeep.Posture/TenantKeep.Posture.psm1', 'TenantKeep.Posture/Public/Start-PostureRun.ps1', 'TenantKeep.Posture/Private/Invoke-PostureGraphRequest.ps1', 'tests/HomeRoot.Tests.ps1', 'collectors/windows/Get-ADBaseline.ps1', 'deploy/setup/New-PostureSharePointApp.ps1') {
            $files | Should -Contain $expected
        }
        @($files | Where-Object { $_ -match '^\.(git|claude)/' }) | Should -BeNullOrEmpty -Because 'the repository''s own .git and the local .claude are not its source'
    }

    It 'finds every public cmdlet for the per-cmdlet tests' {
        $names = @(Get-ChildItem -Path (Join-Path $script:ModuleRoot 'Public') -Filter '*.ps1' | ForEach-Object BaseName)
        $names.Count | Should -BeGreaterThan 20
        foreach ($expected in 'Start-PostureRun', 'Export-PostureCaSnapshot', 'New-PostureReport', 'Invoke-PostureCollection') { $names | Should -Contain $expected }
        @((Get-Module TenantKeep.Posture).ExportedFunctions.Keys).Count | Should -Be $names.Count
    }
}

Describe 'Source file <Name>' -ForEach $script:SourceFiles {
    It 'carries the copyright header' {
        (Get-Content -Path $Path -TotalCount 3) -join "`n" | Should -Match 'Copyright \(c\) 2026 Kainor LLC\. Source-available, see LICENSE\.md\.'
    }

    It 'removes a global stand-in by a path that removes it' {
        # A test may define a global function to stand in for a command. Asked to remove it by a path that carries
        # the scope (the word global between Function: and the name), PowerShell removes nothing and says nothing,
        # and the stand-in leaks into every later test file: Invoke-MgGraphRequest, Get-MgContext and Start-Sleep
        # did, until 2026-11-21. The path that works is Function:, a backslash, and the name.
        $withScope = 'Remove-Item[^\r\n]*Function:\\?' + 'global:'
        (Get-Content -Raw -LiteralPath $Path) | Should -Not -Match "(?i)$withScope" -Because 'that path does not remove a global function'
    }

    It 'has no em dash in user-facing text' {
        Get-Content -Path $Path -Raw | Should -Not -Match ([char]0x2014)
    }

    It 'never loops over a variable named like its function''s own parameter' {
        # PowerShell variables ignore case: foreach ($name ...) inside a function with -Name overwrites the parameter
        # (Start-PostureRun named every run folder "Teams" that way).
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $clashes = foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $declared = @(@(if ($fn.Body.ParamBlock) { $fn.Body.ParamBlock.Parameters }) + @(if ($fn.Parameters) { $fn.Parameters }) | Where-Object { $_ })
            $params = @($declared | ForEach-Object { $_.Name.VariablePath.UserPath.ToLowerInvariant() })
            if (-not $params) { continue }
            $fn.Body.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] }, $true) |
                Where-Object { $params -contains $_.Variable.VariablePath.UserPath.ToLowerInvariant() } |
                ForEach-Object { "$($fn.Name) line $($_.Extent.StartLineNumber): foreach (`$$($_.Variable.VariablePath.UserPath))" }
        }
        $clashes | Should -BeNullOrEmpty
    }

    It 'calls a program whose name Windows PowerShell takes for an alias by its path, never by the bare name' {
        # On Windows these names are aliases of cmdlets (ps is Get-Process, sort is Sort-Object); on macOS and Linux
        # most of them run the native program. A bare call means two different commands, and the analyzer flags it
        # only where it runs on Windows: `& ps -o stat= -p $zombie` in RunLock.Tests.ps1 passed the local gate and
        # failed CI's Windows analyzer on 2026-12-10. Call the program by its path (/bin/ps) or the cmdlet by its name.
        $ambiguous = 'ps', 'ls', 'cat', 'cp', 'mv', 'rm', 'rmdir', 'sort', 'diff', 'tee', 'sleep', 'kill', 'curl', 'wget', 'man', 'mount', 'echo', 'clear', 'write', 'compare', 'cpp', 'lp', 'start'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $bare = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) |
            Where-Object { $ambiguous -contains $_.GetCommandName() } |
            ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" }
        $bare | Should -BeNullOrEmpty
    }
}

Describe 'Public cmdlet <Name>' -ForEach $script:PublicNames -AllowNullOrEmptyForEach {
    BeforeAll {
        $script:Help = Get-Help -Name $Name -Full
        $script:Source = Get-Content -Path $Path -Raw
    }

    It 'has a file name equal to its function name' {
        $script:Source | Should -Match "function\s+$([regex]::Escape($Name))\b"
    }

    It 'uses an approved verb and the Posture noun prefix' {
        $verb, $noun = $Name.Split('-', 2)
        (Get-Verb -Verb $verb) | Should -Not -BeNullOrEmpty
        $noun | Should -Match '^Posture[A-Z]'
    }

    It 'uses CmdletBinding, strict mode and Stop' {
        $script:Source | Should -Match '\[CmdletBinding\('
        $script:Source | Should -Match "\`$ErrorActionPreference\s*=\s*'Stop'"
    }

    It 'has a Synopsis' { $script:Help.Synopsis | Should -Not -BeNullOrEmpty }
    It 'has a Description' { $script:Help.Description | Should -Not -BeNullOrEmpty }
    It 'has at least one Example' { @($script:Help.Examples.Example).Count | Should -BeGreaterOrEqual 1 }

    It 'has a Pester file under tests/' {
        Join-Path $PSScriptRoot "$Name.Tests.ps1" | Should -Exist
    }

    It 'verifies Graph scopes before any Graph call, when it calls Graph' {
        $code = [regex]::Replace($script:Source, '(?s)<#.*?#>', '')
        $callsGraph = $code -match 'Invoke-PostureGraphRequest|Get-Mg[A-Z]|Invoke-PostureEntraCollection|Export-PostureCaSnapshot'
        if ($callsGraph) { $code | Should -Match 'Assert-PostureGraphScope' }
    }
}

Describe 'Read-only guard' {
    BeforeAll {
        # Guards look at code only: block comments (comment-based help carries Connect-MgGraph examples) and line comments are stripped.
        $script:ModuleFiles = Get-ChildItem -Path $script:ModuleRoot -Recurse -Filter '*.ps1'
        $script:CodeLines = foreach ($f in $script:ModuleFiles) {
            $code = [regex]::Replace((Get-Content -Path $f.FullName -Raw), '(?s)<#.*?#>', '')
            $n = 0
            foreach ($line in ($code -split "\r?\n")) {
                $n++
                $stripped = $line -replace '(?<![''"])#(?!\s*posture:).*$', ''
                [pscustomobject]@{ Filename = $f.Name; LineNumber = $n; Line = $line; Code = $stripped }
            }
        }
        function Find-Code([string] $Pattern, [string[]] $ExcludeFile) {
            $script:CodeLines | Where-Object { $_.Filename -notin @($ExcludeFile) -and $_.Code -match $Pattern }
        }
    }

    It 'reads every script of the module, the request entry points among them' {
        @($script:ModuleFiles).Count | Should -BeGreaterThan 100
        $names = @($script:ModuleFiles | ForEach-Object Name)
        foreach ($expected in 'Invoke-PostureGraphRequest.ps1', 'Invoke-PostureTokenRequest.ps1', 'Invoke-PosturePowerRequest.ps1', 'Connect-PostureService.ps1', 'Invoke-PostureExoCommand.ps1', 'Invoke-PostureAzureCommand.ps1', 'Invoke-PosturePnpCommand.ps1', 'Invoke-PostureEntraCollection.ps1') {
            $names | Should -Contain $expected
        }
        @($script:CodeLines).Count | Should -BeGreaterThan 10000 -Because 'the guards below match a line at a time'
        @($script:CodeLines | Where-Object { $_.Filename -eq 'Connect-PostureService.ps1' -and $_.Code -match 'Connect-' }).Count | Should -BeGreaterThan 0 -Because 'the code of a file is read, not only its name'
    }

    It 'never calls a Graph cmdlet that writes' {
        $hits = Find-Code '\b(New|Set|Remove|Update|Add|Confirm|Reset|Revoke|Restore|Start|Stop|Clear|Grant|Invoke)-Mg(?!GraphRequest\b|Context\b)[A-Za-z]+'
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
    }

    It 'calls Invoke-MgGraphRequest only inside the wrapper, and the identity platform only inside the token request' {
        $hits = Find-Code 'Invoke-MgGraphRequest|Invoke-RestMethod|Invoke-WebRequest' 'Invoke-PostureGraphRequest.ps1', 'Invoke-PostureTokenRequest.ps1', 'Invoke-PosturePowerRequest.ps1'
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
        $src = Get-Content -Raw (Join-Path $script:ModuleRoot 'Private' 'Invoke-PostureTokenRequest.ps1')
        $src | Should -Match "Authority = 'https://login\.microsoftonline\.com'"
        $src | Should -Match '/oauth2/v2\.0/\$Endpoint'
        $src | Should -Not -Match 'client_secret|client_assertion|password'
    }

    It 'sends web requests to Power BI and Power Platform from one file, to two hosts, and only to read' {
        # Neither service has a module the run can use on every platform, so the requests are made by hand in one
        # file. Power Platform's admin API has no read-only permission: this is what keeps it to reads.
        $src = Get-Content -Raw (Join-Path $script:ModuleRoot 'Private' 'Invoke-PosturePowerRequest.ps1')
        @([regex]::Matches($src, 'Invoke-WebRequest')).Count | Should -Be 1 -Because 'one place sends the request'
        $src | Should -Not -Match 'Invoke-RestMethod'
        @([regex]::Matches($src, "https://[a-z0-9.-]+\.[a-z]{2,}(?![a-z0-9.-])") | ForEach-Object { $_.Value } | Sort-Object -Unique) | Should -Be @('https://api.bap.microsoft.com', 'https://api.fabric.microsoft.com')
        $src | Should -Match "\[ValidateSet\('GET', 'POST'\)\] \[string\] \`$Method" -Because 'no other verb can be asked of the sender'
        $posts = @($src -split "`n" | Where-Object { $_ -match '-Method POST' })
        $posts.Count | Should -Be 2 -Because 'the listing of the tenant settings, and its entry in the call ledger'
        foreach ($post in $posts) { $post | Should -Match 'posture:read-only-post' }
        $src | Should -Match "/providers/Microsoft\.BusinessAppPlatform/listTenantSettings\?api-version=2023-06-01" -Because 'the one POST has a fixed address'
        InModuleScope TenantKeep.Posture {
            (Get-Command Get-PosturePowerPlatformTenantSetting).Parameters.Keys | Where-Object { $_ -notin [System.Management.Automation.Cmdlet]::CommonParameters } | Should -BeNullOrEmpty -Because 'a caller cannot choose where the POST goes'
            { Invoke-PosturePowerPlatformRequest -Path '/providers/Microsoft.PowerApps/apps?api-version=2016-11-01' } | Should -Throw -Because 'only the two admin providers are read'
            { Invoke-PostureFabricRequest -Path '/v1/workspaces' } | Should -Throw -Because 'only the admin read addresses are read'
            { Invoke-PosturePowerRest -Service powerplatform -Method GET -Uri 'https://example.org/providers/x' } | Should -Throw
        }
    }

    It 'never issues a non-GET request except an annotated query-style POST' {
        $hits = Find-Code "-Method\s+['`"]?(POST|PATCH|PUT|DELETE)" 'Invoke-PostureGraphRequest.ps1', 'Invoke-PostureTokenRequest.ps1' |
            Where-Object { $_.Code -match 'PATCH|PUT|DELETE' -or $_.Line -notmatch 'posture:read-only-post' }
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
    }

    It 'pins the API version on every wrapper call' {
        $hits = Find-Code 'Invoke-PostureGraphRequest\b' 'Invoke-PostureGraphRequest.ps1' |
            Where-Object { $_.Code -notmatch '-ApiVersion' }
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
    }

    It 'connects only inside Connect-PostureService, with a token from the broker (Exchange and Purview: the admin UPN through the Exchange module), and never registers apps' {
        # A call at statement position. Error text that tells the user how to reconnect is fine.
        $hits = Find-Code '(^|[;{|(&])\s*(Connect-(Mg|ExchangeOnline|IPPSSession|PnPOnline|MicrosoftTeams|AzAccount)|Register-PnP)' 'Connect-PostureService.ps1'
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
        $connects = @($script:CodeLines | Where-Object { $_.Filename -eq 'Connect-PostureService.ps1' -and $_.Code -match '(^|[;{|(&])\s*Connect-(Mg|ExchangeOnline|IPPSSession|PnPOnline|MicrosoftTeams|AzAccount)' })
        $connects.Count | Should -Be 6
        foreach ($c in $connects) {
            # Security & Compliance PowerShell issues no delegated token to a third-party app (live, 2026-10-23), so the one
            # Connect-IPPSSession signs the same admin in by UPN through the Exchange module's own app, via a splat.
            if ($c.Code -match 'Connect-IPPSSession') { $c.Code | Should -Match 'Connect-IPPSSession @ipps' }
            # Exchange too since 2026-11-20: the only delegated Exchange scope reads "Manage" on the consent screen.
            elseif ($c.Code -match 'Connect-ExchangeOnline') { $c.Code | Should -Match 'Connect-ExchangeOnline @exo' }
            else { $c.Code | Should -Match '-AccessTokens?\s' }
        }
        $src = Get-Content -Raw (Join-Path $script:ModuleRoot 'Private' 'Connect-PostureService.ps1')
        $src | Should -Match '\$ipps = @\{ UserPrincipalName = \$account'
        $src | Should -Match '\$exo = @\{ UserPrincipalName = \$account'
        $src | Should -Not -Match '-(ClientSecret|Certificate|CertificateThumbprint|Credential|ApplicationId|AppId|ClientSecretCredential)\b'
        $src | Should -Not -Match 'Register-PnP'
    }

    It 'runs Exchange Online cmdlets only through Invoke-PostureExoCommand, which accepts Get- names only' {
        $hits = Find-Code '(^|[;{|(&])\s*(Get|Set|New|Remove|Enable|Disable|Search|Start|Stop|Export)-(EXO|Hosted|AntiPhish|Safe|Dkim|Accepted|Transport|Inbound|Outbound|Organization|Quarantine|Remote|Sharing|Owa|ActiveSync|Mobile|Role|Malware|Atp|ATP|EOP|Admin|Authentication|Mailbox|CAS|Unified|InboxRule)' 'Invoke-PostureExoCommand.ps1'
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
        $src = Get-Content -Raw (Join-Path $script:ModuleRoot 'Private' 'Invoke-PostureExoCommand.ps1')
        $src | Should -Match "ValidatePattern\('\^Get-"
    }

    It 'runs Az cmdlets only through the Azure entry points, which read only' {
        $hits = Find-Code '(^|[;{|(&])\s*[A-Za-z]+-Az[A-Z][A-Za-z]*' 'Invoke-PostureAzureCommand.ps1', 'Connect-PostureService.ps1'
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
        $src = Get-Content -Raw (Join-Path $script:ModuleRoot 'Private' 'Invoke-PostureAzureCommand.ps1')
        $src | Should -Match 'Invoke-AzRestMethod -Method GET'
        $src | Should -Not -Match 'Invoke-AzRestMethod -Method (PUT|PATCH|DELETE)'
        # One POST is allowed: the Cost Management query, a read whose question goes in the body. It must carry the
        # read-only marker and its path must be pinned to Microsoft.CostManagement/query.
        $posts = @($src -split "`n" | Where-Object { $_ -match 'Invoke-AzRestMethod -Method POST' })
        $posts.Count | Should -BeLessOrEqual 1
        foreach ($p in $posts) { $p | Should -Match 'posture:read-only-post' }
        if ($posts.Count) { $src | Should -Match ([regex]::Escape("ValidatePattern('^/subscriptions/[^/?]+/providers/Microsoft\.CostManagement/query")) }
    }

    It 'runs PnP and Teams cmdlets only through their entry points, which accept read names only' {
        $hits = Find-Code '(^|[;{|(&])\s*[A-Za-z]+-(PnP|(?-i:Cs[A-Z])|Team|AllM365|M365Unified)[A-Za-z]*' 'Invoke-PosturePnpCommand.ps1', 'Connect-PostureService.ps1'
        $hits | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line.Trim())" } | Should -BeNullOrEmpty
        $src = Get-Content -Raw (Join-Path $script:ModuleRoot 'Private' 'Invoke-PosturePnpCommand.ps1')
        $src | Should -Match "ValidatePattern\('\^Get-PnP"
        $src | Should -Match ([regex]::Escape("ValidatePattern('^Get-((Cs|Team)[A-Za-z0-9]*|AllM365TeamsApps|M365UnifiedTenantSettings)$')"))
    }
}
