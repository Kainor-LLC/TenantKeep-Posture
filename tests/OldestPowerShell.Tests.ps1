# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The manifest's PowerShellVersion is 7.4, so the module and its tests run on 7.4. A parameter or a cmdlet a later
# release added fails there with a binding error, and a test run on a newer pwsh never sees it: ConvertFrom-Json
# -DateKind (7.5) failed 93 share copy tests on 7.4 and, inside a try/catch, made the diagnostics zip redact its JSON
# logs as plain text. This file holds the code to 7.4 by reading it, and holds the module's JSON reader to the answer
# ConvertFrom-Json -DateKind String gives on 7.5 and later.
BeforeDiscovery {
    $root = Join-Path $PSScriptRoot '..'
    $root = (Resolve-Path -LiteralPath $root).Path
    $script:Files = @(@(Get-Item -LiteralPath (Join-Path $root 'build.ps1')) + @('TenantKeep.Posture', 'collectors', 'deploy', 'tests' | ForEach-Object { Get-ChildItem -LiteralPath (Join-Path $root $_) -Recurse -File -Include '*.ps1', '*.psm1' }) | Sort-Object FullName | ForEach-Object { @{ Name = [System.IO.Path]::GetRelativePath($root, $_.FullName); Path = $_.FullName } })
}

BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force

    # What PowerShell 7.4.22 does not have and 7.7.0 does, among the cmdlets of PowerShell's own modules: found by
    # listing both (Get-Command -Module Microsoft.PowerShell.*) side by side. The release that added each is from
    # PowerShell's release notes; an entry marked (verify) was not checked against them.
    $script:Newer = @(
        @{ Command = 'ConvertFrom-Json'; Parameter = 'DateKind'; Version = '7.5' }
        @{ Command = 'ConvertFrom-CliXml'; Parameter = ''; Version = '7.5' }
        @{ Command = 'ConvertTo-CliXml'; Parameter = ''; Version = '7.5' }
        @{ Command = 'Test-Json'; Parameter = 'Options'; Version = '7.5 (verify)' }
        @{ Command = 'New-Guid'; Parameter = 'Empty'; Version = '7.5 (verify)' }
        @{ Command = 'New-Guid'; Parameter = 'InputObject'; Version = '7.5 (verify)' }
        @{ Command = 'Get-Command'; Parameter = 'ExcludeModule'; Version = '7.5 (verify)' }
        @{ Command = 'Get-Clipboard'; Parameter = 'Delimiter'; Version = '7.5 (verify)' }
        @{ Command = 'Format-Table'; Parameter = 'ExcludeProperty'; Version = '7.5 (verify)' }
        @{ Command = 'Format-List'; Parameter = 'ExcludeProperty'; Version = '7.5 (verify)' }
        @{ Command = 'Format-Wide'; Parameter = 'ExcludeProperty'; Version = '7.5 (verify)' }
        @{ Command = 'Format-Custom'; Parameter = 'ExcludeProperty'; Version = '7.5 (verify)' }
        @{ Command = 'Convert-Path'; Parameter = 'Force'; Version = '7.5 (verify)' }
        @{ Command = 'Resolve-Path'; Parameter = 'Force'; Version = '7.5 (verify)' }
        @{ Command = 'Set-Variable'; Parameter = 'Append'; Version = '7.5 (verify)' }
        @{ Command = 'Join-Path'; Parameter = 'Extension'; Version = '7.6 (verify)' }
        @{ Command = 'New-TemporaryDirectory'; Parameter = ''; Version = '7.6 (verify)' }
        @{ Command = 'Register-ArgumentCompleter'; Parameter = 'NativeFallback'; Version = '7.6 (verify)' }
        @{ Command = 'Get-PSSubsystem'; Parameter = ''; Version = '7.6 (verify)' }
    )
    # Each use of one of them in a script, as "line: command -parameter (needs PowerShell N)". A parameter written
    # shorter, as PowerShell allows, counts from four letters.
    $script:FindNewer = {
        param([System.Management.Automation.Language.Ast] $Ast)
        foreach ($c in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $c.GetCommandName(); if (-not $name) { continue }
            foreach ($rule in @($script:Newer | Where-Object { $_.Command -eq $name })) {
                if (-not $rule.Parameter) { "$($c.Extent.StartLineNumber): $name (needs PowerShell $($rule.Version))"; continue }
                foreach ($p in $c.CommandElements) {
                    if ($p -is [System.Management.Automation.Language.CommandParameterAst] -and $p.ParameterName.Length -ge 4 -and $rule.Parameter.StartsWith($p.ParameterName, [System.StringComparison]::OrdinalIgnoreCase)) {
                        "$($p.Extent.StartLineNumber): $name -$($rule.Parameter) (needs PowerShell $($rule.Version))"
                    }
                }
            }
        }
    }
}

Describe 'Code that needs a PowerShell newer than 7.4' {
    It 'finds a parameter or a cmdlet that 7.4 does not have, written in full or shorter' {
        $text = "`$a = ConvertFrom-Json -InputObject `$j -AsHashtable -DateKind String`n`$b = `$j | ConvertFrom-Json -datek String`n`$c = New-TemporaryDirectory`n`$d = ConvertFrom-Json -InputObject `$j -AsHashtable"
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
        @(& $script:FindNewer $ast) | Should -Be @('1: ConvertFrom-Json -DateKind (needs PowerShell 7.5)', '2: ConvertFrom-Json -DateKind (needs PowerShell 7.5)', '3: New-TemporaryDirectory (needs PowerShell 7.6 (verify))')
    }

    It 'is not in <Name>' -ForEach $script:Files {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        @(& $script:FindNewer $ast) | Should -BeNullOrEmpty -Because "the module supports PowerShell 7.4 (the manifest's PowerShellVersion), and $Name uses what a later release added"
    }
}

Describe 'The module''s JSON reader' {
    It 'keeps a date as the text it was, as ConvertFrom-Json -DateKind String does on 7.5 and later' {
        $doc = InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json '{"startedUtc":"2026-11-15T02:03:22Z","local":"2026-11-15T02:03:22.1234567+01:00","day":"2026-11-15"}' }
        $doc['startedUtc'] | Should -BeOfType [string]
        $doc['startedUtc'] | Should -BeExactly '2026-11-15T02:03:22Z'
        $doc['local'] | Should -BeExactly '2026-11-15T02:03:22.1234567+01:00'
        $doc['day'] | Should -BeExactly '2026-11-15'
    }

    It 'reads as ConvertFrom-Json -AsHashtable -NoEnumerate does: key case, numbers, nulls, a list of one, an empty list' {
        $doc = InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json '{"a":1,"A":"two","big":12345678901234567890,"d":1.5,"t":true,"z":null,"one":["x"],"none":[],"o":{"k":[{"n":1}]}}' }
        $doc | Should -BeOfType [System.Collections.IDictionary]
        @($doc.get_Keys()) | Should -Be @('a', 'A', 'big', 'd', 't', 'z', 'one', 'none', 'o')
        $doc['a'] | Should -BeOfType [long]
        $doc['A'] | Should -BeExactly 'two'
        $doc['big'] | Should -BeOfType [System.Numerics.BigInteger]
        $doc['d'] | Should -BeOfType [double]
        $doc['t'] | Should -BeTrue
        $doc.Contains('z') | Should -BeTrue
        $doc['z'] | Should -BeNullOrEmpty
        , $doc['one'] | Should -BeOfType [object[]]
        $doc['one'].Count | Should -Be 1
        , $doc['none'] | Should -BeOfType [object[]]
        $doc['none'].Count | Should -Be 0
        $doc['o']['k'][0]['n'] | Should -Be 1
    }

    It 'gives a list of one as a list, a value as itself, and nothing for empty text' {
        $one = InModuleScope TenantKeep.Posture { , (ConvertFrom-PostureJson -Json '[{"a":1}]') }
        , $one | Should -BeOfType [object[]]
        $one.Count | Should -Be 1
        InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json '"2026-11-15T02:03:22Z"' } | Should -BeExactly '2026-11-15T02:03:22Z'
        InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json '' } | Should -BeNullOrEmpty
    }

    It 'refuses what is no JSON, and JSON deeper than -Depth' {
        { InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json 'not json {' } } | Should -Throw
        { InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json '{"a":{"b":{"c":1}}}' -Depth 2 } } | Should -Throw
        (InModuleScope TenantKeep.Posture { ConvertFrom-PostureJson -Json '{"a":{"b":{"c":1}}}' -Depth 3 })['a']['b']['c'] | Should -Be 1
    }

    It 'gives what ConvertFrom-Json -AsHashtable -NoEnumerate gives for JSON with no date in it' {
        $json = '{"id":"0b1c2d3e-0000-4000-8000-000000000001","list":[1,2.5,"x",null,[],{"k":false}],"nested":{"Name":"n","name":"m"}}'
        $ours = InModuleScope TenantKeep.Posture -Parameters @{ J = $json } { param($J) ConvertFrom-PostureJson -Json $J }
        ConvertTo-Json -InputObject $ours -Depth 10 -Compress | Should -BeExactly (ConvertTo-Json -InputObject (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate) -Depth 10 -Compress)
    }
}

Describe 'A JSON log made fit to send, on every supported PowerShell' {
    # On 7.4 the -DateKind call threw and the whole log was redacted as text: the account, the client, the evidence
    # folder and the tenant's name stayed unless their shape or the run's names gave them away, and the module's own
    # values (a file name, a collector) were redacted when they looked like a name.
    It 'replaces the account, the client and the folder whole, and keeps a date and the module''s own values as written' {
        $json = '{"startedUtc":"2026-11-15T02:03:22Z","account":"FERNQUILL\\jane","tenant":"Fernquill Ltd","source":"/Volumes/share/Fernquill/hybrid","files":["10.1.2.3-list.json"],"message":"Read by jane.admin@fernquill.example on 2026-11-15T02:03:22Z"}'
        $out = InModuleScope TenantKeep.Posture -Parameters @{ J = $json } { param($J) ConvertTo-PostureSupportLog -Text $J }
        $out | Should -Not -Match 'Fernquill|jane' -Because 'the account, the tenant and the evidence folder are replaced whole'
        $doc = ConvertFrom-Json -InputObject $out -AsHashtable -NoEnumerate
        $doc['account'] | Should -BeExactly '{user}'
        $doc['tenant'] | Should -BeExactly '{name}'
        $doc['source'] | Should -BeExactly '{folder}'
        @($doc['files']) | Should -Be @('10.1.2.3-list.json') -Because 'the names of evidence files are the module''s own'
        $doc['message'] | Should -BeExactly 'Read by {user} on 2026-11-15T02:03:22Z'
        $out | Should -Match '"startedUtc": "2026-11-15T02:03:22Z"' -Because 'a date stays the text it was'
    }

    It 'keeps a date as written in every line of a JSON lines log' {
        $out = InModuleScope TenantKeep.Posture { ConvertTo-PostureSupportLog -Text ('{"timeUtc":"2026-11-16T09:00:00Z","tenant":"Fernquill Ltd"}' + "`n" + '{"timeUtc":"2026-11-16T09:00:01Z","client":"/Users/x/clients/fernquill"}') -Lines }
        $out | Should -BeExactly ('{"timeUtc":"2026-11-16T09:00:00Z","tenant":"{name}"}' + "`n" + '{"timeUtc":"2026-11-16T09:00:01Z","client":"{client}"}')
    }
}
