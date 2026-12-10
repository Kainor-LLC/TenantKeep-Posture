# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# What a customer reads writes a count with the noun and the verb that agree with it: "1 row does not say", "3 rows do
# not say", never "row(s)", "address(es)" or "policy(ies)". The guard below reads every string the module, the report's
# templates, the scripts under deploy/ and collectors/, build.ps1 with the files it dot-sources, and the GitHub
# workflows hold (comments and help are not strings, so they are left alone) and fails on any of the three. The tests
# after it hold a few of the converted sentences to both forms.

BeforeDiscovery {
    $repo = Join-Path $PSScriptRoot '..'
    $build = Join-Path $repo 'build.ps1'
    # The test fixtures build.ps1 runs (the inventories and the upkeep sources), whose messages its tasks print.
    $buildFixtures = @([regex]::Matches([System.IO.File]::ReadAllText($build), "'tests'\s+'Fixtures'\s+'([^']+\.ps1)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | ForEach-Object { Get-Item -LiteralPath (Join-Path $repo 'tests' 'Fixtures' $_) })
    $script:Sources = @(
        @(Get-ChildItem -LiteralPath (Join-Path $repo 'TenantKeep.Posture') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1', '.json' })
        @(Get-ChildItem -LiteralPath (Join-Path $repo 'templates') -Recurse -File | Where-Object { $_.Extension -in '.js', '.css', '.html' })
        @(Get-ChildItem -LiteralPath (Join-Path $repo 'deploy'), (Join-Path $repo 'collectors') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' })
        @(Get-Item -LiteralPath $build)
        $buildFixtures
        @(Get-ChildItem -LiteralPath (Join-Path $repo '.github' 'workflows') -File -Filter '*.yml')
    ) | Sort-Object FullName | ForEach-Object { @{ Name = [System.IO.Path]::GetRelativePath((Resolve-Path $repo).Path, $_.FullName); Path = $_.FullName } }
    $script:Providers = @('Get-PostureCaFact.ps1', 'Get-PostureIdentityFact.ps1', 'Get-PostureGovernanceFact.ps1', 'Get-PostureAzureFact.ps1') | ForEach-Object { @{ Name = $_; Path = (Join-Path $repo 'TenantKeep.Posture' 'Private' $_) } }
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force

    # A plural in brackets right after a word: policy(ies), row(s), address(es), CVE(s).
    $script:Bracketed = '(?<=[A-Za-z])\((?:s|es|ies)\)'

    # The text of every string in a PowerShell file, with its line. An expandable string is taken without what its
    # $( ) parts and variables hold: those are code, and a string inside one is found as a string of its own. Each is
    # written as the letter x, so a count written "$noun(s)" reads "x(s)" and is found like a word before the bracket.
    $script:PowerShellStrings = {
        param([string] $Path)
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $tokens, [ref] $errors)
        foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
            $text = $s.Extent.Text
            if ($s -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                foreach ($e in @($s.NestedExpressions | Sort-Object { $_.Extent.StartOffset } -Descending)) {
                    $at = $e.Extent.StartOffset - $s.Extent.StartOffset
                    $text = $text.Remove($at, $e.Extent.Text.Length).Insert($at, 'x')
                }
            }
            elseif ($s.StringConstantType -eq 'BareWord') { continue }
            [pscustomobject]@{ Line = $s.Extent.StartLineNumber; Text = $text }
        }
    }

    # The text of every string literal in a script or stylesheet, with its line. Comments are passed over.
    $script:ScriptStrings = {
        param([string] $Path)
        $source = [System.IO.File]::ReadAllText($Path)
        foreach ($m in [regex]::Matches($source, '//[^\n]*|/\*[\s\S]*?\*/|''(?:\\.|[^''\\\n])*''|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`')) {
            if ($m.Value.StartsWith('/')) { continue }
            [pscustomobject]@{ Line = 1 + ([regex]::Matches($source.Substring(0, $m.Index), '\n')).Count; Text = $m.Value }
        }
    }

    $script:Strings = {
        param([string] $Path)
        switch ([System.IO.Path]::GetExtension($Path)) {
            { $_ -in '.ps1', '.psm1', '.psd1' } { & $script:PowerShellStrings $Path }
            '.json' { $n = 0; foreach ($l in [System.IO.File]::ReadAllLines($Path)) { $n++; [pscustomobject]@{ Line = $n; Text = $l } } }
            # A workflow, a line at a time without its comment: the messages its steps print are in its run scripts.
            '.yml' { $n = 0; foreach ($l in [System.IO.File]::ReadAllLines($Path)) { $n++; if ($l -notmatch '^\s*#') { [pscustomobject]@{ Line = $n; Text = $l } } } }
            default { & $script:ScriptStrings $Path }
        }
    }
}

Describe 'No count written with a plural in brackets' {
    It 'finds the strings it reads, and a bracketed plural among them' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-plural-$([guid]::NewGuid().ToString('n'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $ps = Join-Path $dir 'probe.ps1'
            Set-Content -LiteralPath $ps -Value @(
                '# a comment about row(s) is not a string'
                'function Get-Probe { param($n) "$n row(s) of $(Get-Thing -Name ''x'') do not say"; ''2 CVE(s)''; Get-Words(s) }'
                'function Get-Noun { param($n, $noun) "$n $noun(s) and $($n) $(Get-Noun)(es)"; "$n (s) apart" }'
            )
            $js = Join-Path $dir 'probe.js'
            Set-Content -LiteralPath $js -Value @(
                '// a comment about policy(ies)'
                'function words(s) { return s + '' address(es)''; }'
            )
            @(& $script:Strings $ps | Where-Object { $_.Text -match $script:Bracketed }).Count | Should -Be 3 -Because 'the two strings, the one with a variable right before the bracket, and not the comment, the call or a bracket that stands apart'
            @(& $script:Strings $js | Where-Object { $_.Text -match $script:Bracketed }).Count | Should -Be 1 -Because 'the string, and not the comment or the parameter'
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It '<Name> writes none' -ForEach $script:Sources {
        $hits = @(& $script:Strings $Path | Where-Object { $_.Text -match $script:Bracketed } | ForEach-Object { "line $($_.Line): $($_.Text)" })
        $hits | Should -BeNullOrEmpty -Because 'a count takes the singular or the plural that agrees with it (Format-PostureCount)'
    }
}

Describe 'One count helper' {
    It '<Name> writes its counts with Format-PostureCount, and keeps no $count of its own' -ForEach $script:Providers {
        # Before 2026-12-09 these four providers each held a private copy that cast the count to [int] or [long]: a
        # count that was not read was written as 0, and one that was not a number stopped the provider.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $null, [ref] $null)
        $own = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -eq 'count' -and $n.Right.Extent.Text -like '{*' }, $true)
        @($own | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" }) | Should -BeNullOrEmpty
        $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Ampersand' -and $n.CommandElements[0].Extent.Text -eq '$count' }, $true)
        @($calls | ForEach-Object { "line $($_.Extent.StartLineNumber)" }) | Should -BeNullOrEmpty
        @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Format-PostureCount' }, $true)).Count | Should -BeGreaterThan 0
    }
}

Describe 'Format-PostureCount' {
    It 'takes the singular for 1 and the plural for anything else, and writes the count as it came' {
        InModuleScope TenantKeep.Posture {
            Format-PostureCount 1 'row does' 'rows do' | Should -Be '1 row does'
            Format-PostureCount 3 'row does' 'rows do' | Should -Be '3 rows do'
            Format-PostureCount 0 'row does' 'rows do' | Should -Be '0 rows do'
            Format-PostureCount '1' 'row does' 'rows do' | Should -Be '1 row does' -Because 'a count read from a CSV is text'
            Format-PostureCount $null 'row does' 'rows do' | Should -Be ' rows do' -Because 'a count that was not read is not written as 0'
        }
    }
}

# Before 2026-12-09 each of these said "(s)" or "(ies)" whatever the count.
Describe 'Sentences that agree with their count' {
    It 'names one unknown matrix column, or several' {
        InModuleScope TenantKeep.Posture {
            { Get-PostureCaMatrix -Policy @() -Column 'nope' } | Should -Throw 'Unknown matrix column: nope. Known: *'
            { Get-PostureCaMatrix -Policy @() -Column 'nope', 'nada' } | Should -Throw 'Unknown matrix columns: nope, nada. Known: *'
        }
    }

    It 'names one missing Graph scope, or several' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ Scopes = @('User.Read.All'); TenantId = '00000000-0000-0000-0000-000000000000'; Account = 'admin@contoso.example'; AuthType = 'Delegated' } }
            Mock Assert-PostureGraphSessionPermission { }
            { Assert-PostureGraphScope -RequiredScope 'User.Read.All', 'Policy.Read.All' } | Should -Throw 'Graph session is missing scope: Policy.Read.All. *'
            { Assert-PostureGraphScope -RequiredScope 'Policy.Read.All', 'Group.Read.All' } | Should -Throw 'Graph session is missing scopes: Policy.Read.All, Group.Read.All. *'
        }
    }

    It 'says which role holders were not read, for one group or row and for several' {
        InModuleScope TenantKeep.Posture {
            $group = { param([string] $Name) @{ name = $Name; missing = 'members'; roles = @() } }
            $one = @{ source = 'holders'; unread = @(& $group 'SG-A'); incomplete = 1 }
            Get-PostureRoleHolderGap -Holder $one | Should -Be 'the members of 1 group that holds a role were not read (SG-A); 1 row of 04-role-holders.json does not say who holds which role, or how'
            $two = @{ source = 'holders'; unread = @((& $group 'SG-A'), (& $group 'SG-B')); incomplete = 2 }
            Get-PostureRoleHolderGap -Holder $two | Should -Be 'the members of 2 groups that hold a role were not read (SG-A, SG-B); 2 rows of 04-role-holders.json do not say who holds which role, or how'
            $old = @{ source = 'assignments'; unread = @(& $group 'SG-A') }
            Get-PostureRoleHolderGap -Holder $old | Should -Be '1 group holds a role and this evidence is from before its members were read (SG-A)'
        }
    }
}
