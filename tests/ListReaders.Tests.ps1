# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A reader that keeps an empty list apart from a missing file returns the list as one object (return , $list). Assigned
# to a variable it is the list. Piped straight to Where-Object or ForEach-Object, wrapped in @(), or named bare in a
# foreach it is one item, so a filter keeps the whole list or nothing. Put it in parentheses first: (& $load 'x') | ...
# This test reads the module's source as a syntax tree and fails on each such use. A file's own $load is held to it
# whatever it returns today, because its body is copied from file to file and either kind looks the same where it is
# called. What it does not follow: a script block handed on as a parameter, and a name made at run time.
BeforeAll {
    # Where a command is named: a function by its name, a script block by its variable.
    function Get-ReaderName {
        param($Node)
        if ($Node -isnot [System.Management.Automation.Language.CommandAst]) { return $null }
        $name = $Node.GetCommandName()
        if ($name) { return $name }
        $first = $Node.CommandElements[0]
        if ($first -is [System.Management.Automation.Language.VariableExpressionAst]) { return "`$$($first.VariablePath.UserPath)" }
        return $null
    }

    # What a body gives back, as it is written: each return, and the last statement.
    function Get-ReaderOutput {
        param([System.Management.Automation.Language.ScriptBlockAst] $Body)
        foreach ($return in $Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.ReturnStatementAst] }, $true)) {
            $holder = $return.Parent
            while ($holder -and $holder -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $holder = $holder.Parent }
            if ([object]::ReferenceEquals($holder, $Body)) { $return.Pipeline }
        }
        if ($Body.EndBlock -and $Body.EndBlock.Statements.Count -gt 0) { $Body.EndBlock.Statements[$Body.EndBlock.Statements.Count - 1] }
    }

    # The uses of a list reader as one item, in a set of parsed files.
    function Find-ListReaderUse {
        param([System.Collections.IDictionary] $Files)
        $bodies = [System.Collections.Generic.List[object]]::new()
        foreach ($path in $Files.get_Keys()) {
            foreach ($f in $Files[$path].FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $bodies.Add(@{ Path = ''; Name = $f.Name; Body = $f.Body; In = $path }) }
            foreach ($a in $Files[$path].FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Right -is [System.Management.Automation.Language.CommandExpressionAst] -and $n.Right.Expression -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true)) {
                $bodies.Add(@{ Path = $path; Name = "`$$($a.Left.VariablePath.UserPath)"; Body = $a.Right.Expression.ScriptBlock; In = $path })
            }
        }
        # A script block is known in its own file, a function everywhere. A reader that only calls another is one too.
        $always = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $sometimes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        do {
            $before = $always.Count
            foreach ($b in $bodies) {
                foreach ($out in @(Get-ReaderOutput -Body $b.Body | Where-Object { $_ -is [System.Management.Automation.Language.PipelineAst] -and $_.PipelineElements.Count -eq 1 })) {
                    $e = $out.PipelineElements[0]
                    $isOne = $(if ($e -is [System.Management.Automation.Language.CommandExpressionAst]) { $e.Expression -is [System.Management.Automation.Language.ArrayLiteralAst] -and $e.Expression.Elements.Count -eq 1 }
                        else { $called = Get-ReaderName $e; $null -ne $called -and ($always.Contains("|$called") -or $always.Contains("$($b.In)|$called")) })
                    if ($isOne) { $null = $always.Add("$($b.Path)|$($b.Name)") }
                }
            }
        } while ($always.Count -gt $before)
        foreach ($b in $bodies) { if ($b.Name -eq '$load') { $null = $sometimes.Add("$($b.Path)|$($b.Name)") } }
        # A $load that gives an empty list as one object and any other a row at a time is held to the pipe rule only: what
        # it gives in @() or a foreach is the rows, and an empty list there is one empty item, which the filter drops.
        foreach ($path in $Files.get_Keys()) {
            foreach ($p in $Files[$path].FindAll({ param($n) $n -is [System.Management.Automation.Language.PipelineAst] }, $true)) {
                $name = Get-ReaderName $p.PipelineElements[0]
                if (-not $name) { continue }
                $mixed = $sometimes.Contains("$path|$name")
                $one = $always.Contains("|$name") -or ($always.Contains("$path|$name") -and -not ($mixed -and (Test-MixedReader -Bodies $bodies -Path $path -Name $name)))
                if (-not $one -and -not $mixed) { continue }
                $how = $(if ($p.PipelineElements.Count -gt 1) { 'is piped' }
                    elseif ($one -and $p.Parent -is [System.Management.Automation.Language.ForEachStatementAst]) { 'is the list of a foreach' }
                    elseif ($one -and $p.Parent -is [System.Management.Automation.Language.StatementBlockAst] -and $p.Parent.Parent -is [System.Management.Automation.Language.ArrayExpressionAst] -and $p.Parent.Statements.Count -eq 1) { 'is wrapped in @()' })
                if ($how) { "$(Split-Path -Leaf $path):$($p.Extent.StartLineNumber) $name $how" }
            }
        }
    }

    # A reader whose only list given as one object is the empty one.
    function Test-MixedReader {
        param([System.Collections.Generic.List[object]] $Bodies, [string] $Path, [string] $Name)
        $body = @($Bodies | Where-Object { $_.Path -eq $Path -and $_.Name -eq $Name })[0].Body
        @(Get-ReaderOutput -Body $body | Where-Object { $_ -is [System.Management.Automation.Language.PipelineAst] -and $_.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst] -and $_.PipelineElements[0].Expression -is [System.Management.Automation.Language.VariableExpressionAst] }).Count -gt 0
    }

    $script:Parse = { param([string] $Text) [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$null) }
}

Describe 'A list reader is not piped as one object' {
    It 'finds no such use in the module' {
        $files = [ordered]@{}
        foreach ($f in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture') -Recurse -File -Filter '*.ps1') { $files[$f.FullName] = & $script:Parse ([System.IO.File]::ReadAllText($f.FullName)) }
        $files.Count | Should -BeGreaterThan 100
        @(Find-ListReaderUse -Files $files) | Should -Be @() -Because 'a filter after it keeps the whole list or nothing; write (& $load ''name'') | Where-Object ...'
    }

    It 'sees the reader <Case>' -ForEach @(
        @{ Case = 'piped'; Use = 'Read-TestList ''a'' | Where-Object { $_.b }'; Found = 1 }
        @{ Case = 'piped inside @()'; Use = '$x = @(Read-TestList ''a'' | Where-Object { $_.b })'; Found = 1 }
        @{ Case = 'wrapped in @()'; Use = '$x = @(Read-TestList ''a'')'; Found = 1 }
        @{ Case = 'named bare in a foreach'; Use = 'foreach ($r in Read-TestList ''a'') { $r }'; Found = 1 }
        @{ Case = 'through a script block'; Use = '$get = { Read-TestList $args[0] }; & $get ''a'' | ForEach-Object { $_ }'; Found = 1 }
        @{ Case = 'through a $load that gives rows'; Use = '$load = { ConvertFrom-Json $args[0] }; @(& $load ''a'' | Where-Object { $_ })'; Found = 1 }
        @{ Case = 'assigned, which is the list'; Use = '$x = Read-TestList ''a''; $x | Where-Object { $_ }'; Found = 0 }
        @{ Case = 'in parentheses, which enumerates it'; Use = '@((Read-TestList ''a'') | Where-Object { $_ })'; Found = 0 }
        @{ Case = 'given as an argument in parentheses'; Use = 'Get-Thing (Read-TestList ''a'') | Where-Object { $_ }'; Found = 0 }
        @{ Case = 'in a filter, not its head'; Use = '$y | Where-Object { $_ -in (Read-TestList ''a'') }'; Found = 0 }
    ) {
        $files = [ordered]@{ '/reader.ps1' = (& $script:Parse 'function Read-TestList { param($n) return , $script:lists[$n] }'); '/use.ps1' = (& $script:Parse $Use) }
        @(Find-ListReaderUse -Files $files).Count | Should -Be $Found
    }
}
