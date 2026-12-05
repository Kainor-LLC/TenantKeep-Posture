# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# What a child process printed reaches a failure message only as plain text. Pester's NUnit export on Windows threw on
# an escape character (0x1B) in one failure message and cut test-results.xml off there (2026-12-03), and XML 1.0 holds
# no C0 control character but tab, CR and LF. tests/Fixtures/PlainText.ps1 makes the text plain; the scan below finds
# a capture of a child's output that does not go through it.

BeforeAll {
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:HelperName = 'ConvertTo-PlainText'

    # Whether the text can be written into an XML file as Pester's export writes a failure message.
    $script:XmlTakes = {
        param([string] $Text)
        $sw = [System.IO.StringWriter]::new()
        $xw = [System.Xml.XmlWriter]::Create($sw, [System.Xml.XmlWriterSettings]@{ CheckCharacters = $true })
        try { $xw.WriteStartElement('message'); $xw.WriteString($Text); $xw.WriteEndElement(); $xw.Flush(); $true }
        catch [System.ArgumentException] { $false }
        finally { $xw.Dispose() }
    }

    # The places in one file where a child process's output is captured and does not go through the helper. Three
    # kinds of capture are found:
    #   1. a command with 2>&1 or *>&1 whose result is kept: not '$null = ...' and not ending in '| Out-Null';
    #   2. what a redirected StandardOutput or StandardError of a started process says (ReadToEnd, or the .Result of
    #      the task ReadToEndAsync returns, by the variable or hashtable key it was put in);
    #   3. a Get-Content in an assignment (or, outside one, a scriptblock) that names a file given to Start-Process
    #      -RedirectStandardOutput or -RedirectStandardError.
    # A capture goes through the helper when the helper is a command later in the same pipeline, or the capture sits
    # inside the helper's arguments. Limits: output captured from a child's stdout alone (no 2>&1 or *>&1) is not
    # looked for; nor output that leaves the file's text before it is read (a log file named only by a variable, a
    # job); nor whether a kept result is ever asserted on. A file the scan misses is a failure message that can still
    # carry colour, not a wrong test result.
    $script:Unwrapped = {
        param([string] $Path)
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $tokens, [ref] $errors)
        $helper = $script:HelperName
        $isHelper = { param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $helper }
        # The body of a ForEach-Object or Where-Object is part of its pipeline; any other scriptblock runs elsewhere.
        $isPipeBody = {
            param($n)
            if (-not $n.Parent) { return $false }
            $by = $n.Parent.Parent
            $n -is [System.Management.Automation.Language.ScriptBlockAst] -and $n.Parent -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $by -is [System.Management.Automation.Language.CommandAst] -and $by.GetCommandName() -in 'ForEach-Object', '%', 'Where-Object', '?'
        }
        $wrapped = {
            param($node)
            for ($p = $node.Parent; $p; $p = $p.Parent) {
                if (& $isHelper $p) { return $true }
                if ($p -is [System.Management.Automation.Language.PipelineAst]) {
                    $after = $false
                    foreach ($e in $p.PipelineElements) {
                        if ($after -and (& $isHelper $e)) { return $true }
                        if ($e.Extent.StartOffset -le $node.Extent.StartOffset -and $e.Extent.EndOffset -ge $node.Extent.EndOffset) { $after = $true }
                    }
                }
                if ($p -is [System.Management.Automation.Language.ScriptBlockAst] -and -not (& $isPipeBody $p)) { return $false }
            }
            $false
        }
        $where = { param($n) "$(Split-Path -Leaf $Path):$($n.Extent.StartLineNumber)" }

        # 1. 2>&1 or *>&1 kept.
        $merged = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and @($n.Redirections | Where-Object { $_ -is [System.Management.Automation.Language.MergingRedirectionAst] -and $_.FromStream -in 'Error', 'All' }).Count -gt 0 }, $true)
        foreach ($c in $merged) {
            $pipe = $c.Parent
            if ($pipe -is [System.Management.Automation.Language.PipelineAst]) {
                $last = $pipe.PipelineElements[-1]
                if ($last -is [System.Management.Automation.Language.CommandAst] -and $last.GetCommandName() -eq 'Out-Null') { continue }
                $assign = $pipe.Parent
                if ($assign -is [System.Management.Automation.Language.AssignmentStatementAst] -and $assign.Left.Extent.Text -eq '$null') { continue }
            }
            if (-not (& $wrapped $c)) { & $where $c }
        }

        # 2. A redirected stream read.
        $isStream = { param($n) $n -is [System.Management.Automation.Language.MemberExpressionAst] -and $n.Member.Extent.Text -in 'StandardOutput', 'StandardError' }
        $reads = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Extent.Text -in 'ReadToEnd', 'ReadToEndAsync', 'ReadLine', 'ReadLineAsync' -and (& $isStream $n.Expression) }, $true))
        $taskNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($r in $reads) {
            if ($r.Member.Extent.Text -notlike '*Async') { if (-not (& $wrapped $r)) { & $where $r }; continue }
            # Where the task was put: '$x = ...' or 'key = ...' in a hashtable.
            for ($p = $r.Parent; $p; $p = $p.Parent) {
                if ($p -is [System.Management.Automation.Language.AssignmentStatementAst] -and $p.Left -is [System.Management.Automation.Language.VariableExpressionAst]) { $null = $taskNames.Add($p.Left.VariablePath.UserPath); break }
                if ($p -is [System.Management.Automation.Language.HashtableAst]) {
                    foreach ($pair in $p.KeyValuePairs) { if ($pair.Item2.Extent.StartOffset -le $r.Extent.StartOffset -and $pair.Item2.Extent.EndOffset -ge $r.Extent.EndOffset) { $null = $taskNames.Add($pair.Item1.Extent.Text.Trim('''"')) } }
                    break
                }
                if ($p -is [System.Management.Automation.Language.StatementBlockAst] -or $p -is [System.Management.Automation.Language.ScriptBlockAst]) { & $where $r; break }
            }
        }
        $results = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.MemberExpressionAst] -and $n.Member.Extent.Text -eq 'Result' }, $true)
        foreach ($m in $results) {
            $target = $m.Expression
            $name = $(if ($target -is [System.Management.Automation.Language.VariableExpressionAst]) { $target.VariablePath.UserPath } elseif ($target -is [System.Management.Automation.Language.MemberExpressionAst]) { $target.Member.Extent.Text } else { $null })
            if ($name -and $taskNames.Contains($name) -and -not (& $wrapped $m)) { & $where $m }
        }

        # 3. A redirect file read back.
        $logNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $starts = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Start-Process' }, $true)
        foreach ($s in $starts) {
            for ($i = 0; $i -lt $s.CommandElements.Count - 1; $i++) {
                $e = $s.CommandElements[$i]
                if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and $e.ParameterName -in 'RedirectStandardOutput', 'RedirectStandardError') {
                    foreach ($k in $s.CommandElements[$i + 1].FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -ne 'BareWord' }, $true)) { $null = $logNames.Add($k.Value) }
                }
            }
        }
        if ($logNames.Count) {
            $gets = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Get-Content', 'gc', 'cat', 'type' }, $true)
            foreach ($g in $gets) {
                $block = $g.Parent
                while ($block -and $block -isnot [System.Management.Automation.Language.AssignmentStatementAst] -and ($block -isnot [System.Management.Automation.Language.ScriptBlockAst] -or (& $isPipeBody $block))) { $block = $block.Parent }
                $named = @($block.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $logNames.Contains($n.Value) }, $true)).Count -gt 0
                if ($named -and -not (& $wrapped $g)) { & $where $g }
            }
        }
    }

    $script:Scan = { param([string] $Text) $f = Join-Path $TestDrive "scan-$([guid]::NewGuid().ToString('n')).ps1"; Set-Content -LiteralPath $f -Value $Text; @(& $script:Unwrapped $f) }
}

Describe 'ConvertTo-PlainText' {
    It 'takes out colour, hyperlinks, a bell and the other control characters, and keeps tab and line breaks' {
        $e = [char]0x1B
        $coloured = "${e}[31;1mWrite-Error: ${e}[0mtag message:1 [GitHub token]${e}]8;;https://example.invalid${e}\link${e}]8;;${e}\`a`r`nnext`tline"
        $plain = ConvertTo-PlainText $coloured
        $plain | Should -BeExactly "Write-Error: tag message:1 [GitHub token]link`r`nnext`tline"
        ConvertTo-PlainText '' | Should -BeExactly ''
    }

    It 'gives text an XML writer accepts where the raw text is refused' {
        $e = [char]0x1B
        $others = -join @(0..31 + 127 | Where-Object { $_ -notin 9, 10, 13 } | ForEach-Object { [char]$_ })
        # Neither half of a surrogate pair alone, nor U+FFFE or U+FFFF, is a character XML 1.0 holds.
        $notCharacters = "$([char]0xD800)x$([char]0xDC00)$([char]0xFFFE)$([char]0xFFFF)"
        $raw = "${e}[1;31mFailed${e}[0m ${e}]8;;https://example.invalid`alink${e}]8;;`a ${e}(B${e}M done$others$notCharacters`tend`r`n"
        & $script:XmlTakes $raw | Should -BeFalse -Because 'the writer refuses the escape character, as the export did'
        & $script:XmlTakes "a$notCharacters" | Should -BeFalse -Because 'the writer refuses a lone surrogate and U+FFFE and U+FFFF too'
        $plain = ConvertTo-PlainText $raw
        & $script:XmlTakes $plain | Should -BeTrue
        $plain | Should -BeExactly "Failed link  donex`tend`r`n"
    }

    It 'keeps ordinary text that is not ASCII: accents, dashes and a character outside the Basic Multilingual Plane' {
        $text = "Ren$([char]0xE9)e M$([char]0xFC)ller $([char]0x2014) caf$([char]0xE9) $([char]0xD83D)$([char]0xDE00) $([char]0x65E5)$([char]0x672C) $([char]0xFFFD)"
        ConvertTo-PlainText $text | Should -BeExactly $text
        & $script:XmlTakes $text | Should -BeTrue
    }

    It 'turns each item of a pipeline into a line of text, error records by their message' {
        $e = [char]0x1B
        $items = @("${e}[32mone${e}[0m", [System.Management.Automation.ErrorRecord]::new([System.Exception]::new("${e}[31mtwo${e}[0m"), 'x', 'NotSpecified', $null), 3)
        @($items | ConvertTo-PlainText) | Should -Be @('one', 'two', '3')
    }
}

Describe 'Captured child output in the tests' {
    It 'is found by the scan when it does not go through the helper' {
        & $script:Scan '$out = & pwsh -NoProfile -File x.ps1 2>&1 | Out-String' | Should -Not -BeNullOrEmpty
        & $script:Scan '$out = @(& sh -c x 2>&1)' | Should -Not -BeNullOrEmpty
        & $script:Scan '$out = & pwsh -NoProfile -File x.ps1 *>&1 | Out-String' | Should -Not -BeNullOrEmpty
        & $script:Scan '$failed = $p.StandardError.ReadToEndAsync(); throw "failed: $($failed.Result)"' | Should -Not -BeNullOrEmpty
        & $script:Scan '$r = @{ failed = $p.StandardError.ReadToEndAsync() }; throw "failed: $($r.failed.Result)"' | Should -Not -BeNullOrEmpty
        & $script:Scan '$t = $p.StandardOutput.ReadToEnd(); throw $t' | Should -Not -BeNullOrEmpty
        & $script:Scan 'Start-Process pwsh -RedirectStandardError (Join-Path $d ''err.log''); $log = { Get-Content -Raw (Join-Path $d ''err.log'') }' | Should -Not -BeNullOrEmpty
        & $script:Scan 'Start-Process pwsh -RedirectStandardError (Join-Path $d ''err.log''); $log = { @(''err.log'' | ForEach-Object { Get-Content -Raw (Join-Path $d $_) }) -join "`n" }' | Should -Not -BeNullOrEmpty
    }

    It 'passes output that goes through the helper, or is thrown away' {
        & $script:Scan '$out = & pwsh -NoProfile -File x.ps1 2>&1 | Out-String | ConvertTo-PlainText' | Should -BeNullOrEmpty
        & $script:Scan '$out = & pwsh -NoProfile -File x.ps1 *>&1 | Out-String | ConvertTo-PlainText' | Should -BeNullOrEmpty
        & $script:Scan '$out = ConvertTo-PlainText ((& sh -c x 2>&1) -join "`n")' | Should -BeNullOrEmpty
        & $script:Scan '$failed = $p.StandardError.ReadToEndAsync(); throw "failed: $(ConvertTo-PlainText $failed.Result)"' | Should -BeNullOrEmpty
        & $script:Scan 'Start-Process pwsh -RedirectStandardError (Join-Path $d ''err.log''); $log = { ConvertTo-PlainText (Get-Content -Raw (Join-Path $d ''err.log'')) }' | Should -BeNullOrEmpty
        & $script:Scan 'Start-Process pwsh -RedirectStandardError (Join-Path $d ''err.log''); $log = { ConvertTo-PlainText (@(''err.log'' | ForEach-Object { Get-Content -Raw (Join-Path $d $_) }) -join "`n") }' | Should -BeNullOrEmpty
        & $script:Scan '$null = & git init -q . 2>&1; & pwsh -File x.ps1 2>&1 | Out-Null' | Should -BeNullOrEmpty
    }

    It 'goes through the helper in every test file' {
        $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Fixtures') -Filter '*.ps1' -File)
        $found = @(foreach ($f in $files) { & $script:Unwrapped $f.FullName })
        $found | Should -BeNullOrEmpty -Because 'a child process can print colour, and a failure message that carries it cuts the results file short'
    }
}
