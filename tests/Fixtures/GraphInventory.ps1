# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The Microsoft Graph reads the module makes, worked out from its code, and the check of those reads against the
# schema Microsoft publishes.
#
#   - Get-GraphInventory reads every .ps1 under the module with PowerShell's parser and finds each call to a Graph
#     entry point (Invoke-PostureGraphRequest, Invoke-PostureGraphStream, Invoke-PostureGraphBatch,
#     Invoke-PostureListRead, and Invoke-MgGraphRequest should anything call it directly), with its version, method,
#     path and $select properties. build.ps1 -Task GraphInventory writes the result to upkeep/graph-inventory.json,
#     and GraphInventory.Tests.ps1 holds the committed file to it.
#   - Read-GraphSchema reads one of Microsoft's CSDL files (github.com/microsoftgraph/msgraph-metadata) a node at a
#     time, keeping only names, types and deprecation notices. Test-GraphInventorySchema resolves each read of the
#     inventory against the schema of its version, and each beta read against v1.0 as well. build.ps1 -Task Upkeep
#     runs it on GitHub each week; the module itself never calls out.
#
# A call whose address is built in a way the parser cannot follow is never skipped: it must be listed, with the
# reason, in upkeep/graph-inventory-rules.json, and the generator stops on one that is not, and on a listed one that
# no longer matches anything.

$script:GraphEntryPoint = [ordered]@{
    'Invoke-PostureGraphRequest' = @{ Uri = 'Uri'; Api = 'ApiVersion'; Method = 'Method' }
    'Invoke-PostureGraphStream'  = @{ Uri = 'Uri'; Api = 'ApiVersion'; Method = $null }
    'Invoke-PostureGraphBatch'   = @{ Uri = 'Url'; Api = 'ApiVersion'; Method = $null }
    'Invoke-PostureListRead'     = @{ Uri = 'ListUri'; Api = 'ListApi'; Method = $null }
    # Never called today: it would bypass the wrapper and its pinned version, so a call is always one to list.
    'Invoke-MgGraphRequest'      = @{ Uri = 'Uri'; Api = $null; Method = 'Method' }
}

function Get-GraphUnparsedError {
    # What the parser could not follow: the piece of code, and why. Thrown, and caught at the call it belongs to.
    param([System.Management.Automation.Language.Ast] $Ast, [string] $Reason)
    $e = [System.InvalidOperationException]::new($Reason)
    $e.Data['GraphUnparsed'] = $true
    $e.Data['Expression'] = $(if ($Ast) { $Ast.Extent.Text } else { '' })
    $e.Data['Line'] = $(if ($Ast) { $Ast.Extent.StartLineNumber } else { 0 })
    $e
}

function Get-GraphEnclosingScriptBlock {
    # The script blocks around a node, innermost first.
    param([System.Management.Automation.Language.Ast] $Ast)
    $p = $Ast.Parent
    while ($p) {
        if ($p -is [System.Management.Automation.Language.ScriptBlockAst]) { $p }
        $p = $p.Parent
    }
}

function Get-GraphClosureName {
    # The variable a script block is assigned to ($get = { param(...) ... }), or nothing.
    param([System.Management.Automation.Language.ScriptBlockAst] $ScriptBlock)
    $e = $ScriptBlock.Parent
    if ($e -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { return $null }
    $c = $e.Parent
    if ($c -isnot [System.Management.Automation.Language.CommandExpressionAst]) { return $null }
    $p = $c.Parent
    if ($p -is [System.Management.Automation.Language.PipelineAst]) { $p = $p.Parent }
    if ($p -is [System.Management.Automation.Language.AssignmentStatementAst] -and $p.Left -is [System.Management.Automation.Language.VariableExpressionAst]) { return $p.Left.VariablePath.UserPath }
    $null
}

function Get-GraphParameter {
    # A script block's parameters by name: the param block's, or a function's own (function f($x) { }).
    param([System.Management.Automation.Language.ScriptBlockAst] $ScriptBlock)
    $list = @()
    if ($ScriptBlock.ParamBlock) { $list = @($ScriptBlock.ParamBlock.Parameters) }
    elseif ($ScriptBlock.Parent -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $ScriptBlock.Parent.Parameters) { $list = @($ScriptBlock.Parent.Parameters) }
    $list
}

function Get-GraphKey {
    param([System.Management.Automation.Language.Ast] $Ast, [string] $Name)
    "$($Ast.Extent.File)|$($Ast.Extent.StartOffset)|$Name"
}

function Test-GraphVisible {
    # Whether an assignment found inside $Scope can be seen from $From: every script block between the assignment
    # and $Scope must also hold $From. A variable set in one step's script block is not the one a sibling reads.
    param([System.Management.Automation.Language.Ast] $Assignment, [System.Management.Automation.Language.Ast] $Scope, [System.Management.Automation.Language.Ast] $From)
    $p = $Assignment.Parent
    while ($p -and -not [object]::ReferenceEquals($p, $Scope)) {
        if ($p -is [System.Management.Automation.Language.ScriptBlockAst]) {
            $inside = $false
            $q = $From
            while ($q) { if ([object]::ReferenceEquals($q, $p)) { $inside = $true; break }; $q = $q.Parent }
            if (-not $inside) { return $false }
        }
        $p = $p.Parent
    }
    $true
}

function Get-GraphInvocation {
    # The calls of a closure in its file: & $name ... or . $name ...
    param([System.Management.Automation.Language.Ast] $FileAst, [string] $Name)
    @($FileAst.FindAll({
                param($n)
                $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -in 'Ampersand', 'Dot' -and
                $n.CommandElements[0] -is [System.Management.Automation.Language.VariableExpressionAst] -and
                $n.CommandElements[0].VariablePath.UserPath -eq $Name
            }, $true))
}

function Get-GraphBoundArgument {
    # The arguments of a call by parameter name. -Positional names the parameters a bare argument fills, in order;
    # -Switch names those that take no value. A splatted argument, or a bare one with no parameter left, is reported.
    param([System.Management.Automation.Language.CommandAst] $Command, [string[]] $Positional = @(), [string[]] $Switch = @(), [string[]] $Known = @())
    $bound = @{}
    $loose = $false
    $elements = @($Command.CommandElements)
    $next = 0
    for ($i = 1; $i -lt $elements.Count; $i++) {
        $el = $elements[$i]
        if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
            $name = $el.ParameterName
            $full = @($Known | Where-Object { $_ -eq $name })
            if (-not $full.Count) { $full = @($Known | Where-Object { $_.StartsWith($name, [System.StringComparison]::OrdinalIgnoreCase) }) }
            if ($full.Count -eq 1) { $name = $full[0] }
            if ($el.Argument) { $bound[$name] = $el.Argument; continue }
            if ($Switch -contains $name) { continue }
            if ($i + 1 -lt $elements.Count -and $elements[$i + 1] -isnot [System.Management.Automation.Language.CommandParameterAst]) { $bound[$name] = $elements[$i + 1]; $i++ }
            continue
        }
        if ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and $el.Splatted) { $loose = $true; continue }
        $left = @($Positional | Where-Object { -not $bound.ContainsKey($_) })
        if ($next -lt $left.Count) { $bound[$left[$next]] = $el } else { $loose = $true }
    }
    @{ Bound = $bound; Loose = $loose }
}

function Get-GraphEnvironment {
    # The ways a node can be reached, as bindings: one for each item of a foreach over a list written in the code
    # around it (foreach ($platform in 'ios', 'android')), and, for the innermost closure with parameters around it
    # ($get = { param([string] $Uri, [string] $Api = 'v1.0') ... }), one for each call of that closure in the file,
    # each taken in the bindings of that call's own place. A closure nothing calls gives one empty binding.
    param([System.Management.Automation.Language.Ast] $Ast, [System.Management.Automation.Language.Ast] $FileAst, [int] $Depth = 0)
    if ($Depth -gt 6) { return @(@{}) }
    $closure = $null; $name = $null
    $loops = [System.Collections.Generic.List[object]]::new()
    $child = $Ast; $p = $Ast.Parent
    while ($p) {
        if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst]) { break }
        if ($p -is [System.Management.Automation.Language.ForEachStatementAst] -and [object]::ReferenceEquals($child, $p.Body)) {
            $items = @(try { Get-GraphListItem -Ast $p.Condition } catch { if (-not $_.Exception.Data['GraphUnparsed']) { throw } })
            if ($items.Count) { $loops.Add(@{ Loop = $p; Items = $items }) }
        }
        if ($p -is [System.Management.Automation.Language.ScriptBlockAst]) {
            $n = Get-GraphClosureName $p
            if ($n -and @(Get-GraphParameter $p).Count) { $closure = $p; $name = $n; break }
        }
        $child = $p; $p = $p.Parent
    }
    $all = [System.Collections.Generic.List[hashtable]]::new()
    $calls = @(if ($closure) { Get-GraphInvocation -FileAst $FileAst -Name $name })
    if (-not $calls.Count) { $all.Add(@{}) }
    else {
        $params = @(Get-GraphParameter $closure)
        $names = @($params | ForEach-Object { $_.Name.VariablePath.UserPath })
        $switches = @($params | Where-Object { $_.StaticType -eq [System.Management.Automation.SwitchParameter] } | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($call in $calls) {
            $bind = Get-GraphBoundArgument -Command $call -Positional $names -Switch $switches -Known $names
            foreach ($outer in (Get-GraphEnvironment -Ast $call -FileAst $FileAst -Depth ($Depth + 1))) {
                $env = @{} + $outer
                foreach ($pa in $params) {
                    $pn = $pa.Name.VariablePath.UserPath
                    $key = Get-GraphKey -Ast $closure -Name $pn
                    if ($bind.Bound.ContainsKey($pn)) { $env[$key] = @{ Ast = $bind.Bound[$pn]; Env = $outer } }
                    # A splat (& $get 'users' @extra) can carry any parameter the call does not write out, so
                    # neither the default nor "not given" is known for it.
                    elseif ($bind.Loose) { $env[$key] = @{ Ast = $null; Env = $outer; Splatted = $true } }
                    elseif ($pa.DefaultValue) { $env[$key] = @{ Ast = $pa.DefaultValue; Env = $outer } }
                    else { $env[$key] = @{ Ast = $null; Env = $outer } }
                }
                $all.Add($env)
            }
        }
    }
    foreach ($l in $loops) {
        $grown = [System.Collections.Generic.List[hashtable]]::new()
        $key = Get-GraphKey -Ast $l.Loop -Name $l.Loop.Variable.VariablePath.UserPath
        foreach ($env in $all) { foreach ($item in $l.Items) { $e = @{} + $env; $e[$key] = @{ Ast = $item; Env = $env }; $grown.Add($e) } }
        $all = $grown
    }
    $all.ToArray()
}

function Resolve-GraphVariable {
    param([System.Management.Automation.Language.VariableExpressionAst] $Ast, [hashtable] $Env)
    $name = $Ast.VariablePath.UserPath
    if ($name -in '_', 'PSItem', 'this', 'null', 'true', 'false', 'args', 'input') { throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is a value at run time") }
    foreach ($sb in Get-GraphEnclosingScriptBlock $Ast) {
        $param = @(Get-GraphParameter $sb | Where-Object { $_.Name.VariablePath.UserPath -eq $name })
        if ($param.Count) {
            $p = $param[0]
            if (Get-GraphClosureName $sb) {
                $key = Get-GraphKey -Ast $sb -Name $name
                if ($Env.ContainsKey($key)) {
                    $b = $Env[$key]
                    if ($b.ContainsKey('Splatted')) { throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name can come from a splat where the closure is called") }
                    if (-not $b.Ast) { throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is not given where the closure is called") }
                    return @(Invoke-GraphEval -Ast $b.Ast -Env $b.Env)
                }
                if ($p.DefaultValue) { return @(Invoke-GraphEval -Ast $p.DefaultValue -Env $Env) }
                throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is a parameter of a closure nothing here calls")
            }
            if ($sb.Parent -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
                $set = @($p.Attributes | Where-Object { $_ -is [System.Management.Automation.Language.AttributeAst] -and $_.TypeName.Name -eq 'ValidateSet' })
                if ($set.Count) { return @($set[0].PositionalArguments | ForEach-Object { Invoke-GraphEval -Ast $_ -Env $Env }) }
                # A default is only the value when a caller passes none; with no ValidateSet a caller can pass any.
                if ($p.DefaultValue) { throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is a parameter of $($sb.Parent.Name) with a default and no ValidateSet, so a caller can pass another value") }
                throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is a parameter of $($sb.Parent.Name)")
            }
            throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is a parameter of a script block another command calls")
        }
        $sets = @(Get-GraphAssignment -Scope $sb -Name $name -From $Ast)
        if ($sets.Count) {
            $values = foreach ($s in $sets) {
                if ($s.Kind -eq 'ForEach') {
                    $key = Get-GraphKey -Ast $s.Ast -Name $name
                    if ($Env.ContainsKey($key)) { Invoke-GraphEval -Ast $Env[$key].Ast -Env $Env[$key].Env } else { Invoke-GraphEval -Ast $s.Ast.Condition -Env $Env }
                    continue
                }
                if ($s.Ast.Operator -ne 'Equals') { throw (Get-GraphUnparsedError -Ast $s.Ast -Reason "`$$name is built up a piece at a time") }
                if ($s.Kind -eq 'Element') { foreach ($row in (Get-GraphRow -Ast $s.Ast.Right -Env $Env)) { Get-GraphRowElement -Row $row -Index $s.Index -Env $Env }; continue }
                Invoke-GraphEval -Ast $s.Ast.Right -Env $Env
            }
            return @($values)
        }
    }
    throw (Get-GraphUnparsedError -Ast $Ast -Reason "`$$name is not set where the parser can see it")
}

function Get-GraphAssignment {
    # Where a variable is set inside $Scope and seen from $From: $x = ..., foreach ($x in ...), and $a, $x = ...,
    # which takes the element at $x's place in each row on the right.
    param([System.Management.Automation.Language.Ast] $Scope, [string] $Name, [System.Management.Automation.Language.Ast] $From)
    $unwrap = {
        param($l)
        while ($l -is [System.Management.Automation.Language.ConvertExpressionAst] -or $l -is [System.Management.Automation.Language.AttributedExpressionAst]) { $l = $l.Child }
        $l
    }
    $found = $Scope.FindAll({
            param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -or
            ($n -is [System.Management.Automation.Language.ForEachStatementAst] -and $n.Variable.VariablePath.UserPath -eq $Name)
        }, $true)
    foreach ($n in $found) {
        if (-not (Test-GraphVisible -Assignment $n -Scope $Scope -From $From)) { continue }
        if ($n -is [System.Management.Automation.Language.ForEachStatementAst]) { @{ Kind = 'ForEach'; Ast = $n }; continue }
        $left = & $unwrap $n.Left
        if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) {
            if ($left.VariablePath.UserPath -eq $Name) { @{ Kind = 'Value'; Ast = $n } }
            continue
        }
        if ($left -is [System.Management.Automation.Language.ArrayLiteralAst]) {
            $els = @($left.Elements)
            for ($i = 0; $i -lt $els.Count; $i++) {
                $e = & $unwrap $els[$i]
                if ($e -is [System.Management.Automation.Language.VariableExpressionAst] -and $e.VariablePath.UserPath -eq $Name) { @{ Kind = 'Element'; Ast = $n; Index = $i } }
            }
        }
    }
}

function Get-GraphRow {
    # The rows a value can be when it is taken apart ($a, $b = $row): the value itself, or, for a foreach variable,
    # each row of the list it runs over.
    param([System.Management.Automation.Language.Ast] $Ast, [hashtable] $Env)
    $a = $Ast
    while ($a -is [System.Management.Automation.Language.PipelineAst] -and @($a.PipelineElements).Count -eq 1) { $a = $a.PipelineElements[0] }
    if ($a -is [System.Management.Automation.Language.CommandExpressionAst]) { $a = $a.Expression }
    if ($a -isnot [System.Management.Automation.Language.VariableExpressionAst]) { return $a }
    $name = $a.VariablePath.UserPath
    foreach ($sb in Get-GraphEnclosingScriptBlock $a) {
        $sets = @(Get-GraphAssignment -Scope $sb -Name $name -From $a)
        if (-not $sets.Count) { continue }
        foreach ($s in $sets) {
            if ($s.Kind -eq 'ForEach') { Get-GraphListItem -Ast $s.Ast.Condition; continue }
            if ($s.Kind -eq 'Value' -and $s.Ast.Operator -eq 'Equals') { Get-GraphRow -Ast $s.Ast.Right -Env $Env; continue }
            throw (Get-GraphUnparsedError -Ast $a -Reason "`$$name is a row the parser cannot take apart")
        }
        return
    }
    throw (Get-GraphUnparsedError -Ast $a -Reason "`$$name is not set where the parser can see it")
}

function Get-GraphListItem {
    # The items of a list written in the code: @( (a, b), (c, d) ), or a variable set to one.
    param([System.Management.Automation.Language.Ast] $Ast)
    $a = $Ast
    while ($true) {
        if ($a -is [System.Management.Automation.Language.PipelineAst] -and @($a.PipelineElements).Count -eq 1) { $a = $a.PipelineElements[0]; continue }
        if ($a -is [System.Management.Automation.Language.CommandExpressionAst]) { $a = $a.Expression; continue }
        if ($a -is [System.Management.Automation.Language.ArrayExpressionAst] -and @($a.SubExpression.Statements).Count -eq 1) { $a = $a.SubExpression.Statements[0]; continue }
        break
    }
    if ($a -is [System.Management.Automation.Language.ArrayLiteralAst]) { return $a.Elements }
    if ($a -is [System.Management.Automation.Language.VariableExpressionAst]) {
        foreach ($sb in Get-GraphEnclosingScriptBlock $a) {
            $sets = @(Get-GraphAssignment -Scope $sb -Name $a.VariablePath.UserPath -From $a | Where-Object { $_.Kind -eq 'Value' -and $_.Ast.Operator -eq 'Equals' })
            if ($sets.Count) { foreach ($s in $sets) { Get-GraphListItem -Ast $s.Ast.Right }; return }
        }
    }
    throw (Get-GraphUnparsedError -Ast $Ast -Reason 'a list the parser cannot read')
}

function Get-GraphRowElement {
    # The element at $Index of one row: ('Label', 'path', 'file', $true) gives 'path' at 1.
    param([System.Management.Automation.Language.Ast] $Row, [int] $Index, [hashtable] $Env)
    $a = $Row
    while ($true) {
        if ($a -is [System.Management.Automation.Language.ParenExpressionAst]) { $a = $a.Pipeline; continue }
        if ($a -is [System.Management.Automation.Language.PipelineAst] -and @($a.PipelineElements).Count -eq 1) { $a = $a.PipelineElements[0]; continue }
        if ($a -is [System.Management.Automation.Language.CommandExpressionAst]) { $a = $a.Expression; continue }
        break
    }
    if ($a -isnot [System.Management.Automation.Language.ArrayLiteralAst] -or $Index -ge @($a.Elements).Count) { throw (Get-GraphUnparsedError -Ast $Row -Reason 'a row the parser cannot take apart') }
    Invoke-GraphEval -Ast $a.Elements[$Index] -Env $Env
}

function Get-GraphOutputString {
    # What a list of statements puts out, where each is a string the parser can follow: @( ... ), $( ... ) and the
    # body of a ForEach-Object. An if gives each of its branches; an assignment puts nothing out.
    param($Statements, [hashtable] $Env)
    foreach ($s in @($Statements)) {
        if ($s -is [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
        if ($s -is [System.Management.Automation.Language.IfStatementAst]) {
            # A condition the bindings settle picks its branch; any other gives every branch, and nothing when
            # there is no else.
            $settled = $false
            foreach ($clause in $s.Clauses) {
                $answer = Test-GraphCondition -Ast $clause.Item1 -Env $Env
                if ($answer -eq $false) { continue }
                Get-GraphOutputString -Statements $clause.Item2.Statements -Env $Env
                if ($answer -eq $true) { $settled = $true; break }
            }
            if (-not $settled) { if ($s.ElseClause) { Get-GraphOutputString -Statements $s.ElseClause.Statements -Env $Env } else { '' } }
            continue
        }
        if ($s -is [System.Management.Automation.Language.TryStatementAst]) { Get-GraphOutputString -Statements $s.Body.Statements -Env $Env; continue }
        if ($s -is [System.Management.Automation.Language.ForEachStatementAst]) { Get-GraphOutputString -Statements $s.Body.Statements -Env $Env; continue }
        Invoke-GraphEval -Ast $s -Env $Env
    }
}

function Test-GraphCondition {
    # $true or $false for a condition of the form $x -eq 'text' (or -ne) whose variable has one value here, else $null.
    param([System.Management.Automation.Language.Ast] $Ast, [hashtable] $Env)
    $a = $Ast
    while ($a -is [System.Management.Automation.Language.PipelineAst] -and @($a.PipelineElements).Count -eq 1) { $a = $a.PipelineElements[0] }
    if ($a -is [System.Management.Automation.Language.CommandExpressionAst]) { $a = $a.Expression }
    if ($a -isnot [System.Management.Automation.Language.BinaryExpressionAst] -or $a.Operator -notin 'Ieq', 'Ine', 'Ceq', 'Cne') { return $null }
    try { $l = @(Invoke-GraphEval -Ast $a.Left -Env $Env); $r = @(Invoke-GraphEval -Ast $a.Right -Env $Env) }
    catch { if ($_.Exception.Data['GraphUnparsed']) { return $null }; throw }
    if ($l.Count -ne 1 -or $r.Count -ne 1) { return $null }
    $same = $(if ($a.Operator -like 'C*') { $l[0] -ceq $r[0] } else { $l[0] -eq $r[0] })
    $(if ($a.Operator -in 'Ieq', 'Ceq') { $same } else { -not $same })
}

function ConvertFrom-GraphExpandableString {
    # "groups/$id/members?`$select=id" as every text it can be, with {value} where a piece is known only at run time.
    param([System.Management.Automation.Language.ExpandableStringExpressionAst] $Ast, [hashtable] $Env)
    if ($Ast.StringConstantType -ne 'DoubleQuoted') { throw (Get-GraphUnparsedError -Ast $Ast -Reason 'a here-string') }
    $text = $Ast.Extent.Text
    $base = $Ast.Extent.StartOffset
    $nested = @($Ast.NestedExpressions | Sort-Object { $_.Extent.StartOffset })
    $parts = [System.Collections.Generic.List[string]]::new(); $parts.Add('')
    $literal = [System.Text.StringBuilder]::new()
    $flush = {
        if ($literal.Length) { $t = $literal.ToString(); [void]$literal.Clear(); for ($k = 0; $k -lt $parts.Count; $k++) { $parts[$k] += $t } }
    }
    $i = 1; $n = 0
    while ($i -lt $text.Length - 1) {
        if ($n -lt $nested.Count -and $i -eq $nested[$n].Extent.StartOffset - $base) {
            & $flush
            $values = @(try { Invoke-GraphEval -Ast $nested[$n] -Env $Env } catch { if ($_.Exception.Data['GraphUnparsed']) { '{value}' } else { throw } })
            $grown = [System.Collections.Generic.List[string]]::new()
            foreach ($p in $parts) { foreach ($v in $values) { $grown.Add($p + $v) } }
            $parts = $grown
            $i = $nested[$n].Extent.EndOffset - $base; $n++
            continue
        }
        $c = $text[$i]
        if ($c -eq '`' -and $i + 1 -lt $text.Length - 1) { [void]$literal.Append($text[$i + 1]); $i += 2; continue }
        if ($c -eq '"' -and $text[$i + 1] -eq '"') { [void]$literal.Append('"'); $i += 2; continue }
        [void]$literal.Append($c); $i++
    }
    & $flush
    @($parts)
}

function Invoke-GraphEval {
    # Every text an expression can be, worked out from the code alone. Anything else throws Get-GraphUnparsedError.
    param([System.Management.Automation.Language.Ast] $Ast, [hashtable] $Env)
    switch ($Ast) {
        { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] } { return @([string]$Ast.Value) }
        { $_ -is [System.Management.Automation.Language.ConstantExpressionAst] } { return @([string]$Ast.Value) }
        { $_ -is [System.Management.Automation.Language.ExpandableStringExpressionAst] } { return @(ConvertFrom-GraphExpandableString -Ast $Ast -Env $Env) }
        { $_ -is [System.Management.Automation.Language.VariableExpressionAst] } { return @(Resolve-GraphVariable -Ast $Ast -Env $Env) }
        { $_ -is [System.Management.Automation.Language.ConvertExpressionAst] } { return @(Invoke-GraphEval -Ast $Ast.Child -Env $Env) }
        { $_ -is [System.Management.Automation.Language.ParenExpressionAst] } { return @(Invoke-GraphEval -Ast $Ast.Pipeline -Env $Env) }
        { $_ -is [System.Management.Automation.Language.CommandExpressionAst] } { return @(Invoke-GraphEval -Ast $Ast.Expression -Env $Env) }
        { $_ -is [System.Management.Automation.Language.ArrayLiteralAst] } { return @($Ast.Elements | ForEach-Object { Invoke-GraphEval -Ast $_ -Env $Env }) }
        { $_ -is [System.Management.Automation.Language.ArrayExpressionAst] -or $_ -is [System.Management.Automation.Language.SubExpressionAst] } { return @(Get-GraphOutputString -Statements $Ast.SubExpression.Statements -Env $Env) }
        { $_ -is [System.Management.Automation.Language.BinaryExpressionAst] -and $_.Operator -eq 'Plus' } {
            $l = @(Invoke-GraphEval -Ast $Ast.Left -Env $Env); $r = @(Invoke-GraphEval -Ast $Ast.Right -Env $Env)
            return @(foreach ($a in $l) { foreach ($b in $r) { $a + $b } })
        }
        { $_ -is [System.Management.Automation.Language.PipelineAst] } {
            $els = @($Ast.PipelineElements)
            if ($els.Count -eq 1 -and $els[0] -is [System.Management.Automation.Language.CommandExpressionAst]) { return @(Invoke-GraphEval -Ast $els[0] -Env $Env) }
            $last = $els[-1]
            if ($last -is [System.Management.Automation.Language.CommandAst] -and $last.GetCommandName() -in 'ForEach-Object', '%' -and $last.CommandElements.Count -eq 2 -and $last.CommandElements[1] -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
                $body = $last.CommandElements[1].ScriptBlock
                if ($body.BeginBlock -or $body.ProcessBlock -or -not $body.EndBlock) { throw (Get-GraphUnparsedError -Ast $last -Reason 'a ForEach-Object with blocks') }
                return @(Get-GraphOutputString -Statements $body.EndBlock.Statements -Env $Env)
            }
            throw (Get-GraphUnparsedError -Ast $Ast -Reason 'the output of a command')
        }
        default { throw (Get-GraphUnparsedError -Ast $Ast -Reason "a $($Ast.GetType().Name -replace 'Ast$', '')") }
    }
}

function ConvertTo-GraphRead {
    # One address as the inventory keeps it: the path with ids as {id} and a function's arguments as (...), and the
    # $select and $expand of its query.
    param([string] $Template)
    $t = $Template.Trim()
    $t = $t -replace '^https://graph\.microsoft\.com/(v1\.0|beta)/', ''
    $t = $t.TrimStart('/')
    $q = $t.IndexOf('?')
    $path = $(if ($q -ge 0) { $t.Substring(0, $q) } else { $t })
    $query = $(if ($q -ge 0) { $t.Substring($q + 1) } else { '' })
    $segments = foreach ($s in ($path -split '/')) {
        $open = $s.IndexOf('(')
        if ($open -gt 0) { $s.Substring(0, $open) + '(...)' }
        elseif ($s.Contains('{value}')) { '{id}' }
        else { $s }
    }
    $select = [System.Collections.Generic.List[string]]::new(); $expand = [System.Collections.Generic.List[string]]::new()
    $dynamic = $false
    foreach ($pair in (Split-GraphTopLevel -Text $query -Separator '&')) {
        $eq = $pair.IndexOf('=')
        if ($eq -lt 0) { continue }
        $k = $pair.Substring(0, $eq); $v = $pair.Substring($eq + 1)
        if ($k -eq '$select') {
            foreach ($p in (Split-GraphTopLevel -Text $v -Separator ',')) { $p = $p.Trim(); if ($p.Contains('{value}')) { $dynamic = $true } elseif ($p) { $select.Add($p) } }
        }
        elseif ($k -eq '$expand') {
            foreach ($p in (Split-GraphTopLevel -Text $v -Separator ',')) { $p = $p.Trim(); if ($p.Contains('{value}')) { $dynamic = $true } elseif ($p) { $expand.Add($p) } }
        }
    }
    [pscustomobject]@{ Path = ($segments -join '/'); Select = @($select); Expand = @($expand); Dynamic = $dynamic }
}

function Split-GraphTopLevel {
    # Splits on a separator outside brackets: members($select=id,displayName),owners is two items.
    param([string] $Text, [char] $Separator)
    if (-not $Text) { return }
    $depth = 0; $start = 0
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ($c -eq '(') { $depth++ } elseif ($c -eq ')') { $depth-- }
        elseif ($c -eq $Separator -and $depth -eq 0) { $Text.Substring($start, $i - $start); $start = $i + 1 }
    }
    $Text.Substring($start)
}

function Get-GraphCallSite {
    # The Graph calls in one parsed file: @{ Reads = <version, method, path, select, expand>; Unparsed = <expression, reason> }.
    param([System.Management.Automation.Language.ScriptBlockAst] $FileAst, [string] $FileName, [hashtable] $Switches)
    $reads = [System.Collections.Generic.List[object]]::new()
    $unparsed = [System.Collections.Generic.List[object]]::new()
    $entry = $script:GraphEntryPoint
    $sites = $FileAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $entry.Contains([string]$n.GetCommandName()) }, $true)
    # An entry point named anywhere but as the command of a call ($cmd = 'Invoke-PostureGraphRequest'; & $cmd ...,
    # Get-Command Invoke-PostureGraphRequest, ${function:Invoke-PostureGraphRequest}) makes a call the search above
    # never sees. An attribute's argument (a SuppressMessage justification) calls nothing.
    $named = $FileAst.FindAll({
            param($n)
            $hit = ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $entry.Contains([string]$n.Value)) -or
            ($n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.DriveName -eq 'function' -and $entry.Contains(($n.VariablePath.UserPath -replace '^function:', '')))
            if (-not $hit) { return $false }
            # A name written as the command of a call (Invoke-PostureGraphRequest ..., & 'Invoke-PostureGraphRequest' ...) is one
            # of the calls the search above finds.
            if ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Parent -is [System.Management.Automation.Language.CommandAst] -and [object]::ReferenceEquals($n.Parent.CommandElements[0], $n)) { return $false }
            $q = $n.Parent
            while ($q) { if ($q -is [System.Management.Automation.Language.AttributeAst]) { return $false }; $q = $q.Parent }
            $true
        }, $true)
    foreach ($n in $named) {
        $unparsed.Add([pscustomobject]@{ File = $FileName; Line = $n.Extent.StartLineNumber; Expression = (($n.Extent.Text -replace '\s+', ' ').Trim()); Reason = 'an entry point named outside a call, so the call it makes is out of the parser''s sight' })
    }
    foreach ($site in $sites) {
        $name = [string]$site.GetCommandName()
        # The entry points' own bodies pass on what they were given; their callers are what is read.
        $inside = $false; $p = $site.Parent
        while ($p) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $entry.Contains($p.Name)) { $inside = $true; break }; $p = $p.Parent }
        if ($inside) { continue }
        $spec = $entry[$name]
        $bound = Get-GraphBoundArgument -Command $site -Switch @($Switches[$name]) -Known @($spec.Uri, $spec.Api, $spec.Method | Where-Object { $_ })
        $note = {
            param([System.Management.Automation.Language.Ast] $At, [string] $Why)
            $unparsed.Add([pscustomobject]@{ File = $FileName; Line = $At.Extent.StartLineNumber; Expression = (($At.Extent.Text -replace '\s+', ' ').Trim()); Reason = $Why })
        }
        if ($bound.Loose) { & $note $site 'arguments passed by splatting or by position'; continue }
        if (-not $bound.Bound.ContainsKey($spec.Uri)) { & $note $site "no -$($spec.Uri)"; continue }
        if (-not $spec.Api -or -not $bound.Bound.ContainsKey($spec.Api)) { & $note $site 'no pinned -ApiVersion'; continue }
        $uriAst = $bound.Bound[$spec.Uri]; $apiAst = $bound.Bound[$spec.Api]
        $methodAst = $(if ($spec.Method -and $bound.Bound.ContainsKey($spec.Method)) { $bound.Bound[$spec.Method] })
        # One answer for each place the call can be reached from: a closure's call that cannot be followed is
        # listed by itself, and the closure's other calls still count.
        foreach ($env in (Get-GraphEnvironment -Ast $site -FileAst $FileAst)) {
            $before = $reads.Count
            try {
                $methods = @(if ($methodAst) { Invoke-GraphEval -Ast $methodAst -Env $env } else { 'GET' })
                foreach ($api in @(Invoke-GraphEval -Ast $apiAst -Env $env)) {
                    if ($api -notin 'v1.0', 'beta') { throw (Get-GraphUnparsedError -Ast $apiAst -Reason "version '$api'") }
                    foreach ($uri in @(Invoke-GraphEval -Ast $uriAst -Env $env)) {
                        foreach ($method in $methods) {
                            $method = $method.ToUpperInvariant()
                            if ($uri.Trim() -eq '$batch') {
                                # A batch built by hand: the requests are hashtables with a url and a method in the
                                # same closure as the call.
                                $scope = @(Get-GraphEnclosingScriptBlock $site)[0]
                                $inner = @($scope.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] -and @($n.KeyValuePairs | Where-Object { [string]$_.Item1.Extent.Text -in 'url', 'method' }).Count -eq 2 }, $true))
                                if (-not $inner.Count) { throw (Get-GraphUnparsedError -Ast $uriAst -Reason 'a batch whose requests the parser cannot find') }
                                foreach ($h in $inner) {
                                    $u = @($h.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'url' })[0].Item2
                                    $m = @($h.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'method' })[0].Item2
                                    foreach ($mm in @(Invoke-GraphEval -Ast $m -Env $env)) {
                                        foreach ($uu in @(Invoke-GraphEval -Ast $u -Env $env)) {
                                            $r = ConvertTo-GraphRead -Template $uu
                                            if ($r.Dynamic) { throw (Get-GraphUnparsedError -Ast $u -Reason 'a $select or $expand built at run time') }
                                            $reads.Add([pscustomobject]@{ Version = $api; Method = $mm.ToUpperInvariant(); Path = $r.Path; Select = $r.Select; Expand = $r.Expand; File = $FileName })
                                        }
                                    }
                                }
                                continue
                            }
                            $r = ConvertTo-GraphRead -Template $uri
                            if ($r.Dynamic) { throw (Get-GraphUnparsedError -Ast $uriAst -Reason 'a $select or $expand built at run time') }
                            $reads.Add([pscustomobject]@{ Version = $api; Method = $method; Path = $r.Path; Select = $r.Select; Expand = $r.Expand; File = $FileName })
                        }
                    }
                }
                if ($reads.Count -eq $before) { throw (Get-GraphUnparsedError -Ast $uriAst -Reason 'no address') }
            }
            catch {
                if (-not $_.Exception.Data['GraphUnparsed']) { throw }
                if ($reads.Count -gt $before) { $reads.RemoveRange($before, $reads.Count - $before) }
                $unparsed.Add([pscustomobject]@{ File = $FileName; Line = [int]$_.Exception.Data['Line']; Expression = (([string]$_.Exception.Data['Expression'] -replace '\s+', ' ').Trim()); Reason = $_.Exception.Message })
            }
        }
    }
    @{ Reads = $reads; Unparsed = $unparsed }
}

function Get-GraphInventory {
    <#
    .SYNOPSIS
        Every Graph read in the module's code, as the document upkeep/graph-inventory.json holds, and what stops it.
    .DESCRIPTION
        Returns @{ Document; Problems }. Problems lists each call the parser could not follow that the rules file does
        not name, and each rule that no longer matches a call; build.ps1 -Task GraphInventory fails on any.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $ModuleRoot, [Parameter(Mandatory)] [string] $RulesPath)

    $rules = Get-Content -Raw -LiteralPath $RulesPath | ConvertFrom-Json -AsHashtable
    $files = @(Get-ChildItem -LiteralPath $ModuleRoot -Recurse -File -Include '*.ps1', '*.psm1' | Sort-Object { $_.FullName.Substring($ModuleRoot.Length) } )
    $parsed = foreach ($f in $files) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "$($f.Name) does not parse: $($errors[0].Message)" }
        @{ Name = $f.Name; Ast = $ast }
    }
    # Which parameters of each entry point are switches, from the module's own definitions.
    $switches = @{}
    foreach ($pf in $parsed) {
        foreach ($fn in $pf.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $script:GraphEntryPoint.Contains($n.Name) }, $true)) {
            $switches[$fn.Name] = @(Get-GraphParameter $fn.Body | Where-Object { $_.StaticType -eq [System.Management.Automation.SwitchParameter] } | ForEach-Object { $_.Name.VariablePath.UserPath })
        }
    }
    $reads = [System.Collections.Generic.List[object]]::new()
    $unparsed = [System.Collections.Generic.List[object]]::new()
    foreach ($pf in $parsed) {
        $found = Get-GraphCallSite -FileAst $pf.Ast -FileName $pf.Name -Switches $switches
        $reads.AddRange([object[]]@($found.Reads)); $unparsed.AddRange([object[]]@($found.Unparsed))
    }

    $problems = [System.Collections.Generic.List[string]]::new()
    $listed = @($rules['unparsed'])
    $used = @{}
    $seen = @{}
    $kept = [System.Collections.Generic.List[object]]::new()
    foreach ($u in $unparsed) {
        $key = "$($u.File)|$($u.Expression)"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $rule = @($listed | Where-Object { $_ -and "$($_['file'])|$((([string]$_['expression']) -replace '\s+', ' ').Trim())" -eq $key })
        if (-not $rule.Count) { $problems.Add("$($u.File): the parser cannot follow $($u.Expression) on line $($u.Line) ($($u.Reason)). Make the address one it can read, or list it with the reason in upkeep/graph-inventory-rules.json."); continue }
        $used[$key] = $true
        if (-not [string]$rule[0]['reason']) { $problems.Add("$($u.File): the rule for $($u.Expression) gives no reason.") }
        $kept.Add([ordered]@{ file = $u.File; expression = $u.Expression; reason = [string]$rule[0]['reason'] })
        foreach ($c in @($rule[0]['reads'])) {
            if (-not $c) { continue }
            $r = ConvertTo-GraphRead -Template ([string]$c['path'])
            $reads.Add([pscustomobject]@{ Version = [string]$c['version']; Method = $(if ($c['method']) { ([string]$c['method']).ToUpperInvariant() } else { 'GET' }); Path = $r.Path; Select = @($c['select'] | Where-Object { $_ }); Expand = @($c['expand'] | Where-Object { $_ }); File = $u.File })
        }
    }
    foreach ($rule in $listed) {
        if (-not $rule) { continue }
        $key = "$($rule['file'])|$((([string]$rule['expression']) -replace '\s+', ' ').Trim())"
        if (-not $used.ContainsKey($key)) { $problems.Add("upkeep/graph-inventory-rules.json lists $($rule['file']): $($rule['expression']), which is no longer a call the parser cannot follow. Take the rule out.") }
    }

    $ordinal = [System.StringComparer]::Ordinal
    $grouped = [System.Collections.Specialized.OrderedDictionary]::new($ordinal)
    foreach ($r in ($reads | Sort-Object -Property @{ Expression = { $_.Path }; Ascending = $true }, Version, Method -CaseSensitive)) {
        $key = "$($r.Path)|$($r.Version)|$($r.Method)"
        if (-not $grouped.Contains($key)) { $grouped[$key] = @{ Version = $r.Version; Method = $r.Method; Path = $r.Path; Select = [System.Collections.Generic.SortedSet[string]]::new($ordinal); Expand = [System.Collections.Generic.SortedSet[string]]::new($ordinal); Files = [System.Collections.Generic.SortedSet[string]]::new($ordinal) } }
        $g = $grouped[$key]
        foreach ($s in $r.Select) { [void]$g.Select.Add($s) }
        foreach ($s in $r.Expand) { [void]$g.Expand.Add($s) }
        [void]$g.Files.Add($r.File)
    }
    $keys = [string[]]@($grouped.Keys)
    [System.Array]::Sort($keys, $ordinal)
    $calls = foreach ($k in $keys) {
        $g = $grouped[$k]
        [ordered]@{ path = $g.Path; version = $g.Version; method = $g.Method; select = @($g.Select); expand = @($g.Expand); files = @($g.Files) }
    }
    $doc = [ordered]@{
        description = 'Generated by build.ps1 -Task GraphInventory from the module''s code: every Microsoft Graph read, with its version, method, path and $select. Do not edit by hand; the calls the parser cannot follow are listed with their reasons in graph-inventory-rules.json.'
        reads       = @($calls)
        unparsed    = @($kept | Sort-Object { "$($_.file)|$($_.expression)" } -CaseSensitive)
    }
    @{ Document = $doc; Problems = @($problems) }
}

function ConvertTo-GraphInventoryJson {
    # The text upkeep/graph-inventory.json holds: line feeds whatever the platform, and a newline at the end.
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Document)
    ((ConvertTo-Json -InputObject $Document -Depth 8) -replace "`r`n", "`n") + "`n"
}

function ConvertTo-GraphTypeName {
    # 'Collection(graph.user)' as @{ Name = 'microsoft.graph.user'; Collection = $true }, with an alias put back to
    # its namespace.
    param([string] $Type, [System.Collections.IDictionary] $Alias)
    $collection = $false
    if ($Type -match '^Collection\((.*)\)$') { $Type = $Matches[1]; $collection = $true }
    $dot = $Type.LastIndexOf('.')
    if ($dot -gt 0) {
        $ns = $Type.Substring(0, $dot)
        if ($Alias.ContainsKey($ns)) { $Type = $Alias[$ns] + $Type.Substring($dot) }
    }
    @{ Name = $Type; Collection = $collection }
}

function Read-GraphSchema {
    <#
    .SYNOPSIS
        The parts of one of Microsoft's Graph CSDL files the inventory check needs, read a node at a time.
    .DESCRIPTION
        Entity and complex types with their base type, properties and navigation properties; the entity sets and
        singletons; bound functions and actions; and every Deprecated revision (Org.OData.Core.V1.Revisions) with
        its date, removal date and description, by target (a type, Type/member or Container/member). The file is
        never loaded whole: the beta schema is near 18 MB.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.IgnoreWhitespace = $true; $settings.IgnoreComments = $true
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    # Names in a schema are case-sensitive, as Graph's addresses are: users/microsoft.graph.AgentUser is not agentUser.
    $exact = { [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal) }
    $raw = @{ Types = (& $exact); Sets = (& $exact); Singletons = (& $exact); Ops = (& $exact); Deprecated = (& $exact); Container = ''; Alias = (& $exact) }
    $pendingTypes = [System.Collections.Generic.List[object]]::new()
    $ns = ''; $type = $null; $member = $null; $op = $null; $target = $null
    $revision = $null; $inRevisions = $false; $kindNext = $false
    $reader = [System.Xml.XmlReader]::Create($Path, $settings)
    try {
        while ($reader.Read()) {
            if ($reader.NodeType -eq [System.Xml.XmlNodeType]::EndElement) {
                switch ($reader.LocalName) {
                    { $_ -in 'EntityType', 'ComplexType' } { $type = $null; $member = $null }
                    { $_ -in 'Property', 'NavigationProperty' } { $member = $null }
                    { $_ -in 'Function', 'Action' } { $op = $null }
                    'Annotations' { $target = $null }
                    'Annotation' { $inRevisions = $false }
                    'Record' {
                        if ($revision -and $revision.Kind -match 'Deprecated$' -and $revision.Target) { $raw.Deprecated[$revision.Target] = $revision }
                        $revision = $null
                    }
                }
                continue
            }
            if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $empty = $reader.IsEmptyElement
            switch ($reader.LocalName) {
                'Schema' {
                    $ns = $reader.GetAttribute('Namespace')
                    $al = $reader.GetAttribute('Alias')
                    if ($al) { $raw.Alias[$al] = $ns }
                }
                { $_ -in 'EntityType', 'ComplexType' } {
                    $t = @{ Name = "$ns.$($reader.GetAttribute('Name'))"; Base = $reader.GetAttribute('BaseType'); Members = (& $exact) }
                    $raw.Types[$t.Name] = $t; $pendingTypes.Add($t)
                    if (-not $empty) { $type = $t }
                }
                { $_ -in 'Property', 'NavigationProperty' } {
                    if ($type) {
                        $name = $reader.GetAttribute('Name')
                        $type.Members[$name] = $reader.GetAttribute('Type')
                        if (-not $empty) { $member = "$($type.Name)/$name" }
                    }
                }
                'EntityContainer' { $raw.Container = "$ns.$($reader.GetAttribute('Name'))" }
                'EntitySet' { $raw.Sets[$reader.GetAttribute('Name')] = $reader.GetAttribute('EntityType') }
                'Singleton' { $raw.Singletons[$reader.GetAttribute('Name')] = $reader.GetAttribute('Type') }
                { $_ -in 'Function', 'Action' } {
                    if ($reader.GetAttribute('IsBound') -eq 'true' -and -not $empty) {
                        $op = @{ Name = $reader.GetAttribute('Name'); Binding = $null; Returns = $null }
                        if (-not $raw.Ops.ContainsKey($op.Name)) { $raw.Ops[$op.Name] = [System.Collections.Generic.List[object]]::new() }
                        $raw.Ops[$op.Name].Add($op)
                    }
                }
                'Parameter' { if ($op -and -not $op.Binding) { $op.Binding = $reader.GetAttribute('Type') } }
                'ReturnType' { if ($op) { $op.Returns = $reader.GetAttribute('Type') } }
                'Annotations' { if (-not $empty) { $target = $reader.GetAttribute('Target') } }
                'Annotation' {
                    if ($reader.GetAttribute('Term') -eq 'Org.OData.Core.V1.Revisions' -and -not $empty) {
                        $inRevisions = $true
                        $script:GraphRevisionTarget = $(if ($target) { $target } elseif ($member) { $member } elseif ($type) { $type.Name } else { $null })
                    }
                }
                'Record' { if ($inRevisions) { $revision = @{ Target = $script:GraphRevisionTarget; Kind = ''; Date = ''; RemovalDate = ''; Description = '' } } }
                'PropertyValue' {
                    if ($revision) {
                        $kindNext = $false
                        switch ($reader.GetAttribute('Property')) {
                            'Date' { $revision.Date = [string]$reader.GetAttribute('Date') }
                            'RemovalDate' { $revision.RemovalDate = [string]$reader.GetAttribute('Date') }
                            'Description' { $revision.Description = [string]$reader.GetAttribute('String') }
                            'Kind' { $e = $reader.GetAttribute('EnumMember'); if ($e) { $revision.Kind = $e } elseif (-not $empty) { $kindNext = $true } }
                        }
                    }
                }
                'EnumMember' { if ($revision -and $kindNext) { $revision.Kind = $reader.ReadElementContentAsString(); $kindNext = $false } }
            }
        }
    }
    finally { $reader.Dispose() }

    # Names as the namespace spells them, whatever alias the file used.
    $norm = { param([string] $t) if ($t) { ConvertTo-GraphTypeName -Type $t -Alias $raw.Alias } }
    foreach ($t in $pendingTypes) {
        if ($t.Base) { $t.Base = (& $norm $t.Base).Name }
        foreach ($m in @($t.Members.get_Keys())) { $t.Members[$m] = & $norm $t.Members[$m] }
    }
    foreach ($k in @($raw.Sets.get_Keys())) { $raw.Sets[$k] = (& $norm $raw.Sets[$k]).Name }
    foreach ($k in @($raw.Singletons.get_Keys())) { $raw.Singletons[$k] = (& $norm $raw.Singletons[$k]).Name }
    foreach ($list in $raw.Ops.get_Values()) { foreach ($o in $list) { $o.Binding = & $norm $o.Binding; $o.Returns = & $norm $o.Returns } }
    $deprecated = & $exact
    foreach ($k in $raw.Deprecated.get_Keys()) {
        $slash = $k.IndexOf('/')
        $key = $(if ($slash -gt 0) { (& $norm $k.Substring(0, $slash)).Name + $k.Substring($slash) } else { (& $norm $k).Name })
        $deprecated[$key] = $raw.Deprecated[$k]
    }
    $raw.Deprecated = $deprecated
    $raw
}

function Get-GraphMember {
    # A property or navigation property of a type or of one of its base types: @{ Declared; Type }, or nothing.
    param([hashtable] $Schema, [string] $Type, [string] $Name)
    $t = $Type; $guard = 0
    while ($t -and $Schema.Types.ContainsKey($t) -and $guard++ -lt 32) {
        $def = $Schema.Types[$t]
        if ($def.Members.ContainsKey($Name)) { return @{ Declared = $t; Type = $def.Members[$Name] } }
        $t = $def.Base
    }
    $null
}

function Test-GraphTypeIs {
    # Whether $Type is $Base or derives from it.
    param([hashtable] $Schema, [string] $Type, [string] $Base)
    $t = $Type; $guard = 0
    while ($t -and $guard++ -lt 32) {
        if ($t -eq $Base) { return $true }
        if (-not $Schema.Types.ContainsKey($t)) { return $false }
        $t = $Schema.Types[$t].Base
    }
    $false
}

function Find-GraphDerivedMember {
    # A property that only a type derived from $Type has ($select=displayName on directoryObject members).
    param([hashtable] $Schema, [string] $Type, [string] $Name)
    foreach ($t in $Schema.Types.get_Values()) {
        if ($t.Members.ContainsKey($Name) -and (Test-GraphTypeIs -Schema $Schema -Type $t.Name -Base $Type)) { return @{ Declared = $t.Name; Type = $t.Members[$Name] } }
    }
    $null
}

function Resolve-GraphRead {
    <#
    .SYNOPSIS
        One read of the inventory against one schema: whether its path resolves, which of its $select and $expand
        properties the schema lacks, and every schema element it touches, for the deprecation notices.
    .DESCRIPTION
        Returns @{ Missing (why the path does not resolve, or empty); Partial (the path ends in a segment the schema
        cannot name, such as an id on something that is not a collection, so the rest is not checked); MissingSelect;
        Touched }.
    #>
    param([hashtable] $Schema, [string] $Path, [string[]] $Select = @(), [string[]] $Expand = @())
    $touched = [System.Collections.Generic.List[string]]::new()
    $result = @{ Missing = ''; Partial = $false; MissingSelect = @(); Touched = $touched }
    $segments = @($Path -split '/')
    $first = $segments[0]; $keyed = $first.EndsWith('(...)'); $first = $first -replace '\(\.\.\.\)$', ''
    if ($Schema.Sets.ContainsKey($first)) { $cur = $Schema.Sets[$first]; $coll = -not $keyed }
    elseif ($Schema.Singletons.ContainsKey($first)) { $cur = $Schema.Singletons[$first]; $coll = $false }
    else { $result.Missing = "no entity set or singleton named $first"; return $result }
    $touched.Add("$($Schema.Container)/$first"); $touched.Add($cur)
    for ($i = 1; $i -lt $segments.Count; $i++) {
        $s = $segments[$i]
        if ($s -eq '{id}') {
            if ($coll) { $coll = $false; continue }
            $result.Partial = $true; return $result
        }
        $call = $s.EndsWith('(...)'); $name = $s -replace '\(\.\.\.\)$', ''
        if (-not $call -and $name.Contains('.') -and $Schema.Types.ContainsKey($name)) { $cur = $name; $touched.Add($cur); continue }
        if (-not $call) {
            $m = Get-GraphMember -Schema $Schema -Type $cur -Name $name
            if ($m) { $touched.Add("$($m.Declared)/$name"); $cur = $m.Type.Name; $coll = $m.Type.Collection; $touched.Add($cur); continue }
        }
        $short = $name.Substring($name.LastIndexOf('.') + 1)
        $op = $null
        if ($Schema.Ops.ContainsKey($short)) {
            $op = $Schema.Ops[$short] | Where-Object { $_.Binding -and $_.Binding.Collection -eq $coll -and (Test-GraphTypeIs -Schema $Schema -Type $cur -Base $_.Binding.Name) } | Select-Object -First 1
        }
        if ($op) {
            if (-not $op.Returns) { if ($i -lt $segments.Count - 1) { $result.Partial = $true }; return $result }
            $cur = $op.Returns.Name; $coll = $op.Returns.Collection; $touched.Add($cur); continue
        }
        # A key written out, as localizations/default. A name with a dot in it is a type or a function, never a key.
        if ($coll -and -not $call -and -not $name.Contains('.')) { $coll = $false; continue }
        $result.Missing = "$cur has no $name"
        return $result
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @($Select)) {
        $m = Get-GraphMember -Schema $Schema -Type $cur -Name $p
        if (-not $m) { $m = Find-GraphDerivedMember -Schema $Schema -Type $cur -Name $p }
        if ($m) { $touched.Add("$($m.Declared)/$p") } else { $missing.Add($p) }
    }
    foreach ($x in @($Expand)) {
        $open = $x.IndexOf('(')
        $nav = $(if ($open -gt 0) { $x.Substring(0, $open) } else { $x })
        $m = Get-GraphMember -Schema $Schema -Type $cur -Name $nav
        if (-not $m) { $m = Find-GraphDerivedMember -Schema $Schema -Type $cur -Name $nav }
        if (-not $m) { $missing.Add($nav); continue }
        $touched.Add("$($m.Declared)/$nav"); $touched.Add($m.Type.Name)
        if ($open -gt 0 -and $x -match '\$select=([^;)]*)') {
            foreach ($p in ($Matches[1] -split ',')) {
                $p = $p.Trim(); if (-not $p) { continue }
                $mm = Get-GraphMember -Schema $Schema -Type $m.Type.Name -Name $p
                if (-not $mm) { $mm = Find-GraphDerivedMember -Schema $Schema -Type $m.Type.Name -Name $p }
                if ($mm) { $touched.Add("$($mm.Declared)/$p") } else { $missing.Add("$nav/$p") }
            }
        }
    }
    $result.MissingSelect = @($missing)
    $result
}

function Test-GraphInventorySchema {
    <#
    .SYNOPSIS
        Every read of the inventory against Microsoft's published schema: @{ Findings; Notes }.
    .DESCRIPTION
        A finding for a path the schema of its version lacks, a $select or $expand property it lacks, any element
        the read touches that the schema marks Deprecated (with the dates), and a beta read that resolves whole in
        v1.0 with every property it selects. A note, which needs no action, for a beta read that resolves in v1.0
        but selects nothing, so whether v1.0 has what it reads is not known. The rules file turns two kinds into
        notes, each with its reason: betaKept (a beta read that stays on beta) and accepted (a read whose findings
        are known and stand, as a fallback the code tries only when the first form is refused).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Inventory,
        [Parameter(Mandatory)] [hashtable] $V1,
        [Parameter(Mandatory)] [hashtable] $Beta,
        [System.Collections.IDictionary] $Rules = @{}
    )
    $findings = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    $warned = @{}
    $ruleFor = {
        param([string] $List, [string] $Version, [string] $Path)
        @($(if ($Rules.Contains($List)) { $Rules[$List] })) | Where-Object { $_ -and [string]$_['path'] -ceq $Path -and (-not $_['version'] -or [string]$_['version'] -eq $Version) } | Select-Object -First 1
    }
    foreach ($r in @($Inventory['reads'])) {
        $version = [string]$r['version']; $path = [string]$r['path']
        $select = @($r['select'] | Where-Object { $_ }); $expand = @($r['expand'] | Where-Object { $_ })
        $schema = $(if ($version -eq 'beta') { $Beta } else { $V1 })
        $where = "$($r['method']) $version/$path ($(@($r['files']) -join ', '))"
        $found = [System.Collections.Generic.List[string]]::new()
        $res = Resolve-GraphRead -Schema $schema -Path $path -Select $select -Expand $expand
        if ($res.Missing) { $found.Add("Graph $version has no $path`: $($res.Missing). Read by $where.") }
        else {
            foreach ($p in $res.MissingSelect) { $found.Add("Graph $version $path has no property $p, which the read selects or expands. Read by $where.") }
            foreach ($t in ($res.Touched | Select-Object -Unique)) {
                if (-not $schema.Deprecated.ContainsKey($t) -or $warned.ContainsKey("$version|$t")) { continue }
                $warned["$version|$t"] = $true
                $d = $schema.Deprecated[$t]
                $found.Add("Graph $version marks $t deprecated$(if ($d.Date) { " since $($d.Date)" })$(if ($d.RemovalDate) { ", to be removed on $($d.RemovalDate)" }). Read by $where.$(if ($d.Description) { " Microsoft says: $($d.Description)" })")
            }
            if ($version -eq 'beta' -and -not $res.Partial) {
                $inV1 = Resolve-GraphRead -Schema $V1 -Path $path -Select $select -Expand $expand
                if (-not ($inV1.Missing -or $inV1.Partial -or $inV1.MissingSelect.Count)) {
                    $kept = & $ruleFor 'betaKept' $version $path
                    if ($kept) { $notes.Add("beta/$path is in v1.0 too, and stays on beta: $($kept['reason'])") }
                    elseif (-not $select.Count) { $notes.Add("beta/$path is in v1.0 too, but the read selects no properties, so whether v1.0 has everything it reads is not known. Read by $where.") }
                    else { $found.Add("beta/$path is in Graph v1.0 now, with every property the read selects. Move it to v1.0, or say in graph-inventory-rules.json why it stays on beta. Read by $where.") }
                }
            }
        }
        if (-not $found.Count) { continue }
        $accepted = & $ruleFor 'accepted' $version $path
        if ($accepted) { foreach ($f in $found) { $notes.Add("Known, and stands ($($accepted['reason'])): $f") } }
        else { $findings.AddRange($found) }
    }
    @{ Findings = @($findings); Notes = @($notes) }
}
