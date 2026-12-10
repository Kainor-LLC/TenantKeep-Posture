# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The lists with a row per user, device, group, mailbox, site, service principal or app are read a row at a time
# (Read-PostureEvidenceRow, Find-PostureEvidenceRow, Read-PostureEvidenceJsonRow) by everything in the module: the
# fact providers, the report model, the charts, the inventory, the profile discovery, and the collectors when they
# read back what they wrote. Loaded whole, one of them was most of the report's memory on a large tenant (10 GB at
# 300,000 users). This test reads the source of every file in the module as a syntax tree and fails on a call that
# loads one of these lists whole, however the call names the file: a constant, a variable assigned one, a foreach
# over names, a path built with Join-Path, or a script block of the file's own that loads the name it is
# given. Scale.Tests.ps1 measures the result; this says where a regression is.
#
# What it does not follow: a name handed to a function of another file (only the module's own readers are known, in
# $script:Readers), a name taken from a table or a list by index, and a name made at run time from pieces. Those
# read as no name, so they never fail. Nor does a pipeline that streams and is then collected
# (@(Import-Csv ... | ForEach-Object { $_ }) keeps every row), or a command called by an alias (gc), which the
# analyzer's alias rule already refuses.
BeforeDiscovery {
    $module = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture'
    $script:Files = @(Get-ChildItem -LiteralPath $module -Recurse -File -Filter '*.ps1' | Sort-Object FullName | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force

    # The lists. Each has a row per user, device, group, mailbox, site, service principal or app (or per grant of an
    # app to a user, which is more), and each is written as its pages arrive, with a CSV beside the JSON.
    $script:LargeLists = @(
        '05-auth-registration', '05-per-user-mfa', '06-users', '06-users-guests', '06-guest-sponsors', '07-groups', '07-groups-dynamic-status', '08-entra-devices', '08-bitlocker-keys-by-device',
        '09-intune-managed-devices', '09-autopilot-devices', '09-intune-apps', '10-app-registrations', '10-app-registration-owners', '10-app-federated-credentials', '10-app-signin-activity',
        '10-oauth2-delegated-grants', '10-service-principals', '11-risky-users', 'def-01-devices', 'def-02-av-state',
        'exo-09-mailboxes', 'exo-10-cas-mailboxes', 'exo-12-remote-powershell-users', 'spo-sites', 'az-25-managed-identity-federated-credentials'
    )

    # The commands that read a file whole, and how each is told which file: the parameter, or the position of an
    # argument given without one, and the switches it takes (which take no argument). Get-Content and Import-Csv
    # stream when the next command of their pipeline handles a row at a time; Get-Content -Raw never does.
    $script:BaseLoaders = @{
        'Read-PostureEvidenceFile' = @{ Parameter = @('Name'); Position = 1; Switch = @(); Streams = $false }
        'Get-Content'              = @{ Parameter = @('LiteralPath', 'Path', 'PSPath', 'LP'); Position = 0; Switch = @('Raw', 'Force', 'Wait', 'AsByteStream'); Streams = $true }
        'Import-Csv'               = @{ Parameter = @('LiteralPath', 'Path', 'PSPath', 'LP'); Position = 0; Switch = @('UseCulture'); Streams = $true }
    }
    # [System.IO.File]'s methods that read a file whole; the first argument is the path. ReadLines reads a line at a
    # time, but is counted as a load: the scan cannot tell a foreach over it from a list made of it. And a reader's
    # ReadToEnd, whose path is in the expression that opens the reader.
    $script:FileMethods = @('ReadAllText', 'ReadAllLines', 'ReadAllBytes', 'ReadAllTextAsync', 'ReadAllLinesAsync', 'ReadAllBytesAsync', 'ReadLines')
    $script:ReaderMethods = @('ReadToEnd', 'ReadToEndAsync')
    # The module's functions that read a file named by a parameter that takes an evidence name (-Name, -List,
    # -ListName). A new one fails 'knows every reader' below until it is listed here: as a loader, which reads the
    # file whole and is then held to the rule wherever it is called, or as a reader that does not, with the reason.
    # What happens inside a reader that does not load is its own business, and is not held to the rule.
    $script:NameParameter = @('Name', 'List', 'ListName')
    $script:Readers = [ordered]@{
        'Read-PostureEvidenceFile'    = @{ Loads = $true; Why = 'parses the whole JSON' }
        'Read-PostureEvidenceRow'     = @{ Loads = $false; Why = 'a row at a time from the CSV; through the cached JSON only for a file with no CSV, which every collector stream writes' }
        'Find-PostureEvidenceRow'     = @{ Loads = $false; Why = 'a row at a time from the CSV, keeping the rows asked for; through the cached JSON only for a file with no CSV' }
        'Read-PostureEvidenceJsonRow' = @{ Loads = $false; Why = 'a row at a time from the JSON; whole only when another reader already holds it in the evidence cache, or while the property contract test records the reads' }
        'Get-PostureAdminRow'         = @{ Loads = $false; Why = 'reads the small admins file whole, and the full list a row at a time only when there is no admins file' }
        'Get-PostureListCursor'       = @{ Loads = $false; Why = 'reads the cursor a stopped list read left, not the list' }
        'Get-PostureAppManifest'      = @{ Loads = $false; Why = 'reads the module''s app manifests, not evidence' }
    }
    # Whole reads of a large list that are allowed, each with its reason: 'file|name' = reason. None today.
    $script:Allowed = @{}

    # The syntax tree's node types, by short name.
    $script:Ast = @{}
    foreach ($pair in @(@('Assignment', 'AssignmentStatementAst'), @('Command', 'CommandAst'), @('CommandExp', 'CommandExpressionAst'), @('Parameter', 'CommandParameterAst'), @('Constant', 'StringConstantExpressionAst'), @('Expandable', 'ExpandableStringExpressionAst'), @('Variable', 'VariableExpressionAst'), @('ArrayLit', 'ArrayLiteralAst'), @('ArrayExp', 'ArrayExpressionAst'), @('SubExp', 'SubExpressionAst'), @('Paren', 'ParenExpressionAst'), @('Pipeline', 'PipelineAst'), @('Binary', 'BinaryExpressionAst'), @('Convert', 'ConvertExpressionAst'), @('Block', 'ScriptBlockExpressionAst'), @('Function', 'FunctionDefinitionAst'), @('Type', 'TypeExpressionAst'))) { $script:Ast[$pair[0]] = "System.Management.Automation.Language.$($pair[1])" -as [type] }

    function Get-VariableKey([System.Management.Automation.Language.VariableExpressionAst] $Node) { $Node.VariablePath.UserPath -replace '^(script|local|global|private):', '' }

    # A command's arguments by parameter: each named one, and the ones given by position in order.
    function Get-CommandArgument {
        param([System.Management.Automation.Language.CommandAst] $Command, [string[]] $Switch)
        $named = @{}; $positional = [System.Collections.Generic.List[object]]::new()
        $elements = @($Command.CommandElements)
        for ($i = 1; $i -lt $elements.Count; $i++) {
            $e = $elements[$i]
            if ($e -is $script:Ast.Parameter) {
                if ($e.Argument) { $named[$e.ParameterName] = $e.Argument }
                elseif ($e.ParameterName -notin $Switch -and $i + 1 -lt $elements.Count -and $elements[$i + 1] -isnot $script:Ast.Parameter) { $named[$e.ParameterName] = $elements[$i + 1]; $i++ }
                else { $named[$e.ParameterName] = $null }
            }
            else { $positional.Add($e) }
        }
        @{ Named = $named; Positional = $positional.ToArray() }
    }

    # The syntax tree of a file, with what its variables are assigned (an assignment, or the list a foreach walks)
    # and the variables that hold a script block.
    function Get-ParsedFile {
        param([string] $Path, [string] $Text)
        $tokens = $null; $errors = $null
        $ast = $(if ($Text) { [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$errors) } else { [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors) })
        $assigned = @{}
        $add = { param([string] $k, $v) if (-not $assigned.ContainsKey($k)) { $assigned[$k] = [System.Collections.Generic.List[object]]::new() }; $assigned[$k].Add($v) }
        foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            $left = $a.Left; if ($left -is $script:Ast.Convert) { $left = $left.Child }
            if ($left -is $script:Ast.Variable) { & $add (Get-VariableKey $left) $a.Right }
        }
        foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)) { & $add (Get-VariableKey $f.Variable) $f.Condition }
        @{ Ast = $ast; Assigned = $assigned; Errors = @($errors) }
    }

    # The file names an expression can hold, as evidence names (the leaf, without .json, .csv or .part): its string
    # constants, a variable's assignments, the elements of a list, both sides of a join or a format, the paths of
    # Join-Path, and the variables inside an expandable string.
    function Get-NameValue {
        param($Node, [hashtable] $Assigned, [System.Collections.Generic.HashSet[string]] $Seen)
        if ($null -eq $Node) { return }
        $leaf = { param([string] $s) ($s -split '[\\/]')[-1] -replace '\.(json|csv)(\.part)?$', '' }
        if ($Node -is $script:Ast.Constant) { & $leaf $Node.Value; return }
        if ($Node -is $script:Ast.Expandable) {
            & $leaf $Node.Value
            foreach ($n in @($Node.NestedExpressions)) { Get-NameValue $n $Assigned $Seen }
            return
        }
        if ($Node -is $script:Ast.Variable) {
            $k = Get-VariableKey $Node
            if (-not $Seen.Add($k) -or -not $Assigned.ContainsKey($k)) { return }
            foreach ($r in $Assigned[$k]) { Get-NameValue $r $Assigned $Seen }
            return
        }
        if ($Node -is $script:Ast.ArrayLit) { foreach ($e in $Node.Elements) { Get-NameValue $e $Assigned $Seen }; return }
        if ($Node -is $script:Ast.Binary) { Get-NameValue $Node.Left $Assigned $Seen; Get-NameValue $Node.Right $Assigned $Seen; return }
        if ($Node -is $script:Ast.Convert) { Get-NameValue $Node.Child $Assigned $Seen; return }
        if ($Node -is $script:Ast.CommandExp) { Get-NameValue $Node.Expression $Assigned $Seen; return }
        if ($Node -is $script:Ast.Paren) { Get-NameValue $Node.Pipeline $Assigned $Seen; return }
        if ($Node -is $script:Ast.ArrayExp -or $Node -is $script:Ast.SubExp) { foreach ($s in $Node.SubExpression.Statements) { Get-NameValue $s $Assigned $Seen }; return }
        if ($Node -is $script:Ast.Pipeline) { foreach ($e in $Node.PipelineElements) { Get-NameValue $e $Assigned $Seen }; return }
        # A method call: its arguments ([IO.Path]::Combine), and what it is called on ([StreamReader]::new(...).ReadToEnd()).
        if ($Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            foreach ($e in @($Node.Arguments)) { Get-NameValue $e $Assigned $Seen }
            if ($Node.Expression -isnot $script:Ast.Type) { Get-NameValue $Node.Expression $Assigned $Seen }
            return
        }
        if ($Node -is $script:Ast.Command -and $Node.GetCommandName() -eq 'Join-Path') { foreach ($e in @($Node.CommandElements | Select-Object -Skip 1)) { if ($e -isnot $script:Ast.Parameter) { Get-NameValue $e $Assigned $Seen } } }
    }

    # The variables an expression takes its value from, through the file's assignments: how a name given to a
    # function or a script block as a parameter is followed to the file it reads. PowerShell's own $null, $true,
    # $false and $_ ($PSItem) are no variables of the file: '$null = ...' discards a value and is read nowhere, so
    # following $null would tie a read to every such statement in the file.
    $script:AutomaticVariables = @('null', 'true', 'false', '_', 'PSItem')
    function Get-NameSource {
        param($Node, [hashtable] $Assigned, [System.Collections.Generic.HashSet[string]] $Seen)
        if ($null -eq $Node) { return }
        foreach ($var in @($Node.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))) {
            $k = Get-VariableKey $var
            if ($k -in $script:AutomaticVariables -or -not $Seen.Add($k)) { continue }
            $k
            if ($Assigned.ContainsKey($k)) { foreach ($r in $Assigned[$k]) { Get-NameSource $r $Assigned $Seen } }
        }
    }

    # Whether a Get-Content or Import-Csv streams: first in its pipeline, and the next command takes a row at a time.
    function Test-Streamed {
        param([System.Management.Automation.Language.CommandAst] $Command)
        $pipe = $Command.Parent
        if ($pipe -isnot $script:Ast.Pipeline -or $pipe.PipelineElements.Count -lt 2 -or $pipe.PipelineElements[0] -ne $Command) { return $false }
        $next = $pipe.PipelineElements[1]
        if ($next -isnot $script:Ast.Command) { return $false }
        if ($next.GetCommandName() -in 'ForEach-Object', 'Where-Object', '%', '?') { return $true }
        # & { process { ... } }
        $first = $next.CommandElements[0]
        return $next.InvocationOperator -in 'Ampersand', 'Dot' -and $first -is $script:Ast.Block -and $null -ne $first.ScriptBlock.ProcessBlock
    }

    # Every call in a parsed file that reads a file whole: the line, how, the argument that names the file, and the
    # nearest function or script block holding the call. -Loader adds the module's whole readers to the base ones.
    function Find-WholeRead {
        param([hashtable] $Parsed, [hashtable] $Loader)
        $ast = $Parsed.Ast
        $out = [System.Collections.Generic.List[object]]::new()
        # The file's own loaders: a variable assigned a script block that reads whole the file one of its parameters names.
        $blockLoaders = @{}
        $direct = {
            param($Scope)
            foreach ($c in @($Scope.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))) {
                $name = $c.GetCommandName()
                if ($name -and $Loader.ContainsKey($name)) {
                    $rule = $Loader[$name]
                    $raw = $false
                    $a = Get-CommandArgument $c $rule.Switch
                    if ($a.Named.ContainsKey('Raw')) { $raw = $true }
                    if ($rule.Streams -and -not $raw -and (Test-Streamed $c)) { continue }
                    $arg = $null
                    foreach ($p in $rule.Parameter) { if ($a.Named.ContainsKey($p)) { $arg = $a.Named[$p]; break } }
                    if ($null -eq $arg -and $a.Positional.Count -gt $rule.Position) { $arg = $a.Positional[$rule.Position] }
                    [pscustomobject]@{ Node = $c; Line = $c.Extent.StartLineNumber; How = $name; Argument = $arg }
                }
                elseif ($c.InvocationOperator -eq 'Ampersand' -and $c.CommandElements[0] -is $script:Ast.Variable -and $blockLoaders.ContainsKey((Get-VariableKey $c.CommandElements[0]))) {
                    $a = Get-CommandArgument $c @()
                    [pscustomobject]@{ Node = $c; Line = $c.Extent.StartLineNumber; How = "& `$$(Get-VariableKey $c.CommandElements[0])"; Argument = $(if ($a.Positional.Count) { $a.Positional[0] } elseif ($a.Named.Count) { @($a.Named.Values)[0] }) }
                }
            }
            foreach ($m in @($Scope.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))) {
                if ($m.Static -and $m.Expression -is $script:Ast.Type -and $m.Expression.TypeName.FullName -match '^(System\.)?IO\.File$' -and $m.Member.Value -in $script:FileMethods) {
                    [pscustomobject]@{ Node = $m; Line = $m.Extent.StartLineNumber; How = "[IO.File]::$($m.Member.Value)"; Argument = @($m.Arguments)[0] }
                }
                elseif (-not $m.Static -and $m.Member.Value -in $script:ReaderMethods) {
                    [pscustomobject]@{ Node = $m; Line = $m.Extent.StartLineNumber; How = ".$($m.Member.Value)()"; Argument = $m.Expression }
                }
            }
        }
        # Script blocks that load what they are given, found until no more are (one may call another).
        do {
            $before = $blockLoaders.Count
            foreach ($a in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))) {
                if ($a.Left -isnot $script:Ast.Variable) { continue }
                $e = $a.Right
                if ($e -is $script:Ast.Pipeline) { if ($e.PipelineElements.Count -ne 1) { continue }; $e = $e.PipelineElements[0] }
                if ($e -isnot $script:Ast.CommandExp -or $e.Expression -isnot $script:Ast.Block) { continue }
                $block = $e.Expression.ScriptBlock
                $params = @($(if ($block.ParamBlock) { $block.ParamBlock.Parameters | ForEach-Object { Get-VariableKey $_.Name } }))
                if (-not $params.Count) { continue }
                foreach ($r in @(& $direct $block)) {
                    $from = @(Get-NameSource $r.Argument $Parsed.Assigned ([System.Collections.Generic.HashSet[string]]::new()))
                    if (@($from | Where-Object { $_ -in $params }).Count) { $blockLoaders[(Get-VariableKey $a.Left)] = $true }
                }
            }
        } while ($blockLoaders.Count -gt $before)
        foreach ($r in @(& $direct $ast)) {
            $names = @(Get-NameValue $r.Argument $Parsed.Assigned ([System.Collections.Generic.HashSet[string]]::new()) | Where-Object { $_ } | Sort-Object -Unique)
            $owner = $r.Node.Parent
            while ($owner -and $owner -isnot $script:Ast.Function) { $owner = $owner.Parent }
            $out.Add([pscustomobject]@{ Line = $r.Line; How = $r.How; Names = $names; Argument = $r.Argument; Function = $owner })
        }
        $out.ToArray()
    }

    # The module's functions that read a file one of their parameters names, and whether whole.
    function Find-NamedReader {
        param([hashtable[]] $Parsed, [hashtable] $Loader)
        foreach ($p in $Parsed) {
            foreach ($r in @(Find-WholeRead $p $Loader)) {
                if (-not $r.Function) { continue }
                $params = @(@($r.Function.Parameters) + @($(if ($r.Function.Body.ParamBlock) { $r.Function.Body.ParamBlock.Parameters })) | Where-Object { $_ } | ForEach-Object { Get-VariableKey $_.Name })
                $from = @(Get-NameSource $r.Argument $p.Assigned ([System.Collections.Generic.HashSet[string]]::new()))
                if (@($from | Where-Object { $_ -in $params -and $_ -in $script:NameParameter }).Count) { $r.Function.Name }
            }
        }
    }

    # The loaders: the base ones, and each of the module's readers listed as one, told by its -Name.
    $script:Loader = @{}
    foreach ($k in $script:BaseLoaders.Keys) { $script:Loader[$k] = $script:BaseLoaders[$k] }
    foreach ($k in $script:Readers.Keys) { if ($script:Readers[$k].Loads -and -not $script:Loader.ContainsKey($k)) { $script:Loader[$k] = @{ Parameter = @('Name'); Position = 1; Switch = @(); Streams = $false } } }
    $script:Parsed = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture') -Recurse -File -Filter '*.ps1')) { $script:Parsed[$f.FullName] = Get-ParsedFile -Path $f.FullName }
    # Readers of a row at a time hold a whole read inside (the JSON when there is no CSV); they are no loaders.
    $script:Found = @{}
    foreach ($path in $script:Parsed.Keys) {
        $script:Found[$path] = @(Find-WholeRead $script:Parsed[$path] $script:Loader | Where-Object {
                -not ($_.Function -and $script:Readers.Contains($_.Function.Name))
            })
    }
    $script:NamedReaders = @(Find-NamedReader @($script:Parsed.Values) $script:BaseLoaders | Sort-Object -Unique)
}

Describe 'Large lists are never loaded whole' {
    It 'scans every file of the module (<Count>), the readers and the collectors among them' -ForEach @(@{ Count = $script:Files.Count }) {
        $Count | Should -BeGreaterThan 150
        $names = @($script:Parsed.Keys | ForEach-Object { Split-Path -Leaf $_ })
        @($names | Where-Object { $_ -like 'Get-Posture*Fact.ps1' }).Count | Should -BeGreaterThan 15
        @($names | Where-Object { $_ -like 'Invoke-Posture*Collection.ps1' }).Count | Should -BeGreaterThan 11
        foreach ($expected in 'ConvertTo-PostureReportModel.ps1', 'ConvertTo-PostureReportHtml.ps1', 'ConvertTo-PostureReportMarkdown.ps1', 'Get-PostureChartData.ps1', 'Get-PostureInventory.ps1',
            'Get-PostureProfileDiscovery.ps1', 'Get-PostureRoleHolder.ps1', 'Get-PostureAdminRow.ps1', 'Get-PostureRegistrationTally.ps1', 'Get-PostureAdminToolRestriction.ps1',
            'Get-PostureServicePrincipalSummary.ps1', 'Get-PostureIdentityFact.ps1', 'Get-PostureGovernanceFact.ps1', 'Get-PostureOperationsFact.ps1', 'Get-PostureAzureFact.ps1',
            'Invoke-PostureEntraCollection.ps1', 'Invoke-PostureExchangeCollection.ps1', 'Invoke-PostureIntuneCollection.ps1', 'Invoke-PostureSharePointCollection.ps1', 'Invoke-PostureDefenderCollection.ps1') {
            $names | Should -Contain $expected
        }
        @($script:Parsed.Values | Where-Object { $_.Errors.Count }) | Should -BeNullOrEmpty -Because 'a file that does not parse is a file not scanned'
    }

    It 'finds the module''s own whole reads' {
        # Most read a small file whole, which is how small files are read: this says the scan sees them.
        @($script:Found.Values | ForEach-Object { $_ }).Count | Should -BeGreaterThan 300
    }

    It 'knows every reader of a file a parameter names' {
        @($script:NamedReaders | Where-Object { -not $script:Readers.Contains($_) }) | Should -BeNullOrEmpty -Because 'a function that reads the file it is given is listed in $script:Readers as a loader or as a reader of a row at a time'
        @($script:Readers.Keys | Where-Object { $_ -notin $script:NamedReaders }) | Should -BeNullOrEmpty -Because 'every reader listed is still in the module'
    }

    It 'knows a whole read when it sees one, however the file is named' {
        $scan = { param([string] $Text) @(Find-WholeRead (Get-ParsedFile -Path '' -Text $Text) $script:Loader | ForEach-Object { $_.Names } | Where-Object { $_ -in $script:LargeLists } | Sort-Object -Unique) }
        $load = '$load = { param([string] $Name) $p = Read-PostureEvidenceFile -Folder $Evidence -Name $Name; $p }' + "`n"
        & $scan ($load + '$users = & $load ''06-users''') | Should -Be '06-users'
        & $scan ($load + 'foreach ($n in ''07-groups'', ''spo-sites'') { $x = & $load $n }') | Should -Be @('07-groups', 'spo-sites')
        & $scan '$r = Read-PostureEvidenceFile -Folder $ev -Name ''05-auth-registration''' | Should -Be '05-auth-registration'
        & $scan '$r = Read-PostureEvidenceFile $ev ''10-service-principals''' | Should -Be '10-service-principals'
        & $scan '$name = ''10-service-principals''; $sps = Read-PostureEvidenceFile -Folder $ev -Name $name' | Should -Be '10-service-principals'
        & $scan '$x = Get-Content -Raw -LiteralPath (Join-Path $Folder ''06-users.json'') | ConvertFrom-Json' | Should -Be '06-users'
        & $scan '$x = Get-Content -Raw (Join-Path $Folder ''06-users.json'') | ForEach-Object { $_ }' | Should -Be '06-users' -Because '-Raw reads the whole file whatever comes next'
        & $scan '$rows = Import-Csv -LiteralPath (Join-Path $Folder ''exo-09-mailboxes.csv'')' | Should -Be 'exo-09-mailboxes'
        & $scan '$t = [System.IO.File]::ReadAllText("$Folder/def-01-devices.json")' | Should -Be 'def-01-devices'
        & $scan '$t = [IO.File]::ReadAllLines((Join-Path $Folder ''spo-sites.csv''))' | Should -Be 'spo-sites'
        & $scan '$t = [System.IO.File]::ReadAllText([System.IO.Path]::Combine($Evidence, ''06-users.json''))' | Should -Be '06-users' -Because 'a name inside a method call is followed'
        & $scan '$t = [System.IO.StreamReader]::new((Join-Path $Evidence ''06-users.csv'')).ReadToEnd()' | Should -Be '06-users'
        & $scan '$t = @([System.IO.File]::ReadLines((Join-Path $Evidence ''07-groups.csv'')))' | Should -Be '07-groups'
        & $scan '$t = [System.IO.File]::ReadAllTextAsync((Join-Path $Evidence ''spo-sites.json'')).Result' | Should -Be 'spo-sites'
        & $scan '$wrap = { param($N) & $load $N }' | Should -BeNullOrEmpty
        & $scan ($load + '$wrap = { param($N) & $load $N }' + "`n" + '$x = & $wrap ''08-entra-devices''') | Should -Be '08-entra-devices' -Because 'a block that hands its name to a loader is a loader'
        # And what is not a whole read of a large list.
        & $scan ($load + '$s = & $load ''06-users-summary''') | Should -BeNullOrEmpty -Because 'a summary is one small object'
        & $scan 'Read-PostureEvidenceRow -Folder $Evidence -Name ''06-users'' -OnRow { }' | Should -BeNullOrEmpty
        & $scan 'Read-PostureEvidenceJsonRow -Folder $Evidence -Name ''10-service-principals'' -OnRow { }' | Should -BeNullOrEmpty
        & $scan 'Import-Csv -LiteralPath (Join-Path $Folder ''06-users.csv'') | & { process { $_ } }' | Should -BeNullOrEmpty
        & $scan 'Get-Content -LiteralPath (Join-Path $Folder ''06-users.csv'') | ForEach-Object { $_ }' | Should -BeNullOrEmpty
    }

    It 'follows a name through the file''s assignments, and never through $null, $true, $false or $_' {
        # $null = ... is no assignment of a value anyone reads again, so a $null in the path of a read does not tie
        # the read to every $null = ... statement in the file, and $true, $false and $_ are no variables of the file.
        $text = @'
function Get-NotAReader {
    param([string] $Name, [string] $Folder)
    $null = Get-PostureAppManifest -Name $Name
    $true = $Name; $false = $Name; $_ = $Name; $PSItem = $Name
    $text = Get-Content -Raw -LiteralPath $(if ($Folder) { Join-Path $Folder 'small.json' } elseif ($true -or $false) { $_ } else { $null })
}
function Get-AReader {
    param([string] $Name, [string] $Folder)
    $null = Get-PostureAppManifest -Name 'app'
    $path = Join-Path $Folder "$Name.json"
    $text = Get-Content -Raw -LiteralPath $(if ($Folder) { $path } else { $null })
}
'@
        $parsed = Get-ParsedFile -Path '' -Text $text
        $parsed.Errors | Should -BeNullOrEmpty
        @(Find-NamedReader @($parsed) $script:BaseLoaders) | Should -Be @('Get-AReader') -Because 'the first reads no file its -Name names; the second does, with a $null beside it'
        $read = @(Find-WholeRead $parsed $script:BaseLoaders | Where-Object { $_.Function.Name -eq 'Get-NotAReader' })[0]
        $from = @(Get-NameSource $read.Argument $parsed.Assigned ([System.Collections.Generic.HashSet[string]]::new()))
        $from | Should -Contain 'Folder'
        $from | Should -Not -Contain 'Name'
        @($from | Where-Object { $_ -in 'null', 'true', 'false', '_', 'PSItem' }) | Should -BeNullOrEmpty
    }

    It '<Name> loads no large list whole' -ForEach $script:Files {
        $hits = @($script:Found[$Path] | ForEach-Object { $r = $_; foreach ($n in @($r.Names | Where-Object { $_ -in $script:LargeLists })) { if (-not $script:Allowed.ContainsKey("$Name|$n")) { "line $($r.Line): $($r.How) loads $n" } } })
        $hits | Should -BeNullOrEmpty -Because 'these lists have a row per user, device, group, mailbox, site or app: read them a row at a time (Read-PostureEvidenceRow, Read-PostureEvidenceJsonRow), or have the collector write a summary'
    }

    It 'allows only what it still finds, each with a reason' {
        foreach ($k in $script:Allowed.Keys) {
            [string]$script:Allowed[$k] | Should -Not -BeNullOrEmpty
            $file, $n = $k.Split('|', 2)
            $path = @($script:Parsed.Keys | Where-Object { (Split-Path -Leaf $_) -eq $file })[0]
            @($script:Found[$path] | Where-Object { $n -in $_.Names }) | Should -Not -BeNullOrEmpty -Because "$k is allowed and no longer read whole"
        }
    }
}

Describe 'Finding a few rows in a large list' {
    It 'returns the wanted rows by key from the CSV, with quoted commas, doubled quotes and line breaks intact' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'find'; New-Item -ItemType Directory -Path $dir | Out-Null
            $s = Open-PostureEvidenceStream -Folder $dir -Name 'people' -Csv -Confirm:$false
            Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = 'a1'; DisplayName = 'Smith, John'; Note = 'said "hello"'; Enabled = $true })
            Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = 'B2'; DisplayName = "Two`nlines"; Note = ''; Enabled = $false })
            foreach ($i in 1..300) { Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = "x$i"; DisplayName = "Filler $i"; Note = $null; Enabled = $true }) }
            $null = Close-PostureEvidenceStream -Stream $s -Quiet
            # The JSON twin goes, so the answer can only have come from the CSV.
            Remove-Item -LiteralPath (Join-Path $dir 'people.json')
            $found = Find-PostureEvidenceRow -Folder $dir -Name 'people' -Key 'Id' -Value 'A1', 'b2', 'missing'
            @($found.get_Keys() | Sort-Object) | Should -Be @('a1', 'B2') -Because 'keys match whatever their case, and keep the case the file has'
            $found['a1'].DisplayName | Should -Be 'Smith, John'
            $found['a1'].Note | Should -Be 'said "hello"'
            $found['a1'].Enabled | Should -Be 'True'
            $found['B2'].DisplayName | Should -Be "Two`nlines"
            @($found['a1'].PSObject.Properties.Name) | Should -Be @('Id', 'DisplayName', 'Note', 'Enabled')
            (Find-PostureEvidenceRow -Folder $dir -Name 'people' -Key 'Id' -Value @()).get_Count() | Should -Be 0
            (Find-PostureEvidenceRow -Folder $dir -Name 'people' -Key 'NoSuchColumn' -Value 'a1').get_Count() | Should -Be 0
            Find-PostureEvidenceRow -Folder $dir -Name 'absent' -Key 'Id' -Value 'a1' | Should -BeNullOrEmpty
        }
    }

    It 'hands every row to the row reader' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'rows'; New-Item -ItemType Directory -Path $dir | Out-Null
            $null = Write-PostureEvidence -Folder $dir -Name 'list' -InputObject @(1..25 | ForEach-Object { [ordered]@{ Id = $_; Name = "n$_" } }) -AsArray -Csv -Quiet
            $seen = [System.Collections.Generic.List[string]]::new()
            Read-PostureEvidenceRow -Folder $dir -Name 'list' -OnRow { param($row) $seen.Add([string]$row.Name) } | Should -BeTrue
            $seen.Count | Should -Be 25
            $seen[24] | Should -Be 'n25'
        }
    }
}

Describe 'Reading the JSON of a list a row at a time' {
    It 'hands on each row as the whole-file reader parses it, and keeps none of them' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'jsonrows'; New-Item -ItemType Directory -Path $dir | Out-Null
            # 2,500 rows, more than one batch; a property left out, one null, a date, a list, and a null row.
            $rows = @(1..2500 | ForEach-Object { if ($_ -eq 7) { $null } elseif ($_ % 2) { [ordered]@{ Id = "r$_"; Secrets = $_; Owner = $null; Made = '2026-10-24T00:00:00Z'; Tags = @('a', 'b') } } else { [ordered]@{ Id = "r$_"; Owner = 'x' } } })
            [System.IO.File]::WriteAllText((Join-Path $dir 'list.json'), (ConvertTo-Json -InputObject $rows -Depth 5))
            Clear-PostureEvidenceCache -Confirm:$false
            $seen = [System.Collections.Generic.List[object]]::new()
            Read-PostureEvidenceJsonRow -Folder $dir -Name 'list' -OnRow { param($row) $seen.Add($row) } | Should -BeTrue
            $seen.Count | Should -Be 2499 -Because 'a null row is no row, as the providers have always skipped it'
            # Assigned first: the reader returns the array wrapped, and a pipeline would see the wrapper as one row.
            $all = Read-PostureEvidenceFile -Folder $dir -Name 'list'
            $whole = @($all | Where-Object { $_ })
            for ($i = 0; $i -lt $whole.Count; $i += 97) { ConvertTo-Json -InputObject $seen[$i] -Depth 5 -Compress | Should -Be (ConvertTo-Json -InputObject $whole[$i] -Depth 5 -Compress) }
            $seen[0] | Should -BeOfType [System.Collections.IDictionary]
            $seen[0].Contains('Owner') | Should -BeTrue
            $seen[1].Contains('Secrets') | Should -BeFalse
            $seen[0]['Made'] | Should -BeOfType [datetime]
            Clear-PostureEvidenceCache -Confirm:$false
            $null = Read-PostureEvidenceJsonRow -Folder $dir -Name 'list' -OnRow { }
            @($script:PostureEvidenceCache.get_Keys() | Where-Object { $_ -like '*list.json*' }).Count | Should -Be 0 -Because 'a list read a row at a time is not kept'
        }
    }

    It 'reads an empty file, an empty list, a single object and a file with a byte order mark, and says when the file is not there' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'jsonshapes'; New-Item -ItemType Directory -Path $dir | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'blank.json') -Value ''
            Set-Content -LiteralPath (Join-Path $dir 'none.json') -Value '[]'
            [System.IO.File]::WriteAllText((Join-Path $dir 'one.json'), '{"Id":"only"}', [System.Text.UTF8Encoding]::new($true))
            $n = @{ c = 0 }
            foreach ($name in 'blank', 'none') { Read-PostureEvidenceJsonRow -Folder $dir -Name $name -OnRow { $n.c++ } | Should -BeTrue }
            $n.c | Should -Be 0
            $one = [System.Collections.Generic.List[object]]::new()
            Read-PostureEvidenceJsonRow -Folder $dir -Name 'one' -OnRow { param($r) $one.Add($r) } | Should -BeTrue
            $one.Count | Should -Be 1
            $one[0]['Id'] | Should -Be 'only'
            [System.IO.File]::WriteAllText((Join-Path $dir 'marked.json'), '[{"Id":"x"},{"Id":"y"}]', [System.Text.UTF8Encoding]::new($true))
            $marked = [System.Collections.Generic.List[string]]::new()
            Read-PostureEvidenceJsonRow -Folder $dir -Name 'marked' -OnRow { param($r) $marked.Add($r['Id']) } | Should -BeTrue
            @($marked) | Should -Be @('x', 'y') -Because 'a list written with a byte order mark reads as one without'
            Read-PostureEvidenceJsonRow -Folder $dir -Name 'absent' -OnRow { } | Should -BeFalse
        }
    }

    It 'reads the cached rows when another reader holds the file, so a change made there is seen' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'jsoncached'; New-Item -ItemType Directory -Path $dir | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $dir 'list.json'), '[{"Id":"a"},{"Id":"b"}]')
            Clear-PostureEvidenceCache -Confirm:$false
            $held = Read-PostureEvidenceFile -Folder $dir -Name 'list'
            $held[0]['Id'] = 'changed'
            $got = [System.Collections.Generic.List[string]]::new()
            $null = Read-PostureEvidenceJsonRow -Folder $dir -Name 'list' -OnRow { param($r) $got.Add($r['Id']) }
            @($got) | Should -Be @('changed', 'b')
            Clear-PostureEvidenceCache -Confirm:$false
        }
    }
}

Describe 'The service principal list, read once into a summary' {
    BeforeAll {
        # 2,000 of Microsoft's own applications that no check looks at by itself, and one of each kind that one does.
        $script:SpFolder = {
            param([string] $Name, [scriptblock] $Change = { })
            $dir = Join-Path $TestDrive $Name; New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $row = { param([string] $Id, [string] $AppId, [string] $Display) [ordered]@{ Id = $Id; AppId = $AppId; DisplayName = $Display; AccountEnabled = $true; AppOwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'; PreferredSingleSignOnMode = $null; AppRoleAssignmentRequired = $false; IsEnterpriseAppListed = $false; HomeTenantApp = $false; SamlCertExpiry = $null; Secrets = 0; Certs = 0; SigningCredentials = 0; OwnerCount = 0; CreatedDateTime = '2024-01-01T00:00:00Z' } }
            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($i in 1..2000) { $rows.Add((& $row "sp-$i" ('{0:x8}-0000-0000-0000-000000000000' -f $i) "Microsoft service $i")) }
            $tool = & $row 'sp-tool' '14d82eec-204b-4c2f-b7e8-296a70dab67e' 'Microsoft Graph Command Line Tools'; $tool.AppRoleAssignmentRequired = $true; $rows.Add($tool)
            $secret = & $row 'sp-secret' 'app-secret' 'Vendor sync'; $secret.Secrets = 1; $secret.AppOwnerOrganizationId = 'vendor-tenant'; $rows.Add($secret)
            $listed = & $row 'sp-crm' 'app-crm' 'Vendor CRM'; $listed.IsEnterpriseAppListed = $true; $listed.PreferredSingleSignOnMode = 'saml'; $listed.SamlCertExpiry = '2027-01-01T00:00:00Z'; $rows.Add($listed)
            $rows.Add((& $row 'sp-hr' 'app-hr' 'Workday to Entra provisioning'))
            & $Change $rows
            [System.IO.File]::WriteAllText((Join-Path $dir '10-service-principals.json'), (ConvertTo-Json -InputObject $rows.ToArray() -Depth 5))
            $dir
        }
    }

    It 'keeps only the rows a check looks at by itself, and what holds for every row' {
        $dir = & $script:SpFolder 'sp-summary'
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } {
            param($Dir)
            Clear-PostureEvidenceCache -Confirm:$false
            $s = Get-PostureServicePrincipalSummary -Evidence $Dir
            $s.count | Should -Be 2004
            @($s.toolsByAppId.get_Keys()) | Should -Be @('14d82eec-204b-4c2f-b7e8-296a70dab67e')
            @($s.withCredentials | ForEach-Object { $_['Id'] }) | Should -Be @('sp-secret')
            @($s.enterpriseApps | ForEach-Object { $_['Id'] }) | Should -Be @('sp-crm')
            @($s.samlWithExpiry | ForEach-Object { $_['Id'] }) | Should -Be @('sp-crm')
            @($s.hrConnectors | ForEach-Object { $_['Id'] }) | Should -Be @('sp-hr')
            foreach ($flag in 'credentialsCounted', 'credentialsKnown', 'ownerKnown', 'signingCounted', 'listedKnown', 'appIdKnown') { $s[$flag] | Should -BeTrue -Because $flag }
            @($script:PostureEvidenceCache.get_Keys() | Where-Object { $_ -like '*10-service-principals*' }).Count | Should -Be 0 -Because 'the list itself is not kept'
            Get-PostureServicePrincipalSummary -Evidence (Join-Path $Dir 'nowhere') | Should -BeNullOrEmpty -Because 'a list that was not collected has no summary'
        }
    }

    It 'keeps of a row only the properties its list is read for, and leaves out the ones the row does not have' {
        # The rest of a row is most of its memory: an enterprise application kept whole took four times as much.
        $dir = & $script:SpFolder 'sp-slim' { param($rows) foreach ($r in $rows) { $r['KeyDetail'] = 'no reader needs this' }; ($rows | Where-Object { $_.Id -eq 'sp-crm' }).Remove('OwnerCount') }
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } {
            param($Dir)
            Clear-PostureEvidenceCache -Confirm:$false
            $s = Get-PostureServicePrincipalSummary -Evidence $Dir
            $app = $s.enterpriseApps[0]
            @($app.get_Keys() | Sort-Object) | Should -Be @('AppOwnerOrganizationId', 'AppRoleAssignmentRequired', 'DisplayName', 'HomeTenantApp', 'Id', 'PreferredSingleSignOnMode', 'SamlCertExpiry')
            Test-PostureValuePresent $app 'OwnerCount' | Should -BeFalse -Because 'a property the row does not have is not there in what is kept'
            @($s.withCredentials[0].get_Keys() | Sort-Object) | Should -Be @('AppOwnerOrganizationId', 'Certs', 'DisplayName', 'Id', 'PreferredSingleSignOnMode', 'Secrets', 'SigningCredentials')
            Test-PostureValuePresent $s.withCredentials[0] 'PreferredSingleSignOnMode' | Should -BeTrue -Because 'a property that is there and null stays there'
            $s.withCredentials[0]['PreferredSingleSignOnMode'] | Should -BeNullOrEmpty
            @($s.samlWithExpiry[0].get_Keys() | Sort-Object) | Should -Be @('DisplayName', 'Id', 'SamlCertExpiry')
            @($s.openSso[0].get_Keys() | Sort-Object) | Should -Be @('DisplayName', 'Id')
            @($s.hrConnectors[0].get_Keys()) | Should -Be @('Id')
        }
    }

    It 'says when a row leaves out what a check judges on' {
        $dir = & $script:SpFolder 'sp-gaps' { param($rows) $rows[5].Remove('AppOwnerOrganizationId'); $rows[6].Remove('SigningCredentials'); $rows[7].Remove('AppId'); $rows[8].AccountEnabled = $null; $rows[9].Certs = $null }
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } {
            param($Dir)
            $s = Get-PostureServicePrincipalSummary -Evidence $Dir
            foreach ($flag in 'credentialsKnown', 'ownerKnown', 'signingCounted', 'listedKnown', 'appIdKnown') { $s[$flag] | Should -BeFalse -Because $flag }
            $s.credentialsCounted | Should -BeTrue
        }
        # A count that is not a number is no count: the credentials are unknown, never none.
        $bad = & $script:SpFolder 'sp-not-a-number' { param($rows) $rows[10].Secrets = 'many' }
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $bad } {
            param($Dir)
            Clear-PostureEvidenceCache -Confirm:$false
            $s = Get-PostureServicePrincipalSummary -Evidence $Dir
            $s.credentialsKnown | Should -BeFalse
            foreach ($flag in 'credentialsCounted', 'ownerKnown', 'signingCounted', 'listedKnown', 'appIdKnown') { $s[$flag] | Should -BeTrue -Because $flag }
            $r = Get-PostureIdentityFact -Evidence $Dir
            foreach ($id in 'ID-045', 'ID-046') { $r.notEvaluated[$id] | Should -Match 'does not say how many credentials it holds' -Because $id }
            $r.facts.Contains('servicePrincipalsWithCredentials') | Should -BeFalse -Because 'no count is stated'
        }
        $old = & $script:SpFolder 'sp-old' { param($rows) foreach ($r in $rows) { $r.Remove('Secrets') } }
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $old } { param($Dir) (Get-PostureServicePrincipalSummary -Evidence $Dir).credentialsCounted | Should -BeFalse -Because 'a collection from before the credentials were counted has no Secrets' }
    }

    It 'is made once in an evaluation and shared by the providers, and made again outside one' {
        $dir = & $script:SpFolder 'sp-shared'
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $dir } {
            param($Dir)
            $script:SeenSummaries = [System.Collections.Generic.List[object]]::new()
            $provider = { param($Evidence, $OrgProfile, $Thresholds) $script:SeenSummaries.Add((Get-PostureServicePrincipalSummary -Evidence $Evidence)); @{ available = $true; facts = @{}; notEvaluated = @{} } }
            $catalog = Import-PostureCheckCatalog
            $null = Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline (Import-PostureBaseline -Baseline 'standard') -OrgProfile (Import-PostureProfile) -Evidence $Dir -Domain identity, governance, operations -FactProvider @{ identity = $provider; governance = $provider; operations = $provider }
            $seen = $script:SeenSummaries
            $seen.Count | Should -Be 3
            [object]::ReferenceEquals($seen[0], $seen[1]) -and [object]::ReferenceEquals($seen[1], $seen[2]) | Should -BeTrue -Because 'the first provider makes it and the others are handed the same one'
            $script:PostureEvaluationShared | Should -BeNullOrEmpty -Because 'the evaluation lets it go when the last provider has answered'
            [object]::ReferenceEquals((Get-PostureServicePrincipalSummary -Evidence $Dir), $seen[0]) | Should -BeFalse -Because 'outside an evaluation each call reads the list again, so a change to it is seen'
        }
    }
}

Describe 'The evidence cache' {
    It 'keeps a small file and parses a large one again each time, so a large list never stays in memory' {
        InModuleScope TenantKeep.Posture {
            $dir = Join-Path $TestDrive 'cache'; New-Item -ItemType Directory -Path $dir | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'small.json') -Value '[{"Id":1}]'
            Set-Content -LiteralPath (Join-Path $dir 'large.json') -Value ('[' + ((1..5 | ForEach-Object { '{"Id":' + $_ + ',"Pad":"' + ('x' * 40) + '"}' }) -join ',') + ']')
            Clear-PostureEvidenceCache -Confirm:$false
            $limit = $script:PostureEvidenceCacheLimit
            try {
                $script:PostureEvidenceCacheLimit = 100
                $null = Read-PostureEvidenceFile -Folder $dir -Name 'small'
                $large = Read-PostureEvidenceFile -Folder $dir -Name 'large'
                @($large).Count | Should -Be 5 -Because 'a large file is still read'
                @($script:PostureEvidenceCache.get_Keys() | Where-Object { $_ -like '*small.json*' }).Count | Should -Be 1
                @($script:PostureEvidenceCache.get_Keys() | Where-Object { $_ -like '*large.json*' }).Count | Should -Be 0
            }
            finally { $script:PostureEvidenceCacheLimit = $limit; Clear-PostureEvidenceCache -Confirm:$false }
            $script:PostureEvidenceCacheLimit | Should -Be 8MB
        }
    }
}
