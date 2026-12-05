# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The api-versions the module pins on its Azure Resource Manager requests, worked out from its code, and the check of
# each against Microsoft's published API specifications.
#
#   - Get-AzureInventory reads every .ps1 under the module with PowerShell's parser and takes each string that pins an
#     api-version (?api-version=2024-01-01 or &api-version=...), with the provider namespace of the address: the last
#     /providers/<namespace> in it, or in the string a variable at its start was set to, or Microsoft.Resources for an
#     address with no provider (/subscriptions). A string whose namespace cannot be read that way must be listed, with
#     the namespace and the reason, in upkeep/azure-inventory-rules.json, and the generator stops on one that is not.
#     Namespaces of an API that is not Resource Manager (the Power Platform admin API) are listed there too, and kept
#     in the inventory with arm false. build.ps1 -Task AzureInventory writes the result to upkeep/azure-inventory.json,
#     and AzureInventory.Tests.ps1 holds the committed file to it.
#   - Test-AzureInventorySpec takes the list of file paths in github.com/Azure/azure-rest-api-specs (git ls-tree of a
#     blobless clone, which the Upkeep task makes) and looks for each namespace and version under
#     specification/<service>/resource-manager/<namespace>/.../stable|preview/<version>/. Providers lay their folders
#     out differently, so only those two anchors are relied on. build.ps1 -Task Upkeep runs it on GitHub each week;
#     the module itself never calls out.

Set-StrictMode -Version Latest

$script:AzureVersionPattern = 'api-version=(\d{4}-\d{2}-\d{2}(?:-[A-Za-z]+)?)'

function Get-AzureNamespace {
    # The provider namespace an address names: the last /providers/<namespace>. Empty when there is none.
    param([string] $Text)
    $all = [regex]::Matches($Text, '(?i)/providers/([A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+)')
    if ($all.Count) { return $all[$all.Count - 1].Groups[1].Value }
    ''
}

function ConvertTo-AzurePathTemplate {
    # '/subscriptions/$s/providers/X/y?$filter=..&api-version=..' as '/subscriptions/{id}/providers/X/y': each variable
    # or subexpression written {id}, the query left off.
    param([string] $Text)
    $t = ($Text -split '\?', 2)[0]
    $t = [regex]::Replace($t, '\$\((?>[^()]+|\((?<d>)|\)(?<-d>))*(?(d)(?!))\)', '{id}')
    $t = [regex]::Replace($t, '\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_:]*', '{id}')
    $t
}

function Get-AzureInventory {
    <#
    .SYNOPSIS
        Every api-version the module's code pins, by provider namespace, as the document upkeep/azure-inventory.json
        holds, and what stops it.
    .DESCRIPTION
        Returns @{ Document; Problems }. Problems lists each string whose namespace cannot be read and that the rules
        do not name, and each rule that no longer matches; build.ps1 -Task AzureInventory fails on any.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $ModuleRoot, [Parameter(Mandatory)] [string] $RulesPath)

    $rules = Get-Content -Raw -LiteralPath $RulesPath | ConvertFrom-Json -AsHashtable
    $listed = @($rules['unparsed'] | Where-Object { $_ })
    $notArm = @($rules['notArm'] | Where-Object { $_ })
    $files = @(Get-ChildItem -LiteralPath $ModuleRoot -Recurse -File -Include '*.ps1', '*.psm1' | Sort-Object { $_.FullName.Substring($ModuleRoot.Length) })
    $problems = [System.Collections.Generic.List[string]]::new()
    $found = [System.Collections.Generic.List[object]]::new()
    $used = @{}
    foreach ($f in $files) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "$($f.Name) does not parse: $($errors[0].Message)" }
        # What each variable of the file is set to, when that is a string: "$id/providers/Microsoft.SecurityInsights".
        $setTo = @{}
        foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
            $right = $a.Right
            if ($right -is [System.Management.Automation.Language.CommandExpressionAst]) { $right = $right.Expression }
            if ($right -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $right -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                $name = $a.Left.VariablePath.UserPath
                if (-not $setTo.ContainsKey($name)) { $setTo[$name] = [System.Collections.Generic.List[string]]::new() }
                $setTo[$name].Add([string]$right.Value)
            }
        }
        foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
            # A string inside an expandable string is visited by itself as well; the outer one is what is read.
            if ($s.Parent -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { continue }
            $text = [string]$s.Value
            $m = [regex]::Match($text, $script:AzureVersionPattern)
            if (-not $m.Success) { continue }
            $version = $m.Groups[1].Value
            $ns = Get-AzureNamespace $text
            if (-not $ns -and $text -match '^\$\(?([A-Za-z_][A-Za-z0-9_]*)\)?') {
                $var = $Matches[1]
                if ($setTo.ContainsKey($var)) { $ns = @($setTo[$var] | ForEach-Object { Get-AzureNamespace $_ } | Where-Object { $_ } | Select-Object -Unique)[0] }
            }
            if (-not $ns -and $text -match '^/subscriptions(\?|/[^/]+\?|$)') { $ns = 'Microsoft.Resources' }
            $how = 'code'
            if (-not $ns) {
                $rule = @($listed | Where-Object { [string]$_['file'] -eq $f.Name -and [string]$_['text'] -ceq $text })
                if (-not $rule.Count) { $problems.Add("$($f.Name): the provider namespace of $text cannot be read from the code. Write the address so that it names /providers/<namespace>, or list it with the namespace and the reason in upkeep/azure-inventory-rules.json."); continue }
                $used["$($f.Name)|$text"] = $true
                if (-not [string]$rule[0]['reason']) { $problems.Add("$($f.Name): the rule for $text gives no reason.") }
                $ns = [string]$rule[0]['namespace']
                $how = 'rule'
            }
            $found.Add(@{ Namespace = $ns; Version = $version; Path = (ConvertTo-AzurePathTemplate $text); File = $f.Name; How = $how })
        }
    }
    foreach ($rule in $listed) {
        if (-not $used.ContainsKey("$($rule['file'])|$($rule['text'])")) { $problems.Add("upkeep/azure-inventory-rules.json lists $($rule['file']): $($rule['text']), which the code no longer holds, or now names its namespace. Take the rule out.") }
    }
    foreach ($n in $notArm) {
        if (-not [string]$n['reason']) { $problems.Add("upkeep/azure-inventory-rules.json: notArm $($n['namespace']) gives no reason.") }
        if (-not @($found | Where-Object { $_.Namespace -eq [string]$n['namespace'] }).Count) { $problems.Add("upkeep/azure-inventory-rules.json: notArm $($n['namespace']) matches nothing in the code any more. Take it out.") }
    }

    # One row per namespace and version, compared without case (Resource Manager's namespaces are case-insensitive),
    # written with the spelling that sorts first.
    $ordinal = [System.StringComparer]::Ordinal
    $groups = @{}
    foreach ($x in $found) {
        $key = "$($x.Namespace.ToLowerInvariant())|$($x.Version)"
        if (-not $groups.ContainsKey($key)) { $groups[$key] = @{ Names = [System.Collections.Generic.SortedSet[string]]::new($ordinal); Version = $x.Version; Paths = [System.Collections.Generic.SortedSet[string]]::new($ordinal); Files = [System.Collections.Generic.SortedSet[string]]::new($ordinal) } }
        $g = $groups[$key]
        [void]$g.Names.Add($x.Namespace); [void]$g.Paths.Add($x.Path); [void]$g.Files.Add($x.File)
    }
    $keys = [string[]]@($groups.Keys)
    [System.Array]::Sort($keys, $ordinal)
    $rows = foreach ($k in $keys) {
        $g = $groups[$k]
        $ns = @($g.Names)[0]
        $off = @($notArm | Where-Object { ([string]$_['namespace']).ToLowerInvariant() -eq $ns.ToLowerInvariant() })
        [ordered]@{ namespace = $ns; version = $g.Version; arm = (-not $off.Count); paths = @($g.Paths); files = @($g.Files) }
    }
    $doc = [ordered]@{
        description = 'Generated by build.ps1 -Task AzureInventory from the module''s code: every api-version it pins, by provider namespace, with the addresses that use it. arm false: an API that is not Resource Manager. Do not edit by hand; the addresses whose namespace the code does not show are listed with their reasons in azure-inventory-rules.json.'
        versions    = @($rows)
        unparsed    = @($listed | ForEach-Object { [ordered]@{ file = [string]$_['file']; text = [string]$_['text']; namespace = [string]$_['namespace']; reason = [string]$_['reason'] } } | Sort-Object { "$($_.file)|$($_.text)" } -CaseSensitive)
    }
    @{ Document = $doc; Problems = @($problems) }
}

function ConvertTo-AzureInventoryJson {
    # The text upkeep/azure-inventory.json holds: line feeds whatever the platform, and a newline at the end.
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Document)
    ((ConvertTo-Json -InputObject $Document -Depth 6) -replace "`r`n", "`n") + "`n"
}

function Test-AzureInventorySpec {
    <#
    .SYNOPSIS
        Each Resource Manager api-version of the inventory against the file list of azure-rest-api-specs.
    .DESCRIPTION
        -Paths is every file path in the repository (git ls-tree -r --name-only). A namespace the specifications have,
        without the pinned version under a stable or preview folder, is a finding: Microsoft has taken that version's
        specification out, or never published it, unless the rules accept it with a reason, which makes it a note.
        A namespace the specifications do not have at all cannot be judged and is a note. A preview version for which
        a newer stable version is published is a note. The specifications do not say machine-readably when a version
        is retired, so that is never claimed. Returns @{ Findings; Notes }. Throws on a list that holds no
        resource-manager specification at all: that is the download failing, not every version gone.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Inventory,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Paths,
        [System.Collections.IDictionary] $Rules = @{}
    )

    # namespace (lower case) -> the versions published for it, and whether each is stable.
    $published = @{}
    $re = [regex]::new('^specification/[^/]+/resource-manager/([^/]+)/(?:.*/)?(stable|preview)/(\d{4}-\d{2}-\d{2}(?:-[A-Za-z]+)?)/', 'IgnoreCase')
    $nsOnly = [regex]::new('^specification/[^/]+/resource-manager/([^/]+)/', 'IgnoreCase')
    foreach ($p in $Paths) {
        $m = $nsOnly.Match($p)
        if (-not $m.Success) { continue }
        $ns = $m.Groups[1].Value.ToLowerInvariant()
        if (-not $published.ContainsKey($ns)) { $published[$ns] = @{} }
        $v = $re.Match($p)
        if ($v.Success) { $published[$ns][$v.Groups[3].Value.ToLowerInvariant()] = ($v.Groups[2].Value -ieq 'stable') }
    }
    if (-not $published.Count) { throw 'the azure-rest-api-specs file list holds no resource-manager specification' }

    $findings = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    $accepted = @($Rules['accepted'] | Where-Object { $_ })
    $notArm = @($Rules['notArm'] | Where-Object { $_ })
    foreach ($row in @($Inventory['versions'] | Where-Object { $_ })) {
        $ns = [string]$row['namespace']; $version = [string]$row['version']
        $where = "Used by $(@($row['paths']) -join ', ') ($(@($row['files']) -join ', '))."
        if (-not $row['arm']) {
            $why = @($notArm | Where-Object { ([string]$_['namespace']).ToLowerInvariant() -eq $ns.ToLowerInvariant() } | ForEach-Object { [string]$_['reason'] })[0]
            $notes.Add("Not checked: $ns $version is not a Resource Manager API$(if ($why) { " ($why)" }).")
            continue
        }
        $versions = $published[$ns.ToLowerInvariant()]
        if ($null -eq $versions) { $notes.Add("Not checked: azure-rest-api-specs has no resource-manager folder for $ns, so whether $version is still published cannot be told. $where"); continue }
        if (-not $versions.ContainsKey($version.ToLowerInvariant())) {
            $text = "azure-rest-api-specs has no $ns $version (it publishes $(@($versions.Keys | Sort-Object -Descending | Select-Object -First 3) -join ', ')$(if ($versions.Count -gt 3) { ', ...' })). The version may be retired. $where"
            $ok = @($accepted | Where-Object { ([string]$_['namespace']).ToLowerInvariant() -eq $ns.ToLowerInvariant() -and [string]$_['version'] -eq $version })
            if ($ok.Count) { $notes.Add("Known, and stands ($([string]$ok[0]['reason'])): $text") } else { $findings.Add($text) }
            continue
        }
        if ($version -match '-[A-Za-z]+$') {
            $stable = @($versions.Keys | Where-Object { $versions[$_] -and $_ -gt $version.Substring(0, 10) } | Sort-Object -Descending)
            if ($stable.Count) { $notes.Add("$ns $version is a preview; $ns has a newer stable version, $($stable[0]), which may or may not cover the same resource type. $where") }
        }
    }
    @{ Findings = @($findings); Notes = @($notes) }
}
