# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The cmdlets of the service modules the module calls, worked out from its code, and the check of those cmdlets
# against what the PowerShell Gallery says the newest version of each module exports.
#
#   - Get-CmdletInventory reads every .ps1 under the module, and under collectors/windows (the two collectors the
#     build packages into it), with PowerShell's parser and takes each name written as a
#     command (Get-PnPTenant) or as a string (the Exchange and Teams collectors name the cmdlet they run in a list),
#     with an approved verb. A name the module defines itself, or one of PowerShell's own, is not a service cmdlet.
#     Every other name must be given to a module by upkeep/cmdlet-inventory-rules.json, or listed there as ignored
#     with the reason, and the generator stops on one that is neither, so no cmdlet is skipped without a word.
#     build.ps1 -Task CmdletInventory writes the result to upkeep/cmdlet-inventory.json, and CmdletInventory.Tests.ps1
#     holds the committed file to it.
#   - Read-GalleryCommand reads one entry of the Gallery's feed (api/v2/Packages(Id=...,Version=...)), whose tags
#     name each exported command (PSCommand_<name>). Test-CmdletInventoryGallery reports a cmdlet the newest version
#     no longer exports. build.ps1 -Task Upkeep runs it on GitHub each week; the module itself never calls out.
#
# The Exchange and Purview cmdlets other than the module's own (Connect-ExchangeOnline, Get-EXOMailbox and the rest)
# come from the service when a session opens, and the Gallery does not list them. The rules mark them live: they are
# in the inventory, and the weekly report says they can only be checked on a tenant. The Active Directory and Group
# Policy cmdlets the jump-box collector calls come from modules that ship with Windows (RSAT or a server role), not
# from the Gallery. The rules mark them windows: they are in the inventory, and the report says nothing here can
# check them.

Set-StrictMode -Version Latest

# PowerShell's own modules, whose commands are never a service module's. A module missing on a platform (CimCmdlets
# off Windows, say) is skipped; a name only it would have answered then needs a rule, which the test shows.
$script:CmdletCoreModule = @('Microsoft.PowerShell.Core', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Host', 'Microsoft.PowerShell.Diagnostics', 'Microsoft.PowerShell.Archive', 'Microsoft.PowerShell.PSResourceGet', 'PowerShellGet', 'PackageManagement', 'CimCmdlets', 'Microsoft.WSMan.Management', 'PSReadLine', 'ThreadJob', 'Microsoft.PowerShell.ThreadJob')

# CimCmdlets ships with PowerShell on Windows only. Its commands are named here as well, so that a collector calling
# Get-CimInstance gives the same inventory on every platform.
$script:CmdletCoreWindowsName = @('Export-BinaryMiLog', 'Get-CimAssociatedInstance', 'Get-CimClass', 'Get-CimInstance', 'Get-CimSession', 'Import-BinaryMiLog', 'Invoke-CimMethod', 'New-CimInstance', 'New-CimSession', 'New-CimSessionOption', 'Register-CimIndicationEvent', 'Remove-CimInstance', 'Remove-CimSession', 'Set-CimInstance')

function Get-CmdletCoreName {
    # The names of PowerShell's own commands on this machine, and CimCmdlets' on any, case-insensitive.
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param()
    $set = [System.Collections.Generic.HashSet[string]]::new([string[]]$script:CmdletCoreWindowsName, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in @(Get-Command -Module $script:CmdletCoreModule -ErrorAction SilentlyContinue)) { [void]$set.Add($c.Name) }
    , $set
}

function Get-CmdletInventory {
    <#
    .SYNOPSIS
        Every service cmdlet the module's code names, as the document upkeep/cmdlet-inventory.json holds, and what stops it.
    .DESCRIPTION
        -ModuleRoot takes one folder or several (build.ps1 passes the module and collectors/windows); a cmdlet's files
        are the file names, from whichever folder.
        Returns @{ Document; Problems }. Problems lists each name no rule gives to a module and no rule ignores, and
        each rule that no longer matches a name; build.ps1 -Task CmdletInventory fails on any.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string[]] $ModuleRoot, [Parameter(Mandatory)] [string] $RulesPath)

    $rules = Get-Content -Raw -LiteralPath $RulesPath | ConvertFrom-Json -AsHashtable
    $verbs = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-Verb | ForEach-Object { $_.Verb }), [System.StringComparer]::Ordinal)
    $core = Get-CmdletCoreName
    $files = @(foreach ($folder in $ModuleRoot) { Get-ChildItem -LiteralPath $folder -Recurse -File -Include '*.ps1', '*.psm1' | Sort-Object { $_.FullName.Substring($folder.Length) } })
    $parsed = foreach ($f in $files) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "$($f.Name) does not parse: $($errors[0].Message)" }
        @{ Name = $f.Name; Ast = $ast }
    }
    $defined = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pf in $parsed) {
        foreach ($fn in $pf.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { [void]$defined.Add($fn.Name) }
    }
    # name -> the files that name it. A cmdlet spelt two ways (Get-EXOCASMailbox, Get-EXOCasMailbox) is one cmdlet:
    # PowerShell finds it either way, so the first spelling in file order is kept.
    $found = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pf in $parsed) {
        foreach ($s in $pf.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)) {
            $v = [string]$s.Value
            if ($v -notmatch '^([A-Za-z]+)-([A-Za-z][A-Za-z0-9]+)$' -or -not $verbs.Contains($Matches[1])) { continue }
            if ($defined.Contains($v) -or $core.Contains($v)) { continue }
            if (-not $found.Contains($v)) { $found[$v] = @{ Name = $v; Files = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal) } }
            [void]$found[$v].Files.Add($pf.Name)
        }
    }

    $problems = [System.Collections.Generic.List[string]]::new()
    $moduleRules = @($rules['modules'] | Where-Object { $_ })
    $ignored = @($rules['ignored'] | Where-Object { $_ })
    $ruleUsed = @{}
    $ignoreUsed = @{}
    for ($i = 0; $i -lt $moduleRules.Count; $i++) {
        if (-not [string]$moduleRules[$i]['module']) { $problems.Add("upkeep/cmdlet-inventory-rules.json: module rule $($i + 1) names no module.") }
        if ($moduleRules[$i]['live'] -and -not [string]$moduleRules[$i]['reason']) { $problems.Add("upkeep/cmdlet-inventory-rules.json: the live rule for $($moduleRules[$i]['module']) gives no reason.") }
        if ($moduleRules[$i]['windows'] -and -not [string]$moduleRules[$i]['reason']) { $problems.Add("upkeep/cmdlet-inventory-rules.json: the Windows rule for $($moduleRules[$i]['module']) gives no reason.") }
    }
    foreach ($ig in $ignored) { if (-not [string]$ig['reason']) { $problems.Add("upkeep/cmdlet-inventory-rules.json: the ignored name $($ig['name']) gives no reason.") } }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @($found.Keys)) {
        $item = $found[$k]
        $ig = @($ignored | Where-Object { [string]$_['name'] -eq $item.Name })
        if ($ig.Count) { $ignoreUsed[[string]$ig[0]['name']] = $true; continue }
        # The first rule that matches: a pattern on the name, or, for a live rule, the file the name is written in.
        $rule = $null
        for ($i = 0; $i -lt $moduleRules.Count -and -not $rule; $i++) {
            $r = $moduleRules[$i]
            $byName = @($r['patterns'] | Where-Object { $_ -and $item.Name -cmatch [string]$_ }).Count -gt 0
            $byFile = @($r['files'] | Where-Object { $_ -and $item.Files.Contains([string]$_) }).Count -gt 0
            if ($byName -or $byFile) { $rule = $r; $ruleUsed[$i] = $true }
        }
        if (-not $rule) { $problems.Add("$(@($item.Files)[0]): $($item.Name) is not a command of the module or of PowerShell, and no rule in upkeep/cmdlet-inventory-rules.json says which module it comes from. Add a rule, or list it as ignored with the reason."); continue }
        $rows.Add([ordered]@{ name = $item.Name; module = [string]$rule['module']; live = [bool]$rule['live']; windows = [bool]$rule['windows']; files = @($item.Files) })
    }
    for ($i = 0; $i -lt $moduleRules.Count; $i++) {
        if (-not $ruleUsed.ContainsKey($i)) { $problems.Add("upkeep/cmdlet-inventory-rules.json: the rule for $($moduleRules[$i]['module']) ($(@(@($moduleRules[$i]['patterns']) + @($moduleRules[$i]['files']) | Where-Object { $_ }) -join ', ')) matches nothing in the module or collectors/windows any more. Take it out.") }
    }
    foreach ($ig in $ignored) { if (-not $ignoreUsed.ContainsKey([string]$ig['name'])) { $problems.Add("upkeep/cmdlet-inventory-rules.json ignores $($ig['name']), which the module no longer names. Take it out.") } }

    $ordinal = [System.StringComparer]::Ordinal
    $keys = [string[]]@($rows | ForEach-Object { "$($_.module)|$($_.name)" })
    $byKey = @{}; foreach ($r in $rows) { $byKey["$($r.module)|$($r.name)"] = $r }
    [System.Array]::Sort($keys, $ordinal)
    $doc = [ordered]@{
        description = 'Generated by build.ps1 -Task CmdletInventory from the code of the module and of collectors/windows: every cmdlet of a service module they name, the module it comes from, and whether the Gallery can say anything about it (live: an Exchange or Purview cmdlet the service hands over when a session opens, which can only be checked on a tenant; windows: a cmdlet of a module that ships with Windows, such as ActiveDirectory, which is not on the Gallery and is not checked). Do not edit by hand; the rules are in cmdlet-inventory-rules.json.'
        cmdlets     = @($keys | ForEach-Object { $byKey[$_] })
    }
    @{ Document = $doc; Problems = @($problems) }
}

function ConvertTo-CmdletInventoryJson {
    # The text upkeep/cmdlet-inventory.json holds: line feeds whatever the platform, and a newline at the end.
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Document)
    ((ConvertTo-Json -InputObject $Document -Depth 6) -replace "`r`n", "`n") + "`n"
}

function Read-GalleryCommand {
    <#
    .SYNOPSIS
        The commands one version of a module exports, from the PowerShell Gallery's feed entry for it.
    .DESCRIPTION
        The entry is Atom XML; its Tags property lists each exported command as PSCommand_<name> (PSCmdlet_ and
        PSFunction_ name the same ones by kind). Returns @{ Id; Version; Commands } with Commands case-insensitive.
        Throws on a file that is not such an entry, so that a page of HTML never reads as a module with no commands.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $doc = [System.Xml.XmlDocument]::new()
    $reader = [System.Xml.XmlReader]::Create($Path, $settings)
    try { $doc.Load($reader) } catch { throw "the Gallery's answer is not XML: $($_.Exception.Message)" } finally { $reader.Dispose() }
    $ns = [System.Xml.XmlNamespaceManager]::new($doc.NameTable)
    $ns.AddNamespace('a', 'http://www.w3.org/2005/Atom')
    $ns.AddNamespace('m', 'http://schemas.microsoft.com/ado/2007/08/dataservices/metadata')
    $ns.AddNamespace('d', 'http://schemas.microsoft.com/ado/2007/08/dataservices')
    $props = $doc.SelectSingleNode('/a:entry/m:properties', $ns)
    if (-not $props) { throw 'the Gallery''s answer is not a package entry' }
    $tags = [string]$props.SelectSingleNode('d:Tags', $ns).InnerText
    $commands = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in ($tags -split '\s+')) { if ($t -match '^PS(Command|Cmdlet|Function)_(.+)$') { [void]$commands.Add($Matches[2]) } }
    @{ Id = [string]$props.SelectSingleNode('d:Id', $ns).InnerText; Version = [string]$props.SelectSingleNode('d:Version', $ns).InnerText; Commands = $commands }
}

function Test-CmdletInventoryGallery {
    <#
    .SYNOPSIS
        Each cmdlet of the inventory against the commands the newest version of its module exports on the Gallery.
    .DESCRIPTION
        -Gallery maps a module name to what Read-GalleryCommand returned for its newest version. -Tested maps a module
        to the version the collectors were tested with, for the wording. Returns @{ Findings; Notes }: a finding for
        each cmdlet the newest version no longer exports, a note per module naming the live cmdlets, which the Gallery
        cannot speak for, and a note per module naming the cmdlets that ship with Windows, which nothing here checks. Throws when a module of the inventory has no entry, or an entry with no commands at all:
        that is the source failing, not every cmdlet gone.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Inventory,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Gallery,
        [System.Collections.IDictionary] $Tested = @{}
    )

    $findings = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    $cmdlets = @($Inventory['cmdlets'] | Where-Object { $_ })
    $live = @($cmdlets | Where-Object { $_['live'] })
    $windows = @($cmdlets | Where-Object { -not $_['live'] -and $_.Contains('windows') -and $_['windows'] })
    $checked = @($cmdlets | Where-Object { -not $_['live'] -and -not ($_.Contains('windows') -and $_['windows']) })
    foreach ($module in @($checked | ForEach-Object { [string]$_['module'] } | Sort-Object -Unique -CaseSensitive)) {
        if (-not $Gallery.Contains($module)) { throw "no Gallery entry was read for $module" }
        if (-not $Gallery[$module].Commands.Count) { throw "the Gallery lists no commands for $module $($Gallery[$module].Version)" }
    }
    foreach ($c in $checked) {
        $g = $Gallery[[string]$c['module']]
        if ($g.Commands.Contains([string]$c['name'])) { continue }
        $was = $(if ($Tested.Contains([string]$c['module'])) { "; the collectors were tested with $($Tested[[string]$c['module']])" })
        $findings.Add("$($c['name']) is not exported by $($c['module']) $($g.Version), the newest on the PowerShell Gallery$was. Called from $(@($c['files']) -join ', '). Find what replaced it before moving to that version.")
    }
    if ($live.Count) {
        $byModule = @($live | Group-Object { [string]$_['module'] } | Sort-Object Name)
        foreach ($m in $byModule) {
            $notes.Add("$($m.Count) $($m.Name) $(if ($m.Count -eq 1) { 'cmdlet comes from the service when a session opens and is not listed on the Gallery, so it can' } else { 'cmdlets come from the service when a session opens and are not listed on the Gallery, so they can' }) only be checked live: $(@($m.Group | ForEach-Object { [string]$_['name'] } | Sort-Object -CaseSensitive) -join ', ').")
        }
    }
    foreach ($m in @($windows | Group-Object { [string]$_['module'] } | Sort-Object Name)) {
        $notes.Add("$($m.Count) $($m.Name) $(if ($m.Count -eq 1) { 'cmdlet ships with Windows (RSAT or a server role), not the PowerShell Gallery, so nothing here can check it' } else { 'cmdlets ship with Windows (RSAT or a server role), not the PowerShell Gallery, so nothing here can check them' }): $(@($m.Group | ForEach-Object { [string]$_['name'] } | Sort-Object -CaseSensitive) -join ', ').")
    }
    @{ Findings = @($findings); Notes = @($notes) }
}
