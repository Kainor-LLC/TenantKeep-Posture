# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The one place the module words "collect again" as a command. Resume-PostureRun with no -Path finds a run by the
# tenant and the client folder, and someone reading a saved report cannot tell which run that finds; a live run
# found the hint wrong without -Path. So every command names the run's folder.
# A fact provider is not handed the run's folder in a form it keeps, and its sentences are made before anyone knows
# which run they will be shown for: it writes {run}, and the evaluation (Invoke-PostureCheckEvaluation), the report
# (Run Health, the collection errors, a skipped piece) and a failed step's warning and errors.txt line
# (Invoke-PostureStep) fill it in with Resolve-PostureResumeCommand. A reason holds the tenant's own names too, and
# one of them can read like the command, so there only the literal {run} is filled in.
# What a later report reads (errors.jsonl, the journal, collection.json) keeps {run}, since a run folder can be moved
# or copied to another machine. A folder stored there all the same is replaced by the one the run is in, with -Stored,
# which is for text the module stored itself and for nothing else. The completion table's commands are data in
# checks/catalog.json, and some are not Resume-PostureRun: Get-PostureCompletion fills in their {run} itself, quoted
# the same way (ConvertTo-PostureQuotedText). tests/ResumeCommand.Tests.ps1 fails on any string in the module that
# says Resume-PostureRun without -Path or -Client, and on any other file that writes Resume-PostureRun -Path.

# The command with a folder where {run} stands, or cut short inside either (a step's message is cut at 600 characters
# and ends in three dots). The folder is the module's own: a full path, quoted, with the quotes in it doubled, and
# followed by what the module writes after it. So a quote that nothing closes takes in nothing: not the next command,
# and not the sentence up to the apostrophe in Bob's. A folder that was cut has no closing quote to tell where it
# ends, so only one with no space in it counts.
$script:PostureStoredCommandPattern = [regex]::new(
    'Resume-PostureRun -Path (?:\{run\}|\{r?u?n?\.\.\.(?=["\r\n]|\z)|' +
    "'(?=/|[A-Za-z]:[\\/]|\\\\)(?:(?:(?!Resume-PostureRun -Path )[^'\u2018-\u201B\r\n]|['\u2018-\u201B]{2})*'" +
    "(?=\z|[\r\n.,;:)\]`"``<\\]|\s+(?:-[A-Z]|(?:carries|collects|signs|takes|tries)\b))" +
    "|(?:[^'\u2018-\u201B\s]|['\u2018-\u201B]{2})*?\.\.\.(?=[`"\r\n]|\z)))")
# For text that leaves the machine, where taking out too much is better than too little: any folder, and a cut one
# whatever is in it.
$script:PostureAnyCommandPattern = [regex]::new(
    "Resume-PostureRun -Path (?:\{run\}|'(?:(?!Resume-PostureRun -Path )[^'\u2018-\u201B\r\n]|['\u2018-\u201B]{2})*?" +
    "(?:'(?!['\u2018-\u201B])|\.\.\.(?=[`"\r\n]|\z)))")

function ConvertTo-PostureQuotedText {
    <#
    .SYNOPSIS
        Text as a single-quoted PowerShell string, for a path in a command someone copies and runs. PowerShell reads
        the typographic single quotes (U+2018 to U+201B) as quotes too, so each of them is doubled like the plain one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    return "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Text) + "'"
}

function Get-PostureResumeCommand {
    <#
    .SYNOPSIS
        The command that collects a run again: Resume-PostureRun -Path <run folder> [-Collector ...] [-<switch>].
        With -Folder (the run folder or its evidence folder) the path is the run's, quoted; without it, {run}.
        A collector Resume-PostureRun does not take (a step a failure names by another name, such as the
        Conditional Access snapshot) is left out, and the command collects again whatever failed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string[]] $Collector = @(),
        [AllowEmptyString()] [AllowNull()] [string] $Folder,
        [string[]] $Switch = @()
    )

    $path = $(if ($Folder) { ConvertTo-PostureQuotedText -Text ([string](Get-PostureRunLayout -Folder $Folder).root) } else { '{run}' })
    $text = "Resume-PostureRun -Path $path"
    $takes = @((Get-Command -Name Resume-PostureRun).Parameters['Collector'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
    $named = @($Collector | Where-Object { $_ -and $_ -in $takes })
    if ($named.Count -gt 0) { $text += " -Collector $($named -join ', ')" }
    foreach ($s in @($Switch | Where-Object { $_ })) { $text += " -$s" }
    return $text
}

function Resolve-PostureResumeCommand {
    <#
    .SYNOPSIS
        Fills the run's folder into every Resume-PostureRun -Path {run} in a sentence. Other text, a {run} in a
        policy's name included, is left as it is. Null and empty come back as they were.
    .PARAMETER Stored
        The text is one the module stored (a failure's message, a collection error, why a piece was skipped): a folder
        that was filled in before, which may not be where the run is now, is replaced too. Not for a check's reason,
        which can hold a name from the tenant that reads like the command.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [AllowNull()] [string] $Text,
        [Parameter(Mandatory)] [string] $Folder,
        [switch] $Stored
    )

    $open = $(if ($Stored) { ConvertTo-PostureUnresolvedCommand -Text $Text } else { $Text })
    if (-not $open -or -not $open.Contains('Resume-PostureRun -Path {run}')) { return $Text }
    return $open.Replace('Resume-PostureRun -Path {run}', (Get-PostureResumeCommand -Folder $Folder))
}

function ConvertTo-PostureUnresolvedCommand {
    <#
    .SYNOPSIS
        A sentence with every Resume-PostureRun -Path '<folder>' written back as -Path {run}: to compare the same
        failure where one record names the folder (errors.txt) and another says {run} (errors.jsonl), and before
        another folder is filled in. -As writes other words for the folder, for text that leaves the machine.
    .PARAMETER Folder
        Only this run's folder is written back, and other text is left as it came: for what a run records, where a
        message can be Microsoft's and quote what reads like a command.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [AllowNull()] [string] $Text,
        [ValidateSet('{run}', '<run folder>')] [string] $As = '{run}',
        [AllowEmptyString()] [AllowNull()] [string] $Folder
    )

    if (-not $Text -or -not $Text.Contains('Resume-PostureRun -Path ')) { return $Text }
    if ($Folder) {
        return [regex]::Replace($Text, [regex]::Escape((Get-PostureResumeCommand -Folder $Folder)) + "(?!['\u2018-\u201B])", "Resume-PostureRun -Path $As")
    }
    $pattern = $(if ($As -eq '{run}') { $script:PostureStoredCommandPattern } else { $script:PostureAnyCommandPattern })
    return $pattern.Replace($Text, "Resume-PostureRun -Path $As")
}
