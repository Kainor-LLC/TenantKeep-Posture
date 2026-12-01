# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# One pattern per home folder and kind, made on first use: the page is one long text, the Markdown report many short ones.
$script:PostureTildePattern = [System.Collections.Generic.Dictionary[string, regex]]::new([System.StringComparer]::Ordinal)

function ConvertTo-PostureTildePath {
    <#
    .SYNOPSIS
        Text with the operator's home folder written as ~, for a report handed to someone else: a path under the home
        folder names the operator's account. The module's cmdlets read ~ as the home folder, so a command copied from
        the report still runs.
    .DESCRIPTION
        Finds the home folder at the start of a path in plain text, in HTML-encoded text (an apostrophe as &#39;) and
        in JSON, the page's blocks and findings.json (a backslash doubled, an apostrophe as \u0027 or as it is, a line
        break as \n), and in each of them as a command's quotes hold it, with a quote in the folder's name doubled
        (C:\Users\O''Brien). A Windows home folder, one with a drive or a backslash in it, is found in any case and
        with either slash; any other is found as it is spelled.

        Only the folder itself is replaced, where a path starts with it and goes on from it or ends. A path goes on
        from it after a slash or a backslash; it ends at the end of the text or a line, at a tag, and at a quote, a
        backtick or an encoded character that no letter or digit follows. So a folder whose name starts with the same
        letters is left as it is (/Users/connor2, /Users/connor.old, C:\Users\Connor Smith, /Users/connor's), and so is
        a path with the home folder further in (/Volumes/Backup/Users/connor). A home folder that is a root (/ or C:\)
        changes nothing.
    .PARAMETER Text
        The text to change. Empty text comes back empty.
    .PARAMETER HomeFolder
        Default: the home folder (Get-PostureHomeRoot), read when the function is called.
    .PARAMETER Replacement
        What the home folder is written as. Default: ~. The Markdown report writes \~ in its text, where a bare tilde
        can start struck-through text.
    .PARAMETER Anywhere
        Every occurrence of the home folder, in the same spellings, wherever it is: inside a longer path, after
        file://, before a colon, and at the start of a folder beside it (/Users/connor2 becomes ~2). For text made to
        leave the machine (ConvertTo-PostureSupportText: the diagnostics zip and the report's blocks for support),
        where taking out too much is better than too little. Not for the paths the report itself shows.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text,
        [AllowEmptyString()] [string] $HomeFolder = (Get-PostureHomeRoot),
        [ValidateSet('~', '\~')] [string] $Replacement = '~',
        [switch] $Anywhere
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Text) { return $Text }
    $folder = ([string]$HomeFolder).TrimEnd('\', '/')
    if (-not $folder -or $folder -match '^[A-Za-z]:$') { return $Text }
    $key = "$([int][bool]$Anywhere)|$folder"
    if (-not $script:PostureTildePattern.ContainsKey($key)) {
        $windows = $folder -match '^[A-Za-z]:|\\'
        $segments = @($folder -split $(if ($windows) { '[\\/]' } else { '/' }))
        $spell = { param([string[]] $Segment, [scriptblock] $Encode, [string] $Separator) @($Segment | ForEach-Object { [regex]::Escape((& $Encode $_)) }) -join $Separator }
        $asPageJson = { param([string] $s) $j = ConvertTo-Json -InputObject $s -Compress -EscapeHandling EscapeHtml; $j.Substring(1, $j.Length - 2) }
        $asJson = { param([string] $s) $j = ConvertTo-Json -InputObject $s -Compress; $j.Substring(1, $j.Length - 2) }
        # With the quotes doubled first: a folder that ends in a quote would otherwise be found in half of it.
        $doubled = @($segments | ForEach-Object { [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($_) })
        $spellings = @(foreach ($form in $doubled, $segments) {
                (& $spell $form { param([string] $s) $s } $(if ($windows) { '[\\/]' } else { '/' }))
                (& $spell $form { param([string] $s) [System.Net.WebUtility]::HtmlEncode($s) } $(if ($windows) { '[\\/]' } else { '/' }))
                (& $spell $form $asPageJson $(if ($windows) { '(?:\\\\|/)' } else { '/' }))
                (& $spell $form $asJson $(if ($windows) { '(?:\\\\|/)' } else { '/' }))
            }) | Select-Object -Unique
        $pattern = '(?:' + ($spellings -join '|') + ')'
        if (-not $Anywhere) {
            # Before it, nothing that would make it part of a longer name or path, unless that is the end of a JSON
            # escape (\u0027 a quote, \n a line break). After it, what is described above: a separator (a backslash
            # that does not start \uXXXX), or what ends a path, with a quote, a backtick, \uXXXX or an HTML entity
            # ending it only where no letter or digit follows, since /Users/connor's is a folder of its own.
            $before = '(?:(?<=\\u[0-9A-Fa-f]{4}|\\[nrtbf])|(?<![\w.~/\\-]))'
            $after = '(?=/|\\(?!u[0-9A-Fa-f]{4})|(?:["''`]|\\u[0-9A-Fa-f]{4}|&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);)(?!\w)|[<\r\n]|$)'
            $pattern = $before + $pattern + $after
        }
        $options = $(if ($windows) { [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant' } else { [System.Text.RegularExpressions.RegexOptions]::CultureInvariant })
        $script:PostureTildePattern[$key] = [regex]::new($pattern, $options)
    }
    return $script:PostureTildePattern[$key].Replace($Text, $Replacement)
}
