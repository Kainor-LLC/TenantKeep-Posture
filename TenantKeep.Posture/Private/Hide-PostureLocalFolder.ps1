# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# One set of patterns per set of folders, made on first use: the redactor asks once per text it holds.
$script:PostureLocalFolderPattern = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)

function Hide-PostureLocalFolder {
    <#
    .SYNOPSIS
        Text made to leave the machine with the folders of this machine it names written by what they are: the run's
        folder as <run folder>, the client's as <the client folder>, and each folder above them as
        <a folder of this machine>. A path names the folders above the run too, and they can name the account (a run
        outside the home folder keeps its whole path: /private/tmp/claude-502/-Users-<account>-Developer-...).
    .DESCRIPTION
        Each folder is found wherever it stands, after file:// or a slash included, and where the path goes on from it
        or ends: /work/run-08 is not in /work/run-080 or /work/run-08.old. Quoted whole, as a command writes it (a quote
        in it doubled), the quotes go with it. The deepest folder first, so a path under the run says <run folder>.

        A folder above one in -Above is hidden down to the home folder and no further: the home folder and the folders
        above it are left to ConvertTo-PostureTildePath, and a folder one step below the root (/work, /tmp, C:\Users)
        names nobody. A line that ends inside the folder or one above it, cut short (a step's message is cut at 600
        characters), loses what is left of it, with any ... after it.

        A separator is found as it is or with a backslash before it, as JSON writes it (\/, and \\ on Windows). A Windows
        folder (a drive or a backslash in it) is found in any case and with either slash. Other folders a text names
        (/opt/..., /Volumes/...) are not known here and stay, and so are other spellings of these: percent-encoded
        (%20), in another letter case on macOS, or already written with ~.
    .PARAMETER Folder
        Each folder and what it is written as, such as @{ '/work/run-08' = '<run folder>' }.
    .PARAMETER Above
        The folders whose folders above them are hidden too.
    .PARAMETER HomeFolder
        Default: the home folder (Get-PostureHomeRoot).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Folder,
        [string[]] $Above = @(),
        [AllowEmptyString()] [string] $HomeFolder = (Get-PostureHomeRoot)
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Text -or $Text.IndexOfAny([char[]]'/\') -lt 0) { return $Text }
    $key = "$HomeFolder`0$(@($Folder.get_Keys() | ForEach-Object { "$_`0$($Folder[$_])" }) -join "`0")`0$($Above -join "`0")"
    if (-not $script:PostureLocalFolderPattern.ContainsKey($key)) {
        $onWindows = { param([string] $Path) $Path -match '^[A-Za-z]:|\\' }
        $split = { param([string] $Path) @($Path -split $(if (& $onWindows $Path) { '[\\/]' } else { '/' })) }
        $same = { param([string] $A, [string] $B) if (& $onWindows $A) { [string]::Equals(($A -replace '\\', '/'), ($B -replace '\\', '/'), [System.StringComparison]::OrdinalIgnoreCase) } else { $A -ceq $B } }
        $homeParts = @(if ($HomeFolder) { & $split $HomeFolder.TrimEnd('\', '/') })
        $all = [ordered]@{}
        foreach ($f in @($Folder.get_Keys())) { $at = ([string]$f).TrimEnd('\', '/'); if ($at -and $at -notmatch '^[A-Za-z]:$' -and -not $all.Contains($at)) { $all[$at] = [string]$Folder[$f] } }
        $cut = [System.Collections.Generic.List[object]]::new()
        foreach ($f in @($Above | Where-Object { $_ })) {
            $parts = & $split $f.TrimEnd('\', '/')
            # Each folder above it, two steps below the root at least, that is neither the home folder nor above it.
            for ($n = $parts.Count - 1; $n -ge 3; $n--) {
                $up = $parts[0..($n - 1)] -join $(if (& $onWindows $f) { '\' } else { '/' })
                $atOrAboveHome = $homeParts.Count -gt 0 -and $n -le $homeParts.Count -and (& $same $up ($homeParts[0..($n - 1)] -join $(if (& $onWindows $f) { '\' } else { '/' })))
                if ($atOrAboveHome) { break }
                if (-not $all.Contains($up)) { $all[$up] = '<a folder of this machine>' }
            }
            # Text cut short inside the folder or a folder above it: from two steps below the root on.
            if ($parts.Count -ge 3) { $cut.Add(@{ path = $f.TrimEnd('\', '/'); from = ($parts[0..1] -join '/').Length + 2; windows = (& $onWindows $f) }) }
        }
        # A separator as the text may write it: as it is, or with a backslash before it, as JSON does (\/ and \\).
        $separatorOf = { param([bool] $Windows) $(if ($Windows) { '(?:\\\\|\\|/)' } else { '\\?/' }) }
        $spell = { param([string] $Path, [bool] $Windows) @(& $split $Path | ForEach-Object { [regex]::Escape($_) }) -join (& $separatorOf $Windows) }
        $optionsOf = { param([bool] $Windows) $(if ($Windows) { [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant' } else { [System.Text.RegularExpressions.RegexOptions]::CultureInvariant }) }
        $patterns = @(foreach ($at in @($all.get_Keys() | Sort-Object { - $_.Length })) {
                $windows = & $onWindows $at
                $plain = & $spell $at $windows
                $quoted = & $spell ([System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($at)) $windows
                @{ pattern = [regex]::new("'$quoted'(?!')|(?:$quoted|$plain)(?![\w-]|\.[\w-])", (& $optionsOf $windows)); placeholder = $all[$at].Replace('$', '$$') }
            })
        # Text cut short: the start of the folder, from its first .from characters to all but its last, ending a line
        # (past any dots). Each character after the first .from is optional in turn, so the longest start is found.
        $cutPatterns = @(foreach ($c in $cut) {
                $pieces = @(foreach ($ch in $c.path.ToCharArray()) { if ($ch -eq '/' -or $ch -eq '\') { & $separatorOf $c.windows } else { [regex]::Escape([string]$ch) } })
                $rest = ''
                for ($i = $pieces.Count - 2; $i -ge $c.from; $i--) { $rest = "(?:$($pieces[$i])$rest)?" }
                [regex]::new("(?<![\w.~-])$(@($pieces[0..($c.from - 1)]) -join '')$rest(?:\.\.\.|\u2026)?(?=[ \t]*(?:\r?\n|\z))", (& $optionsOf $c.windows))
            })
        $script:PostureLocalFolderPattern[$key] = @{ patterns = $patterns; cut = $cutPatterns }
    }
    $set = $script:PostureLocalFolderPattern[$key]
    $said = $Text
    # Cut short first, before a whole folder above it is found in what is left: at the end of each line, since a
    # message cut short can be followed by more lines (Get-PostureSupportDetail).
    foreach ($c in $set.cut) { $said = $c.Replace($said, '<a folder of this machine>') }
    # Then each folder whole, wherever it stands.
    foreach ($p in $set.patterns) { $said = $p.pattern.Replace($said, $p.placeholder) }
    return $said
}
