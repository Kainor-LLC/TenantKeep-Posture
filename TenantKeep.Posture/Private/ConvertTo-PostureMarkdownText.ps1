# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# Made once: the Markdown report calls this for nearly every value it writes.
$script:PostureMdBackslash = [regex]::new('\\(?=[!-/:-@\[-`{-~]|$)', 'Multiline, CultureInvariant')
# = and + only where two or more stand together (Markdig's ==highlight== and ++inserted++), so a=b reads as it is.
$script:PostureMdInline = [regex]::new('[`*_\[\]~^$]|[=+](?=[=+])|(?<=[=+])[=+]', 'CultureInvariant')
$script:PostureMdLineStart = [regex]::new('^([ \t]*)(#|[-+=](?=[ \t]|$)|\d+[.)](?=[ \t]|$))', 'Multiline, CultureInvariant')
# Every //, not only after a scheme: markdown-it's linkify links //host/path on its own.
$script:PostureMdScheme = [regex]::new('//', 'CultureInvariant')
# Two double quotes together: Markdig reads ""text"" as a citation.
$script:PostureMdQuotes = [regex]::new('"(?=")|(?<=")"', 'CultureInvariant')
# Every www., wherever it is: a link can start after a letter's neighbour such as _ (GFM, Markdig), and the escape
# shows nothing when rendered.
$script:PostureMdWww = [regex]::new('(www)\.', 'IgnoreCase, CultureInvariant')
$script:PostureMdUrl = [regex]::new('[\s<>|`]', 'CultureInvariant')

function ConvertTo-PostureMarkdownText {
    <#
    .SYNOPSIS
        A value written into a Markdown file so that it reads as the text it is, never as Markdown or HTML. Shared by
        the report (report.md), the CA document (ca-document.md) and the CA changes (ca-changes.md).
    .DESCRIPTION
        Names, descriptions, filter rules and error messages come from the tenant, and anyone who can name an object
        there chooses that text. The files are opened in viewers that render links and images (GitHub, VS Code, Teams,
        ticket systems) and in converters that pass HTML through (pandoc, some wikis). A link there is a click away
        from someone else's site; an image is fetched as soon as the file is opened, which is a request leaving the
        customer's environment.

        As Text, the value is written this way:
        - the operator's home folder as ~ (ConvertTo-PostureTildePath), since the file is handed to someone else;
        - a backslash that would escape the next character, or end a line, doubled, so it shows as a backslash;
        - the backtick, *, _, [, ] and ~ escaped with a backslash, so no code span, emphasis, struck-through text,
          link or image can start, and ^ and $ too, and = and + where two stand together, which Markdig and pandoc
          read as superscript, math, highlight and inserted text. With [ and ] escaped, ( ) and ! cannot make a link
          or an image, so they stay as they are;
        - <, > and & as entities: no tag, no <https://...> link and no entity of the tenant's own is ever one;
        - { as &#123;, so Markdig and pandoc do not read {style=... onclick=...} as attributes for the heading, table
          or paragraph the value is in (a backslash is not enough: Markdig's headings take the attributes even then);
          "" as &quot;&quot;, which Markdig reads as a citation;
        - // as \/\/ and www. as www\., so a viewer that turns a bare address into a link (GitHub's autolinks,
          Markdig's, markdown-it's linkify, which links //host/path too) does not;
        - a #, -, +, = or a number with . or ) at the start of a line escaped, so a value that begins a line is not
          read as a heading or a list.
        Each escape shows as the character it escapes, so the text reads the same when rendered.

        Cell does the same and keeps the value inside one table cell on one line: | as \|, a line break as a space.
        Use it too for a value written inline that must stay on its line.

        Code writes the value as inline code, where nothing is read as Markdown, with the home folder as ~. A value
        that code would show wrongly (a backtick, <, >, &, | or a line break in it) is written as a Cell instead.

        Command writes a command or a pattern from the check catalog as inline code too, and is not put off by what those
        hold: <, >, & and | stay as they are typed, where each < belongs to a placeholder such as <domain>. Anything else
        with a < in it, a backtick or a line break is written as a Cell. TableCommand is the same inside a table: no |,
        which would end the cell, and only placeholders such as <the client folder>, since a command there can hold a
        path.

        Url writes an address the module itself puts in a link or on a line of its own (a Learn page, a portal link,
        the consent link) with its & as it is, so it works copied from the file, and white space, <, >, | and the
        backtick percent-encoded. Never for an address that came from the tenant: that is Text.

        Markdown that a mail address turns into a mailto link (GitHub's extended autolinks) is left: it opens the
        reader's own mail program on a click and fetches nothing. (verify) what Teams and ticket systems link.
    .PARAMETER Text
        The value. Null and empty come back empty.
    .PARAMETER As
        Text (default), Cell, Code, Command, TableCommand or Url, as above.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, Position = 0)] [AllowNull()] [AllowEmptyString()] [object] $Text,
        [ValidateSet('Text', 'Cell', 'Code', 'Command', 'TableCommand', 'Url')] [string] $As = 'Text'
    )

    $ErrorActionPreference = 'Stop'
    $t = [string]$Text
    if (-not $t) { return '' }
    if ($As -eq 'Url') {
        return $script:PostureMdUrl.Replace((ConvertTo-PostureTildePath -Text $t), [System.Text.RegularExpressions.MatchEvaluator] { param($m) -join @([System.Text.Encoding]::UTF8.GetBytes($m.Value) | ForEach-Object { '%{0:X2}' -f $_ }) })
    }
    if ($As -eq 'Code') {
        if ($t -notmatch '[`<>&|\r\n]') { return "``$(ConvertTo-PostureTildePath -Text $t)``" }
        $As = 'Cell'
    }
    if ($As -in 'Command', 'TableCommand') {
        $refused = $(if ($As -eq 'Command') { '[`\r\n]' } else { '[`\r\n|]' })
        $placeholder = $(if ($As -eq 'Command') { '<[a-z][a-z ]*>' } else { '<the [A-Za-z ]+>' })
        if ($t -notmatch $refused -and ($t -creplace $placeholder, '') -notmatch '<') { return "``$(ConvertTo-PostureTildePath -Text $t)``" }
        $As = 'Cell'
    }
    $t = ConvertTo-PostureTildePath -Text $t
    $t = $script:PostureMdBackslash.Replace($t, '\\')
    $t = $script:PostureMdInline.Replace($t, '\$0')
    $t = $t.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('{', '&#123;')
    $t = $script:PostureMdQuotes.Replace($t, '&quot;')
    $t = $script:PostureMdScheme.Replace($t, '\/\/')
    $t = $script:PostureMdWww.Replace($t, '$1\.')
    $t = $(if ($As -eq 'Cell') { $t.Replace('|', '\|').Replace("`r", '').Replace("`n", ' ') } else { $t.Replace("`r", '') })
    # A heading or list marker gets its backslash before the character that makes it one: \# and \-, but 1\. for a
    # number. In a cell, where the value is one line, only its start can be one; escaped there, it still reads the same.
    return $script:PostureMdLineStart.Replace($t, [System.Text.RegularExpressions.MatchEvaluator] {
            param($m)
            $mark = $m.Groups[2].Value
            $m.Groups[1].Value + $(if ($mark.Length -gt 1) { $mark.Substring(0, $mark.Length - 1) + '\' + $mark[-1] } else { '\' + $mark })
        })
}

function ConvertTo-PostureMarkdownStep {
    <#
    .SYNOPSIS
        A remediation step or narrative of the check catalog for report.md: the commands and patterns the check lists
        as code are written as code, as they are typed, and the text around them as a Cell.
    .PARAMETER Text
        The step.
    .PARAMETER Code
        The check's code list (Import-PostureCheckCatalog). One that is not in the step does nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyString()] [string] $Text,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Code = @()
    )

    $ErrorActionPreference = 'Stop'
    $known = @($Code | Where-Object { $_ } | Sort-Object -Property { - $_.Length })
    if (-not $Text -or $known.Count -eq 0) { return ConvertTo-PostureMarkdownText $Text -As Cell }
    # Split with the matches kept: every second part is one of them.
    $parts = [regex]::Split($Text, '(' + (@($known | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')')
    return -join @(for ($i = 0; $i -lt $parts.Count; $i++) { ConvertTo-PostureMarkdownText $parts[$i] -As $(if ($i % 2) { 'Command' } else { 'Cell' }) })
}
