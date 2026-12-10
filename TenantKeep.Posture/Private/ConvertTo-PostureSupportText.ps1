# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# A script's path, which can name the account in a folder above it: in a line of a stack trace, from the comma to
# ": line N", spaces and all; and elsewhere, an absolute path (/, a drive or \\server) with no space in it. Not one that
# starts with ~, <module> or <run folder>, and not a web address; a file address (file:///opt/x.ps1, file:///C:/x.ps1)
# is one, and so is one straight after a colon (path:/opt/x.ps1). A root of two slashes is a share's (\\server) and
# never a web address's (//host): a path does not start at the // of https:// or of //cdn.example.test. Nor does
# one start after a drive letter (C:\x), which belongs to the path. One under a folder above the run keeps that
# folder's placeholder and loses the folders between, which can name the account too: in a stack trace whatever they
# hold. Elsewhere a path can hold a space between two words of a folder or of the file name (/opt/My Scripts/Run It.ps1),
# where nothing else says where it ends: one space at a time, never after a full stop, comma, semicolon or exclamation
# mark (the end of a sentence or a clause: /opt/a, then /opt/b c/x.ps1 is x.ps1 from the second path only), never
# before a ~, never a folder that starts or ends with a space (/opt/a /opt/b c/x.ps1), nor across a line; and five
# words to a part at most, so a sentence that runs on to a later slash is no folder ("/opt/qzv is where the script
# lives and it is bad/Get-It.ps1" stays). Not a path whose first folder is an API's (/subscriptions/1/resourceGroups/
# rg one/providers/x.ps1), as for any other file below.
# A first folder that is an API's: an Azure or a versioned path (v1.0, beta, api, subscriptions, providers) in any case,
# and a Graph path with no version (/deviceManagement/reports/export.csv, as a message quotes the request) whose first
# segment is one of Graph's in camel case, as Graph spells it, after a root that is no drive's and with a forward slash.
# Only those: a first segment that is an ordinary word (/reports, /users, /admin, /sites, /me) can be a folder of this
# machine (/reports/<account>/x.json, /Users/<account>/x.json on macOS), so such a path is written by its file name.
# A path that starts with one of the others stays: support needs to read it.
$script:PostureApiFolder = '(?!(?:v\d[\w.]*|beta|api|subscriptions|providers)[\\/])(?!(?<![A-Za-z]:[\\/])(?-i:deviceManagement|deviceAppManagement|identityGovernance|identityProtection|servicePrincipals|directoryRoles|directoryObjects|auditLogs|roleManagement|informationProtection)/)'
# Where a path that is no API's does not start either: inside a web address (https://x.test/?next=/a/b.json,
# https://entra.microsoft.com/#/a/b.html), after a registry hive (HKLM:\SOFTWARE\x\agent.exe), or after an
# environment variable (%ProgramFiles%\x\y.exe). Each is a place Windows or a service names, not a folder of the account.
$script:PostureNotPathStart = '(?<![A-Za-z][A-Za-z0-9+.-]*://[^\s"''<>]*)(?<!\bHK[A-Z_]+:)(?<!%)'
$script:PosturePathPart = '[^\s\\/''"<>:|*?]+(?:(?<![.,;!]) (?!~)[^\s\\/''"<>:|*?]+){0,4}'
$script:PostureScriptAboveRunPattern = [regex]::new('(?m)(?<=\bat [^\r\n]*?, <a folder of this machine>[\\/])[^\r\n]*?[\\/]([^\\/\r\n]+\.ps[md]?1)(?=: line \d+)', 'IgnoreCase, CultureInvariant')
$script:PostureScriptFramePattern = [regex]::new('(?m)(?<=\bat [^\r\n]*?, )(?:[A-Za-z]:)?[\\/][^\r\n]*?[\\/]([^\\/\r\n]+\.ps[md]?1)(?=: line \d+)', 'IgnoreCase, CultureInvariant')
$script:PostureScriptAboveRunPathPattern = [regex]::new("(?<=<a folder of this machine>[\\/])(?:$script:PosturePathPart[\\/]+)+(?=$script:PosturePathPart\.ps[md]?1(?![\w-]|\.\w))", 'IgnoreCase, CultureInvariant')
$script:PostureScriptPathPattern = [regex]::new("$script:PostureNotPathStart(?:(?:(?<![\w.~<>/\\\uE000-\uF8FF-])file://(?:/(?=[A-Za-z]:))?|(?<![\w.~<>/\\\uE000-\uF8FF-])(?<!\b[A-Za-z]:)))(?:[A-Za-z]:)?(?:\\\\|\\/|/(?!/)|\\)$script:PostureApiFolder(?:$script:PosturePathPart[\\/]+)+($script:PosturePathPart\.ps[md]?1)(?![\w-]|\.\w)", 'IgnoreCase, CultureInvariant')
# The files a path that is no script can end in, which a message names: data, logs, settings, certificates, programs.
# A closed list, so the last part of a Graph path (/v1.0/domains/example.com) is never taken for a file.
$script:PostureFileExtension = 'ps[md]?1|json|jsonl|csv|txt|log|xml|html?|md|zip|lic|pem|cer|crt|pfx|key|dll|exe|so|dylib|config|ya?ml|bicep|ini|tmp|bak|part'
# What a file's name can go on with after one of those, and is written with it: a copy or a log turned over
# (x.json.old, x.json-old, app.log.5), or a sentence run on with no space (x.json.Next). Never a folder so named
# (x.json.d/conf), which is no file and stays.
$script:PostureFileTail = '(?:(?:[.-][\p{L}\p{N}]+)+(?![\\/]))?'
# A path in quotes, spaces and all, whose file is one of those: by its file name, in its quotes. One under a folder
# above the run keeps that placeholder and loses the folders between.
$script:PostureQuotedAboveRunPattern = [regex]::new("(?<q>['""])<a folder of this machine>(?<s>[\\/])(?:[^'""\r\n\\/]+[\\/]+)+(?<f>[^'""\r\n\\/]+\.(?:$script:PostureFileExtension)(?:[.-][\p{L}\p{N}]+)*)\k<q>", 'IgnoreCase, CultureInvariant')
$script:PostureQuotedPathPattern = [regex]::new("(?<q>['""])(?:file://(?:/(?=[A-Za-z]:))?)?(?:[A-Za-z]:)?(?:\\\\|\\/|/(?!/)|\\)$script:PostureApiFolder(?:[^'""\r\n\\/]+[\\/]+)+(?<f>[^'""\r\n\\/]+\.(?:$script:PostureFileExtension)(?:[.-][\p{L}\p{N}]+)*)\k<q>", 'IgnoreCase, CultureInvariant')
# Any other absolute path with no space in it whose file is one of those, as the script pattern finds one: by its file
# name. Not a path whose first folder is an API's (v1.0, beta, subscriptions, providers), in quotes or not, nor one
# straight after an HTTP verb in capitals (GET /deviceManagement/x.json; "could not delete /opt/x.json" is prose): a
# Graph or Azure path is what support needs to read.
# The file name is written alone, as the script rules write one, with no mark for the folders left out. One under a
# folder above the run keeps that folder's placeholder and loses the folders between, as a script there does.
$script:PostureFilePathPattern = [regex]::new("(?<!\b(?-i:GET|POST|PATCH|PUT|DELETE|HEAD) )$script:PostureNotPathStart(?:(?:(?<![\w.~<>/\\\uE000-\uF8FF-])file://(?:/(?=[A-Za-z]:))?|(?<![\w.~<>/\\\uE000-\uF8FF-])(?<!\b[A-Za-z]:)))(?:[A-Za-z]:)?(?:\\\\|\\/|/(?!/)|\\)$script:PostureApiFolder(?:[^\s\\/'""<>:|*?]+[\\/]+)+([^\s\\/'""<>:|*?]+\.(?:$script:PostureFileExtension)$script:PostureFileTail)(?![\w-]|\.\w)", 'IgnoreCase, CultureInvariant')
$script:PostureFileAboveRunPathPattern = [regex]::new("(?<=<a folder of this machine>[\\/])(?:[^\s\\/'""<>:|*?]+[\\/]+)+(?=[^\s\\/'""<>:|*?]+\.(?:$script:PostureFileExtension)$script:PostureFileTail(?![\w-]|\.\w))", 'IgnoreCase, CultureInvariant')
# The placeholders this text and Hide-PostureLocalFolder write, each held as one character of its own while names are
# taken out (ConvertTo-PostureSupportText): a name or a local name that is one of their words (name, machine, folder)
# must not cut into one, in this text or in one taken through a second time. The longest first.
$script:PosturePlaceholder = @('{tenant}.onmicrosoft.com', '<a folder of this machine>', '<the earlier run''s folder>', '<the profile''s folder>', '<the client folder>', '<run folder>', '<module>', '{resource}', '{command}', '{machine}', '{client}', '{domain}', '{folder}', '{tenant}', '{name}', '{user}', '{site}', '{run}', '{id}', '{ip}')

function ConvertTo-PostureSupportText {
    <#
    .SYNOPSIS
        Text with the tenant's names taken out, for logs an admin sends to whoever supports the module: the folders and
        paths first, then email addresses, onmicrosoft.com names, SharePoint addresses, ids and IP addresses, each whole,
        then the names the caller knows (account and machine, client, tenant) and the run's evidence holds: a name taken
        out of an address or an id first would leave the rest of it standing.
    .DESCRIPTION
        A command that collects a run again is written with <run folder> for its folder, whether that is in the text
        or still {run}: whoever supports the module has no use for the path, and it can name the client.

        With -Index, every name the run's evidence holds is taken out as well (Get-PostureSupportNameIndex).
        Best effort: a name that is in no evidence file can survive, so read the text before sending it. Microsoft's own
        app ids stay, so a message about Graph or the Exchange app still says which one. Every occurrence of the home folder is taken out
        (ConvertTo-PostureTildePath -Anywhere), the first letters of a folder beside it with the same start included:
        the text is made to leave the machine (the diagnostics zip, the report's Copy for Support blocks), so better
        too much than too little.

        With -RunFolder, the run's folder is written <run folder> and each folder above it, down to the home folder,
        <a folder of this machine> (Hide-PostureLocalFolder), before anything else is taken out: a run outside the home
        folder keeps its whole path, and a folder above it can name the account. -ClientFolder likewise, the client
        folder written <the client folder>.

        A script outside the module and outside the home folder is written by its file name: in a line of a stack
        trace (at Get-Thing, /opt/tools/Get-Thing.ps1: line 4), whatever its folder holds, spaces included; in quotes,
        spaces included too; and elsewhere with single spaces between words of a folder or of its name
        (/opt/My Scripts/Run It.ps1), but not across a line, a full stop, comma, semicolon or exclamation mark followed
        by a space, nor where a folder would start or end with a space: there a sentence's words could be taken for
        folders. A script under the run's folder is written by that folder, one under a folder above it as
        <a folder of this machine> and its file name, one under the home folder starts with ~, and the module's own
        with <module>. Any other file outside those folders is written the same way when it ends in a known kind of
        file (.json, .csv, .log, .txt and the like), with no space in its path unless it is in quotes:
        /opt/<account>-data/x.json is x.json, and so is a name that goes on after its kind (x.json.old, app.log.5,
        x.json.Next). A web address stays, and so does a path whose first folder is an API's (/v1.0, /beta,
        /subscriptions, /providers), which support needs to read; a folder with no file at the end stays too.

        A SharePoint address is taken whole: in quotes to the closing quote, an apostrophe inside it included when a
        letter, a further part of the path or a document's name follows it; an apostrophe followed by plain words
        (Directors' Secret Plans') ends it, since that cannot be told from two quoted things ('a' and 'b'). Outside
        quotes, to its end ($script:PostureSiteRest): a last name with spaces and no extension keeps its later words.

        The account and the machine this process runs as, and those -LocalName gives (Get-PostureLocalAccountName), are
        taken out where they are whole words, as {user}, {machine} and {domain}: a message can name them outside a
        path, which the ~ rule does not see. One that holds a name the caller or the evidence knows goes before the
        names, so a machine called CONTOSO-PC01 is {machine} and not {name}-PC01; every other goes after them, so a
        longer name that holds it (Jane Doe Consulting, for an account jane) is taken whole.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text,
        [string[]] $Name = @(),
        # The names the run's evidence holds, ready to be found (Get-PostureSupportNameIndex).
        [hashtable] $Index,
        # The client folder's own name.
        [string] $Folder,
        # The run's folder: it and the folders above it are written by what they are (Hide-PostureLocalFolder).
        [string] $RunFolder,
        # The client folder's whole path, the same way.
        [string] $ClientFolder,
        # The account and machine names to take out, and what each is written as (Get-PostureLocalAccountName).
        # Default: this process's own.
        [System.Collections.IDictionary] $LocalName
    )

    if (-not $Text) { return '' }
    if ($null -eq $LocalName) {
        if ($null -eq $script:PostureProcessAccountName) { $script:PostureProcessAccountName = Get-PostureLocalAccountName }
        $LocalName = $script:PostureProcessAccountName
    }
    # What is taken out is a character of its own until the end (private use, so no word and no shape), so that nothing
    # put in is taken for a name: a group called name must not make {name} into {{name}}. So is every placeholder the
    # text already holds (a text taken through twice, or one Hide-PostureLocalFolder wrote), from the moment the paths
    # are done with: a local name machine must not cut into <a folder of this machine> or {machine}.
    $put = [ordered]@{}
    $at = 0xE000
    foreach ($p in $script:PosturePlaceholder) { $put[$p] = [string][char]$at; $at++ }
    # Before the names, which would change a folder that holds one.
    $t = (ConvertTo-PostureUnresolvedCommand -Text $Text -As '<run folder>').Replace('<run folder>', $put['<run folder>'])
    # Before the ~ rule, which would leave a run under the home folder no longer found by its whole path.
    $t = Hide-PostureRunAndClientFolder -Text $t -RunFolder $RunFolder -ClientFolder $ClientFolder
    $t = ConvertTo-PostureTildePath -Text $t -Anywhere
    # A script or a file anywhere else outside the home folder, the run and the module: by its file name.
    $t = Hide-PostureOtherFolder -Text $t
    foreach ($p in $script:PosturePlaceholder) { $t = $t.Replace($p, $put[$p]) }
    # Every address next (a sign-in name, a SharePoint address, an onmicrosoft.com name), before any name: with a name
    # taken out first, https://contoso.sharepoint.com/sites/x would no longer be found as a site and would keep its
    # path, and jsmith@contoso.com would keep jsmith. A sign-in name in a Graph address can have its @ written %40.
    $t = $t -replace '[A-Za-z0-9._%+''#-]{1,128}(?:@|%40)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}', $put['{user}']
    # A SharePoint address in every cloud (sharepoint.com, -df, -mil.us, .us, .cn, .de). One that opens straight after
    # a quote runs to the closing quote, spaces and all: not to an apostrophe inside it (Bob's Files, Directors' Files,
    # O'Brien, Directors' Minutes.docx), which a letter, a further part of the path or a last file name of the kind the
    # rule below takes follows, and leaving the backslash of a JSON string's \". An apostrophe followed by plain words
    # (Directors' Secret Plans') cannot be told from two quoted things ('a' and 'b') and ends it, and so does one
    # whose words after it reach a quote ('.../a' to 'b.docx'), or, before a .json name, a sentence's end or an HTTP
    # status, as below. Elsewhere it runs to its end ($script:PostureSiteRest).
    $t = [regex]::Replace($t, "(?<q>['""``])(?<p>(?:https?://)?)(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}\.sharepoint(?:-df|-mil)?\.(?:com|us|cn|de)(?:(?:[\\/][^\r\n]*?)?(?=(?:(?<!\\)\\)?\k<q>(?![\p{L}\p{N}]| [^""\s<>\\/]+/| (?:$script:PostureSiteQuote[^""\s<>\\/]+ ){0,9}$script:PostureSiteQuote[^""\s<>\\/]+\.(?:$script:PostureSiteDocument)(?![\p{L}\p{N}])| (?:$script:PostureSiteQuote$script:PostureSiteProse[^""\s<>\\/]+(?<![.,;!]) ){0,9}$script:PostureSiteQuote[^""\s<>\\/]+\.json(?![\p{L}\p{N}])))|(?:[\\/][^\r\n]*?)?(?=(?:(?<!\\)\\)?\k<q>))", "`${q}`${p}$($put['{site}'])")
    $t = $t -replace "(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}\.sharepoint(?:-df|-mil)?\.(?:com|us|cn|de)(?:$script:PostureSiteRest)?", $put['{site}']
    $t = $t -replace '(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}(?:\.mail)?\.onmicrosoft\.com', $put['{tenant}.onmicrosoft.com']
    # The sovereign clouds' names keep their cloud: contoso.onmicrosoft.us is {tenant}.onmicrosoft.us.
    $t = $t -replace '(?<![A-Za-z0-9.-])[A-Za-z0-9-]{1,63}(?=(?:\.mail)?\.onmicrosoft\.(?:us|de|cn)(?![A-Za-z0-9-])|\.partner\.onmschina\.cn(?![A-Za-z0-9-]))', $put['{tenant}']
    # Ids and IP addresses before any name too, so a name equal to a part of one (Cafe in 11111111-2222-cafe-...,
    # 42 in 10.42.30.101) cannot break it. An IP address is written {ip} at once. An id is held as a token of its own;
    # one in an Azure path (/subscriptions/..., /providers/...) is given back before the names of the run's evidence
    # (-Index), which find an Azure resource id whole, its subscription's id in it, and every other is written {id}
    # then. Microsoft's first-party app and resource ids say which service answered and stay; the rest name the
    # tenant's objects.
    $keep = '00000003-0000-0000-c000-000000000000|00000003-0000-0ff1-ce00-000000000000|00000002-0000-0ff1-ce00-000000000000|48ac35b8-9aa8-4d74-927d-1f4a14a0b239|797f4846-ba00-4fd7-ba43-dac1f8f63013|fb78d390-0c51-40cd-8e17-fdbfab77341b|00000000-0000-0000-0000-000000000000'
    $guid = '[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
    $heldId = [System.Collections.Generic.List[string]]::new()
    $t = [regex]::Replace($t, $guid, [System.Text.RegularExpressions.MatchEvaluator] { param($m) if ($m.Value -match "^($keep)$") { $m.Value } else { ConvertTo-PostureHeldToken -Lead 0xE0FF -Held $heldId -Value $m.Value } })
    $t = $t -replace '(?<![\d.])(\d{1,3}\.){3}\d{1,3}(?![\d.])', $put['{ip}']
    # The account and the machine. One that holds a name the caller or the evidence knows, as a whole word, goes before
    # the names: a machine called CONTOSO-PC01 is {machine}, where Contoso taken out first would leave {name}-PC01. Every
    # other goes after them, so a longer name that holds it (Jane Doe Consulting, for an account jane) is taken whole.
    # A longer name that holds one of the first kind (a device CONTOSO-PC01 Finance Kiosk) is held while they go, and
    # an evidence name of that kind until the names of the evidence are looked for. Worked out once for the same names
    # (Get-PostureEarlyLocalName): Export-PostureDiagnostics asks for every field of every log.
    $localNames = @($LocalName.get_Keys() | Sort-Object { - ([string]$_).Length })
    $known = @($Name | Where-Object { $_ -and $_.Length -ge 2 } | Select-Object -Unique)
    $plan = Get-PostureEarlyLocalName -LocalName $localNames -Name $known -Index $Index
    $heldName = [System.Collections.Generic.List[string]]::new()
    foreach ($h in $plan.holdName) { $t = $h.pattern.Replace($t, [System.Text.RegularExpressions.MatchEvaluator] { param($m) ConvertTo-PostureHeldToken -Lead 0xE0FD -Held $heldName -Value $m.Value }) }
    foreach ($h in $plan.holdIndex) { $t = $h.pattern.Replace($t, [System.Text.RegularExpressions.MatchEvaluator] { param($m) ConvertTo-PostureHeldToken -Lead 0xE0FC -Held $heldName -Value $m.Value }) }
    foreach ($n in $plan.early) { $t = [regex]::Replace($t, "(?<![\p{L}\p{N}])$([regex]::Escape([string]$n))(?![\p{L}\p{N}])", $put[[string]$LocalName[$n]], 'IgnoreCase') }
    $t = ConvertFrom-PostureHeldToken -Text $t -Lead 0xE0FD -Held $heldName
    # The client folder, as a part of a path and nowhere else: its name can be an ordinary word.
    if ($Folder) { $t = [regex]::Replace($t, "(?<=[\\/])$([regex]::Escape($Folder))(?=[\\/'`"\s]|$)", $put['{client}'], 'IgnoreCase') }
    # Unique first, then longest first: -Unique on a length key would drop a different name of the same length. Whole
    # words: a client called client is not in clients.
    foreach ($n in @($known | Sort-Object { - $_.Length })) { $t = [regex]::Replace($t, "(?<![\p{L}\p{N}])$([regex]::Escape($n))(?![\p{L}\p{N}])", $put['{name}'], 'IgnoreCase') }
    $t = ConvertFrom-PostureHeldToken -Text $t -Lead 0xE0FC -Held $heldName
    # The ids given back where they are part of an Azure path, for the names of the run's evidence to find it whole;
    # every other written {id} now, so that no name inside one can cut it.
    $t = ConvertFrom-PostureHeldToken -Text $t -Lead 0xE0FF -Held $heldId -Otherwise $put['{id}'] -KeepWhere '(?i)/(?:subscriptions|providers)/'
    if ($Index) {
        # Every name in the run's evidence. What the address rules above found is a placeholder already; a shape they
        # do not take (a security id, an Azure path) is written here, and one they leave on purpose (an id of
        # Microsoft's) stays.
        $t = Hide-PostureName -Text $t -Index $Index -Pattern $script:PostureShapePattern -Replace {
            param([string] $Value, [string] $Kind)
            if ($Kind -eq 'keep') { return $Value }
            if ($Kind -eq 'resource' -and $Value.StartsWith('/')) { return $put['{resource}'] }
            if ($Value -match '@|%40' -and $Kind -eq 'user') { return $put['{user}'] }
            if ($Kind -in 'site', 'domain', 'id', 'sid', 'ip' -and $script:PostureShapePattern.IsMatch($Value)) { return $(if ($Kind -eq 'sid') { $put['{id}'] } else { $Value }) }
            return $put['{name}']
        }
    }
    $t = [regex]::Replace($t, $guid, [System.Text.RegularExpressions.MatchEvaluator] { param($m) if ($m.Value -match "^($keep)$") { $m.Value } else { $put['{id}'] } })
    # The account and the machine, every one now: after the names, as said above.
    foreach ($n in $localNames) { $t = [regex]::Replace($t, "(?<![\p{L}\p{N}])$([regex]::Escape([string]$n))(?![\p{L}\p{N}])", $put[[string]$LocalName[$n]], 'IgnoreCase') }
    foreach ($k in $put.get_Keys()) { $t = $t.Replace($put[$k], $k) }
    return $t
}

function Hide-PostureOtherFolder {
    <#
    .SYNOPSIS
        Text made to leave the machine with a script or a file outside the home folder, the run and the module written
        by its file name: its folders can name the account (/opt/<account>-data/x.json), and the reader needs the file
        only. The support text (ConvertTo-PostureSupportText) and the copy made to share (ConvertTo-PostureRedactedReport)
        both write a path this way.
    .DESCRIPTION
        Run after the folders this machine knows are written by what they are (Hide-PostureLocalFolder) and the home
        folder as ~ (ConvertTo-PostureTildePath): what is left of a path then starts with ~ or a placeholder (<module>,
        <run folder>, <a folder of this machine>), which no pattern here takes as a path. One under a folder above the
        run keeps that placeholder and loses the folders between. The patterns, and what they leave (a web address, a
        Graph or Azure path, a path after an HTTP verb in capitals, a folder with no known file at its end), are
        described where they are made, above ConvertTo-PostureSupportText.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text)

    if (-not $Text -or $Text.IndexOfAny([char[]]'/\') -lt 0) { return $Text }
    # A script: in a line of a stack trace, whatever its folder holds, and elsewhere as $script:PosturePathPart allows.
    $t = $script:PostureScriptAboveRunPattern.Replace($Text, '$1')
    $t = $script:PostureScriptFramePattern.Replace($t, '$1')
    $t = $script:PostureScriptAboveRunPathPattern.Replace($t, '')
    $t = $script:PostureScriptPathPattern.Replace($t, '$1')
    # A path in quotes, a space in it or not, and any other file of a known kind.
    $t = $script:PostureQuotedAboveRunPattern.Replace($t, '${q}<a folder of this machine>${s}${f}${q}')
    $t = $script:PostureFileAboveRunPathPattern.Replace($t, '')
    $t = $script:PostureQuotedPathPattern.Replace($t, '${q}${f}${q}')
    return $script:PostureFilePathPattern.Replace($t, '$1')
}

# The kinds of file a SharePoint address can end in after a space (/Secret Plan.docx), in the support text, other than
# .json, which is taken apart below.
$script:PostureSiteDocument = 'docx?|docm|xlsx?|xlsm|pptx?|pptm|pdf|txt|csv|one|vsdx|msg|md|zip|aspx|png|jpe?g|mp4'
# No word of a file name after a SharePoint address starts with a quote: from a quote on is another thing quoted
# (Moved 'https://.../a' to 'b.docx').
$script:PostureSiteQuote = '(?![''"`])'
# What a message says before one of its own .json files: an HTTP status said as one (returned 403 for plan.json).
$script:PostureSiteProse = '(?!(?i:returned|status|code|error|HTTP|gave|answered):? [45]\d\d(?![\p{L}\p{N}]))'
# What a SharePoint address runs on with after its host, in the support text (ConvertTo-PostureSupportText): to the
# next space, quote or angle bracket, %20 and all; then a part after a space that goes on with a slash
# (/Shared Documents/Plan) but is no web address (https://graph.microsoft.com/... after it stays), Shared Documents at
# its end, or a last file name of up to ten words that ends in one of the kinds above or .json, none starting with a
# quote. Ten, not more: the more words, the more prose before a file name could be taken with it.
#
# A document's name holds commas, full stops and numbers (Offer letter, John Smith.docx; Acme Inc. merger terms.pdf;
# Area code 415 clients.xlsx) and is taken whole, whatever its words. A .json name is most often one of the module's
# own files that a sentence names after the address ("was not read. Run it and see run.json", "could not be read, so
# check errors.json", "returned 403 for plan.json"), so before .json the words stop at the end of a sentence or a clause
# (a word before the last that ends in a full stop, comma, semicolon or exclamation mark) and at an HTTP status said as
# one, and those words stay. The cost, both ways: "returned 403 for Budget.xlsx" is taken with the address, and a .json
# document whose spaced name holds a comma, a full stop or a status said as one keeps the words from there on. Words
# with none of these after them are prose and stay, a last part with spaces and no extension included:
# /sites/x/Board notes today keeps notes, which nothing tells from the words of a sentence.
$script:PostureSiteRest = "[^\s""'<>]*(?:(?<=/Shared) Documents(?![\p{L}\p{N}])[^\s""'<>]*| [^\s""'<>/]+(?<!:)/[^\s""'<>]*| (?:$script:PostureSiteQuote[^\s""'<>/]+ ){0,9}[^\s""'<>/]+\.(?:$script:PostureSiteDocument)(?![\p{L}\p{N}])| (?:$script:PostureSiteQuote$script:PostureSiteProse[^\s""'<>/]+(?<![.,;!]) ){0,9}[^\s""'<>/]+\.json(?![\p{L}\p{N}]))*"
# The plan Get-PostureEarlyLocalName last made, with the names it was made for.
$script:PostureEarlyLocalCache = $null

function ConvertTo-PostureHeldToken {
    <#
    .SYNOPSIS
        A token of three private-use characters that holds a value's place in a text while names are taken out: -Lead,
        then the value's number in -Held in two characters of U+E100 to U+F0FF. The value is added to -Held.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [int] $Lead, [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Held, [Parameter(Mandatory)] [string] $Value)

    $n = $Held.Count
    $Held.Add($Value)
    return "$([char]$Lead)$([char](0xE100 + [int][Math]::Floor($n / 4096)))$([char](0xE100 + ($n % 4096)))"
}

function ConvertFrom-PostureHeldToken {
    <#
    .SYNOPSIS
        A text with the tokens ConvertTo-PostureHeldToken made for -Lead given back their values. With -Otherwise, a
        token whose path (from the last space or quote before it) does not match -KeepWhere is written -Otherwise
        instead. Characters of the same shape that are no token of -Held (a text that held them already) stay.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        [Parameter(Mandatory)] [int] $Lead,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Held,
        [string] $Otherwise,
        [string] $KeepWhere
    )

    if ($Held.Count -eq 0 -or $Text.IndexOf([char]$Lead) -lt 0) { return $Text }
    return [regex]::Replace($Text, "$([regex]::Escape([string][char]$Lead))([\uE100-\uF0FF])([\uE100-\uF0FF])", [System.Text.RegularExpressions.MatchEvaluator] {
            param($m)
            $n = ([int]$m.Groups[1].Value[0] - 0xE100) * 4096 + ([int]$m.Groups[2].Value[0] - 0xE100)
            if ($n -ge $Held.Count) { return $m.Value }
            if ($Otherwise) {
                $from = $Text.LastIndexOfAny([char[]]" `t`r`n'`"", [Math]::Max(0, $m.Index - 1)) + 1
                if ($m.Index -eq 0) { $from = 0 }
                if (-not ($KeepWhere -and $Text.Substring($from, $m.Index - $from) -match $KeepWhere)) { return $Otherwise }
            }
            return $Held[$n]
        })
}

function Get-PostureEarlyLocalName {
    <#
    .SYNOPSIS
        Which of the account and machine names ConvertTo-PostureSupportText takes out before the tenant's names (those
        that hold one of -Name, or a name of -Index, as a whole word and are longer than it), and the longer names that
        hold one of those, which are held while they go: holdName from -Name, holdIndex from -Index, each with the
        pattern that finds it. Made once for the same names and index, since a log is taken through field by field.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowEmptyCollection()] [string[]] $LocalName = @(),
        [AllowEmptyCollection()] [string[]] $Name = @(),
        [hashtable] $Index
    )

    # The same names, and the same index object: a hash of the index could repeat for another.
    $key = "$($LocalName -join "`0")`u{1}$($Name -join "`0")"
    $cache = $script:PostureEarlyLocalCache
    if ($null -ne $cache -and $cache.key -ceq $key -and [object]::ReferenceEquals($cache.index, $Index)) { return $cache.plan }
    $word = { param([string] $Of) "(?<![\p{L}\p{N}])$([regex]::Escape($Of))(?![\p{L}\p{N}])" }
    $mark = [string][char]0xE0FE
    $early = @(foreach ($l in @($LocalName | Where-Object { $_ })) {
            $hit = $false
            foreach ($k in $Name) { if ($k.Length -lt $l.Length -and [regex]::IsMatch($l, (& $word $k), 'IgnoreCase')) { $hit = $true; break } }
            if (-not $hit -and $Index) { $h = Hide-PostureName -Text $l -Index $Index -Replace { $mark }; if ($h -cne (ConvertTo-PostureComposed $l) -and $h -cne $mark) { $hit = $true } }
            if ($hit) { $l }
        })
    $holding = {
        param([string[]] $Of)
        $found = @(foreach ($n in @($Of | Where-Object { $_ })) {
                foreach ($e in $early) {
                    if ($n.Length -gt $e.Length -and [regex]::IsMatch($n, (& $word $e), 'IgnoreCase')) {
                        @{ name = $n; pattern = [regex]::new("(?<![\p{L}\p{N}])$(([regex]::Escape($n)) -replace '\\ ', '\s+')(?![\p{L}\p{N}])", 'IgnoreCase, CultureInvariant') }
                        break
                    }
                }
            })
        $found | Sort-Object { - $_.name.Length }
    }
    $indexNames = @()
    if ($Index -and $early.Count) { $indexNames = @(@(foreach ($l in $Index.byWord.get_Values()) { foreach ($e in $l) { [string]$e.name } }) + @(foreach ($e in $Index.symbol) { [string]$e.name }) | Select-Object -Unique | Where-Object { $_ -notin $Name }) }
    $plan = @{ early = $early; holdName = @(& $holding $Name); holdIndex = @(& $holding $indexNames) }
    $script:PostureEarlyLocalCache = @{ key = $key; index = $Index; plan = $plan }
    return $plan
}

function ConvertTo-PostureSupportLog {
    <#
    .SYNOPSIS
        One of a run's JSON logs (run.json, imports.json, calls.json, collection.json, a line of errors.jsonl) with the
        names taken out field by field, so the names of its properties and the values the module wrote stay as they are.
    .DESCRIPTION
        An account, a client folder and the folder evidence came from are replaced whole, whatever they say. The module's
        own values (a collector, a cause, a date, an evidence file) stay. Everything else is text
        (ConvertTo-PostureSupportText). A file that is no JSON is text as a whole.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        [string[]] $Name = @(),
        [hashtable] $Index,
        [string] $Folder,
        [string] $RunFolder,
        [string] $ClientFolder,
        [System.Collections.IDictionary] $LocalName,
        [switch] $Lines
    )

    $whole = @{ account = '{user}'; client = '{client}'; clientFolder = '{client}'; source = '{folder}'; tenantId = '{id}'; tenantName = '{name}'; tenant = '{name}'; organization = '{name}' }
    $stay = [System.Collections.Generic.HashSet[string]]::new([string[]]@('collector', 'collectors', 'planned', 'cause', 'kind', 'checked', 'importedUtc', 'collectedUtc', 'startedUtc', 'timestampUtc', 'timeUtc', 'updatedUtc', 'checkedUtc', 'files', 'unchanged', 'scopes', 'graphApiVersions', 'azureApiVersions', 'moduleVersion', 'powershell', 'method', 'service', 'status', 'schemaVersion', 'product', 'about'), [System.StringComparer]::OrdinalIgnoreCase)
    $clean = {
        param($Node, [string] $Key)
        if ($null -eq $Node -or $Node -is [ValueType]) { return $Node }
        if ($Node -is [string]) {
            if ($Node -and $whole.ContainsKey($Key)) { return $whole[$Key] }
            if ($stay.Contains($Key)) { return $Node }
            return (ConvertTo-PostureSupportText -Text $Node -Name $Name -Index $Index -Folder $Folder -RunFolder $RunFolder -ClientFolder $ClientFolder -LocalName $LocalName)
        }
        if ($Node -is [System.Collections.IDictionary]) { $out = [ordered]@{}; foreach ($k in @($Node.get_Keys())) { $out[$k] = & $clean $Node[$k] ([string]$k) }; return $out }
        if ($Node -is [System.Collections.IList]) { $list = [System.Collections.Generic.List[object]]::new(); foreach ($x in $Node) { $list.Add((& $clean $x $Key)) }; return , $list.ToArray() }
        return (ConvertTo-PostureSupportText -Text ([string]$Node) -Name $Name -Index $Index -Folder $Folder -RunFolder $RunFolder -ClientFolder $ClientFolder -LocalName $LocalName)
    }
    $one = {
        param([string] $Json, [switch] $Compress)
        try { $doc = ConvertFrom-PostureJson -Json $Json -Depth 30 } catch { return (ConvertTo-PostureSupportText -Text $Json -Name $Name -Index $Index -Folder $Folder -RunFolder $RunFolder -ClientFolder $ClientFolder -LocalName $LocalName) }
        if ($doc -is [string] -or $null -eq $doc) { return (ConvertTo-PostureSupportText -Text $Json -Name $Name -Index $Index -Folder $Folder -RunFolder $RunFolder -ClientFolder $ClientFolder -LocalName $LocalName) }
        $cleaned = & $clean $doc ''
        return (ConvertTo-Json -InputObject $cleaned -Depth 30 -Compress:$Compress)
    }
    if ($Lines) { return ((@($Text -split '\r?\n') | ForEach-Object { if ($_.Trim()) { & $one $_ -Compress } else { $_ } }) -join "`n") }
    if (-not $Text.Trim()) { return $Text }
    return (& $one $Text)
}

function Get-PostureSupportNameIndex {
    <#
    .SYNOPSIS
        The names of a run's evidence that could be in a text, ready for ConvertTo-PostureSupportText -Index. $null when
        the run has none in it.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $Text
    )

    $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in $Text) { Add-PostureWord -Text $t -Word $word }
    if ($word.Count -eq 0) { return $null }
    $names = (Get-PostureRunName -Evidence $Evidence -Word $word).names
    # The tenant's own domains name it by their first part too.
    $org = Read-PostureEvidenceFile -Folder $Evidence -Name '01-organization'
    foreach ($d in @(@($org) | Where-Object { $_ } | ForEach-Object { @(Get-PostureValue $_ 'verifiedDomains') } | Where-Object { $_ } | ForEach-Object { ([string](Get-PostureValue $_ 'name')).Split('.')[0] })) { if ($d.Length -ge 3 -and -not $names.ContainsKey($d)) { $names[$d] = 'tenant' } }
    if ($names.Count -eq 0) { return $null }
    # A name that is one plain word is found as it is spelled: a group called Step must not take every step with it.
    $plain = [System.Collections.Generic.HashSet[string]]::new([string[]]@($names.get_Keys() | Where-Object { $_ -match '^\p{L}+$' }), [System.StringComparer]::OrdinalIgnoreCase)
    return (New-PostureNameIndex -Name $names -Ordinary $plain)
}

function Get-PostureSupportDetail {
    <#
    .SYNOPSIS
        One failure as a block of text to copy and send: the module and environment, the run, the step and its cause,
        the request that failed, what it needs, Microsoft's message and where in the module it stopped. Names, ids
        and addresses are taken out (ConvertTo-PostureSupportText), a script's folder outside the module and the home
        folder, and with -RunFolder and -ClientFolder those folders and the folders above them too.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Failure,
        [string] $RunName,
        [string] $Build,
        [string[]] $Name = @(),
        [hashtable] $Index,
        # The run's folder: it and the folders above it are written by what they are before anything else is taken
        # out (Hide-PostureLocalFolder), so an id or a name in a folder above the run cannot leave the rest of the path
        # standing.
        [string] $RunFolder,
        # The client folder's whole path, the same way (<the client folder>).
        [string] $ClientFolder,
        # The account and machine names to take out (ConvertTo-PostureSupportText). Default: this process's own.
        [System.Collections.IDictionary] $LocalName
    )

    $v = { param([string] $k) if ($Failure.Contains($k) -and $null -ne $Failure[$k]) { $Failure[$k] } else { '' } }
    $needs = @(@(& $v 'roles') | Where-Object { $_ }) + @(@(& $v 'scopes') | Where-Object { $_ } | ForEach-Object { "permission $_" }) + @($(if (& $v 'licence') { "licence $(& $v 'licence')" }))
    $lines = @(
        'TenantKeep Posture support details'
        "Module: $(& $v 'moduleVersion') $(if ($Build) { "($Build)" })".TrimEnd()
        "PowerShell: $(& $v 'powershell') on $(& $v 'os')"
        "Run: $RunName  Failed at: $(Format-PostureUtcTime (& $v 'timeUtc'))"
        "Domain: $(& $v 'collector')  Step: $(& $v 'step')  Cause: $(& $v 'cause')"
        "Request: $(if (& $v 'request') { & $v 'request' } else { 'none sent in this step' })"
        "Needs: $(if ($needs.Count) { $needs -join '; ' } else { 'nothing listed' })"
        "Message: $(Hide-PostureRunAndClientFolder -Text ([string](& $v 'message')) -RunFolder $RunFolder -ClientFolder $ClientFolder)"
        'Where:'
        @(@(& $v 'where') | Where-Object { $_ } | ForEach-Object { "  $_" })
    )
    $text = (@($lines) | Where-Object { $null -ne $_ }) -join "`n"
    # The message on its own first (a message cut short ends there), then the whole block.
    return (ConvertTo-PostureSupportText -Text $text -Name $Name -Index $Index -RunFolder $RunFolder -ClientFolder $ClientFolder -LocalName $LocalName)
}

function Hide-PostureRunAndClientFolder {
    <#
    .SYNOPSIS
        Text with the run's folder written <run folder>, the client folder <the client folder> and the folders above
        either <a folder of this machine> (Hide-PostureLocalFolder). The text as it is when neither is given.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text,
        [string] $RunFolder,
        [string] $ClientFolder
    )

    $folders = [ordered]@{}
    if ($RunFolder) { $folders[$RunFolder] = '<run folder>' }
    if ($ClientFolder -and -not $folders.Contains($ClientFolder)) { $folders[$ClientFolder] = '<the client folder>' }
    if ($folders.get_Count() -eq 0) { return $Text }
    return (Hide-PostureLocalFolder -Text $Text -Folder $folders -Above @($folders.get_Keys()))
}

# Account, machine and domain names that are ordinary words or built in, never taken for this machine's own
# (Get-PostureLocalAccountName): taken out everywhere, they would take the word with them (Connect-AzureAD). The words
# of the placeholders too (a machine called machine would make <a folder of this machine> of {machine}), and the
# products the text names (a machine called EXCHANGE would take Exchange out of every message).
$script:PostureOrdinaryAccountName = @('admin', 'administrator', 'administrators', 'user', 'users', 'root', 'runner', 'system', 'local', 'localhost', 'guest', 'default', 'server', 'host', 'build', 'agent', 'AzureAD', 'WORKGROUP', 'NT AUTHORITY', 'NT SERVICE', 'BUILTIN', 'NETWORK SERVICE', 'LOCAL SERVICE', 'Window Manager', 'Font Driver Host', 'IIS APPPOOL', 'MicrosoftAccount',
    'machine', 'domain', 'site', 'name', 'tenant', 'client', 'command', 'resource', 'folder', 'module', 'run', 'id', 'ip',
    'Exchange', 'Azure', 'Graph', 'Teams', 'SharePoint', 'Intune', 'Defender', 'Entra')
# This process's own names, read once (ConvertTo-PostureSupportText).
$script:PostureProcessAccountName = $null
# The Mac's own names (scutil), read once (Get-PostureMacMachineName). $null until read.
$script:PostureMacMachineName = $null
# A transcript's header: from "PowerShell transcript start" to the line of asterisks after the header's own tail, its
# Process ID line, the PSVersion line after it and the name: value lines that follow. A command (Host Application) that
# holds a line of asterisks or a Process ID line of its own does not end it early. A header with no such tail ends at
# its first line of asterisks, as before. Never past the start of the next header.
$script:PostureTranscriptHeaderPattern = [regex]::new('(?ms)^(?:Windows )?PowerShell transcript start\r?$(?:(?:(?!^(?:Windows )?PowerShell transcript start\r?$).)*?^Process ID:[^\r\n]*\r?\nPSVersion:[^\r\n]*\r?\n(?:[A-Za-z][\w ]*:[^\r\n]*\r?\n)*(?=\*{10,})|.*?^(?=\*{10,}))\*{10,}', 'CultureInvariant')

function Get-PostureMacMachineName {
    <#
    .SYNOPSIS
        The Mac's own names for itself, which a text made to leave it can hold beside the host name .NET gives:
        LocalHostName (Janes-MacBook-Pro) and ComputerName (Jane's MacBook Pro), from scutil. Read once; empty on
        another system, where scutil is not there, or where it gives no value. The caller's $LASTEXITCODE, which
        running scutil would set, is left as it was.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()

    if ($null -ne $script:PostureMacMachineName) { return $script:PostureMacMachineName }
    $found = [ordered]@{}
    $scutil = $(if ($IsMacOS) { Get-Command -Name scutil -CommandType Application -ErrorAction Ignore | Select-Object -First 1 })
    if ($scutil) {
        # scutil sets $LASTEXITCODE in the caller's session, which is put back as it was once its own is read. The
        # value, not the variable: the variable is the same object scutil then writes to.
        $had = $null -ne (Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue)
        $exit = $(if ($had) { (Get-Variable -Name LASTEXITCODE -Scope Global).Value })
        try {
            foreach ($key in 'LocalHostName', 'ComputerName') {
                try {
                    $value = @(& $scutil.Source --get $key 2>$null)[0]
                    if ($LASTEXITCODE -eq 0 -and $value -and ([string]$value).Trim()) { $found[$key] = ([string]$value).Trim() }
                }
                catch { Write-Verbose "scutil --get $key gave nothing: $($_.Exception.Message)" }
            }
        }
        finally {
            if ($had) { Set-Variable -Name LASTEXITCODE -Scope Global -Value $exit }
            else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
        }
    }
    $script:PostureMacMachineName = $found
    return $found
}

function Get-PostureLocalAccountName {
    <#
    .SYNOPSIS
        The account and machine names of this machine that a text made to leave it can hold, each with what it is
        written as: {user} for an account, {machine} for the computer, {domain} for the domain or computer before an
        account's backslash. From each header of -Transcript (Username, RunAs User, Machine), from this process (its user
        name, machine name and user domain) and on a Mac from scutil (Get-PostureMacMachineName). A name shorter than
        three characters, an ordinary or built-in word ($script:PostureOrdinaryAccountName), or a value that starts with
        { (a header already written as placeholders) is left out.
    .DESCRIPTION
        A Mac's computer name is a phrase (Jane's MacBook Pro): it is taken whole as {machine}, with either apostrophe,
        since macOS writes a curly one and a person typing it a straight one. Its owner's part is taken only in the
        possessive (Jane's, as {user}), which is how a device name says it (Jane's iPhone): the first name on its own
        is often an ordinary word (Will, Mark, Grant) and would take that word out of every message, and the account's
        own name, which usually holds it, is taken already.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowEmptyString()] [AllowNull()] [string] $Transcript)

    $found = [ordered]@{}
    $add = {
        param([string] $Value, [string] $As)
        $v = ([string]$Value).Trim()
        if ($v.Length -lt 3 -or $v.StartsWith('{') -or $v -in $script:PostureOrdinaryAccountName) { return }
        foreach ($k in @($found.get_Keys())) { if ([string]::Equals($k, $v, [System.StringComparison]::OrdinalIgnoreCase)) { return } }
        $found[$v] = $As
    }
    $account = {
        param([string] $Value)
        $at = $Value.LastIndexOf('\')
        if ($at -ge 0) { & $add $Value.Substring($at + 1) '{user}'; & $add $Value.Substring(0, $at) '{domain}' } else { & $add $Value '{user}' }
    }
    if ($Transcript) {
        foreach ($h in $script:PostureTranscriptHeaderPattern.Matches($Transcript)) {
            # The machine first, so that a computer name before an account's backslash is written {machine}.
            foreach ($m in [regex]::Matches($h.Value, '(?m)^Machine:[ \t]*([^\r\n]*)')) { & $add ($m.Groups[1].Value -replace '\s*\(.*$', '') '{machine}' }
            foreach ($m in [regex]::Matches($h.Value, '(?m)^(?:Username|RunAs User):[ \t]*([^\r\n]*)')) { & $account $m.Groups[1].Value.Trim() }
        }
    }
    & $add ([System.Environment]::MachineName) '{machine}'
    & $add ([System.Environment]::UserName) '{user}'
    & $add ([System.Environment]::UserDomainName) '{domain}'
    $mac = Get-PostureMacMachineName
    if ($mac.Contains('LocalHostName')) { & $add $mac['LocalHostName'] '{machine}' }
    if ($mac.Contains('ComputerName')) {
        $computer = [string]$mac['ComputerName']
        foreach ($spelled in @($computer, $computer.Replace([char]0x2019, "'"), $computer.Replace("'", [char]0x2019))) { & $add $spelled '{machine}' }
        # The owner's part, in the possessive only (see the description).
        $owner = [regex]::Match($computer, '^(?<who>[\p{L}\p{N}][\p{L}\p{N}.-]*)[''\u2019]s\s')
        if ($owner.Success) { foreach ($mark in "'", [char]0x2019) { & $add "$($owner.Groups['who'].Value)$($mark)s" '{user}' } }
    }
    return $found
}

function Hide-PostureTranscriptHeader {
    <#
    .SYNOPSIS
        A transcript with the values of its headers that name this machine written as placeholders: Username and
        RunAs User as {user}, Machine as {machine}, Host Application (the command line that started PowerShell, which
        can name a script's folder or anything passed to it) as {command}, and Configuration Name, when it has one,
        as {name}. The names the headers and this process give (Get-PostureLocalAccountName) are then taken out of the
        whole text where they are whole words, as {user}, {machine} and {domain}. The other header lines (the start
        time, the versions, the OS) stay as they are.
    .DESCRIPTION
        A header is what Start-Transcript writes after the line "PowerShell transcript start" (or "Windows PowerShell
        transcript start"), up to the line of asterisks after its own tail (Process ID, then PSVersion and the other
        name: value lines), so a command that holds a line of asterisks does not end it; a header with no such tail ends
        at its next line of asterisks. A transcript appended to holds one for each start. Host Application runs up to
        the header's last "Process ID:" line, since a command given over several lines is written whole and can hold a
        line of that name, or to the end of its line when there is no such line. A command that holds the whole tail
        (a Process ID line, a PSVersion line and a line of asterisks after them) still ends the header early. The header names are Start-Transcript's own in PowerShell 7
        (Windows PowerShell 5.1 writes the same names (verify)).

        A name shorter than three characters, or an ordinary or built-in word ($script:PostureOrdinaryAccountName), is
        taken out of the header only: in the body it would take the word with it everywhere.

        Run it on text ConvertTo-PostureSupportText has already taken through, as Export-PostureDiagnostics does: that
        finds an address holding a name (jsmith@contoso.com) whole first, which it no longer would after this.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text)

    if (-not $Text) { return $Text }
    $names = Get-PostureLocalAccountName -Transcript $Text
    $as = @{ 'Username' = '{user}'; 'RunAs User' = '{user}'; 'Machine' = '{machine}'; 'Host Application' = '{command}'; 'Configuration Name' = '{name}' }
    $line = [regex]::new('(?m)^(Username|RunAs User|Machine|Configuration Name):[ \t]*([^\r\n]*)')
    # Up to the newline before the header's last Process ID line when it has one (a command can hold a line of its own
    # that starts Process ID:), else to the end of the line.
    $command = [regex]::new('(?ms)^Host Application:[ \t]*(?:\S.*(?=\r?\nProcess ID:)|[^\r\n]*\S[^\r\n]*)')
    $said = $script:PostureTranscriptHeaderPattern.Replace($Text, [System.Text.RegularExpressions.MatchEvaluator] {
            param($header)
            $h = $command.Replace($header.Value, 'Host Application: {command}')
            $line.Replace($h, [System.Text.RegularExpressions.MatchEvaluator] {
                    param($m)
                    if (-not $m.Groups[2].Value.Trim()) { return $m.Value }
                    "$($m.Groups[1].Value): $($as[$m.Groups[1].Value])"
                })
        })
    # The names, in the body too: the longest first, whole words only.
    foreach ($name in @($names.get_Keys() | Sort-Object { - ([string]$_).Length })) {
        $said = [regex]::Replace($said, "(?<![\p{L}\p{N}])$([regex]::Escape([string]$name))(?![\p{L}\p{N}])", ([string]$names[$name]).Replace('$', '$$'), 'IgnoreCase')
    }
    return $said
}
