# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# A script's path, which can name the account in a folder above it: in a line of a stack trace, from the comma to
# ": line N", spaces and all; and elsewhere, an absolute path (/, a drive or \\server) with no space in it. Not one that
# starts with ~, <module> or <run folder>, and not a web address; a file address (file:///opt/x.ps1, file:///C:/x.ps1)
# is one. One under a folder above the run keeps that folder's placeholder and loses the folders between, which can
# name the account too: in a stack trace whatever they hold, and elsewhere where they hold no space.
$script:PostureScriptAboveRunPattern = [regex]::new('(?m)(?<=\bat [^\r\n]*?, <a folder of this machine>[\\/])[^\r\n]*?[\\/]([^\\/\r\n]+\.ps[md]?1)(?=: line \d+)', 'IgnoreCase, CultureInvariant')
$script:PostureScriptFramePattern = [regex]::new('(?m)(?<=\bat [^\r\n]*?, )(?:[A-Za-z]:)?[\\/][^\r\n]*?[\\/]([^\\/\r\n]+\.ps[md]?1)(?=: line \d+)', 'IgnoreCase, CultureInvariant')
$script:PostureScriptAboveRunPathPattern = [regex]::new('(?<=<a folder of this machine>[\\/])(?:[^\s\\/''"<>:|*?]+[\\/]+)+(?=[^\s\\/''"<>:|*?]+\.ps[md]?1(?![\w.-]))', 'IgnoreCase, CultureInvariant')
$script:PostureScriptPathPattern = [regex]::new('(?:(?<![\w.~<>:/\\\uE000-\uF8FF-])file://(?:/(?=[A-Za-z]:))?|(?<![\w.~<>:/\\\uE000-\uF8FF-]))(?:[A-Za-z]:)?[\\/]{1,2}(?:[^\s\\/''"<>:|*?]+[\\/]+)+([^\s\\/''"<>:|*?]+\.ps[md]?1)(?![\w.-])', 'IgnoreCase, CultureInvariant')

function ConvertTo-PostureSupportText {
    <#
    .SYNOPSIS
        Text with the tenant's names taken out, for logs an admin sends to whoever supports the module: the names the
        caller knows (tenant, client, account) first, then email addresses, onmicrosoft.com names, SharePoint
        addresses, ids, IP addresses and the home folder.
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
        trace (at Get-Thing, /opt/tools/Get-Thing.ps1: line 4), whatever its folder holds, spaces included, and
        elsewhere where its path has no space in it. A script under the run's folder is written by that folder, one
        under a folder above it as <a folder of this machine> and its file name in a stack trace, one under the home
        folder starts with ~, and the module's own with <module>.

        The account and the machine this process runs as, and those -LocalName gives (Get-PostureLocalAccountName), are
        taken out where they are whole words, as {user}, {machine} and {domain}: a message can name them outside a
        path, which the ~ rule does not see.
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
    # put in is taken for a name: a group called name must not make {name} into {{name}}.
    $put = [ordered]@{ '{name}' = [string][char]0xE000; '{user}' = [string][char]0xE001; '{site}' = [string][char]0xE002; '{id}' = [string][char]0xE003; '{ip}' = [string][char]0xE004; '{resource}' = [string][char]0xE005; '<run folder>' = [string][char]0xE006; '{tenant}.onmicrosoft.com' = [string][char]0xE007; '{client}' = [string][char]0xE008; '{machine}' = [string][char]0xE009; '{domain}' = [string][char]0xE00A }
    # Before the names, which would change a folder that holds one.
    $t = (ConvertTo-PostureUnresolvedCommand -Text $Text -As '<run folder>').Replace('<run folder>', $put['<run folder>'])
    # Before the ~ rule, which would leave a run under the home folder no longer found by its whole path.
    $t = Hide-PostureRunAndClientFolder -Text $t -RunFolder $RunFolder -ClientFolder $ClientFolder
    $t = ConvertTo-PostureTildePath -Text $t -Anywhere
    # A script anywhere else outside the home folder: its file name only. What is left of a path now starts with ~ or
    # a placeholder (<module>, <run folder>, <a folder of this machine>), which neither pattern takes as a path.
    $t = $script:PostureScriptAboveRunPattern.Replace($t, '$1')
    $t = $script:PostureScriptFramePattern.Replace($t, '$1')
    $t = $script:PostureScriptAboveRunPathPattern.Replace($t, '')
    $t = $script:PostureScriptPathPattern.Replace($t, '$1')
    # The client folder, as a part of a path and nowhere else: its name can be an ordinary word.
    if ($Folder) { $t = [regex]::Replace($t, "(?<=[\\/])$([regex]::Escape($Folder))(?=[\\/'`"\s]|$)", $put['{client}'], 'IgnoreCase') }
    # Unique first, then longest first: -Unique on a length key would drop a different name of the same length. Whole
    # words: a client called client is not in clients.
    foreach ($n in @($Name | Where-Object { $_ -and $_.Length -ge 2 } | Select-Object -Unique | Sort-Object { - $_.Length })) { $t = [regex]::Replace($t, "(?<![\p{L}\p{N}])$([regex]::Escape($n))(?![\p{L}\p{N}])", $put['{name}'], 'IgnoreCase') }
    if ($Index) {
        # Every name in the run's evidence. What the rules below find by its shape is left to them, so a sign-in name
        # is a {user} as before and an id of Microsoft's stays.
        $t = Hide-PostureName -Text $t -Index $Index -Pattern $script:PostureShapePattern -Replace {
            param([string] $Value, [string] $Kind)
            if ($Kind -eq 'keep') { return $Value }
            if ($Kind -eq 'resource' -and $Value.StartsWith('/')) { return $put['{resource}'] }
            if ($Value -match '@' -and $Kind -eq 'user') { return $put['{user}'] }
            if ($Kind -in 'site', 'domain', 'id', 'sid', 'ip' -and $script:PostureShapePattern.IsMatch($Value)) { return $(if ($Kind -eq 'sid') { $put['{id}'] } else { $Value }) }
            return $put['{name}']
        }
    }
    $t = $t -replace '[A-Za-z0-9._%+''#-]{1,128}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}', $put['{user}']
    $t = $t -replace '(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}(-my|-admin)?\.sharepoint\.(com|us|cn|de)[^\s"''<>]*', $put['{site}']
    $t = $t -replace '(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}\.onmicrosoft\.com', $put['{tenant}.onmicrosoft.com']
    # Microsoft's first-party app and resource ids say which service answered; the rest name the tenant's objects.
    $keep = '00000003-0000-0000-c000-000000000000|00000003-0000-0ff1-ce00-000000000000|00000002-0000-0ff1-ce00-000000000000|48ac35b8-9aa8-4d74-927d-1f4a14a0b239|797f4846-ba00-4fd7-ba43-dac1f8f63013|fb78d390-0c51-40cd-8e17-fdbfab77341b|00000000-0000-0000-0000-000000000000'
    $t = [regex]::Replace($t, '[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}', [System.Text.RegularExpressions.MatchEvaluator] { param($m) if ($m.Value -match "^($keep)$") { $m.Value } else { $put['{id}'] } })
    $t = $t -replace '(?<![\d.])(\d{1,3}\.){3}\d{1,3}(?![\d.])', $put['{ip}']
    # The account and the machine last, after the paths and the address rules: an address that holds one (jsmith@...,
    # contoso.sharepoint.com) is found whole first, which it no longer would be with a placeholder in it.
    foreach ($n in @($LocalName.get_Keys() | Sort-Object { - ([string]$_).Length })) { $t = [regex]::Replace($t, "(?<![\p{L}\p{N}])$([regex]::Escape([string]$n))(?![\p{L}\p{N}])", $put[[string]$LocalName[$n]], 'IgnoreCase') }
    foreach ($k in $put.get_Keys()) { $t = $t.Replace($put[$k], $k) }
    return $t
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
        "Run: $RunName  Failed at: $(& $v 'timeUtc')"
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
# (Get-PostureLocalAccountName): taken out everywhere, they would take the word with them (Connect-AzureAD).
$script:PostureOrdinaryAccountName = @('admin', 'administrator', 'administrators', 'user', 'users', 'root', 'runner', 'system', 'local', 'localhost', 'guest', 'default', 'server', 'host', 'build', 'agent', 'AzureAD', 'WORKGROUP', 'NT AUTHORITY', 'NT SERVICE', 'BUILTIN', 'NETWORK SERVICE', 'LOCAL SERVICE', 'Window Manager', 'Font Driver Host', 'IIS APPPOOL', 'MicrosoftAccount')
# This process's own names, read once (ConvertTo-PostureSupportText).
$script:PostureProcessAccountName = $null

function Get-PostureLocalAccountName {
    <#
    .SYNOPSIS
        The account and machine names of this machine that a text made to leave it can hold, each with what it is
        written as: {user} for an account, {machine} for the computer, {domain} for the domain or computer before an
        account's backslash. From each header of -Transcript (Username, RunAs User, Machine) and from this process
        (its user name, machine name and user domain). A name shorter than three characters, or an ordinary or built-in
        word ($script:PostureOrdinaryAccountName), is left out.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowEmptyString()] [AllowNull()] [string] $Transcript)

    $found = [ordered]@{}
    $add = {
        param([string] $Value, [string] $As)
        $v = ([string]$Value).Trim()
        if ($v.Length -lt 3 -or $v -in $script:PostureOrdinaryAccountName) { return }
        foreach ($k in @($found.get_Keys())) { if ([string]::Equals($k, $v, [System.StringComparison]::OrdinalIgnoreCase)) { return } }
        $found[$v] = $As
    }
    $account = {
        param([string] $Value)
        $at = $Value.LastIndexOf('\')
        if ($at -ge 0) { & $add $Value.Substring($at + 1) '{user}'; & $add $Value.Substring(0, $at) '{domain}' } else { & $add $Value '{user}' }
    }
    if ($Transcript) {
        foreach ($h in [regex]::Matches($Transcript, '(?ms)^(?:Windows )?PowerShell transcript start\r?$.*?^\*{10,}')) {
            # The machine first, so that a computer name before an account's backslash is written {machine}.
            foreach ($m in [regex]::Matches($h.Value, '(?m)^Machine:[ \t]*([^\r\n]*)')) { & $add ($m.Groups[1].Value -replace '\s*\(.*$', '') '{machine}' }
            foreach ($m in [regex]::Matches($h.Value, '(?m)^(?:Username|RunAs User):[ \t]*([^\r\n]*)')) { & $account $m.Groups[1].Value.Trim() }
        }
    }
    & $add ([System.Environment]::MachineName) '{machine}'
    & $add ([System.Environment]::UserName) '{user}'
    & $add ([System.Environment]::UserDomainName) '{domain}'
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
        transcript start"), up to its next line of asterisks; a transcript appended to holds one for each start. Host
        Application runs up to the line "Process ID:", since a command given over several lines is written whole, or to
        the end of its line when there is no such line. The header names are Start-Transcript's own in PowerShell 7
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
    # Up to the newline before Process ID when the header has one, else to the end of the line.
    $command = [regex]::new('(?ms)^Host Application:[ \t]*(?:\S.*?(?=\r?\nProcess ID:)|[^\r\n]*\S[^\r\n]*)')
    $said = [regex]::Replace($Text, '(?ms)^(?:Windows )?PowerShell transcript start\r?$.*?^\*{10,}', [System.Text.RegularExpressions.MatchEvaluator] {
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
