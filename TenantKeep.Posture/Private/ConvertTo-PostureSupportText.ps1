# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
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
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [AllowNull()] [string] $Text,
        [string[]] $Name = @(),
        # The names the run's evidence holds, ready to be found (Get-PostureSupportNameIndex).
        [hashtable] $Index,
        # The client folder's own name.
        [string] $Folder
    )

    if (-not $Text) { return '' }
    # What is taken out is a character of its own until the end (private use, so no word and no shape), so that nothing
    # put in is taken for a name: a group called name must not make {name} into {{name}}.
    $put = [ordered]@{ '{name}' = [string][char]0xE000; '{user}' = [string][char]0xE001; '{site}' = [string][char]0xE002; '{id}' = [string][char]0xE003; '{ip}' = [string][char]0xE004; '{resource}' = [string][char]0xE005; '<run folder>' = [string][char]0xE006; '{tenant}.onmicrosoft.com' = [string][char]0xE007; '{client}' = [string][char]0xE008 }
    # Before the names, which would change a folder that holds one.
    $t = (ConvertTo-PostureUnresolvedCommand -Text $Text -As '<run folder>').Replace('<run folder>', $put['<run folder>'])
    $t = ConvertTo-PostureTildePath -Text $t -Anywhere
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
            return (ConvertTo-PostureSupportText -Text $Node -Name $Name -Index $Index -Folder $Folder)
        }
        if ($Node -is [System.Collections.IDictionary]) { $out = [ordered]@{}; foreach ($k in @($Node.get_Keys())) { $out[$k] = & $clean $Node[$k] ([string]$k) }; return $out }
        if ($Node -is [System.Collections.IList]) { $list = [System.Collections.Generic.List[object]]::new(); foreach ($x in $Node) { $list.Add((& $clean $x $Key)) }; return , $list.ToArray() }
        return (ConvertTo-PostureSupportText -Text ([string]$Node) -Name $Name -Index $Index -Folder $Folder)
    }
    $one = {
        param([string] $Json, [switch] $Compress)
        try { $doc = ConvertFrom-PostureJson -Json $Json -Depth 30 } catch { return (ConvertTo-PostureSupportText -Text $Json -Name $Name -Index $Index -Folder $Folder) }
        if ($doc -is [string] -or $null -eq $doc) { return (ConvertTo-PostureSupportText -Text $Json -Name $Name -Index $Index -Folder $Folder) }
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
        and addresses are taken out (ConvertTo-PostureSupportText), and with -RunFolder the run's folder and the
        folders above it too.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Failure,
        [string] $RunName,
        [string] $Build,
        [string[]] $Name = @(),
        [hashtable] $Index,
        # The run's folder: for the block a copy made to share shows, it and the folders above it are written by what
        # they are before anything else is taken out (Hide-PostureLocalFolder), so an id or a name in a folder above
        # the run cannot leave the rest of the path standing.
        [string] $RunFolder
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
        "Message: $(if ($RunFolder) { Hide-PostureLocalFolder -Text ([string](& $v 'message')) -Folder @{ $RunFolder = '<run folder>' } -Above $RunFolder } else { & $v 'message' })"
        'Where:'
        @(@(& $v 'where') | Where-Object { $_ } | ForEach-Object { "  $_" })
    )
    $text = (@($lines) | Where-Object { $null -ne $_ }) -join "`n"
    # The message on its own first (a message cut short ends there), then the whole block.
    if ($RunFolder) { $text = Hide-PostureLocalFolder -Text $text -Folder @{ $RunFolder = '<run folder>' } -Above $RunFolder }
    return (ConvertTo-PostureSupportText -Text $text -Name $Name -Index $Index)
}
