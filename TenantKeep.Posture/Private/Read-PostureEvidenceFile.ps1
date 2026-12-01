# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Parsed evidence files, shared by every fact provider and the report model in one evaluation, so a file several
# domains read is parsed once. Only files up to PostureEvidenceCacheLimit are kept: a list with a row per user,
# device or site is read a row at a time (Read-PostureEvidenceRow), and if something does load one whole it must
# not stay in memory for the rest of the run.
$script:PostureEvidenceCache = @{}
$script:PostureEvidenceCacheLimit = 8MB
# What the fact providers make from a large list and share for one evaluation (Get-PostureServicePrincipalSummary):
# a table that Invoke-PostureCheckEvaluation opens before the first provider and closes after the last, and $null
# outside one, where each caller makes its own. Not the evidence cache, which outlives an evaluation: a summary kept
# there would not see a change made to the parsed rows in place, as tests/PropertyContract.Tests.ps1 makes them.
$script:PostureEvaluationShared = $null

function Read-PostureEvidenceFile {
    <#
    .SYNOPSIS
        One evidence file, parsed (hashtables, depth 20): $null when it is missing, an empty array when it is empty.
        Cached by path, size and write time until Clear-PostureEvidenceCache, unless the file is larger than
        PostureEvidenceCacheLimit (8 MB): that one is parsed again each time it is asked for, and never kept.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Name
    )

    # A file left from an earlier attempt, whose step ran again and did not write it, is not this run's evidence.
    if ($Name -in @(Get-PostureStaleEvidence -Folder $Folder)) { return $null }
    $f = Join-Path $Folder "$Name.json"
    $item = Get-Item -LiteralPath $f -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    $key = "$($item.FullName)|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)"
    if ($script:PostureEvidenceCache.ContainsKey($key)) {
        if ($null -ne $script:PostureReadRecorder) { & $script:PostureReadRecorder.file $Name $script:PostureEvidenceCache[$key] }
        return , $script:PostureEvidenceCache[$key]
    }
    $text = [System.IO.File]::ReadAllText($item.FullName)
    $parsed = $(if ([string]::IsNullOrWhiteSpace($text)) { $null } else { ConvertFrom-Json -InputObject $text -AsHashtable -Depth 20 })
    $text = $null
    # An empty JSON array parses to nothing; keep it distinct from a missing file.
    if ($null -eq $parsed) { $parsed = @() }
    if ($item.Length -le $script:PostureEvidenceCacheLimit) { $script:PostureEvidenceCache[$key] = $parsed }
    if ($null -ne $script:PostureReadRecorder) { & $script:PostureReadRecorder.file $Name $parsed }
    return , $parsed
}

function Clear-PostureEvidenceCache {
    <#
    .SYNOPSIS
        Lets the parsed evidence go once an evaluation and its report are done.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ($PSCmdlet.ShouldProcess('evidence cache', 'Clear')) { $script:PostureEvidenceCache = @{}; [System.GC]::Collect() }
}

function Find-PostureEvidenceRow {
    <#
    .SYNOPSIS
        The rows of an evidence file whose -Key is one of -Value, as a hashtable keyed by that value, read a row at a
        time from the file's CSV so a 300,000-row list is never loaded to find a handful. $null when the file was not
        collected. Falls back to the JSON (through the cache) when there is no CSV.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Key,
        [AllowEmptyCollection()] [string[]] $Value = @()
    )

    if ($Name -in @(Get-PostureStaleEvidence -Folder $Folder)) { return $null }
    $csv = Join-Path $Folder "$Name.csv"
    $json = Join-Path $Folder "$Name.json"
    if (-not (Test-Path -LiteralPath $csv) -and -not (Test-Path -LiteralPath $json)) { return $null }
    $want = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Value | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
    $out = @{}
    if ($want.Count -eq 0) { return $out }
    if (Test-Path -LiteralPath $csv) {
        # Fields only, no object per row: a handful of rows out of hundreds of thousands is one array index and one
        # set lookup for each row that is not wanted. The parser knows quoted fields, doubled quotes and line
        # breaks inside a field, as Export-Csv and the stream writer write them.
        $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($csv, [System.Text.Encoding]::UTF8)
        try {
            $parser.SetDelimiters(','); $parser.HasFieldsEnclosedInQuotes = $true; $parser.TrimWhiteSpace = $false
            if ($parser.EndOfData) { return $out }
            $columns = $parser.ReadFields()
            $at = [array]::IndexOf($columns, $Key)
            if ($at -lt 0) { foreach ($i in 0..($columns.Count - 1)) { if ([string]::Equals($columns[$i], $Key, [System.StringComparison]::OrdinalIgnoreCase)) { $at = $i; break } } }
            if ($at -lt 0) { return $out }
            while (-not $parser.EndOfData) {
                $fields = $parser.ReadFields()
                if ($at -ge $fields.Count) { continue }
                $k = $fields[$at]
                if (-not $k -or -not $want.Contains($k)) { continue }
                # An empty cell is no value: a CSV writes null and a property Microsoft did not return alike (see
                # Read-PostureEvidenceRow). A row cut short has no cell at all for the columns past its end.
                $row = [ordered]@{}
                for ($i = 0; $i -lt $columns.Count -and $i -lt $fields.Count; $i++) { $row[$columns[$i]] = $(if ($fields[$i].Length -gt 0) { $fields[$i] } else { $null }) }
                $out[$k] = [pscustomobject]$row
                # The row is found by its key: a read of that property, as Get-PostureValue's would be.
                if ($null -ne $script:PostureReadRecorder) { & $script:PostureReadRecorder.row $Name $out[$k]; & $script:PostureReadRecorder.value $out[$k] $Key $false $false }
            }
        }
        finally { $parser.Dispose() }
        return $out
    }
    # Assigned first: the reader returns the array wrapped so an empty one survives, and @( ) around it would keep the wrapper.
    $all = Read-PostureEvidenceFile -Folder $Folder -Name $Name
    foreach ($row in $all) { if ($row -is [System.Collections.IDictionary]) { $k = [string](Get-PostureValue $row $Key); if ($k -and $want.Contains($k)) { $out[$k] = $row } } }
    return $out
}

function Read-PostureEvidenceRow {
    <#
    .SYNOPSIS
        Hands every row of an evidence list to -OnRow, a row at a time from its CSV, so a check over hundreds of
        thousands of devices or users keeps memory flat; through the cached JSON when there is no CSV. Returns
        $false when the file was not collected. CSV values are text: test booleans with Test-PostureTrue.
    .DESCRIPTION
        An empty cell reads as null, a property that is there with no value. A CSV has no way to leave a cell out, so
        the collectors write null and a property Microsoft did not return the same way (Write-PostureEvidence.ps1),
        and an empty cell is never a value: Test-PostureRowValue says no, and a typed read gives none. A read that
        takes null as an answer of its own (Test-PostureValuePresent, with Microsoft's meaning in a comment) takes an
        empty cell for it too. A column the file does not have is a property that is not there.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [scriptblock] $OnRow
    )

    if ($Name -in @(Get-PostureStaleEvidence -Folder $Folder)) { return $false }
    $csv = Join-Path $Folder "$Name.csv"
    if (Test-Path -LiteralPath $csv) {
        # An empty list writes an empty CSV, which Import-Csv reads as no rows. A process block, not ForEach-Object:
        # the same rows for a fifth less time, which is seconds on a list of hundreds of thousands. Each empty cell
        # becomes null before the row is handed on.
        $recorder = $script:PostureReadRecorder
        Import-Csv -LiteralPath $csv | & { process {
                foreach ($cell in $_.PSObject.Properties) { if ($cell.Value -is [string] -and $cell.Value.Length -eq 0) { $cell.Value = $null } }
                if ($null -ne $recorder) { & $recorder.row $Name $_ }
                & $OnRow $_
            } }
        return $true
    }
    $all = Read-PostureEvidenceFile -Folder $Folder -Name $Name
    if ($null -eq $all) { return $false }
    foreach ($row in $all) { if ($row) { & $OnRow $row } }
    return $true
}

function Read-PostureEvidenceJsonRow {
    <#
    .SYNOPSIS
        Hands every row of an evidence list's JSON to -OnRow, a row at a time, each as Read-PostureEvidenceFile parses
        it (a hashtable, dates as dates, a property the collector left out not there), without holding the list.
        Returns $false when the file was not collected.
    .DESCRIPTION
        For a list whose readers tell a property that is there and null from one that is not there, which the CSV
        cannot (an empty cell is both), so Read-PostureEvidenceRow would change their answers. The file is read from
        disk a few hundred rows at a time, and nothing is kept: memory stays flat whatever the size of the list.
        A row that is null is skipped, as the readers have always skipped it.

        Two cases go through Read-PostureEvidenceFile instead. When the parsed file is already in the evidence cache
        (another reader loaded it), its rows are handed on from there, so a reader sees the same rows as the rest.
        And while tests/PropertyContract.Tests.ps1 records the reads ($script:PostureReadRecorder), so that the
        test is told every row and can change it in the cache.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [scriptblock] $OnRow
    )

    if ($Name -in @(Get-PostureStaleEvidence -Folder $Folder)) { return $false }
    $item = Get-Item -LiteralPath (Join-Path $Folder "$Name.json") -ErrorAction SilentlyContinue
    if (-not $item) { return $false }
    $whole = {
        $all = Read-PostureEvidenceFile -Folder $Folder -Name $Name
        foreach ($row in $all) { if ($row) { & $OnRow $row } }
        return $true
    }
    if ($null -ne $script:PostureReadRecorder -or $script:PostureEvidenceCache.ContainsKey("$($item.FullName)|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)")) { return (& $whole) }
    $stream = [System.IO.File]::OpenRead($item.FullName)
    try {
        # The first character past any white space and byte order mark: nothing is an empty list, as the whole-file
        # reader takes it, and anything but a list is one object, read whole like any small file.
        $first = -1
        while (($b = $stream.ReadByte()) -ge 0) { if ($b -notin 0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF) { $first = $b; break } }
        if ($first -lt 0) { return $true }
        if ($first -ne 0x5B) { $stream.Dispose(); return (& $whole) }
        $stream.Position = 0
        # Run on PowerShell 7.7 (.NET 11) only; the overload (Stream, JsonSerializerOptions, CancellationToken) is in
        # .NET 6 and later, so PowerShell 7.4 on .NET 8 should have it (verify on 7.4).
        $none = [System.Threading.CancellationToken]::None
        $elements = [System.Text.Json.JsonSerializer]::DeserializeAsyncEnumerable[System.Text.Json.JsonElement]($stream, [System.Text.Json.JsonSerializerOptions]::new(), $none).GetAsyncEnumerator($none)
        # Rows are parsed in batches, as one small list each: ConvertFrom-Json is called a few hundred times fewer
        # than once a row, and gives the rows exactly as it gives them from the whole file.
        $batch = [System.Text.StringBuilder]::new()
        $inBatch = 0
        $handOn = {
            if ($inBatch -eq 0) { return }
            $null = $batch.Append(']')
            foreach ($row in (ConvertFrom-Json -InputObject $batch.ToString() -AsHashtable -Depth 20)) { if ($row) { & $OnRow $row } }
            $null = $batch.Clear()
        }
        try {
            while ($elements.MoveNextAsync().AsTask().GetAwaiter().GetResult()) {
                $null = $batch.Append($(if ($inBatch -eq 0) { '[' } else { ',' })).Append($elements.Current.GetRawText())
                $inBatch++
                if ($inBatch -ge 500 -or $batch.Length -ge 1MB) { . $handOn; $inBatch = 0 }
            }
            . $handOn
        }
        finally { $elements.DisposeAsync().AsTask().GetAwaiter().GetResult() }
    }
    finally { $stream.Dispose() }
    return $true
}

function Test-PostureTrue {
    <#
    .SYNOPSIS
        True for $true and for the text True, as a CSV row carries it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Value)
    return ($Value -is [bool] -and $Value) -or ([string]$Value -eq 'True')
}
