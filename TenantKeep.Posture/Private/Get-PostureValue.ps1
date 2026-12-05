# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Set by tests/PropertyContract.Tests.ps1 only: it is told every parsed evidence file (Read-PostureEvidenceFile) and
# every read made through Get-PostureValue, so the test knows which property of which file each provider reads. Null
# in every run, where it costs one comparison per read.
$script:PostureReadRecorder = $null

# What a collector's projection holds for a property the object Microsoft sent did not have
# (Get-PostureReturnedValue). The evidence writers leave such a property out of a JSON row and write an empty cell for
# it in a CSV (Write-PostureEvidence, Add-PostureEvidenceRow), and every read here answers it as not there, so it
# never reaches a file and a row still held in memory reads as it did before. One object, compared by reference.
$script:PostureNotReturned = [pscustomobject]@{ PSTypeName = 'TenantKeep.Posture.NotReturned' }

function Get-PostureReturnedValue {
    <#
    .SYNOPSIS
        For a collector's row: the value at a path, as Get-PostureValue gives it, or the not-returned marker when the
        object does not have the property (or a step of the path). -Then turns a value that was returned into what
        the row holds (a cast, a date); it is not called for one that was not.
    .DESCRIPTION
        A row built from these tells "Microsoft did not send it" from "Microsoft sent it empty": written, a property
        that was not returned is left out of the JSON row (and is an empty cell in the CSV, which has no other way to
        say so), and one returned as null stays null (the evidence contract). A list comes out as Get-PostureValue
        gives it, so what is written for a property that was returned is what it was before.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path,
        [scriptblock] $Then
    )

    # One key of a dictionary, the most common case, without the walk: this runs for every property of every row
    # of a list of hundreds of thousands.
    if ($Object -is [System.Collections.IDictionary] -and -not $Path.Contains('.')) {
        if (-not $Object.Contains($Path)) { return $script:PostureNotReturned }
        $value = $Object[$Path]
        # A row a collector still holds, projected again: what was not returned stays not returned.
        if ([object]::ReferenceEquals($value, $script:PostureNotReturned)) { return $value }
    }
    else {
        $at = Resolve-PostureValuePath -Object $Object -Path $Path
        if (-not $at.found) { return $script:PostureNotReturned }
        $value = $at.value
    }
    if ($Then) { return (& $Then $value) }
    return $value
}

function Test-PostureNotReturned {
    <#
    .SYNOPSIS
        True for the marker Get-PostureReturnedValue gives for a property the object did not have.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter()] [AllowNull()] [object] $Value)

    return [object]::ReferenceEquals($Value, $script:PostureNotReturned)
}

function Get-PostureValue {
    <#
    .SYNOPSIS
        Walks a dotted path through nested hashtables from Graph wire JSON. Returns $null for any missing segment.
    .DESCRIPTION
        Graph omits properties it has no value for, and Set-StrictMode makes a missing member an error. Every read
        of a row property, nested or not, goes through here, so a sparse row never throws and a property that is
        not there reads as $null, which a fact provider passes on as unknown (the evidence contract). A key that
        itself contains a dot, such as '@odata.type', is found as it is written before the path is walked: asked
        for by this function it used to come back empty, which left the type and the IP ranges out of the named
        locations table.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path,
        # The property not being there is an answer of its own, which the caller states in a comment at the read
        # (evidence from a collector that did not write it, whose meaning is known). Changes nothing here; it tells
        # tests/PropertyContract.Tests.ps1 that this read is allowed to answer without the property.
        [switch] $AbsentIsAnswer
    )

    $ErrorActionPreference = 'Stop'
    if ($null -ne $script:PostureReadRecorder) { & $script:PostureReadRecorder.value $Object $Path $AbsentIsAnswer.IsPresent }
    if ($Object -is [System.Collections.IDictionary] -and $Path.Contains('.') -and $Object.Contains($Path)) { $x = $Object[$Path]; if ([object]::ReferenceEquals($x, $script:PostureNotReturned)) { return $null }; return $x }
    $current = $Object
    foreach ($segment in $Path.Split('.')) {
        if ($null -eq $current) { return $null }
        if ($current -is [System.Collections.IDictionary]) {
            if (-not $current.Contains($segment)) { return $null }
            $current = $current[$segment]
        }
        elseif ($current.PSObject.Properties.Name -contains $segment) {
            $current = $current.$segment
        }
        else {
            return $null
        }
    }
    # A row a collector still holds: a property that was not returned is not there.
    if ([object]::ReferenceEquals($current, $script:PostureNotReturned)) { return $null }
    return $current
}

function Test-PostureRowValue {
    <#
    .SYNOPSIS
        True when every row has a value at every path: a fact judged on these properties can be stated. False when
        any row lacks one, has it with no value, or is no row at all, which leaves the fact unknown (the evidence
        contract). An empty list is a value.
    .DESCRIPTION
        A count over rows is only as good as the property it counts on: a row whose AutoForwardingMode is not there
        is not a row that forwards, or one that does not. A provider asks this before it states such a fact and sets
        the fact to $null when it says no.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()] [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Path
    )

    foreach ($r in @($Row)) {
        if ($null -eq $r) { return $false }
        foreach ($p in $Path) {
            $at = Resolve-PostureValuePath -Object $r -Path $p
            if (-not $at.found -or $null -eq $at.value) { return $false }
        }
    }
    return $true
}

function Test-PostureValuePresent {
    <#
    .SYNOPSIS
        True when the path is there in the object, with a value or with null. For a property whose null Microsoft
        documents as a value of its own ("never signed in", "none configured"): there and null keeps that meaning,
        not there is unknown.
    .DESCRIPTION
        The collectors leave out of a row a property the object did not have, so a property that is there and null
        is Microsoft's null. A read that relies on this says so in a comment, with Microsoft's words.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path,
        # As for Get-PostureValue: not there is an answer of its own, stated in a comment at the read.
        [switch] $AbsentIsAnswer
    )

    return [bool](Resolve-PostureValuePath -Object $Object -Path $Path -AbsentIsAnswer:$AbsentIsAnswer -Presence).found
}

function Resolve-PostureValuePath {
    <#
    .SYNOPSIS
        The walk Get-PostureValue makes, answered as found and value, so that a list (even an empty one) comes back
        whole and a property that is there and null is told apart from one that is not there.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path,
        [switch] $AbsentIsAnswer,
        # The caller asks whether the property is there, not what it holds (Test-PostureValuePresent and
        # Test-PostureRowPresent). Changes nothing here; tests/PropertyContract.Tests.ps1 is told, because an empty
        # CSV cell reads as there and null, which such a read takes as Microsoft's null.
        [switch] $Presence
    )

    if ($null -ne $script:PostureReadRecorder) { & $script:PostureReadRecorder.value $Object $Path $AbsentIsAnswer.IsPresent $Presence.IsPresent }
    if ($null -eq $Object) { return @{ found = $false; value = $null } }
    $current = $Object
    if ($Object -is [System.Collections.IDictionary] -and $Path.Contains('.') -and $Object.Contains($Path)) { $current = $Object[$Path] }
    else {
        foreach ($segment in $Path.Split('.')) {
            if ($null -eq $current) { return @{ found = $false; value = $null } }
            if ($current -is [System.Collections.IDictionary]) {
                if (-not $current.Contains($segment)) { return @{ found = $false; value = $null } }
                $current = $current[$segment]
            }
            elseif ($current.PSObject.Properties.Name -contains $segment) { $current = $current.$segment }
            else { return @{ found = $false; value = $null } }
        }
    }
    # A row a collector still holds: a property that was not returned is not there.
    if ([object]::ReferenceEquals($current, $script:PostureNotReturned)) { return @{ found = $false; value = $null } }
    return @{ found = $true; value = $current }
}

function Get-PostureNumber {
    <#
    .SYNOPSIS
        A row property as a number, or $null when it is not there, is null, or is not a number. Never 0 for nothing.
    #>
    [CmdletBinding()]
    [OutputType([long], [double])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path
    )

    $x = Get-PostureValue $Object $Path
    if ($null -eq $x -or ($x -is [string] -and -not $x.Trim())) { return $null }
    $n = 0.0
    if ($x -is [bool] -or -not [double]::TryParse([string]$x, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $null }
    # A whole number stays whole, as the count it was: 3, never 3.0, in checks.json.
    if ($n -eq [Math]::Truncate($n) -and [Math]::Abs($n) -lt 9e15) { return [long]$n }
    return $n
}

function Get-PostureFlag {
    <#
    .SYNOPSIS
        A row property as $true or $false (a JSON boolean, or True and False as a CSV carries them), or $null when it
        is not there, is null, or is neither. Never $false for nothing.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path
    )

    return (ConvertTo-PostureBool (Get-PostureValue $Object $Path))
}

function ConvertTo-PostureBool {
    <#
    .SYNOPSIS
        A value from the tenant as $true or $false: a real boolean, or the text true or false in any case (as a CSV
        or some APIs carry it). Anything else, null included, is $null: not known, never false.
    .DESCRIPTION
        In place of a [bool] cast on what a service sent. [bool] turns the text "false" into $true, and any object,
        any other text and any number but 0 into $true as well, so a property Microsoft changed from a boolean to
        text or to an object would read as on. Text is taken only when it is the whole word, with no space around it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Position = 0)] [AllowNull()] [object] $Value)

    if ($Value -is [bool]) { return $Value }
    if ($Value -is [string]) {
        if ([string]::Equals($Value, 'true', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ([string]::Equals($Value, 'false', [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    return $null
}

function Copy-PostureRow {
    <#
    .SYNOPSIS
        A copy of an evidence row with some properties set to other values, for a provider that works out what a row
        it does not know the state of would mean in each state it could have (alternatives, Invoke-PostureCheckEvaluation).
    .DESCRIPTION
        A shallow copy: the row itself, which the evidence cache shares with every provider, is not touched.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Row,
        [Parameter(Mandatory)] [hashtable] $Set
    )

    $copy = [ordered]@{}
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in @($Row.get_Keys())) { $copy[$k] = $Row[$k] } }
    else { foreach ($p in @($Row.PSObject.Properties)) { $copy[$p.Name] = $p.Value } }
    foreach ($k in @($Set.get_Keys())) { $copy[$k] = $Set[$k] }
    $copy
}

function Get-PostureText {
    <#
    .SYNOPSIS
        A row property as text, or $null when it is not there or is null. Never '' for nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()] [AllowNull()] [object] $Object,
        [Parameter(Mandatory)] [string] $Path
    )

    $x = Get-PostureValue $Object $Path
    if ($null -eq $x) { return $null }
    return [string]$x
}

function Test-PostureRowPresent {
    <#
    .SYNOPSIS
        True when every row has every path, with a value or with null. For a property the collector writes on every
        row whose null is a value of its own (a setting whose kind the collector does not read), as
        Test-PostureValuePresent is for one row.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()] [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Path
    )

    foreach ($r in @($Row)) {
        if ($null -eq $r) { return $false }
        foreach ($p in $Path) { if (-not (Resolve-PostureValuePath -Object $r -Path $p -Presence).found) { return $false } }
    }
    return $true
}
