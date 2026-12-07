# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Import-PostureBaseline {
    <#
    .SYNOPSIS
        Loads a baseline (spec 10.1) by name from baselines/ or by path: check selection, per-check thresholds, severity overrides.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Baseline
    )

    $ErrorActionPreference = 'Stop'
    $file = if (Test-Path -LiteralPath $Baseline -PathType Leaf) { $Baseline } else { Join-Path (Get-PostureDataFolder -Name 'baselines') "$Baseline.json" }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Baseline not found: $Baseline (looked for $file)" }
    $b = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 20
    return [ordered]@{
        name        = [string]$(if ($b['name']) { $b['name'] } else { [System.IO.Path]::GetFileNameWithoutExtension($file) })
        description = [string]$b['description']
        checks      = @($(if ($b.Contains('checks')) { $b['checks'] } else { '*' }))
        exclude     = @($(if ($b.Contains('exclude')) { $b['exclude'] } else { @() }))
        thresholds  = $(if ($b['thresholds']) { $b['thresholds'] } else { @{} })
        severity    = $(if ($b['severity']) { $b['severity'] } else { @{} })
        frameworks  = @($(if ($b.Contains('frameworks')) { $b['frameworks'] } else { @() }))
        crosswalk   = $(if ($b.Contains('crosswalk') -and $b['crosswalk']) { $b['crosswalk'] } else { $null })
        path        = (Resolve-Path -LiteralPath $file).Path
    }
}

function Import-PostureProfile {
    <#
    .SYNOPSIS
        Loads profile.json (spec 10.2) over defaults. Without a path, returns an "unknown" profile. It names no
        licences, so the licence gate reads them from the evidence or, failing that, treats them as not known
        (Invoke-PostureCheckEvaluation).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [string] $Path
    )

    $ErrorActionPreference = 'Stop'
    $model = [ordered]@{
        present               = $false
        clientName            = $null
        licenses              = @()
        # Licences the subscriptions the profile was made from could not show either way, token to the names that
        # leave each unknown (New-PostureProfile). Read as not known by the licence gate (Get-PostureHeldLicence).
        # $null, not empty, when the profile has no record: an empty record says detection found nothing unknown, so
        # the list is every licence; no record is a profile written by hand (Get-PostureUnresolvedLicence).
        licensesUnknown       = $null
        platforms             = @()
        goals                 = @()
        identityModel         = $null
        byod                  = $null
        externalCollaboration = $null
        copilot               = $null
        azure                 = $null
        thirdParty            = @{}
        frameworks            = @()
        thresholds            = @{}
        breakGlass            = @()
        partnerDomains        = @()
        audience              = 'technical'
        cadence               = $null
        tenantId              = $null
        sharePointClientId    = $null
        clientId              = $null
        servicesClientId      = $null
        operations            = @{}
        attestations          = @{}
        path                  = $null
    }
    if (-not $Path) { return $model }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "profile.json not found: $Path" }
    $p = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 20
    foreach ($key in @($model.Keys)) {
        if ($key -in 'present', 'path') { continue }
        if ($p.Contains($key)) { $model[$key] = $(if ($model[$key] -is [array]) { @($p[$key]) } else { $p[$key] }) }
    }
    $model.present = $true
    $model.path = (Resolve-Path -LiteralPath $Path).Path
    return $model
}

function Import-PostureException {
    <#
    .SYNOPSIS
        Loads exceptions.json (spec 10.1): accepted risk per check or per object, with justification, owner, approver and expiry.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [string] $Path,
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    if (-not $Path) { return @() }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "exceptions.json not found: $Path" }
    $doc = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 10
    $list = if ($doc -is [System.Collections.IDictionary] -and $doc.Contains('exceptions')) { @($doc['exceptions']) } else { @($doc) }
    $out = foreach ($e in $list) {
        if (-not $e['check']) { throw 'An exception entry has no check id.' }
        $expires = ConvertTo-PostureUtcDateTime (Get-PostureValue $e 'expires')
        [ordered]@{
            check         = [string]$e['check']
            object        = $(if ($e['object']) { [string]$e['object'] } else { $null })
            justification = [string](Get-PostureValue $e 'justification')
            owner         = [string](Get-PostureValue $e 'owner')
            approver      = [string](Get-PostureValue $e 'approver')
            expires       = $expires
            expired       = [bool]($expires -and $expires -lt $AsOf)
        }
    }
    return @($out)
}

function Read-PostureExceptionFile {
    <#
    .SYNOPSIS
        The entries of exceptions.json as written, for the cmdlets that change it. Missing file: an empty list.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary[]])]
    param(
        [Parameter(Mandatory)] [string] $Path
    )

    $ErrorActionPreference = 'Stop'
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $text = Get-Content -Raw -LiteralPath $Path
    if ([string]::IsNullOrWhiteSpace($text)) { return @() }
    # The module's reader: the callers write the file back, and a date stays the text it was.
    try { $doc = ConvertFrom-PostureJson -Json $text -Depth 10 }
    catch { throw "$Path is not valid JSON ($($_.Exception.Message)). Fix or remove it, then run the command again." }
    $list = if ($doc -is [System.Collections.IDictionary] -and $doc.Contains('exceptions')) { @($doc['exceptions']) } else { @($doc) }
    return @($list | Where-Object { $_ -is [System.Collections.IDictionary] })
}
