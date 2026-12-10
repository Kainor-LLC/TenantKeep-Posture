# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The SharePoint Advanced Management "Site permissions across your organization" report, downloaded by the admin from
# the SharePoint admin center (no Graph, REST or PnP surface reads it, and starting one is a service-side job, so the
# module never does). Column names from Microsoft Learn, data-access-governance-site-permissions-report (verify
# against a real export; matched case-insensitively).
$script:PostureSharingColumns = [ordered]@{
    url        = 'Site URL'
    anyone     = 'Anyone link count'
    org        = 'People In Your Org link count'
    eeeu       = 'EEEU permission count'
    everyone   = 'Everyone permission count'
    name       = 'Site Name'
    label      = 'Site Sensitivity'
    reportDate = 'Report Date'
    tenant     = 'TenantID'
}

function ConvertTo-PostureReportDate {
    <#
    .SYNOPSIS
        The date inside a downloaded report, as UTC, or nothing when the text does not say one day and no other.
    .DESCRIPTION
        Microsoft documents the column as the time the report was generated, not how it is written (page
        data-access-governance-site-permissions-report, 2026-07-16; verify against a real export). Read the same way on
        every machine: year first, a month by name, or month and day by number where only one order is possible. A day
        that could be a month, a day-first date, a two-digit year or a date ahead of now is nothing. Fourteen hours ahead
        is allowed, the furthest a zone is from UTC, for text with no zone in it.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    $ErrorActionPreference = 'Stop'
    $t = "$Text".Trim()
    $slashed = [regex]::Match($t, '^(\d{1,2})/(\d{1,2})/\d{4}(\s|$)')
    if ($slashed.Success) {
        $month = [int]$slashed.Groups[1].Value; $day = [int]$slashed.Groups[2].Value
        if ($month -gt 12 -or ($day -le 12 -and $day -ne $month)) { return $null }
    }
    elseif ($t -notmatch '^\d{4}-\d{2}-\d{2}([T ]|$)' -and $t -notmatch '^[A-Za-z]{3,9}\.? \d{1,2},? \d{4}(\s|$)' -and $t -notmatch '^\d{1,2} [A-Za-z]{3,9}\.? \d{4}(\s|$)') { return $null }
    $read = [System.DateTimeOffset]::MinValue
    if (-not [System.DateTimeOffset]::TryParse($t, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$read)) { return $null }
    if ($read.UtcDateTime -gt [datetime]::UtcNow.AddHours(14)) { return $null }
    return $read.UtcDateTime
}

function Test-PostureSharingReport {
    <#
    .SYNOPSIS
        Reads a CSV's header and first row: whether it is a site permissions report, of SharePoint or of OneDrive, its
        report date and tenant id. A file that cannot be read as a CSV is not one, and problem says why.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    $ErrorActionPreference = 'Stop'
    $first = @(); $problem = ''; $missing = @()
    try {
        $header = @("$(Get-Content -LiteralPath $Path -TotalCount 1)" -split ',' | ForEach-Object { $_.Trim().Trim('"') })
        $missing = @('url', 'anyone', 'org', 'eeeu', 'everyone' | Where-Object { $script:PostureSharingColumns[$_] -notin $header })
        if ($missing.Count -eq 0) { $first = @(Import-Csv -LiteralPath $Path | Select-Object -First 1) }
    }
    catch { $problem = [string]$_.Exception.Message }
    $date = $null; $dateText = ''; $tenant = $null; $oneDrive = $false
    if ($first.Count -gt 0) {
        $col = { param($k) $n = $script:PostureSharingColumns[$k]; $p = $first[0].PSObject.Properties | Where-Object { $_.Name -eq $n } | Select-Object -First 1; if ($p) { [string]$p.Value } }
        $dateText = [string](& $col 'reportDate')
        $date = ConvertTo-PostureReportDate -Text $dateText
        $tenant = & $col 'tenant'
        # SharePoint and OneDrive are separate reports; the first site tells which this is.
        $oneDrive = [string](& $col 'url') -match '-my\.sharepoint\.'
    }
    return @{ valid = $missing.Count -eq 0 -and -not $problem; missing = $missing; problem = $problem; reportDate = $date; reportDateText = $dateText; tenantId = $tenant; empty = $first.Count -eq 0; oneDrive = $oneDrive }
}

function Add-PostureSharingReportFile {
    <#
    .SYNOPSIS
        Files one "Site permissions across your organization" CSV in the client folder's imports/sam-dag, named by
        workload and report date. Returns where it went.
    .DESCRIPTION
        The checks, before anything is copied: the file is that report (its columns), it has sites, and it is this
        tenant's when both the file and the caller say which. With -Strict a file that is not the report throws
        with where to get it, which is right for a file the admin named. Without it such a file returns nothing:
        a CSV of something else saved in imports/ is not an error. Either way the report of another tenant, or
        one with no sites, throws. Without -Strict a report already filed, byte for byte, also returns nothing.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Client,
        [Parameter(Mandatory)] [string] $Path,
        [string] $TenantId,
        [switch] $Strict
    )

    $ErrorActionPreference = 'Stop'
    $full = $Path
    $info = Test-PostureSharingReport -Path $full
    if (-not $info.valid) {
        if (-not $Strict) { return $null }
        if ($info.problem) { throw "$full could not be read as a CSV file: $($info.problem)" }
        throw "$full is not the Site permissions across your organization report: no $($info.missing | ForEach-Object { "'$($script:PostureSharingColumns[$_])'" }) column. In the SharePoint admin center choose Reports, Data access governance, Site permissions across your organization, then Download CSV."
    }
    if ($info.empty) { throw "$full has a header and no sites. Download it again once the report shows as ready." }
    if ($TenantId -and $info.tenantId -and $info.tenantId -ne $TenantId) { throw "$full is for tenant $($info.tenantId), not $TenantId. Nothing was filed." }
    $stamp = $(if ($info.reportDate) { $info.reportDate.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { [datetime]::UtcNow.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) })
    $workload = $(if ((Import-Csv -LiteralPath $full | Select-Object -First 1).'Site URL' -match '-my\.sharepoint\.') { 'onedrive' } else { 'sharepoint' })
    $imports = Join-Path $Client 'imports' 'sam-dag'
    $target = Join-Path $imports "site-permissions-$workload-$stamp.csv"
    if (-not $Strict -and (Test-Path -LiteralPath $target -PathType Leaf) -and (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash -eq (Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash) { return $null }
    if (-not $PSCmdlet.ShouldProcess($target, "File $full")) { return $null }
    $null = New-PosturePrivateFolder -Path $imports -Confirm:$false
    Copy-Item -LiteralPath $full -Destination $target -Force
    return $target
}

function Write-PostureSharingSummary {
    <#
    .SYNOPSIS
        Summarises the site permissions reports in the client folder's imports/sam-dag into the run folder as
        spo-dag-site-permissions.json: totals for Anyone links, organization-wide links, Everyone except external
        users and Everyone grants, and the most exposed sites. Returns the summary, or $null when there is no report.
    .DESCRIPTION
        SharePoint and OneDrive are separate reports; every site permissions CSV is read, a site that appears in
        more than one keeps the row from the newest report. Rows are streamed, so a large tenant's file is not
        held in memory.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.Collections.IDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Client,
        [Parameter(Mandatory)] [string] $Folder,
        [int] $Top = 20,
        [int] $MaxListed = 500
    )

    $ErrorActionPreference = 'Stop'
    $imports = Join-Path $Client 'imports' 'sam-dag'
    if (-not (Test-Path -LiteralPath $imports -PathType Container)) { return $null }
    $reports = @(Get-ChildItem -LiteralPath $imports -Filter '*.csv' -File | ForEach-Object { $t = Test-PostureSharingReport -Path $_.FullName; if ($t.valid -and -not $t.empty) { @{ file = $_; info = $t } } } | Sort-Object { $(if ($_.info.reportDate) { $_.info.reportDate } else { $_.file.LastWriteTimeUtc }) } -Descending)
    if ($reports.Count -eq 0) { return $null }

    $c = $script:PostureSharingColumns
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $totals = [ordered]@{ sites = 0; oneDriveSites = 0; sitesWithAnyoneLinks = 0; anyoneLinks = 0; sitesWithOrgLinks = 0; orgLinks = 0; sitesWithEeeu = 0; eeeuGrants = 0; sitesWithEveryone = 0; everyoneGrants = 0 }
    $exposed = [System.Collections.Generic.List[object]]::new()
    $count = @{ exposed = 0 }
    $num = { param($row, [string] $name) $raw = [string]$row.$name; $n = 0; if ([int]::TryParse(($raw -replace '[^0-9-]', ''), [ref]$n)) { $n } else { 0 } }
    foreach ($r in $reports) {
        Import-Csv -LiteralPath $r.file.FullName | ForEach-Object {
            $url = [string]$_.($c.url)
            if (-not $url -or -not $seen.Add($url)) { return }
            $anyone = & $num $_ $c.anyone; $org = & $num $_ $c.org; $eeeu = & $num $_ $c.eeeu; $everyone = & $num $_ $c.everyone
            $totals.sites++
            if ($url -match '-my\.sharepoint\.') { $totals.oneDriveSites++ }
            if ($anyone -gt 0) { $totals.sitesWithAnyoneLinks++; $totals.anyoneLinks += $anyone }
            if ($org -gt 0) { $totals.sitesWithOrgLinks++; $totals.orgLinks += $org }
            if ($eeeu -gt 0) { $totals.sitesWithEeeu++; $totals.eeeuGrants += $eeeu }
            if ($everyone -gt 0) { $totals.sitesWithEveryone++; $totals.everyoneGrants += $everyone }
            $score = $anyone + $org + $eeeu + $everyone
            if ($score -gt 0) {
                $count.exposed++
                $exposed.Add([ordered]@{ url = $url; name = [string]$_.($c.name); label = [string]$_.($c.label); anyone = $anyone; org = $org; eeeu = $eeeu; everyone = $everyone; score = $score })
                # Keep the list bounded on very large tenants: sort and trim once it doubles.
                if ($exposed.Count -ge 2 * $MaxListed) { $keep = @($exposed | Sort-Object { $_.score } -Descending | Select-Object -First $MaxListed); $exposed.Clear(); foreach ($k in $keep) { $exposed.Add($k) } }
            }
        }
    }
    $ranked = @($exposed | Sort-Object { $_.score } -Descending)
    $summary = [ordered]@{
        source        = 'SharePoint Advanced Management, Site permissions across your organization'
        reportDateUtc = $(if ($reports[0].info.reportDate) { $reports[0].info.reportDate.ToString('o') } else { $null })
        files         = @($reports | ForEach-Object { $_.file.Name })
        totals        = $totals
        exposedSites  = $count.exposed
        top           = @($ranked | Select-Object -First $Top)
        listed        = @($ranked | Select-Object -First $MaxListed)
    }
    if ($PSCmdlet.ShouldProcess($Folder, 'Write spo-dag-site-permissions.json')) { $null = Write-PostureEvidence -Folder $Folder -Name 'spo-dag-site-permissions' -InputObject $summary }
    return $summary
}
