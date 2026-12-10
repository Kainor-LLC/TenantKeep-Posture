# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The cards of Get-PostureCoverageChart.ps1.

function ConvertTo-PostureIntuneCoverageCard {
    <#
    .SYNOPSIS
        Intune coverage as a grid of platforms.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $grid = ConvertTo-PostureStateGrid -Name 'Intune coverage by platform' -RowHeader 'Platform' -Column 'Devices', 'Compliant', 'Compliance Policy', 'Device Risk', 'Wi-Fi', 'Updates', 'Enrolment' -Row @($Chart.rows | ForEach-Object {
            @{ label = $_.label; cells = @{ Devices = $_.cells.Devices; Compliant = $_.cells.Compliance; 'Compliance Policy' = $_.cells.Policy; 'Device Risk' = $_.cells.Risk; 'Wi-Fi' = $_.cells.WiFi; Updates = $_.cells.Updates; Enrolment = $_.cells.Enrolment } }
        })
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'Intune Coverage by Platform' -Takeaway $Chart.takeaway -ViewAllDomain 'devices' -Body $grid
}

function ConvertTo-PostureAppProtectionCard {
    <#
    .SYNOPSIS
        App protection as a grid: iOS against Android, a column for each part the checks judge.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $grid = ConvertTo-PostureStateGrid -Name 'App protection by platform' -RowHeader 'Platform' -Column 'PIN', 'Data', 'Launch', 'Threat Level', 'MTD Connector', 'Play Integrity' -Row @($Chart.rows | ForEach-Object {
            @{ label = $_.label; cells = @{ PIN = $_.cells.Pin; Data = $_.cells.Data; Launch = $_.cells.Launch; 'Threat Level' = $_.cells.Threat; 'MTD Connector' = $_.cells.Mtd; 'Play Integrity' = $_.cells.PlayIntegrity } }
        })
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'App Protection by Platform' -Takeaway $Chart.takeaway -ViewAllDomain 'endpoint' -Body $grid
}

function ConvertTo-PostureDefenderPlanCard {
    <#
    .SYNOPSIS
        A bar per Defender plan over the enabled subscriptions, then the ten subscriptions with the most gaps.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $bars = @($Chart.rows | ForEach-Object { '<div class="seat-row"><span class="seat-name">' + (& $h $_.label) + '</span><span class="seat-frac">' + "$($_.gap) gap$(if ($_.gap -ne 1) { 's' })" + '</span>' + (ConvertTo-PostureBarChart -Thin -Name $_.label -Segment @($_.segment)) + '</div>' }) -join ''
    $legend = ConvertTo-PostureChartLegend -Item @(@{ label = 'On'; tone = 'ok' }, @{ label = 'Off with something to protect'; tone = 'err' }, @{ label = 'Off, nothing to protect'; tone = 'na' }, @{ label = 'Not read'; tone = 'unk' })
    $table = ConvertTo-PostureChartTable -Header @('Plan', 'On', 'Off with something to protect', 'Off, nothing to protect', 'Not read') -Row @($Chart.rows | ForEach-Object { , (@($_.label) + @($_.segment | ForEach-Object { $_.value })) })
    $worst = $(if (@($Chart.worst).Count) {
            '<p class="hint">' + $(if ($Chart.withGap -gt @($Chart.worst).Count) { "The $(@($Chart.worst).Count) subscriptions with the most gaps, of $($Chart.withGap)" } else { 'Subscriptions with a gap' }) + '</p>' +
            (ConvertTo-PostureRankedBarChart -Name 'Subscriptions by Defender plan gaps' -KeepOrder -Item @($Chart.worst | ForEach-Object { [ordered]@{ label = $_.name; value = $_.gaps; tone = 'err' } })) +
            '<ul class="plan-gaps">' + (@($Chart.worst | ForEach-Object { '<li>' + (& $h $_.name) + ': ' + (& $h $_.plans) + '</li>' }) -join '') + '</ul>'
        }
        else { '<p class="hint">No subscription that was read has a gap.</p>' })
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'Defender Plans Against What They Protect' -Takeaway $Chart.takeaway -ViewAllDomain 'azure' -Body ('<div class="seats">' + $bars + '</div>' + $legend + $table + $worst + '<p class="hint chart-note">' + (& $h $Chart.note) + '</p>')
}

function ConvertTo-PostureDataProtectionCard {
    <#
    .SYNOPSIS
        Data protection as a grid of workloads.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $grid = ConvertTo-PostureStateGrid -Name 'Data protection by workload' -RowHeader 'Workload' -Column 'DLP', 'Automatic Labelling', 'Retention' -Row @($Chart.rows | ForEach-Object { @{ label = $_.label; cells = @{ DLP = $_.cells.DLP; 'Automatic Labelling' = $_.cells.AutoLabelling; Retention = $_.cells.Retention } } })
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'Data Protection by Workload' -Takeaway $Chart.takeaway -ViewAllDomain 'purview' -Body $grid
}

function ConvertTo-PostureLapseStrip {
    <#
    .SYNOPSIS
        The dated strip: a lane per kind, a mark per item with a shape of its own for the kind, bands at 30 and 90 days,
        what is past in a band at the left, and application credentials as a block per month with its count.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $width = 1000; $label = 230; $pastW = 90; $left = $label + $pastW; $right = 20; $step = 34; $top = 30
    $lanes = @($Chart.lanes); $height = $top + $step * $lanes.Count + 26
    $span = $width - $left - $right
    $xOf = { param([double] $Days) $left + $span * [Math]::Min(180, [Math]::Max(0, $Days)) / 180 }
    $asOf = [datetime]::ParseExact($Chart.asOf, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
    $n = { param([double] $v) $v.ToString('0.#', [cultureinfo]::InvariantCulture) }
    # A shape per kind: circle, square, triangle, diamond, the triangle upside down and a cross.
    $shape = @(
        { param($x, $y) "M$(& $n ($x - 6)),$(& $n $y) a6,6 0 1,0 12,0 a6,6 0 1,0 -12,0 Z" }
        { param($x, $y) "M$(& $n ($x - 6)),$(& $n ($y - 6)) h12 v12 h-12 Z" }
        { param($x, $y) "M$(& $n $x),$(& $n ($y - 7)) l7,13 h-14 Z" }
        { param($x, $y) "M$(& $n $x),$(& $n ($y - 8)) l8,8 l-8,8 l-8,-8 Z" }
        { param($x, $y) "M$(& $n $x),$(& $n ($y + 7)) l7,-13 h-14 Z" }
        { param($x, $y) "M$(& $n ($x - 2.5)),$(& $n ($y - 7)) h5 v4.5 h4.5 v5 h-4.5 v4.5 h-5 v-4.5 h-4.5 v-5 h4.5 Z" }
    )
    $sb = [System.Text.StringBuilder]::new()
    $bottom = $top + $step * $lanes.Count
    $null = $sb.Append(('<rect class="past" x="{0}" y="{1}" width="{2}" height="{3}"/><rect class="band30" x="{4}" y="{1}" width="{5}" height="{3}"/>' -f $label, $top, $pastW, ($bottom - $top), $left, (& $n ((& $xOf 30) - $left))))
    $null = $sb.Append(('<text class="tick" x="{0}" y="{1}" text-anchor="middle">past due</text>' -f ($label + $pastW / 2), ($top - 8)))
    foreach ($d in 0, 30, 90, 180) { $x = & $n (& $xOf $d); $null = $sb.Append(('<line class="{4}" x1="{0}" y1="{1}" x2="{0}" y2="{2}"/><text class="tick" x="{0}" y="{3}" text-anchor="{6}">{5}</text>' -f $x, $top, $bottom, ($top - 8), $(if ($d) { 'grid' } else { 'today' }), $(if ($d) { "$d days" } else { 'collected' }), $(if ($d -eq 180) { 'end' } else { 'middle' }))) }
    for ($i = 0; $i -lt $lanes.Count; $i++) {
        $l = $lanes[$i]; $y = $top + $step * $i + $step / 2
        $null = $sb.Append(('<line class="grid" x1="0" y1="{0}" x2="{1}" y2="{0}"/><text class="lane" x="0" y="{2}">{3}</text>' -f ($top + $step * ($i + 1)), $width, (& $n ($y + 4)), (& $h $l.kind)))
        if (-not $l.read) { $null = $sb.Append(('<text class="lane-note" x="{0}" y="{1}">not read</text>' -f ($left + 10), (& $n ($y + 4)))); continue }
        $mine = @($Chart.items | Where-Object { $_.kind -eq $l.kind }); $months = @($l.months)
        # A count that is a floor is said so: some applications came without their credentials.
        $floor = $l.Contains('floor') -and $l.floor
        $late = $(if ($l.Contains('credentials') -and $null -eq $l.expired) { 'expired not read' } elseif ($null -ne $l.expired -and $l.expired -gt 0) { "$(Format-PostureChartNumber $l.expired)$(if ($floor) { '+' }) expired" } elseif ($floor) { 'not all read' } else { '' })
        if ($late) { $null = $sb.Append(('<text class="lane-note" x="{0}" y="{1}" text-anchor="middle">{2}</text>' -f ($label + $pastW / 2), (& $n ($y + 4)), $late)) }
        if ($mine.Count -eq 0 -and $months.Count -eq 0) { $null = $sb.Append(('<text class="lane-note" x="{0}" y="{1}">{2}</text>' -f ($left + 10), (& $n ($y + 4)), $(if ($floor) { 'none read in 180 days' } else { 'none in 180 days' }))) }
        $before = 0
        foreach ($m in $mine) {
            $tone = $(if (-not $m.counted) { 'na' } elseif ($m.days -lt 0) { 'err' } elseif ($m.days -le 30) { 'warn' } else { 'c1' })
            if ($m.days -lt 0) { $x = $label + 14 + [Math]::Min(60, 16 * $before); $before++ } else { $x = & $xOf $m.days }
            $when = $(if ($m.days -lt 0) { "$(- $m.days) day$(if ($m.days -ne -1) { 's' }) ago" } else { "in $($m.days) day$(if ($m.days -ne 1) { 's' })" })
            $null = $sb.Append(('<path class="lm k{0} t-{1}" d="{2}"><title>{3}</title></path>' -f $i, $tone, (& $shape[$i % $shape.Count] $x $y), (& $h "$($m.kind), $($m.label): $($m.date), $when")))
        }
        foreach ($m in $months) {
            $start = [datetime]::ParseExact($m.month, 'yyyy-MM', [cultureinfo]::InvariantCulture)
            $x0 = & $xOf ($start - $asOf).TotalDays; $x1 = & $xOf ($start.AddMonths(1) - $asOf).TotalDays
            $words = $(if ($null -eq $m.count) { 'not read' } else { "$(if ($floor) { 'at least ' })$(Format-PostureChartNumber $m.count)" })
            $mark = $(if ($floor -and $null -ne $m.count) { "$(Format-PostureChartNumber $m.count)+" } else { $words })
            if ($null -ne $m.count -and $m.count -eq 0) { continue }
            $null = $sb.Append(('<rect class="month t-{0}" x="{1}" y="{2}" width="{3}" height="20" rx="3"><title>{4}</title></rect><text class="month-n t-{0}" x="{5}" y="{6}" text-anchor="middle">{7}</text>' -f $(if ($null -eq $m.count) { 'unk' } else { 'c1' }), (& $n ($x0 + 1)), (& $n ($y - 10)), (& $n ([Math]::Max(2, $x1 - $x0 - 2))), (& $h "$($l.kind), $($m.month): $words"), (& $n (($x0 + $x1) / 2)), (& $n ($y + 4)), (& $h $mark)))
        }
    }
    $aria = & $h ("What lapses next. " + (@($lanes | ForEach-Object { $lane = $_; $k = $_.kind; "$k " + $(if (-not $_.read) { 'not read' } else { $all = @(@($Chart.items | Where-Object { $_.kind -eq $k } | ForEach-Object { "$($_.label) $($_.date)" }) + @($_.months | ForEach-Object { "$($_.month) $(Format-PostureLapseCount -Lane $lane -Count $_.count)" })); if ($all.Count) { $all -join ', ' } elseif ($lane.Contains('floor') -and $lane.floor) { 'none read' } else { 'none' } }) }) -join '; ') + '.')
    return '<div class="sankey-wrap"><svg class="lapse" viewBox="0 0 ' + $width + ' ' + $height + '" role="img" aria-label="' + $aria + '">' + $sb.ToString() + '</svg></div>'
}

function Format-PostureLapseCount {
    <#
    .SYNOPSIS
        A month's count of a lane, with "at least" where some applications came without their credentials.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Lane, [AllowNull()] [object] $Count)
    return "$(if ($null -ne $Count -and $Lane.Contains('floor') -and $Lane.floor) { 'at least ' })$(Format-PostureChartValue $Count -Exact)"
}

function Get-PostureLapseRow {
    <#
    .SYNOPSIS
        The rows of the table of what lapses next, soonest first, for the card and for report.md: forty at most.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $all = @(@($Chart.items | ForEach-Object { , @($_.date, $_.days, $_.label, $_.kind, $_.note) }) + @($Chart.lanes | ForEach-Object { $lane = $_; $k = $_.kind; $_.months | Where-Object { $_ } | ForEach-Object { , @($_.month, '', "$(Format-PostureLapseCount -Lane $lane -Count $_.count) in the month", $k, '') } }))
    foreach ($r in @($all | Sort-Object { [string]$_[0] } | Select-Object -First 40)) { , $r }
}

function ConvertTo-PostureLapseCard {
    <#
    .SYNOPSIS
        The card of what lapses next: the strip, then the table, then what has no date.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $rows = @(Get-PostureLapseRow -Chart $Chart)
    $table = $(if ($rows.Count) { '<div class="scroll"><table><thead><tr><th>Date</th><th>Days</th><th>What</th><th>Kind</th><th>Note</th></tr></thead><tbody>' + (@($rows | ForEach-Object { '<tr><td class="nw">' + (& $h $_[0]) + '</td>' + (@($_ | Select-Object -Skip 1 | ForEach-Object { '<td>' + (& $h $_) + '</td>' }) -join '') + '</tr>' }) -join '') + '</tbody></table></div>' } else { '<p class="hint">Nothing that was read lapses in 180 days.</p>' })
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'What Lapses Next' -Takeaway $Chart.takeaway -ViewAllDomain 'operations' -Body ((ConvertTo-PostureLapseStrip -Chart $Chart) + $table + '<p class="hint chart-note">' + (& $h (Get-PostureLapseNote -Chart $Chart)) + '</p>')
}

function Get-PostureLapseNote {
    <#
    .SYNOPSIS
        The sentences under what lapses next: what has no date, and how to read the strip.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $said = @(
        $(if (@($Chart.undated).Count) { "Date not known: $(@($Chart.undated | ForEach-Object { "$($_.kind) $($_.label)" }) -join '; ')." })
        $(if ($null -eq $Chart.undatedCredentials) { 'How many application credentials have no date was not read.' } elseif ($Chart.undatedCredentials) { "$(if ($Chart.undatedAtLeast) { 'At least ' })$(Format-PostureCount $Chart.undatedCredentials 'application credential has' 'application credentials have') no date." } elseif ($Chart.undatedAtLeast) { 'Whether other application credentials have no date was not read.' })
        $(if (@($Chart.items).Count -gt 40) { 'The table shows the first forty.' })
        'A shape stands for a kind; the colour says how soon, and grey is a date that is not a lapse.'
    ) | Where-Object { $_ }
    return @($said) -join ' '
}

function ConvertTo-PostureReferenceCard {
    <#
    .SYNOPSIS
        Where this run stands against one public reference: a bar per group.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Standing)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $parts = @(@($Standing.groups)[0].segment)
    $bars = @($Standing.groups | ForEach-Object { '<div class="seat-row"><span class="seat-name">' + (& $h $_.label) + '</span><span class="seat-frac">' + "$($_.segment[0].value) of $($_.total) pass" + '</span>' + (ConvertTo-PostureBarChart -Thin -Name $_.label -Segment @($_.segment)) + '</div>' }) -join ''
    $table = ConvertTo-PostureChartTable -Header (@('Group') + @($parts | ForEach-Object { $_.label })) -Row @($Standing.groups | ForEach-Object { , (@($_.label) + @($_.segment | ForEach-Object { $_.value })) })
    return ConvertTo-PostureChartCard -Class 'wide' -Title "Where This Run Stands: $($Standing.title) $($Standing.version)" -Takeaway "Each item is judged by the TenantKeep checks that name it. This is not the reference's own result: a check can ask for more or less than the item it is mapped to. $($Standing.why)" -Body ('<div class="seats">' + $bars + '</div>' + (ConvertTo-PostureChartLegend -Item $parts) + $table)
}
