# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The cards of Get-PostureAccessChart.ps1, and the two pieces they share with the rest of the page: number tiles inside
# a card, and the four answers of a check counted apart.

function ConvertTo-PostureTileRow {
    <#
    .SYNOPSIS
        Number tiles inside a chart card: label, value (a number, words, or null for not read) and a sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Tile)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    return '<div class="tiles">' + (@($Tile | ForEach-Object {
                $value = $(if ($_.value -is [string]) { $_.value } else { Format-PostureChartValue $_.value })
                $text = $(if ($_ -is [System.Collections.IDictionary] -and $_.Contains('text')) { [string]$_['text'] } else { '' })
                '<div class="tile"><div class="n' + $(if ($value -eq 'not read') { ' unread' }) + '">' + (& $h $value) + '</div><div class="l">' + (& $h $_.label) + '</div>' + $(if ($text) { '<div class="s">' + (& $h $text) + '</div>' }) + '</div>'
            }) -join '') + '</div>'
}

function Get-PostureAnswerSegment {
    <#
    .SYNOPSIS
        The answers of a set of checks as the parts of a bar, each its own: a check somebody accepted, or another
        product covers, is not a pass.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([int] $Pass, [int] $Accepted, [int] $Covered, [int] $Fail)
    return @(
        @{ label = 'Pass'; value = $Pass; tone = 'ok' }, @{ label = 'Accepted risk'; value = $Accepted; tone = 'c5' }
        @{ label = 'Covered by another product'; value = $Covered; tone = 'c1' }, @{ label = 'Fail'; value = $Fail; tone = 'err' }
    )
}

function ConvertTo-PostureReportOnlyCard {
    <#
    .SYNOPSIS
        The card on report-only policies: a bar per policy of what it would have done, the people it affects beside it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $rows = @($Chart.rows)
    if ($rows.Count -eq 0) { $body = '<p class="hint">There is nothing to draw.</p>' }
    else {
        $quiet = "no sign-in it applied to was seen$(if ($null -ne $Chart.days) { " in $($Chart.days) days" })"
        $bars = @($rows | ForEach-Object {
                $side = $(if ($_.state -eq 'notSeen') { $quiet } else { $_.people + $(if ($_.state -eq 'gone') { '; not report-only any more' }) })
                '<div class="seat-row"><span class="seat-name">' + (& $h $_.name) + '</span><span class="seat-frac">' + (& $h $side) + '</span>' + $(if ($_.state -ne 'notSeen') { ConvertTo-PostureBarChart -Thin -Name $_.name -Segment @($_.segment) }) + '</div>'
            }) -join ''
        $legend = ConvertTo-PostureChartLegend -Item @(@{ label = 'Would block'; tone = 'err' }, @{ label = 'Would interrupt'; tone = 'warn' }, @{ label = 'Would let through'; tone = 'ok' })
        $more = $(if ($Chart.more) { '<p class="hint">' + "$($Chart.more) more $(if ($Chart.more -eq 1) { 'is' } else { 'are' }) not shown." + '</p>' } else { '' })
        $body = '<div class="seats">' + $bars + '</div>' + $legend + $more + (ConvertTo-PostureChartTable -Header @('Policy', 'Would block', 'Would interrupt', 'Would let through', 'People') -Row @(Get-PostureReportOnlyRow -Chart $Chart))
    }
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'Report-Only Policies' -Takeaway $Chart.takeaway -ViewAllDomain 'ca' -Body $body
}

function Get-PostureReportOnlyRow {
    <#
    .SYNOPSIS
        The rows of the report-only table, for the card and for report.md.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    foreach ($r in @($Chart.rows)) {
        if ($r.state -eq 'notSeen') { , @($r.name, '', '', '', "no sign-in it applied to was seen$(if ($null -ne $Chart.days) { " in $($Chart.days) days" })") }
        else { , (@($r.name) + @($r.segment | ForEach-Object { Format-PostureChartValue $_.value -Exact }) + @("$($r.people)$(if ($r.state -eq 'gone') { '; not report-only any more' })")) }
    }
}

function ConvertTo-PosturePrivilegedAccessCard {
    <#
    .SYNOPSIS
        The privileged access card: the share of Global Administrators, then the grid of roles.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $share = $(if ($Chart.share) {
            $limit = $Chart.share.limit
            '<p class="hint">' + (& $h "Global Administrators are $($Chart.share.percent)% of the people who hold a role Entra marks privileged; someone who holds both kinds is counted in each.") + '</p>' +
            (ConvertTo-PostureBarChart -NoTable -Name 'Global Administrators among privileged role holders' -Segment @($Chart.share.segment) -Tick $limit -TickLabel $(if ($null -ne $limit) { "ID-061 fails at $limit%" } else { '' }))
        }
        else { '<p class="hint">' + (& $h $Chart.shareNote) + '</p>' })
    if (@($Chart.rows).Count) {
        $plain = { param($t) @{ state = 'plain'; text = [string]$t } }
        $grid = ConvertTo-PostureStateGrid -Name 'Privileged roles held' -RowHeader 'Role' -Column 'Privileged By', 'For Good', 'When Needed', 'Applications', 'MFA', 'Approval', 'Justification', 'Alerts', 'Longest Activation' -Row @($Chart.rows | ForEach-Object {
                @{ label = $_.role; cells = @{ 'Privileged By' = (& $plain $_.tag); 'For Good' = (& $plain $_.standing); 'When Needed' = (& $plain $_.needed); Applications = (& $plain $_.apps); MFA = $_.cells.MFA; Approval = $_.cells.Approval; Justification = $_.cells.Justification; Alerts = $_.cells.Alerts; 'Longest Activation' = $_.cells.Longest } }
            })
    }
    else { $grid = '<p class="hint">There is nothing to draw.</p>' }
    $note = '<p class="hint chart-note">' + (& $h "$(if ($Chart.more) { "$($Chart.more) more role$(if ($Chart.more -ne 1) { 's are' } else { ' is' }) not shown. " })$($Chart.note)") + '</p>'
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'Privileged Access' -Takeaway $Chart.takeaway -ViewAllDomain 'identity' -Body ($share + $grid + $note)
}

function ConvertTo-PostureSignInsFirstCard {
    <#
    .SYNOPSIS
        The card on the sign-ins to look at first: four tiles, and legacy sign-ins by protocol.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $bar = $(if (@($Chart.item).Count) { '<p class="hint">Legacy protocol attempts, by protocol</p>' + (ConvertTo-PostureRankedBarChart -Name 'Legacy protocol attempts by protocol' -Item @($Chart.item)) } else { '<p class="hint">' + (& $h $Chart.barNote) + '</p>' })
    return ConvertTo-PostureChartCard -Class 'wide' -Title 'Sign-ins to Look At First' -Takeaway $Chart.takeaway -ViewAllDomain 'identity' -Body ((ConvertTo-PostureTileRow -Tile @($Chart.tiles)) + $bar)
}

function ConvertTo-PostureSecureScoreCard {
    <#
    .SYNOPSIS
        Microsoft Secure Score: the line over the days Microsoft keeps, with the averages as marks, or the bars where
        the days were not read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart)
    if ($Chart.Contains('point')) { return ConvertTo-PostureChartCard -Class 'span2' -Title 'Secure Score Over 90 Days' -Takeaway $Chart.takeaway -ViewAllDomain 'operations' -Body (ConvertTo-PostureLineChart -Name 'Microsoft Secure Score by day, per cent of the points available that day' -Percent -Point @($Chart.point) -Reference @($Chart.reference)) }
    return ConvertTo-PostureChartCard -Title 'Secure Score Against Averages' -Takeaway $Chart.takeaway -ViewAllDomain 'operations' -Body (ConvertTo-PostureRankedBarChart -Name 'Secure Score Against Averages' -KeepOrder -ValueSuffix '%' -Item @($Chart.item))
}
