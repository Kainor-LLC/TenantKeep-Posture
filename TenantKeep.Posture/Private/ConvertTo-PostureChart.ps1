# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Charts for the report, drawn here as inline SVG so the same picture prints, renders in the PDF and opens with
# scripts blocked. Colours are CSS variables (templates/report.css: --c1 to --c5 categorical, validated with the
# dataviz script for both themes; --ok, --warn, --err, --na for status), so dark mode is the stylesheet's job.
# Every chart comes with a legend that names what the colours mean and a table twin, so no value is colour-only,
# and every mark carries a <title> for the hover text. Tones: c1 to c5, ok, warn, err, na, unk.
# A value of $null is one nobody read: it is drawn with no mark, in the tone unk and with the words "not read", and is
# left out of the total, which says so. It is never a zero and never takes the colour of an answer. A count of things
# that did not say (12 devices that did not report) is a number like any other, with the tone unk.

function Format-PostureChartNumber {
    <#
    .SYNOPSIS
        A count as people read it: 1,284, 12.9K, 1.2M.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([double] $Value)
    $a = [Math]::Abs($Value)
    if ($a -ge 1000000) { return ('{0:0.#}M' -f ($Value / 1000000)) }
    if ($a -ge 10000) { return ('{0:0.#}K' -f ($Value / 1000)) }
    return ('{0:N0}' -f $Value)
}

function Format-PostureChartValue {
    <#
    .SYNOPSIS
        A chart value in words: the count, with its suffix, or "not read" for a value nobody read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Value, [string] $Suffix = '', [switch] $Exact)
    if ($null -eq $Value) { return 'not read' }
    if ($Exact) { return "$([double]$Value)$Suffix" }
    return (Format-PostureChartNumber ([double]$Value)) + $Suffix
}

function ConvertTo-PostureChartTable {
    <#
    .SYNOPSIS
        The table twin of a chart, folded under "Show as a table".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string[]] $Header, [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Row)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $head = (@($Header | ForEach-Object { '<th>' + (& $h $_) + '</th>' }) -join '')
    $body = (@($Row | ForEach-Object { '<tr>' + (@($_ | ForEach-Object { '<td>' + (& $h $_) + '</td>' }) -join '') + '</tr>' }) -join '')
    return '<details class="chart-table"><summary>Show as a table</summary><table><thead><tr>' + $head + '</tr></thead><tbody>' + $body + '</tbody></table></details>'
}

function ConvertTo-PostureChartLegend {
    <#
    .SYNOPSIS
        A legend: a swatch and a name per item, in the order the chart draws them.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Item)
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    if ($Item.Count -lt 2) { return '' }
    return '<ul class="legend">' + (@($Item | ForEach-Object { '<li><i class="sw t-' + (& $h $_.tone) + '"></i>' + (& $h $_.label) + '</li>' }) -join '') + '</ul>'
}

function ConvertTo-PostureChartCard {
    <#
    .SYNOPSIS
        The frame every chart sits in: a title, the one-line takeaway built from the numbers, the chart, and a View all
        link into the checks behind it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Title,
        [string] $Takeaway,
        [Parameter(Mandatory)] [string] $Body,
        [string] $ViewAllDomain,
        [string] $ViewAllLabel = 'View the checks',
        [string] $Class = ''
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $link = $(if ($ViewAllDomain) { '<a class="view-all" href="#checks" data-filter-domain="' + (& $h $ViewAllDomain) + '">' + (& $h $ViewAllLabel) + '</a>' } else { '' })
    return '<figure class="chart-card ' + (& $h $Class) + '"><figcaption><h4>' + (& $h $Title) + '</h4>' + $(if ($Takeaway) { '<p class="takeaway">' + (& $h $Takeaway) + '</p>' }) + '</figcaption>' + $Body + $link + '</figure>'
}

function ConvertTo-PostureDonutChart {
    <#
    .SYNOPSIS
        A donut with the total in the centre, a legend and a table. Segments: label, value, tone. Parts at zero draw
        nothing but stay in the legend and the table. A part with a null value was not read: it draws nothing, says
        "not read", and is left out of the total, which says so.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Segment,
        [string] $CenterLabel = 'total',
        [string] $Name = 'chart'
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $read = @($Segment | Where-Object { $null -ne $_.value })
    $unread = @($Segment | Where-Object { $null -eq $_.value } | ForEach-Object { [string]$_.label })
    $total = [double](@($read | ForEach-Object { [double]$_.value }) | Measure-Object -Sum).Sum
    $r = 52; $c = 2 * [Math]::PI * $r; $gap = 2
    $stripes = {
        param([double] $Length, [double] $Rest)
        $n = [int][Math]::Max(1, [Math]::Floor($Length / 4)); $step = $Length / $n
        $parts = @(for ($k = 0; $k -lt $n; $k++) { '{0:0.###}' -f ($step / 2); '{0:0.###}' -f $(if ($k -eq $n - 1) { $step / 2 + $Rest } else { $step / 2 }) })
        $parts -join ' '
    }
    $arcs = [System.Text.StringBuilder]::new()
    $offset = 0.0
    if ($total -gt 0) {
        foreach ($s in $read) {
            $v = [double]$s.value; if ($v -le 0) { continue }
            $len = $c * $v / $total
            $draw = [Math]::Max(0.5, $len - $(if (@($read | Where-Object { [double]$_.value -gt 0 }).Count -gt 1) { $gap } else { 0 }))
            $pct = [Math]::Round(100 * $v / $total)
            # Solid, or striped for a part that did not say: many short dashes, then the rest of the turn.
            $dash = '{0:0.##} {1:0.##}' -f $draw, ($c - $draw)
            if ([string]$s.tone -eq 'unk') { $dash = & $stripes $draw ($c - $draw) }
            $null = $arcs.Append(('<circle class="t-{0}" cx="64" cy="64" r="{1}" fill="none" stroke-width="14" stroke-dasharray="{2}" stroke-dashoffset="{3:0.##}" transform="rotate(-90 64 64)"><title>{4}: {5} ({6}%)</title></circle>' -f (& $h $s.tone), $r, $dash, (-$offset), (& $h $s.label), (Format-PostureChartNumber $v), $pct))
            $offset += $len
        }
    }
    else { $null = $arcs.Append(('<circle class="t-{0}" cx="64" cy="64" r="{1}" fill="none" stroke-width="14"{2}/>' -f $(if ($unread.Count) { 'unk' } else { 'na' }), $r, $(if ($unread.Count) { ' stroke-dasharray="2 2"' }))) }
    # With a part nobody read, the total is of the parts that were: 4+, or no number when they come to nothing.
    $totalText = $(if ($unread.Count -eq 0) { Format-PostureChartNumber $total } elseif ($total -gt 0) { (Format-PostureChartNumber $total) + '+' } else { 'not read' })
    $aria = (& $h ("$Name. " + (@($Segment | ForEach-Object { "$($_.label) $(Format-PostureChartValue $_.value -Exact)" }) -join ', ') + $(if ($unread.Count -eq 0) { ". Total $total." } elseif ($total -gt 0) { ". Total $total, without what was not read." } else { '. Total not read.' })))
    $svg = '<svg class="donut" viewBox="0 0 128 128" role="img" aria-label="' + $aria + '">' + $arcs.ToString() + '<text x="64" y="62" text-anchor="middle" class="center-value' + $(if ($totalText -eq 'not read') { ' unread' }) + '">' + $totalText + '</text><text x="64" y="80" text-anchor="middle" class="center-label">' + (& $h $CenterLabel) + '</text></svg>'
    $legend = '<ul class="legend legend-values">' + (@($Segment | ForEach-Object { '<li><i class="sw t-' + (& $h $(if ($null -eq $_.value) { 'unk' } else { $_.tone })) + '"></i>' + (& $h $_.label) + ' <strong>' + (Format-PostureChartValue $_.value) + '</strong></li>' }) -join '') + '</ul>'
    $note = $(if ($unread.Count) { '<p class="hint chart-note">' + (& $h "Not read, and left out of the total: $($unread -join ', ').") + '</p>' } else { '' })
    $table = ConvertTo-PostureChartTable -Header @('Part', 'Count', 'Share') -Row @($Segment | ForEach-Object { , @($_.label, (Format-PostureChartValue $_.value -Exact), $(if ($null -ne $_.value -and $total -gt 0) { '{0:0}%' -f (100 * [double]$_.value / $total) } else { '' })) })
    return '<div class="donut-wrap">' + $svg + $legend + '</div>' + $note + $table
}

function ConvertTo-PostureSankeyChart {
    <#
    .SYNOPSIS
        A flow diagram in two or three stages: how a whole splits, then how each part splits again (users, then
        phishable or not, then method). Column: an array per stage of nodes (id, label, tone). Flow: from, to, value.
        Node height is its value; bands carry the source node's tone, faded. Labels sit beside the nodes with the
        count; the table lists every flow. A flow with a null value was not read: it is not drawn, and a note names it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Column,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Flow,
        [string] $Name = 'flow',
        [int] $Width = 920,
        [int] $Height = 260
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $flows = @($Flow | Where-Object { $null -ne $_.value -and [double]$_.value -gt 0 })
    $unread = @($Flow | Where-Object { $null -eq $_.value })
    $node = @{}
    foreach ($col in $Column) { foreach ($n in $col) { $node[[string]$n.id] = @{ id = [string]$n.id; label = [string]$n.label; tone = [string]$n.tone; inV = 0.0; outV = 0.0; y = 0.0; h = 0.0; x = 0.0; inY = 0.0; outY = 0.0 } } }
    foreach ($f in $flows) { $node[[string]$f.from].outV += [double]$f.value; $node[[string]$f.to].inV += [double]$f.value }
    $valueOf = { param($n) [Math]::Max($n.inV, $n.outV) }
    $pad = 12; $nodeW = 10; $top = 8; $usable = $Height - 2 * $top
    $scale = [double]::MaxValue
    foreach ($col in $Column) {
        $live = @($col | Where-Object { (& $valueOf $node[[string]$_.id]) -gt 0 })
        $sum = [double](@($live | ForEach-Object { & $valueOf $node[[string]$_.id] }) | Measure-Object -Sum).Sum
        if ($sum -gt 0) { $scale = [Math]::Min($scale, ($usable - $pad * [Math]::Max(0, $live.Count - 1)) / $sum) }
    }
    if ($scale -eq [double]::MaxValue) { $scale = 0 }
    # Room for the first column's labels on the left and the last column's on the right, from their longest
    # label and count at the 12px label size (about 7px a character), so a long label never runs off the edge.
    $stages = $Column.Count
    $labelRoom = { param($col) $w = 120; foreach ($n in $col) { $v = & $valueOf $node[[string]$n.id]; if ($v -gt 0) { $w = [Math]::Max($w, 16 + 7 * ("$($n.label) $(Format-PostureChartNumber $v)").Length) } }; [Math]::Min($w, [int]($Width / 3)) }
    $leftW = & $labelRoom $Column[0]
    $rightW = & $labelRoom $Column[$stages - 1]
    $span = $Width - $leftW - $rightW - $nodeW
    for ($i = 0; $i -lt $stages; $i++) {
        $x = $leftW + $(if ($stages -gt 1) { $span * $i / ($stages - 1) } else { 0 })
        $y = [double]$top
        foreach ($n in $Column[$i]) {
            $nd = $node[[string]$n.id]; $v = & $valueOf $nd
            if ($v -le 0) { continue }
            $nd.x = $x; $nd.y = $y; $nd.h = [Math]::Max(2, $v * $scale); $nd.inY = $y; $nd.outY = $y
            $y += $nd.h + $pad
        }
    }
    $sb = [System.Text.StringBuilder]::new()
    foreach ($f in $flows) {
        $a = $node[[string]$f.from]; $b = $node[[string]$f.to]; $t = [double]$f.value * $scale
        $x0 = $a.x + $nodeW; $x1 = $b.x; $xm = ($x0 + $x1) / 2; $y0 = $a.outY; $y1 = $b.inY
        $null = $sb.Append(('<path class="band t-{0}" d="M{1:0.#},{2:0.#} C{3:0.#},{2:0.#} {3:0.#},{4:0.#} {5:0.#},{4:0.#} L{5:0.#},{6:0.#} C{3:0.#},{6:0.#} {3:0.#},{7:0.#} {1:0.#},{7:0.#} Z"><title>{8} to {9}: {10}</title></path>' -f (& $h $a.tone), $x0, $y0, $xm, $y1, $x1, ($y1 + $t), ($y0 + $t), (& $h $a.label), (& $h $b.label), (Format-PostureChartNumber ([double]$f.value))))
        $a.outY += $t; $b.inY += $t
    }
    for ($i = 0; $i -lt $stages; $i++) {
        foreach ($n in $Column[$i]) {
            $nd = $node[[string]$n.id]; $v = & $valueOf $nd
            if ($v -le 0) { continue }
            $null = $sb.Append(('<rect class="node t-{0}" x="{1:0.#}" y="{2:0.#}" width="{3}" height="{4:0.#}" rx="2"><title>{5}: {6}</title></rect>' -f (& $h $nd.tone), $nd.x, $nd.y, $nodeW, $nd.h, (& $h $nd.label), (Format-PostureChartNumber $v)))
            $last = ($i -eq $stages - 1)
            $tx = $(if ($last) { $nd.x + $nodeW + 8 } else { $nd.x - 8 })
            $anchor = $(if ($last) { 'start' } else { 'end' })
            $null = $sb.Append(('<text x="{0:0.#}" y="{1:0.#}" text-anchor="{2}" class="node-label">{3} <tspan class="node-value">{4}</tspan></text>' -f $tx, ($nd.y + $nd.h / 2 + 4), $anchor, (& $h $nd.label), (Format-PostureChartNumber $v)))
        }
    }
    $aria = (& $h ("$Name. " + (@($flows | ForEach-Object { "$($node[[string]$_.from].label) to $($node[[string]$_.to].label) $([double]$_.value)" }) -join '; ') + '.'))
    $svg = '<svg class="sankey" viewBox="0 0 ' + $Width + ' ' + $Height + '" role="img" aria-label="' + $aria + '">' + $sb.ToString() + '</svg>'
    $table = ConvertTo-PostureChartTable -Header @('From', 'To', 'Count') -Row @($flows | ForEach-Object { , @($node[[string]$_.from].label, $node[[string]$_.to].label, [double]$_.value) })
    $note = $(if ($unread.Count) { '<p class="hint chart-note">' + (& $h "Not read, and left out: $(@($unread | ForEach-Object { "$($node[[string]$_.from].label) to $($node[[string]$_.to].label)" }) -join ', ').") + '</p>' } else { '' })
    return '<div class="sankey-wrap">' + $svg + '</div>' + $note + $table
}

function ConvertTo-PostureRingChart {
    <#
    .SYNOPSIS
        Defence in depth as layered rings, outermost layer first, with the layers listed beside them. Layer: label,
        passed, total, status (pass, partial, fail, unknown, na). Each ring's arc is the share of its checks that pass;
        the list repeats the status in words and n of m, so the rings are never the only way to read it. A layer no
        check could answer has no answer, with an empty ring. notEvaluated, where a layer has it, is how many of its
        checks have no answer.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Layer,
        [string] $Name = 'layers'
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $toneOf = @{ pass = 'ok'; partial = 'warn'; fail = 'err'; unknown = 'unk'; na = 'na' }
    $wordOf = @{ pass = 'Holds'; partial = 'Partly'; fail = 'Missing'; unknown = 'No answer'; na = 'Not applicable' }
    $iconOf = @{ pass = [string][char]0x2713; partial = '!'; fail = [string][char]0x2715; unknown = '?'; na = [string][char]0x2013 }
    $unanswered = { param($l) $n = $(if ($l -is [System.Collections.IDictionary] -and $l.Contains('notEvaluated')) { [int]$l['notEvaluated'] } else { 0 }); if ($n -gt 0 -and [int]$l.total -gt 0) { " ($n not evaluated)" } else { '' } }
    $sb = [System.Text.StringBuilder]::new()
    $outer = 76; $step = 13; $i = 0
    foreach ($l in $Layer) {
        $r = $outer - $i * $step; $c = 2 * [Math]::PI * $r
        $share = $(if ([int]$l.total -gt 0) { [double]$l.passed / [double]$l.total } else { 0 })
        $null = $sb.Append(('<circle class="track" cx="84" cy="84" r="{0}" fill="none" stroke-width="9"/>' -f $r))
        if ($share -gt 0) { $null = $sb.Append(('<circle class="t-{0}" cx="84" cy="84" r="{1}" fill="none" stroke-width="9" stroke-linecap="round" stroke-dasharray="{2:0.##} {3:0.##}" transform="rotate(-90 84 84)"><title>{4}: {5} of {6}</title></circle>' -f $toneOf[[string]$l.status], $r, ($c * $share), $c, (& $h $l.label), $l.passed, $l.total)) }
        $i++
    }
    $aria = (& $h ("$Name. " + (@($Layer | ForEach-Object { "$($_.label): $($wordOf[[string]$_.status]), $($_.passed) of $($_.total)$(& $unanswered $_)" }) -join '; ') + '.'))
    $svg = '<svg class="rings" viewBox="0 0 168 168" role="img" aria-label="' + $aria + '">' + $sb.ToString() + '</svg>'
    $list = '<ol class="layer-list">' + (@($Layer | ForEach-Object { '<li><span class="status-dot t-' + $toneOf[[string]$_.status] + '" aria-hidden="true">' + $iconOf[[string]$_.status] + '</span><span class="layer-name">' + (& $h $_.label) + '</span><span class="layer-state">' + (& $h $wordOf[[string]$_.status]) + $(if ([int]$_.total -gt 0) { ', ' + $_.passed + ' of ' + $_.total + (& $unanswered $_) }) + '</span></li>' }) -join '') + '</ol>'
    return '<div class="rings-wrap">' + $svg + $list + '</div>'
}

function ConvertTo-PostureBarChart {
    <#
    .SYNOPSIS
        A segmented bar: one whole split into parts, each block labelled with its count where it fits, a legend of
        names and counts, and the table. Thin (no text) for rows of a list, tall for a bar standing alone. A part with a
        null value was not read: it has no block and says "not read". -Tick marks a share of the bar, a limit, with
        -TickLabel in words under it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Segment,
        [switch] $Thin,
        [switch] $NoTable,
        [string] $Name = 'bar',
        [AllowNull()] [object] $Tick,
        [string] $TickLabel = ''
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $read = @($Segment | Where-Object { $null -ne $_.value })
    $unread = @($Segment | Where-Object { $null -eq $_.value } | ForEach-Object { [string]$_.label })
    $total = [double](@($read | ForEach-Object { [double]$_.value }) | Measure-Object -Sum).Sum
    $blocks = @($read | Where-Object { [double]$_.value -gt 0 } | ForEach-Object {
            $pct = $(if ($total -gt 0) { 100 * [double]$_.value / $total } else { 0 })
            $text = $(if (-not $Thin -and $pct -ge 8) { Format-PostureChartNumber ([double]$_.value) } else { '' })
            '<span class="seg t-' + (& $h $_.tone) + '" style="flex-grow:' + ('{0:0.###}' -f $pct) + '" title="' + (& $h "$($_.label): $([double]$_.value)") + '">' + $text + '</span>'
        }) -join ''
    $aria = (& $h ("$Name. " + (@($Segment | ForEach-Object { "$($_.label) $(Format-PostureChartValue $_.value -Exact)" }) -join ', ') + '.'))
    $bar = '<div class="segbar' + $(if ($Thin) { ' thin' }) + '" role="img" aria-label="' + $aria + '">' + $blocks + '</div>'
    $tickNote = ''
    if ($null -ne $Tick) {
        $bar = '<div class="segbar-wrap">' + $bar + '<i class="bar-tick" style="left:' + ('{0:0.##}' -f [Math]::Min(100, [Math]::Max(0, [double]$Tick))) + '%" title="' + (& $h $TickLabel) + '"></i></div>'
        $tickNote = '<p class="hint chart-note"><i class="bar-tick key" aria-hidden="true"></i>' + (& $h $TickLabel) + '</p>'
    }
    # A thin bar carries no numbers: on paper, where there is nothing to hover over, they follow it in words.
    if ($Thin) { return $bar + '<span class="print-only">' + (& $h (@($Segment | ForEach-Object { "$($_.label) $(Format-PostureChartValue $_.value -Exact)" }) -join ', ')) + '</span>' }
    $legend = $(if (@($Segment).Count -lt 2) { '' } else { '<ul class="legend">' + (@($Segment | ForEach-Object { '<li><i class="sw t-' + (& $h $(if ($null -eq $_.value) { 'unk' } else { $_.tone })) + '"></i>' + (& $h $_.label) + ' <strong>' + (Format-PostureChartValue $_.value) + '</strong></li>' }) -join '') + '</ul>' })
    $note = $(if ($unread.Count) { '<p class="hint chart-note">' + (& $h "Not read, and left out of the bar: $($unread -join ', ').") + '</p>' } else { '' })
    $table = $(if ($NoTable) { '' } else { ConvertTo-PostureChartTable -Header @('Part', 'Count') -Row @($Segment | ForEach-Object { , @($_.label, (Format-PostureChartValue $_.value -Exact)) }) })
    return $bar + $legend + $tickNote + $note + $table
}

function ConvertTo-PostureRankedBarChart {
    <#
    .SYNOPSIS
        Horizontal bars, one per item, on one baseline, largest first unless -KeepOrder: the form for comparing parts
        or ranking (top countries, error codes, findings by severity). Each bar carries its value at the tip; one
        series needs no legend. An item with a null value was not read: no bar, "not read" at the tip, and last unless
        the order is kept.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Item,
        [string] $Name = 'bars',
        [switch] $KeepOrder,
        [int] $Top = 10,
        [string] $ValueSuffix = ''
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $rows = @($(if ($KeepOrder) { $Item } else { $Item | Sort-Object { if ($null -eq $_.value) { 1 } else { 0 } }, { if ($null -eq $_.value) { 0 } else { - [double]$_.value } } }) | Select-Object -First $Top)
    $max = [double](@($rows | Where-Object { $null -ne $_.value } | ForEach-Object { [double]$_.value }) + 0 | Measure-Object -Maximum).Maximum
    $body = @($rows | ForEach-Object {
            $tone = $(if ($_ -is [System.Collections.IDictionary] -and $_.Contains('tone') -and $_['tone']) { [string]$_['tone'] } else { 'c1' })
            $mark = $(if ($null -eq $_.value) { '' } else {
                    $w = $(if ($max -gt 0) { 100 * [double]$_.value / $max } else { 0 })
                    '<i class="t-' + (& $h $tone) + $(if ([double]$_.value -le 0) { ' zero' }) + '" style="width:' + ('{0:0.##}' -f $w) + '%" title="' + (& $h "$($_.label): $([double]$_.value)$ValueSuffix") + '"></i>'
                })
            '<div class="rbar"><span class="rbar-label">' + (& $h $_.label) + '</span><span class="rbar-track">' + $mark + '</span><span class="rbar-value' + $(if ($null -eq $_.value) { ' unread' }) + '">' + (& $h (Format-PostureChartValue $_.value -Suffix $ValueSuffix)) + '</span></div>'
        }) -join ''
    $aria = (& $h ("$Name. " + (@($rows | ForEach-Object { "$($_.label) $(Format-PostureChartValue $_.value -Exact)" }) -join ', ') + '.'))
    $table = ConvertTo-PostureChartTable -Header @('Item', 'Value') -Row @($rows | ForEach-Object { , @($_.label, (Format-PostureChartValue $_.value -Suffix $ValueSuffix -Exact)) })
    return '<div class="rbars" role="img" aria-label="' + $aria + '">' + $body + '</div>' + $table
}

function ConvertTo-PostureLineChart {
    <#
    .SYNOPSIS
        A series over time: a 2px line, the points as dots, the last value labelled, the axis from zero (or
        0 to 100 with -Percent). Point: label (a date) and value. Fewer than two points draw no line. A point with a
        null value was not read: the line has a gap there, with no dot. A point may carry mark, words for a change at it
        (a dashed upright line), tierMark, words for a change of licence tier since the point before it (a dotted
        upright line halfway between the two), and with -SecondName second, the value of a second series.
        -Reference: label and value of levels to compare with, drawn as dashed lines.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Point,
        [string] $Name = 'trend',
        [switch] $Percent,
        [AllowEmptyCollection()] [object[]] $Reference = @(),
        [string] $SeriesName = 'Value',
        [string] $SecondName = '',
        [int] $Width = 560,
        [int] $Height = 180
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $pts = @($Point)
    $markOf = { param($p) if ($p -is [System.Collections.IDictionary] -and $p.Contains('mark')) { $p['mark'] } }
    $tierMarkOf = { param($p) if ($p -is [System.Collections.IDictionary] -and $p.Contains('tierMark')) { $p['tierMark'] } }
    $secondOf = { param($p) if ($SecondName -and $p -is [System.Collections.IDictionary] -and $p.Contains('second')) { $p['second'] } }
    $max = $(if ($Percent) { 100 } else { [Math]::Max(1, [double](@(@($pts | ForEach-Object { $_.value; & $secondOf $_ } | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ }) + 0 | Measure-Object -Maximum).Maximum)) })
    $left = 34; $right = 60; $top = 12; $bottom = 26
    $pw = $Width - $left - $right; $ph = $Height - $top - $bottom
    $xOf = { param([int] $i) $left + $(if ($pts.Count -gt 1) { $pw * $i / ($pts.Count - 1) } else { $pw / 2 }) }
    $yOf = { param([double] $v) $top + $ph - ($ph * $v / $max) }
    $sb = [System.Text.StringBuilder]::new()
    foreach ($tick in @(0, ($max / 2), $max)) {
        $y = & $yOf $tick
        $null = $sb.Append(('<line class="grid" x1="{0}" y1="{1:0.#}" x2="{2}" y2="{1:0.#}"/><text class="tick" x="{3}" y="{4:0.#}" text-anchor="end">{5}</text>' -f $left, $y, ($left + $pw), ($left - 6), ($y + 4), (Format-PostureChartNumber $tick)))
    }
    foreach ($ref in @($Reference | Where-Object { $_ -and $null -ne $_.value })) { $null = $sb.Append(('<line class="ref" x1="{0}" y1="{1:0.#}" x2="{2}" y2="{1:0.#}"><title>{3}: {4}</title></line>' -f $left, (& $yOf ([double]$ref.value)), ($left + $pw), (& $h $ref.label), (Format-PostureChartValue $ref.value))) }
    # The labels of the levels, from the top down: above its line, the lowest of several under it, and each at least a
    # line under the one before.
    $lastY = [double]::NegativeInfinity
    $levels = @($Reference | Where-Object { $_ -and $null -ne $_.value } | Sort-Object { - [double]$_.value })
    for ($i = 0; $i -lt $levels.Count; $i++) {
        $ly = [Math]::Max((& $yOf ([double]$levels[$i].value)) + $(if ($i -and $i -eq $levels.Count - 1) { 12 } else { -4 }), $lastY + 13); $lastY = $ly
        $null = $sb.Append(('<text class="ref-label" x="{0}" y="{1:0.#}">{2} {3}</text>' -f ($left + 6), $ly, (& $h $levels[$i].label), (Format-PostureChartValue $levels[$i].value)))
    }
    for ($i = 0; $i -lt $pts.Count; $i++) { $said = [string](& $markOf $pts[$i]); if ($said) { $null = $sb.Append(('<line class="mark" x1="{0:0.#}" y1="{1}" x2="{0:0.#}" y2="{2}"><title>{3}</title></line>' -f (& $xOf $i), $top, ($top + $ph), (& $h $said))) } }
    for ($i = 1; $i -lt $pts.Count; $i++) { $said = [string](& $tierMarkOf $pts[$i]); if ($said) { $null = $sb.Append(('<line class="mark tier" x1="{0:0.#}" y1="{1}" x2="{0:0.#}" y2="{2}"><title>{3}</title></line>' -f (((& $xOf ($i - 1)) + (& $xOf $i)) / 2), $top, ($top + $ph), (& $h $said))) } }
    if ($SecondName -and @($pts | Where-Object { $null -ne (& $secondOf $_) }).Count -gt 1) {
        $d2 = @(for ($i = 0; $i -lt $pts.Count; $i++) { $n = & $secondOf $pts[$i]; if ($null -ne $n) { '{0}{1:0.#},{2:0.#}' -f $(if ($i -and $null -ne (& $secondOf $pts[$i - 1])) { 'L' } else { 'M' }), (& $xOf $i), (& $yOf ([double]$n)) } }) -join ' '
        $null = $sb.Append('<path class="line second" d="' + $d2 + '"/>')
    }
    if ($pts.Count -gt 1) {
        $d = @(for ($i = 0; $i -lt $pts.Count; $i++) { if ($null -ne $pts[$i].value) { '{0}{1:0.#},{2:0.#}' -f $(if ($i -and $null -ne $pts[$i - 1].value) { 'L' } else { 'M' }), (& $xOf $i), (& $yOf ([double]$pts[$i].value)) } }) -join ' '
        $null = $sb.Append('<path class="line" d="' + $d + '"/>')
    }
    for ($i = 0; $i -lt $pts.Count; $i++) {
        $p = $pts[$i]; $x = & $xOf $i
        if ($null -ne $p.value) { $null = $sb.Append(('<circle class="dot{4}" cx="{0:0.#}" cy="{1:0.#}" r="{5}"><title>{2}: {3}</title></circle>' -f $x, (& $yOf ([double]$p.value)), (& $h $p.label), (Format-PostureChartNumber ([double]$p.value)), $(if ($pts.Count -gt 30) { ' small' }), $(if ($pts.Count -gt 30) { '1.5' } else { '4' }))) }
        if ($i -eq 0 -or $i -eq $pts.Count - 1) { $null = $sb.Append(('<text class="tick" x="{0:0.#}" y="{1}" text-anchor="middle">{2}</text>' -f $x, ($Height - 6), (& $h $p.label))) }
    }
    if ($pts.Count) { $last = $pts[-1]; $null = $sb.Append(('<text class="end-label" x="{0:0.#}" y="{1:0.#}">{2}</text>' -f ((& $xOf ($pts.Count - 1)) + 8), ((& $yOf $(if ($null -eq $last.value) { 0 } else { [double]$last.value })) + 4), (Format-PostureChartValue $last.value))) }
    $words = { param($p) "$(Format-PostureChartValue $p.value -Exact)$(if (& $markOf $p) { " ($(& $markOf $p))" })$(if (& $tierMarkOf $p) { " ($(& $tierMarkOf $p))" })" }
    $aria = (& $h ("$Name. " + (@($pts | ForEach-Object { "$($_.label) $(& $words $_)$(if ($SecondName) { ", $SecondName $(Format-PostureChartValue (& $secondOf $_) -Exact)" })" }) -join ', ') + $(if ($Reference.Count) { '. ' + (@($Reference | ForEach-Object { "$($_.label) $(Format-PostureChartValue $_.value -Exact)" }) -join ', ') }) + '.'))
    $table = ConvertTo-PostureChartTable -Header (@('When', $SeriesName) + @(if ($SecondName) { $SecondName })) -Row @($pts | ForEach-Object { , (@($_.label, (& $words $_)) + @(if ($SecondName) { Format-PostureChartValue (& $secondOf $_) -Exact })) })
    $legend = $(if ($SecondName) { ConvertTo-PostureChartLegend -Item @(@{ label = $SeriesName; tone = 'c1' }, @{ label = $SecondName; tone = 'err' }) } else { '' })
    return '<svg class="linechart" viewBox="0 0 ' + $Width + ' ' + $Height + '" role="img" aria-label="' + $aria + '">' + $sb.ToString() + '</svg>' + $legend + $table
}

function ConvertTo-PostureScoreRing {
    <#
    .SYNOPSIS
        The posture score as a ring: the value in the middle, the change since the last run beside it, a tick for the
        target and a faint arc to the score the top fixes would reach.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object] $Value,
        [AllowNull()] [object] $Delta,
        [AllowNull()] [object] $Projected,
        [int] $Target = 80,
        [string] $Grade = ''
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $r = 54; $c = 2 * [Math]::PI * $r
    $v = $(if ($null -ne $Value) { [double]$Value } else { 0 })
    $tone = $(if ($v -ge $Target) { 'ok' } elseif ($v -ge 60) { 'warn' } else { 'err' })
    $parts = [System.Text.StringBuilder]::new()
    $null = $parts.Append(('<circle class="track" cx="70" cy="70" r="{0}" fill="none" stroke-width="12"/>' -f $r))
    if ($null -ne $Projected -and [double]$Projected -gt $v) { $null = $parts.Append(('<circle class="projected t-{0}" cx="70" cy="70" r="{1}" fill="none" stroke-width="12" stroke-dasharray="{2:0.##} {3:0.##}" transform="rotate(-90 70 70)"><title>With the top five fixes: {4}</title></circle>' -f $tone, $r, ($c * [double]$Projected / 100), $c, [double]$Projected)) }
    if ($v -gt 0) { $null = $parts.Append(('<circle class="value t-{0}" cx="70" cy="70" r="{1}" fill="none" stroke-width="12" stroke-linecap="round" stroke-dasharray="{2:0.##} {3:0.##}" transform="rotate(-90 70 70)"><title>Posture score: {4}</title></circle>' -f $tone, $r, ($c * $v / 100), $c, $v)) }
    $a = (2 * [Math]::PI * $Target / 100) - [Math]::PI / 2
    $null = $parts.Append(('<line class="target" x1="{0:0.#}" y1="{1:0.#}" x2="{2:0.#}" y2="{3:0.#}"><title>Target: {4}</title></line>' -f (70 + 46 * [Math]::Cos($a)), (70 + 46 * [Math]::Sin($a)), (70 + 62 * [Math]::Cos($a)), (70 + 62 * [Math]::Sin($a)), $Target))
    $null = $parts.Append('<text x="70" y="68" text-anchor="middle" class="ring-value">' + $(if ($null -ne $Value) { [int]$v } else { 'n/a' }) + '</text><text x="70" y="88" text-anchor="middle" class="ring-label">' + (& $h $(if ($Grade) { "grade $Grade" } else { 'score' })) + '</text>')
    $deltaText = $(if ($null -eq $Delta) { 'first run' } elseif ([double]$Delta -gt 0) { "+$Delta since the last run" } elseif ([double]$Delta -lt 0) { "$Delta since the last run" } else { 'no change since the last run' })
    $aria = (& $h "Posture score $(if ($null -ne $Value) { [int]$v } else { 'not available' }), $deltaText, target $Target$(if ($null -ne $Projected) { ", $([int]$Projected) with the top five fixes" }).")
    $side = '<ul class="ring-facts"><li><strong>' + (& $h $deltaText) + '</strong></li><li>Target ' + $Target + '</li>' + $(if ($null -ne $Projected -and [double]$Projected -gt $v) { '<li>' + [int]$Projected + ' with the top five fixes</li>' }) + '</ul>'
    return '<div class="scorering-wrap"><svg class="scorering" viewBox="0 0 140 140" role="img" aria-label="' + $aria + '">' + $parts.ToString() + '</svg>' + $side + '</div>'
}

function ConvertTo-PostureHeatmap {
    <#
    .SYNOPSIS
        A grid of counts: one hue, darker for more, the count printed in every cell (so the shade is never the only
        way to read it), and a table twin. Cell keys are "row|column". A pair with no entry counts none; one with a null
        was not read and is drawn as a dashed cell. For states rather than counts, ConvertTo-PostureStateGrid.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string[]] $Row,
        [Parameter(Mandatory)] [string[]] $Column,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Cell,
        [string] $Name = 'heatmap'
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $val = { param($r, $c) if (-not $Cell.Contains("$r|$c")) { 0 } elseif ($null -eq $Cell["$r|$c"]) { $null } else { [double]$Cell["$r|$c"] } }
    $max = [double](@($Cell.get_Values() | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ }) + 0 | Measure-Object -Maximum).Maximum
    $head = '<tr><th></th>' + (@($Column | ForEach-Object { '<th>' + (& $h $_) + '</th>' }) -join '') + '</tr>'
    $body = @($Row | ForEach-Object {
            $r = $_
            '<tr><th>' + (& $h $r) + '</th>' + (@($Column | ForEach-Object {
                        $n = & $val $r $_
                        if ($null -eq $n) { return '<td class="hm unread" title="' + (& $h "$r, $($_): not read") + '">' + [char]0x2013 + '</td>' }
                        $pct = $(if ($max -gt 0 -and $n -gt 0) { [int](15 + 75 * $n / $max) } else { 0 })
                        '<td class="hm' + $(if ($pct -ge 55) { ' dark' }) + '" style="--hm:' + $pct + '%" title="' + (& $h "$r, $($_): $n") + '">' + (Format-PostureChartNumber $n) + '</td>'
                    }) -join '') + '</tr>'
        }) -join ''
    $table = ConvertTo-PostureChartTable -Header (@('Row') + $Column) -Row @($Row | ForEach-Object { $r = $_; , (@($r) + @($Column | ForEach-Object { Format-PostureChartValue (& $val $r $_) -Exact })) })
    return '<div class="scroll"><table class="heatmap" aria-label="' + (& $h $Name) + '"><thead>' + $head + '</thead><tbody>' + $body + '</tbody></table></div>' + $table
}

function ConvertTo-PostureStateGrid {
    <#
    .SYNOPSIS
        A grid of states: rows by columns, each cell one of on, partly, off, none (nothing to protect) or unread, with a
        mark and a word in every cell, so colour is never the only way to read it and the grid is its own table.
    .DESCRIPTION
        Row: label and cells, a dictionary by column. A cell is the state, or a dictionary of state and text where the
        word is the cell's own ("hard fail (-all)"). A cell whose state is plain is words with no judgement, a count or a
        date, and not read when it has none; bar is words with a thin bar of segments under them; blank is a cell nothing
        judges. A cell that is not there, that is null, or whose state is not one
        of these was not read: a dashed grey cell with a dash, never off and never zero.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [string[]] $Column,
        [string] $RowHeader = '',
        [string] $Name = 'grid'
    )
    $h = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $state = @{
        on = @('ok', [string][char]0x2713, 'On'); partly = @('warn', '!', 'Partly'); off = @('err', [string][char]0x2715, 'Off')
        none = @('na', [string][char]0x25CB, 'Nothing to protect'); unread = @('unk', [string][char]0x2013, 'Not read')
    }
    $head = '<tr><th scope="col">' + (& $h $RowHeader) + '</th>' + (@($Column | ForEach-Object { '<th scope="col">' + (& $h $_) + '</th>' }) -join '') + '</tr>'
    $body = @($Row | ForEach-Object {
            $cells = $_.cells; $rowLabel = $_.label
            '<tr><th scope="row">' + (& $h $_.label) + '</th>' + (@($Column | ForEach-Object {
                        $cell = $(if ($cells -is [System.Collections.IDictionary] -and $cells.Contains($_)) { $cells[$_] } else { $null })
                        $key = [string]$(if ($cell -is [System.Collections.IDictionary]) { $cell['state'] } else { $cell })
                        if ($key -eq 'plain' -and [string]$cell['text'] -notin '', 'not read') { return '<td>' + (& $h $cell['text']) + '</td>' }
                        if ($key -eq 'blank') { return '<td></td>' }
                        if ($key -eq 'bar') { return '<td class="sg-bar"><span>' + (& $h $cell['text']) + '</span>' + (ConvertTo-PostureBarChart -Thin -Name "$($rowLabel), $_" -Segment @($cell['segment'])) + '</td>' }
                        if (-not $state.ContainsKey($key)) { $key = 'unread'; $cell = $null }
                        $word = [string]$(if ($cell -is [System.Collections.IDictionary] -and $cell['text']) { $cell['text'] } else { $state[$key][2] })
                        '<td><span class="sg-cell t-' + $state[$key][0] + '"><span class="status-dot t-' + $state[$key][0] + '" aria-hidden="true">' + $state[$key][1] + '</span><span>' + (& $h $word) + '</span></span></td>'
                    }) -join '') + '</tr>'
        }) -join ''
    return '<div class="scroll"><table class="stategrid" aria-label="' + (& $h $Name) + '"><thead>' + $head + '</thead><tbody>' + $body + '</tbody></table></div>'
}

function ConvertTo-PostureSparkline {
    <#
    .SYNOPSIS
        A word-sized line of a series, no axes, the last point marked: for outcome cards. Fewer than two points draw
        nothing. -Tier, the licence tier of each point (or $null where a run does not say): where two points in a row
        say different tiers, a dotted upright tick halfway between them names both, and the text alternative says so.
        A list of tiers that is not one per point marks nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [double[]] $Value, [string] $Name = 'trend', [AllowNull()] [AllowEmptyCollection()] [object[]] $Tier = @())
    if ($Value.Count -lt 2) { return '' }
    $tierAt = { param([int] $i) if ($null -ne $Tier -and $Tier.Count -eq $Value.Count -and $Tier[$i]) { [string]$Tier[$i] } }
    $w = 110; $ht = 30; $max = [Math]::Max(1, ($Value | Measure-Object -Maximum).Maximum); $min = [Math]::Min(0, ($Value | Measure-Object -Minimum).Minimum)
    $pt = for ($i = 0; $i -lt $Value.Count; $i++) { @((2 + ($w - 4) * $i / ($Value.Count - 1)), (($ht - 3) - (($ht - 6) * ($Value[$i] - $min) / [Math]::Max(1, $max - $min)))) }
    $d = @(for ($i = 0; $i -lt $Value.Count; $i++) { '{0}{1:0.#},{2:0.#}' -f $(if ($i) { 'L' } else { 'M' }), $pt[2 * $i], $pt[2 * $i + 1] }) -join ' '
    $ticks = ''; $changes = @()
    for ($i = 1; $i -lt $Value.Count; $i++) {
        $was = & $tierAt ($i - 1); $is = & $tierAt $i
        if (-not $was -or -not $is -or $was -eq $is) { continue }
        $said = "Licence tier $(Get-PostureTierLabel -Tier $was) to $(Get-PostureTierLabel -Tier $is)"
        $changes += "$said $(if ($i -eq $Value.Count - 1) { 'before the last run' } else { "before run $($i + 1)" })"
        $ticks += ('<line class="tier" x1="{0:0.#}" y1="1" x2="{0:0.#}" y2="{1}"><title>{2}</title></line>' -f (($pt[2 * ($i - 1)] + $pt[2 * $i]) / 2), ($ht - 1), [System.Net.WebUtility]::HtmlEncode($said))
    }
    return '<svg class="sparkline" viewBox="0 0 ' + $w + ' ' + $ht + '" role="img" aria-label="' + [System.Net.WebUtility]::HtmlEncode("$Name, last $($Value.Count) runs: $($Value -join ', ')$(if ($changes.Count) { '; ' + ($changes -join '; ') })") + '">' + $ticks + '<path d="' + $d + '"/><circle cx="' + ('{0:0.#}' -f $pt[-2]) + '" cy="' + ('{0:0.#}' -f $pt[-1]) + '" r="3"/></svg>'
}
