# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureUnknownReachText {
    <#
    .SYNOPSIS
        The sentences that name the settings catalog policies, and the setting rows, whose reach is not known: the
        reason a check has no answer, and the sentence a fail that stands adds.
    .DESCRIPTION
        Takes the sources a fact provider gives in alternatives.sources (Get-PostureAlternativeSource), each
        @{ name; kind; count; causes }: kind 'policy' is count policies of 09-intune-config-profiles-settings-catalog
        (one when count is not given) that do not say whom they reach (Get-PostureIntuneReach), by name, with causes
        the reasons Get-PostureIntuneReachCause gives for them; kind 'rows' is count rows of 09-intune-policy-settings
        that name no policy in that list. Returns @{ said; reason; notJudged; why; next; cause }: what is not known, in
        a clause; the reason, which adds why for each cause given and what the person can do; the sentence a fail that
        stands adds; the sentences of why alone, and of what the person can do alone (next); and cause = 'unknownReach', which the engine copies to a
        result with no answer for the AI brief. The first five sources of policies are named, and how many more.
        The reason says to collect Intune again only when that can change the answer: a policy whose assignments Graph
        did not return, a row from an older collection, a row this version of the collector does not write, a policy
        whose cause is not given, or setting rows that name no policy in the list (the two lists were read apart).
        A target of a kind the collector does not know is read the same way again, so for it alone the reason sends
        the person to the policy's assignments in Intune.
        The engine calls it, through alternatives.describe, with the sources that bear on one check.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Sources
    )

    $ErrorActionPreference = 'Stop'
    $policies = @($Sources | Where-Object { [string]$_['kind'] -ne 'rows' })
    $count = { param($Source) $(if ($Source.Contains('count') -and $Source['count']) { [int]$Source['count'] } else { 1 }) }
    $policyCount = 0; foreach ($s in $policies) { $policyCount += & $count $s }
    $rowCount = 0; foreach ($s in @($Sources | Where-Object { [string]$_['kind'] -eq 'rows' })) { $rowCount += & $count $s }
    $named = @($policies | Select-Object -First 5 | ForEach-Object { [string]$_['name'] })
    $more = $(if ($policies.Count -gt 5) { " and $(@($policies | Select-Object -Skip 5 | ForEach-Object { & $count $_ } | Measure-Object -Sum).Sum) more" } else { '' })
    $parts = @(
        $(if ($policyCount -gt 0) { "$policyCount settings catalog $(if ($policyCount -eq 1) { 'policy' } else { 'policies' }) in 09-intune-config-profiles-settings-catalog.json $(if ($policyCount -eq 1) { 'does' } else { 'do' }) not say whom $(if ($policyCount -eq 1) { 'it reaches' } else { 'they reach' }), in the count of assignments or the kinds of targets ($($named -join ', ')$more)" })
        $(if ($rowCount -gt 0) { "$rowCount $(if ($rowCount -eq 1) { 'row' } else { 'rows' }) of 09-intune-policy-settings.json name$(if ($rowCount -eq 1) { 's' }) no policy in $(if ($policyCount -gt 0) { 'that list' } else { '09-intune-config-profiles-settings-catalog.json' })" })
    ) | Where-Object { $_ }
    $said = $parts -join ', and '
    $reach = $(if (($policyCount + $rowCount) -eq 1) { 'it reaches' } else { 'they reach' })

    # Why, for each cause the sources give: the sources of one cause by name (the first five, and how many more).
    $causesOf = { param($Source) @($(if ($Source.Contains('causes')) { @($Source['causes']) }) | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $nameOf = {
        param([object[]] $Of)
        $first = @($Of | Select-Object -First 5 | ForEach-Object { [string]$_['name'] })
        $rest = 0; foreach ($s in @($Of | Select-Object -Skip 5)) { $rest += & $count $s }
        $own = 0; foreach ($s in $Of) { $own += & $count $s }
        $text = $(if ($rest -gt 0) { "$($first -join ', ') and $rest more" } elseif ($first.Count -gt 1) { "$(@($first | Select-Object -First ($first.Count - 1)) -join ', ') and $($first[-1])" } else { $first -join '' })
        @{ text = $text; many = ($own -gt 1) }
    }
    $why = @(foreach ($c in 'notReturned', 'older', 'noCount', 'disagree', 'unknownKind') {
            $of = @($policies | Where-Object { (& $causesOf $_) -contains $c })
            if ($of.Count -eq 0) { continue }
            $n = & $nameOf $of
            $its = $(if ($n.many) { 'their' } else { 'its' })
            switch ($c) {
                'notReturned' { "Graph did not return the assignments of $($n.text)." }
                'older' { "$($n.text) $(if ($n.many) { 'come' } else { 'comes' }) from an older collection, which did not write the kinds of targets." }
                'noCount' { "$($n.text) $(if ($n.many) { 'do' } else { 'does' }) not give $its count of assignments as a number, which this version of the collector does not write." }
                'disagree' { "$($n.text) $(if ($n.many) { 'have' } else { 'has' }) a count of assignments that $its targets do not bear out, which this version of the collector does not write." }
                'unknownKind' { "$($n.text) $(if ($n.many) { 'are' } else { 'is' }) assigned to a target of a kind the collector does not know." }
            }
        })
    # Collecting again can help unless every source is a policy whose only cause is a target of a kind not known.
    $again = @($Sources | Where-Object { [string]$_['kind'] -eq 'rows' -or @(& $causesOf $_).Count -eq 0 -or @(& $causesOf $_ | Where-Object { $_ -ne 'unknownKind' }).Count -gt 0 }).Count -gt 0
    $look = $(if ($policyCount -gt 1) { "each policy's" } else { "the policy's" })
    $next = $(if ($again) { "Collect Intune again ($(Get-PostureResumeCommand -Collector Intune)); if the answer stays, check $look assignments in Intune." } else { "Check $look assignments in Intune to see whom $(if ($policyCount -gt 1) { 'each reaches' } else { 'it reaches' })." })
    @{
        said      = $said
        reason    = (@("$said, and the answer turns on whether $reach anybody.") + $why + @($next)) -join ' '
        notJudged = "Not judged: $said. The check fails whether or not $reach anybody."
        why       = $why -join ' '
        next      = $next
        cause     = 'unknownReach'
    }
}
