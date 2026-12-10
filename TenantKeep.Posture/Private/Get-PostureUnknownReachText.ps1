# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureUnknownReachText {
    <#
    .SYNOPSIS
        The sentences that name the settings catalog policies, and the setting rows, whose reach is not known: the
        reason a check has no answer, and the sentence a fail that stands adds.
    .DESCRIPTION
        Takes the sources a fact provider gives in alternatives.sources (Get-PostureAlternativeSource), each
        @{ name; kind; count }: kind 'policy' is count policies of 09-intune-config-profiles-settings-catalog (one when
        count is not given) that do not say whom they reach (Get-PostureIntuneReach), by name; kind 'rows' is count rows
        of 09-intune-policy-settings that name no policy in that list. Returns @{ said; reason; notJudged }: what is not
        known, in a clause, and the two sentences, naming the first five sources of policies and how many more, with
        cause = 'unknownReach', which the engine copies to a result with no answer for the AI brief.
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
    @{
        said      = $said
        reason    = "$said, and the answer turns on whether $reach anybody. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune)); if the answer stays, check the policy's assignments in Intune."
        notJudged = "Not judged: $said. The check fails whether or not $reach anybody."
        cause     = 'unknownReach'
    }
}
