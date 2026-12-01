# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureThresholdProblem {
    <#
    .SYNOPSIS
        The checks whose threshold names a reading the provider does not know, each with the sentence that says so.
    .DESCRIPTION
        A threshold that picks one of a few readings (CISA's baseline sets the stricter one) comes from a baseline or
        a profile that someone can write by hand. A value the provider does not know is not quietly read as the
        default: the check it belongs to has no answer, and the reason names the value and the ones it takes.
        -Choice maps a check id to the threshold's name and the values it takes.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Thresholds,
        [Parameter(Mandatory)] [hashtable] $Choice
    )

    $ErrorActionPreference = 'Stop'
    $out = @{}
    foreach ($id in @($Choice.Keys)) {
        $name = [string]$Choice[$id].name
        $values = @($Choice[$id].values)
        if (-not $Thresholds.Contains($name)) { continue }
        $value = $Thresholds[$name]
        if (@($values | Where-Object { [string]$_ -eq [string]$value }).Count -eq 0) {
            $out[$id] = "The threshold $name is set to '$value', which is not one of $(@($values | ForEach-Object { "'$_'" }) -join ', '). Correct it in the baseline or the profile."
        }
    }
    $out
}
