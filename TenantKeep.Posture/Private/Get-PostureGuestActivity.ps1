# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureGuestActivity {
    <#
    .SYNOPSIS
        Whether a guest's row reads as active, inactive or unknown at a cutoff, and why: the one rule behind ID-012 and
        the InactiveGuests count in 06-users-summary.
    .DESCRIPTION
        Two dates are held to the cutoff, and either one being too old is inactive: the last interactive sign-in,
        successful or not, and the last sign-in of any kind that succeeded, which is what Zero Trust 21858 reads. Where
        there is none, the day the guest was made stands in for it, as in Microsoft's test: a guest invited recently is
        not inactive yet.

        None is null, empty text or the year 1. Microsoft's test takes a last success in the year 1 for a date long
        past, whenever the guest was made, and so does this, but the reason never shows it as a date (verify: Graph has
        not been seen to send the year 1 for a guest). Microsoft has recorded successful sign-ins since December 2023
        ("The data isn't backfilled for this property").

        Unknown is a row without the day it was made where that decides, or without the last success column (a list
        collected before it was kept) where nothing else makes the guest inactive. A guest made since the cutoff needs
        no column: every sign-in of theirs is later.
    .OUTPUTS
        @{ state = active, inactive or unknown; why = <the reason for an inactive one> }
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object] $Row,
        [Parameter(Mandatory)] [datetime] $Cutoff
    )

    $ErrorActionPreference = 'Stop'
    $date = { param([string] $Name) $d = ConvertTo-PostureUtcDateTime (Get-PostureValue $Row $Name); if ($d -and $d.Year -gt 1) { $d } }
    $unknown = @{ state = 'unknown'; why = '' }
    if (-not (Test-PostureValuePresent $Row 'LastInteractiveSignIn')) { return $unknown }
    $made = & $date 'CreatedDateTime'
    $madeText = $(if ($made) { "; made $($made.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" })

    $attempt = & $date 'LastInteractiveSignIn'
    $asked = $(if ($attempt) { $attempt } else { $made })
    if ($asked -and $asked -lt $Cutoff) { return @{ state = 'inactive'; why = $(if ($attempt) { "last sign-in $($attempt.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { "never signed in$madeText" }) } }

    $success = & $date 'LastSuccessfulSignIn'
    if ($success -and $success -lt $Cutoff) { return @{ state = 'inactive'; why = "last successful sign-in $($success.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)); an attempt since did not succeed" } }
    $yearOne = -not $success -and [string](Get-PostureValue $Row 'LastSuccessfulSignIn')
    if ($yearOne) { return @{ state = 'inactive'; why = "no successful sign-in on record$madeText" } }
    if (-not $asked) { return $unknown }
    if ($success -or ($made -and $made -ge $Cutoff)) { return @{ state = 'active'; why = '' } }
    if (-not $made -or -not (Test-PostureValuePresent $Row 'LastSuccessfulSignIn')) { return $unknown }
    return @{ state = 'inactive'; why = "no successful sign-in on record$madeText" }
}
