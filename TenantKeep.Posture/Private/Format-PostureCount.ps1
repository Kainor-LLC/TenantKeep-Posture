# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Format-PostureCount {
    <#
    .SYNOPSIS
        A count with its words, singular or plural, and the verb that agrees: Format-PostureCount 2 'policy asks'
        'policies ask' gives "2 policies ask".
    .DESCRIPTION
        What a customer reads says "1 row does not" and "3 rows do not", never "row(s)". The words given carry the
        noun and, where the sentence needs it, the verb, so that both agree with the count. The count is written as it
        came: only a count equal to 1 takes the singular, and anything else (0, 2, an empty value) the plural. It is
        the one copy in the module (tests/NumberAgreement.Tests.ps1 holds the fact providers to it); the release check
        in TenantKeep.Posture.psm1 runs before Private/ loads and writes its one count without it, and the scripts
        under deploy/ and collectors/, which do not load Private/, write theirs with a plain if.
    .PARAMETER Count
        The number. Not cast: it is written as it came, so a count that was not read is not written as 0.
    .PARAMETER One
        The words after a count of 1.
    .PARAMETER Many
        The words after any other count.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)] [AllowNull()] $Count,
        [Parameter(Mandatory, Position = 1)] [string] $One,
        [Parameter(Mandatory, Position = 2)] [string] $Many
    )

    return "$Count $(if ($null -ne $Count -and $Count -eq 1) { $One } else { $Many })"
}
