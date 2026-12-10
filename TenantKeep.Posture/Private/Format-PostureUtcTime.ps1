# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Format-PostureUtcTime {
    <#
    .SYNOPSIS
        A time read from evidence, for a sentence a customer reads: ISO 8601 in UTC, as the evidence carries it.
    .DESCRIPTION
        ConvertFrom-Json turns an ISO 8601 string into a DateTime, and a DateTime written into a string comes out in
        the invariant culture's US order with no zone ("10/01/2026 00:00:00"). This writes it back as the evidence had
        it (2026-10-01T00:00:00Z, to the fraction of a second it has). A value that is not a time is written as it
        came, so a garbled cell is shown rather than stopping the provider; an absent or empty value gives $null, so
        the caller can leave the words out.
    .PARAMETER Value
        A DateTime, a DateTimeOffset or text, as Get-PostureValue returned it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)] [AllowNull()] [object] $Value
    )

    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    try { return ConvertTo-PostureCsvDate -Value $Value }
    catch { return [string]$Value }
}
