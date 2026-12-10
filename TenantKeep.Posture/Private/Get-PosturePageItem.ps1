# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# How many pages in a row may come back with no rows and a next link before a read is stopped. Graph is known to
# send an empty page with a next link now and then on a filtered read (the sign-in log, audit logs, Intune lists),
# while it is still looking further on; a handful in a row is ordinary, a hundred is not. At a page every second or
# so that ends a read that is going nowhere within a couple of minutes, and no list this module reads is cut short
# by it, since a page with even one row starts the count again.
$script:PostureEmptyPageLimit = 100

function Get-PosturePageItem {
    <#
    .SYNOPSIS
        The rows of one page of a list read: the page's 'value', which must be there and must be a list. Anything
        else is thrown as an error that names the service and the address.
    .DESCRIPTION
        Graph, Azure Resource Manager, Fabric and Power Platform all send a list as an object whose 'value' holds the
        rows. An answer without it (an error body sent with 200, an endpoint that now answers with one object where
        it answered with a list, a page that is not JSON) does not say the list is empty: it says nothing about the
        list. Handed on as no rows, a streamed list would be closed as complete and empty, and a check that passes
        on "none found" would pass. So it stops the read here, the step that made it fails, and its checks have no
        answer. 'value' null is no list either, and is never read as one row of nothing.
    .PARAMETER Page
        The page as it was parsed: a dictionary for JSON, anything else for an answer that was not.
    .PARAMETER Service
        The service's name, for the message: "Microsoft Graph", "Azure Resource Manager".
    .PARAMETER Address
        The address the page came from, for the message.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()] [AllowNull()] [object] $Page,
        [Parameter(Mandatory)] [string] $Service,
        [Parameter(Mandatory)] [string] $Address
    )

    $ErrorActionPreference = 'Stop'
    $start = "$Service answered $Address"
    $after = 'so what this list holds is not known. Microsoft may have changed this API, or sent an error in place of the list.'
    if ($Page -isnot [System.Collections.IDictionary] -or -not $Page.Contains('value')) {
        # An error body says why: its message (Graph and Azure under error, Fabric at the top) is passed on.
        $said = ''
        if ($Page -is [System.Collections.IDictionary]) {
            $inner = $(if ($Page.Contains('error') -and $Page['error'] -is [System.Collections.IDictionary]) { $Page['error'] } else { $Page })
            if ($inner.Contains('message') -and $inner['message']) { $said = " Its answer says: $([string]$inner['message'])" }
        }
        throw "$start without the list this read asks for (no 'value' in the answer), $after$said"
    }
    $value = $Page['value']
    if ($null -eq $value) { throw "$start with a list whose 'value' is null, $after" }
    if ($value -isnot [System.Collections.IList]) { throw "$start with a 'value' that is not a list (a $($value.GetType().Name)), $after" }
    # Unrolled on purpose: callers gather the rows with @( ).
    return @($value)
}

function Initialize-PosturePageGuard {
    <#
    .SYNOPSIS
        The state a pager keeps to see that its list ends: the next links it followed and the empty pages in a row.
        The first address counts as followed.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $First)

    $followed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    if ($First) { $null = $followed.Add($First) }
    return @{ followed = $followed; empty = 0; pages = 0 }
}

function Assert-PosturePageGuard {
    <#
    .SYNOPSIS
        Stops a list read that would never end: a next link it already followed, or page upon empty page with a
        next link each time ($script:PostureEmptyPageLimit in a row). Called after each page with that page's row
        count and the next link it gave, if any.
    .DESCRIPTION
        Without it, a service that hands back the same next link, or empty pages with fresh links, keeps the read
        going until the process is stopped, writing the same rows again and again. The read then throws instead,
        naming the address, and the step that made it fails with its cause.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Guard,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Next,
        [Parameter(Mandatory)] [long] $Rows,
        [Parameter(Mandatory)] [string] $Service,
        [Parameter(Mandatory)] [string] $Address
    )

    $Guard.pages++
    if (-not $Next) { return }
    if (-not $Guard.followed.Add($Next)) {
        throw "$Service gave a next page this read had already followed, after $(Format-PostureCount $Guard.pages 'page' 'pages') of $Address. The list would never end, so the read stopped."
    }
    if ($Rows -gt 0) { $Guard.empty = 0; return }
    $Guard.empty++
    if ($Guard.empty -ge $script:PostureEmptyPageLimit) {
        throw "$Service sent $($Guard.empty) empty pages in a row, each with a next page, reading $Address. The read stopped rather than go on for ever."
    }
}
