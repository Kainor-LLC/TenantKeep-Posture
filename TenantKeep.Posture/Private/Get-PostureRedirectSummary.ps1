# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# The single sign-on modes Graph names on a service principal that Microsoft's Zero Trust Assessment 21869 reads (GV-018).
$script:PostureSsoModes = @('password', 'saml', 'oidc')

# Hosts of public URL shorteners. A name on this list, or below it, is one anybody can point anywhere.
$script:PostureUrlShorteners = @('bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 't.ly', 'tiny.cc', 'shorturl.at', 'bl.ink', 's.id', 'v.gd')

function Get-PostureRedirectSummary {
    <#
    .SYNOPSIS
        How many of an application's redirect addresses are of a kind it should not have (ID-086).
    .DESCRIPTION
        After a sign-in Entra sends the result to a redirect address. Three kinds are counted: a wildcard and plain http
        to another machine (Microsoft's redirect URI page, 2025-05-14, strongly recommends against the one and lets the
        other only for localhost), and a public URL shortener (Microsoft's Zero Trust guidance on protecting engineering
        systems, 2025-09-11). That guidance names azurewebsites.net as well, but App Service's own page (2026-04-27) tells
        people to register that address, so it is not counted. Each address is counted once, under the first that fits,
        in that order. An address of an app's own scheme (msauth, for example) is none of them.
    .OUTPUTS
        @{ wildcard; http; shortener }, each a count.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $Uri)

    $ErrorActionPreference = 'Stop'
    $count = @{ wildcard = 0; http = 0; shortener = 0 }
    foreach ($address in $Uri) {
        if (-not $address) { continue }
        if ($address.Contains('*')) { $count.wildcard++; continue }
        $parsed = $null
        if (-not [uri]::TryCreate($address, [System.UriKind]::Absolute, [ref]$parsed) -or $parsed.Scheme -notin 'http', 'https') { continue }
        $name = $parsed.Host.TrimEnd('.').ToLowerInvariant()
        if ($parsed.Scheme -eq 'http' -and -not $parsed.IsLoopback) { $count.http++ }
        elseif (@($script:PostureUrlShorteners | Where-Object { $name -eq $_ -or $name.EndsWith(".$_") }).Count -gt 0) { $count.shortener++ }
    }
    return $count
}
