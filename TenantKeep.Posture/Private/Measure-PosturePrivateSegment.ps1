# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Measure-PosturePrivateSegment {
    <#
    .SYNOPSIS
        What the application segments of one Private Access application publish, as counts: how many are broad, how many
        are wider than one application needs, and which hosts look like domain controllers or take Remote Desktop.
    .DESCRIPTION
        Broad (NET-028) is what Maester's MT.1193 calls broad or risky: a wildcard name, a name with no dot, a DNS suffix
        that is a whole top-level domain, an address block wider than /16. An address range of more addresses than a /16
        counts too. A service principal name is not an address and is never broad.

        Wide (NET-029) is an address block wider than /24, a range of more than 256 addresses, or a range of more than
        ten ports. The dynamic ports Microsoft lists for domain controllers (49152-65535, and 1025-5000 for old
        versions of Windows) are left out where the same application publishes Kerberos (88) and LDAP (389) to the host.

        kerberos and ldap are the destinations 88 and 389 are published to on purpose: alone, or in a run of at most three
        ports. Microsoft's table of the ports a domain controller is published with names each number by itself, and the
        only two that touch are 3268 and 3269, so a run longer than a number and its neighbours was not written for one.
        kerberosRun and ldapRun are those published with the port in a run of any length: what is behind one cannot be
        told (NET-030).

        Hosts stay in memory: the caller writes counts, never a host name. A count is null where none was seen and a
        segment does not say what decides it.
    .OUTPUTS
        @{ broad; broadWhy; wide; wideWhy; kerberos; ldap; kerberosRun; ldapRun; rdp; rdpUnsaid }
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Segment
    )

    $ErrorActionPreference = 'Stop'
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $set = { , [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
    $out = @{ broad = 0; wide = 0; kerberos = (& $set); ldap = (& $set); kerberosRun = (& $set); ldapRun = (& $set); rdp = (& $set); rdpUnsaid = $false }
    $why = @{ broad = [ordered]@{}; wide = [ordered]@{} }
    $unsaid = @{ broad = $false; wide = $false }
    $tell = { param([string] $Kind, [string] $What) $why[$Kind][$What] = 1 + [int]$why[$Kind][$What] }
    # First and last of a range of ports ("88-88", "443"), or null for what is neither.
    $ports = {
        param([string] $Text)
        $m = [regex]::Match($Text.Trim(), '^(\d{1,5})(?:-(\d{1,5}))?$')
        if (-not $m.Success) { return $null }
        $from = [int]$m.Groups[1].Value
        @{ from = $from; to = $(if ($m.Groups[2].Success) { [int]$m.Groups[2].Value } else { $from }) }
    }
    # How many addresses a destination holds: a block or a range, or null for what cannot be read as one.
    $size = {
        param([string] $Text)
        $m = [regex]::Match($Text.Trim(), '^[\d.]+/(\d{1,2})$')
        if ($m.Success -and [int]$m.Groups[1].Value -le 32) { return [Math]::Pow(2, 32 - [int]$m.Groups[1].Value) }
        $m = [regex]::Match($Text.Trim(), '^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})$')
        if (-not $m.Success) { return $null }
        $number = { param([string] $Address) $n = [double]0; foreach ($part in $Address.Split('.')) { $n = $n * 256 + [int]$part }; $n }
        (& $number $m.Groups[2].Value) - (& $number $m.Groups[1].Value) + 1
    }

    $read = @($Segment | Where-Object { $_ } | ForEach-Object {
            $given = Test-PostureValuePresent $_ 'ports'
            $list = @(& $v $_ 'ports' | Where-Object { $_ } | ForEach-Object { [string]$_ } | ForEach-Object { $_.Split(',') } | Where-Object { $_.Trim() })
            @{ type = [string](& $v $_ 'destinationType'); host = ([string](& $v $_ 'destinationHost')).Trim().TrimEnd('.'); protocol = [string](& $v $_ 'protocol'); portsGiven = $given; ports = @($list | ForEach-Object { & $ports $_ } | Where-Object { $_ }); odd = (@($list | Where-Object { $null -eq (& $ports $_) }).Count -gt 0) }
        })
    foreach ($s in $read) {
        if (-not $s.host) { continue }
        foreach ($p in $s.ports) {
            foreach ($known in @{ kind = 'kerberos'; port = 88 }, @{ kind = 'ldap'; port = 389 }) {
                if ($p.from -gt $known.port -or $p.to -lt $known.port) { continue }
                $null = $out["$($known.kind)Run"].Add($s.host)
                if ($p.to - $p.from + 1 -le 3) { $null = $out[$known.kind].Add($s.host) }
            }
        }
    }
    foreach ($s in $read) {
        if ($s.type -eq 'servicePrincipalName') { continue }
        if (-not $s.type -or -not $s.host) { $unsaid.broad = $true; $unsaid.wide = $true; $out.rdpUnsaid = $true; continue }
        $addresses = $null
        if ($s.type -eq 'dnsSuffix') {
            # A suffix says which names are asked of the internal DNS servers, and has no ports.
            if (-not $s.host.Trim('.').Contains('.')) { $out.broad++; & $tell 'broad' 'DNS suffix that is a whole top-level domain' }
            continue
        }
        $range = $s.type -in 'ipRange', 'ipRangeCidr' -or $s.host -match '^[\d.]+/\d+$'
        if ($range) { $addresses = & $size $s.host }
        if ($s.host.Contains('*')) { $out.broad++; & $tell 'broad' 'wildcard name' }
        elseif ($s.type -eq 'fqdn' -and -not $s.host.Contains('.')) { $out.broad++; & $tell 'broad' 'name with no domain' }
        elseif ($null -ne $addresses -and $addresses -gt 65536) { $out.broad++; & $tell 'broad' 'address range wider than /16' }
        # An IPv6 address is not carried by Global Secure Access.
        elseif ($range -and $null -eq $addresses -and -not $s.host.Contains(':')) { $unsaid.broad = $true }

        $wideHere = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $addresses -and $addresses -gt 256) { $wideHere.Add('address range wider than /24') }
        $dynamic = $out.kerberos.Contains($s.host) -and $out.ldap.Contains($s.host)
        if (@($s.ports | Where-Object { $_.to - $_.from + 1 -gt 10 -and -not ($dynamic -and "$($_.from)-$($_.to)" -in '49152-65535', '1025-5000') }).Count -gt 0) { $wideHere.Add('more than ten ports in a row') }
        if ($wideHere.Count -gt 0) { $out.wide++; foreach ($x in $wideHere) { & $tell 'wide' $x } }
        elseif (-not $s.portsGiven -or $s.ports.Count -eq 0 -or $s.odd -or ($range -and $null -eq $addresses -and -not $s.host.Contains(':'))) { $unsaid.wide = $true }

        if (@($s.ports | Where-Object { $_.from -le 3389 -and $_.to -ge 3389 }).Count -gt 0) {
            if ($s.protocol -match 'tcp') { $null = $out.rdp.Add($s.host) } elseif (-not $s.protocol) { $out.rdpUnsaid = $true }
        }
        elseif (-not $s.portsGiven -or $s.ports.Count -eq 0 -or $s.odd) { $out.rdpUnsaid = $true }
    }
    foreach ($kind in 'broad', 'wide') {
        if ($out[$kind] -eq 0 -and $unsaid[$kind]) { $out[$kind] = $null }
        $out["$($kind)Why"] = @($why[$kind].get_Keys() | ForEach-Object { "$($why[$kind][$_]) x $_" }) -join ', '
    }
    $out
}
