# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureMxHost {
    <#
    .SYNOPSIS
        The hosts of a domain's MX value, as the Exchange collector writes it (joined with a bar, a preference before
        each), split into the ones that are Exchange Online and the ones elsewhere. A lone dot, a domain that takes no
        mail, is neither.
    .DESCRIPTION
        The worldwide service: mail.protection.outlook.com, and mx.microsoft with DNSSEC. The sovereign clouds, from the
        rows of Microsoft's endpoint pages that name the mail hosts on port 25, read 2026-12-01: GCC High (ms.date
        2026-07-01) and DoD (2026-06-30) under protection.office365.us and usgovcloud-mx.microsoft, DoD under
        protection.apps.mil as well; 21Vianet (2026-07-31) under mail.protection.partner.outlook.cn and sovcloud-mx.cn.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Mx)

    $ErrorActionPreference = 'Stop'
    $atMicrosoft = '(?i)(^|\.)(mail\.protection\.outlook\.com|mx\.microsoft|protection\.office365\.us|usgovcloud-mx\.microsoft|protection\.apps\.mil|mail\.protection\.partner\.outlook\.cn|sovcloud-mx\.cn)$'
    $hosts = @($Mx -split '\|' | ForEach-Object { ($_.Trim() -replace '^\d+\s+', '').TrimEnd('.') } | Where-Object { $_ })
    return @{ microsoft = @($hosts | Where-Object { $_ -match $atMicrosoft }); elsewhere = @($hosts | Where-Object { $_ -notmatch $atMicrosoft }) }
}
