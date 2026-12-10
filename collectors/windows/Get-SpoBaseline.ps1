#Requires -Version 5.1
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Windows-only, read-only SharePoint collector on Microsoft's own SharePoint Online Management Shell: the SharePoint
    admin read without any third-party app or consent. Run it as a SharePoint admin on Windows (a cloud PC is fine),
    then bring the folder into the run on any machine with Import-PostureEvidence.
.DESCRIPTION
    Needs the Microsoft.Online.SharePoint.PowerShell module and an account holding SharePoint Administrator (activate it
    in PIM for the few minutes this takes). It signs in through Microsoft's SharePoint Online Management Shell sign-in;
    TenantKeep has no app in this path. Only Get-SPO commands run, plus Connect-SPOService and Disconnect-SPOService;
    a test in the repository fails the build on any other SharePoint command in this file.

    It writes the files the SharePoint checks read, with the same names and properties as the module's own SharePoint
    collector: spo-tenant-settings.json, spo-restricted-search.json, spo-sites.csv and spo-sites-summary.json, plus
    errors.txt, a transcript, and bundle.json (tenant, collector, versions, a SHA-256 per file), which
    Import-PostureEvidence checks before it copies anything into a run.

    Before reading, the tenant id behind -Tenant is looked up in Microsoft's public sign-in metadata and compared with
    -TenantId; the script refuses a mismatch, so evidence never lands in the wrong tenant's run.

    Under PowerShell 7 the module is loaded through Windows PowerShell compatibility (verify: recent versions also load
    natively). How Microsoft's management shell signs in may change; this script does not depend on its app id.
.PARAMETER Tenant
    The tenant name, the part before .onmicrosoft.com (contoso for contoso.onmicrosoft.com).
.PARAMETER TenantId
    The tenant id the run belongs to. The script refuses to read another tenant.
.PARAMETER OutputPath
    Folder to write into. Default: .\spo-baseline-<yyyyMMdd-HHmm>.
.PARAMETER SkipSiteEnumeration
    Leaves out the site list (Get-SPOSite), the slow read on a tenant with tens of thousands of sites.
.PARAMETER SkipSiteDetails
    Lists the sites without reading each one on its own. Microsoft's Get-SPOSite page says a list leaves a site's
    sharing level, sensitivity label and custom script setting unfilled, so each site (not each OneDrive) is read with
    Get-SPOSite -Identity: one request per site. With this switch those three columns are empty in spo-sites.csv and
    the summary's anonymous sharing and labeled counts are unknown, so the checks that read them have no answer.
.PARAMETER IncludeOneDriveSites
    Lists every OneDrive as well. No check reads them and there is one per user, so they are left out unless this
    is given.
.EXAMPLE
    .\Get-SpoBaseline.ps1 -Tenant contoso -TenantId 00000000-0000-0000-0000-000000000000 -OutputPath C:\audit\spo
    Then, where the run lives: Import-PostureEvidence -Path C:\audit\spo -Run ~/tenantkeep/evidence/20261120-0957
#>
[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive script; the console is the only host and the output is a progress listing')]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9-]+$')] [string] $Tenant,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F-]{36}$')] [string] $TenantId,
    [string] $OutputPath = (Join-Path (Get-Location) "spo-baseline-$((Get-Date).ToString('yyyyMMdd-HHmm', [cultureinfo]::InvariantCulture))"),
    [switch] $SkipSiteEnumeration,
    [switch] $SkipSiteDetails,
    [switch] $IncludeOneDriveSites
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$moduleName = 'Microsoft.Online.SharePoint.PowerShell'
$available = @(Get-Module -ListAvailable $moduleName | Sort-Object Version -Descending)
if ($available.Count -eq 0) { throw "The $moduleName module is required: Install-Module $moduleName -Scope CurrentUser" }

# The tenant behind the name, from Microsoft's public sign-in metadata, before anything is read.
$metadata = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$Tenant.onmicrosoft.com/v2.0/.well-known/openid-configuration"
$found = $(if ([string]$metadata.issuer -match '/([0-9a-fA-F-]{36})/') { $Matches[1] } else { '' })
if ($found -ne $TenantId) { throw "$Tenant.onmicrosoft.com is tenant $found, not $TenantId. Nothing was read." }

if ($PSVersionTable.PSEdition -eq 'Core') { Import-Module $moduleName -UseWindowsPowerShell -WarningAction SilentlyContinue } else { Import-Module $moduleName -DisableNameChecking }

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$out = (Resolve-Path -LiteralPath $OutputPath).Path
$errorsPath = Join-Path $out 'errors.txt'
$now = (Get-Date).ToUniversalTime()
$written = New-Object System.Collections.Generic.List[string]

function Save-Evidence {
    param([Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [object] $InputObject)
    $json = ConvertTo-Json -InputObject $InputObject -Depth 10
    [System.IO.File]::WriteAllText((Join-Path $out "$Name.json"), $json, (New-Object System.Text.UTF8Encoding $false))
    $written.Add("$Name.json")
    Write-Host ('{0,-40} written' -f "$Name.json")
}
function Invoke-Step {
    param([Parameter(Mandatory)] [string] $Label, [Parameter(Mandatory)] [scriptblock] $Script)
    try { & $Script }
    catch {
        $message = (([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim()
        Add-Content -Path $errorsPath -Value "SharePoint (Windows collector) $Label :: $message" -Encoding UTF8
        Write-Warning "$Label failed: $message"
    }
}
# A property when the object has it (older module versions lack some), as a plain value: enums as their names,
# lists joined by spaces, as the module's own collector writes them.
function Get-Plain {
    param($Object, [string] $Name)
    $p = $Object.PSObject.Properties[$Name]
    if (-not $p -or $null -eq $p.Value) { return $null }
    $v = $p.Value
    if ($v -is [enum]) { return $v.ToString() }
    if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('o') }
    if ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) { return (@($v) | ForEach-Object { [string]$_ }) -join ' ' }
    return $v
}

# One row of spo-sites.csv, from a site in the list or from its own read (-Own). The list leaves SharingCapability,
# SensitivityLabel and DenyAddAndCustomizePages at a default value, so they are taken only from a site's own read.
# Ownerless, as the module's collector decides it: not group-connected, not a system site, no owner at all.
function ConvertTo-SiteRow {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Site, [Parameter(Mandatory)] [bool] $Own)
    $system = '^(SRCHCEN|SPSMSITEHOST|APPCATALOG|POINTPUBLISHINGHUB|POINTPUBLISHINGTOPIC|EDISC|REDIRECTSITE|TEAMCHANNEL|SPSPERS|BDR|OFFILE|STS#-1)'
    $ownValue = { param([string] $Name) if ($Own) { [string](Get-Plain $Site $Name) } else { '' } }
    $group = [string](Get-Plain $Site 'GroupId'); if ($group -eq [guid]::Empty.ToString()) { $group = '' }
    $template = [string](Get-Plain $Site 'Template')
    $row = [ordered]@{
        Url = [string]$Site.Url; Title = [string](Get-Plain $Site 'Title'); Template = $template; SharingCapability = (& $ownValue 'SharingCapability'); StorageUsageCurrent = Get-Plain $Site 'StorageUsageCurrent'
        LastContentModifiedDate = Get-Plain $Site 'LastContentModifiedDate'; Owner = [string](Get-Plain $Site 'Owner'); OwnerEmail = [string](Get-Plain $Site 'OwnerEmail'); OwnerLoginName = [string](Get-Plain $Site 'OwnerLoginName'); OwnerName = [string](Get-Plain $Site 'OwnerName')
        GroupId = $group; SensitivityLabel = (& $ownValue 'SensitivityLabel'); LockState = [string](Get-Plain $Site 'LockState')
        RestrictedAccessControl = Get-Plain $Site 'RestrictedAccessControl'; RestrictContentOrgWideSearch = Get-Plain $Site 'RestrictContentOrgWideSearch'; DenyAddAndCustomizePages = (& $ownValue 'DenyAddAndCustomizePages')
        IsOneDrive = ($template -like 'SPSPERS*'); IsSystem = ($template -match $system)
    }
    $row.Ownerless = (-not $row.IsOneDrive -and -not $row.IsSystem -and -not $row.GroupId -and -not ($row.Owner -or $row.OwnerEmail -or $row.OwnerLoginName -or $row.OwnerName))
    # An object with one property per key, in order, for Export-Csv.
    $o = New-Object PSObject
    foreach ($k in $row.get_Keys()) { $o.PSObject.Properties.Add((New-Object System.Management.Automation.PSNoteProperty $k, $row[$k])) }
    $o
}

Start-Transcript -Path (Join-Path $out 'transcript.txt') -Append | Out-Null
try {
    Connect-SPOService -Url "https://$Tenant-admin.sharepoint.com"

    Invoke-Step 'Tenant settings' {
        $props = @('SharingCapability', 'DefaultSharingLinkType', 'DefaultLinkPermission', 'RequireAnonymousLinksExpireInDays', 'FileAnonymousLinkType', 'FolderAnonymousLinkType', 'OneDriveSharingCapability',
            'SharingDomainRestrictionMode', 'SharingAllowedDomainList', 'SharingBlockedDomainList', 'ExternalUserExpirationRequired', 'ExternalUserExpireInDays', 'ShowEveryoneClaim', 'ShowEveryoneExceptExternalUsersClaim',
            'ShowAllUsersClaim', 'LegacyAuthProtocolsEnabled', 'ConditionalAccessPolicy', 'EnableRestrictedAccessControl', 'EnableAzureADB2BIntegration', 'PreventExternalUsersFromResharing', 'NotifyOwnersWhenItemsReshared',
            'RequireAcceptingAccountMatchInvitedAccount', 'DisallowInfectedFileDownload', 'ShowPeoplePickerSuggestionsForGuestUsers', 'EnableAIPIntegration', 'BlockUserInfoVisibilityInOneDrive', 'OneDriveLoopSharingCapability', 'CoreSharingCapability', 'EmailAttestationRequired', 'EmailAttestationReAuthDays', 'EnableSensitivityLabelforPDF', 'DisableDocumentLibraryDefaultLabeling')
        $t = Get-SPOTenant
        $row = [ordered]@{}
        foreach ($p in $props) { $row[$p] = Get-Plain $t $p }
        Save-Evidence -Name 'spo-tenant-settings' -InputObject $row
    }

    Invoke-Step 'Restricted SharePoint Search' {
        $mode = Get-SPOTenantRestrictedSearchMode
        $modeText = $(if ($mode -and $mode.PSObject.Properties['Mode']) { [string]$mode.Mode } else { [string]$mode })
        $allowed = @(); try { $allowed = @(Get-SPOTenantRestrictedSearchAllowedList) } catch { $allowed = @() }
        Save-Evidence -Name 'spo-restricted-search' -InputObject ([ordered]@{ Mode = $modeText; AllowedSites = @($allowed | Where-Object { $_ }).Count })
    }

    if (-not $SkipSiteEnumeration) {
        Invoke-Step 'Sites' {
            # OneDrives is a count only when they were listed; without them it is unknown, not zero.
            $sum = [ordered]@{ Total = 0; OneDrivesIncluded = [bool]$IncludeOneDriveSites; OneDrives = $(if ($IncludeOneDriveSites) { 0 } else { $null }); Sites = 0; AnonymousSharingAllowed = 0; Ownerless = 0; Labeled = 0; RestrictedAccessControl = 0; SiteDetailsRead = $false }
            $byTemplate = @{}
            $csv = Join-Path $out 'spo-sites.csv'
            $listPart = Join-Path $out 'spo-sites.list.part'
            $part = "$csv.part"
            $failed = @{ n = 0; first = '' }
            try {
                # First the list, a row at a time to a file of its own. Microsoft's Get-SPOSite page: "If the Limit or
                # Filter parameters are provided then the following site collection properties will not be populated
                # and may contain a default value", SharingCapability, SensitivityLabel and DenyAddAndCustomizePages
                # among them. Those three are left empty here, never the list's default (Disabled reads as no
                # sharing at all).
                Get-SPOSite -Limit All -IncludePersonalSite ([bool]$IncludeOneDriveSites) | ForEach-Object { ConvertTo-SiteRow -Site $_ -Own $false } | Export-Csv -Path $listPart -NoTypeInformation -Encoding UTF8
                if (-not (Test-Path -LiteralPath $listPart)) { [System.IO.File]::WriteAllText($listPart, '') }
                # Then each site, not each OneDrive, read on its own (Get-SPOSite -Identity), which fills every
                # property. Not inside the list's own pipeline: under PowerShell 7 the module runs in a Windows
                # PowerShell session of its own, which takes one command at a time (verify).
                Import-Csv -LiteralPath $listPart | ForEach-Object {
                    $listed = $_
                    $row = $null
                    if (-not $SkipSiteDetails -and [string]$listed.IsOneDrive -ne 'True') {
                        try { $row = ConvertTo-SiteRow -Site (Get-SPOSite -Identity ([string]$listed.Url)) -Own $true }
                        catch {
                            $failed.n++
                            if (-not $failed.first) { $failed.first = "$([string]$listed.Url): $((([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim())" }
                        }
                    }
                    if ($null -eq $row) { $row = ConvertTo-SiteRow -Site $listed -Own $false }
                    $sum.Total++
                    if ($row.IsOneDrive) { $sum.OneDrives = 1 + [int]$sum.OneDrives }
                    else {
                        $sum.Sites++
                        $template = $row.Template
                        $byTemplate[$template] = 1 + $(if ($byTemplate.ContainsKey($template)) { $byTemplate[$template] } else { 0 })
                        if ($row.SharingCapability -eq 'ExternalUserAndGuestSharing') { $sum.AnonymousSharingAllowed++ }
                        if ($row.Ownerless) { $sum.Ownerless++ }
                        if ($row.SensitivityLabel) { $sum.Labeled++ }
                        if ([string]$row.RestrictedAccessControl -eq 'True') { $sum.RestrictedAccessControl++ }
                    }
                    $row
                } | Export-Csv -Path $part -NoTypeInformation -Encoding UTF8
                if (-not (Test-Path -LiteralPath $part)) { [System.IO.File]::WriteAllText($part, '') }
                Move-Item -LiteralPath $part -Destination $csv -Force
            }
            finally {
                foreach ($f in $listPart, $part) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
            }
            $written.Add('spo-sites.csv')
            Write-Host ('{0,-40} {1,6}' -f 'spo-sites.csv', $sum.Total)
            # A count over the sites that were read could be short: when any site was not read on its own, the
            # counts that need its own read are unknown.
            $sum.SiteDetailsRead = (-not $SkipSiteDetails -and $failed.n -eq 0)
            if (-not $sum.SiteDetailsRead) { $sum.AnonymousSharingAllowed = $null; $sum.Labeled = $null }
            if ($failed.n -gt 0) {
                $message = "$($failed.n) of $($sum.Sites) sites could not be read on their own (the first, $($failed.first)). Their sharing level, label and custom script setting are empty in spo-sites.csv, and the summary's anonymous sharing and labeled counts are unknown."
                Add-Content -Path $errorsPath -Value "SharePoint (Windows collector) Site details :: $message" -Encoding UTF8
                Write-Warning "Site details: $message"
            }
            $sum.ByTemplate = @($byTemplate.Keys | ForEach-Object { [ordered]@{ Name = $_; Count = $byTemplate[$_] } })
            Save-Evidence -Name 'spo-sites-summary' -InputObject $sum
        }
    }
}
finally {
    try { Disconnect-SPOService } catch { Write-Verbose 'Disconnect-SPOService: no session to close.' }
    Stop-Transcript | Out-Null
}

# bundle.json: what Import-PostureEvidence checks before it copies a file into a run.
$files = @($written | ForEach-Object { [ordered]@{ name = $_; sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $out $_)).Hash.ToLowerInvariant() } })
$bundle = [ordered]@{
    kind = 'sharepoint'; collector = 'Get-SpoBaseline.ps1'; schema = 1; tenantId = $TenantId; tenantName = "$Tenant.onmicrosoft.com"
    collectedUtc = $now.ToString('o'); account = [string]$env:USERNAME; shellModuleVersion = [string]$available[0].Version; powershell = [string]$PSVersionTable.PSVersion
    files = $files
}
[System.IO.File]::WriteAllText((Join-Path $out 'bundle.json'), (ConvertTo-Json -InputObject $bundle -Depth 5), (New-Object System.Text.UTF8Encoding $false))
Write-Host ''
Write-Host "Done: $out"
Write-Host "Bring it into the run: Import-PostureEvidence -Path '$out' -Run <run folder>"
