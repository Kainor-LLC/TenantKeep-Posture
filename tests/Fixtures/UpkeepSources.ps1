# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Three of the weekly upkeep's checks, kept apart from build.ps1 so that the tests can drive them with made-up inputs:
#
#   - Test-PermissionScope: every delegated permission the sign-in manifests (app.json, app-services.json,
#     app-sharepoint.json) ask for, and every application permission requirements.json says a step is read with
#     (the scheduled run's identity), against Microsoft's Graph permissions reference
#     (microsoft-graph-docs-contrib/concepts/permissions-reference.md). The other APIs publish no such list.
#   - Test-ReferenceRelease: the release each reference in checks/references pins, against the newest release of the
#     GitHub repository it came from.
#   - Test-GraphAuthType: the AuthType values the module reads (Get-PostureGraphAuthType, in
#     TenantKeep.Posture/Private/Test-PostureAppOnlySignIn.ps1), against the AuthenticationType enum of the newest
#     Microsoft.Graph.Authentication and of the version the module is tested with, read from its assembly's metadata
#     without loading it.
#
# build.ps1 -Task Upkeep downloads the inputs on GitHub each week; the module itself never calls out.

Set-StrictMode -Version Latest

$script:GraphAppId = '00000003-0000-0000-c000-000000000000'

function Read-GraphPermissionReference {
    <#
    .SYNOPSIS
        The permissions Microsoft's Graph permissions reference lists, by name, with whether each has a delegated form.
    .DESCRIPTION
        Each permission is a level-three heading under "All permissions", followed by a table whose Identifier row
        gives the application and the delegated id, or "-" for a form that does not exist. Returns a case-insensitive
        dictionary of name to @{ Application; Delegated }, each $true, $false, or $null when no Identifier row was read. Throws on a file with fewer than 50 headings there (the page has over a thousand), so that a
        page of something else never reads as every permission gone.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[string, object]])]
    param([Parameter(Mandatory)] [string] $Path)

    $out = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $inAll = $false; $current = $null
    foreach ($line in [System.IO.File]::ReadLines($Path)) {
        if ($line -match '^##\s+(.+?)\s*$' -and $line -notmatch '^###') { $inAll = ($Matches[1] -eq 'All permissions'); $current = $null; continue }
        if (-not $inAll) { continue }
        if ($line -match '^###\s+(\S+)\s*$') { $current = $Matches[1]; $out[$current] = @{ Application = $null; Delegated = $null }; continue }
        if ($current -and $line -match '^\|\s*Identifier\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|') {
            $out[$current].Application = ($Matches[1] -and $Matches[1] -ne '-')
            $out[$current].Delegated = ($Matches[2] -and $Matches[2] -ne '-')
        }
    }
    if ($out.Count -lt 50) { throw "the permissions reference lists $($out.Count) $(if ($out.Count -eq 1) { 'permission' } else { 'permissions' }) under All permissions; it is not the page it was" }
    , $out
}

function Get-ManifestScope {
    <#
    .SYNOPSIS
        Every scope the sign-in manifests ask for, by API: @{ AppId; Label; Scope; Files }, one per API and scope.
    .DESCRIPTION
        Reads resources and sharedWith[].resources of each manifest. The retired list is left out: those
        permissions are no longer asked for.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [string[]] $Path)

    $rows = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $Path) {
        $doc = Get-Content -Raw -LiteralPath $p | ConvertFrom-Json -AsHashtable
        $resources = @(@($doc['resources']) + @(@($doc['sharedWith']) | Where-Object { $_ } | ForEach-Object { @($_['resources']) }) | Where-Object { $_ })
        foreach ($r in $resources) {
            foreach ($s in @($r['scopes'] | Where-Object { $_ })) {
                $key = "$($r['appId'])|$s"
                if (-not $rows.Contains($key)) { $rows[$key] = @{ AppId = [string]$r['appId']; Label = [string]$r['label']; Scope = [string]$s; Files = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal) } }
                [void]$rows[$key].Files.Add((Split-Path $p -Leaf))
            }
        }
    }
    @($rows.Values)
}

function Get-RequirementApplicationScope {
    <#
    .SYNOPSIS
        Every application permission requirements.json names: @{ Scope; Service; Files }, one per service and scope.
    .DESCRIPTION
        A step's applicationScopes are what an application (the scheduled run's managed identity) reads it with when
        that differs from a person's scopes; the service is its collector's. Delegated scopes are left out: the
        sign-in manifests carry them, and Get-ManifestScope reads them there.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [string] $Path)

    $doc = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable
    $collectors = $(if ($doc['collectors'] -is [System.Collections.IDictionary]) { $doc['collectors'] } else { @{} })
    $rows = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($step in @($doc['steps'] | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('applicationScopes') })) {
        $collector = [string]$step['collector']
        $service = $(if ($collector -and $collectors.Contains($collector) -and $collectors[$collector].Contains('service')) { [string]$collectors[$collector]['service'] } else { '' })
        foreach ($s in @($step['applicationScopes'] | Where-Object { $_ })) {
            $key = "$service|$s"
            if (-not $rows.Contains($key)) { $rows[$key] = @{ Scope = [string]$s; Service = $service; Files = @(Split-Path $Path -Leaf) } }
        }
    }
    @($rows.Values)
}

function Test-PermissionScope {
    <#
    .SYNOPSIS
        Each scope of the manifests against the Graph permissions reference.
    .DESCRIPTION
        A Graph scope the reference does not list, or lists without a delegated form, is a finding: every sign-in of
        the module is delegated. -ApplicationScopes are the rows of Get-RequirementApplicationScope: one of a service
        whose name starts "Microsoft Graph" that the reference does not list, or lists without an application form,
        is a finding; one of another service is noted as not checked. Scopes of other APIs (Power BI, the Teams admin API, Azure Service Management, Power
        Platform, SharePoint) are listed in one note per API as not checked, because Microsoft publishes no
        machine-readable list of them; deploy/setup/New-PostureClientApp.ps1 reads each API's own list when a customer
        sets the apps up. Returns @{ Findings; Notes }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object[]] $Scopes,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Reference,
        [object[]] $ApplicationScopes = @()
    )

    $findings = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    foreach ($s in @($Scopes | Where-Object { $_.AppId -eq $script:GraphAppId })) {
        $files = @($s.Files) -join ', '
        if (-not $Reference.ContainsKey($s.Scope)) { $findings.Add("Microsoft Graph permission $($s.Scope) ($files) is not in Microsoft's permissions reference any more. Find what replaced it before a tenant's consent breaks.") }
        elseif ($Reference[$s.Scope].Delegated -eq $false) { $findings.Add("Microsoft Graph permission $($s.Scope) ($files) is listed by Microsoft as an application permission only; every sign-in of the module is delegated.") }
    }
    foreach ($s in @($ApplicationScopes | Where-Object { $_ })) {
        $files = @($s.Files) -join ', '
        if (-not ([string]$s.Service).StartsWith('Microsoft Graph', [System.StringComparison]::Ordinal)) { $notes.Add("Not checked: $($s.Service) application permission $($s.Scope) ($files). Microsoft publishes no machine-readable list of this API's permissions."); continue }
        if (-not $Reference.ContainsKey($s.Scope)) { $findings.Add("Microsoft Graph application permission $($s.Scope) ($files) is not in Microsoft's permissions reference any more. Find what replaced it before the scheduled run's identity loses the read.") }
        elseif ($Reference[$s.Scope].Application -eq $false) { $findings.Add("Microsoft Graph permission $($s.Scope) ($files) is listed by Microsoft as a delegated permission only, and requirements.json says an application reads with it. Find the application permission that makes the read.") }
    }
    foreach ($api in @($Scopes | Where-Object { $_.AppId -ne $script:GraphAppId } | Group-Object AppId | Sort-Object { $_.Group[0].Label })) {
        $files = @($api.Group | ForEach-Object { @($_.Files) } | Sort-Object -Unique -CaseSensitive) -join ', '
        $notes.Add("Not checked: $($api.Group[0].Label) $(@($api.Group | ForEach-Object Scope) -join ', ') ($files). Microsoft publishes no machine-readable list of this API's permissions; New-PostureClientApp.ps1 reads them from the API's service principal at setup.")
    }
    @{ Findings = @($findings); Notes = @($notes) }
}

function Get-ReferencePin {
    <#
    .SYNOPSIS
        The references in checks/references that come from a GitHub release: @{ File; Owner; Repo; Version; Task }.
    .DESCRIPTION
        A reference's source names the release it was read from (https://github.com/<owner>/<repo>/tree/<tag>/...),
        and its version is the pin. One whose source is not a GitHub tree (Secure Score, read from a tenant) has no
        release to watch and is left out.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [string] $Folder)

    $task = @{ 'cisa-scuba.json' = 'ScubaData'; 'maester.json' = 'MaesterData'; 'zero-trust-assessment.json' = 'ZeroTrustData' }
    foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter '*.json' | Sort-Object Name)) {
        $doc = Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json -AsHashtable
        if ([string]$doc['source'] -notmatch '^https://github\.com/([^/]+)/([^/]+)/tree/') { continue }
        @{ File = $f.Name; Owner = $Matches[1]; Repo = $Matches[2]; Version = [string]$doc['version']; Title = [string]$doc['title']; Task = $task[$f.Name] }
    }
}

function ConvertTo-ReleaseVersion {
    # 'v2.0.0' and '2.0.0' as [version] 2.0.0; null for a tag that is not a version.
    param([string] $Tag)
    $v = $null
    if ([version]::TryParse(($Tag -replace '^[vV]', ''), [ref]$v)) { return $v }
    $null
}

function Test-ReferenceRelease {
    <#
    .SYNOPSIS
        Each pinned reference against the newest release of its repository.
    .DESCRIPTION
        -Latest maps 'owner/repo' to the answer of GitHub's releases/latest (tag_name, published_at, html_url), which
        leaves out drafts and pre-releases. A newer release is a finding. A tag that cannot be read as a version and
        differs from the pin is a finding too, worded as different rather than newer. Returns @{ Findings; Notes }.
        Throws when a repository has no answer, or an answer with no tag: that is the source failing.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object[]] $Pins,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Latest
    )

    $findings = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $Pins) {
        $key = "$($p.Owner)/$($p.Repo)"
        if (-not $Latest.Contains($key) -or -not $Latest[$key] -or -not [string](Get-ReleaseField $Latest[$key] 'tag_name')) { throw "GitHub gave no latest release for $key" }
        $r = $Latest[$key]
        $tag = [string](Get-ReleaseField $r 'tag_name')
        # Invoke-RestMethod turns the ISO 8601 text into a DateTime; a test may hand the text itself.
        $when = Get-ReleaseField $r 'published_at'
        $day = $(if ($when -is [datetime]) { $when.ToUniversalTime().ToString('yyyy-MM-dd') } elseif ([string]$when -match '^(\d{4}-\d{2}-\d{2})') { $Matches[1] })
        $date = $(if ($day) { " ($day)" })
        $then = $(if ($p.Task) { " Run build.ps1 -Task $($p.Task) with that release, then the tests, and work through what they name." })
        $new = ConvertTo-ReleaseVersion $tag; $pin = ConvertTo-ReleaseVersion $p.Version
        if ($new -and $pin) {
            if ($new -gt $pin) { $findings.Add("$($p.Title) $tag is out$date; checks/references/$($p.File) pins $($p.Version).$then") }
        }
        elseif ($tag -ne $p.Version) { $findings.Add("$($p.Title): the newest release of $key is $tag$date, and checks/references/$($p.File) pins $($p.Version).$then") }
    }
    @{ Findings = @($findings); Notes = @() }
}

function Get-ReleaseField {
    # A field of GitHub's answer, whether it came back as a dictionary or as an object.
    param($Release, [string] $Name)
    if ($Release -is [System.Collections.IDictionary]) { if ($Release.Contains($Name)) { return $Release[$Name] } return $null }
    $prop = $Release.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    $null
}

function Get-ExpectedGraphAuthType {
    <#
    .SYNOPSIS
        The AuthType values the module reads, from the one list it keeps (Get-PostureGraphAuthType):
        @{ Module; Version; Values }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    # The file defines functions only; dot-sourced here, they stay inside this function.
    . $Path
    $known = Get-PostureGraphAuthType
    @{ Module = [string]$known.module; Version = [string]$known.version; Values = @(@($known.person) + @($known.application) | ForEach-Object { [string]$_ }) }
}

function Read-GraphAuthTypeEnum {
    <#
    .SYNOPSIS
        The values of the Graph SDK's AuthenticationType enum (Microsoft.Graph.PowerShell.Authentication), from the
        assemblies under -Path.
    .DESCRIPTION
        Each assembly's metadata is read with System.Reflection.Metadata, which ships with PowerShell 7: nothing is
        loaded into the process, so a downloaded package runs no code. The enum's fields are its values, less the
        value__ field every enum has. Throws when no assembly under -Path defines the enum: the package changed shape
        and nothing was learnt.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path)

    foreach ($file in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Filter '*.dll' | Sort-Object FullName)) {
        $stream = [System.IO.File]::OpenRead($file.FullName)
        try {
            $pe = [System.Reflection.PortableExecutable.PEReader]::new($stream)
            try {
                if (-not $pe.HasMetadata) { continue }
                $md = [System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
                foreach ($handle in $md.TypeDefinitions) {
                    $type = $md.GetTypeDefinition($handle)
                    if ($md.GetString($type.Name) -ne 'AuthenticationType' -or $md.GetString($type.Namespace) -ne 'Microsoft.Graph.PowerShell.Authentication') { continue }
                    return [string[]]@(foreach ($f in $type.GetFields()) { $name = $md.GetString($md.GetFieldDefinition($f).Name); if ($name -ne 'value__') { $name } })
                }
            }
            catch [System.BadImageFormatException] { continue }
            finally { $pe.Dispose() }
        }
        finally { $stream.Dispose() }
    }
    throw "no assembly under the package defines Microsoft.Graph.PowerShell.Authentication.AuthenticationType"
}

function Test-GraphAuthType {
    <#
    .SYNOPSIS
        The AuthType values the module reads against those of a Graph SDK version: the newest, or with -Tested the
        version the module is tested with (Get-PostureModuleRequirement). A value the SDK has that the module does not
        list, or one the module lists that the SDK does not have, is a finding naming the version. Returns
        @{ Findings; Notes }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [hashtable] $Expected,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Found,
        [Parameter(Mandatory)] [string] $Version,
        # The version is the one the module is tested with, not the newest: the list should hold exactly its values.
        [switch] $Tested
    )

    $findings = [System.Collections.Generic.List[string]]::new()
    $added = @($Found | Where-Object { $_ -cnotin $Expected.Values })
    $gone = @($Expected.Values | Where-Object { $_ -cnotin $Found })
    $where = 'Get-PostureGraphAuthType (TenantKeep.Posture/Private/Test-PostureAppOnlySignIn.ps1)'
    $values = { param([string[]] $Names) "value$(if ($Names.Count -gt 1) { 's' }) $($Names -join ', ')" }
    if ($Tested) {
        $which = "$($Expected.Module) $Version, the version the module is tested with (Get-PostureModuleRequirement),"
        if ($added.Count) { $findings.Add("$which has the AuthType $(& $values $added), which the module does not know. Decide whether each is a person's sign-in or an application's own, add it to $where, and check Test-PostureAppOnlySignIn and Assert-PostureGraphSessionPermission.") }
        if ($gone.Count) { $findings.Add("$which does not have the AuthType $(& $values $gone), which the module reads. Remove it from $where, or move the tested version to one that has it.") }
        return @{ Findings = @($findings); Notes = @() }
    }
    if ($added.Count) { $findings.Add("$($Expected.Module) $Version has the AuthType value$(if ($added.Count -gt 1) { 's' }) $($added -join ', '), which the module does not know; it lists those of $($Expected.Version). Decide whether each is a person's sign-in or an application's own, add it to $where, and check Test-PostureAppOnlySignIn and Assert-PostureGraphSessionPermission.") }
    if ($gone.Count) { $findings.Add("$($Expected.Module) $Version no longer has the AuthType value$(if ($gone.Count -gt 1) { 's' }) $($gone -join ', '), which the module reads; it lists those of $($Expected.Version). Find what the SDK reports instead before moving to that version, and update $where.") }
    @{ Findings = @($findings); Notes = @() }
}
