# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# A run in which every object a tenant names is a marker, for tests/ShareCopy.Tests.ps1: what is left of a marker in a
# copy made to share is a name that got out. The base is the demo tenant (hybrid), with the Azure collector's files from its made-up
# tenant and Global Secure Access, SharePoint exposure and Power Platform rows written here. Synthetic data only.

# Which evidence files hold the tenant's own names, and under which property: the test's own list, apart from the one
# the module makes (Get-PostureRunName). A value of Microsoft's that stands in such a place is in $ours.
# A JSON file with its dates as written, by the module's own reader: ConvertFrom-Json can keep them only from
# PowerShell 7.5 (-DateKind String), and the module supports 7.4.
function Read-ShareCopyJson {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $doc = & (Get-Module TenantKeep.Posture) { param([string] $Json) ConvertFrom-PostureJson -Json $Json -Depth 40 } ([System.IO.File]::ReadAllText($Path))
    return , $doc
}

function Get-ShareCopyNameSource {
    [CmdletBinding()]
    [OutputType([object[]])]
    param()
    @(
        @{ Kind = 'tenant'; File = '^01-organization$'; Key = 'displayName' }
        @{ Kind = 'tenant'; File = '^02-cross-tenant-access-partners$'; Key = 'displayName' }
        @{ Kind = 'person'; File = '^06-users$|^05-auth-registration$|^04-role-holders$'; Key = 'DisplayName|UserDisplayName' }
        @{ Kind = 'person'; File = '^04-role-assignments'; Key = 'PrincipalName' }
        @{ Kind = 'person'; File = '^ad-'; Key = 'SamAccountName|DistinguishedName' }
        @{ Kind = 'group'; File = '^07-groups|^04-role-holders|^group-scope$'; Key = 'DisplayName|GroupName|displayName' }
        @{ Kind = 'referenced'; File = '^resolved-names$'; Key = 'displayName' }
        @{ Kind = 'device'; File = '^08-entra-devices$|^09-intune-managed-devices$|^09-autopilot-devices$|^def-0'; Key = 'DisplayName|DeviceName' }
        @{ Kind = 'device'; File = '^ad-0(2|5|6)(?!.*summary$)|^ad-1'; Key = 'Name|MachineName|Host' }
        @{ Kind = 'app'; File = '^10-app-registrations$|^10-service-principals$|^10-app|^09-intune-apps$|^13-agent'; Key = 'DisplayName|PrincipalDisplayName' }
        @{ Kind = 'policy'; File = '^policies$|^named-locations$|^auth-strengths$'; Key = 'displayName' }
        @{ Kind = 'policy'; File = '^09-(?!intune-summary|intune-managed|intune-apps|autopilot-devices)'; Key = 'DisplayName|Name|PolicyName|TokenName|ProfileName' }
        @{ Kind = 'role'; File = '^09-intune-role'; Key = 'RoleName' }
        @{ Kind = 'policy'; File = '^exo-0(3|4)|^exo-08'; Key = 'Name' }
        @{ Kind = 'policy'; File = '^pv-0'; Key = 'Name|DisplayName|ParentPolicyName|Policy' }
        @{ Kind = 'policy'; File = '^gov-'; Key = 'DisplayName|Name|AccessPackageName' }
        @{ Kind = 'policy'; File = '^ad-08|^ad-09'; Key = 'Name|DisplayName' }
        @{ Kind = 'mailbox'; File = '^exo-09-mailboxes$|^exo-1'; Key = 'DisplayName|Name' }
        @{ Kind = 'site'; File = '^spo-sites$|^spo-dag'; Key = 'Title|name' }
        @{ Kind = 'policy'; File = '^gsa-'; Key = 'Name|Policy' }
        @{ Kind = 'subscription'; File = '^az-01'; Key = 'Name|DisplayName' }
        @{ Kind = 'azure'; File = '^az-(?!01|02-defender|20-network-diagnostics-summary)'; Key = 'Name|ResourceGroup|Workspace|Nsg|Rule|RoleName|Assignment|Offer|ManagedByTenantName|DisplayName|VirtualNetwork' }
        @{ Kind = 'environment'; File = '^pp-'; Key = 'Name|DisplayName' }
    )
}

function New-ShareCopyRun {
    <#
    .SYNOPSIS
        Writes the run under -Path and gives each name a marker. Returns the evidence and client folders and the markers (value, kind, old value).
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test fixture: writes made-up files under a path the test owns.')]
    param(
        [Parameter(Mandatory)] [string] $Path,
        # az-*.json as the Azure collection wrote them.
        [string] $AzureFolder,
        # Mixed: a form for each name in turn. Otherwise every name of every kind in that one form.
        [ValidateSet('Mixed', 'Lower', 'Camel', 'Digits', 'Three', 'Hyphen', 'Decimal')] [string] $Naming = 'Mixed'
    )

    $ErrorActionPreference = 'Stop'
    $made = & (Join-Path $PSScriptRoot '..' '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path $Path -Hybrid
    $ev = $made.Evidence
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $write = { param([string] $Name, $Data) [System.IO.File]::WriteAllText((Join-Path $ev "$Name.json"), (ConvertTo-Json -InputObject $Data -Depth 20), $utf8) }
    if ($AzureFolder) { foreach ($f in Get-ChildItem -LiteralPath $AzureFolder -Recurse -File -Filter 'az-*.json') { Copy-Item -LiteralPath $f.FullName -Destination $ev -Force } }
    # Microsoft's links to the Defender portal carry the tenant id, as a live run's Secure Score actions did (0.4.1).
    $tenantId = [string](@(Get-Content -Raw -LiteralPath (Join-Path $ev '01-organization.json') | ConvertFrom-Json -AsHashtable)[0]['id'])
    $controls = @(Get-Content -Raw -LiteralPath (Join-Path $ev 'def-06-secure-score-controls.json') | ConvertFrom-Json -AsHashtable -Depth 10)
    foreach ($c in $controls) { $c['ActionUrl'] = "https://security.microsoft.com/securescore?viewid=actions&actionId=$($c['Id'])&tid=$tenantId" }
    & $write 'def-06-secure-score-controls' $controls
    & $write 'gsa-01-forwarding-profiles' @(
        @{ Name = 'Contractor traffic'; TrafficForwardingType = 'internet'; State = 'enabled'; AssignmentRequired = $true; Assigned = 0; NestedGroups = 1 }
        @{ Name = 'Head office private'; TrafficForwardingType = 'private'; State = 'enabled'; AssignmentRequired = $true; Assigned = 0; NestedGroups = 2 })
    & $write 'gsa-06-tls-inspection' @{ Policies = @(@{ Id = 'tls-1'; Name = 'Inspect the lab'; DefaultAction = 'inspect'; LastModifiedUtc = '2025-01-01T00:00:00Z'; Rules = 4; BypassRules = 3 }); Certificates = @(@{ Name = 'lab-ca'; Status = 'active'; ExpiresUtc = '2026-11-20T00:00:00Z' }) }
    & $write 'gsa-05-filtering-policies' @(@{ Id = 'wf-1'; Name = 'Web rules for crews'; Action = 'allow'; RuleTypes = @('webCategory'); WebCategories = @('Gambling') })
    & $write 'gsa-04-security-profiles' @(@{ Id = 'prof-1'; Name = 'Crew profile'; State = 'enabled'; Priority = 100; Baseline = $false; LinkedToConditionalAccess = $false; Links = @(@{ Kind = 'webFiltering'; State = 'enabled'; Priority = 100; PolicyId = 'wf-1'; Policy = 'Web rules for crews' }) })
    & $write 'gsa-09-cloud-firewall' @(@{ Id = 'fw-1'; Name = 'Branch offices'; Rules = 2; RulesOn = 0 })
    & $write 'gsa-07-private-apps' @(@{ Name = 'Payroll server'; AppId = 'a9000000-0000-4000-8000-00000000c001'; QuickAccess = $false; Enabled = $true; AssignmentRequired = $true; Assigned = 0 }, @{ Name = 'Quarry control'; AppId = 'a9000000-0000-4000-8000-00000000c002'; QuickAccess = $true; Enabled = $true; AssignmentRequired = $true; Assigned = 3 })
    & $write 'gsa-07-private-apps-summary' @{ Found = 2; Read = 2 }
    & $write 'spo-dag-site-permissions' @{ exposedSites = 1; reportDateUtc = '2026-11-10T00:00:00Z'; top = @(@{ url = 'https://fernquilldemo.sharepoint.com/sites/board'; name = 'Board Papers'; anyone = 3; org = 1; eeeu = 0; everyone = 0 }) }
    & $write 'pp-02-environments' @(@{ Name = 'Default-env'; DisplayName = 'Estimating lab'; EnvironmentType = 'Sandbox'; Sku = 'Sandbox'; HasSecurityGroup = $false; IsDefault = $false })
    & $write 'pp-03-dlp-policies' @(@{ Name = 'crew-dlp'; DisplayName = 'Crew connectors'; EnvironmentType = 'OnlyEnvironments'; Environments = @('crew-env') })

    # Names Microsoft gives, in the same places: they are not markers, and may stay.
    $ours = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
            'Default', 'Global', 'All trusted locations (built-in)', 'Register security information', 'Microsoft Graph', 'Office 365 Exchange Online', 'Administrator', 'krbtgt', 'Guest', 'Default Domain Policy', 'Default Domain Controllers Policy', 'Owner', 'Contributor', 'Reader', 'User Access Administrator', 'Help Desk Operator', 'Policy and Profile manager', 'Read Only Operator'
            'Office365 AntiPhish Default', 'ATP Built-In Protection Rule', 'AdminOnlyAccessPolicy', 'DefaultFullAccessPolicy', 'DefaultFullAccessWithNotificationPolicy', 'Default Role Assignment Policy'), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @('resolved-names', '04-role-privilege')) {
        $doc = Get-Content -Raw -LiteralPath (Join-Path $ev "$f.json") | ConvertFrom-Json -AsHashtable -Depth 20
        foreach ($x in @($(if ($doc -is [System.Collections.IDictionary]) { $doc.get_Values() } else { $doc }))) { if ($x['isBuiltIn'] -eq $true -or $x['IsBuiltIn'] -eq $true) { $null = $ours.Add([string]$(if ($x['displayName']) { $x['displayName'] } else { $x['DisplayName'] })) } }
    }
    foreach ($r in 'Global Administrator', 'Exchange Administrator', 'Helpdesk Administrator') { $null = $ours.Add($r) }
    # Microsoft's applications and its authentication strengths are its own too.
    foreach ($x in Get-Content -Raw -LiteralPath (Join-Path $ev '10-service-principals.json') | ConvertFrom-Json -AsHashtable -Depth 20) { if ([string]$x['AppOwnerOrganizationId'] -like 'f8cdef31-*') { $null = $ours.Add([string]$x['DisplayName']) } }
    foreach ($x in Get-Content -Raw -LiteralPath (Join-Path $ev 'auth-strengths.json') | ConvertFrom-Json -AsHashtable -Depth 20) { if ([string]$x['policyType'] -eq 'builtIn') { $null = $ours.Add([string]$x['displayName']) } }

    $sources = @(Get-ShareCopyNameSource)
    $docs = [ordered]@{}
    foreach ($f in Get-ChildItem -LiteralPath $ev -File -Filter '*.json' | Sort-Object Name) { $docs[$f.BaseName] = Read-ShareCopyJson -Path $f.FullName }
    $old = [ordered]@{}
    $find = {
        param($Node, [string] $Kind, [regex] $Key, [string] $At)
        if ($Node -is [System.Collections.IDictionary]) { foreach ($e in $Node.GetEnumerator()) { & $find $e.Value $Kind $Key ([string]$e.Key) } }
        elseif ($Node -is [System.Collections.IList]) { foreach ($x in $Node) { & $find $x $Kind $Key $At } }
        elseif ($Node -is [string] -and $Node -and $Key.IsMatch($At) -and -not $ours.Contains($Node) -and -not $old.Contains($Node) -and $Node -notmatch '^[0-9a-f]{8}-[0-9a-f-]{27}$|^\d*$|^[\w-]+@|sharepoint\.com') { $old[$Node] = $Kind }
    }
    foreach ($s in $sources) { foreach ($name in $docs.get_Keys()) { if ($name -match $s.File) { & $find $docs[$name] $s.Kind ([regex]"^($($s.Key))$") '' } } }

    # The markers: plain, with markup, quotes and regex characters in them, in other scripts; and for a few of each
    # kind a name of two characters or a word the catalog uses itself.
    $markers = [System.Collections.Generic.List[object]]::new()
    $map = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $short = [System.Collections.Generic.Queue[string]]::new([string[]]@('Qz', 'Xj', 'q9', 'Vx', 'Wq', 'Jq', 'Zx', 'Kq', 'Yq', 'Qj'))
    $word = [System.Collections.Generic.Queue[string]]::new([string[]]@('Count', 'Keys', 'HR', 'Values', 'Tokens', 'Enrollment', 'Signal', 'Baseline', 'Retention', 'Sender'))
    # Cyrillic and Japanese, by code point so this file is plain text.
    $other = -join [char[]](0x416, 0x443, 0x43A); $script3 = -join [char[]](0x76E3, 0x67FB, 0x90E8)
    $letters = { param([int] $Of) -join @(0..3 | ForEach-Object { [char](97 + [int][math]::Floor($Of / [math]::Pow(26, $_)) % 26) }) }
    $n = 0; $perKind = @{}
    foreach ($o in $old.get_Keys()) {
        $kind = $old[$o]; $n++
        $perKind[$kind] = 1 + $(if ($perKind.ContainsKey($kind)) { $perKind[$kind] } else { 0 })
        $form = 'plain'
        $value = $(
            if ($Naming -eq 'Lower') { "zqk$(& $letters $n)" }
            elseif ($Naming -eq 'Camel') { "zqk$((& $letters $n).Substring(0, 2))Zqk$((& $letters $n).Substring(2))q" }
            elseif ($Naming -eq 'Three') { $form = 'three'; [string](110 + ($n % 880)) }
            elseif ($Naming -eq 'Hyphen') { '9{0:00000}-77' -f (41000 + $n) }
            elseif ($Naming -eq 'Decimal') { '9{0:00000}.5' -f (41000 + $n) }
            elseif ($Naming -eq 'Digits') { '9{0:00000}' -f (41000 + $n) }
            elseif ($perKind[$kind] -eq 3 -and $short.Count) { $form = 'short'; $short.Dequeue() }
            elseif ($perKind[$kind] -eq 2 -and $word.Count) { $form = 'word'; $word.Dequeue() }
            else {
                switch ($n % 7) {
                    0 { "Zqk$n" } 1 { "Zqk$n crew${n}zqk (zqk${n}n)" } 2 { "Zqk$n `"zqk${n}b`" & <b>O'Zqk${n}c</b>" } 3 { "Zqk$n.*[zqk${n}d]+`$" }
                    4 { "$other$n $other${n}$script3" } 5 { "Zqk$n, zqk${n}e\zqk${n}f | zqk${n}g" } default { "zqk$n" }
                }
            })
        $map[$o] = $value
        $markers.Add([pscustomobject]@{ Value = $value; Kind = $kind; Form = $form; Was = $o })
    }
    # Every string equal to an old name, and the tenant's own domains inside any string.
    $swap = {
        param($Node)
        if ($Node -is [System.Collections.IDictionary]) { foreach ($k in @($Node.get_Keys())) { $Node[$k] = & $swap $Node[$k] }; return , $Node }
        if ($Node -is [System.Collections.IList]) { for ($i = 0; $i -lt $Node.Count; $i++) { $Node[$i] = & $swap $Node[$i] }; return , $Node }
        if ($Node -is [string]) {
            if ($map.ContainsKey($Node)) { return $map[$Node] }
            return $Node.Replace('fernquilldemo', 'zqkinit').Replace('fernquill', 'zqkdom').Replace('harrowgate-steel', 'zqkpartner').Replace('Harrowgate', 'Zqkpartner')
        }
        return $Node
    }
    foreach ($name in @($docs.get_Keys())) { [System.IO.File]::WriteAllText((Join-Path $ev "$name.json"), (ConvertTo-Json -InputObject (& $swap $docs[$name]) -Depth 40), $utf8) }
    # The customer's own files: the profile's accounts and domains, and an exception with people in it.
    foreach ($f in Get-ChildItem -LiteralPath $made.Client -File -Filter '*.json') {
        $doc = Read-ShareCopyJson -Path $f.FullName
        [System.IO.File]::WriteAllText($f.FullName, (ConvertTo-Json -InputObject (& $swap $doc) -Depth 40), $utf8)
    }
    # A failed step whose message names a group, a policy and a person, as a service's answer can.
    $pick = { param([string] $Kind) @($markers | Where-Object { $_.Kind -eq $Kind -and $_.Form -in 'plain', 'three' })[0].Value }
    $root = Split-Path -Parent $ev
    foreach ($d in 'errors', 'logs') { if (-not (Test-Path -LiteralPath (Join-Path $root $d))) { New-Item -ItemType Directory -Path (Join-Path $root $d) | Out-Null } }
    $said = "Group $(& $pick 'group') is used by policy '$(& $pick 'policy')' and owned by $(& $pick 'person'), on $(& $pick 'device')."
    $row = [ordered]@{ collector = 'Intune'; step = 'App protection policies'; cause = 'unknown'; roles = @(); scopes = @(); licence = ''; message = $said; timeUtc = '2026-11-16T09:00:00Z'; moduleVersion = 'x'; powershell = 'x'; os = 'x'; request = 'graph GET v1.0/x'; where = @() }
    Add-Content -LiteralPath (Join-Path $root 'errors' 'errors.jsonl') -Value (ConvertTo-Json -InputObject $row -Compress)
    Add-Content -LiteralPath (Join-Path $root 'errors' 'errors.txt') -Value "App protection policies :: $said"
    # An accepted risk: who accepted it, and why, in words no evidence file has.
    $exceptionFile = Join-Path $made.Client 'exceptions.json'
    $doc = Get-Content -Raw -LiteralPath $exceptionFile | ConvertFrom-Json -AsHashtable
    foreach ($x in $doc['exceptions']) { $x['justification'] = 'Wren Ode of zqkmade asked for it.'; $x['owner'] = 'zqkowner'; $x['approver'] = $(if ($Naming -eq 'Digits') { '942001' } else { 'zqkapprover' }) }
    [System.IO.File]::WriteAllText($exceptionFile, (ConvertTo-Json -InputObject $doc -Depth 10), $utf8)
    # The run's plan and what was brought in from another machine: the account, the folder it came from, the client.
    $planFile = Join-Path $root 'logs' 'run.json'
    $plan = Get-Content -Raw -LiteralPath $planFile | ConvertFrom-Json -AsHashtable -Depth 10
    $plan['client'] = '/work/clients/zqkclient'; $plan['runAs']['account'] = 'zqkaccount'; $plan['skipped'] = @{ Azure = "Left out by $(& $pick 'person')." }
    $plan['resumes'] = @(@{ startedUtc = '2026-11-16T09:00:00Z'; collectors = @('Entra'); runAs = @{ account = 'zqkaccount2' } })
    [System.IO.File]::WriteAllText($planFile, (ConvertTo-Json -InputObject $plan -Depth 10), $utf8)
    [System.IO.File]::WriteAllText((Join-Path $root 'logs' 'imports.json'), (ConvertTo-Json -InputObject @(@{ kind = 'ad'; label = 'Active Directory'; source = '/media/zqkusb/clients/zqkclient'; collector = 'Get-ADBaseline.ps1'; account = 'zqkaccount'; checked = 'sha256'; collectedUtc = '2026-11-15T13:00:00Z'; importedUtc = '2026-11-16T08:35:00Z'; files = @('ad-01-forest-domain.json'); unchanged = @(); tenantCheck = 'matched: zqkdom.example is a verified domain' }) -Depth 6), $utf8)
    [pscustomobject]@{ Path = $root; Evidence = $ev; Client = $made.Client; Markers = $markers.ToArray(); TenantId = $tenantId }
}

function Find-ShareCopyMarker {
    <#
    .SYNOPSIS
        The markers left in a text, each with how often: as it is written, as HTML writes it and as JSON does.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [Parameter(Mandatory)] [object[]] $Marker)

    $plain = [System.Net.WebUtility]::HtmlDecode([regex]::Replace($Text, 'data:image/[^"'')\s]+', ''))
    $plain = [regex]::Replace($plain, '\\u([0-9a-fA-F]{4})', [System.Text.RegularExpressions.MatchEvaluator] { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
    $count = @{}
    # Any part of a marker, however little of it is left: a name half hidden is a name.
    foreach ($m in [regex]::Matches($plain, '(?i)(zqk|\u0416\u0443\u043A)\w*|(?<![\w.])94[12]\d{3}(?:-77|\.5)?(?!\w)|\u76E3\u67FB\u90E8|Wren Ode')) { $k = $m.Value.ToLowerInvariant(); $count[$k] = 1 + $(if ($count.ContainsKey($k)) { $count[$k] } else { 0 }) }
    $kinds = @{}
    foreach ($m in $Marker) { foreach ($part in [regex]::Matches($m.Value, '(?i)(zqk|\u0416\u0443\u043A)\w*|94[12]\d{3}(?:-77|\.5)?')) { $kinds[$part.Value.ToLowerInvariant()] = $m } }
    foreach ($k in $count.get_Keys()) {
        $of = $kinds[$k]
        [pscustomobject]@{ Kind = $(if ($of) { $of.Kind } elseif ($k -match '^zqk(dom|init|partner)') { 'domain' } else { 'part' }); Value = $(if ($of) { $of.Value } else { $k }); Count = $count[$k] }
    }
    # Names of three digits: a number in a sentence is one of them unless it stands where the module keeps a number
    # (Test-PostureNumberPlace, the one list of what may follow or precede a count).
    $three = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Marker | Where-Object { $_.Form -eq 'three' } | ForEach-Object { $_.Value }))
    if ($three.Count) {
        $module = Get-Module TenantKeep.Posture
        foreach ($line in $plain -split '\r?\n') {
            # Only the report's sentences: a check's finding, detail, reason, a policy's summary, a message.
            if ($line -notmatch '^\s*"(?:finding|detail|reason|name|message|summary)":|^- \*\*|:: |^Message:') { continue }
            $said = [regex]::Replace([regex]::Replace($line, '^\s*"\w+":\s*"?', ''), '",?$', '')
            foreach ($m in [regex]::Matches($said, '(?<![\p{L}\p{N}])[1-9]\d\d(?![\p{L}\p{N}])')) {
                if (-not $three.Contains($m.Value)) { continue }
                if (& $module { param($Text, $Start, $End) Test-PostureNumberPlace -Text $Text -Start $Start -End $End } $said $m.Index ($m.Index + $m.Length)) { continue }
                [pscustomobject]@{ Kind = 'three digits'; Value = $said.Substring([Math]::Max(0, $m.Index - 40), [Math]::Min(80, $said.Length - [Math]::Max(0, $m.Index - 40))); Count = 1 }
            }
        }
    }
    foreach ($m in $Marker | Where-Object { $_.Form -eq 'short' }) {
        $hit = [regex]::Matches($plain, "(?<![\p{L}\p{N}])$([regex]::Escape($m.Value))(?![\p{L}\p{N}])").Count
        if ($hit) { [pscustomobject]@{ Kind = "$($m.Kind) (short)"; Value = $m.Value; Count = $hit } }
    }
}
