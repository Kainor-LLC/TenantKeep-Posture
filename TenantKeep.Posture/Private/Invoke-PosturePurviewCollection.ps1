# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PosturePurviewCollection {
    <#
    .SYNOPSIS
        The A.2 Purview collector through Security and Compliance PowerShell: sensitivity labels and policies,
        auto-labeling, DLP policies and rules, retention policies, rules and labels, insider risk, communication
        compliance, information barriers, audit retention policies, eDiscovery cases, alert policies, role groups.
    .DESCRIPTION
        Needs a Connect-IPPSSession session (ExchangeOnlineManagement 3.x; Compliance Administrator, or Global Reader
        for most reads, verify). Never connects. Purview and Exchange share cmdlet names such as Get-RoleGroup, so run
        this collector in a process of its own, after Connect-IPPSSession, with -Collector Purview. Every cmdlet goes
        through the Get-only entry point; rich objects are projected to scalars before they are written.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Folder)

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $exo = { param([string] $Name, [hashtable] $Params = @{}) @(Invoke-PostureExoCommand -Name $Name -Parameters $Params) }
    $flat = { param($Objects, [string[]] $Props) @($Objects | Where-Object { $_ } | ForEach-Object { if ($Props) { $_ | ConvertTo-PostureFlatObject -Property $Props } else { $_ | ConvertTo-PostureFlatObject } }) }

    $steps = @(
        ('Sensitivity labels', 'Get-Label', @{}, 'pv-01-sensitivity-labels', $true, @('DisplayName', 'Name', 'Guid', 'Priority', 'ContentType', 'ParentId', 'Disabled', 'Tooltip', 'EncryptionEnabled', 'EncryptionProtectionType', 'SiteAndGroupProtectionEnabled', 'SiteAndGroupProtectionPrivacy', 'Settings', 'WhenChanged')),
        ('Label policies', 'Get-LabelPolicy', @{}, 'pv-01-label-policies', $false, @('Name', 'Enabled', 'Mode', 'Type', 'Labels', 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'ModernGroupLocation', 'Settings', 'WhenChanged')),
        ('Auto-labeling policies', 'Get-AutoSensitivityLabelPolicy', @{}, 'pv-01-autolabel-policies', $false, @('Name', 'Enabled', 'Mode', 'ApplySensitivityLabel', 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'WhenChanged')),
        ('DLP policies', 'Get-DlpCompliancePolicy', @{}, 'pv-02-dlp-policies', $true, @('Name', 'Enabled', 'Mode', 'Priority', 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'TeamsLocation', 'EndpointDlpLocation', 'Locations', 'EnforcementPlanes', 'WhenCreated', 'WhenChanged')),
        # What a rule looks for comes in the same response: SensitiveInformationTypes, by name and id (PV-014).
        # The CSV beside it is for people, so the list of types goes in as one line of text (ConvertTo-PostureDlpTypeText).
        ('DLP rules', 'Get-DlpComplianceRule', @{}, 'pv-02-dlp-rules', $true, @('Name', 'ParentPolicyName', 'Disabled', 'Priority', 'ReportSeverityLevel', 'BlockAccess', 'BlockAccessScope', 'NotifyUser', 'Mode', 'IsAdvancedRule'), { param($Object, $Row) $Row['SensitiveInformationTypes'] = ConvertTo-PostureDlpSensitiveType -Rule $Object }, @{ SensitiveInformationTypes = { param($Value) ConvertTo-PostureDlpTypeText -Type $Value } }),
        ('Retention policies', 'Get-RetentionCompliancePolicy', @{ DistributionDetail = $true }, 'pv-03-retention-policies', $false, @('Name', 'Enabled', 'Mode', 'Workload', 'DistributionStatus', 'RestrictiveRetention', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'TeamsChatLocation', 'TeamsChannelLocation', 'WhenChanged')),
        ('Retention rules', 'Get-RetentionComplianceRule', @{}, 'pv-03-retention-rules', $true, @('Name', 'Policy', 'RetentionDuration', 'RetentionComplianceAction', 'ExpirationDateOption', 'Disabled')),
        ('Retention labels', 'Get-ComplianceTag', @{}, 'pv-03-retention-labels', $true, @('Name', 'RetentionAction', 'RetentionDuration', 'RetentionType', 'IsRecordLabel', 'IsRegulatoryRecord')),
        ('Insider Risk policies', 'Get-InsiderRiskPolicy', @{}, 'pv-04-insider-risk-policies', $false, @('Name', 'Enabled', 'InsiderRiskScenario', 'WhenChanged')),
        ('Communication Compliance', 'Get-SupervisoryReviewPolicyV2', @{}, 'pv-04-communication-compliance', $false, @('Name', 'Enabled', 'WhenChanged')),
        ('Information barriers', 'Get-InformationBarrierPolicy', @{}, 'pv-04-information-barriers', $false, @('Name', 'State', 'AssignedSegment', 'SegmentsBlocked', 'SegmentsAllowed')),
        ('Audit retention policies', 'Get-UnifiedAuditLogRetentionPolicy', @{}, 'pv-05-audit-retention-policies', $false, @('Name', 'Priority', 'RetentionDuration', 'RecordTypes', 'UserIds')),
        ('eDiscovery cases', 'Get-ComplianceCase', @{}, 'pv-06-ediscovery-cases', $true, @('Name', 'Status', 'CaseType', 'CreatedDateTime')),
        ('Alert policies', 'Get-ProtectionAlert', @{}, 'pv-07-alert-policies', $true, @('Name', 'Disabled', 'Severity', 'Category', 'ThreatType', 'IsSystemRule', 'NotifyUser', 'NotificationEnabled')),
        ('Purview role groups', 'Get-RoleGroup', @{}, 'pv-08-role-groups', $false, @('Name', 'Members', 'Roles'))
    )
    # The CSV of a step whose rows carry a list of dictionaries, which Export-Csv would write as a .NET type name: the
    # columns named in $Cells are turned into text, the rest go in as Write-PostureEvidence writes them. Written whole
    # or not at all, like every evidence file; the JSON beside it keeps the list.
    $saveCsv = {
        param($Rows, [string] $Name, [hashtable] $Cells)
        $csvPath = Join-Path $Folder "$Name.csv"
        try {
            $table = @(foreach ($row in $Rows) {
                    $copy = [ordered]@{}
                    foreach ($k in $row.get_Keys()) {
                        $val = $row[$k]
                        $copy[[string]$k] = $(if ($Cells.ContainsKey([string]$k)) { & $Cells[[string]$k] $val } elseif (Test-PostureNotReturned $val) { $null } elseif ($val -is [datetime] -or $val -is [System.DateTimeOffset]) { ConvertTo-PostureCsvDate -Value $val } else { $val })
                    }
                    [pscustomobject]$copy
                })
            if ($table.Count -eq 0) { [System.IO.File]::WriteAllText("$csvPath.part", '', [System.Text.UTF8Encoding]::new($false)) }
            else { $table | Export-Csv -Path "$csvPath.part" }
            [System.IO.File]::Move("$csvPath.part", $csvPath, $true)
        }
        catch {
            if (Test-Path -LiteralPath "$csvPath.part") { Remove-Item -LiteralPath "$csvPath.part" -Force }
            throw
        }
        Add-PostureStepFile -Path $csvPath
    }

    foreach ($step in $steps) {
        # A seventh element adds to each row what a flat projection cannot carry, from the same object; an eighth says
        # how the CSV writes those columns.
        $label, $cmd, $params, $name, $csv, $props, $more, $cells = $step
        Invoke-PostureStep -Label $label -Folder $Folder -Script {
            $objects = @(& $exo $cmd $params | Where-Object { $_ })
            $rows = @(& $flat $objects $props)
            if ($more) { for ($i = 0; $i -lt $objects.Count; $i++) { & $more $objects[$i] $rows[$i] } }
            # The CSV first, as Write-PostureEvidence does: a CSV that cannot be written leaves no JSON behind it.
            if ($csv -and $cells) { & $saveCsv $rows $name $cells; & $save $rows $name $false }
            else { & $save $rows $name $csv }
        } | Out-Null
    }

    $errorsPath = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    return @{ files = $files.ToArray(); errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath }) }
}

function ConvertTo-PostureDlpSensitiveType {
    <#
    .SYNOPSIS
        The sensitive information types a DLP rule looks for, from a Get-DlpComplianceRule object: a list of
        [ordered]@{ Name; Id }, empty when the rule looks for none, or the not-returned marker when the object does
        not say.
    .DESCRIPTION
        A rule made in the ordinary editor carries its types in ContentContainsSensitiveInformation: a list of
        dictionaries, one per type (name, id, mincount and so on), or for a grouped condition one with groups, each
        with its sensitivetypes, as New-DlpComplianceRule takes them (verify against Microsoft's page and a live
        tenant what Get-DlpComplianceRule returns; the keys are read here whatever their case). A rule made in the advanced
        editor (IsAdvancedRule) carries them in AdvancedRule, a JSON text whose ContentContainsSensitiveInformation
        conditions hold under Value either Groups and Sensitivetypes, as in ScubaGear v2.0.0's tests, or the types
        themselves, as a plain condition does; both are read (verify which Microsoft sends). A type under a Not
        condition is an exception, so it is left out. Neither property in the object, or an AdvancedRule that is not
        JSON, is the marker: what the rule looks for is not known, which is not a rule that looks for nothing.
        A sensitivity label in a group is not a sensitive information type and is not read.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Rule)

    $ErrorActionPreference = 'Stop'
    # A key whatever its case; $null when the object does not have it. Callers wrap a list in @( ).
    $get = {
        param($o, [string] $Key)
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { foreach ($k in @($o.get_Keys())) { if ([string]$k -ieq $Key) { return $o[$k] } }; return $null }
        $p = $o.PSObject.Properties[$Key]
        if ($p) { return $p.Value }
        return $null
    }
    $has = { param($o, [string] $Key) $null -ne $o -and $null -ne $o.PSObject.Properties[$Key] }
    if ($null -eq $Rule -or (-not (& $has $Rule 'ContentContainsSensitiveInformation') -and -not (& $has $Rule 'AdvancedRule'))) { return $script:PostureNotReturned }

    $types = [System.Collections.Generic.List[object]]::new()
    $add = {
        param($t)
        if ($null -eq $t) { return }
        $n = & $get $t 'name'; $i = & $get $t 'id'
        $types.Add([ordered]@{ Name = $(if ($n) { ([string]$n).Trim() } else { $null }); Id = $(if ($i) { ([string]$i).Trim() } else { $null }) })
    }
    # An entry is a type itself, or a wrapper whose groups hold the types; both shapes are read wherever an entry is.
    $fromEntry = {
        param($entry)
        if ($null -eq $entry) { return }
        if ($null -ne (& $get $entry 'groups')) { foreach ($g in @(& $get $entry 'groups')) { foreach ($t in @(& $get $g 'sensitivetypes')) { & $add $t } } }
        else { & $add $entry }
    }
    foreach ($entry in @(& $get $Rule 'ContentContainsSensitiveInformation')) { & $fromEntry $entry }
    $text = [string](& $get $Rule 'AdvancedRule')
    if ($text.Trim()) {
        try { $tree = ConvertFrom-Json -InputObject $text -AsHashtable -Depth 64 }
        catch { Write-Verbose "AdvancedRule of $([string](& $get $Rule 'Name')) is not JSON: $($_.Exception.Message)"; return $script:PostureNotReturned }
        $walk = {
            param($node)
            if ($node -is [System.Collections.IDictionary]) {
                if ([string](& $get $node 'Operator') -ieq 'Not') { return }
                if ([string](& $get $node 'ConditionName') -ieq 'ContentContainsSensitiveInformation') { foreach ($v in @(& $get $node 'Value')) { & $fromEntry $v }; return }
                foreach ($k in @($node.get_Keys())) { & $walk $node[$k] }
            }
            elseif ($node -is [System.Collections.IEnumerable] -and $node -isnot [string]) { foreach ($item in $node) { & $walk $item } }
        }
        & $walk $tree
    }
    return , $types.ToArray()
}

function ConvertTo-PostureDlpTypeText {
    <#
    .SYNOPSIS
        The sensitive information types of a DLP rule as one line of text for the CSV: each as "Name (Id)", or the
        one of the two it has, joined by "; ". Empty when the rule looks for none, and when what it looks for was
        not returned; the JSON tells those two apart.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object] $Type)

    if ($null -eq $Type -or (Test-PostureNotReturned $Type)) { return '' }
    $parts = foreach ($t in @($Type)) {
        if ($null -eq $t) { continue }
        $n = [string]$t['Name']; $i = [string]$t['Id']
        if ($n -and $i) { "$n ($i)" } elseif ($n) { $n } elseif ($i) { $i }
    }
    return (@($parts) -join '; ')
}
