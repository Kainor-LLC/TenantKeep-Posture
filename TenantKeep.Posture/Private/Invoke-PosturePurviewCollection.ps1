# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PosturePurviewCollection {
    <#
    .SYNOPSIS
        The A.2 Purview collector through Security and Compliance PowerShell: sensitivity labels and policies,
        auto-labeling, DLP policies and rules, retention policies, rules and labels, insider risk, communication
        compliance policies and rules, information barriers, audit retention policies, eDiscovery cases, alert policies, role groups.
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
    # The CSV beside a file is for people. A column whose values are a list of dictionaries is written through the
    # converter named for it here; every other cell as Write-PostureEvidence writes it. The JSON keeps the list.
    $csvCells = @{ 'pv-02-dlp-rules' = @{ SensitiveInformationTypes = { param($Value) ConvertTo-PostureDlpTypeText -Type $Value } } }
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $cells = $(if ($csvCells.ContainsKey($Name)) { $csvCells[$Name] } else { @{} }); $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv -CsvCell $cells)) }
    $exo = { param([string] $Name, [hashtable] $Params = @{}) @(Invoke-PostureExoCommand -Name $Name -Parameters $Params) }
    $flat = { param($Objects, [string[]] $Props) @($Objects | Where-Object { $_ } | ForEach-Object { if ($Props) { $_ | ConvertTo-PostureFlatObject -Property $Props } else { $_ | ConvertTo-PostureFlatObject } }) }

    $steps = @(
        ('Sensitivity labels', 'Get-Label', @{}, 'pv-01-sensitivity-labels', $true, @('DisplayName', 'Name', 'Guid', 'Priority', 'ContentType', 'ParentId', 'Disabled', 'Tooltip', 'EncryptionEnabled', 'EncryptionProtectionType', 'SiteAndGroupProtectionEnabled', 'SiteAndGroupProtectionPrivacy', 'Settings', 'WhenChanged')),
        ('Label policies', 'Get-LabelPolicy', @{}, 'pv-01-label-policies', $false, @('Name', 'Enabled', 'Mode', 'Type', 'Labels', 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'ModernGroupLocation', 'Settings', 'WhenChanged')),
        ('Auto-labeling policies', 'Get-AutoSensitivityLabelPolicy', @{}, 'pv-01-autolabel-policies', $false, @('Name', 'Enabled', 'Mode', 'ApplySensitivityLabel', 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'WhenChanged')),
        ('DLP policies', 'Get-DlpCompliancePolicy', @{}, 'pv-02-dlp-policies', $true, @('Name', 'Enabled', 'Mode', 'Priority', 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'TeamsLocation', 'EndpointDlpLocation', 'Locations', 'EnforcementPlanes', 'WhenCreated', 'WhenChanged')),
        # What a rule looks for comes in the same response: SensitiveInformationTypes, by name and id (PV-014), and
        # whether it looks at the insider risk level of the person (PV-024).
        # The CSV beside it is for people, so the list of types goes in as one line of text ($csvCells above).
        ('DLP rules', 'Get-DlpComplianceRule', @{}, 'pv-02-dlp-rules', $true, @('Name', 'ParentPolicyName', 'Disabled', 'Priority', 'ReportSeverityLevel', 'BlockAccess', 'BlockAccessScope', 'NotifyUser', 'Mode', 'IsAdvancedRule'), { param($Object, $Row) $Row['SensitiveInformationTypes'] = ConvertTo-PostureDlpSensitiveType -Rule $Object; $Row['UsesInsiderRiskLevel'] = Test-PostureDlpInsiderRisk -Rule $Object }),
        ('Retention policies', 'Get-RetentionCompliancePolicy', @{ DistributionDetail = $true }, 'pv-03-retention-policies', $false, @('Name', 'Enabled', 'Mode', 'Workload', 'DistributionStatus', 'RestrictiveRetention', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'TeamsChatLocation', 'TeamsChannelLocation', 'WhenChanged')),
        ('Retention rules', 'Get-RetentionComplianceRule', @{}, 'pv-03-retention-rules', $true, @('Name', 'Policy', 'RetentionDuration', 'RetentionComplianceAction', 'ExpirationDateOption', 'Disabled')),
        ('Retention labels', 'Get-ComplianceTag', @{}, 'pv-03-retention-labels', $true, @('Name', 'RetentionAction', 'RetentionDuration', 'RetentionType', 'IsRecordLabel', 'IsRegulatoryRecord')),
        ('Insider Risk policies', 'Get-InsiderRiskPolicy', @{}, 'pv-04-insider-risk-policies', $false, @('Name', 'Enabled', 'InsiderRiskScenario', 'OptInDrpForDlp', 'WhenChanged')),
        ('Communication Compliance', 'Get-SupervisoryReviewPolicyV2', @{}, 'pv-04-communication-compliance', $false, @('Name', 'Enabled', 'Guid', 'WhenChanged'), { param($Object, $Row) $Row['HasReviewMailbox'] = Get-PostureReturnedValue $Object 'ReviewMailbox' -Then { param($v) [bool]@(@($v) | Where-Object { $_ }).Count } }),
        # A rule's XML holds its conditions, words people are searched for among them. Only whether it reads Copilot is kept.
        ('Communication Compliance rules', 'Get-SupervisoryReviewRule', @{ IncludeRuleXml = $true }, 'pv-04-communication-compliance-rules', $false, @('Name', 'Policy'), { param($Object, $Row) $Row['ReadsCopilot'] = Test-PostureReviewRuleCopilot -Rule $Object }),
        ('Information barriers', 'Get-InformationBarrierPolicy', @{}, 'pv-04-information-barriers', $false, @('Name', 'State', 'AssignedSegment', 'SegmentsBlocked', 'SegmentsAllowed')),
        ('Audit retention policies', 'Get-UnifiedAuditLogRetentionPolicy', @{}, 'pv-05-audit-retention-policies', $false, @('Name', 'Priority', 'RetentionDuration', 'RecordTypes', 'UserIds')),
        ('eDiscovery cases', 'Get-ComplianceCase', @{}, 'pv-06-ediscovery-cases', $true, @('Name', 'Status', 'CaseType', 'CreatedDateTime')),
        ('Alert policies', 'Get-ProtectionAlert', @{}, 'pv-07-alert-policies', $true, @('Name', 'Disabled', 'Severity', 'Category', 'ThreatType', 'IsSystemRule', 'NotifyUser', 'NotificationEnabled')),
        ('Purview role groups', 'Get-RoleGroup', @{}, 'pv-08-role-groups', $false, @('Name', 'Members', 'Roles'))
    )

    foreach ($step in $steps) {
        # A seventh element adds to each row what a flat projection cannot carry, from the same object.
        $label, $cmd, $params, $name, $csv, $props, $more = $step
        Invoke-PostureStep -Label $label -Folder $Folder -Script {
            $objects = @(& $exo $cmd $params | Where-Object { $_ })
            $rows = @(& $flat $objects $props)
            if ($more) { for ($i = 0; $i -lt $objects.Count; $i++) { & $more $objects[$i] $rows[$i] } }
            & $save $rows $name $csv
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

function Test-PostureDlpInsiderRisk {
    <#
    .SYNOPSIS
        Whether a DLP rule, from a Get-DlpComplianceRule object, applies by the insider risk level Adaptive Protection
        gave the person: true, false, or the not-returned marker when the object does not say.
    .DESCRIPTION
        New-DlpComplianceRule takes the levels in SharedByIRMUserRisk (Microsoft's page, read 2026-12-01); a rule made in
        the advanced editor carries them in AdvancedRule as a condition of that name (as Microsoft's Zero Trust
        Assessment 3.1.0 looks for it; verify both on a live tenant). Under a Not condition it is an exception, not a
        condition. A rule keeps its conditions in one of the two, so "no" needs the one this rule uses.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter(Mandatory)] [object] $Rule)

    $ErrorActionPreference = 'Stop'
    $plain = Get-PostureReturnedValue $Rule 'SharedByIRMUserRisk'
    $plainSaid = -not (Test-PostureNotReturned $plain)
    if ($plainSaid -and @(@($plain) | Where-Object { $_ }).Count -gt 0) { return $true }
    $advanced = Get-PostureReturnedValue $Rule 'AdvancedRule'
    $advancedSaid = -not (Test-PostureNotReturned $advanced)
    $text = $(if ($advancedSaid) { [string]$advanced } else { '' })
    if (-not $text.Trim()) {
        if ($plainSaid -and ($advancedSaid -or (Get-PostureValue $Rule 'IsAdvancedRule') -eq $false)) { return $false }
        return $script:PostureNotReturned
    }
    try { $tree = ConvertFrom-Json -InputObject $text -AsHashtable -Depth 64 }
    catch { Write-Verbose "AdvancedRule is not JSON: $($_.Exception.Message)"; return $script:PostureNotReturned }
    $todo = [System.Collections.Generic.Stack[object]]::new()
    $todo.Push($tree)
    while ($todo.Count -gt 0) {
        $node = $todo.Pop()
        if ($node -is [System.Collections.IDictionary]) {
            # Microsoft's casing of the keys is not relied on (verify it on a live tenant).
            $named = @{}
            foreach ($k in @($node.get_Keys())) { $named[([string]$k).ToLowerInvariant()] = $node[$k] }
            if ([string]$named['operator'] -ieq 'Not') { continue }
            if ([string]$named['conditionname'] -ieq 'SharedByIRMUserRisk') { return $true }
            foreach ($child in @($named.get_Values())) { if ($null -ne $child) { $todo.Push($child) } }
        }
        elseif ($node -is [System.Collections.IEnumerable] -and $node -isnot [string]) { foreach ($child in $node) { if ($null -ne $child) { $todo.Push($child) } } }
    }
    return $false
}

function Test-PostureReviewRuleCopilot {
    <#
    .SYNOPSIS
        Whether a communication compliance rule, from a Get-SupervisoryReviewRule -IncludeRuleXml object, reads
        Microsoft Copilot interactions: true, false, or the not-returned marker when the object does not say.
    .DESCRIPTION
        As Microsoft's Zero Trust Assessment 3.1.0 (35039) reads it: RuleXml is one or more rule elements, and a value
        element whose own text (#text: not a child element's, nor a CDATA section) is JSON lists what the rule reads in
        Workloads, in any casing, Copilot among them (verify on a live tenant). A value that is not JSON is passed over,
        as it is there.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter(Mandatory)] [object] $Rule)

    $ErrorActionPreference = 'Stop'
    $text = Get-PostureReturnedValue $Rule 'RuleXml'
    if (Test-PostureNotReturned $text) { return $script:PostureNotReturned }
    if ([string]::IsNullOrWhiteSpace([string]$text)) { return $false }
    $doc = [System.Xml.XmlDocument]::new()
    $doc.XmlResolver = $null
    try { $doc.LoadXml("<root>$text</root>") }
    catch { Write-Verbose "RuleXml is not XML: $($_.Exception.Message)"; return $script:PostureNotReturned }
    foreach ($element in $doc.GetElementsByTagName('value')) {
        $json = (@($element.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Text } | ForEach-Object { $_.Value }) -join '').Trim()
        if ($json -notmatch '^[\{\[]') { continue }
        try { $data = ConvertFrom-Json -InputObject $json -AsHashtable -Depth 64 }
        catch { Write-Verbose "A value of the rule is not JSON: $($_.Exception.Message)"; continue }
        foreach ($entry in @($data)) {
            if ($entry -isnot [System.Collections.IDictionary]) { continue }
            foreach ($k in @($entry.get_Keys())) { if ([string]$k -ieq 'Workloads' -and @($entry[$k]) -contains 'Copilot') { return $true } }
        }
    }
    return $false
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
