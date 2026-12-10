# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureDefenderCollection {
    <#
    .SYNOPSIS
        The Defender effective-state collector (spec 4.11, Defender half, and the scores of 4.12) through Microsoft
        Graph: advanced hunting for device onboarding, sensor health, antivirus mode, secure configuration assessment
        and vulnerabilities; outbound mail from the onmicrosoft.com domain (Defender for Office 365 Plan 2); exposure
        management findings and linked accounts; discovered devices, counted; security incidents, and the open mail ones counted; the
        open alerts and the alerts of Defender for Identity, counted; Secure Score and its control profiles.
    .DESCRIPTION
        Everything is a Graph read on the signed-in session: advanced hunting is a query-style POST
        (security/runHuntingQuery) that changes nothing. Scopes: ThreatHunting.Read.All (hunting),
        SecurityIncident.Read.All (incidents), SecurityAlert.Read.All (alerts), SecurityEvents.Read.All (Secure Score).
        Hunting answers at most 10,000
        rows per query, so the device tables are read in 16 shards by the first character of the device id.
        Licence: Defender for Endpoint P2 for the vulnerability and configuration tables (verify: P1 answers the
        DeviceInfo table only).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $saveOne = { param($Data, [string] $Name) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data)) }
    $get = { param([string] $Uri, [string] $Api = 'v1.0') @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api) }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    # A row property from what Graph sent: left out of the JSON row when the object does not have it, null when it
    # has it with no value (Get-PostureReturnedValue); in a CSV the column stays and the cell is empty. Advanced
    # hunting rows are read with $v instead: a query names its columns, every row of the table has each of them, and
    # a cell the answer leaves out is a null in the table (verify), so it is written as null.
    $given = { param($o, [string] $p, [scriptblock] $Then) Get-PostureReturnedValue -Object $o -Path $p -Then $Then }
    $hunt = {
        param([string] $Query)
        # Advanced hunting: a query in the body, rows in the answer, nothing written. A refusal says what it means.
        $r = Invoke-PostureHuntingQuery -Query $Query
        @(& $v $r 'results')
    }
    # What the last sharded read covered: rows the service says exist against rows it returned.
    $huntCoverage = @{ expected = [long]0; read = [long]0; shardsShort = 0 }
    $huntSharded = {
        param([string] $Table, [string] $Rest, [scriptblock] $OnRow)
        # 16 shards by the first hex character of DeviceId keep each answer under the row cap of one query. The cap is
        # the service's to change, so one query first asks how many rows each shard has: fewer rows back than that
        # (or rows under a first character no shard asks for) means the list is cut short, and the summary says so
        # instead of the checks reading a short list as whole.
        $huntCoverage.expected = 0; $huntCoverage.read = 0; $huntCoverage.shardsShort = 0
        $expected = @{}
        foreach ($row in @(& $hunt "$Table $Rest | summarize Count = count() by Shard = tolower(substring(DeviceId, 0, 1))")) {
            $expected[[string](& $v $row 'Shard')] = [long](& $v $row 'Count')
            $huntCoverage.expected += [long](& $v $row 'Count')
        }
        # One shard's rows are in memory at a time; each is handed to -OnRow, which writes it and counts it.
        $asked = @{}
        $hex = '0123456789abcdef'.ToCharArray()
        foreach ($c in $hex) {
            $prefix = [string]$c; $asked[$prefix] = $true
            $rows = @(& $hunt "$Table | where DeviceId startswith '$prefix' $Rest")
            $want = [long]$(if ($expected.ContainsKey($prefix)) { $expected[$prefix] } else { 0 })
            if ($rows.Count -lt $want) {
                # Fewer rows than the shard has: the answer met the row cap of one query. The shard is read again in
                # sixteen parts, by the second character of the id, and the fuller of the two answers is kept. A
                # shard that is still short leaves the list marked cut short.
                $parts = [System.Collections.Generic.List[object]]::new()
                foreach ($second in $hex) { foreach ($row in @(& $hunt "$Table | where DeviceId startswith '$prefix$second' $Rest")) { $parts.Add($row) } }
                if ($parts.Count -ge $rows.Count) { $rows = $parts.ToArray() }
            }
            $huntCoverage.read += $rows.Count
            if ($rows.Count -lt $want) { $huntCoverage.shardsShort++ }
            foreach ($row in $rows) { & $OnRow $row }
        }
        foreach ($k in $expected.get_Keys()) { if (-not $asked.ContainsKey($k) -and $expected[$k] -gt 0) { $huntCoverage.shardsShort++ } }
    }
    # The two device lists hold the devices that reported in the last $windowDays days, each with its latest row: a
    # device silent for longer is not in them. The summaries say how far back they reach (WindowDays).
    $windowDays = 7
    $coverage = {
        $c = Get-PostureCoverage -Read $huntCoverage.read -Total $huntCoverage.expected -Truncated ($huntCoverage.shardsShort -gt 0) -WindowDays $windowDays
        [ordered]@{ RowsExpected = $c.Total; RowsRead = $c.Read; Truncated = $c.Truncated; WindowDays = $c.WindowDays }
    }
    # Counts by a key, as the summaries carry them: most first.
    $bump = { param($map, [string] $key) $map[$key] = 1 + $(if ($map.ContainsKey($key)) { $map[$key] } else { 0 }) }
    $counts = { param($map) @($map.get_Keys() | ForEach-Object { [ordered]@{ Name = $_; Count = $map[$_] } } | Sort-Object { -$_.Count }) }

    # The two device lists have a row per device. Each row is written as its shard arrives and counted into the
    # summary in the same pass; the list is never held whole.
    # Both are kept when they finished in this run and the run is resumed.
    $keepFiles = { param($kept) foreach ($f in @($kept.files)) { $files.Add((Join-Path $Folder "$([string]$f.name).json")) } }
    Invoke-PostureStep -Label 'Defender devices' -Folder $Folder -KeepDone -WhenKept $keepFiles -Script {
        $t = @{ n = 0; onboarded = 0; highExposure = 0; platform = @{}; sensor = @{} }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'def-01-devices' -Csv -Confirm:$false
        try {
            & $huntSharded 'DeviceInfo' "| where Timestamp > ago($($windowDays)d) | summarize arg_max(Timestamp, *) by DeviceId | project DeviceId, DeviceName, OSPlatform, OSVersionInfo, OnboardingStatus, SensorHealthState, ExposureLevel, MachineGroup, JoinType, AadDeviceId, IsAzureADJoined, DeviceType, Timestamp" {
                param($r)
                $row = [ordered]@{ DeviceId = (& $v $r 'DeviceId'); DeviceName = (& $v $r 'DeviceName'); OSPlatform = (& $v $r 'OSPlatform'); OSVersionInfo = (& $v $r 'OSVersionInfo'); OnboardingStatus = (& $v $r 'OnboardingStatus'); SensorHealthState = (& $v $r 'SensorHealthState'); ExposureLevel = (& $v $r 'ExposureLevel'); MachineGroup = (& $v $r 'MachineGroup'); JoinType = (& $v $r 'JoinType'); AadDeviceId = (& $v $r 'AadDeviceId'); IsAzureADJoined = (& $v $r 'IsAzureADJoined'); DeviceType = (& $v $r 'DeviceType'); LastSeen = (& $v $r 'Timestamp') }
                Add-PostureEvidenceRow -Stream $stream -Row $row
                $t.n++
                if ($row.OnboardingStatus -eq 'Onboarded') { $t.onboarded++ }
                if ($row.ExposureLevel -eq 'High') { $t.highExposure++ }
                & $bump $t.platform "$($row.OSPlatform), $($row.OnboardingStatus)"; & $bump $t.sensor ([string]$row.SensorHealthState)
            }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        $cov = & $coverage
        & $saveOne ([ordered]@{
                Devices = $t.n
                RowsExpected = $cov.RowsExpected; RowsRead = $cov.RowsRead; Truncated = $cov.Truncated; WindowDays = $cov.WindowDays
                Onboarded = $t.onboarded
                ByPlatformOnboarding = (& $counts $t.platform)
                BySensorHealth = (& $counts $t.sensor)
                HighExposure = $t.highExposure
            }) 'def-01-devices-summary'
    } | Out-Null

    Invoke-PostureStep -Label 'Defender antivirus state' -Folder $Folder -KeepDone -WhenKept $keepFiles -Script {
        # DeviceTvmInfoGathering carries the antivirus mode and signature state as AdditionalFields. (verify) field names and AvMode values: 0 active, 1 passive, 2 disabled, 4 EDR block mode
        $t = @{ n = 0; signatureOld = 0; mode = @{} }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'def-02-av-state' -Csv -Confirm:$false
        try {
            & $huntSharded 'DeviceTvmInfoGathering' "| where Timestamp > ago($($windowDays)d) | summarize arg_max(Timestamp, *) by DeviceId | extend AvMode = tostring(AdditionalFields.AvMode), AvIsSignatureUpToDate = tostring(AdditionalFields.AvIsSignatureUpToDate), AvIsEngineUpToDate = tostring(AdditionalFields.AvIsEngineUpToDate), AvIsPlatformUpToDate = tostring(AdditionalFields.AvIsPlatformUpToDate), AvSignatureVersion = tostring(AdditionalFields.AvSignatureVersion) | project DeviceId, DeviceName, OSPlatform, AvMode, AvIsSignatureUpToDate, AvIsEngineUpToDate, AvIsPlatformUpToDate, AvSignatureVersion, Timestamp" {
                param($r)
                $row = [ordered]@{ DeviceId = (& $v $r 'DeviceId'); DeviceName = (& $v $r 'DeviceName'); OSPlatform = (& $v $r 'OSPlatform'); AvMode = (& $v $r 'AvMode'); AvIsSignatureUpToDate = (& $v $r 'AvIsSignatureUpToDate'); AvIsEngineUpToDate = (& $v $r 'AvIsEngineUpToDate'); AvIsPlatformUpToDate = (& $v $r 'AvIsPlatformUpToDate'); AvSignatureVersion = (& $v $r 'AvSignatureVersion'); LastSeen = (& $v $r 'Timestamp') }
                Add-PostureEvidenceRow -Stream $stream -Row $row
                $t.n++
                if ([string]$row.AvIsSignatureUpToDate -eq 'false') { $t.signatureOld++ }
                & $bump $t.mode ([string]$row.AvMode)
            }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        $cov = & $coverage
        & $saveOne ([ordered]@{ Devices = $t.n; RowsExpected = $cov.RowsExpected; RowsRead = $cov.RowsRead; Truncated = $cov.Truncated; WindowDays = $cov.WindowDays; ByMode = (& $counts $t.mode); SignatureOutOfDate = $t.signatureOld }) 'def-02-av-state-summary'
    } | Out-Null

    Invoke-PostureStep -Label 'Defender secure configuration assessment' -Folder $Folder -Script {
        # One row per configuration with applicable and compliant device counts, named from the KB table; the facts match on names and subcategory.
        $rows = @(& $hunt 'DeviceTvmSecureConfigurationAssessment | where IsApplicable == 1 | summarize Devices = dcount(DeviceId), Compliant = dcountif(DeviceId, IsCompliant == 1) by ConfigurationId | join kind=leftouter (DeviceTvmSecureConfigurationAssessmentKB | project ConfigurationId, ConfigurationName, ConfigurationCategory, ConfigurationSubcategory, ConfigurationImpact) on ConfigurationId | project ConfigurationId, ConfigurationName, ConfigurationCategory, ConfigurationSubcategory, ConfigurationImpact, Devices, Compliant')
        & $save @($rows | ForEach-Object { $d = [int](& $v $_ 'Devices'); $c = [int](& $v $_ 'Compliant'); [ordered]@{ ConfigurationId = (& $v $_ 'ConfigurationId'); ConfigurationName = (& $v $_ 'ConfigurationName'); Category = (& $v $_ 'ConfigurationCategory'); Subcategory = (& $v $_ 'ConfigurationSubcategory'); Impact = (& $v $_ 'ConfigurationImpact'); Devices = $d; Compliant = $c; CompliantPct = $(if ($d -gt 0) { [Math]::Round(100.0 * $c / $d, 1) } else { $null }) } }) 'def-03-secure-config' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Defender vulnerabilities' -Folder $Folder -Script {
        $summary = @(& $hunt 'DeviceTvmSoftwareVulnerabilities | where VulnerabilitySeverityLevel == "Critical" | join kind=inner (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, PublishedDate, CvssScore) on CveId | summarize Devices = dcount(DeviceId), Cves = dcount(CveId), CvesOver30d = dcountif(CveId, PublishedDate < ago(30d)), DevicesOver30d = dcountif(DeviceId, PublishedDate < ago(30d))')
        $s = $(if ($summary.Count -gt 0) { $summary[0] } else { @{} })
        # How many devices Defender Vulnerability Management has an inventory of: no critical vulnerability on no
        # device says nothing. A query that returned no row leaves its counts out.
        $inventory = @(& $hunt 'DeviceTvmSoftwareInventory | summarize Devices = dcount(DeviceId)')
        $i = $(if ($inventory.Count -gt 0) { $inventory[0] } else { @{} })
        & $saveOne ([ordered]@{ CriticalCves = (& $given $s 'Cves'); DevicesWithCriticalCves = (& $given $s 'Devices'); CriticalCvesOver30d = (& $given $s 'CvesOver30d'); DevicesWithCriticalCvesOver30d = (& $given $s 'DevicesOver30d'); DevicesAssessed = (& $given $i 'Devices') }) 'def-04-vulnerabilities-summary'
        $top = @(& $hunt 'DeviceTvmSoftwareVulnerabilities | where VulnerabilitySeverityLevel == "Critical" | join kind=inner (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, PublishedDate, CvssScore) on CveId | summarize Devices = dcount(DeviceId), SoftwareName = any(SoftwareName), SoftwareVendor = any(SoftwareVendor), CvssScore = any(CvssScore), PublishedDate = any(PublishedDate) by CveId | top 50 by Devices desc')
        & $save @($top | ForEach-Object { [ordered]@{ CveId = (& $v $_ 'CveId'); SoftwareName = (& $v $_ 'SoftwareName'); SoftwareVendor = (& $v $_ 'SoftwareVendor'); CvssScore = (& $v $_ 'CvssScore'); PublishedDate = (& $v $_ 'PublishedDate'); Devices = (& $v $_ 'Devices') } }) 'def-04-vulnerabilities-top' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Defender onmicrosoft.com outbound mail' -Folder $Folder -Script {
        # EM-044 (Maester MT.1074), only where Defender for Office 365 Plan 2 is held: the EmailEvents table needs it.
        # The subscriptions the Entra collector wrote say so; a folder without them (Defender collected alone) asks
        # anyway, and a tenant without the plan then answers with an error, which is one line in errors.txt.
        # Maester's own query, with its 14 days written into it: one row per domain and day at or over 100 messages.
        $skus = Read-PostureEvidenceFile -Folder $Folder -Name '01-subscribed-skus'
        # Not known either way (a row that does not say its state or plans): asked, as with no file.
        if ($null -ne $skus -and $false -eq (Get-PostureMaesterLicence -Sku @($skus | Where-Object { $_ })).mdoPlan2) { Write-Verbose 'No Defender for Office 365 Plan 2; the outbound mail is not read.'; return }
        $days = 14; $threshold = 100
        $rows = @(& $hunt "EmailEvents | where Timestamp > ago($($days)d) | where EmailDirection == 'Outbound' | where SenderMailFromDomain endswith '.onmicrosoft.com' | extend Day = startofday(Timestamp) | summarize count() by SenderMailFromDomain, Day | where count_ >= $threshold")
        & $saveOne ([ordered]@{ Days = $days; Threshold = $threshold; Rows = @($rows | ForEach-Object { [ordered]@{ SenderMailFromDomain = (& $v $_ 'SenderMailFromDomain'); Day = (& $v $_ 'Day'); Count = (& $v $_ 'count_') } }) }) 'def-07-onmicrosoft-outbound'
    } | Out-Null

    # ---------- Exposure management and linked identities (licensed; not seen on a live tenant, verify) ----------
    # Maester 2.3.0's own queries, kept as it writes them, so that what it finds is found here. Maester also asks for one
    # day (Timespan P1D), which shortens the windows written into a query; here the query's own windows hold, so the rows
    # are those and more. Each answer is a list of findings, empty when there is none; an answer without its results is a
    # failed step, never none. A query is asked only of a tenant whose subscriptions hold a licence its check asks for,
    # so one without gets no error line; a folder with no subscriptions in it (Defender collected alone), or with one
    # that does not list its plans, is asked anyway.
    $licensed = {
        param([string[]] $Token)
        $skus = Read-PostureEvidenceFile -Folder $Folder -Name '01-subscribed-skus'
        if ($null -eq $skus) { return $true }
        $skuRows = @($skus | Where-Object { $_ })
        if (@($skuRows | Where-Object { -not (Test-PostureValuePresent $_ 'servicePlans') }).Count -gt 0) { return $true }
        if (@(Get-PostureLicenseToken -Sku $skuRows | Where-Object { $_ -in $Token }).Count -gt 0) { return $true }
        Write-Verbose "No $($Token -join ' or ') among the subscriptions; not asked."
        $false
    }
    # A list in a hunting answer: an array, or the same written as a JSON string (verify which Graph sends).
    $listOf = {
        param($x)
        if ($x -is [string] -and $x.TrimStart().StartsWith('[')) { try { $x = ConvertFrom-Json -InputObject $x } catch { Write-Verbose "Not a JSON list: $($_.Exception.Message)" } }
        , @(@($x) | Where-Object { $_ })
    }
    $found = {
        param([string] $Query)
        $r = Invoke-PostureHuntingQuery -Query $Query
        if (-not (Test-PostureValuePresent $r 'results')) { throw 'The advanced hunting answer held no results.' }
        @(@(& $v $r 'results') | Where-Object { $_ })
    }
    # The columns of a table that a query reads and this tenant's advanced hunting does not have. A table's columns
    # can differ from tenant to tenant: a live run on 2026-12-01 (Business Premium with the Defender Suite) had no EpssScore in
    # DeviceTvmSoftwareVulnerabilitiesKB, and the query naming it was refused. Which plan brings the column was not
    # seen (verify). getschema answers a row per column; asked for the names a query needs, a name it leaves out is a
    # column the query cannot read. Each is returned as Table.Column.
    $columnsMissing = {
        param([string] $Table, [string[]] $Column)
        $have = @(@(& $found "$Table | getschema | where ColumnName in ($(@($Column | ForEach-Object { "'$_'" }) -join ', ')) | project ColumnName") | ForEach-Object { [string](& $v $_ 'ColumnName') })
        @($Column | Where-Object { $_ -cnotin $have } | ForEach-Object { "$Table.$_" })
    }
    # The same fault one level down: the exposure queries read keys inside NodeProperties, a dynamic column whose keys
    # getschema cannot list. A key a node does not carry reads as null, a filter on it keeps no row, and an empty
    # answer would read as none found. So each step counts the nodes of the kind its query reads and how many of them
    # carry each key it depends on, one node once however many entity ids it has, and writes the counts beside its
    # rows (NodeKeys). Which keys Microsoft sends on which plan was not seen on a live tenant (verify). A count the
    # answer does not hold is written as null, and an answer with no row writes no counts for that kind: either is no
    # proof, never a key that is there.
    $keysCarried = {
        param([string] $Kind, [string] $Nodes, [string[]] $Key)
        $count = @(for ($i = 0; $i -lt $Key.Count; $i++) { "WithKey$i = countif(isnotnull(parse_json(NodeProperties)$(@($Key[$i] -split '\.' | ForEach-Object { "['$_']" }) -join '')))" })
        $answer = @(& $found "ExposureGraphNodes | $Nodes | summarize NodeProperties = take_any(NodeProperties) by NodeId | summarize Nodes = count(), $($count -join ', ')")
        if ($answer.Count -eq 0) { return }
        for ($i = 0; $i -lt $Key.Count; $i++) { [ordered]@{ Kind = $Kind; Key = $Key[$i]; Nodes = (& $v $answer[0] 'Nodes'); WithKey = (& $v $answer[0] "WithKey$i") } }
    }
    # The nodes the queries below read: devices and virtual machines as the graph-match sources, users as the targets.
    $deviceNodes = "where NodeLabel in ('device', 'microsoft.compute/virtualmachines')"
    $userNodes = "where NodeLabel == 'user'"
    $criticality = 'rawData.criticalityLevel.criticalityLevel'
    Invoke-PostureStep -Label 'Critical asset approvals' -Folder $Folder -Script {
        if (-not (& $licensed 'MDE2', 'MDI')) { return }
        # EP-043 (MT.1085): assets Microsoft thinks are critical and is not sure of, by the kind it proposes, counted.
        $rows = @(& $found "ExposureGraphNodes | where isnotempty(parse_json(NodeProperties)['rawData']['criticalityConfidenceLow']) | mv-expand parse_json(NodeProperties)['rawData']['criticalityConfidenceLow'] | extend Classification = tostring(NodeProperties_rawData_criticalityConfidenceLow) | summarize PendingApproval = count() by Classification | sort by Classification asc")
        & $saveOne ([ordered]@{ Rows = @($rows | ForEach-Object { [ordered]@{ Classification = (& $v $_ 'Classification'); PendingApproval = (& $v $_ 'PendingApproval') } }) }) 'def-08-critical-asset-approvals'
    } | Out-Null
    Invoke-PostureStep -Label 'Devices exposed to the internet' -Folder $Folder -Script {
        if (-not (& $licensed 'MDE2')) { return }
        # EP-041 (MT.1087): devices with a high exposure score, inbound connections from public addresses in the last 7
        # days, and a High or Critical CVE that is exploitable over the network with no user's help, with a public
        # exploit and a 10% or better chance of use (EPSS). Where the vulnerability table lacks a column the query
        # reads, the file says which and holds no rows: no device was judged, which is not none found.
        $absent = @(& $columnsMissing 'DeviceTvmSoftwareVulnerabilitiesKB' 'CveId', 'EpssScore', 'CvssScore', 'CvssVector', 'IsExploitAvailable', 'AffectedSoftware')
        if ($absent.Count -gt 0) { & $saveOne ([ordered]@{ WindowDays = 7; MissingColumns = $absent }) 'def-09-exposed-devices'; return }
        $nodeKeys = @(& $keysCarried 'device' "mv-expand EntityIds | where EntityIds.type == 'DeviceInventoryId'" 'rawData.exposureScore', 'rawData.highRiskVulnerabilityInsights')
        $rows = @(& $found (@(
                    'let epss_threshold = 0.1;'
                    'let exploit_statusses = dynamic([''ExploitIsPublic'',''ExploitIsInKit'',''ExploitIsVerified'']);'
                    'let xspm_base = materialize ('
                    '    ExposureGraphNodes'
                    '    | mv-expand EntityIds'
                    '    | where EntityIds.type == ''DeviceInventoryId'''
                    '    | extend DeviceId = tostring(parse_json(EntityIds)[''id'']),'
                    '        ExposureScore = tostring(parse_json(NodeProperties)[''rawData''][''exposureScore'']),'
                    '        HasHighOrCriticalCve = tostring(parse_json(NodeProperties)[''rawData''][''highRiskVulnerabilityInsights''][''hasHighOrCritical''])'
                    '    | where ExposureScore == ''High'''
                    '    | extend RceExploitLevels = parse_json(NodeProperties)[''rawData''][''highRiskVulnerabilityInsights''][''vulnerableToRemoteCodeExecution''][''explotabilityLevels'']'
                    '    | extend PrivEscExploitLevels = parse_json(NodeProperties)[''rawData''][''highRiskVulnerabilityInsights''][''vulnerableToPrivilegeEscalation''][''explotabilityLevels'']'
                    '    | where RceExploitLevels has_any (exploit_statusses) or PrivEscExploitLevels has_any (exploit_statusses)'
                    '    | join kind=inner ('
                    '        DeviceNetworkEvents'
                    '        | where Timestamp > ago(7d)'
                    '        | where ActionType contains ''InboundConnection'''
                    '        | where RemoteIPType == ''Public'''
                    '        | where InitiatingProcessFileName != ''rapportd'' and InitiatingProcessFileName != ''controlcenter'''
                    '        | distinct DeviceName, DeviceId, LocalPort, InitiatingProcessFolderPath, InitiatingProcessVersionInfoProductName, InitiatingProcessFileName'
                    '    ) on $left.DeviceId == $right.DeviceId'
                    '    | summarize PublicOpenPortList = make_set(LocalPort) by DeviceId'
                    ');'
                    'let flagged_devices = toscalar('
                    '    xspm_base'
                    '    | summarize make_set(DeviceId)'
                    ');'
                    'let cve_base = materialize ('
                    '    DeviceTvmSoftwareVulnerabilities'
                    '    | where VulnerabilitySeverityLevel in (''High'', ''Critical'')'
                    '    | where DeviceId in ( flagged_devices )'
                    ');'
                    'let flagged_cves = toscalar('
                    '    cve_base'
                    '    | summarize make_set(CveId)'
                    ');'
                    'cve_base'
                    '| join kind=inner ('
                    '    DeviceTvmSoftwareVulnerabilitiesKB'
                    '    | where CveId in ( flagged_cves )'
                    '    | where CvssVector contains ''/AV:N'' and CvssVector contains ''/UI:N'''
                    '    | where IsExploitAvailable != 0'
                    '    | distinct CveId, EpssScore, CvssScore, CvssVector, IsExploitAvailable, AffectedSoftwareList=tostring(AffectedSoftware)'
                    ') on CveId'
                    '| project DeviceId, DeviceName, OSPlatform, OSVersion, OSArchitecture, SoftwareName, SoftwareVendor, SoftwareVersion, CveId, VulnerabilitySeverityLevel, EpssScore, CvssScore, CvssVector, IsExploitAvailable, AffectedSoftwareList'
                    '| where EpssScore >= epss_threshold'
                    '| summarize MaxEpssScore = max(EpssScore), MaxCvssScore = max(CvssScore), CveList = make_set(CveId) by DeviceId, DeviceName'
                    '| join kind=inner xspm_base on DeviceId'
                    '| extend CveCount = array_length(CveList)'
                    '| sort by CveCount desc'
                    '| project-away DeviceId1, DeviceId, CveCount'
                ) -join "`n"))
        & $saveOne ([ordered]@{ WindowDays = 7; NodeKeys = $nodeKeys; Rows = @($rows | ForEach-Object { [ordered]@{ DeviceName = (& $v $_ 'DeviceName'); MaxEpssScore = (& $v $_ 'MaxEpssScore'); MaxCvssScore = (& $v $_ 'MaxCvssScore'); CveList = (& $listOf (& $v $_ 'CveList')); PublicOpenPortList = (& $listOf (& $v $_ 'PublicOpenPortList')) } }) }) 'def-09-exposed-devices'
    } | Out-Null
    Invoke-PostureStep -Label 'Devices with critical credentials' -Folder $Folder -Script {
        if (-not (& $licensed 'MDE2')) { return }
        # EP-042 (MT.1089): devices whose Credential Guard is misconfigured and from which a user of the highest
        # criticality can be reached in three steps or fewer. How many users is kept, never who.
        $nodeKeys = @(& $keysCarried 'device' $deviceNodes 'rawData.hasGuardMisconfigurations') + @(& $keysCarried 'user' $userNodes $criticality)
        $rows = @(& $found (@(
                    'let no_credguard_devices = ('
                    '        ExposureGraphNodes'
                    '        | where array_length(NodeProperties.rawData.hasGuardMisconfigurations) > 0'
                    '        | extend DeviceName = tostring(parse_json(NodeProperties)["rawData"]["deviceName"]),'
                    '            DeviceId = tostring(EntityIds.id)'
                    '        | extend DeviceName = iff(isempty(DeviceName), NodeName, DeviceName)'
                    '        | distinct NodeId, DeviceName'
                    '    );'
                    '    let critical_users = toscalar('
                    '        ExposureGraphNodes'
                    '        | where NodeLabel == "user"'
                    '        | extend CriticalityLevel = todynamic(NodeProperties).rawData.criticalityLevel.criticalityLevel'
                    '        | extend RuleNames = todynamic(NodeProperties).rawData.criticalityLevel.ruleNames'
                    '        | where CriticalityLevel == 0'
                    '        | distinct NodeName, NodeId, tostring(CriticalityLevel), tostring(RuleNames)'
                    '        | summarize make_set(NodeName)'
                    '    );'
                    '    ExposureGraphEdges'
                    '    | make-graph SourceNodeId --> TargetNodeId with ExposureGraphNodes on NodeId'
                    '    | graph-match (SourceNode)-[anyEdge*1..3]->(TargetNode)'
                    '        where SourceNode.NodeLabel in ("device", "microsoft.compute/virtualmachines") and TargetNode.NodeLabel == "user" and TargetNode.NodeName in ( critical_users )'
                    '        project SourceNodeName = SourceNode.NodeName,'
                    '        SourceNodeId = SourceNode.NodeId,'
                    '        Edges = anyEdge.EdgeLabel,'
                    '        TargetNodeId = TargetNode.NodeId,'
                    '        TargetNodeName = TargetNode.NodeName,'
                    '        TargetNodeLabel = TargetNode.NodeLabel,'
                    '        TargetCriticalityLevel = TargetNode.NodeProperties.rawData.criticalityLevel.criticalityLevel,'
                    '        TargetRuleNames = TargetNode.NodeProperties.rawData.criticalityLevel.ruleNames'
                    '    | distinct SourceNodeId, SourceNodeName, TargetNodeId, TargetNodeName, tostring(TargetCriticalityLevel), tostring(TargetRuleNames)'
                    '    | join kind=inner no_credguard_devices on $left.SourceNodeId == $right.NodeId'
                    '    | summarize UserList = make_list(TargetNodeName) by DeviceName'
                    '    | extend UserCount = array_length(UserList)'
                    '    | sort by UserCount desc'
                ) -join "`n"))
        & $saveOne ([ordered]@{ NodeKeys = $nodeKeys; Rows = @($rows | ForEach-Object { [ordered]@{ DeviceName = (& $v $_ 'DeviceName'); CriticalUsers = (& $v $_ 'UserCount') } }) }) 'def-10-critical-credentials'
    } | Out-Null
    Invoke-PostureStep -Label 'Devices with shared credentials' -Folder $Folder -Script {
        if (-not (& $licensed 'MDE2')) { return }
        # EP-056 (MT.1086): devices from which, over the edges that mean a credential, both a user of the highest
        # criticality and another user can be reached in three steps or fewer. Maester's own query; how many users of
        # each kind is kept, never who.
        $nodeKeys = @(& $keysCarried 'user' $userNodes $criticality)
        $rows = @(& $found (@(
                    'let xspm_users = materialize('
                    '    ExposureGraphNodes'
                    '    | where NodeLabel == ''user'''
                    '    | extend CriticalityLevel = todynamic(NodeProperties).rawData.criticalityLevel.criticalityLevel'
                    '    | extend RuleNames = todynamic(NodeProperties).rawData.criticalityLevel.ruleNames'
                    '    | distinct NodeName, NodeId, tostring(CriticalityLevel), tostring(RuleNames)'
                    ');'
                    'let critical_users = toscalar('
                    '    xspm_users'
                    '    | where CriticalityLevel == 0'
                    '    | summarize make_set(NodeName)'
                    ');'
                    'let non_critical_users = toscalar('
                    '    xspm_users'
                    '    | where CriticalityLevel != 0'
                    '    | summarize make_set(NodeName)'
                    ');'
                    'ExposureGraphEdges'
                    '| where EdgeLabel in (''contains'', ''can impersonate as'', ''has credentials of'', ''can authenticate as'', ''has permissions to'', ''frequently logged in by'')'
                    '| make-graph SourceNodeId --> TargetNodeId with ExposureGraphNodes on NodeId'
                    '| graph-match (SourceNode)-[anyEdge*1..3]->(TargetNode)'
                    '    where SourceNode.NodeLabel in (''device'', ''microsoft.compute/virtualmachines'') and TargetNode.NodeLabel == ''user'''
                    '    project DeviceName = SourceNode.NodeName,'
                    '    Edges = anyEdge.EdgeLabel,'
                    '    TargetNodeName = TargetNode.NodeName,'
                    '    TargetNodeLabel = TargetNode.NodeLabel'
                    '| summarize UserList = make_set(TargetNodeName) by DeviceName'
                    '| where array_length(UserList) > 1'
                    '| extend CriticalUserList = set_intersect(UserList, critical_users),'
                    '    NonCriticalUserList = set_intersect(UserList, non_critical_users)'
                    '| where array_length(CriticalUserList) > 0 and array_length(NonCriticalUserList) > 0'
                    '| sort by array_length(UserList) desc'
                    '| project DeviceName, CriticalUsers = array_length(CriticalUserList), OtherUsers = array_length(NonCriticalUserList)'
                ) -join "`n"))
        & $saveOne ([ordered]@{ NodeKeys = $nodeKeys; Rows = @($rows | ForEach-Object { [ordered]@{ DeviceName = (& $v $_ 'DeviceName'); CriticalUsers = (& $v $_ 'CriticalUsers'); OtherUsers = (& $v $_ 'OtherUsers') } }) }) 'def-15-shared-credentials'
    } | Out-Null
    Invoke-PostureStep -Label 'Devices with critical credentials and no TPM' -Folder $Folder -Script {
        if (-not (& $licensed 'MDE2')) { return }
        # EP-057: the devices of Maester's MT.1088, which says of none that its TPM is supported, on or activated, and
        # from which a user of the highest criticality can be reached in three steps or fewer. Maester counts a device
        # that says nothing about a TPM (a Mac has none to say) as one without; here the three answers are kept, and
        # only a device that says no counts. The TPM keys are judged by the provider, row by row; the critical users
        # are those whose criticality level, a key inside NodeProperties, is 0, so that key is counted.
        $nodeKeys = @(& $keysCarried 'user' $userNodes $criticality)
        $rows = @(& $found (@(
                    'let no_tpm_devices = ('
                    '    ExposureGraphNodes'
                    '    | mv-expand EntityIds'
                    '    | where EntityIds.type == "DeviceInventoryId"'
                    '    | extend TpmSupported = tostring(parse_json(NodeProperties)["rawData"]["tpmData"]["supported"]),'
                    '        TpmEnabled = tostring(parse_json(NodeProperties)["rawData"]["tpmData"]["enabled"]),'
                    '        TpmActivated = tostring(parse_json(NodeProperties)["rawData"]["tpmData"]["activated"]),'
                    '        DeviceName = tostring(parse_json(NodeProperties)["rawData"]["deviceName"])'
                    '    | extend DeviceName = iff(isempty(DeviceName), NodeName, DeviceName)'
                    '    | distinct NodeId, DeviceName, TpmSupported, TpmEnabled, TpmActivated'
                    '    | where TpmSupported != "true" and TpmActivated != "true" and TpmEnabled != "true"'
                    ');'
                    'let critical_users = toscalar('
                    '    ExposureGraphNodes'
                    '    | where NodeLabel == "user"'
                    '    | extend CriticalityLevel = todynamic(NodeProperties).rawData.criticalityLevel.criticalityLevel'
                    '    | where CriticalityLevel == 0'
                    '    | summarize make_set(NodeName)'
                    ');'
                    'ExposureGraphEdges'
                    '| make-graph SourceNodeId --> TargetNodeId with ExposureGraphNodes on NodeId'
                    '| graph-match (SourceNode)-[anyEdge*1..3]->(TargetNode)'
                    '    where SourceNode.NodeLabel in ("device", "microsoft.compute/virtualmachines") and TargetNode.NodeLabel == "user" and TargetNode.NodeName in ( critical_users )'
                    '    project SourceNodeId = SourceNode.NodeId, TargetNodeId = TargetNode.NodeId'
                    '| distinct SourceNodeId, TargetNodeId'
                    '| join kind=inner no_tpm_devices on $left.SourceNodeId == $right.NodeId'
                    '| summarize CriticalUsers = dcount(TargetNodeId) by DeviceName, TpmSupported, TpmEnabled, TpmActivated'
                    '| sort by CriticalUsers desc'
                ) -join "`n"))
        & $saveOne ([ordered]@{ NodeKeys = $nodeKeys; Rows = @($rows | ForEach-Object { [ordered]@{ DeviceName = (& $v $_ 'DeviceName'); TpmSupported = (& $v $_ 'TpmSupported'); TpmEnabled = (& $v $_ 'TpmEnabled'); TpmActivated = (& $v $_ 'TpmActivated'); CriticalUsers = (& $v $_ 'CriticalUsers') } }) }) 'def-16-critical-credentials-tpm'
    } | Out-Null
    Invoke-PostureStep -Label 'Defender discovered devices' -Folder $Folder -Script {
        if (-not (& $licensed 'MDE2', 'MDEBusiness')) { return }
        # EP-055: how many devices of each kind Defender knows, the ones it discovered on the network among them, by
        # whether they are onboarded. Counted by the service, so the answer is short whatever the tenant's size. A device
        # whose record was merged into another's is that other device.
        $rows = @(& $found "DeviceInfo | where Timestamp > ago($($windowDays)d) | summarize arg_max(Timestamp, *) by DeviceId | where isempty(MergedToDeviceId) | summarize Devices = count() by OnboardingStatus, OSPlatform, DeviceType, IsExcluded, IsTransient")
        & $saveOne ([ordered]@{ WindowDays = $windowDays; Rows = @($rows | ForEach-Object { [ordered]@{ OnboardingStatus = (& $v $_ 'OnboardingStatus'); OSPlatform = (& $v $_ 'OSPlatform'); DeviceType = (& $v $_ 'DeviceType'); IsExcluded = (& $v $_ 'IsExcluded'); IsTransient = (& $v $_ 'IsTransient'); Devices = (& $v $_ 'Devices') } }) }) 'def-14-discovered-devices'
    } | Out-Null
    Invoke-PostureStep -Label 'Linked accounts' -Folder $Folder -Script {
        if (-not (& $licensed 'MDI')) { return }
        # ID-082 (MT.1112): enabled Entra accounts that Defender links to a person whose primary account is disabled. The
        # two joins are Maester's (its UnifiedIdentityInfo query). Maester keeps the privileged ones, but takes an
        # account that has no criticality for a critical one, so every linked account counts for it, and does here. The
        # links are read over the API's default of 30 days (verify), the accounts' own state over the last 14.
        $rows = @(& $found (@(
                    'let Accounts = IdentityAccountInfo | where SourceProvider == "AzureActiveDirectory" | summarize arg_max(Timestamp, *) by AccountId;'
                    'let Primary = Accounts | where IsPrimary == true | where AccountStatus =~ "Disabled" | project IdentityId, PrimaryUpn = AccountUpn;'
                    'let People = IdentityInfo | where Timestamp > ago(14d) | summarize arg_max(Timestamp, *) by AccountObjectId | where Type =~ "User" and IsAccountEnabled == true | project AccountObjectId, Upn = AccountUpn, Name = AccountDisplayName;'
                    'Accounts | where IsPrimary == false'
                    '| join kind=inner Primary on IdentityId'
                    '| join kind=inner People on $left.SourceProviderAccountId == $right.AccountObjectId'
                    '| distinct Upn, Name, PrimaryUpn, IdentityLinkType'
                ) -join "`n"))
        & $saveOne ([ordered]@{ WindowDays = 30; Rows = @($rows | ForEach-Object { [ordered]@{ AccountUpn = (& $v $_ 'Upn'); AccountName = (& $v $_ 'Name'); PrimaryUpn = (& $v $_ 'PrimaryUpn'); LinkType = (& $v $_ 'IdentityLinkType') } }) }) 'def-11-linked-accounts'
    } | Out-Null

    Invoke-PostureStep -Label 'Defender incidents' -Folder $Folder -Script {
        # SecurityIncident.Read.All; active incidents only.
        # Written and counted as the pages arrive.
        $week = $AsOf.AddDays(-7)
        $t = @{ active = 0; old = 0; oldUnassigned = 0; severity = @{} }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'def-05-incidents' -Csv -Confirm:$false
        try {
            $null = Invoke-PostureGraphRequest -Uri "security/incidents?`$filter=status eq 'active'&`$select=id,displayName,severity,status,assignedTo,createdDateTime,lastUpdateDateTime,classification,determination&`$top=50" -ApiVersion 'v1.0' -Label 'Defender incidents' -OnPage {
                param($page)
                foreach ($incident in $page) {
                    $row = ForEach-Object -InputObject $incident -Process { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Severity = (& $given $_ 'severity'); Status = (& $given $_ 'status'); AssignedTo = (& $given $_ 'assignedTo'); CreatedDateTime = (& $given $_ 'createdDateTime'); LastUpdateDateTime = (& $given $_ 'lastUpdateDateTime'); Classification = (& $given $_ 'classification') } }
                    Add-PostureEvidenceRow -Stream $stream -Row $row
                    $t.active++
                    # Read back through $v: a property Graph did not return is not there, as it was before.
                    & $bump $t.severity ([string](& $v $row 'Severity'))
                    $created = ConvertTo-PostureUtcDateTime (& $v $row 'CreatedDateTime')
                    if ($created -and $created -lt $week) { $t.old++; if (-not (& $v $row 'AssignedTo')) { $t.oldUnassigned++ } }
                }
            }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        & $saveOne ([ordered]@{ Active = $t.active; OpenOver7Days = $t.old; OpenOver7DaysUnassigned = $t.oldUnassigned; BySeverity = (& $counts $t.severity) }) 'def-05-incidents-summary'
    } | Out-Null

    Invoke-PostureStep -Label 'Defender incident trend' -Folder $Folder -Script {
        # Every incident created in the last 90 days, counted by week (starting Monday) and severity; only the two
        # fields the count needs are read, and nothing per incident is written.
        $since = $AsOf.ToUniversalTime().Date.AddDays(-90)
        $weeks = [ordered]@{}
        for ($d = $since.AddDays(-(([int]$since.DayOfWeek + 6) % 7)); $d -le $AsOf.ToUniversalTime(); $d = $d.AddDays(7)) { $weeks[$d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)] = [ordered]@{ WeekStart = $d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); High = 0; Medium = 0; Low = 0; Informational = 0; Total = 0 } }
        # Counted as the pages arrive: a busy tenant has tens of thousands of incidents in ninety days.
        $seen = @{ n = 0 }
        $null = Invoke-PostureGraphRequest -Uri "security/incidents?`$filter=createdDateTime ge $($since.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture))&`$select=createdDateTime,severity&`$top=50" -ApiVersion 'v1.0' -Label 'Defender incident trend' -OnPage {
            param($page)
            foreach ($i in $page) {
                $seen.n++
                $c = ConvertTo-PostureUtcDateTime (& $v $i 'createdDateTime'); if (-not $c) { continue }
                $ws = $c.Date.AddDays(-(([int]$c.DayOfWeek + 6) % 7)).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
                if (-not $weeks.Contains($ws)) { continue }
                $sev = switch ([string](& $v $i 'severity')) { 'high' { 'High' } 'medium' { 'Medium' } 'low' { 'Low' } default { 'Informational' } }
                $weeks[$ws][$sev]++; $weeks[$ws].Total++
            }
        }
        & $saveOne ([ordered]@{ Days = 90; Incidents = $seen.n; Weeks = @($weeks.Values) }) 'def-05-incidents-weekly'
    } | Out-Null

    # What Defender found, and what became of it. A question about an alert or an incident is answered yes, no, or not
    # said: $all is yes when every answer is, $any when one is, and a missing property that could change the answer makes
    # it not said. Nothing an alert or an incident names is saved, only counts.
    $all = { param([object[]] $Answer) if ($Answer -contains $false) { $false } elseif (@($Answer | Where-Object { $null -eq $_ }).Count -gt 0) { $null } else { $true } }
    $any = { param([object[]] $Answer) if ($Answer -contains $true) { $true } elseif (@($Answer | Where-Object { $null -eq $_ }).Count -gt 0) { $null } else { $false } }
    $isOneOf = { param($o, [string] $p, [string[]] $values) if (Test-PostureValuePresent $o $p) { [string](& $v $o $p) -in $values } else { $null } }
    $noOwner = { param($o) if (Test-PostureValuePresent $o 'assignedTo') { [string]::IsNullOrWhiteSpace([string](& $v $o 'assignedTo')) } else { $null } }
    $olderThan = { param($o, [string] $p, [datetime] $moment) $at = ConvertTo-PostureUtcDateTime (& $v $o $p); if ($at) { $at -lt $moment } else { $null } }
    # There and a list, an empty one included: null says no more than a property that is not there.
    $listed = { param($o, [string] $p) $x = Resolve-PostureValuePath -Object $o -Path $p; [bool]($x.found -and $null -ne $x.value) }
    # Graph hides the newer values of a list of states behind unknownFutureValue unless this header asks for them.
    $allValues = @{ Prefer = 'include-unknown-enum-members' }

    Invoke-PostureStep -Label 'Defender mail incidents' -Folder $Folder -Script {
        if (-not (& $licensed 'MDO2')) { return }
        # EP-054 (Zero Trust 41041): open incidents of the last 30 days with an alert of Defender for Office 365, and
        # whether one with no owner has not changed for 24 hours. The alerts are asked for by their service alone, as
        # Microsoft's test asks on beta; that v1.0 honours the options inside $expand was not seen (verify), and each
        # alert's own service is read whether it does or not.
        $windowDays = 30; $staleHours = 24
        $since = $AsOf.ToUniversalTime().AddDays(-$windowDays); $late = $AsOf.ToUniversalTime().AddHours(-$staleHours)
        $t = @{ open = 0; stale = 0; unknown = 0 }
        $null = Invoke-PostureGraphRequest -Uri "security/incidents?`$filter=(status eq 'active' or status eq 'inProgress') and createdDateTime ge $($since.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture))&`$select=id,status,assignedTo,lastUpdateDateTime&`$expand=alerts(`$select=id,serviceSource;`$filter=serviceSource eq 'microsoftDefenderForOffice365')&`$top=50" -ApiVersion 'v1.0' -Label 'Defender mail incidents' -OnPage {
            param($page)
            foreach ($incident in $page) {
                $open = & $isOneOf $incident 'status' @('active', 'inProgress')
                $mail = $(if (& $listed $incident 'alerts') {
                        # The rest of a list that goes on (its next link) could hold a mail alert.
                        & $any @(@(@(& $v $incident 'alerts') | Where-Object { $_ } | ForEach-Object { & $isOneOf $_ 'serviceSource' @('microsoftDefenderForOffice365') }) + @($(if ($incident -is [System.Collections.IDictionary] -and $incident.Contains('alerts@odata.nextLink')) { $null } else { $false })))
                    })
                $isOpenMail = & $all @($open, $mail)
                if ($isOpenMail -eq $true) { $t.open++ }
                $stale = & $all @($isOpenMail, (& $noOwner $incident), (& $olderThan $incident 'lastUpdateDateTime' $late))
                if ($stale -eq $true) { $t.stale++ } elseif ($null -eq $stale) { $t.unknown++ }
            }
        }
        & $saveOne ([ordered]@{ WindowDays = $windowDays; StaleHours = $staleHours; Open = $t.open; Stale = $t.stale; Unknown = $t.unknown }) 'def-13-mail-incidents'
    } | Out-Null

    Invoke-PostureStep -Label 'Defender for Identity alerts' -Folder $Folder -Script {
        if (-not (& $licensed 'MDI')) { return }
        # EP-052 and EP-053 (Zero Trust 41019 and 41022). SecurityAlert.Read.All. Two lists, each counted as its pages
        # arrive: the open alerts with their evidence, for what was done about the accounts each names as compromised,
        # and the alerts raised in the last 30 days, for how many were classified. No account is saved.
        # Asked as Microsoft's v1.0 page (List alerts_v2) documents the list: $filter on serviceSource, status and
        # createdDateTime, and $top; it does not document $select (verify). A live run of 0.4.1 had 500 eight times on
        # the open alerts asked with $select=...,evidence. The open ones are asked for by the statuses that are open.
        # A server error that outlasts the retries is said as that (Invoke-PostureGraphPage).
        $windowDays = 30; $staleDays = 7
        $since = $AsOf.ToUniversalTime().AddDays(-$windowDays); $late = $AsOf.ToUniversalTime().AddDays(-$staleDays); $yesterday = $AsOf.ToUniversalTime().AddHours(-24)
        $t = @{ open = 0; notRemediated = 0; overDay = 0; ageUnknown = 0; inProgress = 0; unknown = 0; raised = 0; classified = 0; classifiedUnknown = 0; stale = 0; staleUnknown = 0 }
        $ours = { param($o) $(if (Test-PostureValuePresent $o 'serviceSource') { [string](& $v $o 'serviceSource') -eq 'microsoftDefenderForIdentity' } else { $true }) }
        $null = Invoke-PostureGraphRequest -Uri "security/alerts_v2?`$filter=serviceSource eq 'microsoftDefenderForIdentity' and (status eq 'new' or status eq 'inProgress')&`$top=100" -ApiVersion 'v1.0' -Headers $allValues -Label 'Defender for Identity alerts' -OnPage {
            param($page)
            foreach ($alert in $page) {
                if (-not (& $ours $alert) -or (& $isOneOf $alert 'status' @('resolved')) -eq $true) { continue }
                $t.open++
                if (-not (& $listed $alert 'evidence')) { $t.unknown++; continue }
                $states = @(foreach ($item in @(@(& $v $alert 'evidence') | Where-Object { $_ })) {
                        $kind = & $isOneOf $item '@odata.type' @('#microsoft.graph.security.userEvidence')
                        $role = $(if (& $listed $item 'roles') { @(& $v $item 'roles') -contains 'compromised' } else { $null })
                        $about = & $all @($kind, $role)
                        if ($about -eq $false) { continue }
                        $done = [string](& $v $item 'remediationStatus')
                        if ($done -in 'remediated', 'prevented', 'blocked') { continue }
                        # An empty status, as on an alert just raised, and one Graph does not name yet say nothing.
                        if ($null -eq $about -or -not $done -or $done -eq 'unknownFutureValue') { 'unknown' }
                        elseif ($done -in 'active', 'running', 'pendingApproval', 'partiallyRemediated') { 'inProgress' }
                        else { 'notRemediated' }
                    })
                if ($states -contains 'notRemediated') {
                    $t.notRemediated++
                    # How old it is decides nothing; the finding says it.
                    $old = & $olderThan $alert 'createdDateTime' $yesterday
                    if ($old -eq $true) { $t.overDay++ } elseif ($null -eq $old) { $t.ageUnknown++ }
                }
                elseif ($states -contains 'unknown') { $t.unknown++ } elseif ($states -contains 'inProgress') { $t.inProgress++ }
            }
        }
        $null = Invoke-PostureGraphRequest -Uri "security/alerts_v2?`$filter=serviceSource eq 'microsoftDefenderForIdentity' and createdDateTime ge $($since.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture))&`$top=100" -ApiVersion 'v1.0' -Label 'Defender for Identity alerts' -OnPage {
            param($page)
            foreach ($alert in $page) {
                if (-not (& $ours $alert)) { continue }
                $t.raised++
                $classified = & $isOneOf $alert 'classification' @('truePositive', 'falsePositive', 'informationalExpectedActivity')
                if ($classified -eq $true) { $t.classified++ } elseif ($null -eq $classified) { $t.classifiedUnknown++ }
                $untouched = $(if (Test-PostureValuePresent $alert 'classification') { [string](& $v $alert 'classification') -in '', 'unknown' } else { $null })
                $stale = & $all @((& $isOneOf $alert 'status' @('new')), $untouched, (& $olderThan $alert 'createdDateTime' $late))
                if ($stale -eq $true) { $t.stale++ } elseif ($null -eq $stale) { $t.staleUnknown++ }
            }
        }
        & $saveOne ([ordered]@{
                WindowDays = $windowDays; StaleDays = $staleDays
                Open = $t.open; CompromisedNotRemediated = $t.notRemediated; CompromisedOverDay = $t.overDay; CompromisedAgeUnknown = $t.ageUnknown; CompromisedInProgress = $t.inProgress; CompromisedUnknown = $t.unknown
                Raised = $t.raised; Classified = $t.classified; ClassifiedUnknown = $t.classifiedUnknown; Stale = $t.stale; StaleUnknown = $t.staleUnknown
            }) 'def-12-identity-alerts'
    } | Out-Null

    Invoke-PostureStep -Label 'Defender alerts' -Folder $Folder -Script {
        # SecurityAlert.Read.All, approved for the app on 2026-11-29: a tenant that approved it earlier refuses this step
        # until an administrator approves the app again. Every open alert of every Defender service, for EP-037 and
        # EP-038 (Zero Trust 41062 and 41121). An alert names people, devices and files, so the request names the eight
        # properties the two checks need and only counts are saved, by service, with the date of the oldest. Microsoft's page
        # for this list does not name $select (verify); where it is not honoured the answer is longer and the counts
        # are the same.
        # The request asks for open alerts, and each alert's own status is checked again, as for the health issues of
        # Defender for Identity: one that says another status is not open. One that does not say is kept.
        # Each question is answered yes, no, or not said: what a missing property could still make a yes is counted apart,
        # so that a check never passes on it.
        $windowHours = 24
        $since = $AsOf.ToUniversalTime().AddHours(-$windowHours)
        $before = { param($o, [string] $p) $at = ConvertTo-PostureUtcDateTime (& $v $o $p); if ($at) { $at -lt $since } else { $null } }
        $t = @{ open = 0; highNotTriaged = 0; highNotTriagedUnknown = 0; actionWaiting = 0; actionUnfinished = 0; actionUnknown = 0 }
        $groups = @{}
        $count = {
            param([string] $Kind, $Alert)
            $t[$Kind]++
            $service = [string](& $v $Alert 'serviceSource')
            $key = "$Kind|$service"
            if (-not $groups.ContainsKey($key)) { $groups[$key] = @{ kind = $Kind; service = $service; count = 0; oldest = $null } }
            $groups[$key].count++
            $created = ConvertTo-PostureUtcDateTime (& $v $Alert 'createdDateTime')
            if ($created -and ($null -eq $groups[$key].oldest -or $created -lt $groups[$key].oldest)) { $groups[$key].oldest = $created }
        }
        $null = Invoke-PostureGraphRequest -Uri "security/alerts_v2?`$filter=status eq 'new' or status eq 'inProgress'&`$select=status,severity,assignedTo,classification,serviceSource,investigationState,createdDateTime,lastUpdateDateTime&`$top=100" -ApiVersion 'v1.0' -Label 'Defender alerts' -OnPage {
            param($page)
            foreach ($alert in $page) {
                $status = [string](& $v $alert 'status')
                if ($status -and $status -notin 'new', 'inProgress') { continue }
                $t.open++
                $old = & $before $alert 'createdDateTime'
                # High, open for over a day, and either still new or assigned to nobody. Microsoft leaves out an alert
                # somebody has classified as harmless.
                $isNew = & $isOneOf $alert 'status' @('new')
                $unassigned = & $noOwner $alert
                $notTriaged = $(if ($isNew -eq $true -or $unassigned -eq $true) { $true } elseif ($null -eq $isNew -or $null -eq $unassigned) { $null } else { $false })
                $harmless = & $isOneOf $alert 'classification' @('falsePositive', 'informationalExpectedActivity')
                $answer = & $all @((& $isOneOf $alert 'severity' @('high')), $old, $notTriaged, $(if ($null -eq $harmless) { $null } else { -not $harmless }))
                if ($answer -eq $true) { & $count 'highNotTriaged' $alert } elseif ($null -eq $answer) { $t.highNotTriagedUnknown++ }
                # Defender for Endpoint: an investigation that has waited for approval for a day, or one on a medium or
                # high alert over a day old that failed or stopped part way. An alert holds one state.
                $endpoint = & $isOneOf $alert 'serviceSource' @('microsoftDefenderForEndpoint')
                $waiting = & $all @($endpoint, (& $isOneOf $alert 'investigationState' @('pendingApproval')), (& $before $alert 'lastUpdateDateTime'))
                $unfinished = & $all @($endpoint, (& $isOneOf $alert 'investigationState' @('failed', 'innerFailure', 'partiallyRemediated', 'partiallyInvestigated')), (& $isOneOf $alert 'severity' @('medium', 'high')), $old)
                if ($waiting -eq $true) { & $count 'actionWaiting' $alert }
                elseif ($unfinished -eq $true) { & $count 'actionUnfinished' $alert }
                elseif ($null -eq $waiting -or $null -eq $unfinished) { $t.actionUnknown++ }
            }
        }
        & $saveOne ([ordered]@{
                Open = $t.open; WindowHours = $windowHours
                HighNotTriaged = $t.highNotTriaged; HighNotTriagedUnknown = $t.highNotTriagedUnknown
                EndpointActionsWaiting = $t.actionWaiting; EndpointActionsUnfinished = $t.actionUnfinished; EndpointActionsUnknown = $t.actionUnknown
                Groups = @($groups.get_Keys() | Sort-Object | ForEach-Object { $g = $groups[$_]; [ordered]@{ Kind = $g.kind; Service = $g.service; Count = $g.count; OldestCreatedDateTime = $(if ($g.oldest) { $g.oldest.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) } else { $null }) } })
            }) 'def-08-alerts-summary'
    } | Out-Null

    Invoke-PostureStep -Label 'Secure Score' -Folder $Folder -Script {
        # SecurityEvents.Read.All. The latest score plus the control profiles (spec 4.12); Microsoft's numbers are reported, never the grade.
        # Ninety days of daily scores, which is what Microsoft keeps: the newest is the score, and the rest say
        # whether it has fallen (a control undone, a licence that lapsed).
        $scores = @(& $get 'security/secureScores?$top=90' | Sort-Object { ConvertTo-PostureUtcDateTime (& $v $_ 'createdDateTime') } -Descending)   # @( ) outside the call: a one-element array unrolls on return
        $s = $(if ($scores.Count -gt 0) { $scores[0] } else { $null })
        & $save @($scores | ForEach-Object { [ordered]@{ Date = (& $given $_ 'createdDateTime'); CurrentScore = (& $given $_ 'currentScore'); MaxScore = (& $given $_ 'maxScore') } }) 'def-06-secure-score-history' $true
        $byCategory = [ordered]@{}
        $scoreOf = @{}
        foreach ($c in @(& $v $s 'controlScores')) {
            $cat = [string](& $v $c 'controlCategory'); if ($cat) { $byCategory[$cat] = [double](& $v $c 'score') + $(if ($byCategory.Contains($cat)) { $byCategory[$cat] } else { 0 }) }
            $scoreOf[[string](& $v $c 'controlName')] = [double](& $v $c 'score')
        }
        & $saveOne ([ordered]@{ Present = [bool]$s; CreatedDateTime = (& $given $s 'createdDateTime'); CurrentScore = (& $given $s 'currentScore'); MaxScore = (& $given $s 'maxScore'); LicensedUserCount = (& $given $s 'licensedUserCount'); ActiveUserCount = (& $given $s 'activeUserCount'); ByCategory = $byCategory; AverageComparativeScores = @(@(& $v $s 'averageComparativeScores') | ForEach-Object { [ordered]@{ Basis = (& $given $_ 'basis'); AverageScore = (& $given $_ 'averageScore') } }) }) 'def-06-secure-score'
        $profiles = & $get 'security/secureScoreControlProfiles?$select=id,title,controlCategory,service,implementationCost,userImpact,maxScore,actionType,tier,deprecated,controlStateUpdates,rank,remediation,actionUrl'
        & $save @($profiles | Where-Object { (& $v $_ 'deprecated') -ne $true } | ForEach-Object {
                $updates = @(& $v $_ 'controlStateUpdates'); $latest = $(if ($updates.Count -gt 0) { $updates[-1] } else { $null })
                [ordered]@{ Id = $_.id; Title = (& $given $_ 'title'); Category = (& $given $_ 'controlCategory'); Service = (& $given $_ 'service'); MaxScore = (& $given $_ 'maxScore'); ImplementationCost = (& $given $_ 'implementationCost'); UserImpact = (& $given $_ 'userImpact'); ActionType = (& $given $_ 'actionType'); Tier = (& $given $_ 'tier'); Rank = (& $given $_ 'rank'); State = (& $given $latest 'state'); Remediation = (& $given $_ 'remediation')
                    # Points earned now, from the latest score, and Microsoft's own page for the action.
                    Score = $(if ($scoreOf.ContainsKey([string]$_.id)) { $scoreOf[[string]$_.id] } else { $null }); ActionUrl = (& $given $_ 'actionUrl')
                }
            }) 'def-06-secure-score-controls' $true
    } | Out-Null

    $errorsPath = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    return @{ files = $files.ToArray(); errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath }) }
}
