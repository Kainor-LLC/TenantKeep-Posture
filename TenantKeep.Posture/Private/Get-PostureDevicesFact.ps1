# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureDevicesFact {
    <#
    .SYNOPSIS
        Fact provider for the devices domain (spec 4.4): Entra devices, Intune managed devices, Autopilot, Apple
        certificates, enrollment restrictions, endpoint security policies, the MDE connector, the cleanup rule and
        BitLocker key presence.
    .DESCRIPTION
        Thresholds read: minCompliancePct, maxHybridJoinedPct, minAutopilotPct, minBitLockerEscrowedPct,
        minMacEncryptedPct, minAppleCertDays, minLinuxDevices, minIosPasscodeLength, maxIosPasscodeLockMinutes,
        maxIosScreenLockMinutes. Profile read: platforms, byod. minCompliancePct,
        maxHybridJoinedPct, minAutopilotPct and minLinuxDevices have no value until the profile or a baseline sets
        them: they are targets the organisation chooses, and the checks that compare with them have no answer before.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ minCompliancePct = $null; maxHybridJoinedPct = $null; minAutopilotPct = $null; minBitLockerEscrowedPct = 100; minMacEncryptedPct = 100; minAppleCertDays = 60; minLinuxDevices = $null; maxAdOnlyWindowsPct = 5; maxPartnerHeartbeatDays = 7; minPartnerMacCompliantPct = 90; maxConnectorSilentDays = 3; maxVppSyncDays = 1; maxMdeHeartbeatDays = 7; minIosPasscodeLength = 6; maxIosPasscodeLockMinutes = 5; maxIosScreenLockMinutes = 5 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }
    # Parsed once per evaluation and shared with the other domains (Read-PostureEvidenceFile); a missing file is
    # $null, an empty one an empty array.
    $load = {
        param([string] $Name)
        $parsed = Read-PostureEvidenceFile -Folder $Evidence -Name $Name
        if ($null -eq $parsed) { return $null }
        if ($parsed -is [array] -and $parsed.Count -eq 0) { return , @() }
        return $parsed
    }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $pct = { param([double] $n, [double] $d) if ($d -le 0) { $null } else { [Math]::Round(100.0 * $n / $d, 1) } }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    # The cause of a no answer the person can settle, by check (Invoke-PostureCheckEvaluation): mtdConnector.
    $causes = @{}
    # A check with nothing to judge in this tenant (DEV-038 without Android Enterprise bound): none of something is not a pass.
    $notApplicable = @{}
    # A plain reason beside an answer (DEV-010: what another product does and was not asked for).
    $reasons = @{}
    # Checks judged on part of a list (the engine's partial: a gap found fails, none found is no answer).
    $partialOf = @{}
    # A list of affected objects holds 500 at most; affectedCounts carries how many there are when the list is cut.
    $affectedCounts = @{}
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Intune; check errors.txt and the scopes)." } }

    # Entra devices (08): one pass, a row at a time, every count and affected list built on the way.
    # Recovery keys by device, read a row at a time into a lookup by device id (the list has a row per Windows device).
    $withKey = @{}
    $haveKeys = Read-PostureEvidenceRow -Folder $Evidence -Name '08-bitlocker-keys-by-device' -OnRow { param($k) $withKey[[string](& $v $k 'DeviceId')] = [int](& $v $k 'Keys') }
    $e = @{ enabled = 0; entraJoined = 0; hybridJoined = 0; registered = 0; windows = 0; escrowed = 0; vague = 0; unsaid = 0; unsaidKeyed = 0; unsaidNoKey = 0; idle = 0 }
    $staleList = [System.Collections.Generic.List[object]]::new(); $noKey = [System.Collections.Generic.List[object]]::new()
    # Hybrid-joined Windows devices in use that nothing in the cloud manages (DEV-020); the Intune pass below takes out
    # the ones Configuration Manager reports through tenant attach.
    $hybridActive = @{ count = 0; unsaid = 0; unsaidUnmanaged = [System.Collections.Generic.List[string]]::new() }; $unmanagedHybrid = [System.Collections.Generic.List[object]]::new()
    # Every Windows device name Entra knows, so the AD collector's workstations can be matched by name (DEV-020).
    $entraWindowsNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # Macs signed in to Entra recently, and how many a partner MDM reports compliant (DEV-023).
    $macs = @{ inUse = 0; compliant = 0 }; $macsNotCompliant = [System.Collections.Generic.List[object]]::new()
    $haveEntra = Read-PostureEvidenceRow -Folder $Evidence -Name '08-entra-devices' -OnRow {
        param($_row)
        $row = $_row
        # A device that does not say whether it is on, stale, what it runs or how it is joined could be any of them.
        $rowOs = [string](Get-PostureValue $row 'OperatingSystem')
        if (-not (Test-PostureRowValue $row 'AccountEnabled', 'Stale', 'OperatingSystem', 'DeviceId') -or -not (Test-PostureRowPresent $row 'JoinType') -or ($rowOs -match '(?i)^mac' -and -not (Test-PostureRowPresent $row 'IsCompliant')) -or ($rowOs -eq 'Windows' -and -not (Test-PostureRowPresent $row 'IsManaged'))) { $e.vague++; return }
        if ([string](Get-PostureValue $row 'AccountEnabled') -eq 'False') { return }
        $e.enabled++
        switch ([string](Get-PostureValue $row 'JoinType')) { 'EntraJoined' { $e.entraJoined++ } 'HybridJoined' { $e.hybridJoined++ } 'Registered' { $e.registered++ } }
        if (Test-PostureTrue (Get-PostureValue $row 'Stale')) { $staleList.Add([ordered]@{ name = (Get-PostureValue $row 'DisplayName'); detail = "$((Get-PostureValue $row 'JoinType')), $((Get-PostureValue $row 'OperatingSystem')), last sign-in $(if ((Get-PostureValue $row 'ApproximateLastSignInDateTime')) { (ConvertTo-PostureUtcDateTime (Get-PostureValue $row 'ApproximateLastSignInDateTime')).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { 'never' })" }) }
        if ([string](Get-PostureValue $row 'OperatingSystem') -eq 'Windows') { $null = $entraWindowsNames.Add([string](Get-PostureValue $row 'DisplayName')) }
        if ([string](Get-PostureValue $row 'OperatingSystem') -match '(?i)^mac' -and -not (Test-PostureTrue (Get-PostureValue $row 'Stale'))) {
            $macs.inUse++
            if (Test-PostureTrue (& $v $row 'IsCompliant')) { $macs.compliant++ } elseif ($macsNotCompliant.Count -lt 500) { $macsNotCompliant.Add([ordered]@{ name = [string](Get-PostureValue $row 'DisplayName'); detail = 'Mac not reported compliant in Entra' }) }
        }
        # A device that does not say how it is joined: the collector writes the join type empty when Entra sent no
        # trustType, so whether it is hybrid joined (DEV-003), or joined to Entra at all and so one that has to have a
        # recovery key (DEV-005), is not known. The Windows ones in use are DEV-020's. One not in use is left out, as
        # DEV-020 leaves it out: a device Autopilot registered ahead of its first sign-in, which carries no trustType
        # (verify), is joined to nothing. Stale is the collector's (no last sign-in, or one past the cutoff), and a last
        # sign-in there and empty is a device that never signed in; one not there at all is unknown, and stays in. The CSV,
        # which is read first, carries "not sent" only as a missing column: where any other device's was sent, an empty
        # cell is both, and reads as never signed in.
        $unsaidJoin = -not [string](Get-PostureValue $row 'JoinType')
        if ($unsaidJoin -and (Test-PostureTrue (Get-PostureValue $row 'Stale')) -and (Test-PostureRowPresent $row 'ApproximateLastSignInDateTime')) { $e.idle++ }
        elseif ($unsaidJoin) {
            $e.unsaid++
            if ($rowOs -eq 'Windows') { if ($withKey.ContainsKey([string](Get-PostureValue $row 'DeviceId'))) { $e.unsaidKeyed++ } else { $e.unsaidNoKey++ } }
        }
        if ($rowOs -eq 'Windows' -and -not [string](Get-PostureValue $row 'JoinType') -and -not (Test-PostureTrue (Get-PostureValue $row 'Stale'))) {
            $hybridActive.unsaid++
            if (-not (Test-PostureTrue (& $v $row 'IsManaged'))) { $hybridActive.unsaidUnmanaged.Add([string](& $v $row 'DeviceId')) }
        }
        if ([string](Get-PostureValue $row 'OperatingSystem') -eq 'Windows' -and [string](Get-PostureValue $row 'JoinType') -eq 'HybridJoined' -and -not (Test-PostureTrue (Get-PostureValue $row 'Stale'))) {
            $hybridActive.count++
            if (-not (Test-PostureTrue (& $v $row 'IsManaged'))) { $unmanagedHybrid.Add([ordered]@{ id = [string](& $v $row 'DeviceId'); name = [string](Get-PostureValue $row 'DisplayName') }) }
        }
        if ([string](Get-PostureValue $row 'OperatingSystem') -eq 'Windows' -and [string](Get-PostureValue $row 'JoinType') -in @('EntraJoined', 'HybridJoined')) {
            $e.windows++
            if ($withKey.ContainsKey([string](Get-PostureValue $row 'DeviceId'))) { $e.escrowed++ } else { $noKey.Add([ordered]@{ name = (Get-PostureValue $row 'DisplayName'); detail = 'no BitLocker recovery key in Entra' }) }
        }
    }
    if (-not $haveEntra) { & $missing @('DEV-002', 'DEV-003', 'DEV-005') '08-entra-devices' }
    elseif ($e.vague -gt 0) { foreach ($id in 'DEV-002', 'DEV-003', 'DEV-005', 'DEV-020', 'DEV-023') { $notEvaluated[$id] = "$(Format-PostureCount $e.vague 'row of 08-entra-devices does' 'rows of 08-entra-devices do') not say whether the device is on, stale, what it runs or how it is joined. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } }
    else {
        $facts.entraDevices = $e.enabled
        $facts.entraJoined = $e.entraJoined; $facts.hybridJoined = $e.hybridJoined; $facts.registered = $e.registered
        # No devices at all is nothing to judge, not a rate of zero.
        $judged = $e.enabled - $e.idle
        $facts.hybridJoinedPct = $(if ($judged -gt 0) { & $pct $e.hybridJoined $judged } else { $null })
        # Those left out are counted in the result, whatever it is.
        $idleSay = $(if ($e.idle -eq 1) { '1 device that is not in use and does not say how it is joined was left out of the share.' } elseif ($e.idle -gt 1) { "$($e.idle) devices that are not in use and do not say how they are joined were left out of the share." } else { '' })
        if ($e.enabled -eq 0) { $notEvaluated['DEV-003'] = 'No enabled devices in Entra, so there is no join type mix to judge.' }
        elseif ($judged -eq 0) { $notEvaluated['DEV-003'] = 'No enabled device in Entra is in use or says how it is joined, so there is no join type mix to judge.' }
        # Devices that do not say how they are joined: an answer only when it is the same whichever of them are hybrid
        # joined, from none of them to all.
        elseif ($e.unsaid -gt 0 -and $null -ne $t.maxHybridJoinedPct -and $null -ne ($t.maxHybridJoinedPct -as [double])) {
            $max = $t.maxHybridJoinedPct -as [double]
            $say = "$(Format-PostureCount $e.unsaid 'device in 08-entra-devices does not say how it is joined' 'devices in 08-entra-devices do not say how they are joined')"
            if ($facts.hybridJoinedPct -gt $max) { $partialOf['DEV-003'] = @{ note = "$say, and the share is over the target whichever of them are hybrid joined."; noAnswer = "$say." } }
            elseif ((& $pct ($e.hybridJoined + $e.unsaid) $judged) -gt $max) { $notEvaluated['DEV-003'] = "$say, so the share of hybrid joined devices could be on either side of the target. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        if ($idleSay) {
            $reasons['DEV-003'] = $idleSay
            if ($notEvaluated.Contains('DEV-003')) { $notEvaluated['DEV-003'] += " $idleSay" }
        }
        $facts.staleEntraDevices = $staleList.Count
        $affected.staleEntraDevices = @($staleList)
        if (-not $haveKeys) { & $missing @('DEV-005') '08-bitlocker-keys-by-device' }
        else {
            $facts.windowsEntraDevices = $e.windows
            $facts.bitlockerEscrowedPct = $(if ($e.windows -gt 0) { & $pct $e.escrowed $e.windows } else { $null })
            $unsaidWindows = $e.unsaidKeyed + $e.unsaidNoKey
            if ($unsaidWindows -gt 0) {
                # The same for the recovery keys: the share is lowest when only the devices without a key are joined to
                # Entra, and highest when only those with one are. With none known to be joined there is no share at all.
                $min = $(if ($null -ne $t.minBitLockerEscrowedPct) { $t.minBitLockerEscrowedPct -as [double] })
                $say = "$(Format-PostureCount $unsaidWindows 'Windows device in 08-entra-devices does not say how it is joined' 'Windows devices in 08-entra-devices do not say how they are joined')"
                $over = { param([int] $Keyed, [int] $All) $All -gt 0 -and $null -ne $min -and (& $pct $Keyed $All) -ge $min }
                if ($e.windows -eq 0 -or ((& $over $e.escrowed ($e.windows + $e.unsaidNoKey)) -ne (& $over ($e.escrowed + $e.unsaidKeyed) ($e.windows + $e.unsaidKeyed)))) { $notEvaluated['DEV-005'] = "$say, so which of them have to have a recovery key in Entra is not known, and the answer could be either. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
                elseif (-not (& $over $e.escrowed $e.windows)) { $partialOf['DEV-005'] = @{ note = "Judged on the devices that say how they are joined; $say, and the share is under the limit whichever of them are joined to Entra."; noAnswer = "$say." } }
            }
            elseif ($e.windows -eq 0) { $notEvaluated['DEV-005'] = 'No Windows devices joined to Entra, so there are no recovery keys to expect.' }
            $affected.windowsDevicesWithoutBitLockerKey = @($noKey)
        }
    }

    # Intune managed devices (09): one pass as well.
    $i = @{ total = 0; known = 0; compliant = 0; windows = 0; autopilot = 0; macs = 0; macsEncrypted = 0; linux = 0; partnerMacs = 0; vague = 0 }
    $plat = @{}
    $noncompliant = [System.Collections.Generic.List[object]]::new(); $macsOpen = [System.Collections.Generic.List[object]]::new(); $win10 = [System.Collections.Generic.List[object]]::new()
    $states = @('compliant', 'noncompliant', 'inGracePeriod', 'conflict', 'error')
    # Who manages each Windows device, from its management agent: Intune alone, co-managed with Configuration Manager,
    # Configuration Manager alone (seen through tenant attach), or only Defender's security settings management.
    $agents = @{ intune = 0; coManaged = 0; configMgr = 0; securityOnly = 0; other = 0 }
    $configMgrOnly = [System.Collections.Generic.List[object]]::new(); $inIntune = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $keyWorkloads = @('compliancePolicy', 'deviceConfiguration', 'windowsUpdateForBusiness', 'endpointProtection')
    $workloadLabel = @{ compliancePolicy = 'compliance policies'; deviceConfiguration = 'device configuration'; windowsUpdateForBusiness = 'Windows Update policies'; endpointProtection = 'endpoint protection' }
    $co = @{ known = $false; behind = 0 }; $coBehind = [System.Collections.Generic.List[object]]::new()
    $haveManaged = Read-PostureEvidenceRow -Folder $Evidence -Name '09-intune-managed-devices' -OnRow {
        param($_row)
        $row = $_row
        $i.total++
        # A device that does not say what it runs, whether it is compliant, what manages it, or the state the checks
        # read for its platform, has no answer on any of them.
        if (-not (Test-PostureRowValue $row 'OperatingSystem', 'ComplianceState', 'ManagementAgent') -or -not (Test-PostureRowPresent $row 'AzureAdDeviceId', 'OSVersion', 'DeviceName')) { $i.vague++ }
        elseif ([string](Get-PostureValue $row 'OperatingSystem') -eq 'Windows' -and -not (Test-PostureRowValue $row 'AutopilotEnrolled')) { $i.vague++ }
        elseif ([string](Get-PostureValue $row 'OperatingSystem') -eq 'macOS' -and -not (Test-PostureRowValue $row 'IsEncrypted')) { $i.vague++ }
        $os = [string](Get-PostureValue $row 'OperatingSystem')
        if (-not $plat.ContainsKey($os)) { $plat[$os] = @{ known = 0; compliant = 0 } }
        $state = [string](Get-PostureValue $row 'ComplianceState')
        if ($state -in $states) {
            $i.known++; $plat[$os].known++
            if ($state -eq 'compliant') { $i.compliant++; $plat[$os].compliant++ }
            else { $noncompliant.Add([ordered]@{ name = (Get-PostureValue $row 'DeviceName'); detail = "$((Get-PostureValue $row 'OperatingSystem')) $((Get-PostureValue $row 'OSVersion')), $((Get-PostureValue $row 'ComplianceState')), user $((Get-PostureValue $row 'UserPrincipalName'))" }) }
        }
        if ($os -eq 'Windows') {
            $agent = [string](& $v $row 'ManagementAgent')
            $group = switch -Regex ($agent) { '^configurationManagerClient$' { 'configMgr' } '^configurationManagerClientMdm' { 'coManaged' } '^msSense$' { 'securityOnly' } '^(mdm|easMdm|intuneClient|microsoft365ManagedMdm)$' { 'intune' } default { 'other' } }
            $agents[$group]++
            $aadId = [string](& $v $row 'AzureAdDeviceId'); if ($aadId) { $null = $inIntune.Add($aadId) }
            if ($group -eq 'configMgr') { $configMgrOnly.Add([ordered]@{ name = (Get-PostureValue $row 'DeviceName'); detail = "Configuration Manager only, user $((Get-PostureValue $row 'UserPrincipalName'))" }) }
            # Rows collected before the workloads were read have no IntuneWorkloads column at all.
            $hasWorkloads = $(if ($row -is [System.Collections.IDictionary]) { $row.Contains('IntuneWorkloads') } else { $null -ne $row.PSObject.Properties['IntuneWorkloads'] })
            if ($group -eq 'coManaged' -and $hasWorkloads) {
                $co.known = $true
                $onIntune = @(([string](Get-PostureValue $row 'IntuneWorkloads')) -split ';' | Where-Object { $_ })
                $left = @($keyWorkloads | Where-Object { $_ -notin $onIntune })
                if ($left.Count) { $co.behind++; if ($coBehind.Count -lt 500) { $coBehind.Add([ordered]@{ name = (Get-PostureValue $row 'DeviceName'); detail = "on Configuration Manager: $(@($left | ForEach-Object { $workloadLabel[$_] }) -join ', ')" }) } }
            }
            $i.windows++
            if (Test-PostureTrue (Get-PostureValue $row 'AutopilotEnrolled')) { $i.autopilot++ }
            if ([string](Get-PostureValue $row 'OSVersion') -match '^10\.0\.1\d{4}') { $win10.Add([ordered]@{ name = (Get-PostureValue $row 'DeviceName'); detail = "Windows build $((Get-PostureValue $row 'OSVersion'))" }) }
        }
        if ($os -eq 'macOS') { $i.macs++; if (Test-PostureTrue (Get-PostureValue $row 'IsEncrypted')) { $i.macsEncrypted++ } else { $macsOpen.Add([ordered]@{ name = (Get-PostureValue $row 'DeviceName'); detail = 'FileVault not reported as enabled' }) } }
        if ($os -match '(?i)linux|ubuntu') { $i.linux++ }
        if ($os -eq 'macOS' -and [string](& $v $row 'ManagementAgent') -eq 'jamf') { $i.partnerMacs++ }
    }
    if (-not $haveManaged) { & $missing @('DEV-001', 'DEV-004', 'DEV-006', 'DEV-007', 'DEV-014', 'DEV-019', 'DEV-021') '09-intune-managed-devices' }
    elseif ($i.vague -gt 0) { foreach ($id in 'DEV-001', 'DEV-004', 'DEV-006', 'DEV-007', 'DEV-014', 'DEV-019', 'DEV-020', 'DEV-021', 'DEV-022', 'DEV-023', 'DEV-027') { $notEvaluated[$id] = "$(Format-PostureCount $i.vague 'row of 09-intune-managed-devices does' 'rows of 09-intune-managed-devices do') not say what the device runs, whether it is compliant, what manages it, or the setting this check reads. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } }
    else {
        $facts.managedDevices = $i.total
        $facts.intuneCompliancePct = $(if ($i.known -gt 0) { & $pct $i.compliant $i.known } else { $null })
        $byPlat = [ordered]@{}
        foreach ($os in @($plat.Keys | Sort-Object)) { $byPlat[$os] = $(if ($plat[$os].known -gt 0) { & $pct $plat[$os].compliant $plat[$os].known } else { $null }) }
        $facts.compliancePctByPlatform = $byPlat
        $affected.noncompliantDevices = @($noncompliant)
        if ($null -eq $facts.intuneCompliancePct) { $notEvaluated['DEV-001'] = 'No Intune managed devices with a compliance state.' }

        $facts.windowsManagedDevices = $i.windows
        # Counted a row at a time: the list has a row per registered device.
        $autopilot = @{ n = 0 }
        $haveAutopilot = Read-PostureEvidenceRow -Folder $Evidence -Name '09-autopilot-devices' -OnRow { param($a) $autopilot.n++ }
        if (-not $haveAutopilot) { & $missing @('DEV-004') '09-autopilot-devices' }
        else {
            $facts.autopilotRegistered = $autopilot.n
            $facts.autopilotPct = $(if ($i.windows -gt 0) { & $pct $i.autopilot $i.windows } else { $null })
            if ($null -eq $facts.autopilotPct) { $notEvaluated['DEV-004'] = 'No Windows devices managed by Intune.' }
        }

        $facts.macManagedDevices = $i.macs
        $facts.macEncryptedPct = $(if ($i.macs -gt 0) { & $pct $i.macsEncrypted $i.macs } else { $null })
        $affected.macsNotEncrypted = @($macsOpen)
        if ($null -eq $facts.macEncryptedPct) { $notEvaluated['DEV-006'] = 'No macOS devices managed by Intune.' }

        $facts.windows10Devices = $win10.Count
        $affected.windows10Devices = @($win10)
        $facts.linuxManagedDevices = $i.linux

        # DEV-019 and DEV-021: Configuration Manager alone, and co-managed devices with workloads still on it.
        $facts.windowsIntuneOnly = $agents.intune; $facts.windowsCoManaged = $agents.coManaged; $facts.windowsConfigMgrOnly = $agents.configMgr; $facts.windowsSecuritySettingsOnly = $agents.securityOnly
        $affected.windowsConfigMgrOnly = @($configMgrOnly | Select-Object -First 500); $affectedCounts.windowsConfigMgrOnly = $configMgrOnly.Count
        if ($agents.coManaged -eq 0) { $facts.coManagedWorkloadsOnConfigMgr = 0 }
        elseif (-not $co.known) { $notEvaluated['DEV-021'] = "09-intune-managed-devices was collected before TenantKeep read the co-management workloads. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        else { $facts.coManagedWorkloadsOnConfigMgr = $co.behind; $affected.coManagedWorkloadsOnConfigMgr = @($coBehind); $affectedCounts.coManagedWorkloadsOnConfigMgr = $co.behind }
        $comgmt = & $load '09-intune-comanagement'
        if ($comgmt) { $facts.coManagementWorkloads = @(@(& $v $comgmt 'Workloads') | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); onIntune = (Get-PostureNumber $_ 'OnIntune') } }); $facts.coManagedDevices = Get-PostureNumber $comgmt 'CoManagedDevices' }
    }

    # DEV-020: hybrid-joined Windows devices in use with no cloud management at all (Group Policy, or Configuration
    # Manager without tenant attach). Needs both device lists.
    if (-not $haveEntra -or -not $haveManaged) { $notEvaluated['DEV-020'] = 'It needs both device lists: 08-entra-devices (the Entra collector) and 09-intune-managed-devices (the Intune collector).' }
    else {
        $adOnly = @($unmanagedHybrid | Where-Object { -not ($_.id -and $inIntune.Contains($_.id)) })
        # With the AD collector's files: workstations in use in AD (not servers, not domain controllers) that Entra
        # does not know at all, matched by name. Invisible from the cloud, so Group Policy is all they get.
        $notInEntra = [System.Collections.Generic.List[object]]::new()
        $ad = @{ vague = 0 }
        $haveAd = Read-PostureEvidenceRow -Folder $Evidence -Name 'ad-06-computers' -OnRow {
            param($_row)
            # A computer whose row does not say whether it is a server or a domain controller, or whether it signed in
            # lately, cannot be placed: never a workstation by default. OperatingSystem there and empty is Active
            # Directory's own answer for a computer that never reported one (a pre-staged account, a cluster name),
            # which is not a Windows machine in use; not there at all cannot say.
            if (-not (Test-PostureRowValue $_row 'Name', 'IsDomainController', 'IsServer', 'Stale') -or -not (Test-PostureRowPresent $_row 'OperatingSystem')) { $ad.vague++; return }
            if ((Test-PostureTrue (& $v $_row 'IsDomainController')) -or (Test-PostureTrue (& $v $_row 'IsServer')) -or (Test-PostureTrue (& $v $_row 'Stale'))) { return }
            if ([string](& $v $_row 'OperatingSystem') -notmatch 'Windows') { return }
            if (-not $entraWindowsNames.Contains([string](& $v $_row 'Name'))) { $notInEntra.Add([ordered]@{ name = [string](& $v $_row 'Name'); detail = 'in Active Directory, signed in recently, not registered in Entra' }) }
        }
        $facts.hybridWindowsInUse = $hybridActive.count
        $facts.hybridUnmanagedWindows = $adOnly.Count
        $facts.adWorkstationsNotInEntra = $(if ($haveAd -and $ad.vague -eq 0) { $notInEntra.Count } else { $null })
        $facts.adOnlyWindowsDevices = $adOnly.Count + $notInEntra.Count
        # None of either is a share of zero only when Active Directory's list was read and has none.
        $adOnlyCount = $adOnly.Count + $notInEntra.Count; $inUseCount = $hybridActive.count + $notInEntra.Count
        $facts.adOnlyWindowsPct = $(if ($inUseCount -gt 0) { & $pct $adOnlyCount $inUseCount } elseif ($haveAd) { 0 } else { $null })
        # Without the AD collector's list, the workstations Entra does not know are not counted. One more could only
        # raise the share, so a fail stands, and a share under the limit is no answer.
        if (-not $haveAd) {
            $noAd = 'ad-06-computers.json was not collected, so the workstations in Active Directory that Entra does not know were not counted'
            $runAd = 'Run Get-ADBaseline.ps1 (Export-PostureCollector -Kind ActiveDirectory writes it with its instructions) and bring the result in with Import-PostureEvidence. A tenant with no Active Directory says so in its profile (identityModel).'
            $seen = "$($adOnly.Count) of $(Format-PostureCount $hybridActive.count 'hybrid-joined Windows device' 'hybrid-joined Windows devices') in use $(if ($adOnly.Count -eq 1) { 'has' } else { 'have' }) no cloud management"
            if ($inUseCount -eq 0) { if (-not $notEvaluated.Contains('DEV-020')) { $notEvaluated['DEV-020'] = "$seen, but $noAd. $runAd" } }
            else { $partialOf['DEV-020'] = @{ note = "Judged on the devices Entra knows: $noAd."; noAnswer = "$seen, which is within the limit, but $noAd. $runAd" } }
        }
        # Devices that do not say how they are joined: an answer only when it is the same whichever of them are hybrid
        # joined. The share is lowest when only the managed ones are, highest when only the ones nothing manages are.
        $unsaidNote = $null
        if ($hybridActive.unsaid -gt 0 -and -not $notEvaluated.Contains('DEV-020')) {
            $say = "$(Format-PostureCount $hybridActive.unsaid 'Windows device in use in 08-entra-devices does not say how it is joined' 'Windows devices in use in 08-entra-devices do not say how they are joined')"
            $max = $t.maxAdOnlyWindowsPct -as [double]
            $unmanaged = @($hybridActive.unsaidUnmanaged | Where-Object { -not $inIntune.Contains($_) }).Count
            $lowest = $(if (($inUseCount + $hybridActive.unsaid - $unmanaged) -gt 0) { & $pct $adOnlyCount ($inUseCount + $hybridActive.unsaid - $unmanaged) } else { 0 })
            $highest = $(if (($inUseCount + $unmanaged) -gt 0) { & $pct ($adOnlyCount + $unmanaged) ($inUseCount + $unmanaged) } else { 0 })
            if ($null -ne $max -and $lowest -gt $max) { $unsaidNote = "Judged on the devices that say how they are joined; $say, and the share is over the limit whichever of them are hybrid joined." }
            elseif ($null -eq $max -or $highest -gt $max) { $notEvaluated['DEV-020'] = "$say, so which of them are hybrid joined is not known, and the share of devices only Active Directory manages could be on either side of the limit. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        # Judged on the computers whose rows can say: a gap among them fails, and none is no answer.
        if ($haveAd -and $ad.vague -gt 0) { $partialOf['DEV-020'] = @{ note = "Judged on the computers in Active Directory whose rows say what they are; $($ad.vague) do not."; noAnswer = "$(Format-PostureCount $ad.vague 'row of ad-06-computers does' 'rows of ad-06-computers do') not say whether the computer is a server or a domain controller, what it runs, or whether it signed in lately, so the devices only Active Directory manages are not all known. Run Get-ADBaseline.ps1 again (Export-PostureCollector -Kind ActiveDirectory writes it with its instructions) and bring the result in with Import-PostureEvidence." } }
        if ($unsaidNote) {
            if ($partialOf.ContainsKey('DEV-020')) { $partialOf['DEV-020'].note = "$($partialOf['DEV-020'].note) $unsaidNote" } else { $partialOf['DEV-020'] = @{ note = $unsaidNote; noAnswer = $unsaidNote } }
        }
        $affected.adOnlyWindowsDevices = @(@($adOnly | ForEach-Object { [ordered]@{ name = $_.name; detail = 'hybrid joined, signed in recently, not managed by Intune' } }) + @($notInEntra) | Select-Object -First 500)
        $affectedCounts.adOnlyWindowsDevices = $adOnly.Count + $notInEntra.Count
    }

    # Apple certificates
    $apns = & $load '09-apple-push-cert'
    $vpp = & $load '09-apple-vpp-tokens'
    if ($null -eq $apns) { & $missing @('DEV-008') '09-apple-push-cert' }
    else {
        $facts.applePushCertPresent = Get-PostureFlag $apns 'Present'
        $exp = ConvertTo-PostureUtcDateTime (& $v $apns 'ExpirationDateTime')
        # A certificate that is there and does not say when it expires has no answer.
        $facts.applePushCertDays = $(if ($exp) { [Math]::Floor(($exp - $AsOf).TotalDays) } elseif ($facts.applePushCertPresent -eq $false) { 0 } else { $null })
        $soon = @(@($vpp | Where-Object { $_ }) | Where-Object { $e = ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'ExpirationDateTime'); $e -and [Math]::Floor(($e - $AsOf).TotalDays) -lt [int]$t.minAppleCertDays })
        # The token list not collected is unknown, not "no tokens".
        $facts.vppTokens = $(if ($null -eq $vpp) { $null } else { @($vpp | Where-Object { $_ }).Count })
        $facts.vppTokensExpiringSoon = $(if ($null -eq $vpp -or ($soon.Count -eq 0 -and -not (Test-PostureRowValue @($vpp | Where-Object { $_ }) 'ExpirationDateTime'))) { $null } else { $soon.Count })
        # Maester's MT.1094 also asks that each token synced within a day. The collector counts the days at the read; a
        # token that has never synced has no date, and one from before 0.4.1 has no count.
        $vppRows = @($vpp | Where-Object { $_ })
        # Empty days mean never synced only where Microsoft sent the date, empty; a token without the date cannot say.
        $syncOf = { param($Token) $d = [string](Get-PostureValue $Token 'DaysSinceLastSync'); if ($d) { $(if ([int]$d -gt [int]$t.maxVppSyncDays) { 'late' } else { 'ok' }) } elseif (Test-PostureRowPresent @($Token) 'DaysSinceLastSync', 'LastSyncDateTime') { 'late' } else { 'unsaid' } }
        $unsynced = @($vppRows | Where-Object { (& $syncOf $_) -eq 'late' })
        $syncUnsaid = @($vppRows | Where-Object { (& $syncOf $_) -eq 'unsaid' }).Count
        $facts.vppTokensNotSyncing = $(if ($null -eq $vpp -or ($unsynced.Count -eq 0 -and $syncUnsaid -gt 0)) { $null } else { $unsynced.Count })
        $affected.appleExpiry = @(@($(if ($facts.applePushCertPresent -and $facts.applePushCertDays -lt [int]$t.minAppleCertDays) { [ordered]@{ name = 'Apple push certificate'; detail = "expires in $(Format-PostureCount $facts.applePushCertDays 'day' 'days')"; moduleLabel = $true } })) + @($soon | ForEach-Object { [ordered]@{ name = "VPP token $((Get-PostureValue $_ 'OrganizationName'))"; detail = "expires $((ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'ExpirationDateTime')).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } }) +
            @($unsynced | ForEach-Object { $last = ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'LastSyncDateTime'); [ordered]@{ name = "VPP token $((Get-PostureValue $_ 'OrganizationName'))"; detail = $(if ($last) { "last synced $($last.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { 'has never synced' }) } }))
    }

    # Enrollment restrictions
    $restrict = & $load '09-intune-enrollment-restrictions'
    if ($null -eq $restrict) { & $missing @('DEV-009', 'DEV-016') '09-intune-enrollment-restrictions' }
    else {
        # Which restriction governs whom. "Intune applies the default policy to all user and userless enrollments until
        # you assign a higher-priority policy", and one may be assigned to all device users, to groups, or to either
        # through a filter (create-platform-restrictions, ms.date 2026-11-11, read 2026-11-30). A user is subject to the
        # one with the lowest priority value (Graph beta, deviceEnrollmentConfiguration). So the assigned ones are taken
        # in that order: one that reaches all users, with no filter and no group left out, governs everybody not caught
        # before it and ends the walk, otherwise the default does. One that reaches some people and lets personal
        # devices in is a way in, whatever governs the rest; one that reaches some and closes it changes nothing. A
        # filter on one that lets them in may leave personal devices out, which Microsoft documents as a setup of its
        # own, and which devices it names is not read: no answer.
        # The default is the deviceEnrollmentPlatformRestrictionsConfiguration that says so in its configuration type, or
        # the only one, or the one with priority 0 (verify on a tenant with others of that kind); none, or more than one,
        # is not a list to judge.
        $restrictTyped = Test-PostureRowValue @($restrict | Where-Object { $_ }) 'Type'
        $restrictions = @($restrict | Where-Object { $_ -and [string](& $v $_ 'Type') -in 'deviceEnrollmentPlatformRestrictionsConfiguration', 'deviceEnrollmentPlatformRestrictionConfiguration' })
        $default = @($restrictions | Where-Object { [string](& $v $_ 'ConfigurationType') -eq 'defaultPlatformRestrictions' })
        if ($default.Count -eq 0) { $default = @($restrictions | Where-Object { [string](& $v $_ 'Type') -eq 'deviceEnrollmentPlatformRestrictionsConfiguration' }) }
        if ($default.Count -gt 1) { $default = @($default | Where-Object { [string](& $v $_ 'Priority') -eq '0' }) }
        # One restriction for one platform: closed when personal devices are blocked or the whole platform is, open only
        # when neither is and both say so.
        $stateOf = {
            param($Row, [string] $Key)
            $personal = & $v $Row "$($Key)PersonalBlocked"; $whole = & $v $Row "$($Key)PlatformBlocked"
            if ($personal -eq $true -or $whole -eq $true) { 'closed' } elseif ($null -eq $personal -or $null -eq $whole) { 'unsaid' } else { 'open' }
        }
        $keyOfPlatform = @{ windows = 'windows'; mac = 'macOS'; ios = 'ios'; android = 'android'; androidForWork = 'androidForWork' }
        $governing = {
            param([string] $Key)
            $none = @{ closed = $null; by = @(); old = $false; why = @(); again = $false; tie = $false }
            if (-not $restrictTyped -or $default.Count -ne 1) { return $none }
            $steps = @(foreach ($r in $restrictions) {
                    if ([object]::ReferenceEquals($r, $default[0])) { continue }
                    # Whom it reaches, as the endpoint and DEV-010/011 read a policy (Get-PostureIntuneReach): the
                    # collector writes Assignments and Targets on a restriction as it does on a settings catalog policy.
                    $reach = Get-PostureIntuneReach -Policy $r
                    if ($reach -eq 'none') { continue }
                    # A restriction for one platform names it; runs before 0.4.1 wrote its switches for every platform.
                    $platform = [string](& $v $r 'PlatformType')
                    if ($platform -and $platform -ne 'allPlatforms' -and $keyOfPlatform[$platform] -ne $Key) { continue }
                    if (-not $platform -and -not (Test-PostureValuePresent $r "$($Key)PersonalBlocked")) { continue }
                    $targets = @(@(& $v $r 'Targets') | Where-Object { $_ } | ForEach-Object { [string]$_ }); $priority = [string](& $v $r 'Priority')
                    # Whom it reaches, or in which order, is not known, and why (Get-PostureIntuneReachCause). Before
                    # 0.4.1 a row counted its assignments and wrote no Targets (older); this collector leaves out both
                    # when Graph did not return the assignments (notReturned), and leaves out the count alone when every
                    # target is of a kind it does not know (unknownKind). A count that is no number (noCount), or one
                    # its targets do not bear out (disagree), is a row this version of the collector does not write.
                    # A new collection can change every cause but unknownKind, which it reads the same way again
                    # ($again). A target of a kind not known counts here even beside a count, which reads as reaching
                    # somebody. Microsoft documents assigning a platform restriction to groups or all users
                    # (create-platform-restrictions, ms.date 2026-11-11, read 2026-12-08), so one aimed at all devices
                    # reaches whom it reaches unsaid.
                    $cause = $(if ($reach -eq 'unknown') { Get-PostureIntuneReachCause -Policy $r } elseif (@($targets | Where-Object { $_ -match '^unknown' }).Count -gt 0) { 'unknownKind' } else { '' })
                    $why = @(
                        switch ($cause) {
                            'notReturned' { 'does not say whom it is assigned to' }
                            'older' { 'old' }
                            'noCount' { 'does not give its count of assignments as a number' }
                            'disagree' { 'has a count of assignments that its targets do not bear out' }
                            'unknownKind' { 'is assigned to a target of a kind the collector does not know' }
                        }
                        if (@($targets | Where-Object { $_ -match '^allDevices' }).Count -gt 0) { 'is assigned to all devices, where Microsoft documents assigning a restriction to groups or all users' }
                        if ($priority -notmatch '^\d+$') { 'does not say its priority' }
                    )
                    @{
                        name = [string](& $v $r 'DisplayName'); restrictionId = [string](& $v $r 'Id'); state = (& $stateOf $r $Key); priority = $(if ($priority -match '^\d+$') { [int]$priority } else { 0 }); targets = $targets
                        unknown = ($why.Count -gt 0); why = $why; again = ($cause -in 'notReturned', 'older', 'noCount', 'disagree')
                        # Aimed at Configuration Manager collections alone: who is in one is not read, and Microsoft
                        # documents no collection as a target. It gets no credit for a closing, as DEV-010 and DEV-011
                        # give a policy aimed at collections alone none, and its opening counts, as the endpoint checks
                        # count a weakening from one, because the devices of the collection may enrol under it (verify).
                        cmOnly = ($reach -eq 'cmOnly')
                    }
                })
            $open = [System.Collections.Generic.List[string]]::new(); $unsaid = $false; $ended = $false; $tie = $false
            $walk = @($steps | Where-Object { -not $_.unknown -and -not ($_.cmOnly -and $_.state -eq 'closed') } | Sort-Object { $_.priority })
            foreach ($s in $walk) {
                # Two of one priority that disagree: which is met first is not known, so nothing from here on is.
                if (@($walk | Where-Object { $_.priority -eq $s.priority } | ForEach-Object { $_.state } | Sort-Object -Unique).Count -gt 1) { $tie = $true; $unsaid = $true; break }
                $all = $s.targets -contains 'allUsers' -and @($s.targets | Where-Object { $_ -like 'groupExcluded*' }).Count -eq 0
                $narrowed = @($s.targets | Where-Object { $_ -like '*+filter' }).Count -gt 0
                # Every target narrowed by a filter reaches nobody whole.
                $plain = @($s.targets | Where-Object { $_ -notlike '*+filter' -and $_ -ne 'groupExcluded' }).Count -gt 0
                if ($s.state -eq 'open') { if ($plain) { $open.Add($s.name) } else { $unsaid = $true } }
                elseif ($s.state -eq 'unsaid' -and ($plain -or $narrowed)) { $unsaid = $true }
                if ($all) { $ended = $true; break }
            }
            if (-not $ended -and -not $tie) { $last = & $stateOf $default[0] $Key; if ($last -eq 'open') { $name = [string](& $v $default[0] 'DisplayName'); $open.Add($(if ($name) { $name } else { 'Default restriction' })) } elseif ($last -eq 'unsaid') { $unsaid = $true } }
            $answer = $(if ($open.Count -gt 0) { $false } elseif ($unsaid) { $null } else { $true })
            # One whose reach is not known matters only where it says something else than the answer without it. A
            # closing aimed at collections alone earns no credit whatever it reaches or wherever it stands, so it is
            # left out here as it is from the walk.
            $differs = @($steps | Where-Object { $_.unknown -and -not ($_.cmOnly -and $_.state -eq 'closed') -and ($_.state -eq 'unsaid' -or ($null -ne $answer -and ($_.state -eq 'closed') -ne $answer)) })
            if ($differs.Count -gt 0) {
                # Each restriction's reasons, by name: one from an older collection says so beside the others' reasons.
                # Two that would read alike (no name, or the same name) are told apart by their ids, so that the list
                # names as many restrictions as the lead counts.
                $labelOf = { param($d) $(if ($d.name) { $d.name } else { 'one with no name' }) }
                $labels = @($differs | ForEach-Object { & $labelOf $_ })
                $said = @($differs | ForEach-Object { $d = $_; $label = & $labelOf $d; if (@($labels | Where-Object { $_ -eq $label }).Count -gt 1 -and $d.restrictionId) { $label = "$label (id $($d.restrictionId))" }; $d.why | ForEach-Object { "$label $(if ($_ -eq 'old') { 'comes from a run before 0.4.1, which did not read whom it reaches' } else { $_ })" } })
                return @{ closed = $null; by = @(); old = (@($differs | Where-Object { $_.why -contains 'old' }).Count -gt 0); why = $said; again = (@($differs | Where-Object { $_.again }).Count -gt 0); tie = $false; differing = $differs.Count }
            }
            @{ closed = $answer; by = $open.ToArray(); old = $false; why = @(); again = $false; tie = ($tie -and $null -eq $answer) }
        }
        $windowsGoverned = & $governing 'windows'
        $affected.windowsPersonalOpen = @($windowsGoverned.by | ForEach-Object { [ordered]@{ name = $_; detail = 'personal Windows devices can enrol under this restriction' } })
        # The restrictions that say otherwise than the rest and whose reach or priority is not known, each with its
        # reasons: a row from a run before 0.4.1, which did not read whom it reaches, or what this run's row does not say.
        $reachUnsaid = {
            param($Governed)
            $many = $Governed.differing -gt 1
            $lead = $(if ($many) { "$($Governed.differing) platform restrictions in 09-intune-enrollment-restrictions.json say otherwise than the rest, and whom they reach is not known" } else { 'A platform restriction in 09-intune-enrollment-restrictions.json says otherwise than the rest, and whom it reaches is not known' })
            "$($lead): $(@($Governed.why | Sort-Object) -join '; ').$(if ($Governed.again) { " Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } else { " Check $(if ($many) { 'each' } else { 'the' }) restriction's assignments and priority in Intune." })"
        }
        $tied = 'Two platform restrictions in 09-intune-enrollment-restrictions.json have the same priority and disagree, so which one a device meets first is not known.'
        if ($windowsGoverned.old -or $windowsGoverned.why.Count -gt 0) { $notEvaluated['DEV-009'] = & $reachUnsaid $windowsGoverned } elseif ($windowsGoverned.tie) { $notEvaluated['DEV-009'] = $tied }
        $facts.windowsPersonalEnrollmentBlocked = $windowsGoverned.closed
        # Each platform's own answer, for the coverage chart, whatever the profile's BYOD stance: closed, open, or null.
        $facts.personalEnrollmentClosed = [ordered]@{ windows = $windowsGoverned.closed }
        foreach ($key in 'iOS', 'macOS', 'android', 'androidForWork') { $facts.personalEnrollmentClosed[$key] = (& $governing $(if ($key -eq 'iOS') { 'ios' } else { $key })).closed }
        # Without the one default restriction every tenant has, or with a row of no kind, none of them is known.
        if ($default.Count -ne 1 -or -not $restrictTyped) { foreach ($key in @($facts.personalEnrollmentClosed.get_Keys())) { $facts.personalEnrollmentClosed[$key] = $null } }
        # DEV-016: personal phones and Macs enrol only when the profile's BYOD stance is full management. Android has
        # two doors, device administrator (android) and the work profile (androidForWork): both have to be closed
        # (Graph beta lists androidRestriction and androidForWorkRestriction apart, read 2026-11-30).
        $byod = $(if ($OrgProfile.Contains('byod')) { [string]$OrgProfile['byod'] } else { 'mam' })
        $inScope = @($(if ($OrgProfile.Contains('platforms')) { $OrgProfile['platforms'] } else { @('iOS', 'android', 'macOS') }))
        $open = @(); $unsaidPlatforms = 0; $reachOld = $null; $reachTied = $false
        if ($byod -ne 'mdm') {
            foreach ($pair in @(@('iOS', @('ios')), @('android', @('android', 'androidForWork')), @('macOS', @('macOS')))) {
                if ($pair[0] -notin $inScope) { continue }
                $ways = @(foreach ($key in $pair[1]) { & $governing $key })
                if ($null -eq $reachOld) { $reachOld = $ways | Where-Object { $_.old -or $_.why.Count -gt 0 } | Select-Object -First 1 }
                if (@($ways | Where-Object { $_.tie }).Count -gt 0) { $reachTied = $true }
                $answers = @(foreach ($w in $ways) { $answer = $w.closed; if ($null -eq $answer) { 'unsaid' } else { [string]$answer } })
                if ($answers -contains 'False') {
                    $way = $(if ($pair[0] -ne 'android' -or ($answers -notcontains 'True' -and $answers -notcontains 'unsaid')) { '' } elseif ($answers[0] -eq 'False') { ' as a device administrator' } else { ' with a work profile' })
                    $open += [ordered]@{ name = $pair[0]; detail = "personal devices can enrol$way (restriction: $((@($ways | ForEach-Object { $_.by } | Where-Object { $_ } | Sort-Object -Unique)) -join ', ')); the profile's BYOD stance is $byod" }
                }
                elseif ($answers -contains 'unsaid') { $unsaidPlatforms++ }
            }
        }
        $facts.personalPlatformsOpen = $(if ($open.Count -gt 0 -or $unsaidPlatforms -eq 0) { $open.Count } else { $null })
        $affected.personalPlatformsOpen = $open
        if ($null -eq $facts.personalPlatformsOpen -and ($reachOld -or $reachTied)) { $notEvaluated['DEV-016'] = $(if ($reachOld) { & $reachUnsaid $reachOld } else { $tied }) }
        if ($default.Count -ne 1 -or -not $restrictTyped) {
            foreach ($id in 'DEV-009', 'DEV-016') { if ($id -ne 'DEV-016' -or $null -eq $facts.personalPlatformsOpen) { $notEvaluated[$id] = "09-intune-enrollment-restrictions.json does not hold one default platform restriction, which every tenant has, so what a personal device may do is not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } }
        }
    }
    # DEV-018: Group Policy analysed for the move to Intune (hybrid tenants).
    $gpa = & $load '09-intune-gpo-analytics'
    if ($null -eq $gpa) { & $missing @('DEV-018') '09-intune-gpo-analytics' }
    else {
        $g = @($gpa | Where-Object { $_ })
        $facts.gposAnalysed = $g.Count
        $tot = [double](@($g | ForEach-Object { [double](& $v $_ 'TotalSettings') }) + 0 | Measure-Object -Sum).Sum
        $sup = [double](@($g | ForEach-Object { [double](& $v $_ 'SupportedSettings') }) + 0 | Measure-Object -Sum).Sum
        $facts.gpoSettingsSupportedPct = $(if ($tot -gt 0) { [Math]::Round(100 * $sup / $tot, 1) } else { $null })
    }
    # DEV-017: a device with no compliance policy counts as noncompliant, so CA-005 cannot be passed by omission.
    $ims = & $load '09-intune-settings'
    if ($null -eq $ims) { & $missing @('DEV-017') '09-intune-settings' }
    else {
        $facts.noPolicyMeansNoncompliant = Get-PostureFlag $ims 'SecureByDefault'
        # Not there, or no value: Microsoft's answer carried no settings (the collector leaves out what it did not get).
        # The collector reads the whole deviceManagement object, where Graph documents the setting (deviceManagement
        # settings, deviceManagementSettings.secureByDefault, v1.0 and beta, read 2026-12-10), and a live tenant sent no
        # settings with it (2026-12-10). Graph documents no other read of it, and another collection reads the same
        # object, so only the admin center can say.
        if ($null -eq $facts.noPolicyMeansNoncompliant) { $notEvaluated['DEV-017'] = 'Microsoft sent no Intune compliance settings with the deviceManagement object, which is where Microsoft Graph documents the setting, so whether a device with no compliance policy counts as compliant is not known. Check Mark devices with no compliance policy assigned as, in the compliance policy settings of the Intune admin center.' }
    }

    # Endpoint security policies by template family, and LAPS
    $catalogAlternatives = $null
    $catalog = & $load '09-intune-config-profiles-settings-catalog'
    if ($null -eq $catalog) { & $missing @('DEV-010', 'DEV-011') '09-intune-config-profiles-settings-catalog' }
    else {
        # Whom each policy reaches (Get-PostureIntuneReach), as the endpoint domain reads it: only a policy that reaches
        # a group, all users or all devices counts. One assigned only to Configuration Manager collections does not, as
        # Microsoft's Zero Trust test 41051 reads it (Maester 3.0.0 counts it). One that does not say whom it reaches
        # is left out here, and counted in the alternative below.
        $catalogRows = @($catalog | Where-Object { $_ })
        $assigned = @($catalogRows | Where-Object { (Get-PostureIntuneReach -Policy $_) -eq 'reaches' })
        $unsure = @($catalogRows | Where-Object { (Get-PostureIntuneReach -Policy $_) -eq 'unknown' })
        # Template family values as Graph returns them (confirmed 2026-10-14): attack surface reduction has no 'Rules' suffix.
        $families = [ordered]@{ antivirus = 'endpointSecurityAntivirus'; diskEncryption = 'endpointSecurityDiskEncryption'; firewall = 'endpointSecurityFirewall'; attackSurfaceReduction = 'endpointSecurityAttackSurfaceReduction'; endpointDetectionAndResponse = 'endpointSecurityEndpointDetectionAndResponse' }
        # DEV-010 with another endpoint detection product named in the profile: its antivirus and detection policies
        # configure Defender, which then is not the active product, and the attack surface reduction rules do not work
        # without it. Microsoft: "ASR rules require Microsoft Defender Antivirus as the primary anti-virus app on
        # Windows devices", enabled and in active mode, not passive (learn.microsoft.com/defender-endpoint/
        # attack-surface-reduction-rules-overview, page dated 2026-08-04, read 2026-11-30).
        $edr = $(if ($OrgProfile.Contains('thirdParty') -and $OrgProfile['thirdParty'] -and $OrgProfile['thirdParty'].Contains('edr')) { [string]$OrgProfile['thirdParty']['edr'] } else { '' })
        if ($edr -and $edr -ne 'none') {
            foreach ($f in 'antivirus', 'attackSurfaceReduction', 'endpointDetectionAndResponse') { $families.Remove($f) }
            $reasons['DEV-010'] = "The antivirus, attack surface reduction and endpoint detection and response policies were left out, because the profile names $edr for endpoint detection; verify that protection there."
        }
        $presentIn = { param([object[]] $Policies) @($families.Keys | Where-Object { $fam = $families[$_]; @($Policies | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -like "$fam*" }).Count -gt 0 }) }
        $lapsIn = { param([object[]] $Policies) @($Policies | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -eq 'endpointSecurityAccountProtection' -and ([string](Get-PostureValue $_ 'TemplateDisplayName') -match '(?i)LAPS|local admin' -or [string](Get-PostureValue $_ 'Name') -match '(?i)LAPS') }) }
        $missingOf = { param([string[]] $Present) @($families.Keys | Where-Object { $_ -notin $Present } | ForEach-Object { [ordered]@{ name = $_; detail = 'no assigned endpoint security policy of this type'; moduleLabel = $true } }) }
        $present = @(& $presentIn $assigned)
        # A policy that does not say its template family could be any of them.
        $catalogKnown = Test-PostureRowPresent $catalogRows 'TemplateFamily', 'TemplateDisplayName', 'Name'
        $facts.endpointSecurityFamiliesRequired = $families.Count
        $facts.endpointSecurityFamiliesAssigned = $(if ($catalogKnown) { $present.Count } else { $null })
        $affected.endpointSecurityFamiliesMissing = @(& $missingOf $present)
        $facts.lapsPoliciesAssigned = $(if (-not $catalogKnown) { $null } else { @(& $lapsIn $assigned).Count })
        # A policy that does not say whom it reaches: DEV-010 and DEV-011 are worked out again with it counted (the
        # best case). The facts above, which leave it out, are the worst case. An answer stands only where both agree.
        # Each such policy is a source of its own, worked out alone, so that a check names only the policies that bear
        # on it (Get-PostureAlternativeSource): a firewall policy has no bearing on LAPS.
        $counted = {
            param([object[]] $Extra)
            $presentWith = @(& $presentIn @($assigned + $Extra))
            $with = [ordered]@{}; foreach ($k in @($facts.get_Keys())) { $with[$k] = $facts[$k] }
            $with.endpointSecurityFamiliesAssigned = $presentWith.Count
            $with.lapsPoliciesAssigned = @(& $lapsIn @($assigned + $Extra)).Count
            @(
                @{ facts = $with; affected = @{ endpointSecurityFamiliesMissing = @(& $missingOf $presentWith) }; notEvaluated = @{} }
                @{ facts = $facts; affected = @{ endpointSecurityFamiliesMissing = $affected.endpointSecurityFamiliesMissing }; notEvaluated = @{} }
            )
        }
        if ($catalogKnown -and $unsure.Count -gt 0) {
            $sources = @(foreach ($p in $unsure) {
                    $policyName = [string](Get-PostureValue $p 'Name')
                    @{ name = $(if ($policyName) { $policyName } else { [string](Get-PostureValue $p 'Id') }); kind = 'policy'; causes = @(Get-PostureIntuneReachCause -Policy $p); results = @(& $counted @($p)) }
                })
            $said = Get-PostureUnknownReachText -Sources $sources
            $catalogAlternatives = @{
                reason    = $said.reason
                notJudged = $said.notJudged
                cause     = $said.cause
                results   = @(& $counted $unsure)
                sources   = $sources
                describe  = { param([object[]] $Sources) Get-PostureUnknownReachText -Sources $Sources }
                checks    = @('DEV-010', 'DEV-011')
            }
        }
    }

    $mde = & $load '09-intune-mde-connector'
    if ($null -eq $mde) { & $missing @('DEV-012') '09-intune-mde-connector' }
    else {
        # Defender's own connector, by its id (the one Microsoft365DSC and Maester use; verify on a tenant): the list
        # holds every mobile threat defence partner. Enabled is the state that counts: available is a connection that
        # is set up and not in use, unresponsive one that stopped (mobileThreatPartnerTenantState, Graph beta, ms.date
        # 2024-08-01, read 2026-11-30). One that has not been heard from recently enough, or never, carries no device
        # risk to Intune: Get-PostureMtdHeartbeat reads the heartbeat as EP-061 and EP-065 do, against the smaller of
        # thresholds.maxMdeHeartbeatDays and the tenant's own partnerUnresponsivenessThresholdInDays.
        $mdeRows = @($mde | Where-Object { $_ }); $mdeFlags = 'WindowsEnabled', 'MacEnabled', 'MicrosoftDefenderForEndpointAttachEnabled'
        $own = @($mdeRows | Where-Object { [string](Get-PostureValue $_ 'Id') -eq 'fc780465-2017-40d4-a0c5-307022471b92' })
        # What a connector that leaves the answer open does not say, and whether a collection by this version reads it.
        $mdeUnsaid = [System.Collections.Generic.List[string]]::new(); $mdeCollect = $false
        $answers = @(foreach ($c in $own) {
                $state = & $v $c 'PartnerState'
                $used = $(if (@($mdeFlags | Where-Object { (& $v $c $_) -eq $true }).Count -gt 0) { $true } elseif (Test-PostureRowValue @($c) $mdeFlags) { $false } else { $null })
                $recent = (Get-PostureMtdHeartbeat -Row $c -MaxDays ([int]$t.maxMdeHeartbeatDays))
                $isOn = $(if ([string]$state) { [string]$state -eq 'enabled' } else { $null })
                if ($isOn -eq $false -or $used -eq $false -or $recent.recent -eq $false) { 'no' }
                elseif ($null -eq $isOn -or $null -eq $used -or $null -eq $recent.recent) {
                    if ($null -eq $isOn) { $mdeUnsaid.Add('whether it is on'); $mdeCollect = $true }
                    if ($null -eq $used) { $mdeUnsaid.Add('what it is used for'); $mdeCollect = $true }
                    if ($null -eq $recent.recent) { $mdeUnsaid.Add($recent.unsaid); if ($recent.collectAgain) { $mdeCollect = $true } }
                    'unsaid'
                }
                else { 'yes' }
            })
        if ($answers -notcontains 'yes' -and $answers -contains 'unsaid') { $causes['DEV-012'] = 'mtdConnector'; $notEvaluated['DEV-012'] = "09-intune-mde-connector.json does not say, of Defender's connector, $(@($mdeUnsaid | Select-Object -Unique) -join ', or ').$(if ($mdeCollect) { " Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." })" }
        $facts.mdeConnectorEnabled = $(if ($answers -contains 'yes') { $true } elseif ($answers -contains 'unsaid' -or -not (Test-PostureRowValue $mdeRows 'Id')) { $null } else { $false })
    }

    # Compliance on device risk (DEV-015): on every platform with an assigned compliance policy, one of them asks
    # Defender for a risk level, so a device under attack stops counting as compliant. Files collected before the
    # setting was read (2026-11-20) do not carry it.
    $cp = & $load '09-intune-compliance-policies'
    # DEV-027: every platform that has managed devices has a compliance policy that is assigned. Without one the
    # devices of that platform are judged on nothing (and DEV-017 decides whether that reads as compliant).
    if ($null -eq $cp) { & $missing @('DEV-027') '09-intune-compliance-policies' }
    elseif (-not $haveManaged) { $notEvaluated['DEV-027'] = '09-intune-managed-devices.json was not collected, so which platforms are in the fleet is not known.' }
    else {
        $family = { param([string] $name) switch -Regex ($name) { '^(?i)windows' { 'Windows'; break } '^(?i)mac' { 'macOS'; break } '^(?i)(ios|ipados)' { 'iOS'; break } '^(?i)(android|aosp)' { 'Android'; break } default { $null } } }
        $withPolicy = @($cp | Where-Object { $_ -and [int](& $v $_ 'Assignments') -gt 0 } | ForEach-Object { & $family ([string](& $v $_ 'Type')) } | Where-Object { $_ } | Sort-Object -Unique)
        $fleet = @($plat.get_Keys() | ForEach-Object { & $family ([string]$_) } | Where-Object { $_ } | Sort-Object -Unique)
        $bare = @($fleet | Where-Object { $_ -notin $withPolicy })
        $facts.fleetPlatforms = $fleet.Count
        $facts.platformsWithoutCompliancePolicy = $(if (Test-PostureRowValue @($cp | Where-Object { $_ }) 'Type', 'Assignments') { $bare.Count } else { $null })
        $affected.platformsWithoutCompliancePolicy = @($bare | ForEach-Object { [ordered]@{ name = $_; detail = 'devices of this platform are managed, and no assigned compliance policy covers them' } })
        if ($fleet.Count -eq 0) { $notEvaluated['DEV-027'] = 'No managed Windows, macOS, iOS or Android device.' }
    }
    # DEV-028 to DEV-030 and DEV-032: an assigned compliance policy of each platform's own kind, whether or not
    # Intune has devices of it yet, as Microsoft's Zero Trust Assessment asks (24541, 24542, 24543, 24547). A Windows
    # 8.1 policy is not one for Windows 10 and later. The checks' applicableWhen leaves out a platform the profile does
    # not name. Graph v1.0 documents these four kinds, one for each fact, so a list read on v1.0 still answers them.
    # Fully managed Android (androidDeviceOwnerCompliancePolicy, 24545) is documented on beta only: DEV-031 below.
    $kinds = [ordered]@{
        windowsCompliancePolicyAssigned            = @('windows10CompliancePolicy')
        macCompliancePolicyAssigned                = @('macOSCompliancePolicy')
        iosCompliancePolicyAssigned                = @('iosCompliancePolicy')
        androidWorkProfileCompliancePolicyAssigned = @('androidWorkProfileCompliancePolicy')
    }
    # A row of no kind could be any of them: the collector writes an empty Type when Graph sends no @odata.type, and
    # a null row says nothing. Either leaves "none found" with no answer; a policy found is still one.
    $kindsKnown = { param([object[]] $all) (Test-PostureRowValue $all 'Type', 'Assignments') -and @($all | Where-Object { -not [string](& $v $_ 'Type') }).Count -eq 0 }
    if ($null -ne $cp) {
        $cpRows = @($cp | Where-Object { $_ })
        $cpKnown = & $kindsKnown @($cp)
        foreach ($fact in @($kinds.get_Keys())) {
            # One found is the answer; none found is one only when every row says its kind and its assignments.
            $found = @($cpRows | Where-Object { [string](& $v $_ 'Type') -in $kinds[$fact] -and [int](& $v $_ 'Assignments') -gt 0 }).Count -gt 0
            $facts[$fact] = $(if ($found) { $true } elseif ($cpKnown) { $false } else { $null })
        }
    }
    else { & $missing @('DEV-028', 'DEV-029', 'DEV-030', 'DEV-032') '09-intune-compliance-policies' }

    # DEV-049 and DEV-050 (near Maester MT.1229, and MT.1230): every iPhone and iPad is held by its compliance policy to a
    # strong passcode (DEV-049) and to a minimum iOS version (DEV-050). The passcode bar is the values of Microsoft's
    # enhanced security level (level 2) for iOS compliance (iOS/iPadOS security configuration framework, read
    # 2026-12-06): a passcode required, simple ones blocked, six characters at least, and both the delay before the passcode is asked once the screen locks
    # (passcodeMinutesOfInactivityBeforeLock) and the idle time before the screen locks
    # (passcodeMinutesOfInactivityBeforeScreenTimeout, beta) five minutes at most. Maester asks fifteen minutes of the
    # first only, and fails Immediately (0), which the settings page offers for both, so MT.1229 stays planned in
    # checks/references/maester.json and DEV-049 is not filed under it; that Graph writes Immediately as 0 is (verify). The version bar is that one is set: the current release moves, and nothing in the repository says which
    # it is. A device is held to every policy that reaches it, so the bar holds when a policy that meets it reaches all
    # users or all devices with no group left out and no filter, or when every assigned iOS policy meets it. An assigned
    # policy that falls short fails the check unless one that meets it reaches everybody. A setting with no value is
    # Microsoft's Not configured (the settings page: "This setting isn't evaluated for compliance"), which falls short;
    # one not saved at all (a run before 0.4.3 left out a passcode setting with no value) is not known. No assigned iOS
    # policy at all fails both, as Maester fails it: nothing then holds an iPhone to anything.
    $iosSettings = & $load '09-intune-compliance-policy-settings'
    $iosIds = @('DEV-049', 'DEV-050')
    if ($null -eq $cp) { & $missing $iosIds '09-intune-compliance-policies' }
    elseif ($null -eq $iosSettings) { & $missing $iosIds '09-intune-compliance-policy-settings' }
    else {
        # Each policy's settings by name. A row that does not say its policy or its setting belongs to no policy here,
        # so a policy whose rows all lack them has no setting to show and no answer.
        $settingsOf = @{}
        foreach ($s in @($iosSettings | Where-Object { $_ })) {
            $policyId = [string](& $v $s 'PolicyId'); $name = [string](& $v $s 'Setting')
            if (-not $policyId -or -not $name) { continue }
            if (-not $settingsOf.ContainsKey($policyId)) { $settingsOf[$policyId] = @{} }
            $settingsOf[$policyId][$name] = $s
        }
        # One setting's answer: true, false, or $null when the policy has no row for it or the row does not say its
        # value. A row there with no value is Not configured, which the test answers.
        $setting = {
            param([string] $PolicyId, [string] $Name, [scriptblock] $Test)
            if (-not $settingsOf.ContainsKey($PolicyId) -or -not $settingsOf[$PolicyId].ContainsKey($Name)) { return $null }
            $row = $settingsOf[$PolicyId][$Name]
            if (-not (Test-PostureValuePresent $row 'Value')) { return $null }
            [bool](& $Test (Get-PostureValue $row 'Value'))
        }
        $number = { param($x) if ($x -is [int] -or $x -is [long] -or $x -is [double] -or $x -is [decimal]) { [double]$x } else { $null } }
        $minLength = [double]$t.minIosPasscodeLength; $maxLock = [double]$t.maxIosPasscodeLockMinutes; $maxIdle = [double]$t.maxIosScreenLockMinutes
        $within = { param($x, [double] $Max) $n = & $number $x; $null -ne $n -and $n -ge 0 -and $n -le $Max }
        # What each check asks: the settings, each with its test and what to say of a value that falls short.
        $bars = [ordered]@{
            'DEV-049' = @{ fact = 'iosStrongPasscode'; list = 'iosPasscodePoliciesShort'; parts = @(
                    @{ name = 'passcodeRequired'; test = { param($x) $x -eq $true }; say = { param($x) 'passcode not required' } }
                    @{ name = 'passcodeBlockSimple'; test = { param($x) $x -eq $true }; say = { param($x) 'simple passcodes allowed' } }
                    @{ name = 'passcodeMinimumLength'; test = { param($x) $n = & $number $x; $null -ne $n -and $n -ge $minLength }; say = { param($x) $n = & $number $x; if ($null -eq $n) { 'minimum length not configured' } else { "minimum length $n ($minLength needed)" } } }
                    @{ name = 'passcodeMinutesOfInactivityBeforeLock'; test = { param($x) & $within $x $maxLock }; say = { param($x) $n = & $number $x; if ($null -eq $n) { 'delay before the passcode is asked not configured' } else { "passcode asked $n minutes after the screen locks ($maxLock at most)" } } }
                    @{ name = 'passcodeMinutesOfInactivityBeforeScreenTimeout'; test = { param($x) & $within $x $maxIdle }; say = { param($x) $n = & $number $x; if ($null -eq $n) { 'screen lock not configured' } else { "screen locks after $n minutes ($maxIdle at most)" } } }
                )
            }
            'DEV-050' = @{ fact = 'iosMinimumOsVersionSet'; list = 'iosMinimumOsVersionPoliciesShort'; parts = @(
                    @{ name = 'osMinimumVersion'; test = { param($x) -not [string]::IsNullOrWhiteSpace([string]$x) }; say = { param($x) 'minimum iOS version not configured' } }
                )
            }
        }
        $cpAll = @($cp | Where-Object { $_ })
        # A policy that does not say its kind could be an iOS one; one of the kind that does not say how often it is
        # assigned could reach somebody.
        $untyped = @($cpAll | Where-Object { -not [string](& $v $_ 'Type') }).Count
        $ios = @($cpAll | Where-Object { [string](& $v $_ 'Type') -eq 'iosCompliancePolicy' })
        $assigned = @($ios | Where-Object { Test-PostureRowValue @($_) 'Assignments' } | Where-Object { [int](& $v $_ 'Assignments') -gt 0 })
        $unsaidAssignment = @($ios | Where-Object { -not (Test-PostureRowValue @($_) 'Assignments') })
        # Whether a policy reaches everybody: all users or all devices, with no filter and no group left out. A target
        # of a kind not known could be an exclusion.
        $reachesAll = {
            param($Policy)
            if (-not (Test-PostureValuePresent $Policy 'Targets')) { return $null }
            $targets = @(@(& $v $Policy 'Targets') | ForEach-Object { [string]$_ })
            if ($targets -contains 'groupExcluded' -or @($targets | Where-Object { $_ -like '*+filter' }).Count -gt 0) { return $false }
            if (@($targets | Where-Object { $_ -like 'unknown*' }).Count -gt 0) { return $null }
            ($targets -contains 'allUsers') -or ($targets -contains 'allDevices')
        }
        foreach ($id in $iosIds) {
            $bar = $bars[$id]
            $answers = @(foreach ($p in @($assigned) + @($unsaidAssignment)) {
                    $policyId = [string](& $v $p 'Id')
                    $results = @(foreach ($part in $bar.parts) { @{ part = $part; ok = (& $setting $policyId $part.name $part.test) } })
                    $short = @($results | Where-Object { $_.ok -eq $false } | ForEach-Object { & $_.part.say (Get-PostureValue $settingsOf[$policyId][$_.part.name] 'Value') })
                    $answer = $(if ($short.Count -gt 0) { 'no' } elseif (@($results | Where-Object { $null -eq $_.ok }).Count -gt 0) { 'unsure' } else { 'yes' })
                    @{ policy = $p; answer = $answer; short = $short; all = (& $reachesAll $p); assignmentKnown = ($p -in $assigned) }
                })
            $met = @($answers | Where-Object { $_.answer -eq 'yes' -and $_.assignmentKnown })
            $everybody = @($met | Where-Object { $_.all -eq $true }).Count -gt 0
            $mayReachAll = @($answers | Where-Object { $_.answer -ne 'no' -and $_.all -ne $false }).Count -gt 0
            $falls = @($answers | Where-Object { $_.answer -eq 'no' -and $_.assignmentKnown })
            $unknown = $untyped -gt 0 -or $unsaidAssignment.Count -gt 0 -or @($answers | Where-Object { $_.answer -eq 'unsure' }).Count -gt 0
            $facts[$bar.fact] = $(
                if ($everybody) { $true }
                elseif ($answers.Count -eq 0 -and $untyped -eq 0) { $false }
                elseif ($falls.Count -gt 0 -and -not $mayReachAll) { $false }
                elseif (-not $unknown -and $falls.Count -eq 0) { $true }
                else { $null })
            $affected[$bar.list] = @($(if ($answers.Count -eq 0 -and $untyped -eq 0) { [ordered]@{ name = 'iOS and iPadOS'; detail = 'no assigned compliance policy for iOS and iPadOS'; moduleLabel = $true } }
                    elseif ($facts[$bar.fact] -eq $false) { foreach ($f in $falls) { [ordered]@{ name = [string](& $v $f.policy 'DisplayName'); detail = ($f.short -join '; ') } } }) | Sort-Object { $_.name })
            if ($null -eq $facts[$bar.fact]) {
                $notEvaluated[$id] = $(
                    if ($untyped -gt 0) { "A compliance policy in 09-intune-compliance-policies.json does not say its kind, so it could be an iOS one. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
                    elseif ($unsaidAssignment.Count -gt 0) { "An iOS compliance policy in 09-intune-compliance-policies.json does not say how often it is assigned. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
                    # Every policy's settings answered, so what is not known is whom one of them reaches.
                    elseif (@($answers | Where-Object { $_.answer -eq 'unsure' }).Count -eq 0) { "An assigned iOS compliance policy in 09-intune-compliance-policies.json does not say whom it reaches (Targets), so whether it holds every iPhone is not known. Runs before 0.4.3 did not write it. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
                    else { "An assigned iOS compliance policy has a setting this check reads missing from 09-intune-compliance-policy-settings.json, or a row there does not say its value. Runs before 0.4.3 left out a passcode setting with no value. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." })
            }
        }
    }

    # DEV-036: an enrollment notification configuration that is assigned (24572). Whether the unfiltered list of
    # enrollment configurations returns these, which Microsoft's test asks for by type, is (verify).
    if ($null -eq $restrict) { & $missing @('DEV-036') '09-intune-enrollment-restrictions' }
    else {
        $enrollRows = @($restrict | Where-Object { $_ })
        $notified = @($enrollRows | Where-Object { [string](& $v $_ 'Type') -eq 'deviceEnrollmentNotificationConfiguration' -and [int](& $v $_ 'Assignments') -gt 0 }).Count -gt 0
        $facts.enrollmentNotificationAssigned = $(if ($notified) { $true } elseif (& $kindsKnown @($restrict)) { $false } else { $null })
    }

    # DEV-037: the Defender for Endpoint connector is enabled and onboards Android (24871). Microsoft's test asks for
    # the connector with this id, partner state enabled (not available) and Android on.
    if ($null -ne $mde) {
        $mdeRow = @($mde | Where-Object { $_ -and [string](& $v $_ 'Id') -eq 'fc780465-2017-40d4-a0c5-307022471b92' })
        # A row that does not say its id could be Defender's connector, so no row found is an answer only when
        # every row says its id, and a null row says nothing, as in the lists above; the connector's own row needs its
        # partner state and its Android setting.
        $facts.mdeAndroidOnboarding = $(if ($mdeRow.Count -eq 0) { $(if (Test-PostureRowValue @($mde) 'Id') { $false } else { $null }) } elseif (-not (Test-PostureRowValue $mdeRow 'PartnerState')) { $null } elseif ([string](& $v $mdeRow[0] 'PartnerState') -ne 'enabled') { $false } elseif (Test-PostureRowValue $mdeRow 'AndroidEnabled') { (& $v $mdeRow[0] 'AndroidEnabled') -eq $true } else { $null })
    }
    else { & $missing @('DEV-037') '09-intune-mde-connector' }

    # DEV-031 and DEV-033 to DEV-035: kinds Microsoft documents on Graph beta only, judged as Microsoft's Zero Trust
    # Assessment does (24545, 24839, 24840, 24870). The collector reads both lists on beta since 0.4.1 and says so in
    # a summary beside each. A kind found is found, whichever version read the list; none found is an answer only
    # in a list read on beta, where every row says its kind and how often it is assigned.
    $readOnBeta = { param([string] $List) $s = & $load "$List-summary"; $null -ne $s -and [string](& $v $s 'ApiVersion') -eq 'beta' }
    $onV1 = { param([string] $File, [string] $What) "$File.json was read on Graph v1.0, before TenantKeep read it on beta, and Microsoft documents $What on beta only, so one may be there unseen. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
    if ($null -eq $cp) { & $missing @('DEV-031') '09-intune-compliance-policies' }
    else {
        $cpAll = @($cp | Where-Object { $_ })
        $found = @($cpAll | Where-Object { [string](& $v $_ 'Type') -eq 'androidDeviceOwnerCompliancePolicy' -and [int](& $v $_ 'Assignments') -gt 0 }).Count -gt 0
        $facts.androidFullyManagedCompliancePolicyAssigned = $(if ($found) { $true } elseif ((& $readOnBeta '09-intune-compliance-policies') -and (& $kindsKnown @($cp))) { $false } else { $null })
        if ($null -eq $facts.androidFullyManagedCompliancePolicyAssigned) {
            $notEvaluated['DEV-031'] = $(if (& $readOnBeta '09-intune-compliance-policies') { 'A compliance policy in 09-intune-compliance-policies.json does not say its kind or how often it is assigned.' } else { & $onV1 '09-intune-compliance-policies' 'compliance policies for fully managed Android' })
        }
    }
    # Enterprise Wi-Fi (DEV-033 iOS, DEV-034 Android, DEV-035 macOS): an assigned profile of the kind whose security
    # type is one Microsoft's test counts. The type of an assigned profile is in the profile settings file
    # (wiFiSecurityType); a profile of the kind with none saved, or none with a value, could be the enterprise one.
    $tpl = & $load '09-intune-config-profiles-templates'; $tplSettings = & $load '09-intune-config-profile-settings'
    $wifi = [ordered]@{
        'DEV-033' = @{ fact = 'iosEnterpriseWifiAssigned'; kinds = @('iosWiFiConfiguration', 'iosEnterpriseWiFiConfiguration'); secure = @('wpaEnterprise', 'wpa2Enterprise'); what = 'Wi-Fi profiles for iOS' }
        'DEV-034' = @{ fact = 'androidEnterpriseWifiAssigned'; kinds = @('androidDeviceOwnerEnterpriseWiFiConfiguration'); secure = @('wpaEnterprise'); what = 'Enterprise Wi-Fi profiles for fully managed Android' }
        'DEV-035' = @{ fact = 'macEnterpriseWifiAssigned'; kinds = @('macOSWiFiConfiguration', 'macOSEnterpriseWiFiConfiguration'); secure = @('wpaEnterprise'); what = 'Wi-Fi profiles for macOS' }
    }
    if ($null -eq $tpl) { & $missing @($wifi.get_Keys()) '09-intune-config-profiles-templates' }
    else {
        $tplAll = @($tpl | Where-Object { $_ })
        $tplKnown = (Test-PostureRowValue $tplAll 'Id') -and (& $kindsKnown @($tpl))
        $tplBeta = & $readOnBeta '09-intune-config-profiles-templates'
        $secRows = @(if ($null -ne $tplSettings) { @($tplSettings | Where-Object { $_ -and [string](& $v $_ 'Setting') -eq 'wiFiSecurityType' }) })
        $secKnown = $null -ne $tplSettings -and (Test-PostureRowValue @($tplSettings | Where-Object { $_ }) 'PolicyId', 'Setting')
        foreach ($id in @($wifi.get_Keys())) {
            $w = $wifi[$id]
            $answer = $null; $unsure = -not $tplKnown -or -not $tplBeta
            foreach ($p in @($tplAll | Where-Object { [string](& $v $_ 'Type') -in $w.kinds -and [int](& $v $_ 'Assignments') -gt 0 })) {
                $types = @($secRows | Where-Object { [string](& $v $_ 'PolicyId') -eq [string](& $v $p 'Id') } | ForEach-Object { & $v $_ 'Value' } | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
                if (@($types | Where-Object { [string]$_ -in $w.secure }).Count -gt 0) { $answer = $true; break }
                if (-not $secKnown -or $types.Count -eq 0) { $unsure = $true }
            }
            $facts[$w.fact] = $(if ($answer) { $true } elseif ($unsure) { $null } else { $false })
            if ($null -eq $facts[$w.fact]) {
                $notEvaluated[$id] = $(if (-not $tplBeta) { & $onV1 '09-intune-config-profiles-templates' $w.what } elseif (-not $tplKnown) { 'A profile in 09-intune-config-profiles-templates.json does not say its id, its kind or how often it is assigned.' } else { "An assigned Wi-Fi profile of this kind has no security type in 09-intune-config-profile-settings.json, so it could be an enterprise one. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." })
            }
        }
    }

    $hasKey = { param($o, [string] $k) if ($o -is [System.Collections.IDictionary]) { $o.Contains($k) } else { $null -ne $o.PSObject.Properties[$k] } }
    if ($null -eq $cp) { & $missing @('DEV-015') '09-intune-compliance-policies' }
    elseif (@($cp | Where-Object { $_ -and (& $hasKey $_ 'DeviceThreatProtectionEnabled') }).Count -eq 0 -and @($cp | Where-Object { $_ }).Count -gt 0) {
        $notEvaluated['DEV-015'] = "09-intune-compliance-policies.json was collected before TenantKeep read the device risk setting. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))."
    }
    else {
        # Windows carries Defender's risk level in deviceThreatProtection*. On macOS, iOS and Android those two are the
        # mobile threat defence partner's, and Defender's level is advancedThreatProtectionRequiredSecurityLevel (Graph
        # beta, macOSCompliancePolicy, androidDeviceOwnerCompliancePolicy and windows10CompliancePolicy, ms.date
        # 2024-08-01, read 2026-11-30). An AOSP policy has neither, nor does a
        # Windows 8.1 one (verify), so they are not asked. Secured is the portal's Clear;
        # Secured and Low are the two levels this check accepts.
        $platformOf = { param([string] $type) switch -Regex ($type) { '^windows10' { 'Windows' } '^macOS' { 'macOS' } '^ios' { 'iOS' } '^android' { 'Android' } default { $null } } }
        $strict = 'secured', 'low'
        # One policy's answer: yes, no, or unsaid when a property it turns on is not there.
        $asksRisk = {
            param($Policy, [string] $Platform)
            if ($Platform -eq 'Windows') {
                $on = & $v $Policy 'DeviceThreatProtectionEnabled'; $level = [string](& $v $Policy 'DeviceThreatProtectionRequiredSecurityLevel')
                if ($on -eq $true -and $level -in $strict) { 'yes' } elseif ($on -eq $false -or ($level -and $level -notin $strict)) { 'no' } else { 'unsaid' }
            }
            else {
                $level = [string](& $v $Policy 'AdvancedThreatProtectionRequiredSecurityLevel')
                if ($level -in $strict) { 'yes' } elseif ($level) { 'no' } else { 'unsaid' }
            }
        }
        $byPlatform = [ordered]@{}
        foreach ($p in @($cp | Where-Object { $_ -and [int](& $v $_ 'Assignments') -gt 0 })) {
            $pl = & $platformOf ([string](& $v $p 'Type')); if (-not $pl) { continue }
            $answer = & $asksRisk $p $pl
            if (-not $byPlatform.Contains($pl) -or $answer -eq 'yes' -or ($answer -eq 'unsaid' -and $byPlatform[$pl] -eq 'no')) { $byPlatform[$pl] = $answer }
        }
        $facts.compliancePlatforms = $(if (Test-PostureRowValue @($cp | Where-Object { $_ }) 'Type', 'Assignments') { $byPlatform.Count } else { $null })
        if ($null -eq $facts.compliancePlatforms) { $notEvaluated['DEV-015'] = 'A compliance policy in 09-intune-compliance-policies.json does not say its platform or how often it is assigned.' }
        $affected.compliancePlatformsWithoutDeviceRisk = @(@($byPlatform.get_Keys()) | Where-Object { $byPlatform[$_] -eq 'no' } | ForEach-Object { [ordered]@{ name = $_; detail = 'no assigned compliance policy requires a Defender device risk of Clear or Low' } })
        # For the coverage chart: each platform with an assigned policy, yes, no or unsaid.
        $facts.complianceRiskByPlatform = $byPlatform
        $riskUnsaid = @(@($byPlatform.get_Keys()) | Where-Object { $byPlatform[$_] -eq 'unsaid' })
        $lacking = @($affected.compliancePlatformsWithoutDeviceRisk).Count
        $facts.compliancePlatformsWithoutDeviceRisk = $(if ($lacking -gt 0 -or $riskUnsaid.Count -eq 0) { $lacking } else { $null })
        if ($null -eq $facts.compliancePlatformsWithoutDeviceRisk -and -not $notEvaluated.ContainsKey('DEV-015')) { $notEvaluated['DEV-015'] = "09-intune-compliance-policies.json does not say the Defender risk level of the assigned policy for $($riskUnsaid -join ', '). Runs before 0.4.1 did not read it. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
    }

    $cleanup = & $load '09-intune-device-cleanup'
    if ($null -eq $cleanup) { & $missing @('DEV-013') '09-intune-device-cleanup' }
    else { $facts.deviceCleanupRuleEnabled = Get-PostureFlag $cleanup 'Enabled'; $facts.deviceCleanupDays = & $v $cleanup 'DeviceInactivityBeforeRetirementInDays' }

    # DEV-022 and DEV-023: Macs on a partner MDM (Jamf, Kandji, Mosyle). One is expected when the profile names it,
    # when Intune shows a partner onboarded for Macs, or when Intune lists Macs that Jamf reports.
    $tp = $(if ($OrgProfile.Contains('thirdParty') -and $OrgProfile['thirdParty']) { $OrgProfile['thirdParty'] } else { @{} })
    $vendor = $(if ($tp.Contains('macMdm')) { [string]$tp['macMdm'] } else { '' })
    $cpRows = & $load '09-intune-compliance-partners'; $dpRows = & $load '09-intune-device-management-partners'
    if ($null -eq $cpRows -and $null -eq $dpRows) {
        $why = $(if ($haveManaged) { "09-intune-compliance-partners.json was not collected: the Intune collector reads the partner connections since 2026-11-20 ($(Get-PostureResumeCommand -Collector Intune))." } else { '09-intune-compliance-partners.json was not collected (the Intune collector).' })
        foreach ($id in 'DEV-022', 'DEV-023') { $notEvaluated[$id] = $why }
    }
    else {
        $hb = { param($x) $d = ConvertTo-PostureUtcDateTime $x; if ($d) { [Math]::Floor(($AsOf - $d).TotalDays) } else { $null } }
        $partners = @(
            @(@($cpRows) | Where-Object { $_ -and (Test-PostureTrue (& $v $_ 'MacOsOnboarded')) } | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'DisplayName'); kind = 'compliance partner'; state = [string](& $v $_ 'PartnerState'); days = (& $hb (& $v $_ 'LastHeartbeatDateTime')) } })
            @(@($dpRows) | Where-Object { $_ -and (Test-PostureTrue (& $v $_ 'IsConfigured')) } | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'DisplayName'); kind = 'device management partner'; state = [string](& $v $_ 'PartnerState'); days = (& $hb (& $v $_ 'LastHeartbeatDateTime')) } })
        )
        $isOk = { param($x) $x.state -eq 'enabled' -and $null -ne $x.days -and $x.days -le [int]$t.maxPartnerHeartbeatDays }
        $facts.macPartnerExpected = ($vendor -and $vendor -ne 'none') -or $partners.Count -gt 0 -or $i.partnerMacs -gt 0
        $facts.macPartnerReporting = @($partners | Where-Object { & $isOk $_ }).Count -gt 0
        $facts.macPartners = @($partners | ForEach-Object { $_.name })
        $facts.partnerReportedMacs = $i.partnerMacs
        $problems = @($partners | Where-Object { -not (& $isOk $_) })
        $facts.macPartnerProblems = $problems.Count
        $affected.macPartnerProblems = @($problems | ForEach-Object { [ordered]@{ name = $_.name; detail = "$($_.kind), state $(if ($_.state) { $_.state } else { 'unknown' }), $(if ($null -ne $_.days) { "last heartbeat $($_.days) days ago" } else { 'no heartbeat recorded' })" } })
        if ($facts.macPartnerExpected -and $partners.Count -eq 0) { $facts.macPartnerProblems = 1; $affected.macPartnerProblems = @([ordered]@{ name = $(if ($vendor -and $vendor -ne 'none') { $vendor } else { 'Mac MDM' }); detail = 'no partner connected in Intune for macOS' }) }
        if ($haveEntra) {
            if ($facts.macPartnerExpected -and $macs.inUse -eq 0) { $notEvaluated['DEV-023'] = 'No Macs have signed in to Entra recently, so there is no compliance to read.' }
            else { $facts.macEntraCompliantPct = $(if ($macs.inUse -gt 0) { & $pct $macs.compliant $macs.inUse } else { 100 }); $facts.macsInEntra = $macs.inUse; $facts.macsCompliantInEntra = $macs.compliant; $affected.macsNotCompliantInEntra = @($macsNotCompliant); $affectedCounts.macsNotCompliantInEntra = $macs.inUse - $macs.compliant }
        }
        else { $notEvaluated['DEV-023'] = '08-entra-devices.json was not collected (the Entra collector).' }
    }

    # DEV-025: multi-admin approval. With it, a wipe, a script or a policy change one admin starts waits for a
    # second admin; without it one stolen admin session reaches every device at once.
    $approval = & $load '09-intune-approval-policies'
    if ($null -eq $approval) { & $missing @('DEV-025') '09-intune-approval-policies' }
    else {
        $approvalList = @($approval | Where-Object { $_ })
        $facts.multiAdminApprovalPolicies = $approvalList.Count
        # A policy asks nobody until it names an approver group (Zero Trust 51015). With none known to name one, a policy
        # that does not say (one collected before each was read on its own) could be the one.
        $withApprovers = @($approvalList | Where-Object { (Get-PostureNumber $_ 'ApproverGroupCount') -gt 0 }).Count
        $facts.multiAdminApprovalWithApprovers = $(if ($withApprovers -gt 0 -or @($approvalList | Where-Object { $null -eq (Get-PostureNumber $_ 'ApproverGroupCount') }).Count -eq 0) { $withApprovers } else { $null })
        $facts.multiAdminApprovalCovers = (@($approvalList | ForEach-Object { [string](Get-PostureValue $_ 'PolicyType') } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
    }
    # DEV-047 (Maester's MT.1103): each group that holds an Intune role is protected: it can hold a role, or it is in a
    # restricted management administrative unit (Get-PostureGroupProtection: yes, no or not known). Maester passes over
    # a group that is gone, and so does this. Whether Maester's read, beta without $select, carries isManagementRestricted
    # is as open as for CA-039 (verify).
    $roleGroups = & $load '09-intune-role-groups'
    if ($null -eq $roleGroups) { & $missing @('DEV-047') '09-intune-role-groups' }
    else {
        $openGroups = [System.Collections.Generic.List[object]]::new(); $unknownGroups = 0
        foreach ($g in @($roleGroups | Where-Object { $_ })) {
            $state = Get-PostureGroupProtection -Row $g
            if ($state -eq 'unknown') { $unknownGroups++ }
            elseif ($state -eq 'open') { $openGroups.Add([ordered]@{ name = $(if ([string](Get-PostureValue $g 'DisplayName')) { [string](Get-PostureValue $g 'DisplayName') } else { [string](Get-PostureValue $g 'Id') }); detail = "neither role-assignable nor management-restricted; holds $([string](Get-PostureValue $g 'Roles'))" }) }
        }
        $facts.intuneRoleGroupsUnprotected = $openGroups.Count
        $affected.intuneRoleGroupsUnprotected = @($openGroups | Sort-Object { $_.name })
        if ($unknownGroups -gt 0) {
            $said = "whether $(Format-PostureCount $unknownGroups 'group that holds an Intune role is' 'groups that hold an Intune role are') protected is not known, as 09-intune-role-groups.json does not say"
            $partialOf['DEV-047'] = @{ note = "Judged on the groups that were read; $said."; noAnswer = "No group that was read is unprotected, but $said. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        }
    }

    # DEV-026: Intune's own role assignments. One that gives a role that can change things over every device and
    # every user is listed; a read-only role is not. No assignment at all (the Entra roles are used) passes.
    $intuneRoles = & $load '09-intune-role-assignments'
    if ($null -eq $intuneRoles) { & $missing @('DEV-026') '09-intune-role-assignments' }
    else {
        $roleList = @($intuneRoles | Where-Object { $_ })
        $orgWide = @($roleList | Where-Object { [string](Get-PostureValue $_ 'ScopeType') -in 'allDevices', 'allLicensedUsers', 'allDevicesAndLicensedUsers' -and [string](Get-PostureValue $_ 'RoleName') -notmatch '(?i)read.?only' })
        $facts.intuneRoleAssignments = $roleList.Count
        # An assignment that does not say its scope or its role could be one over everything.
        # A scope type Intune does not document (resourceScope, allDevices, allLicensedUsers, allDevicesAndLicensedUsers)
        # could be one over everything.
        $scopeOdd = @($roleList | Where-Object { (Test-PostureRowValue @($_) 'ScopeType') -and [string](Get-PostureValue $_ 'ScopeType') -notin 'resourceScope', 'allDevices', 'allLicensedUsers', 'allDevicesAndLicensedUsers' })
        $facts.intuneRolesOrgWide = $(if ($scopeOdd.Count -eq 0 -and (Test-PostureRowValue $roleList 'ScopeType', 'RoleName')) { $orgWide.Count } else { $null })
        $tags = & $load '09-intune-scope-tags'
        $facts.intuneScopeTags = $(if ($null -ne $tags) { @($tags | Where-Object { $_ -and (Get-PostureValue $_ 'IsBuiltIn') -ne $true }).Count } else { $null })
        $scopeWords = @{ allDevices = 'every device'; allLicensedUsers = 'every user'; allDevicesAndLicensedUsers = 'every device and every user' }
        $affected.intuneRolesOrgWide = @($orgWide | ForEach-Object { [ordered]@{ name = "$([string](Get-PostureValue $_ 'DisplayName')) ($([string](Get-PostureValue $_ 'RoleName')))"; detail = "over $($scopeWords[[string](Get-PostureValue $_ 'ScopeType')]); $(Format-PostureCount ([int](Get-PostureValue $_ 'MemberGroups')) 'member group' 'member groups')" } })
    }

    # DEV-024: the on-premises certificate connectors (SCEP through NDES, PKCS). One Intune calls inactive, or one
    # that has not been heard from in days, issues no certificates. A tenant with none has nothing to lose here.
    $connectors = & $load '09-certificate-connectors'
    if ($null -eq $connectors) { & $missing @('DEV-024') '09-certificate-connectors' }
    else {
        $connectorList = @($connectors | Where-Object { $_ })
        # How long each had been silent when the list was read (the collector's own count), so a report built
        # later says the same thing.
        $silent = @($connectorList | Where-Object {
                $days = Get-PostureValue $_ 'DaysSinceLastConnection'
                [string](Get-PostureValue $_ 'State') -eq 'inactive' -or $null -eq $days -or "$days" -eq '' -or [int]$days -gt [int]$t.maxConnectorSilentDays
            })
        $facts.certificateConnectors = $connectorList.Count
        # The collector writes DaysSinceLastConnection empty for a connector never heard from; a row without it, or
        # without its state, cannot say.
        $facts.certificateConnectorsSilent = $(if ((Test-PostureRowValue $connectorList 'State') -and (Test-PostureRowPresent $connectorList 'DaysSinceLastConnection')) { $silent.Count } else { $null })
        $affected.certificateConnectorsSilent = @($silent | ForEach-Object {
                $heard = ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'LastConnectionDateTime')
                [ordered]@{ name = "$([string](Get-PostureValue $_ 'DisplayName'))$(if (Get-PostureValue $_ 'MachineName') { " on $([string](Get-PostureValue $_ 'MachineName'))" })"; detail = $(if ($heard) { "last heard from $($heard.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { 'never heard from' }) + $(if ([string](Get-PostureValue $_ 'State') -eq 'inactive') { ', inactive' } else { '' }) }
            })
    }

    # DEV-038: the managed Google Play binding, as Maester's MT.1095 reads it: bound and validated, the last app sync
    # a success, at most maxAndroidAppSyncDays before the read (the collector counts the days at the read). A tenant
    # that has not bound Android Enterprise has nothing to judge.
    $android = & $load '09-android-enterprise'
    if ($null -eq $android) { & $missing @('DEV-038') '09-android-enterprise' }
    # The collector writes NotFound on every answer, true when Intune has no managed Google Play account at all.
    elseif (-not (Test-PostureRowValue @($android) 'NotFound')) { $notEvaluated['DEV-038'] = "09-android-enterprise.json does not say whether Intune has a managed Google Play account. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
    elseif ((& $v $android 'NotFound') -eq $true -or [string](& $v $android 'BindStatus') -eq 'notBound') { $notApplicable['DEV-038'] = 'Android Enterprise is not bound to a managed Google Play account in Intune, so there is no connection to keep healthy.' }
    else {
        $bind = & $v $android 'BindStatus'; $syncStatus = & $v $android 'LastAppSyncStatus'; $days = & $v $android 'DaysSinceLastAppSync'
        $facts.androidEnterpriseBindStatus = $bind
        $facts.androidEnterpriseValidated = $(if ($null -ne $bind -and "$bind" -ne '') { [string]$bind -eq 'boundAndValidated' } else { $null })
        $facts.androidEnterpriseAppSyncSucceeded = $(if ($null -ne $syncStatus -and "$syncStatus" -ne '') { [string]$syncStatus -eq 'success' } else { $null })
        # No sync date on a binding that says its last sync succeeded is no answer, never a pass.
        $facts.androidEnterpriseDaysSinceAppSync = $(if ($null -ne $days -and "$days" -ne '') { [int]$days } else { $null })
    }

    # DEV-039: the tenant's MDM authority, which Maester's MT.1105 asks to be Intune.
    $authority = & $load '09-intune-mdm-authority'
    if ($null -eq $authority) { & $missing @('DEV-039') '09-intune-mdm-authority' }
    else { $mdm = & $v $authority 'MobileDeviceManagementAuthority'; $facts.mdmAuthority = $(if ($null -ne $mdm -and "$mdm" -ne '') { [string]$mdm } else { $null }) }

    # DEV-040: macOS LAPS on the Automated Device Enrollment profiles, as Maester's MT.1217 reads them: at least one
    # Mac profile creates a local administrator and sets a password rotation period. A profile that does not say its
    # kind could be a Mac one; a Mac profile that does not say both could be the one.
    $ade = & $load '09-apple-ade-profiles'
    if ($null -eq $ade) { & $missing @('DEV-040') '09-apple-ade-profiles' }
    else {
        $adeAll = @($ade)
        $macProfiles = @($adeAll | Where-Object { $_ -and [string](& $v $_ 'Type') -eq 'depMacOSEnrollmentProfile' })
        $rotating = @($macProfiles | Where-Object { (& $v $_ 'HasAdminAccount') -eq $true -and (& $v $_ 'HasPasswordRotation') -eq $true })
        $known = (Test-PostureRowValue $adeAll 'Type') -and (Test-PostureRowValue $macProfiles 'HasAdminAccount', 'HasPasswordRotation')
        $facts.macAdeProfiles = $(if (Test-PostureRowValue $adeAll 'Type') { $macProfiles.Count } else { $null })
        $facts.macAdeLapsProfiles = $(if ($rotating.Count -gt 0) { $rotating.Count } elseif ($known) { 0 } else { $null })
        # And at least one such profile has a device assigned to it (Zero Trust 24561): one nobody's Mac uses protects
        # none. A rotating profile whose devices were not read, or any profile that could be one, leaves no answer.
        $adeDevices = & $load '09-apple-ade-profile-devices'
        $hasDevices = { param($p) $id = [string](& $v $p 'Id'); $row = @($adeDevices | Where-Object { $_ -and $id -and [string](& $v $_ 'ProfileId') -eq $id }); if ($row.Count -gt 0) { & $v $row[0] 'HasDevices' } else { $null } }
        $inUse = @($rotating | Where-Object { (& $hasDevices $_) -eq $true })
        $facts.macAdeLapsProfilesWithDevices = $(if ($inUse.Count -gt 0) { $inUse.Count } elseif ($known -and @($rotating | Where-Object { $null -eq (& $hasDevices $_) }).Count -eq 0) { 0 } else { $null })
        if ($null -eq $adeDevices -and $rotating.Count -gt 0) {
            $step = (Get-PostureJournalState -Folder $Evidence).steps['Intune|Apple ADE profile devices']
            if ($step -and $step.attempt -eq 'failed' -and $step.attemptMessage) { $notEvaluated['DEV-040'] = "Whether a Mac is assigned to a profile that rotates the password is not known: the step 'Apple ADE profile devices' failed: $((Resolve-PostureResumeCommand -Text ([string]$step.attemptMessage) -Folder $Evidence -Stored).TrimEnd('.', ' ')). $(Get-PostureResumeCommand -Collector Intune) collects it again." }
        }
    }

    # DEV-041 to DEV-043: the tenant's device registration policy (policies/deviceRegistrationPolicy, v1.0, from the
    # Entra collector), as Maester's MT.1070, MT.1090 and MT.1091 read it: who may join a device to Entra, and whether
    # Global Administrators and the person who joins it become its local administrators. A membership is 'all',
    # 'selected' or 'none'; a kind Microsoft has not documented keeps its own name, which no pass accepts, as Maester
    # fails it. A part the policy does not carry is no answer.
    $registration = & $load '02-device-registration-policy'
    if ($null -eq $registration) { foreach ($id in 'DEV-041', 'DEV-042', 'DEV-043', 'DEV-044', 'DEV-045') { $notEvaluated[$id] = "02-device-registration-policy.json was not collected ($(Get-PostureResumeCommand -Collector Entra); check errors.txt and the scopes)." } }
    else {
        $membership = {
            param($m)
            $kind = $(if ($null -ne $m) { Get-PostureValue $m '@odata.type' })
            if ($null -eq $kind -or "$kind" -eq '') { return $null }
            switch ([string]$kind) {
                '#microsoft.graph.allDeviceRegistrationMembership' { 'all' }
                '#microsoft.graph.enumeratedDeviceRegistrationMembership' { 'selected' }
                '#microsoft.graph.noDeviceRegistrationMembership' { 'none' }
                default { [string]$kind }
            }
        }
        $facts.deviceJoinAllowed = & $membership (& $v $registration 'azureADJoin.allowedToJoin')
        $globalAdmins = & $v $registration 'azureADJoin.localAdmins.enableGlobalAdmins'
        $facts.deviceJoinGlobalAdminsLocalAdmin = $(if ($globalAdmins -is [bool]) { $globalAdmins } else { $null })
        $facts.deviceJoinRegisteringUserLocalAdmin = & $membership (& $v $registration 'azureADJoin.localAdmins.registeringUsers')
        # DEV-044 (Zero Trust 21837) and DEV-045 (21953), from the same policy. The limit is a number on every tenant:
        # Microsoft's default is 50, and Unlimited is a number far above any limit (verify). Microsoft's test takes a
        # policy that does not say for a pass; here it is no answer.
        $facts.deviceLimitPerUser = Get-PostureNumber $registration 'userDeviceQuota'
        $entraLaps = & $v $registration 'localAdminPassword.isEnabled'
        $facts.entraLapsEnabled = $(if ($entraLaps -is [bool]) { $entraLaps } else { $null })
    }

    # DEV-046 (Zero Trust 24546): Windows automatic enrolment reaches someone. Microsoft's test reads the policy by the
    # name Microsoft Intune, which is Microsoft's own application and cannot be renamed (verify), and fails one that
    # applies to nobody or is not there. A scope of a kind Microsoft has not documented does not pass.
    $mdm = & $load '02-mdm-policies'
    if ($null -eq $mdm) { $notEvaluated['DEV-046'] = "02-mdm-policies.json was not collected ($(Get-PostureResumeCommand -Collector Entra); check errors.txt and the scopes). A scheduled run's identity cannot read it: Microsoft documents it for a signed-in person only." }
    else {
        $mdmRows = @($mdm | Where-Object { $_ })
        $intune = @($mdmRows | Where-Object { [string](& $v $_ 'DisplayName') -eq 'Microsoft Intune' })
        $facts.automaticEnrolmentScope = $(
            if ($intune.Count -gt 0) { if (Test-PostureRowValue $intune 'AppliesTo') { [string](& $v $intune[0] 'AppliesTo') } else { $null } }
            elseif (Test-PostureRowValue $mdmRows 'DisplayName') { 'none' } else { $null })
    }

    # DEV-048 (Maester MT.1100): an Intune diagnostic setting, read by the Azure collector, that sends the audit log
    # somewhere. A log that is on and does not name its category could be any.
    $intuneDiag = & $load 'az-24-intune-diagnostic-settings'
    if ($null -eq $intuneDiag) { $notEvaluated['DEV-048'] = "az-24-intune-diagnostic-settings.json was not collected (the Azure collector reads it; $(Get-PostureResumeCommand -Collector Azure))." }
    else {
        $diagRows = @($intuneDiag | Where-Object { $_ })
        $facts.intuneAuditLogExported = $(
            if (@($diagRows | Where-Object { @(& $v $_ 'Categories') -contains 'AuditLogs' }).Count -gt 0) { $true }
            elseif ((Test-PostureRowValue $diagRows 'Categories') -and @($diagRows | Where-Object { @(& $v $_ 'Categories' | Where-Object { -not [string]$_ }).Count -gt 0 }).Count -eq 0) { $false } else { $null })
    }

    return @{ alternatives = $catalogAlternatives; available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; causes = $causes; notApplicable = $notApplicable; reasons = $reasons; partial = $partialOf; evidence = @('08-entra-devices.json', '09-intune-managed-devices.json', '09-intune-config-profiles-settings-catalog.json') }
}
