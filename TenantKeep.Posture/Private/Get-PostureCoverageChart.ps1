# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The numbers behind the charts on Intune coverage, Defender plans, data protection, what lapses next and the public
# references. As in Get-PostureAccessChart.ps1: each returns a chart, or why there is none; counts and states, with the
# tenant's own names in named fields only, so ConvertTo-PostureRedactedReport hides them by field.

function Get-PostureIntuneCoverageChart {
    <#
    .SYNOPSIS
        For each platform in the fleet: how many devices, how many are compliant, and whether there is a compliance
        policy, a device risk level, enterprise Wi-Fi, update policies and a block on personal enrolment.
    .DESCRIPTION
        Every answer is a fact a check already worked out (DEV-009, DEV-015, DEV-016, DEV-028 to DEV-035, EP-014); a
        fact with no value is a cell nobody read. The device counts are 09-intune-summary-compliance's, which cannot
        split Android into work profile and fully managed, so that count is on one Android row. A platform with no
        device, and not in the profile, is not used. A cell no check judges is blank.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [System.Collections.IDictionary] $DeviceFact = @{},
        [System.Collections.IDictionary] $EndpointFact = @{},
        [System.Collections.IDictionary] $OrgProfile = @{}
    )

    $ErrorActionPreference = 'Stop'
    $summary = Read-PostureEvidenceFile -Folder $Evidence -Name '09-intune-summary-compliance'
    $facts = 'windowsCompliancePolicyAssigned', 'macCompliancePolicyAssigned', 'iosCompliancePolicyAssigned', 'iosEnterpriseWifiAssigned', 'personalEnrollmentClosed'
    if ($null -eq $summary -and @($facts | Where-Object { $DeviceFact.Contains($_) }).Count -eq 0) { return @{ chart = $null; missing = (Get-PostureNotCollected -Evidence $Evidence -File '09-intune-summary-compliance', '09-intune-compliance-policies' -Collector 'the Intune collector') } }
    $known = 'compliant', 'noncompliant', 'inGracePeriod', 'conflict', 'error'
    $family = { param([string] $Name) switch -Regex ($Name) { '^(?i)windows' { 'Windows'; break } '^(?i)mac' { 'macOS'; break } '^(?i)(ios|ipados)' { 'iOS'; break } '^(?i)(android|aosp)' { 'Android'; break } '^(?i)(linux|ubuntu)' { 'Linux'; break } default { '' } } }
    $count = @{}
    foreach ($r in @($summary | Where-Object { $_ })) {
        $os, $state = ([string](Get-PostureValue $r 'Name')) -split ',\s*', 2
        $p = & $family $os; if (-not $p) { continue }
        if (-not $count.ContainsKey($p)) { $count[$p] = @{ all = 0.0; known = 0.0; compliant = 0.0; unread = $false } }
        $n = Get-PostureNumber $r 'Count'
        if ($null -eq $n) { $count[$p].unread = $true; continue }
        $count[$p].all += $n
        if ($state -in $known) { $count[$p].known += $n }
        if ($state -eq 'compliant') { $count[$p].compliant += $n }
    }
    $platforms = @($OrgProfile['platforms'] | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    # No device is an answer only where the counts were read.
    $unused = { param([string] $Platform) $null -ne $summary -and -not $count.ContainsKey($Platform) -and $Platform.ToLowerInvariant() -notin $platforms }
    $cell = { param([string] $State, [string] $Text, [string] $Check) @{ state = $State; text = $Text; check = $Check } }
    $yesNo = { param([string] $Fact, [string] $Yes, [string] $No, [string] $Check) $x = Get-PostureFlag $DeviceFact $Fact; if ($x -eq $true) { & $cell 'on' $Yes $Check } elseif ($x -eq $false) { & $cell 'off' $No $Check } else { & $cell 'unread' '' $Check } }
    $blank = & $cell 'blank'
    $riskMap = $(if ($DeviceFact.Contains('complianceRiskByPlatform')) { $DeviceFact['complianceRiskByPlatform'] } else { $null })
    $risk = {
        param([string] $Platform, [object] $Policy)
        $answer = $(if ($riskMap -is [System.Collections.IDictionary] -and $riskMap.Contains($Platform)) { [string]$riskMap[$Platform] } else { '' })
        if ($answer -eq 'yes') { & $cell 'on' 'Clear or Low' 'DEV-015' } elseif ($answer -eq 'no') { & $cell 'off' 'Not asked' 'DEV-015' } elseif ($answer -eq '' -and $Policy -eq $false) { & $cell 'off' 'No policy' 'DEV-015' } else { & $cell 'unread' '' 'DEV-015' }
    }
    $byod = [string]$OrgProfile['byod']
    $closedMap = $(if ($DeviceFact.Contains('personalEnrollmentClosed')) { $DeviceFact['personalEnrollmentClosed'] } else { $null })
    $enrol = {
        param([string] $Key)
        $closed = $(if ($closedMap -is [System.Collections.IDictionary]) { Get-PostureFlag $closedMap $Key } else { $null })
        $check = $(if ($Key -eq 'windows') { 'DEV-009' } else { 'DEV-016' })
        if ($closed -eq $true) { & $cell 'on' 'Personal blocked' $check }
        elseif ($closed -eq $false) { if ($Key -ne 'windows' -and $byod -eq 'mdm') { & $cell 'none' 'Personal allowed by the profile' $check } else { & $cell 'off' 'Personal open' $check } }
        else { & $cell 'unread' '' $check }
    }
    # The compliance policy (DEV-028 to DEV-032) and update cells (EP-014) count a policy assigned on its Assignments
    # alone, not by Get-PostureIntuneReach as the settings catalog checks do: Microsoft documents assigning compliance
    # policies, update rings and feature update profiles to groups only (learn.microsoft.com create-compliance-policy,
    # ms.date 2026-07-02, and windows-10-update-rings, ms.date 2026-11-11, read 2026-12-08), and a Configuration Manager
    # collection as the target only of the endpoint security profiles for tenant attached devices (tenant-attach
    # endpoint-security-get-started). Graph's assignment schema accepts configurationManagerCollectionAssignmentTarget
    # for any policy; whether Intune would take one on a compliance policy or an update ring is (verify).
    $rings = Get-PostureNumber $EndpointFact 'updateRingsAssigned'; $feature = Get-PostureFlag $EndpointFact 'featureUpdateProfileAssigned'
    $updates = $(
        if ($null -eq $rings -or $null -eq $feature) { & $cell 'unread' '' 'EP-014' }
        elseif ($rings -gt 0 -and $feature) { & $cell 'on' 'Rings and releases' 'EP-014' }
        elseif ($rings -gt 0) { & $cell 'partly' 'Rings only' 'EP-014' }
        elseif ($feature) { & $cell 'partly' 'Releases only' 'EP-014' }
        else { & $cell 'off' 'None' 'EP-014' }
    )
    $counted = {
        param([string] $Platform)
        $x = $(if ($count.ContainsKey($Platform)) { $count[$Platform] } elseif ($null -ne $summary) { @{ all = 0.0; known = 0.0; compliant = 0.0; unread = $false } } else { $null })
        if ($null -eq $x -or $x.unread) { return @{ Devices = @{ state = 'plain'; text = $null }; Compliance = & $cell 'unread' } }
        $bar = $(
            if ($x.all -eq 0) { $blank }
            elseif ($x.known -eq 0) { @{ state = 'plain'; text = $null } }
            else { @{ state = 'bar'; text = "$([Math]::Round(100 * $x.compliant / $x.known))% of $('{0:N0}' -f $x.known)"; segment = @(@{ label = 'Compliant'; value = $x.compliant; tone = 'ok' }, @{ label = 'Not compliant, in grace or in error'; value = $x.known - $x.compliant; tone = 'err' }, @{ label = 'Not known'; value = $x.all - $x.known; tone = 'unk' }) } }
        )
        @{ Devices = @{ state = 'plain'; text = ('{0:N0}' -f $x.all) }; Compliance = $bar }
    }
    $notUsed = & $cell 'none' 'Not used'
    $plan = @(
        @{ label = 'Windows'; of = 'Windows'; count = $true; policy = @('windowsCompliancePolicyAssigned', 'DEV-028'); wifi = $null; updates = $updates; enrol = 'windows' }
        @{ label = 'macOS'; of = 'macOS'; count = $true; policy = @('macCompliancePolicyAssigned', 'DEV-029'); wifi = @('macEnterpriseWifiAssigned', 'DEV-035'); updates = $blank; enrol = 'macOS' }
        @{ label = 'iOS and iPadOS'; of = 'iOS'; count = $true; policy = @('iosCompliancePolicyAssigned', 'DEV-030'); wifi = @('iosEnterpriseWifiAssigned', 'DEV-033'); updates = $blank; enrol = 'iOS' }
        @{ label = 'Android'; of = 'Android'; count = $true; policy = $null; wifi = $null; updates = $blank; enrol = 'android' }
        @{ label = 'Android work profile'; of = 'Android'; count = $false; policy = @('androidWorkProfileCompliancePolicyAssigned', 'DEV-032'); wifi = $null; updates = $blank; enrol = 'androidForWork' }
        @{ label = 'Android fully managed'; of = 'Android'; count = $false; policy = @('androidFullyManagedCompliancePolicyAssigned', 'DEV-031'); wifi = @('androidEnterpriseWifiAssigned', 'DEV-034'); updates = $blank; enrol = $null }
    )
    $partner = $(if ((Get-PostureFlag $DeviceFact 'macPartnerExpected') -eq $true) { $names = @($DeviceFact['macPartners'] | Where-Object { $_ }); if ($names.Count) { $names -join ', ' } else { 'A partner MDM' } } else { '' })
    $rows = @(foreach ($p in $plan) {
            $cells = [ordered]@{ Devices = $blank; Compliance = $blank; Policy = $blank; Risk = $blank; WiFi = $blank; Updates = $blank; Enrolment = $blank }
            $have = & $counted $p.of
            if ($p.count) { $cells.Devices = $have.Devices; $cells.Compliance = $have.Compliance }
            $out = & $unused $p.of
            if ($p.policy) { $cells.Policy = $(if ($out) { $notUsed } else { & $yesNo $p.policy[0] 'Assigned' 'None' $p.policy[1] }) }
            # Device risk is one answer for Android, kept on its heading row, and is off where no policy asks for it.
            if ($p.count) {
                $policyFlag = $(if ($p.policy) { Get-PostureFlag $DeviceFact $p.policy[0] } else { $null })
                if ($p.of -eq 'Android' -and (Get-PostureFlag $DeviceFact 'androidWorkProfileCompliancePolicyAssigned') -eq $false -and (Get-PostureFlag $DeviceFact 'androidFullyManagedCompliancePolicyAssigned') -eq $false) { $policyFlag = $false }
                $cells.Risk = $(if ($out) { $notUsed } else { & $risk $p.of $policyFlag })
            }
            if ($p.wifi) { $cells.WiFi = $(if ($out) { $notUsed } else { & $yesNo $p.wifi[0] 'Enterprise' 'None' $p.wifi[1] }) }
            $cells.Updates = $(if ($out -and $p.updates.state -ne 'blank') { $notUsed } else { $p.updates })
            if ($p.enrol) { $cells.Enrolment = $(if ($out) { $notUsed } else { & $enrol $p.enrol }) }
            # Macs a partner manages: what Intune does not have there is not a gap.
            if ($p.of -eq 'macOS' -and $partner -and -not $out) { foreach ($k in 'Policy', 'Risk', 'WiFi', 'Enrolment') { if ($cells[$k].state -notin 'on', 'blank') { $cells[$k] = & $cell 'none' $partner } } }
            [ordered]@{ label = $p.label; cells = $cells }
        })
    if ($count.ContainsKey('Linux')) { $have = & $counted 'Linux'; $rows += [ordered]@{ label = 'Linux'; cells = [ordered]@{ Devices = $have.Devices; Compliance = $have.Compliance; Policy = $blank; Risk = $blank; WiFi = $blank; Updates = $blank; Enrolment = $blank } } }
    $gap = @($rows | Where-Object { $x = $_; @('Policy', 'Risk', 'WiFi', 'Updates', 'Enrolment' | Where-Object { $x.cells[$_].state -eq 'off' }).Count }).Count
    $dark = @($rows | ForEach-Object { $x = $_; 'Policy', 'Risk', 'WiFi', 'Updates', 'Enrolment' | Where-Object { $x.cells[$_].state -eq 'unread' } }).Count
    $takeaway = "$gap of $($rows.Count) rows lack a policy somewhere.$(if ($dark) { " $dark cell$(if ($dark -ne 1) { 's' }) could not be read." }) An empty cell is one no check judges."
    return @{ missing = $null; chart = [ordered]@{ rows = $rows; takeaway = $takeaway } }
}

function Get-PostureAppProtectionChart {
    <#
    .SYNOPSIS
        iOS against Android for the app protection checks (EP-058 to EP-066): the PIN, data protection, conditional
        launch, the device threat level, the mobile threat defense connector, and on Android Google's Play Integrity
        check.
    .DESCRIPTION
        Every cell is a fact the endpoint provider already worked out for its check; a fact with no value is a cell
        nobody read, never off. EP-061 and EP-065 each judge two facts, the threat level and the connector, so they
        have a cell for each. -CheckStatus holds the answer of each check where the report model has it: a cell whose
        check has no answer (notEvaluated) is not read whatever its fact says, one whose check does not apply is
        blank, and one whose check another product covers (coveredBy) is none unless its fact holds, so the takeaway
        counts it neither short nor unread. A platform the profile does not name is left out, as its checks do not apply; a profile that names no
        platforms leaves every cell unread, as the provider then gives these checks no answer. Counts and states only.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [System.Collections.IDictionary] $EndpointFact = @{},
        [System.Collections.IDictionary] $OrgProfile = @{},
        [System.Collections.IDictionary] $CheckStatus = @{}
    )

    $ErrorActionPreference = 'Stop'
    $plan = @(
        @{ label = 'iOS'; key = 'ios'; cells = [ordered]@{ Pin = @('appProtectionPinIos', 'EP-058'); Data = @('appProtectionDataIos', 'EP-059'); Launch = @('appProtectionLaunchIos', 'EP-060'); Threat = @('appProtectionThreatIos', 'EP-061'); Mtd = @('mtdConnectorIos', 'EP-061'); PlayIntegrity = $null } }
        @{ label = 'Android'; key = 'android'; cells = [ordered]@{ Pin = @('appProtectionPinAndroid', 'EP-062'); Data = @('appProtectionDataAndroid', 'EP-063'); Launch = @('appProtectionLaunchAndroid', 'EP-064'); Threat = @('appProtectionThreatAndroid', 'EP-065'); Mtd = @('mtdConnectorAndroid', 'EP-065'); PlayIntegrity = @('appProtectionPlayIntegrity', 'EP-066') } }
    )
    # The connector facts are set whenever the provider runs; only a fact of the policies themselves means they were read.
    $policyFacts = @($plan | ForEach-Object { $c = $_.cells; @($c.get_Keys() | Where-Object { $_ -ne 'Mtd' -and $c[$_] } | ForEach-Object { $c[$_][0] }) })
    if (@($policyFacts | Where-Object { $EndpointFact.Contains($_) }).Count -eq 0) {
        $why = Get-PostureNotCollected -Evidence $Evidence -File '09-intune-app-protection-settings', '09-intune-app-protection-threat', '09-intune-app-protection-device-conditions' -Collector 'the Intune collector'
        return @{ chart = $null; missing = $(if ($why) { $why } else { 'the app protection checks have no answer in this run; Run Health and the checks say why.' }) }
    }
    $platforms = @($OrgProfile['platforms'] | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $words = @{ Mtd = @('Connected', 'None connected') }
    $rows = @(foreach ($p in $plan) {
            # As the engine reads applicableWhen: a profile that names platforms, but not this one, makes its checks not apply.
            if ($platforms.Count -and $p.key -notin $platforms) { continue }
            $cells = [ordered]@{}
            foreach ($col in @($p.cells.get_Keys())) {
                $spec = $p.cells[$col]
                if (-not $spec) { $cells[$col] = @{ state = 'blank' }; continue }
                $check = $spec[1]
                $status = $(if ($CheckStatus.Contains($check)) { [string]$CheckStatus[$check] } else { '' })
                $said = $(if ($words.ContainsKey($col)) { $words[$col] } else { @('Met', 'Falls short') })
                $flag = Get-PostureFlag $EndpointFact $spec[0]
                $cells[$col] = $(
                    if ($status -eq 'notApplicable') { @{ state = 'blank' } }
                    # Covered by another product: neither short nor unread. What is there is still drawn as there, and
                    # Set-PostureChartCovered names the product on the rest.
                    elseif ($status -eq 'coveredBy' -and -not ($flag -eq $true -and $platforms.Count)) { @{ state = 'none'; text = 'Covered by another product'; check = $check } }
                    elseif ($status -eq 'notEvaluated' -or $platforms.Count -eq 0 -or $null -eq $flag) { @{ state = 'unread'; text = ''; check = $check } }
                    elseif ($flag) { @{ state = 'on'; text = $said[0]; check = $check } }
                    else { @{ state = 'off'; text = $said[1]; check = $check } }
                )
            }
            # A row whose every check does not apply is judged by nobody.
            if (@($cells.get_Values() | Where-Object { $_.state -ne 'blank' }).Count -eq 0) { continue }
            [ordered]@{ label = $p.label; cells = $cells }
        })
    # Neither phone platform in use: nothing waits to be collected, so the chart is not named among those not drawn.
    if ($rows.Count -eq 0) { return @{ chart = $null; missing = $null } }
    $states = @($rows | ForEach-Object { $_.cells.get_Values() | ForEach-Object { $_.state } })
    $judged = @($states | Where-Object { $_ -in 'on', 'off' }).Count
    $short = @($states | Where-Object { $_ -eq 'off' }).Count
    $dark = @($states | Where-Object { $_ -eq 'unread' }).Count
    $takeaway = "$short of $judged judged cell$(if ($judged -ne 1) { 's' }) fall short.$(if ($dark) { " Read in part: $dark cell$(if ($dark -ne 1) { 's were' } else { ' was' }) not read." })"
    return @{ missing = $null; chart = [ordered]@{ rows = $rows; takeaway = $takeaway } }
}

function Get-PostureDefenderPlanTally {
    <#
    .SYNOPSIS
        For each Defender for Cloud plan, in how many enabled subscriptions it is on, off with something to protect, off
        with nothing to protect, or not read, and the ten subscriptions with the most gaps.
    .DESCRIPTION
        From what the Azure provider already holds for AZ-003, AZ-051 and AZ-052, so no list is read twice. A
        subscription that was not read in detail is not read for every plan. A row without its tier is not read. In a
        list where every row says its subscription and plan, a plan with no row is off, as AZ-003 reads it. A plan that
        is off is a gap only where the resources it protects were seen; whether there are any is not read when the
        resource list was not, or when a row of it does not say whose it is.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Subscription,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Read,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $All,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Tier,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Type,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $PlanType,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $AiCount,
        [System.Collections.IDictionary] $AiKind,
        [bool] $PlanKnown,
        [bool] $TypeKnown,
        [bool] $AiKnown,
        [Parameter(Mandatory)] [scriptblock] $Label
    )

    $ErrorActionPreference = 'Stop'
    $readIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in $Read) { $null = $readIds.Add([string](Get-PostureValue $x 'SubscriptionId')) }
    $plans = [ordered]@{}
    foreach ($p in @($PlanType.get_Keys()) + @('Arm', 'CloudPosture', 'AI')) { $plans[$p] = [ordered]@{ plan = $p; on = 0; gap = 0; none = 0; unread = 0 } }
    $worst = [System.Collections.Generic.List[object]]::new()
    foreach ($sub in $Subscription) {
        $id = [string](Get-PostureValue $sub 'SubscriptionId'); $mine = [System.Collections.Generic.List[string]]::new()
        foreach ($p in @($plans.get_Keys())) {
            $row = $plans[$p]
            if (-not $readIds.Contains($id)) { $row.unread++; continue }
            $tiers = @($(if ($Tier.Contains("$id|$p")) { $Tier["$id|$p"] }))
            if ($tiers -contains 'Standard') { $row.on++; continue }
            if (@($tiers | Where-Object { -not $_ }).Count -gt 0 -or ($tiers.Count -eq 0 -and -not $PlanKnown)) { $row.unread++; continue }
            if ($p -in 'Arm', 'CloudPosture') { $row.gap++; $mine.Add($p); continue }
            $there = $(if ($p -eq 'AI') { $AiCount.Contains($id) } else { $Type.Contains($id) -and $Type[$id].Contains([string]$PlanType[$p]) })
            if ($there) { $row.gap++; $mine.Add($p) }
            elseif ($(if ($p -eq 'AI') { $AiKnown } else { $TypeKnown })) { $row.none++ }
            else { $row.unread++ }
        }
        if ($mine.Count) { $worst.Add([ordered]@{ name = [string](& $Label $id); gaps = $mine.Count; plans = $mine.ToArray() }) }
    }
    return [ordered]@{
        subscriptions = $Subscription.Count; read = $Read.Count; notEnabled = $All.Count - $Subscription.Count
        rows = @($plans.get_Values()); withGap = $worst.Count
        worst = @($worst | Sort-Object { - $_.gaps }, { $_.name } | Select-Object -First 10)
        aiKinds = $AiKind
    }
}

function Get-PostureDefenderPlanChart {
    <#
    .SYNOPSIS
        Defender for Cloud plans against what they should protect, from the Azure facts (Get-PostureDefenderPlanTally).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence, [System.Collections.IDictionary] $AzureFact = @{})

    $t = $(if ($AzureFact.Contains('defenderPlanTally')) { $AzureFact['defenderPlanTally'] } else { $null })
    if ($null -eq $t) {
        $why = Get-PostureNotCollected -Evidence $Evidence -File 'az-01-subscriptions', 'az-02-defender-pricings' -Collector 'the Azure collector'
        return @{ chart = $null; missing = $(if ($why) { $why } else { 'the Azure checks have no answer in this run; Run Health and the checks say why.' }) }
    }
    if ([int]$t.subscriptions -eq 0) { return @{ chart = $null; missing = 'no enabled subscription was read.' } }
    $name = @{ VirtualMachines = 'Servers'; StorageAccounts = 'Storage'; KeyVaults = 'Key Vault'; SqlServers = 'SQL servers'; Containers = 'Containers'; AppServices = 'App Service'; Api = 'APIs'; Arm = 'Resource Manager'; CloudPosture = 'CSPM'; AI = 'AI services' }
    $check = @{ Arm = 'AZ-003'; CloudPosture = 'AZ-051'; AI = 'AZ-052' }
    $kinds = $(if ($t.aiKinds -is [System.Collections.IDictionary] -and @($t.aiKinds.get_Keys()).Count) { @(@($t.aiKinds.get_Keys()) | Sort-Object | ForEach-Object { "$_ $(if ($null -eq $t.aiKinds[$_]) { 'not counted' } else { $t.aiKinds[$_] })$(if ($_ -notin 'OpenAI', 'AIServices') { ' not asked for' })" }) -join ', ' } else { '' })
    $rows = @($t.rows | ForEach-Object {
            [ordered]@{
                plan    = $_.plan; check = $(if ($check.ContainsKey($_.plan)) { $check[$_.plan] } else { 'AZ-003' }); gap = $_.gap
                label   = $name[$_.plan] + $(if ($_.plan -eq 'AI' -and $kinds) { " ($kinds)" } else { '' })
                segment = @([ordered]@{ label = 'On'; value = $_.on; tone = 'ok' }, [ordered]@{ label = 'Off with something to protect'; value = $_.gap; tone = 'err' }, [ordered]@{ label = 'Off, nothing to protect'; value = $_.none; tone = 'na' }, [ordered]@{ label = 'Not read'; value = $_.unread; tone = 'unk' })
            }
        })
    $gaps = [int](@($t.rows | ForEach-Object { $_.gap }) | Measure-Object -Sum).Sum
    $left = [int]$t.subscriptions - [int]$t.read
    $s = { param([int] $n, [string] $One, [string] $Many) if ($n -eq 1) { $One } else { $Many } }
    $takeaway = "$gaps gap$(& $s $gaps '' 's') in $($t.withGap) subscription$(& $s ([int]$t.withGap) '' 's'): a plan that is off where there is something for it to protect.$(if ($left) { " $left of $($t.subscriptions) enabled subscriptions $(& $s $left 'was' 'were') not read in detail, so there may be more." })"
    $note = "Servers is on at either of its plans.$(if ($t.notEnabled) { " $($t.notEnabled) subscription$(& $s ([int]$t.notEnabled) ' is' 's are') not Enabled, and the plans of such a subscription are not read." })"
    return @{ missing = $null; chart = [ordered]@{ rows = $rows; worst = @($t.worst | ForEach-Object { [ordered]@{ name = $_.name; gaps = $_.gaps; plans = (@($_.plans | ForEach-Object { $name[$_] }) -join ', ') } }); withGap = $t.withGap; takeaway = $takeaway; note = $note } }
}

function Get-PostureDataProtectionChart {
    <#
    .SYNOPSIS
        For Exchange, SharePoint, OneDrive, Teams and devices: whether DLP, automatic labelling and retention are
        enforced, only simulated, or absent.
    .DESCRIPTION
        A policy covers a workload when its location field for it is not empty, or its Workload names it, as PV-005
        reads it. It covers all of it only when the location is All; otherwise the cell says some. A location that is
        not there, on a policy whose Workload does not name it, is not read. How Purview returns a location (a list of
        names, the word All, or objects with a Name) is (verify) on a live tenant.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence, [string[]] $PartName = @())

    $ErrorActionPreference = 'Stop'
    $workload = [ordered]@{
        Exchange = @{ dlp = @('ExchangeLocation'); label = @('ExchangeLocation'); keep = @('ExchangeLocation'); names = @('Exchange') }
        SharePoint = @{ dlp = @('SharePointLocation'); label = @('SharePointLocation'); keep = @('SharePointLocation'); names = @('SharePoint') }
        OneDrive = @{ dlp = @('OneDriveLocation'); label = @('OneDriveLocation'); keep = @('OneDriveLocation'); names = @('OneDriveForBusiness', 'OneDrive') }
        Teams = @{ dlp = @('TeamsLocation'); label = @(); keep = @('TeamsChatLocation', 'TeamsChannelLocation'); names = @('Teams') }
        Devices = @{ dlp = @('EndpointDlpLocation'); label = @(); keep = @(); names = @('EndpointDevices') }
    }
    $control = [ordered]@{
        DLP           = @{ file = 'pv-02-dlp-policies'; key = 'dlp'; check = 'PV-005' }
        AutoLabelling = @{ file = 'pv-01-autolabel-policies'; key = 'label'; check = 'PV-003' }
        Retention     = @{ file = 'pv-03-retention-policies'; key = 'keep'; check = 'PV-006' }
    }
    $doc = @{}
    foreach ($k in @($control.get_Keys())) { $doc[$k] = Read-PostureEvidenceFile -Folder $Evidence -Name $control[$k].file }
    if ($null -eq $doc.DLP -and $null -eq $doc.AutoLabelling -and $null -eq $doc.Retention) { return @{ chart = $null; missing = (Get-PostureNotCollected -Evidence $Evidence -File 'pv-02-dlp-policies', 'pv-01-autolabel-policies', 'pv-03-retention-policies' -Collector 'the Purview collector') } }
    $listOf = { param($Value) @($Value | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [string](Get-PostureValue $_ 'Name') } else { ([string]$_) -split '[,;]\s*' } } | Where-Object { $_ }) }
    # One policy over one workload: all, some, none, or unread.
    $reach = {
        param($Policy, [string[]] $Fields, [string[]] $Names)
        $told = @(& $listOf (Get-PostureValue $Policy 'Workload') | Where-Object { $_.Trim() -in $Names }).Count -gt 0
        $each = @(foreach ($f in $Fields) { if (-not (Test-PostureValuePresent $Policy $f)) { 'unread' } else { $x = @(& $listOf (Get-PostureValue $Policy $f)); if ($x.Count -eq 0) { 'none' } elseif ($x -contains 'All') { 'all' } else { 'some' } } })
        if (@($each | Where-Object { $_ -ne 'all' }).Count -eq 0) { 'all' }
        elseif ($each -contains 'all' -or $each -contains 'some' -or $told) { 'some' }
        elseif ($each -contains 'unread') { 'unread' }
        else { 'none' }
    }
    $cellOf = {
        param([string] $Column, [string] $Of)
        $c = $control[$Column]; $fields = @($workload[$Of][$c.key])
        if ($fields.Count -eq 0) { return @{ state = 'none'; text = 'Does not apply'; check = '' } }
        if ($null -eq $doc[$Column]) { return @{ state = 'unread'; text = ''; check = $c.check } }
        $n = @{ all = 0; some = 0; simulated = 0; unsure = $c.file -in $PartName }
        foreach ($p in @($doc[$Column] | Where-Object { $_ })) {
            $how = & $reach $p $fields $workload[$Of].names
            if ($how -eq 'none') { continue }
            $on = Get-PostureFlag $p 'Enabled'; $mode = [string](Get-PostureValue $p 'Mode')
            if ($on -eq $false) { continue }
            if ($how -eq 'unread' -or $null -eq $on -or -not $mode) { $n.unsure = $true; continue }
            if ($mode -notmatch '(?i)^(Enable|Enforce)') { if ($mode -match '(?i)^(Test|Simulat)') { $n.simulated++ } elseif ($mode -notmatch '(?i)^Disable') { $n.unsure = $true }; continue }
            $n[$how]++
        }
        $enforced = $n.all + $n.some
        if ($n.all) { return @{ state = 'on'; text = "$enforced enforced"; check = $c.check } }
        if ($n.some) { return @{ state = 'partly'; text = "$enforced enforced, some"; check = $c.check } }
        if ($n.unsure) { return @{ state = 'unread'; text = ''; check = $c.check } }
        if ($n.simulated) { return @{ state = 'partly'; text = "$($n.simulated) simulated"; check = $c.check } }
        @{ state = 'off'; text = 'None'; check = $c.check }
    }
    $rows = @(foreach ($w in @($workload.get_Keys())) { $cells = [ordered]@{}; foreach ($k in @($control.get_Keys())) { $cells[$k] = & $cellOf $k $w }; [ordered]@{ label = $w; cells = $cells } })
    $bare = @($rows | Where-Object { $_.cells.DLP.state -eq 'off' } | ForEach-Object { $_.label }); $dim = @($rows | Where-Object { $_.cells.DLP.state -eq 'unread' } | ForEach-Object { $_.label })
    $takeaway = "$(if ($bare.Count) { "No DLP policy is enforced or simulated for $($bare -join ', ')." } elseif ($dim.Count -eq 0) { 'Every workload has a DLP policy, enforced or simulated.' })$(if ($dim.Count) { " Whether one covers $($dim -join ', ') was not read." }) Some is a policy that names a part of the workload.".Trim()
    return @{ missing = $null; chart = [ordered]@{ rows = $rows; takeaway = $takeaway } }
}

function Get-PostureLapseChart {
    <#
    .SYNOPSIS
        What expires or falls due in the next 180 days, and what is past: federation certificates, Apple's certificate
        and tokens, subscriptions, Message Center dates, and application credentials by month.
    .DESCRIPTION
        Measured from the day the evidence was collected, so a report built later says the same. An item with no date
        is listed apart, never left off. A subscription's date is its next change of state, the renewal of a paid one
        that renews by itself, so a paid one is drawn neutral and is not counted. Application credentials come from the
        collector's tallies by day (10-app-registrations-summary, 10-service-principals-summary), never from the
        lists, which have a row per application.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence, [Parameter(Mandatory)] [datetime] $AsOf, [string[]] $PartName = @())

    $ErrorActionPreference = 'Stop'
    $load = { param([string] $Name) Read-PostureEvidenceFile -Folder $Evidence -Name $Name }
    $when = { param($Value) $d = $(try { ConvertTo-PostureUtcDateTime $Value } catch { $null }); if ($d -and $d.Year -gt 1) { $d } }
    $items = [System.Collections.Generic.List[object]]::new(); $undated = [System.Collections.Generic.List[object]]::new(); $lanes = [System.Collections.Generic.List[object]]::new()
    $state = @{ later = 0 }
    # own: the label is the tenant's own word, which a copy made to share hides.
    $add = {
        param([string] $Kind, [string] $Label, $Value, [string] $Note, [bool] $Own, [bool] $Counted = $true)
        $d = & $when $Value
        if (-not $d) { $undated.Add([ordered]@{ kind = $Kind; label = $Label; own = $Own }); return }
        $days = [int][Math]::Floor(($d - $AsOf).TotalDays)
        if ($days -gt 180) { $state.later++; return }
        $items.Add([ordered]@{ kind = $Kind; label = $Label; date = $d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); days = $days; note = $Note; own = $Own; counted = $Counted })
    }
    $files = [ordered]@{}
    foreach ($f in '01-federation-settings', '09-apple-push-cert', '09-apple-vpp-tokens', '09-apple-ade-tokens', '01-subscriptions', '12-message-center', '10-app-registrations-summary', '10-service-principals-summary') { $files[$f] = & $load $f }
    if (@($files.get_Values() | Where-Object { $null -ne $_ }).Count -eq 0) { return @{ chart = $null; missing = (Get-PostureNotCollected -Evidence $Evidence -File @($files.get_Keys()) -Collector 'the Entra and Intune collectors') } }
    $lane = { param([string] $Kind, [string] $File) $lanes.Add([ordered]@{ kind = $Kind; read = $null -ne $files[$File]; part = $File -in $PartName; months = @(); expired = $null }) }

    & $lane 'Federation certificate' '01-federation-settings'
    foreach ($r in @($files['01-federation-settings'] | Where-Object { $_ })) {
        $domain = [string](Get-PostureValue $r 'Domain')
        & $add 'Federation certificate' $domain (Get-PostureValue $r 'SigningCertificateExpiry') 'the signing certificate in use' $true
        $next = Get-PostureValue $r 'NextSigningCertificateExpiry'
        if (& $when $next) { & $add 'Federation certificate' $domain $next 'the next signing certificate' $true }
    }
    & $lane 'Apple push certificate' '09-apple-push-cert'
    $push = $files['09-apple-push-cert']
    if ($null -ne $push -and (Get-PostureFlag $push 'Present') -ne $false) { & $add 'Apple push certificate' 'Apple push certificate' (Get-PostureValue $push 'ExpirationDateTime') 'Intune manages no Apple device without it' $false }
    & $lane 'Apple app token' '09-apple-vpp-tokens'
    foreach ($r in @($files['09-apple-vpp-tokens'] | Where-Object { $_ })) { & $add 'Apple app token' ([string]$(if (Get-PostureValue $r 'DisplayName') { Get-PostureValue $r 'DisplayName' } else { Get-PostureValue $r 'OrganizationName' })) (Get-PostureValue $r 'ExpirationDateTime') '' $true }
    & $lane 'Apple enrolment token' '09-apple-ade-tokens'
    foreach ($r in @($files['09-apple-ade-tokens'] | Where-Object { $_ })) { & $add 'Apple enrolment token' ([string](Get-PostureValue $r 'TokenName')) (Get-PostureValue $r 'TokenExpirationDateTime') '' $true }
    & $lane 'Subscription' '01-subscriptions'
    foreach ($r in @($files['01-subscriptions'] | Where-Object { $_ })) {
        if ([string](Get-PostureValue $r 'Status') -eq 'Deleted') { continue }
        $trial = Get-PostureFlag $r 'IsTrial'
        & $add 'Subscription' ([string](Get-PostureValue $r 'SkuPartNumber')) (Get-PostureValue $r 'NextLifecycleDateTime') $(if ($trial -eq $true) { 'trial ends' } elseif ($trial -eq $false) { 'next change of state, the renewal where it renews by itself' } else { 'next change of state; whether it is a trial is not said' }) $false ($trial -ne $false)
    }
    & $lane 'Message Center' '12-message-center'
    foreach ($r in @($files['12-message-center'] | Where-Object { $_ })) { & $add 'Message Center' ([string](Get-PostureValue $r 'Title')) (Get-PostureValue $r 'ActionRequiredByDateTime') 'date to act by' $false }

    # Application credentials, by the day they end in: counted within the 180 days, and drawn by month. An expired one
    # still listed may be long replaced, so it is said and not counted as past due.
    $due = @{ n = 0.0; soon = 0.0; unread = $false; unsent = [System.Collections.Generic.List[string]]::new(); unsaid = [System.Collections.Generic.List[string]]::new() }
    $daily = {
        param([string] $Kind, [string] $File, [string] $Map, [string] $Expired, [string] $Undated, [string] $Object)
        $doc = $files[$File]; $byDay = $(if ($doc -is [System.Collections.IDictionary] -and $doc.Contains($Map)) { $doc[$Map] } else { $null })
        $out = [ordered]@{ kind = $Kind; read = $byDay -is [System.Collections.IDictionary]; part = $File -in $PartName; months = @(); credentials = $true; expired = $null; undated = $null; floor = $false }
        if ($out.read) {
            # Applications Graph sent without their secrets or certificates are in no count, so every count is at least.
            $unsent = Get-PostureNumber $doc 'CredentialsNotRead'
            $out.floor = $unsent -ne 0
            if ($out.floor) { $due.unread = $true }
            if ($null -eq $unsent) { $due.unsaid.Add($Object) } elseif ($unsent -gt 0) { $due.unsent.Add("$('{0:N0}' -f $unsent) $Object$(if ($unsent -ne 1) { 's' })") }
            $byMonth = [ordered]@{}
            foreach ($k in @(@($byDay.get_Keys()) | Sort-Object)) {
                $d = [datetime]::MinValue
                if (-not [datetime]::TryParseExact([string]$k, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, 'None', [ref] $d)) { $due.unread = $true; continue }
                $days = ($d.Date - $AsOf.Date).TotalDays
                if ($days -gt 180) { continue }
                $n = Get-PostureNumber $byDay $k; $month = $d.ToString('yyyy-MM', [cultureinfo]::InvariantCulture)
                if ($null -eq $n) { $due.unread = $true } else { $due.n += $n; if ($days -le 30) { $due.soon += $n } }
                $byMonth[$month] = $(if ($null -eq $n -or ($byMonth.Contains($month) -and $null -eq $byMonth[$month])) { $null } else { $n + $(if ($byMonth.Contains($month)) { $byMonth[$month] } else { 0 }) })
            }
            $out.months = @(@($byMonth.get_Keys()) | ForEach-Object { [ordered]@{ month = [string]$_; count = $byMonth[$_] } })
            $out.expired = Get-PostureNumber $doc $Expired; $out.undated = Get-PostureNumber $doc $Undated
        }
        $lanes.Add($out)
    }
    & $daily 'Application secrets and certificates' '10-app-registrations-summary' 'DueByDay' 'Expired' 'Undated' 'app registration'
    & $daily 'SAML signing certificates' '10-service-principals-summary' 'SamlDueByDay' 'SamlExpired' 'SamlUndated' 'service principal'

    $sorted = @($items | Sort-Object { $_.date }, { $_.kind }, { $_.label })
    $past = @($sorted | Where-Object { $_.counted -and $_.days -lt 0 }).Count
    $ahead = @($sorted | Where-Object { $_.counted -and $_.days -ge 0 })
    $total = $ahead.Count + $due.n; $soon = @($ahead | Where-Object { $_.days -le 30 }).Count + $due.soon
    $s = { param([double] $n, [string] $One, [string] $Many) if ($n -eq 1) { $One } else { $Many } }
    $num = { param([double] $n) '{0:N0}' -f $n }
    $day = $AsOf.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
    # What was not read makes every total a floor, and no total of none.
    $unread = @($lanes | Where-Object { -not $_.read -or $_.part } | ForEach-Object { "$($_.kind)$(if ($_.read) { ' (read in part)' })" })
    $floor = $unread.Count -gt 0 -or $due.unread
    $least = $(if ($floor) { 'at least ' } else { '' })
    $first = $(if ($past -eq 0) { $(if ($floor) { 'None of what was read is past due' } else { 'None is past due' }) } else { "$(if ($floor) { 'At least ' })$past $(& $s $past 'is' 'are') past due" })
    $of = $(if ($total -gt 0) { ", $least$(& $num $soon) of them within 30$(if ($due.n) { "; $least$(& $num $due.n) of them $(& $s $due.n 'is an application credential or a SAML certificate' 'are application credentials or SAML certificates')" })" } else { '' })
    $credentialLanes = @($lanes | Where-Object { $_.Contains('credentials') -and $_.read })
    $expired = [double](@($credentialLanes | Where-Object { $null -ne $_.expired } | ForEach-Object { $_.expired }) + 0 | Measure-Object -Sum).Sum
    $expiredUnread = @($credentialLanes | Where-Object { $null -eq $_.expired } | ForEach-Object { if ($_.kind -like 'SAML*') { $_.kind } else { $_.kind.Substring(0, 1).ToLowerInvariant() + $_.kind.Substring(1) } })
    $credentialFloor = @($credentialLanes | Where-Object { $_.floor }).Count -gt 0
    # How many have no date, and not a number when a tally that was read does not say.
    $noDate = $(if (@($credentialLanes | Where-Object { $null -eq $_.undated }).Count) { $null } else { [double](@($credentialLanes | ForEach-Object { $_.undated }) + 0 | Measure-Object -Sum).Sum })
    $takeaway = @(
        "$first, and $least$(& $num $total) more lapse$(& $s $total 's' '') or fall$(& $s $total 's' '') due in the next 180 days$of."
        $(if ($expired) { "$(if ($credentialFloor) { 'At least ' })$(& $num $expired) $(& $s $expired 'application credential or SAML certificate has already expired and is' 'application credentials or SAML certificates have already expired and are') still listed; one may have been replaced long ago, so none is counted as past due." })
        $(if ($expiredUnread.Count) { "How many $($expiredUnread -join ' and ') have already expired was not read." })
        $(if ($due.unsent.Count) { $its = $(if ($due.unsent.Count -eq 1 -and $due.unsent[0] -match '^1 ') { 'its' } else { 'their' }); "$($due.unsent -join ' and ') came without all $its secrets and certificates, which are in no count here." })
        $(if ($due.unsaid.Count) { "Whether every $($due.unsaid -join ' and every ') came with its secrets and certificates is not known." })
        $(if ($undated.Count) { "$($undated.Count) $(& $s $undated.Count 'has' 'have') no known date." })
        $(if ($unread.Count) { "Not read: $($unread -join ', ')." })
        "Measured from $day, when the evidence was collected. A paid subscription's date is its renewal or next change of state, and is not counted."
    ) | Where-Object { $_ }
    $takeaway = @($takeaway) -join ' '
    return @{ missing = $null; chart = [ordered]@{ asOf = $day; lanes = $lanes.ToArray(); items = $sorted; undated = $undated.ToArray(); undatedCredentials = $noDate; undatedAtLeast = $credentialFloor; later = $state.later; takeaway = $takeaway } }
}

function Get-PostureReferenceStanding {
    <#
    .SYNOPSIS
        Where this run stands against the public references: per group of each, how many items pass, fail, are covered
        or accepted, have no answer, do not apply, or have no check here.
    .DESCRIPTION
        An item is judged by the checks that name it (Get-PostureReferenceCoverage). One failing makes it fail; none
        failing and one with no answer, or not run, makes it no answer; then accepted, covered and pass in that order,
        and not applicable only when every check says so. It is not the reference's own result: a check can ask for more
        or less than the item it is mapped to. SCuBA is grouped by the product in the id and Maester by the family in
        it. The Zero Trust file has neither pillar nor product, so it is one group.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog, [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result)

    $ErrorActionPreference = 'Stop'
    $product = @{ AAD = 'Entra ID'; EXO = 'Exchange Online'; POWERBI = 'Power BI'; POWERPLATFORM = 'Power Platform'; SECURITYSUITE = 'Security Suite'; SHAREPOINT = 'SharePoint and OneDrive'; TEAMS = 'Teams'; DEFENDER = 'Defender' }
    $family = [ordered]@{ '^EIDSCA' = 'EIDSCA (Entra ID)'; '^ORCA' = 'ORCA (Exchange Online)'; '^MT' = 'Maester''s own'; '^AZDO' = 'Azure DevOps'; '^AD' = 'Active Directory' }
    $groupOf = {
        param([string] $Reference, [string] $Id)
        if ($Reference -eq 'cisa-scuba') { $k = @($Id -split '\.')[1]; if ($product.ContainsKey([string]$k)) { $product[[string]$k] } else { [string]$k } }
        elseif ($Reference -eq 'maester') { foreach ($f in @($family.get_Keys())) { if ($Id -match $f) { return $family[$f] } }; 'Other' }
        else { 'All tests' }
    }
    $statusOf = @{}; foreach ($r in $Result) { if ($r) { $statusOf[[string]$r['id']] = [string]$r['status'] } }
    $parts = @(@('pass', 'Pass', 'ok'), @('accepted', 'Accepted risk', 'c5'), @('covered', 'Covered by another product', 'c1'), @('fail', 'Fail', 'err'), @('unknown', 'No answer', 'unk'), @('na', 'Not applicable', 'na'), @('noCheck', 'No check here', 'nocheck'))
    foreach ($ref in @(Get-PostureReferenceCoverage -Catalog $Catalog | Where-Object { $_.name -in 'cisa-scuba', 'maester', 'zero-trust-assessment' })) {
        $groups = [ordered]@{}
        $why = @{ planned = 0; noReadApi = 0; outOfScope = 0 }
        foreach ($item in @($ref.items)) {
            $g = [string](& $groupOf $ref.name $item.id)
            if (-not $groups.Contains($g)) { $groups[$g] = @{}; foreach ($p in $parts) { $groups[$g][$p[0]] = 0 } }
            $is = @($item.checks | ForEach-Object { if ($statusOf.ContainsKey([string]$_)) { $statusOf[[string]$_] } else { 'notEvaluated' } })
            $k = $(
                if ($is.Count -eq 0) { 'noCheck' } elseif ($is -contains 'fail') { 'fail' } elseif ($is -contains 'notEvaluated') { 'unknown' }
                elseif ($is -contains 'acceptedRisk') { 'accepted' } elseif ($is -contains 'coveredBy') { 'covered' } elseif ($is -contains 'pass') { 'pass' } else { 'na' }
            )
            $groups[$g][$k]++
            if ($k -eq 'noCheck' -and $why.ContainsKey([string]$item.reason)) { $why[[string]$item.reason]++ }
        }
        $rows = @(@($groups.get_Keys()) | ForEach-Object { $n = $groups[$_]; [ordered]@{ label = $_; total = [int](@($n.get_Values()) | Measure-Object -Sum).Sum; segment = @($parts | ForEach-Object { [ordered]@{ label = $_[1]; value = $n[$_[0]]; tone = $_[2] } }) } })
        $none = [int](@($groups.get_Values() | ForEach-Object { $_['noCheck'] }) | Measure-Object -Sum).Sum
        [ordered]@{
            name = $ref.name; title = $ref.title; version = $ref.version; groups = $rows
            why = $(if ($none) { "$none item$(if ($none -ne 1) { 's have' } else { ' has' }) no check here: $(@(@($(if ($why.planned) { "$($why.planned) planned" }), $(if ($why.outOfScope) { "$($why.outOfScope) out of scope" }), $(if ($why.noReadApi) { "$($why.noReadApi) with no API to read it" })) | Where-Object { $_ }) -join ', ')." } else { 'Every item has a check here.' })
        }
    }
}
