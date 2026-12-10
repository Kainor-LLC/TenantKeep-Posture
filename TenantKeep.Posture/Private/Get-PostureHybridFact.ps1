# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureHybridFact {
    <#
    .SYNOPSIS
        Fact provider for the hybrid domain (spec 4.14): the Entra side from the cloud collectors (sync features,
        federation, Connect Health) and the Active Directory side from the ad-* files the Windows collector wrote.
    .DESCRIPTION
        Thresholds read: maxDomainAdmins, maxKrbtgtAgeDays, maxAdminPasswordAgeDays, minLapsPct, minPasswordLength,
        maxSsoKeyAgeDays, maxComputerInactiveDays. The AD files come from collectors/windows/Get-ADBaseline.ps1, brought into the evidence
        folder; without them the AD checks are not evaluated and say so.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{}
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxDomainAdmins = 5; maxKrbtgtAgeDays = 180; maxAdminPasswordAgeDays = 365; minLapsPct = 95; minPasswordLength = 14; maxSsoKeyAgeDays = 30; maxComputerInactiveDays = 180; minCloudManagedGroupPct = 50 }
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
    $rows = { param($o) @($o | Where-Object { $_ }) }
    $pct = { param($n, $d) if ($null -eq $n -or $null -eq $d -or $d -le 0) { $null } else { [Math]::Round(100.0 * $n / $d, 1) } }
    # Typed reads: a value that is not there stays no value, never false or zero.
    $flag = { param($o, [string] $p) Get-PostureFlag $o $p }
    $num = { param($o, [string] $p) Get-PostureNumber $o $p }
    # The count of rows that pass a test, or no value when a row does not carry what the test reads.
    $count = { param($Rows, [string[]] $Need, [scriptblock] $Test) if (Test-PostureRowValue @($Rows | Where-Object { $null -ne $_ }) $Need) { @($Rows | Where-Object { $null -ne $_ } | Where-Object $Test).Count } else { $null } }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    # A list of affected objects holds 500 at most; affectedCounts carries how many there are when the list is cut.
    $affectedCounts = @{}
    # Checks judged on part of the data: the engine turns a pass into no answer and puts a note on a fail.
    $partial = @{}
    $reasons = @{}
    $adMissing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected: it comes from Get-ADBaseline.ps1, run on a domain-joined Windows machine. Export-PostureCollector -Kind ActiveDirectory writes the script with its instructions, and Import-PostureEvidence brings the result into the run." } }

    $sync = & $load '01-onprem-sync-features'; $domains = & $load '01-domains'; $health = & $load 'az-08-entra-connect-health'
    $forest = & $load 'ad-01-forest-domain'
    if ($null -eq $sync -and $null -eq $forest -and $null -eq $domains) { return @{ available = $false; reason = 'No hybrid evidence: none of the Entra sync features, the domains and the ad-* files from the Windows collector is in the folder.' } }

    # Entra side (HY-001 to HY-004)
    if ($null -eq $sync -or @(& $rows $sync).Count -eq 0) { foreach ($id in 'HY-001', 'HY-002', 'HY-039') { $notEvaluated[$id] = '01-onprem-sync-features.json is empty or missing (OnPremDirectorySynchronization.Read.All); the tenant may not be synced.' } }
    else {
        $s1 = @(& $rows $sync)[0]
        $facts.passwordHashSync = & $flag $s1 'features.passwordSyncEnabled'
        $facts.blockSoftMatch = & $flag $s1 'features.blockSoftMatchEnabled'
        $facts.blockHardMatchTakeover = & $flag $s1 'features.blockCloudObjectTakeoverThroughHardMatchEnabled'
        $facts.passwordWriteback = & $flag $s1 'features.passwordWritebackEnabled'
        # HY-039 (Maester MT.1183): the bypass that lets a sync write over an onPremisesObjectIdentifier already set.
        # Maester reads it at beta and Microsoft lists it at v1.0 too, which is what the collector reads (verify that a
        # live v1.0 answer carries it: without it there is no answer).
        $facts.objectIdentifierUpdatesAllowed = & $flag $s1 'features.allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled'
    }
    if ($null -eq $domains) { $notEvaluated['HY-003'] = '01-domains.json was not collected (Entra collector).' }
    else {
        $facts.federatedDomains = & $count (& $rows $domains) 'AuthenticationType' { [string](Get-PostureValue $_ 'AuthenticationType') -eq 'Federated' }
        $affected.federatedDomains = @(& $rows $domains | Where-Object { [string](Get-PostureValue $_ 'AuthenticationType') -eq 'Federated' } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Id'); detail = 'federated' } })
    }
    if ($null -eq $health) { $notEvaluated['HY-004'] = 'az-08-entra-connect-health.json was not collected (Azure collector).' }
    else {
        # The collector writes ActiveAlerts empty for a service with none found; not there is no answer.
        $h = @(& $rows $health); $facts.connectHealthServices = $h.Count
        $facts.connectHealthActiveAlerts = $(if (Test-PostureRowPresent $h 'ActiveAlerts') { [int](@($h | ForEach-Object { [int]$(if ($null -ne (Get-PostureValue $_ 'ActiveAlerts')) { (Get-PostureValue $_ 'ActiveAlerts') } else { 0 }) }) | Measure-Object -Sum).Sum } else { $null })
    }

    # HY-038 (Maester MT.1147): a synced user that is krbtgt_AzureAD by any of five names, among the synced users whose
    # name starts with krbtgt. Graph sends a name the user does not have as null, which is no match; a name that is not
    # in the row could be the one.
    $krb = & $load '01-krbtgt-azuread-synced'
    if ($null -eq $krb) { $notEvaluated['HY-038'] = "01-krbtgt-azuread-synced.json was not collected: the Entra collector reads it on tenants that sync from a domain ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $krbRows = @(& $rows $krb)
        $named = @($krbRows | Where-Object {
                @((Get-PostureText $_ 'DisplayName'), (Get-PostureText $_ 'MailNickname'), (Get-PostureText $_ 'OnPremisesSamAccountName')) -contains 'krbtgt_AzureAD' -or
                ([string](Get-PostureText $_ 'UserPrincipalName') -split '@')[0] -eq 'krbtgt_AzureAD' -or [string](Get-PostureText $_ 'OnPremisesDistinguishedName') -match '(?i)(^|,)CN=krbtgt_AzureAD,'
            })
        $facts.syncedKrbtgtAzureAd = $(if ($named.Count -gt 0) { $named.Count } elseif (Test-PostureRowPresent $krbRows 'DisplayName', 'MailNickname', 'OnPremisesSamAccountName', 'UserPrincipalName', 'OnPremisesDistinguishedName') { 0 } else { $null })
        $affected.syncedKrbtgtAzureAd = @($named | ForEach-Object { [ordered]@{ name = [string]@(@((Get-PostureValue $_ 'UserPrincipalName'), (Get-PostureValue $_ 'DisplayName'), (Get-PostureValue $_ 'Id')) | Where-Object { $_ })[0]; detail = "synced from $([string](Get-PostureValue $_ 'OnPremisesDistinguishedName'))" } })
    }

    # HY-035 (Zero Trust 24570): an enabled user account that holds a directory synchronization role now is what an older
    # Entra Connect signs in as. By role id: built-in roles keep their template id. Microsoft's test reads the first of
    # the two; the second is the role Microsoft made beside it (verify who holds it), as CA-033 reads both. Whether an
    # account is on is in the user list, looked up a row at a time; a disabled account does not count.
    $syncRoleIds = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')
    $assignments = & $load '04-role-assignments-active'
    if ($null -ne $assignments) {
        $facts.enabledSyncUsers = $null
        $assigned = @(& $rows $assignments)
        $inRole = @($assigned | Where-Object { [string](Get-PostureValue $_ 'RoleDefinitionId') -in $syncRoleIds })
        $unclear = @($assigned | Where-Object { -not (Test-PostureRowValue $_ 'RoleDefinitionId') }).Count + @($inRole | Where-Object { -not (Test-PostureRowValue $_ 'PrincipalType', 'PrincipalId') }).Count
        $syncUsers = [ordered]@{}
        foreach ($x in @($inRole | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -eq 'user' -and (Get-PostureValue $_ 'PrincipalId') })) { $syncUsers[[string](Get-PostureValue $x 'PrincipalId')] = $x }
        $accounts = $(if ($syncUsers.get_Count() -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '06-users' -Key 'Id' -Value @($syncUsers.get_Keys()) })
        $on = [System.Collections.Generic.List[object]]::new(); $unknown = [System.Collections.Generic.List[string]]::new()
        foreach ($id in @($syncUsers.get_Keys())) {
            $shown = [string]@(@((Get-PostureValue $syncUsers[$id] 'PrincipalUpn'), (Get-PostureValue $syncUsers[$id] 'PrincipalName'), $id) | Where-Object { $_ })[0]
            $enabled = $(if ($null -ne $accounts -and $accounts.ContainsKey($id)) { Get-PostureFlag $accounts[$id] 'AccountEnabled' })
            if ($enabled -eq $true) { $on.Add([ordered]@{ name = $shown; detail = "enabled user account, $([string](Get-PostureValue $syncUsers[$id] 'Role'))" }) }
            elseif ($null -eq $enabled) { $unknown.Add($shown) }
        }
        $affected.enabledSyncUsers = $on.ToArray()
        if ($on.Count -gt 0) { $facts.enabledSyncUsers = $on.Count }
        elseif ($assigned.Count -eq 0) { $notEvaluated['HY-035'] = "04-role-assignments-active.json is empty, and every tenant has a role assignment, so it was not read whole. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($unclear -gt 0) { $notEvaluated['HY-035'] = "$(Format-PostureCount $unclear 'row of the role assignments does not say which role it assigns' 'rows of the role assignments do not say which role they assign') or what holds it, so who holds the directory synchronization roles is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($unknown.Count -gt 0) { $notEvaluated['HY-035'] = "Whether $($unknown -join ', ') is turned on is not known: 06-users.json does not say. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else { $facts.enabledSyncUsers = 0 }
    }

    # HY-032 and HY-033: groups managed in AD or in Entra. A group synced from AD is changed in AD, so whoever can edit it
    # there decides who a Conditional Access policy leaves out or who gets a licence. Read a row at a time.
    $caRef = @{}
    $pol = & $load 'policies'
    $polItems = @($(if ($pol -is [System.Collections.IDictionary] -and $pol.Contains('value')) { $pol['value'] } else { $pol }) | Where-Object { $_ })
    foreach ($cp in @($polItems | Where-Object { [string](& $v $_ 'state') -eq 'enabled' })) {
        $name = [string](& $v $cp 'displayName')
        foreach ($gid in @(& $v $cp 'conditions.users.excludeGroups' | Where-Object { $_ })) { if (-not $caRef.ContainsKey([string]$gid)) { $caRef[[string]$gid] = [System.Collections.Generic.List[string]]::new() }; $caRef[[string]$gid].Add("left out of Conditional Access policy '$name'") }
        foreach ($gid in @(& $v $cp 'conditions.users.includeGroups' | Where-Object { $_ })) { if (-not $caRef.ContainsKey([string]$gid)) { $caRef[[string]$gid] = [System.Collections.Generic.List[string]]::new() }; $caRef[[string]$gid].Add("in Conditional Access policy '$name'") }
    }
    $gs = @{ synced = 0; fromAd = 0; withSource = $false; access = 0; vague = 0 }
    $accessGroups = [System.Collections.Generic.List[object]]::new()
    $haveGroups = Read-PostureEvidenceRow -Folder $Evidence -Name '07-groups' -OnRow {
        param($_row)
        $source = [string](& $v $_row 'Source')
        if ($source) { $gs.withSource = $true }
        # OnPremisesSyncEnabled is empty on a group that never synced (Graph: "null if this object has never been synced
        # from an on-premises directory"); a row without it cannot say.
        if (-not (Test-PostureValuePresent $_row 'OnPremisesSyncEnabled')) { $gs.vague++; return }
        if (Test-PostureTrue (& $v $_row 'OnPremisesSyncEnabled')) {
            $gs.synced++
            $why = @($(if ($caRef.ContainsKey([string](& $v $_row 'Id'))) { $caRef[[string](& $v $_row 'Id')] }) + @($(if (Test-PostureTrue (& $v $_row 'Licensed')) { 'assigns licences' })))
            if ($why.Count) { $gs.access++ }
            if ($why.Count -and $accessGroups.Count -lt 500) { $accessGroups.Add([ordered]@{ name = [string](& $v $_row 'DisplayName'); detail = "synced from AD, $($why -join '; ')" }) }
        }
        elseif ($source -eq 'EntraFromAD') { $gs.fromAd++ }
    }
    if (-not $haveGroups) { foreach ($id in 'HY-032', 'HY-033') { $notEvaluated[$id] = '07-groups was not collected (the Entra collector).' } }
    elseif ($gs.vague -gt 0) { foreach ($id in 'HY-032', 'HY-033') { $notEvaluated[$id] = "$(Format-PostureCount $gs.vague 'row of 07-groups does' 'rows of 07-groups do') not say whether the group is synced from AD. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } }
    else {
        if ($null -eq $pol) { $notEvaluated['HY-032'] = 'policies.json (the Conditional Access snapshot) is not in the folder, so the groups the policies use are unknown.' }
        else { $facts.syncedAccessGroups = $gs.access; $affected.syncedAccessGroups = @($accessGroups); $affectedCounts.syncedAccessGroups = $gs.access }
        $facts.syncedGroups = $gs.synced
        if (-not $gs.withSource -and $gs.synced -gt 0) { $notEvaluated['HY-033'] = "07-groups was collected before TenantKeep read where groups are managed. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else { $facts.groupsManagedInEntraFromAd = $gs.fromAd; $facts.cloudManagedGroupPct = $(if (($gs.synced + $gs.fromAd) -gt 0) { & $pct $gs.fromAd ($gs.synced + $gs.fromAd) } else { 100 }) }
    }
    $usersSummary = & $load '06-users-summary'
    if ($usersSummary) { $facts.syncedUsers = Get-PostureNumber $usersSummary 'Synced'; $facts.usersManagedInEntraFromAd = Get-PostureNumber $usersSummary 'EntraManagedFromAd'; $facts.cloudOnlyMembers = Get-PostureNumber $usersSummary 'CloudOnlyMembers' }

    # AD side
    $adIds = @('HY-010', 'HY-011', 'HY-012', 'HY-013', 'HY-014', 'HY-015', 'HY-016', 'HY-017', 'HY-018', 'HY-019', 'HY-020', 'HY-021', 'HY-022', 'HY-023', 'HY-024', 'HY-025', 'HY-026', 'HY-027', 'HY-028', 'HY-029', 'HY-037', 'HY-040', 'HY-041', 'HY-042', 'HY-043')
    # HY-034: the health issues Defender for Identity has open (a sensor that stopped, a domain controller with
    # no sensor, a service account that cannot read). Read through Graph on tenants that sync from a domain.
    $mdi = & $load '13-mdi-health-issues'
    if ($null -eq $mdi) { $notEvaluated['HY-034'] = '13-mdi-health-issues.json was not collected: the Entra collector reads it on tenants that sync from a domain (needs SecurityIdentitiesHealth.Read.All, Security Reader, and Defender for Identity in the tenant).' }
    else {
        $openIssues = @(& $rows $mdi | Sort-Object { @{ high = 0; medium = 1; low = 2 }[[string](& $v $_ 'Severity')] }, { [string](& $v $_ 'DisplayName') })
        $facts.mdiOpenHealthIssues = $openIssues.Count
        $affected.mdiOpenHealthIssues = @($openIssues | ForEach-Object {
                $since = ConvertTo-PostureUtcDateTime (& $v $_ 'CreatedDateTime')
                $where = @(([string](& $v $_ 'Sensors')) -split ';' | Where-Object { $_ })
                [ordered]@{ name = [string](& $v $_ 'DisplayName'); detail = "$([string](& $v $_ 'Severity')) severity$(if ($since) { ", open since $($since.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" })$(if ($where.Count -gt 0) { "; $(@($where | Select-Object -First 3) -join ', ')$(if ($where.Count -gt 3) { " and $($where.Count - 3) more" })" })" }
            })
    }

    # HY-036: every Defender for Identity sensor running, current and healthy, with one on a domain controller (Zero
    # Trust 41002 for domain controllers, 41003 for AD FS, AD CS and Entra Connect servers). Each of the four things a
    # sensor says about itself is well, at fault, or neither (a state that passes, or one Graph does not name yet). A
    # server is named only as the name of an affected row, which a share copy hides: never in a detail or a reason.
    $sensorFile = & $load '13-mdi-sensors'
    if ($null -eq $sensorFile) { $notEvaluated['HY-036'] = "13-mdi-sensors.json was not collected: the Entra collector reads it on tenants that sync from a domain (needs SecurityIdentitiesSensors.Read.All, Security Reader, and Defender for Identity in the tenant). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $sensors = @(& $rows $sensorFile)
        $says = { param($s, [string] $p) if (Test-PostureRowValue $s $p) { [string](& $v $s $p) } else { '' } }
        $judge = { param([string] $Value, [string[]] $Well, [string[]] $Passing) if ($Value -in $Well) { $true } elseif (-not $Value -or $Value -eq 'unknownFutureValue' -or $Value -in $Passing) { $null } else { $false } }
        $atFault = [System.Collections.Generic.List[object]]::new(); $unsettled = 0
        $onDc = 0; $kindUnknown = 0
        foreach ($s in $sensors) {
            $name = & $says $s 'DisplayName'; $kind = & $says $s 'SensorType'
            if ($kind -in 'domainControllerIntegrated', 'domainControllerStandalone') { $onDc++ } elseif (-not $kind -or $kind -eq 'unknownFutureValue') { $kindUnknown++ }
            $open = Get-PostureNumber $s 'OpenHealthIssuesCount'
            $answers = [ordered]@{
                deploymentState = (& $judge (& $says $s 'DeploymentStatus') @('upToDate') @('updating', 'syncing'))
                serviceState    = (& $judge (& $says $s 'ServiceStatus') @('running') @('starting', 'onboarding', 'unknown'))
                healthState     = (& $judge (& $says $s 'HealthStatus') @('healthy') @())
                issuesClear     = $(if ($null -eq $open) { $null } else { $open -eq 0 })
            }
            $bad = @(if ($answers.deploymentState -eq $false) { "deployment $(& $says $s 'DeploymentStatus')" }
                if ($answers.serviceState -eq $false) { "service $(& $says $s 'ServiceStatus')" }
                if ($answers.healthState -eq $false) { "health $(& $says $s 'HealthStatus')" }
                if ($answers.issuesClear -eq $false) { Format-PostureCount $open 'open health issue' 'open health issues' })
            if ($bad.Count -gt 0) { $atFault.Add([ordered]@{ name = $name; detail = "$($kind): $($bad -join ', ')" }) }
            elseif (@($answers.get_Values() | Where-Object { $null -eq $_ }).Count -gt 0) { $unsettled++ }
        }
        $onDcKnown = $onDc -gt 0 -or $kindUnknown -eq 0
        $facts.mdiDomainControllerSensors = $(if ($sensors.Count -gt 0 -and $onDcKnown) { $onDc } else { $null })
        $facts.mdiSensorsAtFault = $(if ($atFault.Count -gt 0) { $atFault.Count } elseif ($sensors.Count -eq 0 -or $unsettled -gt 0) { $null } else { 0 })
        $affected.mdiSensorsAtFault = @(@($atFault | Sort-Object { [string]$_.name }) + @(if ($facts.mdiDomainControllerSensors -eq 0) { [ordered]@{ name = 'Domain controllers'; detail = 'no sensor is registered on a domain controller'; moduleLabel = $true } }))
        if ($sensors.Count -eq 0) { $notEvaluated['HY-036'] = 'Defender for Identity lists no sensor. Either it is not set up in this tenant, or the sensors were installed within the last day and are not listed yet.' }
        elseif ($atFault.Count -eq 0 -and $facts.mdiDomainControllerSensors -ne 0) {
            if ($unsettled -gt 0) { $notEvaluated['HY-036'] = "$(Format-PostureCount $unsettled 'sensor is updating, starting or does not say how it is' 'sensors are updating, starting or do not say how they are'). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            elseif (-not $onDcKnown) { $notEvaluated['HY-036'] = "$(Format-PostureCount $kindUnknown 'sensor does not say what kind of server it is' 'sensors do not say what kind of server they are') on, so whether one is on a domain controller is not known." }
        }
    }

    if ($null -eq $forest) { & $adMissing $adIds 'ad-01-forest-domain'; return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; evidence = @('01-onprem-sync-features.json') } }

    $facts.forestFunctionalLevel = Get-PostureText $forest 'ForestFunctionalLevel'; $facts.domainFunctionalLevel = Get-PostureText $forest 'DomainFunctionalLevel'
    $level = { param([string] $m) if ($m -match '(\d{4})') { [int]$Matches[1] } else { 0 } }
    $facts.functionalLevelsAtLeast2016 = $(if ($null -eq $facts.forestFunctionalLevel -or $null -eq $facts.domainFunctionalLevel) { $null } else { ((& $level $facts.forestFunctionalLevel) -ge 2016) -and ((& $level $facts.domainFunctionalLevel) -ge 2016) })
    $facts.recycleBinEnabled = & $flag $forest 'RecycleBinEnabled'
    $facts.machineAccountQuota = & $num $forest 'MachineAccountQuota'
    $facts.minPasswordLength = & $num $forest 'PasswordPolicy.MinPasswordLength'; $facts.lockoutThreshold = & $num $forest 'PasswordPolicy.LockoutThreshold'; $facts.reversibleEncryption = & $flag $forest 'PasswordPolicy.ReversibleEncryptionEnabled'
    $policyParts = @(($facts.minPasswordLength -ge [int]$t.minPasswordLength), ($facts.lockoutThreshold -gt 0), ($facts.reversibleEncryption -eq $false))
    $facts.passwordPolicyOk = $(if ($null -ne $facts.minPasswordLength -and $null -ne $facts.lockoutThreshold -and $null -ne $facts.reversibleEncryption) { $policyParts -notcontains $false } elseif (($null -ne $facts.minPasswordLength -and -not $policyParts[0]) -or ($null -ne $facts.lockoutThreshold -and -not $policyParts[1]) -or $facts.reversibleEncryption -eq $true) { $false } else { $null })
    # NIST SP 800-63B: no periodic change. A maximum age of zero, or the effectively unlimited value, means never.
    $maxAge = & $num $forest 'PasswordPolicy.MaxPasswordAgeDays'
    $facts.adPasswordMaxAgeDays = $(if ($null -ne $maxAge) { [int][Math]::Min($maxAge, 99999) } else { $null })
    $facts.adPasswordsExpire = $(if ($null -ne $maxAge) { $maxAge -gt 0 -and $maxAge -lt 3650 } else { $null })

    $dcs = & $load 'ad-02-domain-controllers'
    if ($null -eq $dcs) { & $adMissing @('HY-022') 'ad-02-domain-controllers' }
    else { $d = @(& $rows $dcs); $facts.domainControllers = $d.Count; $unsupported = @($d | Where-Object { (Get-PostureValue $_ 'Supported') -ne $true }); $facts.domainControllersUnsupported = $(if (Test-PostureRowValue $d 'Supported') { $unsupported.Count } else { $null }); $affected.domainControllersUnsupported = @($unsupported | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = [string](Get-PostureValue $_ 'OperatingSystem') } }) }

    # HY-040 and HY-041 (Maester AD-DC-02, AD-DC-04): the SMB server settings of each domain controller. The collector
    # writes a row for every one; Read is false, and the settings empty, for one that could not be read over WinRM. A
    # setting seen wrong on one is a finding; nothing wrong with one not read is no answer.
    $smb = & $load 'ad-02-dc-smb'
    if ($null -eq $smb) { & $adMissing @('HY-040', 'HY-041') 'ad-02-dc-smb' }
    else {
        $smbRows = @(& $rows $smb)
        $smbDetail = { param($o) @($(if ((& $flag $o 'EnableSecuritySignature') -eq $false) { 'signing is not enabled' }), $(if ((& $flag $o 'RequireSecuritySignature') -eq $false) { 'signing is not required' }) | Where-Object { $_ }) -join ', ' }
        $smb1 = @($smbRows | Where-Object { (& $flag $_ 'EnableSMB1Protocol') -eq $true })
        $unsigned = @($smbRows | Where-Object { (& $flag $_ 'EnableSecuritySignature') -eq $false -or (& $flag $_ 'RequireSecuritySignature') -eq $false })
        $facts.domainControllersWithSmb1 = $(if ($smb1.Count -gt 0) { $smb1.Count } elseif ($smbRows.Count -gt 0 -and @($smbRows | Where-Object { $null -eq (& $flag $_ 'EnableSMB1Protocol') }).Count -eq 0) { 0 } else { $null })
        $facts.domainControllersWithoutSigning = $(if ($unsigned.Count -gt 0) { $unsigned.Count } elseif ($smbRows.Count -gt 0 -and @($smbRows | Where-Object { $null -eq (& $flag $_ 'EnableSecuritySignature') -or $null -eq (& $flag $_ 'RequireSecuritySignature') }).Count -eq 0) { 0 } else { $null })
        $affected.domainControllersWithSmb1 = @($smb1 | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'SMB 1 is on' } })
        $affected.domainControllersWithoutSigning = @($unsigned | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = (& $smbDetail $_) } })
        $unread = @($smbRows | Where-Object { (& $flag $_ 'Read') -eq $false } | ForEach-Object { [string](Get-PostureValue $_ 'Name') })
        $why = $(if ($smbRows.Count -eq 0) { 'ad-02-dc-smb.json lists no domain controller, and every domain has one.' }
            elseif ($unread.Count -gt 0) { "The SMB settings of $($unread -join ', ') could not be read when Active Directory was collected (errors.txt says why). Reading them takes an account that is an administrator of the domain controllers, over WinRM. Run Get-ADBaseline.ps1 again with one and bring the result in with Import-PostureEvidence." }
            else { 'ad-02-dc-smb.json does not say how every domain controller is set.' })
        if ($null -eq $facts.domainControllersWithSmb1) { $notEvaluated['HY-040'] = $why }
        if ($null -eq $facts.domainControllersWithoutSigning) { $notEvaluated['HY-041'] = $why }
    }

    $groups = & $load 'ad-03-privileged-groups'
    if ($null -eq $groups) { & $adMissing @('HY-010', 'HY-011', 'HY-012') 'ad-03-privileged-groups' }
    else {
        $g = @(& $rows $groups)
        # A member row that does not say which group it is in could be in any of them.
        $grouped = Test-PostureRowValue $g 'Group'
        $members = { param([string] $name) @($g | Where-Object { [string](Get-PostureValue $_ 'Group') -eq $name }) }
        $da = @(& $members 'Domain Admins')
        # Which groups were read: the collector looks them up by SID since 0.4.1, whatever a domain calls them, and writes one
        # row for each with how it went. Before, they were looked up by their English names and one that was not found had
        # no members. A member seen stands; a group that was not read, or not known to be, has no answer unless a row of its
        # own shows it was.
        $groupState = @{}
        foreach ($x in @(& $rows (& $load 'ad-03-privileged-groups-summary'))) { $groupState[[string](Get-PostureValue $x 'Group')] = [string](Get-PostureValue $x 'State') }
        $groupRead = { param([string] $name, [switch] $MayBeAbsent) $(if ($groupState.ContainsKey($name)) { $groupState[$name] -eq 'read' -or ($MayBeAbsent -and $groupState[$name] -eq 'absent') } else { $false }) }
        $notRead = {
            param([string] $Id, [string[]] $Names, [int] $Seen, [bool] $Fails)
            $gone = @($Names | Where-Object { -not (& $groupRead $_ -MayBeAbsent:($_ -eq 'DnsAdmins')) })
            if ($gone.Count -eq 0 -or ($groupState.get_Count() -eq 0 -and $Names.Count -eq 1 -and $Seen -gt 0)) { return $false }
            if ($Fails) { $partial[$Id] = @{ note = "Not known to have been read, so there may be more members: $($gone -join ', ')."; noAnswer = 'Not all of the groups were read.' } }
            else { $notEvaluated[$Id] = "Whether $($gone -join ', ') $(if ($gone.Count -eq 1) { 'was' } else { 'were' }) read is not known: ad-03-privileged-groups-summary.json does not say so. Run Get-ADBaseline.ps1 again (Export-PostureCollector -Kind ActiveDirectory writes it with its instructions), on the forest root domain for Enterprise Admins and Schema Admins, and bring the result in with Import-PostureEvidence." }
            return (-not $Fails)
        }
        $daUnread = & $notRead 'HY-010' @('Domain Admins') $da.Count ($da.Count -gt [int]$t.maxDomainAdmins)
        $facts.domainAdmins = $(if ($grouped -and -not $daUnread) { $da.Count } else { $null })
        $affected.domainAdmins = @($da | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = "Domain Admins ($((Get-PostureValue $_ 'ObjectClass')))" } })
        $ea = @(& $members 'Enterprise Admins') + @(& $members 'Schema Admins')
        $eaUnread = & $notRead 'HY-011' @('Enterprise Admins', 'Schema Admins') $ea.Count ($ea.Count -gt 0)
        $facts.enterpriseAndSchemaAdmins = $(if ($grouped -and -not $eaUnread) { $ea.Count } else { $null })
        $affected.enterpriseAndSchemaAdmins = @($ea | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = [string](Get-PostureValue $_ 'Group') } })
        $operatorGroups = @('Account Operators', 'Server Operators', 'Print Operators', 'Backup Operators', 'DnsAdmins', 'Group Policy Creator Owners')
        $ops = @($g | Where-Object { [string](Get-PostureValue $_ 'Group') -in $operatorGroups })
        $opsUnread = & $notRead 'HY-012' $operatorGroups $ops.Count ($ops.Count -gt 0)
        if ($groupState['DnsAdmins'] -eq 'absent') { $reasons['HY-012'] = 'No group is named DnsAdmins. It has no well-known SID and is looked up by name, so a domain without it and one that renamed it look the same, and a renamed one was not judged.' }
        $facts.operatorGroupMembers = $(if ($grouped -and -not $opsUnread) { $ops.Count } else { $null })
        $affected.operatorGroupMembers = @($ops | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = [string](Get-PostureValue $_ 'Group') } })
    }

    $admins = & $load 'ad-03-admin-accounts'
    if ($null -eq $admins) { & $adMissing @('HY-013') 'ad-03-admin-accounts' }
    else {
        $a = @(& $rows $admins | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and [string](Get-PostureValue $_ 'SamAccountName') -ne 'krbtgt' })
        $bad = @($a | ForEach-Object {
                $issues = @()
                if ((Get-PostureValue $_ 'InProtectedUsers') -ne $true) { $issues += 'not in Protected Users' }
                if ((Get-PostureValue $_ 'AccountNotDelegated') -ne $true) { $issues += 'delegation allowed' }
                if ((Get-PostureValue $_ 'HasSpn') -eq $true) { $issues += 'has an SPN' }
                if ((Get-PostureValue $_ 'HasMailbox') -eq $true) { $issues += 'has a mailbox' }
                if ($null -ne (Get-PostureValue $_ 'PasswordAgeDays') -and [int](Get-PostureValue $_ 'PasswordAgeDays') -gt [int]$t.maxAdminPasswordAgeDays) { $issues += "password $((Get-PostureValue $_ 'PasswordAgeDays')) days old" }
                if ($issues.Count -gt 0) { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = ($issues -join ', ') } }
            })
        # An account that does not say who it is, whether it is on, or how it is protected has no answer.
        $said = (Test-PostureRowValue @(& $rows $admins) 'SamAccountName', 'Enabled') -and (Test-PostureRowValue $a 'InProtectedUsers', 'AccountNotDelegated', 'HasSpn', 'HasMailbox') -and (Test-PostureRowPresent $a 'PasswordAgeDays')
        $facts.adminAccounts = $(if ($said) { $a.Count } else { $null })
        $facts.adminAccountsWithIssues = $(if ($said) { $bad.Count } else { $null })
        $affected.adminAccountsWithIssues = @($bad)
    }

    $builtin = & $load 'ad-04-builtin-accounts'
    if ($null -eq $builtin) { & $adMissing @('HY-014', 'HY-015', 'HY-043') 'ad-04-builtin-accounts' }
    else {
        $facts.krbtgtPasswordAgeDays = & $num $builtin 'KrbtgtPasswordAgeDays'
        $facts.builtinAdministratorEnabled = & $flag $builtin 'BuiltinAdministratorEnabled'
        $facts.guestEnabled = & $flag $builtin 'GuestEnabled'
        # HY-043 (Maester AD-KRBTGT-03): the flags on the krbtgt account, 514 as Windows makes it. Evidence from a
        # collector before 0.4.1 does not carry them.
        $facts.krbtgtUserAccountControl = & $num $builtin 'KrbtgtUserAccountControl'
        if ($null -eq $facts.krbtgtUserAccountControl) { $notEvaluated['HY-043'] = 'ad-04-builtin-accounts.json does not say which flags the krbtgt account has; a Get-ADBaseline.ps1 before 0.4.1 did not read them. Run the one this version writes (Export-PostureCollector -Kind ActiveDirectory) and bring the result in with Import-PostureEvidence.' }
    }

    $deleg = & $load 'ad-05-delegation'
    if ($null -eq $deleg) { & $adMissing @('HY-017') 'ad-05-delegation' }
    else { $u = @(& $rows $deleg | Where-Object { (Get-PostureValue $_ 'Unconstrained') -eq $true -and (Get-PostureValue $_ 'IsDomainController') -ne $true }); $facts.unconstrainedDelegationNonDc = $(if (Test-PostureRowValue @(& $rows $deleg) 'Unconstrained', 'IsDomainController') { $u.Count } else { $null }); $affected.unconstrainedDelegationNonDc = @($u | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "$((Get-PostureValue $_ 'ObjectClass')) trusted for unconstrained delegation" } }) }

    $kerb = & $load 'ad-05-kerberoastable'; $asrep = & $load 'ad-05-asrep-roastable'
    if ($null -eq $kerb) { & $adMissing @('HY-018') 'ad-05-kerberoastable' }
    else { $k = @(& $rows $kerb | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false }); $facts.kerberoastableAccounts = $(if (Test-PostureRowValue @(& $rows $kerb) 'Enabled') { $k.Count } else { $null }); $affected.kerberoastableAccounts = @($k | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = "$(Format-PostureCount (Get-PostureValue $_ 'Spns') 'SPN' 'SPNs'), password $((Get-PostureValue $_ 'PasswordAgeDays')) days old$(if ((Get-PostureValue $_ 'AesOnly') -ne $true) { ', RC4 allowed' })$(if ((Get-PostureValue $_ 'Privileged')) { ', privileged' })" } }) }
    if ($null -eq $asrep) { & $adMissing @('HY-019') 'ad-05-asrep-roastable' }
    else { $r = @(& $rows $asrep | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false }); $facts.asrepRoastableAccounts = $(if (Test-PostureRowValue @(& $rows $asrep) 'Enabled') { $r.Count } else { $null }); $affected.asrepRoastableAccounts = @($r | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = 'Kerberos pre-authentication not required' } }) }

    $comp = & $load 'ad-06-computers-summary'
    if ($null -eq $comp) { & $adMissing @('HY-020') 'ad-06-computers-summary' }
    else {
        $facts.activeWindowsNonDc = & $num $comp 'ActiveWindowsNonDc'; $facts.windowsLapsComputers = & $num $comp 'WindowsLaps'; $facts.legacyLapsComputers = & $num $comp 'LegacyLaps'
        $facts.lapsPct = & $pct $facts.windowsLapsComputers $facts.activeWindowsNonDc
        if ($facts.activeWindowsNonDc -eq 0) { $notEvaluated['HY-020'] = 'No active Windows member computers.' }
        # A computer keeps its LAPS password in Active Directory or in Entra ID, and only the first shows in the domain
        # (Microsoft's page on Windows LAPS architecture, 2025-05-12; hybrid joined computers in Intune are to be set up
        # from there). Where Entra ID takes LAPS passwords, or it is not known whether it does, a share under the
        # threshold may be a fleet that backs up to Entra ID: no answer. Which computers do is behind a permission the app
        # does not ask for.
        elseif ($null -ne $facts.lapsPct -and $facts.lapsPct -lt [double]$t.minLapsPct) {
            $registration = & $load '02-device-registration-policy'
            $entraLaps = $(if ($null -ne $registration) { & $v $registration 'localAdminPassword.isEnabled' })
            if ($entraLaps -ne $false -or $null -eq $entraLaps) {
                $notEvaluated['HY-020'] = "Active Directory holds a Windows LAPS password for $($facts.windowsLapsComputers) of $($facts.activeWindowsNonDc) active Windows computers. $(if ($entraLaps -eq $true) { 'Entra ID takes LAPS passwords in this tenant too' } else { 'Whether Entra ID takes LAPS passwords in this tenant was not read (02-device-registration-policy.json)' }), and which computers keep theirs there is not read. DEV-045 and EP-004 judge that side."
            }
        }
        $facts.lapsSchemaPresent = ((& $v $comp 'WindowsLapsSchema') -eq $true) -or ((& $v $comp 'LegacyLapsSchema') -eq $true)
    }

    # HY-042: enabled computers with no sign-in in the window before the day the domain was read. Maester 3.0.0's
    # AD-DCOMP-06 looks for such computers but marks a domain that has them for investigation and does not fail it, so
    # no Maester test maps here. The list holds the enabled computers and is read a row at a time. LastLogon is empty for a computer that
    # never signed in (Active Directory keeps no lastLogonTimestamp for it), which counts.
    $collectedUtc = ConvertTo-PostureUtcDateTime (& $v $forest 'CollectedUtc')
    $inactive = @{ seen = 0; count = 0; vague = 0 }; $inactiveList = [System.Collections.Generic.List[object]]::new()
    $inactiveBefore = $(if ($collectedUtc) { $collectedUtc.AddDays(-[int]$t.maxComputerInactiveDays) })
    $haveComputers = Read-PostureEvidenceRow -Folder $Evidence -Name 'ad-06-computers' -OnRow {
        param($_row)
        $inactive.seen++
        if (-not (Test-PostureValuePresent $_row 'LastLogon')) { $inactive.vague++; return }
        $said = [string](& $v $_row 'LastLogon')
        $last = $(if ($said) { ConvertTo-PostureUtcDateTime (& $v $_row 'LastLogon') })
        if ($said -and -not $last) { $inactive.vague++; return }
        if ($last -and ($null -eq $inactiveBefore -or $last -ge $inactiveBefore)) { return }
        $inactive.count++
        if ($inactiveList.Count -lt 500) { $inactiveList.Add([ordered]@{ name = [string](& $v $_row 'Name'); detail = $(if ($last) { "last sign-in $($last.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { 'never signed in' }) }) }
    }
    if (-not $haveComputers) { & $adMissing @('HY-042') 'ad-06-computers' }
    else {
        $facts.inactiveComputers = $(if ($inactive.count -gt 0) { $inactive.count } elseif ($inactive.vague -gt 0 -or $inactive.seen -eq 0 -or $null -eq $inactiveBefore) { $null } else { 0 })
        $affected.inactiveComputers = $inactiveList.ToArray(); $affectedCounts.inactiveComputers = $inactive.count
        if ($null -eq $facts.inactiveComputers) {
            $notEvaluated['HY-042'] = $(if ($null -eq $inactiveBefore) { 'ad-01-forest-domain.json does not say when the domain was read (CollectedUtc), so how long ago a computer signed in is not known.' }
                elseif ($inactive.seen -eq 0) { 'ad-06-computers lists no computer, and every domain has one.' }
                else { "$(Format-PostureCount $inactive.vague 'row of ad-06-computers does' 'rows of ad-06-computers do') not say when the computer last signed in. Run Get-ADBaseline.ps1 again (Export-PostureCollector -Kind ActiveDirectory writes it with its instructions) and bring the result in with Import-PostureEvidence." })
        }
    }

    $users = & $load 'ad-07-users-summary'
    if ($null -eq $users) { & $adMissing @('HY-024', 'HY-026') 'ad-07-users-summary' }
    else {
        $facts.staleEnabledUsers = & $num $users 'StaleEnabled'; $facts.passwordNeverExpiresHumans = & $num $users 'PasswordNeverExpiresEnabledHumans'; $facts.enabledUsers = & $num $users 'Enabled'; $facts.staleUserPct = & $pct $facts.staleEnabledUsers $facts.enabledUsers
        $staleList = & $load 'ad-07-stale-users'; $neverList = & $load 'ad-07-password-never-expires'
        $affected.staleEnabledUsers = @(& $rows $staleList | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = $(if ((Get-PostureValue $_ 'LastLogon')) { "last logon $(Format-PostureUtcTime (Get-PostureValue $_ 'LastLogon'))" } else { 'never signed in' }) } })
        $affected.passwordNeverExpiresHumans = @(& $rows $neverList | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'SamAccountName'); detail = $(if ($setUtc = Format-PostureUtcTime (Get-PostureValue $_ 'PasswordLastSet')) { "password set $setUtc" } else { 'the evidence does not say when the password was set' }) } })
    }

    $trusts = & $load 'ad-01-trusts'
    if ($null -eq $trusts) { & $adMissing @('HY-027') 'ad-01-trusts' }
    else {
        # By the trust's attributes (MS-ADTS trustAttributes): an external trust is filtered when it is quarantined (0x4); a
        # forest trust (0x8) is filtered by default and no longer when it is treated as external (0x40), which "relaxes"
        # it to let SID history through. A trust within the forest (0x20) and one to a Kerberos realm are not judged.
        # Evidence from before 0.4.1 has no attributes and cannot tell the two kinds apart.
        $allTrusts = @(& $rows $trusts)
        $within = { param($x) ([int](Get-PostureNumber $x 'TrustAttributes') -band 0x20) -ne 0 }
        $tr = @($allTrusts | Where-Object { -not (& $within $_) })
        $facts.externalTrusts = $(if (Test-PostureRowValue $allTrusts 'TrustAttributes') { $tr.Count } else { $null })
        $weak = @($tr | ForEach-Object {
                $bits = Get-PostureNumber $_ 'TrustAttributes'; $kind = [string](Get-PostureValue $_ 'TrustType')
                if ($null -eq $bits) { return }
                $bits = [int]$bits
                $said = $(if ($bits -band 0x8) { if ($bits -band 0x40) { $(if ($bits -band 0x400) { 'forest trust set up for privileged access management, treated as external: SID history is let through' } else { 'forest trust treated as external: SID history is let through' }) } } elseif ($kind -in 'Uplevel', 'Downlevel' -and -not ($bits -band 0x4)) { 'external trust, SID filtering off' })
                if ($said) { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "$((Get-PostureValue $_ 'Direction')) $said" } }
            })
        # The kind decides only for a trust that is not a forest trust.
        $trustsSaid = (Test-PostureRowValue $allTrusts 'TrustAttributes') -and (Test-PostureRowValue @($tr | Where-Object { -not ([int](Get-PostureNumber $_ 'TrustAttributes') -band 0x8) }) 'TrustType')
        # A kind that is none of these (Get-ADTrust's names) is not known to be filtered, or to need it.
        $strange = @($tr | Where-Object { $null -ne (Get-PostureNumber $_ 'TrustAttributes') -and -not ([int](Get-PostureNumber $_ 'TrustAttributes') -band 0x8) -and [string](Get-PostureValue $_ 'TrustType') -notin 'Uplevel', 'Downlevel', 'MIT' })
        $trustsSaid = $trustsSaid -and $strange.Count -eq 0
        $facts.trustsWithoutSidFiltering = $(if ($weak.Count -gt 0 -or $trustsSaid) { $weak.Count } else { $null })
        $affected.trustsWithoutSidFiltering = $weak
        if ($null -eq $facts.trustsWithoutSidFiltering) { $notEvaluated['HY-027'] = $(if ((Test-PostureRowValue $allTrusts 'TrustAttributes') -and $strange.Count -gt 0) { "$(Format-PostureCount $strange.Count 'trust is' 'trusts are') of a kind this version does not know ($(@($strange | ForEach-Object { [string](Get-PostureValue $_ 'TrustType') } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')), so whether SID filtering applies to $(if ($strange.Count -eq 1) { 'it' } else { 'them' }) is not known." } else { 'ad-01-trusts.json does not say what each trust is set to (TrustAttributes, read since 0.4.1). Run Get-ADBaseline.ps1 again (Export-PostureCollector -Kind ActiveDirectory writes it with its instructions) and bring the result in with Import-PostureEvidence.' }) }
    }

    $entra = & $load 'ad-10-entra-accounts'
    if ($null -eq $entra) { & $adMissing @('HY-028', 'HY-037') 'ad-10-entra-accounts' }
    else {
        $facts.seamlessSsoPresent = & $flag $entra 'SeamlessSsoPresent'
        $facts.seamlessSsoKeyAgeDays = & $num $entra 'SeamlessSsoKeyAgeDays'
        $facts.cloudKerberosTrustPresent = & $flag $entra 'CloudKerberosTrustPresent'
        # HY-037 (Maester MT.1084): the account there is the account there, whoever looked. Not there counts only where the
        # collector looked by filter (LookedUpBy): before 0.4.1 it asked by name, and wrote false for a read that failed.
        $byFilter = (Get-PostureText $entra 'LookedUpBy') -eq 'filter'
        $facts.seamlessSsoDeployed = $(if ($facts.seamlessSsoPresent -eq $true) { $true } elseif ($facts.seamlessSsoPresent -eq $false -and $byFilter) { $false } else { $null })
        $rerun = 'Run the Get-ADBaseline.ps1 this version writes (Export-PostureCollector -Kind ActiveDirectory) and bring the result in with Import-PostureEvidence.'
        if ($null -eq $facts.seamlessSsoDeployed) { $notEvaluated['HY-037'] = $(if ($facts.seamlessSsoPresent -eq $false) { "A collector before 0.4.1 found no AZUREADSSOACC account, or could not read it: it wrote the two alike. $rerun" } else { "ad-10-entra-accounts.json does not say whether Seamless SSO is deployed. $rerun" }) }
        if ($facts.seamlessSsoDeployed -eq $false) { $notEvaluated['HY-028'] = 'Seamless SSO is not deployed (no AZUREADSSOACC account).' }
        elseif ($facts.seamlessSsoPresent -eq $false) { $notEvaluated['HY-028'] = "A collector before 0.4.1 found no AZUREADSSOACC account, or could not read it. $rerun" }
        elseif ($null -eq $facts.seamlessSsoPresent) { $notEvaluated['HY-028'] = 'ad-10-entra-accounts.json does not say whether Seamless SSO is deployed.' }
    }

    $adcs = & $load 'ad-09-adcs'; $tpl = & $load 'ad-09-adcs-templates'
    if ($null -eq $adcs) { & $adMissing @('HY-029') 'ad-09-adcs' }
    else {
        $facts.adcsPresent = & $flag $adcs 'Present'
        $esc1 = @(& $rows $tpl | Where-Object { (Get-PostureValue $_ 'Esc1Candidate') -eq $true })
        $facts.adcsEsc1Templates = $(if (Test-PostureRowValue @(& $rows $tpl) 'Esc1Candidate') { $esc1.Count } else { $null })
        $affected.adcsEsc1Templates = @($esc1 | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'published, enrollee supplies subject, client authentication, no approval or signature' } })
        if ($facts.adcsPresent -eq $false) { $notEvaluated['HY-029'] = 'No enrollment services in the forest (AD CS not present).' }
        elseif ($null -eq $facts.adcsPresent) { $notEvaluated['HY-029'] = 'ad-09-adcs.json does not say whether the forest has enrollment services.' }
    }

    $gpos = & $load 'ad-08-gpos'
    if ($null -ne $gpos) {
        $gp = @(& $rows $gpos); $facts.gpos = $gp.Count
        $withPassword = @($gp | Where-Object { (Get-PostureValue $_ 'HasCpassword') -eq $true }).Count
        # Whether the preference files in SYSVOL were read: the collector says so since 2026-11-21 (ad-08-gpos-summary,
        # and HasCpassword empty on each row when they were not). Not read is unknown, never "no stored password".
        $gpoSummary = & $load 'ad-08-gpos-summary'
        $notScanned = ($null -ne $gpoSummary -and (& $v $gpoSummary 'SysvolScanned') -eq $false) -or @($gp | Where-Object { -not (Test-PostureRowValue $_ 'HasCpassword') }).Count -gt 0
        $facts.gposWithCpassword = $(if ($notScanned -and $withPassword -eq 0) { $null } else { $withPassword })
        if ($null -eq $facts.gposWithCpassword) { $notEvaluated['HY-030'] = 'The Group Policy preference files in SYSVOL could not be read when Active Directory was collected, so whether a policy stores a password is unknown. Run Get-ADBaseline.ps1 again from a machine that can read SYSVOL (Export-PostureCollector -Kind ActiveDirectory writes it with its instructions) and bring the result in with Import-PostureEvidence.' }
        $facts.unlinkedGpos = & $count $gp 'Links' { [int](Get-PostureValue $_ 'Links') -eq 0 }
        $affected.gposWithCpassword = @($gp | Where-Object { (Get-PostureValue $_ 'HasCpassword') -eq $true } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'cpassword in the GPO report' } })
    }
    else { $notEvaluated['HY-030'] = 'ad-08-gpos.json was not collected (GroupPolicy module missing on the jump box, or the step failed).' }

    # A forest with more than one domain, read on one of them: the collector reads one domain for each run. The
    # checks on that domain's accounts, groups, policies and computers speak for that domain and no other. The
    # Recycle Bin and the certificate templates are the forest's and are whole.
    $inForest = [Math]::Max([int](& $v $forest 'DomainCount'), @(& $v $forest 'ForestDomains' | Where-Object { $_ }).Count)
    $readDomains = [Math]::Max(1, @(& $v $forest 'DomainsCollected' | Where-Object { $_ }).Count)
    if ($inForest -gt $readDomains) {
        $domainName = [string](& $v $forest 'DomainName'); $where = $(if ($domainName) { "the domain $domainName" } else { 'one domain' })
        foreach ($id in 'HY-010', 'HY-011', 'HY-012', 'HY-013', 'HY-014', 'HY-015', 'HY-016', 'HY-017', 'HY-018', 'HY-019', 'HY-020', 'HY-021', 'HY-022', 'HY-024', 'HY-025', 'HY-026', 'HY-027', 'HY-028', 'HY-030', 'HY-031', 'HY-037', 'HY-040', 'HY-041', 'HY-042', 'HY-043') {
            $already = $(if ($partial.ContainsKey($id)) { " $($partial[$id].note)" })
            $partial[$id] = @{
                note     = "Judged on $where, one of $inForest in the forest; the other $($inForest - $readDomains) were not read.$already"
                noAnswer = "Nothing wrong was found in $where, but the forest has $inForest domains and the other $($inForest - $readDomains) were not read: the collector reads one domain for each run, so there is no answer for the forest."
            }
        }
    }

    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; partial = $partial; reasons = $reasons; evidence = @('01-onprem-sync-features.json', 'ad-01-forest-domain.json') }
}
