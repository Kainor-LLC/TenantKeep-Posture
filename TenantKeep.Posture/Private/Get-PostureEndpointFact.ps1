# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureEndpointFact {
    <#
    .SYNOPSIS
        Fact provider for the endpoint domain (spec 4.11), policy state from Intune: security baselines, BitLocker,
        firewall, LAPS, Defender Antivirus settings, tamper protection, network protection, ASR rules and exclusions,
        SmartScreen, Office macros, Windows Hello for Business, update rings, macOS FileVault and hardening, Platform
        SSO, local group membership, iOS and macOS update policies, macOS antivirus, App Control for Business, mobile
        app protection and jailbreak detection, Endpoint Privilege Management, and policies that reach nobody.
    .DESCRIPTION
        Reads the settings catalog rows the Intune collector flattens (09-intune-policy-settings) and matches on the
        setting definition ids, which are self-describing. The ids and choice values used here are from the settings
        catalog as documented; each is tagged (verify) in the code until a live run confirms it. Effective state from
        Defender (what devices actually do) is a later collector; the gap between the two is the finding the spec
        asks for. Feature update profiles are judged against -AsOf, the time of the evaluation. Thresholds read: maxAsrRulesAudit, minOfficeMacroApps, maxQualityUpdateDeadlineDays, minEffectivePct,
        minMdeOnboardedPct, minCloudTimeoutSeconds, maxSignatureIntervalHours, minQuarantineDays, maxMtdHeartbeatDays. The def-* files from the Defender collector carry the effective state.
        Profile read: platforms, identityModel, byod, thirdParty.edr, and licenses (IntuneSuite) for EP-050 only when
        01-subscribed-skus, which says whether Endpoint Privilege Management is held, was read whole and lists no
        subscription.

        Settings catalog policies are judged one by one. A policy whose row does not say whom it reaches is left out
        of the facts, and they are worked out twice more, given as alternatives for the checks it bears on: at best
        (-UnknownReachAs Credit: its settings count toward what a check asks for, and nothing it turns off counts) and
        at worst (-UnknownReachAs Penalty: what it turns off counts, and nothing it sets counts toward a check). An
        answer stands only where all three agree (Invoke-PostureCheckEvaluation): a fail when even the best case
        fails, a pass when even the worst case passes. On the Defender Antivirus checks of several settings (EP-005,
        EP-026 to EP-029, EP-031), the best case takes each such policy in or out whole, all of its settings with it,
        and is the best combination of them, for up to ten policies that set what the check reads; past ten, each
        setting is bounded on its own as above, which can only leave a check without an answer. Each such policy, and the setting rows that name no policy in
        the list as one group, is worked out on its own as well (-OnlyUnknown, every other one left out as the
        provider's own facts leave it), so that a check names only the policies that bear on it. Those passes
        do not stream the per-device files again (-DeviceState): what they give does not turn on whom a policy reaches,
        so the facts the first pass found from them are carried into each.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        [Parameter()] [datetime] $AsOf = [datetime]::UtcNow,
        [Parameter(DontShow)] [ValidateSet('Credit', 'Penalty')] [string] $UnknownReachAs,
        [Parameter(DontShow)] [string] $OnlyUnknown,
        [Parameter(DontShow)] [System.Collections.IDictionary] $DeviceState
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxAsrRulesAudit = 0; minOfficeMacroApps = 3; maxQualityUpdateDeadlineDays = 7; minEffectivePct = 95; minMdeOnboardedPct = 100; minCloudTimeoutSeconds = 30; maxSignatureIntervalHours = 4; minQuarantineDays = 30; minIdentityAlertsClassifiedPct = 80; minIdentityAlerts = 5; maxMtdHeartbeatDays = 7 }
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
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    # The cause of a no answer the person can settle, by check (Invoke-PostureCheckEvaluation): asrSettings, unknownReach, mtdConnector.
    $causes = @{}
    # A check with nothing to judge in this tenant (EP-047 with no Windows device that can do it): none of something is not a pass.
    $notApplicable = @{}
    # A plain reason beside an answer (EP-001: the baseline another product does the work of).
    $reasons = @{}
    # A list of affected devices holds 500 at most; affectedCounts carries how many there are.
    $affectedCounts = @{}
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Intune; check errors.txt and the scopes)." } }

    $catalog = & $load '09-intune-config-profiles-settings-catalog'
    if ($null -eq $catalog) { return @{ available = $false; reason = '09-intune-config-profiles-settings-catalog.json was not collected, and the endpoint checks start from the Intune policies it lists (Invoke-PostureCollection -Collector Intune; check errors.txt and the scopes).' } }
    # Whom each settings catalog policy reaches (Get-PostureIntuneReach: reaches, cmOnly, none or unknown), the reading
    # the devices and experience domains take as well. Each check takes the reading that is harder to pass: a policy
    # counts toward a setting a check asks for only when it reaches (cmOnly does not), and a setting that turns a
    # protection off or sets it lower counts from a policy that reaches or is cmOnly, because the devices of the
    # collection get it.
    # An unknown policy is left out here. The alternatives (at the end) count it toward what a check asks for only
    # (-UnknownReachAs Credit, the best case) or toward what turns a protection off only (Penalty, the worst case).
    # With -OnlyUnknown (a policy's id, ':noid' for the policies with none, or ':rows' for the setting rows that name no
    # policy in the list), -UnknownReachAs counts that one source alone: every other unknown one is held, left out as
    # the provider's own facts leave it.
    $holding = $PSBoundParameters.ContainsKey('OnlyUnknown')
    $sourceOf = { param($Policy) $policyId = [string](Get-PostureValue $Policy 'Id'); if ($policyId) { $policyId } else { ':noid' } }
    $reachOf = {
        param($Policy)
        $reach = Get-PostureIntuneReach -Policy $Policy
        if ($reach -eq 'unknown' -and $holding -and (& $sourceOf $Policy) -ne $OnlyUnknown) { 'held' } else { $reach }
    }
    $policyById = @{}; $reachById = @{}
    foreach ($p in @(& $rows $catalog)) { $policyId = [string](Get-PostureValue $p 'Id'); $policyById[$policyId] = $p; if ($policyId) { $reachById[$policyId] = & $reachOf $p } }
    # Whether a policy's settings count, in this run, toward what a check asks for ($creditIn) and toward what turns a
    # protection off or sets it lower ($penaltyIn).
    $creditIn = { param([string] $Reach) $Reach -eq 'reaches' -or ($Reach -eq 'unknown' -and $UnknownReachAs -eq 'Credit') }
    $penaltyIn = { param([string] $Reach) $Reach -in 'reaches', 'cmOnly' -or ($Reach -eq 'unknown' -and $UnknownReachAs -eq 'Penalty') }
    # A setting row: its policy's reach, unknown when it names no policy in the list.
    $rowReach = { param($Row) $rowPolicy = [string](Get-PostureValue $Row 'PolicyId'); if ($rowPolicy -and $reachById.ContainsKey($rowPolicy)) { $reachById[$rowPolicy] } elseif ($holding -and $OnlyUnknown -ne ':rows') { 'held' } else { 'unknown' } }
    $unknownPolicies = @(& $rows $catalog | Where-Object { (& $reachOf $_) -eq 'unknown' })
    $assigned = @(& $rows $catalog | Where-Object { & $creditIn (& $reachOf $_) })
    $creditedPolicies = $assigned.Count
    # A policy that does not say which template it comes from could be the one asked for.
    $templatesSaid = Test-PostureRowPresent @(& $rows $catalog) 'TemplateFamily', 'TemplateDisplayName'
    $known = { param($Answer) if ($templatesSaid) { $Answer } else { $null } }
    # A policy's technologies and platforms, for the checks that ask for a policy of one kind on one platform, as
    # Microsoft's Zero Trust Assessment does (EP-003, EP-005, EP-017, EP-033 to EP-035). A policy that does not say
    # its platforms, or its technologies where they count, could be the one asked for.
    $platformsKnown = $templatesSaid -and (Test-PostureRowValue @(& $rows $catalog) 'Id', 'Platforms')
    $techKnown = $platformsKnown -and (Test-PostureRowPresent @(& $rows $catalog) 'Technologies')
    $flags = { param($Policy) @(([string](Get-PostureValue $Policy 'Technologies')) -split '\s*,\s*' | Where-Object { $_ }) }
    # An assigned policy of the template family on the platform (a word of Platforms), with every technology named.
    # -Among: the policies to look in, the credited ones less those a combination leaves out (EP-005, below).
    $assignedOf = {
        param([string] $Family, [string] $Platform, [string[]] $Technologies = @(), [object[]] $Among = $assigned)
        if (-not $platformsKnown -or ($Technologies.Count -gt 0 -and -not $techKnown)) { return $null }
        foreach ($p in $Among) {
            if ([string](Get-PostureValue $p 'TemplateFamily') -ne $Family -or [string](Get-PostureValue $p 'Platforms') -notmatch "(?i)\b$Platform\b") { continue }
            $has = & $flags $p
            if (-not @($Technologies | Where-Object { $_ -notin $has }).Count) { return $true }
        }
        $false
    }
    # Endpoint security policies (Zero Trust 24540, 24575 and 24784): Microsoft asks for the firewall and antivirus
    # policies of the endpoint security kind, the antivirus one managed through Defender for Endpoint, as EP-002 asks
    # for the disk encryption one. The same settings in a baseline or a settings catalog policy alone do not count.
    $facts.firewallPolicyAssigned = & $assignedOf 'endpointSecurityFirewall' 'windows10'
    $facts.avPolicyAssigned = & $assignedOf 'endpointSecurityAntivirus' 'windows10' @('mdm', 'microsoftSense')
    $facts.macAvPolicyAssigned = & $assignedOf 'endpointSecurityAntivirus' 'macOS' @('mdm', 'microsoftSense')

    # Security baselines (EP-001): settings catalog policies with the baseline template family. (verify) display names
    $baselines = @($assigned | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -eq 'baseline' })
    $facts.baselineWindows = & $known (@($baselines | Where-Object { [string](Get-PostureValue $_ 'TemplateDisplayName') -match '(?i)security baseline for windows' }).Count -gt 0)
    $facts.baselineDefender = & $known (@($baselines | Where-Object { [string](Get-PostureValue $_ 'TemplateDisplayName') -match '(?i)defender for endpoint' }).Count -gt 0)
    $facts.baselineEdge = & $known (@($baselines | Where-Object { [string](Get-PostureValue $_ 'TemplateDisplayName') -match '(?i)edge' }).Count -gt 0)
    # Another endpoint detection product named in the profile: the Defender for Endpoint baseline configures Defender,
    # so it is not asked for, and the value the report shows says which product. One that is assigned stays
    # $true. Not knowing whether it is assigned takes no answer away: the other two baselines decide.
    $edr = $(if ($OrgProfile.Contains('thirdParty') -and $OrgProfile['thirdParty'] -and $OrgProfile['thirdParty'].Contains('edr')) { [string]$OrgProfile['thirdParty']['edr'] } else { '' })
    if ($edr -and $edr -ne 'none') {
        if ($facts.baselineDefender -ne $true) { $facts.baselineDefender = "not required ($edr)" }
        $reasons['EP-001'] = "The Defender for Endpoint baseline was left out, because the profile names $edr for endpoint detection; verify that protection there."
    }
    $affected.baselinesMissing = @(@(@('Windows baseline', $facts.baselineWindows), @('Defender for Endpoint baseline', $facts.baselineDefender), @('Edge baseline', $facts.baselineEdge)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'no assigned security baseline of this type'; moduleLabel = $true } })

    # Endpoint Privilege Management (EP-050, Zero Trust 51001), where the tenant holds its service plan: an assigned
    # elevation settings policy and an assigned elevation rules policy, by the template names Microsoft's test reads
    # (verify on a live policy).
    $skus = & $load '01-subscribed-skus'
    # Why it is not known, by what became of the list: not collected, or read in part, is collected again; read whole
    # and empty, Graph listed no subscription and collecting again reads the same list, so only the profile can say
    # (the engine's licence gate says the same), and of its licence names only the Intune Suite includes the plan.
    $skuRows = @(& $rows $skus)
    $skuPartial = @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '01-subscribed-skus' }).Count -gt 0
    $epmHeld = Test-PostureServicePlanHeld -Sku $skuRows -Plan 'Intune-EPM'
    $epmUnknown = $null
    if ($null -ne $skus -and -not $skuPartial -and $skuRows.Count -eq 0) {
        $named = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
        if ($named -and @($named.held) -contains 'IntuneSuite') { $epmHeld = $true; $reasons['EP-050'] = 'Whether the tenant holds Endpoint Privilege Management is read from the profile: 01-subscribed-skus.json was read and lists no subscription, and the profile names the Intune Suite, which includes it.' }
        else { $epmUnknown = "01-subscribed-skus.json was read and lists no subscription, and the profile names no licence that includes Endpoint Privilege Management (IntuneSuite). Name it in the profile (New-PostureProfile -Licenses) if the tenant holds it." }
    }
    elseif ($skuPartial -and $epmHeld -ne $true) { $epmHeld = $null; $epmUnknown = "01-subscribed-skus.json was read in part (Run Health says why; $(Get-PostureResumeCommand -Collector Entra))." }
    elseif ($null -eq $skus) { $epmUnknown = "01-subscribed-skus.json was not collected ($(Get-PostureResumeCommand -Collector Entra))." }
    else { $epmUnknown = "01-subscribed-skus.json does not say a subscription's state or service plans. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    if ($epmHeld -eq $false) { $notApplicable['EP-050'] = 'No enabled subscription includes Endpoint Privilege Management (the Intune-EPM service plan).' }
    elseif ($null -eq $epmHeld) { $notEvaluated['EP-050'] = "Whether the tenant holds Endpoint Privilege Management is not known: $epmUnknown" }
    $epm = @(& $rows $catalog | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -eq 'endpointSecurityEndpointPrivilegeManagement' })
    $epmKnown = (Test-PostureRowPresent @(& $rows $catalog) 'TemplateFamily') -and (Test-PostureRowValue $epm 'TemplateDisplayName') -and -not @($epm | Where-Object { $epmReach = & $reachOf $_; ($epmReach -eq 'unknown' -and $UnknownReachAs -ne 'Credit') -or $epmReach -eq 'held' }).Count
    $epmOf = { param([string] $Kind) if (@($epm | Where-Object { [string](Get-PostureValue $_ 'TemplateDisplayName') -match $Kind -and (& $creditIn (& $reachOf $_)) }).Count -gt 0) { $true } elseif ($epmKnown) { $false } else { $null } }
    $facts.epmSettingsAssigned = & $epmOf '(?i)elevation settings'
    $facts.epmRulesAssigned = & $epmOf '(?i)elevation rules'

    # Update profiles of the template kind (EP-033, EP-034): a profile that does not say its kind or how often it is
    # assigned could be the one asked for.
    $templates = & $load '09-intune-config-profiles-templates'
    $templatesKnown = $null -ne $templates -and (Test-PostureRowValue @(& $rows $templates) 'Type', 'Assignments')

    # Settings catalog rows: every match is "some policy that reaches somebody sets this" (the rows of $win and $mac),
    # and a setting that turns a protection off or sets it lower is read from every policy whose devices get it (the
    # rows of $winAny), Configuration Manager collections too ($reachOf).
    $settings = & $load '09-intune-policy-settings'
    $settingIds = @('EP-002', 'EP-003', 'EP-004', 'EP-005', 'EP-006', 'EP-007', 'EP-008', 'EP-009', 'EP-010', 'EP-011', 'EP-012', 'EP-013', 'EP-015', 'EP-016', 'EP-017', 'EP-026', 'EP-027', 'EP-028', 'EP-029', 'EP-030', 'EP-031', 'EP-032', 'EP-033', 'EP-036', 'EP-047', 'EP-048', 'EP-049')
    $creditedRows = 0
    # The members of Graph beta's deviceManagementConfigurationPlatforms but its unknownFutureValue sentinel, which says
    # Graph held the real name back: a row on that, or on a name not in the list, is a platform not known.
    $knownPlatforms = 'none', 'android', 'iOS', 'macOS', 'windows10X', 'windows10', 'linux', 'androidEnterprise', 'aosp', 'visionOS', 'tvOS'
    $platformsUnknown = @(if ($null -ne $settings) { & $rows $settings | Where-Object { [string](Get-PostureValue $_ 'Platforms') } | ForEach-Object { $row = $_; ([string](Get-PostureValue $row 'Platforms')) -split '[\s,]+' | Where-Object { $_ -and $_ -notin $knownPlatforms } | ForEach-Object { "$([string](Get-PostureValue $row 'PolicyName')): $_" } } | Select-Object -Unique })
    if ($null -eq $settings) { & $missing $settingIds '09-intune-policy-settings' }
    # A setting row that does not say its definition or its platforms, or does not carry its value (empty for a kind
    # of setting the collector does not read), could be the one asked for. So could a policy of the catalog that does
    # not say its template.
    elseif (-not $templatesSaid -or -not (Test-PostureRowValue @(& $rows $settings) 'SettingDefinitionId') -or -not (Test-PostureRowPresent @(& $rows $settings) 'Value', 'Platforms')) { foreach ($id in $settingIds) { $notEvaluated[$id] = "A row of 09-intune-policy-settings.json does not say its setting, its platforms or its value, or a policy does not say its template. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } }
    # A row whose platforms name one TenantKeep does not know could be a Windows or macOS row under a name of its own,
    # and the rows below are sorted by platform: read as neither, a setting it holds would be dropped, and a check could
    # pass without it. The names known are those of Graph beta's deviceManagementConfigurationPlatforms, a list of flags
    # written comma-separated (verify on a policy with more than one); unknownFutureValue is Graph withholding a name.
    elseif ($platformsUnknown.Count -gt 0) {
        foreach ($id in $settingIds) { $notEvaluated[$id] = "A row of 09-intune-policy-settings.json names a platform TenantKeep does not know (policy and platform: $(@($platformsUnknown | Select-Object -First 3) -join '; ')$(if ($platformsUnknown.Count -gt 3) { "; and $($platformsUnknown.Count - 3) more" })), so whether its setting reaches Windows or macOS devices is not known. Check the policy's platform in the Intune admin center. unknownFutureValue means Graph did not name it: collect Intune again ($(Get-PostureResumeCommand -Collector Intune)), which asks for every name." }
    }
    else {
        # Every row saved, for EP-048 and EP-049, which read whom each policy reaches themselves.
        $saved = @(& $rows $settings)
        $all = @($saved | Where-Object { & $creditIn (& $rowReach $_) })
        $creditedRows = $all.Count
        $win = @($all | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)windows' })
        $mac = @($all | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)macos' })
        $winAny = @($saved | Where-Object { (& $penaltyIn (& $rowReach $_)) -and [string](Get-PostureValue $_ 'Platforms') -match '(?i)windows' })
        $winUnknown = @($saved | Where-Object { (& $rowReach $_) -eq 'unknown' -and [string](Get-PostureValue $_ 'Platforms') -match '(?i)windows' })
        $hasWinAny = { param([string] $IdPattern, [string] $ValuePattern = '.') @($winAny | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and [string](Get-PostureValue $_ 'Value') -match $ValuePattern }).Count -gt 0 }
        $hasWin = { param([string] $IdPattern, [string] $ValuePattern = '.') @($win | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and [string](Get-PostureValue $_ 'Value') -match $ValuePattern }).Count -gt 0 }
        $hasMac = { param([string] $IdPattern, [string] $ValuePattern = '.') @($mac | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and [string](Get-PostureValue $_ 'Value') -match $ValuePattern }).Count -gt 0 }

        # BitLocker (EP-002). Ids confirmed on a live policy 2026-10-14: encryptionmethodwithxtsosdropdown_name _7 is XTS-AES 256,
        # configuretpmusagedropdown_name _1 requires TPM, osrequireactivedirectorybackup_name _1 escrows to Entra before enabling.
        $facts.bitlockerPolicyAssigned = @($assigned | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -eq 'endpointSecurityDiskEncryption' }).Count -gt 0
        $facts.bitlockerRequireEncryption = & $hasWin 'bitlocker_requiredeviceencryption$' '_1$'
        $facts.bitlockerXtsAes256Os = & $hasWin 'encryptionmethodwithxtsos(dropdown_name|type)$' '_7$'
        $facts.bitlockerSilent = & $hasWin 'bitlocker_allowwarningforotherdiskencryption$' '_0$'
        $facts.bitlockerTpmStartup = (& $hasWin 'systemdrivesrequirestartupauthentication$' '_1$') -and (& $hasWin 'configuretpmusagedropdown_name$' '_1$')
        $facts.bitlockerEscrowRequired = & $hasWin 'osrequireactivedirectorybackup' '_1$'
        $affected.bitlockerGaps = @(@(@('require device encryption', $facts.bitlockerRequireEncryption), @('XTS-AES 256 for the OS drive', $facts.bitlockerXtsAes256Os), @('silent enablement', $facts.bitlockerSilent), @('TPM required at startup', $facts.bitlockerTpmStartup), @('recovery key escrow required before enabling', $facts.bitlockerEscrowRequired)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'not set in any assigned Windows policy'; moduleLabel = $true } })

        # Firewall (EP-003). Ids confirmed 2026-10-14: vendor_msft_firewall_mdmstore_<profile>profile_enablefirewall _true
        $facts.firewallDomain = & $hasWin 'firewall_mdmstore_domainprofile_enablefirewall$' '_true$'
        $facts.firewallPrivate = & $hasWin 'firewall_mdmstore_privateprofile_enablefirewall$' '_true$'
        $facts.firewallPublic = & $hasWin 'firewall_mdmstore_publicprofile_enablefirewall$' '_true$'
        $affected.firewallProfilesOff = @(@(@('domain', $facts.firewallDomain), @('private', $facts.firewallPrivate), @('public', $facts.firewallPublic)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = "$($_[0]) profile"; detail = 'firewall not enabled by an assigned policy' } })

        # LAPS (EP-004). Ids confirmed 2026-10-14: backupdirectory _1 is Entra; postauthenticationactions 1, 3, 5 and 11
        # include a password reset (LAPS CSP, ms.date 2026-10-14; the catalog's suffix for 11 is verify)
        $facts.lapsBackupToEntra = & $hasWin 'laps_policies_backupdirectory$' '_1$'
        $facts.lapsResetAfterUse = & $hasWin 'laps_policies_postauthenticationactions$' '_(1|3|5|11)$'

        # EP-047 (Zero Trust 24560): one assigned account protection policy for Windows backs the password up, to Entra
        # or Active Directory, and has Windows LAPS manage the account itself, which Microsoft recommends "at all times"
        # but for rare needs (Windows LAPS account management modes, ms.date 2025-05-12). Windows does it from Windows 11
        # 24H2 (build 26100) on. The ids are Microsoft's test's own (verify on a live policy).
        $lapsIds = 'device_vendor_msft_laps_policies_backupdirectory', 'device_vendor_msft_laps_policies_automaticaccountmanagementenabled'
        $lapsRows = @($all | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -in $lapsIds })
        $lapsPolicies = @($assigned | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -eq 'endpointSecurityAccountProtection' -and [string](Get-PostureValue $_ 'Platforms') -match '(?i)\bwindows10\b' })
        $managed = @($lapsPolicies | Where-Object {
                $lapsId = [string](Get-PostureValue $_ 'Id')
                $mine = @(if ($lapsId) { $lapsRows | Where-Object { [string](Get-PostureValue $_ 'PolicyId') -eq $lapsId } })
                @($mine | Where-Object { [string](Get-PostureValue $_ 'Value') -match '_backupdirectory_[12]$' }).Count -gt 0 -and @($mine | Where-Object { [string](Get-PostureValue $_ 'Value') -match '_automaticaccountmanagementenabled_true$' }).Count -gt 0
            })
        $facts.lapsManagesAccount = $(if ($managed.Count -gt 0) { $true } elseif ($platformsKnown -and (Test-PostureRowValue $lapsRows 'PolicyId', 'Value')) { $false } else { $null })
        $builds = & $load '09-intune-summary-windows-builds'
        if ($null -eq $builds) { & $missing @('EP-047') '09-intune-summary-windows-builds' }
        else {
            $buildOf = @(& $rows $builds | ForEach-Object { if ([string](Get-PostureValue $_ 'Name') -match '^10\.0\.(\d+)') { [int]$Matches[1] } else { 0 } })
            $facts.lapsCanManageAccount = $(if (@($buildOf | Where-Object { $_ -ge 26100 }).Count -gt 0) { $true } elseif ($buildOf -contains 0) { $null } else { $false })
            if ($null -eq $facts.lapsCanManageAccount) { $notEvaluated['EP-047'] = 'A Windows device in Intune does not say its build, and none of the others runs Windows 11 24H2 or later, where Windows LAPS can manage the account itself.' }
            elseif (-not $facts.lapsCanManageAccount) { $notApplicable['EP-047'] = 'No Windows device in Intune runs Windows 11 24H2 or later, where Windows LAPS can manage the account itself.' }
        }

        # EP-048 (Zero Trust 41051) and EP-049 (41119): policies that reach nobody. The settings of assigned policies, and
        # those of unassigned ones, which the collector saves for these two checks alone.
        $drafts = & $load '09-intune-unassigned-policy-settings'
        $bothRows = @($saved + @(& $rows $drafts))
        $everyKnown = $platformsKnown -and (Test-PostureRowValue $bothRows 'PolicyId', 'SettingDefinitionId')
        if ($null -eq $drafts) { & $missing @('EP-048', 'EP-049') '09-intune-unassigned-policy-settings' }
        elseif (-not $everyKnown) { foreach ($id in 'EP-048', 'EP-049') { $notEvaluated[$id] = "A settings catalog policy does not say its id, or a setting does not say its policy. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } }
        else {
            # Whom a policy reaches, from its targets alone (Get-PostureIntuneReach -TargetsOnly): a group, all users or
            # all devices is somebody, with a filter or without; an excluded group or a Configuration Manager collection
            # alone is nobody, as Microsoft's test counts. null is not known.
            $reaches = {
                param([string] $PolicyId)
                switch (Get-PostureIntuneReach -Policy $policyById[$PolicyId] -TargetsOnly) { 'reaches' { $true } 'unknown' { $null } default { $false } }
            }
            $nameOf = { param([string] $PolicyId) $said = [string](Get-PostureValue $policyById[$PolicyId] 'Name'); if ($said) { $said } else { $PolicyId } }
            $storageIds = @($bothRows | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match '^(device_vendor_msft_defender_configuration_devicecontrol|device_vendor_msft_policy_config_(admx_removablestorage_|storage_removable))' } | ForEach-Object { [string](Get-PostureValue $_ 'PolicyId') } | Sort-Object -Unique)
            $storage = @($storageIds | ForEach-Object { @{ id = $_; reaches = (& $reaches $_) } })
            $facts.deviceControlReaches = $(if (@($storage | Where-Object { $_.reaches -eq $true }).Count -gt 0) { $true } elseif (@($storage | Where-Object { $null -eq $_.reaches }).Count -gt 0) { $null } else { $false })
            $affected.deviceControlUnassigned = @($storage | Where-Object { $_.reaches -eq $false } | ForEach-Object { [ordered]@{ name = (& $nameOf $_.id); detail = 'assigned to no group, not to all users and not to all devices' } })
            if ($storage.Count -eq 0) { $notApplicable['EP-048'] = 'No settings catalog policy sets device control or removable storage, so there is none to assign. Removable storage controlled some other way (a template or custom profile, Group Policy, another product) is not read here.' }
            # Disable Local Admin Merge: every policy that carries it sets Yes and reaches somebody.
            $mergeRows = @($bothRows | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -eq 'device_vendor_msft_defender_configuration_disablelocaladminmerge' })
            $mergePolicies = @($mergeRows | ForEach-Object { [string](Get-PostureValue $_ 'PolicyId') } | Sort-Object -Unique | ForEach-Object {
                    $mergeId = $_
                    $values = @($mergeRows | Where-Object { [string](Get-PostureValue $_ 'PolicyId') -eq $mergeId } | ForEach-Object { [string](Get-PostureValue $_ 'Value') })
                    $to = & $reaches $mergeId
                    @{ id = $mergeId; off = @($values -match '_0$').Count -gt 0; reaches = $to; unsure = $null -eq $to -or @($values -notmatch '_[01]$').Count -gt 0 }
                })
            $mergeBad = @($mergePolicies | Where-Object { $_.off -or $_.reaches -eq $false })
            $facts.avMergePolicyProblems = $(if ($mergeBad.Count -gt 0 -or @($mergePolicies | Where-Object { $_.unsure }).Count -eq 0) { $mergeBad.Count } else { $null })
            $affected.avMergePolicyProblems = @($mergeBad | ForEach-Object { [ordered]@{ name = (& $nameOf $_.id); detail = $(if ($_.off) { 'sets Disable Local Admin Merge to No' } else { 'sets Disable Local Admin Merge to Yes and is assigned to nobody' }) } } | Sort-Object { $_.name })
            if ($mergePolicies.Count -eq 0) { $notApplicable['EP-049'] = 'No settings catalog policy carries Disable Local Admin Merge (EP-030 asks for one).' }
        }

        # Defender Antivirus (EP-005, EP-026 to EP-031) and network protection (EP-007). Ids confirmed 2026-10-14.
        # Every assigned Windows policy that sets one of these is judged: at least one has to set it to a value the check
        # accepts, and none may set it to another, because the devices that policy reaches do not get the protection
        # (decided 2026-11-30). A policy that leaves the setting out turns nothing off and is not counted. Maester 3.0.0
        # reads its tests the same way by default (EffectivePolicy), but counts only assigned policies made from the
        # Defender Antivirus template, so they stay planned. A setting left at its default everywhere is not enforced,
        # and a local administrator can change it.
        $avOff = [System.Collections.Generic.List[object]]::new()
        $everyAv = {
            # -From and -Against stand in for $win and $winAny when the best case tries a combination of the policies
            # whose reach is not known; -Quiet lists nothing then.
            param([string] $Ids, [string] $IdPattern, [scriptblock] $Accept, [string] $Label, [object[]] $From = $win, [object[]] $Against = $winAny, [switch] $Quiet)
            # Accepted from a policy that reaches somebody; turned off or set lower by any policy whose devices get it.
            # A row counts as set when its value is one the check accepts, or is not read (it could be): a value the
            # check refuses never helps, even in the best case.
            $set = @($From | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and (-not [string](Get-PostureValue $_ 'Value') -or (& $Accept ([string](Get-PostureValue $_ 'Value')))) })
            $bad = @($Against | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and -not (& $Accept ([string](Get-PostureValue $_ 'Value'))) })
            $unread = @($bad | Where-Object { -not [string](Get-PostureValue $_ 'Value') })
            if (-not $Quiet) { foreach ($b in @($bad | Where-Object { [string](Get-PostureValue $_ 'Value') })) { $avOff.Add(@{ ids = $Ids; label = $Label; policy = [string](Get-PostureValue $b 'PolicyName') }) } }
            # An empty value is a kind of setting the collector does not read: it could be either.
            if ($bad.Count -gt $unread.Count) { $false } elseif ($unread.Count -gt 0) { $null } else { $set.Count -gt 0 }
        }
        $choice = { param([string] $Suffix) { param([string] $Value) $Value -match $Suffix }.GetNewClosure() }
        # What to list for a check: each setting no assigned policy sets, and each policy that turns one off or sets it lower.
        $avList = {
            param([string] $Ids, [object[]] $Settings)
            $here = @($avOff | Where-Object { $_.ids -eq $Ids })
            @(@($Settings | Where-Object { $label = $_[0]; $_[1] -eq $false -and @($here | Where-Object { $_.label -eq $label }).Count -eq 0 } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'not set in any assigned Windows policy'; moduleLabel = $true } }) +
                @($here | ForEach-Object { [ordered]@{ name = $_.label; detail = "the policy $($_.policy) turns it off or sets it lower than this check asks"; moduleLabel = $true } }))
        }
        # The choices of EP-005, EP-026 and EP-027, each a fact of its check: the fact, the setting, the values the check
        # accepts and the name the list gives it. schedulescanday: 0 is every day, 1 to 7 a weekday, 8 never.
        # realtimescandirection: 0 is both directions, 1 incoming files only, 2 outgoing only.
        $avChoices = [ordered]@{
            'EP-005' = @(
                @('avRealTime', 'defender_allowrealtimemonitoring$', '_1$', 'real-time protection'),
                @('avCloudProtection', 'defender_allowcloudprotection$', '_1$', 'cloud-delivered protection'),
                @('avPua', 'defender_puaprotection$', '_1$', 'PUA protection block'),
                @('avSampleSubmission', 'defender_submitsamplesconsent$', '_(1|3)$', 'automatic sample submission'),
                @('avScheduledScan', 'defender_schedulescanday$', '_([0-7])$', 'scheduled scan day')
            )
            'EP-026' = @(
                @('avArchiveScanning', 'defender_allowarchivescanning$', '_1$', 'archives'),
                @('avEmailScanning', 'defender_allowemailscanning$', '_1$', 'email'),
                @('avScriptScanning', 'defender_allowscriptscanning$', '_1$', 'scripts'),
                @('avRemovableDriveScanning', 'defender_allowfullscanremovabledrivescanning$', '_1$', 'removable drives in a full scan'),
                @('avNetworkFileScanning', 'defender_allowscanningnetworkfiles$', '_1$', 'files on the network')
            )
            'EP-027' = @(
                @('avBehaviorMonitoring', 'defender_allowbehaviormonitoring$', '_1$', 'behaviour monitoring'),
                @('avBothDirections', 'defender_realtimescandirection$', '_0$', 'scanning in both directions')
            )
        }
        # The facts of one of those checks, from the rows given as $everyAv takes them.
        $avChoiceFacts = {
            param([string] $Check, [object[]] $From = $win, [object[]] $Against = $winAny, [switch] $Quiet)
            $f = [ordered]@{}
            foreach ($s in $avChoices[$Check]) { $f[$s[0]] = & $everyAv $Check $s[1] (& $choice $s[2]) $s[3] -From $From -Against $Against -Quiet:$Quiet }
            $f
        }
        # Each choice's fact, and what to list for the check.
        $avChoiceTake = {
            param([string] $Check)
            $f = & $avChoiceFacts $Check
            foreach ($k in @($f.get_Keys())) { $facts[$k] = $f[$k] }
            @(& $avList $Check @($avChoices[$Check] | ForEach-Object { , @($_[3], $facts[$_[0]]) }))
        }
        $affected.avGaps = @(& $avChoiceTake 'EP-005')
        # tamperprotection_options 0 is enabled.
        $facts.tamperProtection = & $hasWin 'tamperprotection' '_0$'
        $affected.avScanGaps = @(& $avChoiceTake 'EP-026')
        $affected.avWatchGaps = @(& $avChoiceTake 'EP-027')
        # cloudblocklevel: 0 is the default, 2 High, 4 High Plus, 6 zero tolerance.
        # Numbers (a timeout in seconds, an interval in hours, days of retention): the weakest value a policy whose
        # devices get it sets is the one judged, and none set by a policy that reaches somebody reads as 0, which no
        # threshold accepts.
        $numbers = { param([string] $IdPattern, [object[]] $From = $winAny) @($From | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern } | ForEach-Object { $n = 0; if ([int]::TryParse([string](Get-PostureValue $_ 'Value'), [ref]$n)) { $n } }) }
        $setBy = { param([string] $IdPattern, [object[]] $From = $win) @(& $numbers $IdPattern $From).Count -gt 0 }
        # Above the cap ($combineAtMost, below), the best case is bounded setting by setting: a policy whose reach is
        # not known adds its number only where no policy known to reach somebody sets it (otherwise leaving it out is
        # best), and then the one most favourable to the check ($Pick).
        $bestUnknown = {
            param([string] $IdPattern, [scriptblock] $Pick)
            if ($UnknownReachAs -ne 'Credit' -or @(& $numbers $IdPattern @($win | Where-Object { (& $rowReach $_) -ne 'unknown' })).Count -gt 0) { return }
            $offered = @(& $numbers $IdPattern $winUnknown)
            if ($offered.Count -gt 0) { & $Pick $offered }
        }
        # The policies whose number falls short, by name, once the check's own threshold is known.
        $short = {
            param([string] $IdPattern, [string] $Label, [scriptblock] $Enough)
            @($winAny | Where-Object { $n = 0; [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and [int]::TryParse([string](Get-PostureValue $_ 'Value'), [ref]$n) -and -not (& $Enough $n) } | ForEach-Object { [ordered]@{ name = $Label; detail = "the policy $([string](Get-PostureValue $_ 'PolicyName')) sets it to $(Get-PostureValue $_ 'Value')"; moduleLabel = $true } })
        }
        # A row with no value (a kind of setting the collector does not read) could be lower: with none of the others
        # short, there is no answer.
        $unreadNumber = { param([string] $IdPattern, [object[]] $From = $win, [object[]] $Against = $winAny) @(@($From) + @($Against) | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern -and -not [string](Get-PostureValue $_ 'Value') }).Count -gt 0 }
        # The facts of EP-028, EP-029 and EP-031, each check's together, from the rows that count toward what the check
        # asks for ($From) and toward what turns it off or sets it lower ($Against), with the numbers the bounded best
        # case adds ($Added). set: a policy that reaches somebody sets the number.
        $avNumberIds = @{ 'EP-028' = 'defender_(cloudblocklevel|cloudextendedtimeout)$'; 'EP-029' = 'defender_(checkforsignaturesbeforerunningscan|signatureupdateinterval)$'; 'EP-031' = 'defender_daystoretaincleanedmalware$' }
        $avNumberFacts = @{
            'EP-028' = {
                param([object[]] $From, [object[]] $Against, [object[]] $Added = @(), [switch] $Quiet)
                $timeouts = @(@(& $numbers 'defender_cloudextendedtimeout$' $Against) + @($Added))
                $set = & $setBy 'defender_cloudextendedtimeout$' $From
                $f = [ordered]@{ avCloudBlockHigh = (& $everyAv 'EP-028' 'defender_cloudblocklevel$' (& $choice '_(2|4|6)$') 'cloud block level High' -From $From -Against $Against -Quiet:$Quiet); avCloudTimeoutSeconds = $(if ($set) { [int]($timeouts | Measure-Object -Minimum).Minimum } else { 0 }); set = $set }
                if ((& $unreadNumber 'defender_cloudextendedtimeout$' $From $Against) -and (-not $set -or $f.avCloudTimeoutSeconds -ge [int]$t.minCloudTimeoutSeconds)) { $f.avCloudTimeoutSeconds = $null }
                $f
            }
            'EP-029' = {
                param([object[]] $From, [object[]] $Against, [object[]] $Added = @(), [switch] $Quiet)
                # 0 is no interval of its own (Windows Update decides), so it is the weakest; otherwise the longest is.
                $intervals = @(@(& $numbers 'defender_signatureupdateinterval$' $Against) + @($Added))
                $set = & $setBy 'defender_signatureupdateinterval$' $From
                $f = [ordered]@{ avSignaturesBeforeScan = (& $everyAv 'EP-029' 'defender_checkforsignaturesbeforerunningscan$' (& $choice '_1$') 'signatures checked before a scan' -From $From -Against $Against -Quiet:$Quiet); avSignatureIntervalHours = $(if (-not $set -or $intervals -contains 0) { 0 } else { [int]($intervals | Measure-Object -Maximum).Maximum }); set = $set }
                if ((& $unreadNumber 'defender_signatureupdateinterval$' $From $Against) -and (-not $set -or ($f.avSignatureIntervalHours -ge 1 -and $f.avSignatureIntervalHours -le [int]$t.maxSignatureIntervalHours))) { $f.avSignatureIntervalHours = $null }
                $f
            }
            'EP-031' = {
                param([object[]] $From, [object[]] $Against, [object[]] $Added = @(), [switch] $Quiet)
                # daystoretaincleanedmalware: a number of days, and 0 keeps quarantined items until someone removes them
                # (verify the meaning of 0 against the policy CSP on a device). The shortest a policy keeps them is judged.
                $retained = @(@(& $numbers 'defender_daystoretaincleanedmalware$' $Against) + @($Added))
                $set = & $setBy 'defender_daystoretaincleanedmalware$' $From
                $days = @($retained | Where-Object { $_ -ne 0 })
                $f = [ordered]@{ avQuarantineKeptForever = ($set -and $days.Count -eq 0); avQuarantineDays = $(if ($set -and $days.Count) { [int]($days | Measure-Object -Minimum).Minimum } else { 0 }); set = $set }
                if ((& $unreadNumber 'defender_daystoretaincleanedmalware$' $From $Against) -and (-not $set -or $f.avQuarantineKeptForever -or $f.avQuarantineDays -ge [int]$t.minQuarantineDays)) { $f.avQuarantineKeptForever = $null; $f.avQuarantineDays = $null }
                $f
            }
        }
        $cloud = & $avNumberFacts['EP-028'] $win $winAny @(& $bestUnknown 'defender_cloudextendedtimeout$' { param($Offered) ($Offered | Measure-Object -Maximum).Maximum })
        $facts.avCloudBlockHigh = $cloud.avCloudBlockHigh; $facts.avCloudTimeoutSeconds = $cloud.avCloudTimeoutSeconds
        $affected.avCloudGaps = @(@(& $avList 'EP-028' @(, @('cloud block level High', $facts.avCloudBlockHigh))) + @($(if (-not $cloud.set) { [ordered]@{ name = 'cloud extended timeout'; detail = 'not set in any assigned Windows policy'; moduleLabel = $true } })) + @(& $short 'defender_cloudextendedtimeout$' 'cloud extended timeout' { param($n) $n -ge [int]$t.minCloudTimeoutSeconds }))
        $signature = & $avNumberFacts['EP-029'] $win $winAny @(& $bestUnknown 'defender_signatureupdateinterval$' { param($Offered) $positive = @($Offered | Where-Object { $_ -gt 0 } | Sort-Object); if ($positive.Count) { $positive[0] } else { 0 } })
        $facts.avSignaturesBeforeScan = $signature.avSignaturesBeforeScan; $facts.avSignatureIntervalHours = $signature.avSignatureIntervalHours
        $affected.avSignatureGaps = @(@(& $avList 'EP-029' @(, @('signatures checked before a scan', $facts.avSignaturesBeforeScan))) + @($(if (-not $signature.set) { [ordered]@{ name = 'signature update interval'; detail = 'not set in any assigned Windows policy'; moduleLabel = $true } })) + @(& $short 'defender_signatureupdateinterval$' 'signature update interval' { param($n) $n -ge 1 -and $n -le [int]$t.maxSignatureIntervalHours }))
        $quarantine = & $avNumberFacts['EP-031'] $win $winAny @(& $bestUnknown 'defender_daystoretaincleanedmalware$' { param($Offered) if ($Offered -contains 0) { 0 } else { ($Offered | Measure-Object -Maximum).Maximum } })
        $facts.avQuarantineKeptForever = $quarantine.avQuarantineKeptForever; $facts.avQuarantineDays = $quarantine.avQuarantineDays
        $affected.avQuarantineShort = @(& $short 'defender_daystoretaincleanedmalware$' 'days to retain cleaned malware' { param($n) $n -eq 0 -or $n -ge [int]$t.minQuarantineDays })
        # The best case of these checks takes each policy whose reach is not known in or out whole: one that turns the
        # check before a scan on and sets an interval of 0 brings both or neither, and one that turns behaviour
        # monitoring on and scans incoming files only brings both or neither. Bounded setting by setting, as above (and
        # as $everyAv does in the best case, where what an unknown policy turns off does not count), the best case
        # would take the good setting and leave the other out, and pass where no real combination does. So every
        # combination of the policies that set the check's settings is tried, and the facts of the first that meets the
        # check (as its pass expression in checks/endpoint.json reads them) are the best case; with none that does, the
        # first with no answer; with none of either, every combination fails. On EP-005 a policy left out of a
        # combination is no antivirus policy of the endpoint security kind either. The combinations double with each
        # policy, so past $combineAtMost policies setting the check's settings (1024 combinations) the bounds above
        # stand: they never give an answer a combination contradicts, only fewer answers. A policy that reaches only a
        # Configuration Manager collection does no better for a check than one left out, so in or out is enough.
        # $avMeets has to say what the check's pass expression says, or the best case is not the best.
        $combineAtMost = 10
        $avBoth = { param($A, $B) if (($A -is [bool] -and -not $A) -or ($B -is [bool] -and -not $B)) { $false } elseif ($null -eq $A -or $null -eq $B) { $null } else { [bool]$A -and [bool]$B } }
        $avEither = { param($A, $B) if (($A -is [bool] -and $A) -or ($B -is [bool] -and $B)) { $true } elseif ($null -eq $A -or $null -eq $B) { $null } else { $false } }
        $avWithin = { param($N, $Low, $High) if ($null -eq $N) { $null } else { $N -ge $Low -and $N -le $High } }
        $avAll = { param([object[]] $Values) $r = $true; foreach ($x in $Values) { $r = & $avBoth $r $x }; $r }
        $avMeets = @{
            'EP-005' = { param($F) & $avAll @($F.avPolicyAssigned, $F.avRealTime, $F.avCloudProtection, $F.avPua, $F.avSampleSubmission, $F.avScheduledScan) }
            'EP-026' = { param($F) & $avAll @($F.avArchiveScanning, $F.avEmailScanning, $F.avScriptScanning, $F.avRemovableDriveScanning, $F.avNetworkFileScanning) }
            'EP-027' = { param($F) & $avBoth $F.avBehaviorMonitoring $F.avBothDirections }
            'EP-028' = { param($F) & $avBoth $F.avCloudBlockHigh (& $avWithin $F.avCloudTimeoutSeconds ([int]$t.minCloudTimeoutSeconds) ([int]::MaxValue)) }
            'EP-029' = { param($F) & $avBoth $F.avSignaturesBeforeScan (& $avWithin $F.avSignatureIntervalHours 1 ([int]$t.maxSignatureIntervalHours)) }
            'EP-031' = { param($F) & $avEither $F.avQuarantineKeptForever (& $avWithin $F.avQuarantineDays ([int]$t.minQuarantineDays) ([int]::MaxValue)) }
        }
        # The settings each check reads, and its facts from the rows given; $Out names the policies a combination
        # leaves out. On EP-005, the antivirus policy of the endpoint security kind is asked for among the policies
        # credited less those.
        $avCombinedIds = @{}
        foreach ($check in @($avChoices.get_Keys())) { $avCombinedIds[$check] = "($(@($avChoices[$check] | ForEach-Object { $_[1] }) -join '|'))" }
        foreach ($check in @($avNumberIds.get_Keys())) { $avCombinedIds[$check] = $avNumberIds[$check] }
        $avCombinedFacts = {
            param([string] $Check, [object[]] $From, [object[]] $Against, [string[]] $Out)
            if ($avNumberFacts.ContainsKey($Check)) { return (& $avNumberFacts[$Check] $From $Against -Quiet) }
            $f = & $avChoiceFacts $Check $From $Against -Quiet
            if ($Check -eq 'EP-005') {
                $kept = @($assigned | Where-Object { [string](Get-PostureValue $_ 'Id') -notin $Out })
                $f.avPolicyAssigned = & $assignedOf 'endpointSecurityAntivirus' 'windows10' @('mdm', 'microsoftSense') -Among $kept
            }
            $f
        }
        if ($UnknownReachAs -eq 'Credit') {
            foreach ($check in 'EP-005', 'EP-026', 'EP-027', 'EP-028', 'EP-029', 'EP-031') {
                $pattern = $avCombinedIds[$check]
                # One group per policy; a row that names no policy is a group of its own, since it may be any.
                $groups = [ordered]@{}; $at = 0
                foreach ($r in $winUnknown) {
                    $at++
                    if ([string](Get-PostureValue $r 'SettingDefinitionId') -notmatch $pattern) { continue }
                    $groupPolicy = [string](Get-PostureValue $r 'PolicyId')
                    $key = $(if ($groupPolicy) { "policy $groupPolicy" } else { "row $at" })
                    if (-not $groups.Contains($key)) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
                    $groups[$key].Add($r)
                }
                if ($groups.get_Count() -eq 0 -or $groups.get_Count() -gt $combineAtMost) { continue }
                $sets = @($groups.get_Values())
                # The policy each group is, for $Out (a row that names no policy is none).
                $setPolicy = @($groups.get_Keys() | ForEach-Object { if ($_ -like 'policy *') { $_.Substring(7) } else { '' } })
                $knownFrom = @($win | Where-Object { (& $rowReach $_) -ne 'unknown' -and [string](Get-PostureValue $_ 'SettingDefinitionId') -match $pattern })
                $knownAgainst = @($winAny | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $pattern })
                $met = $null; $open = $null; $first = $null
                for ($mask = 0; $mask -lt (1 -shl $sets.Count); $mask++) {
                    $in = @(for ($g = 0; $g -lt $sets.Count; $g++) { if ($mask -band (1 -shl $g)) { $sets[$g] } })
                    $out = @(for ($g = 0; $g -lt $sets.Count; $g++) { if (-not ($mask -band (1 -shl $g)) -and $setPolicy[$g]) { $setPolicy[$g] } })
                    $f = & $avCombinedFacts $check @($knownFrom + $in) @($knownAgainst + $in) $out
                    if ($null -eq $first) { $first = $f }
                    $meets = & $avMeets[$check] $f
                    if ($meets -eq $true) { $met = $f; break }
                    if ($null -eq $meets -and $null -eq $open) { $open = $f }
                }
                $chosen = $(if ($met) { $met } elseif ($open) { $open } else { $first })
                foreach ($k in @($chosen.Keys | Where-Object { $_ -ne 'set' })) { $facts[$k] = $chosen[$k] }
            }
        }
        # Local admin merge off (EP-030, Zero Trust 41119): an assigned policy turns it off, and none turns it back on for
        # the devices it reaches.
        $facts.avLocalAdminMergeOff = (& $hasWin 'defender_configuration_disablelocaladminmerge$' '_1$') -and -not (& $hasWinAny 'defender_configuration_disablelocaladminmerge$' '_0$')
        $affected.avLocalAdminMergeOn = @($winAny | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match 'defender_configuration_disablelocaladminmerge$' -and [string](Get-PostureValue $_ 'Value') -match '_0$' } | ForEach-Object { [string](Get-PostureValue $_ 'PolicyName') } | Sort-Object -Unique | ForEach-Object { [ordered]@{ name = $_; detail = 'sets Disable Local Admin Merge to No, so local administrators can add exclusions' } })
        $facts.networkProtectionBlock = & $everyAv 'EP-007' 'defender_enablenetworkprotection$' (& $choice '_1$') 'network protection in block mode'
        $affected.networkProtectionGaps = @(& $avList 'EP-007' @(, @('network protection in block mode', $facts.networkProtectionBlock)))

        # ASR rules (EP-008) and exclusions (EP-009). The 19 rule ids as the settings catalog names them (18 confirmed on a live policy 2026-10-14;
        # blockwebshellcreationforservers (verify)). Per-rule exclusions sit under <rule>_perruleexclusions and count as exclusions.
        $asrRules = @('blockabuseofexploitedvulnerablesigneddrivers', 'blockadobereaderfromcreatingchildprocesses', 'blockallofficeapplicationsfromcreatingchildprocesses', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockexecutablecontentfromemailclientandwebmail', 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion', 'blockexecutionofpotentiallyobfuscatedscripts', 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent', 'blockofficeapplicationsfromcreatingexecutablecontent', 'blockofficeapplicationsfrominjectingcodeintootherprocesses', 'blockofficecommunicationappfromcreatingchildprocesses', 'blockpersistencethroughwmieventsubscription', 'blockprocesscreationsfrompsexecandwmicommands', 'blockrebootingmachineinsafemode', 'blockuntrustedunsignedprocessesthatrunfromusb', 'blockuseofcopiedorimpersonatedsystemtools', 'blockwebshellcreationforservers', 'blockwin32apicallsfromofficemacros', 'useadvancedprotectionagainstransomware')
        $asrStates = @('block', 'warn', 'audit', 'off')
        # The three rules of Microsoft's Standard Protection baseline, where warn is not accepted (below).
        $standardRules = @('blockabuseofexploitedvulnerablesigneddrivers', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockpersistencethroughwmieventsubscription')
        # Intune merges the rules of every policy that applies to a device, but holds back a rule that two of them set
        # to different states: "Settings that aren't in conflict are merged, while settings that are in conflict aren't
        # added to the superset of rules" (Microsoft's page "Manage attack surface reduction settings with Microsoft
        # Intune", 2026-03-06, https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/attack-surface-reduction).
        # The strongest state does not win. Whether the policies that disagree reach the same devices is not in the
        # evidence (verify on a tenant): a device that gets one of them holds its state, and one that gets both holds
        # none. So such a rule is judged at its weakest state, which fails it when that state would fail on its own
        # (off, warn on a rule of the Standard Protection baseline below, audit beyond the threshold), and otherwise
        # leaves asrRulesNotConfigured with no answer. A value this does not read (empty, or a state it does not know)
        # beside one it does could disagree with it, and is judged the same way; a value not read that is the only one
        # a rule has is no answer, never "not configured".
        # The page lists three profiles whose rules are merged: the Endpoint security ASR rules profile and the Defender
        # for Endpoint baseline, both settings catalog policies here, and the legacy Endpoint protection profile
        # (Microsoft Defender Exploit Guard), read below from 09-intune-config-profile-settings. (verify) a settings
        # catalog policy of another kind setting the same rule is taken to conflict the same way, as Intune reports two
        # policies setting one setting to different values as a conflict.
        # Which values count: those of a policy that reaches somebody (credit), which also make a rule configured, and
        # those of a policy assigned to Configuration Manager collections alone (penalty), whose devices get them but
        # which make no rule configured, the reading the provider takes for every setting that sets a protection lower.
        # Microsoft's page does not say whether a tenant-attached collection's policy is merged with the others (verify),
        # so a state it sets beside another is a conflict like any other.
        # One entry per value a policy sets for a rule: its state, or 'unread'; role credit, penalty, or open (a legacy
        # profile whose reach is not known, worked out below both ways).
        $asrEntries = [System.Collections.Generic.List[object]]::new()
        $asrPolicyName = { param([string] $Name, [string] $Id) if ($Name) { $Name } elseif ($Id) { $Id } else { 'a policy that does not say its name' } }
        foreach ($r in $saved) {
            $definition = [string](Get-PostureValue $r 'SettingDefinitionId')
            if ($definition -notmatch 'attacksurfacereductionrules_' -or $definition -match '_perruleexclusions$' -or [string](Get-PostureValue $r 'Platforms') -notmatch '(?i)windows') { continue }
            $reach = & $rowReach $r
            $role = $(if (& $creditIn $reach) { 'credit' } elseif (& $penaltyIn $reach) { 'penalty' })
            if (-not $role) { continue }
            $val = ([string](Get-PostureValue $r 'Value')) -replace '^.*_', ''
            $asrEntries.Add(@{ rule = ($definition -replace '^.*attacksurfacereductionrules_', ''); state = $(if ($val -in $asrStates) { $val } else { 'unread' }); policy = (& $asrPolicyName ([string](Get-PostureValue $r 'PolicyName')) ([string](Get-PostureValue $r 'PolicyId'))); role = $role; key = '' })
        }
        # The legacy Endpoint protection profile (windows10EndpointProtectionConfiguration, Graph beta, read from
        # msgraph-metadata 2026-12-08): a property per rule of the type defenderProtectionType (userDefined, enable,
        # auditMode, warn, notConfigured), and for most rules a second, named ...Type, of defenderAttackSurfaceType
        # (userDefined, block, auditMode, warn, disable). Both are read, as values of the same profile. userDefined is
        # the device's default, which sets nothing. (verify) notConfigured, value 99 where disable is 99 in the other
        # type, is not documented as either off or unset, so it is a value this does not read. The legacy profile has no
        # property for the other four rules. A profile with no row for a rule's properties did not have them kept (runs
        # before 2026-12-08 dropped the script payload rule, whose name reads like a secret's), so its value is not read.
        $legacyRule = [ordered]@{
            defenderAdobeReaderLaunchChildProcess = 'blockadobereaderfromcreatingchildprocesses'
            defenderAdvancedRansomewareProtectionType = 'useadvancedprotectionagainstransomware'
            defenderBlockPersistenceThroughWmiType = 'blockpersistencethroughwmieventsubscription'
            defenderEmailContentExecution = 'blockexecutablecontentfromemailclientandwebmail'
            defenderEmailContentExecutionType = 'blockexecutablecontentfromemailclientandwebmail'
            defenderOfficeAppsExecutableContentCreationOrLaunch = 'blockofficeapplicationsfromcreatingexecutablecontent'
            defenderOfficeAppsExecutableContentCreationOrLaunchType = 'blockofficeapplicationsfromcreatingexecutablecontent'
            defenderOfficeAppsLaunchChildProcess = 'blockallofficeapplicationsfromcreatingchildprocesses'
            defenderOfficeAppsLaunchChildProcessType = 'blockallofficeapplicationsfromcreatingchildprocesses'
            defenderOfficeAppsOtherProcessInjection = 'blockofficeapplicationsfrominjectingcodeintootherprocesses'
            defenderOfficeAppsOtherProcessInjectionType = 'blockofficeapplicationsfrominjectingcodeintootherprocesses'
            defenderOfficeCommunicationAppsLaunchChildProcess = 'blockofficecommunicationappfromcreatingchildprocesses'
            defenderOfficeMacroCodeAllowWin32Imports = 'blockwin32apicallsfromofficemacros'
            defenderOfficeMacroCodeAllowWin32ImportsType = 'blockwin32apicallsfromofficemacros'
            defenderPreventCredentialStealingType = 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem'
            defenderProcessCreation = 'blockprocesscreationsfrompsexecandwmicommands'
            defenderProcessCreationType = 'blockprocesscreationsfrompsexecandwmicommands'
            defenderScriptDownloadedPayloadExecution = 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent'
            defenderScriptDownloadedPayloadExecutionType = 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent'
            defenderScriptObfuscatedMacroCode = 'blockexecutionofpotentiallyobfuscatedscripts'
            defenderScriptObfuscatedMacroCodeType = 'blockexecutionofpotentiallyobfuscatedscripts'
            defenderUntrustedExecutable = 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion'
            defenderUntrustedExecutableType = 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion'
            defenderUntrustedUSBProcess = 'blockuntrustedunsignedprocessesthatrunfromusb'
            defenderUntrustedUSBProcessType = 'blockuntrustedunsignedprocessesthatrunfromusb'
        }
        $legacyState = @{ block = 'block'; enable = 'block'; auditMode = 'audit'; warn = 'warn'; disable = 'off' }
        $legacyKind = 'windows10EndpointProtectionConfiguration'
        $profileSettings = & $load '09-intune-config-profile-settings'
        # Why the legacy profiles could not be read, or nothing.
        $legacyUnread = $null
        if ($null -eq $profileSettings) { $legacyUnread = "09-intune-config-profile-settings.json was not collected, so the rules a legacy Endpoint protection profile (Microsoft Defender Exploit Guard) sets are not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        elseif (-not (Test-PostureRowValue @(& $rows $profileSettings) 'Type', 'PolicyId', 'Setting')) { $legacyUnread = "A row of 09-intune-config-profile-settings.json does not say its profile, its kind or its setting, so it could be a rule a legacy Endpoint protection profile (Microsoft Defender Exploit Guard) sets. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        else {
            $legacyRows = @(& $rows $profileSettings | Where-Object { [string](Get-PostureValue $_ 'Type') -eq $legacyKind })
            $listedProfiles = @{}
            foreach ($p in @(& $rows $templates | Where-Object { [string](Get-PostureValue $_ 'Type') -eq $legacyKind })) { $profileId = [string](Get-PostureValue $p 'Id'); if ($profileId) { $listedProfiles[$profileId] = $p } }
            # Every legacy profile the settings have, and every one the list has that may reach somebody: one listed
            # with no settings saved has had none kept, so its values are not read.
            $legacyIds = @(@($legacyRows | ForEach-Object { [string](Get-PostureValue $_ 'PolicyId') }) + @($listedProfiles.get_Keys() | Where-Object { (Get-PostureIntuneReach -Policy $listedProfiles[$_]) -ne 'none' }) | Sort-Object -Unique)
            foreach ($profileId in $legacyIds) {
                # Whom it reaches, as a settings catalog policy's is read; not in the list, or the list not collected, is not known.
                $reach = $(if ($listedProfiles.ContainsKey($profileId)) { Get-PostureIntuneReach -Policy $listedProfiles[$profileId] } else { 'unknown' })
                $role = switch ($reach) { 'reaches' { 'credit' } 'cmOnly' { 'penalty' } 'unknown' { 'open' } default { $null } }
                if (-not $role) { continue }
                $mine = @($legacyRows | Where-Object { [string](Get-PostureValue $_ 'PolicyId') -eq $profileId })
                $listedName = $(if ($listedProfiles.ContainsKey($profileId)) { [string](Get-PostureValue $listedProfiles[$profileId] 'DisplayName') })
                $profileName = & $asrPolicyName $(if ($mine.Count -gt 0 -and [string](Get-PostureValue $mine[0] 'PolicyName')) { [string](Get-PostureValue $mine[0] 'PolicyName') } else { $listedName }) $profileId
                foreach ($rule in @($legacyRule.get_Values() | Select-Object -Unique)) {
                    $props = @($legacyRule.get_Keys() | Where-Object { $legacyRule[$_] -eq $rule })
                    $values = @($mine | Where-Object { [string](Get-PostureValue $_ 'Setting') -in $props })
                    $states = @(if ($values.Count -eq 0) { 'unread' } else {
                            foreach ($row in $values) {
                                $said = [string](Get-PostureValue $row 'Value')
                                if ($said -ceq 'userDefined') { continue }
                                if ($legacyState.ContainsKey($said)) { $legacyState[$said] } else { 'unread' }
                            }
                        })
                    foreach ($s in @($states | Select-Object -Unique)) { $asrEntries.Add(@{ rule = $rule; state = $s; policy = $profileName; role = $role; key = $profileId; kind = 'legacy' }) }
                }
            }
        }
        # The security baselines and endpoint security profiles made from templates (Graph beta deviceManagement/intents,
        # 09-intune-intents and 09-intune-intent-settings), the older Defender for Endpoint baseline among them. Intune
        # merges their rules with the others. Their ASR settings carry the legacy profile's properties, with the same
        # values, behind deviceConfiguration--windows10EndpointProtectionConfiguration_ (as exported intents show them;
        # Microsoft's pages do not list the definition ids, verify on a tenant), so they are read as a legacy profile's
        # are, and whom an intent reaches as a settings catalog policy's is. A rule an intent has no setting for is one
        # it does not set. An intent whose settings were not read (no SettingCount, or the settings file not
        # collected), of a kind that can set ASR rules, is not read: a template TenantKeep does not know, a security
        # baseline (Windows, Defender for Endpoint, Windows 365), or an endpoint security profile of the attack surface
        # reduction kind or of no kind. So is a Windows or Defender for Endpoint security baseline, or an attack surface
        # reduction rules profile, whose settings hold no rule TenantKeep knows: each carries the rules ((verify) for the
        # Windows baseline in every version), so none found means their ids were not recognised. So is an intent with a
        # setting that holds a rule state under an id this does not know. Ids are matched whatever their case. The
        # antivirus, firewall and other endpoint security profiles carry no ASR rule.
        $intentPrefix = 'deviceConfiguration--windows10EndpointProtectionConfiguration_'
        # The collector also keeps any other setting of that prefix's Defender family whose value is a rule state word
        # (block, enable, auditMode, warn, disable, userDefined), so a rule under an id this does not know is seen. These
        # properties of windows10EndpointProtectionConfiguration (Graph beta metadata, read 2026-12-09) take such a word
        # and are no ASR rule: controlled folder access, network protection, potentially unwanted apps, the scan type, and
        # the scheduled scan day (a weeklySchedule, whose values include userDefined; ms.date 2024-08-01, read 2026-12-08).
        $intentNotRule = @('defenderGuardMyFoldersType', 'defenderNetworkProtectionType', 'defenderPotentiallyUnwantedAppAction', 'defenderScanType', 'defenderScheduledScanDay')
        $intentList = & $load '09-intune-intents'
        $intentSettings = & $load '09-intune-intent-settings'
        # Why the intents could not be read, or nothing; and the intents whose rules were not read.
        $intentUnread = $null
        $intentNotRead = [System.Collections.Generic.List[string]]::new()
        if ($null -eq $intentList) { $intentUnread = "09-intune-intents.json was not collected, so the rules a security baseline or endpoint security profile made from a template (the older Defender for Endpoint baseline among them) sets are not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        elseif (-not (Test-PostureRowValue @(& $rows $intentList) 'Id')) { $intentUnread = "A row of 09-intune-intents.json does not say its id, so the rules that security baseline or endpoint security profile sets are not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        elseif ($null -ne $intentSettings -and -not (Test-PostureRowValue @(& $rows $intentSettings) 'IntentId', 'DefinitionId')) { $intentUnread = "A row of 09-intune-intent-settings.json does not say its intent or its setting, so it could be a rule a security baseline or endpoint security profile made from a template sets. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        else {
            $intentRows = @(& $rows $intentSettings)
            $ruleProps = @($legacyRule.get_Values() | Select-Object -Unique)
            foreach ($intent in @(& $rows $intentList)) {
                $intentId = [string](Get-PostureValue $intent 'Id')
                $role = switch (Get-PostureIntuneReach -Policy $intent) { 'reaches' { 'credit' } 'cmOnly' { 'penalty' } 'unknown' { 'open' } default { $null } }
                if (-not $role) { continue }
                $intentName = & $asrPolicyName ([string](Get-PostureValue $intent 'DisplayName')) $intentId
                $kind = [string](Get-PostureValue $intent 'TemplateType'); $subKind = [string](Get-PostureValue $intent 'TemplateSubtype')
                $asrProfile = $kind -eq 'securityTemplate' -and $subKind -eq 'attackSurfaceReduction'
                $mayCarry = -not $kind -or $kind -in 'securityBaseline', 'advancedThreatProtectionSecurityBaseline', 'cloudPC' -or ($kind -eq 'securityTemplate' -and $subKind -in '', 'none', 'attackSurfaceReduction')
                $mustCarry = $kind -in 'advancedThreatProtectionSecurityBaseline', 'securityBaseline' -or ($asrProfile -and [string](Get-PostureValue $intent 'TemplateDisplayName') -match '(?i)attack surface reduction rules')
                if ($null -eq $intentSettings -or -not (Test-PostureRowValue @($intent) 'SettingCount')) { if ($mayCarry) { $intentNotRead.Add($intentName) }; continue }
                $mine = @($intentRows | Where-Object { [string](Get-PostureValue $_ 'IntentId') -eq $intentId })
                $carried = 0
                foreach ($rule in $ruleProps) {
                    $definitions = @($legacyRule.get_Keys() | Where-Object { $legacyRule[$_] -eq $rule } | ForEach-Object { "$intentPrefix$_" })
                    $values = @($mine | Where-Object { [string](Get-PostureValue $_ 'DefinitionId') -in $definitions })
                    if ($values.Count -eq 0) { continue }
                    $carried++
                    $states = @(foreach ($row in $values) {
                            $said = [string](Get-PostureValue $row 'Value')
                            if ($said -ceq 'userDefined') { continue }
                            if ($legacyState.ContainsKey($said)) { $legacyState[$said] } else { 'unread' }
                        })
                    foreach ($s in @($states | Select-Object -Unique)) { $asrEntries.Add(@{ rule = $rule; state = $s; policy = $intentName; role = $role; key = "intent:$intentId"; kind = 'intent' }) }
                }
                # A setting of the Defender family that holds a rule state and is neither a rule this reads nor one of the
                # properties of that type that are no rule: a rule under an id TenantKeep does not know, whose state is
                # not read.
                $strange = @($mine | Where-Object { $prop = ([string](Get-PostureValue $_ 'DefinitionId')) -ireplace "^$([regex]::Escape($intentPrefix))", ''; $prop -notin $legacyRule.get_Keys() -and $prop -notin $intentNotRule })
                if (($carried -eq 0 -and $mustCarry) -or $strange.Count -gt 0) { $intentNotRead.Add($intentName) }
            }
        }

        # EP-008 judged on a set of entries, each credit or penalty.
        $judgeAsr = {
            param([object[]] $Entries)
            $setTo = @{}; $unreadBy = @{}; $credited = @{}
            foreach ($e in $Entries) {
                $name = $e.rule
                if ($name -notin $asrRules) { continue }
                if ($e.role -eq 'credit') { $credited[$name] = $true }
                if ($e.state -eq 'unread') {
                    if (-not $unreadBy.ContainsKey($name)) { $unreadBy[$name] = [System.Collections.Generic.List[string]]::new() }
                    if (-not $unreadBy[$name].Contains($e.policy)) { $unreadBy[$name].Add($e.policy) }
                    continue
                }
                if (-not $setTo.ContainsKey($name)) { $setTo[$name] = [ordered]@{} }
                if (-not $setTo[$name].Contains($e.state)) { $setTo[$name][$e.state] = [System.Collections.Generic.List[string]]::new() }
                if (-not $setTo[$name][$e.state].Contains($e.policy)) { $setTo[$name][$e.state].Add($e.policy) }
            }
            $state = @{}; $uncertain = [ordered]@{}; $unreadRules = @{}; $readRules = @{}
            foreach ($name in $asrRules) {
                # A rule no policy that reaches somebody sets is not configured, whatever a collection's policy sets.
                if (-not $credited.ContainsKey($name)) { continue }
                $byState = $(if ($setTo.ContainsKey($name)) { $setTo[$name] } else { [ordered]@{} })
                $read = @($asrStates | Where-Object { $byState.Contains($_) })
                if ($unreadBy.ContainsKey($name)) { $unreadRules[$name] = @($unreadBy[$name] | Sort-Object) }
                if ($read.Count -eq 1 -and -not $unreadBy.ContainsKey($name)) { $state[$name] = $read[0]; continue }
                if ($read.Count -eq 0) {
                    # Only values this does not read: no state at all, which is no answer, not "not configured".
                    $uncertain[$name] = "set by $(@($unreadBy[$name] | Sort-Object) -join ', ') to a value TenantKeep does not read"
                    continue
                }
                $readRules[$name] = $true
                # The weakest as this check judges it: warn is below audit on a rule of the Standard Protection baseline.
                $order = $(if ($name -in $standardRules) { @('off', 'warn', 'audit', 'block') } else { @('off', 'audit', 'warn', 'block') })
                $state[$name] = @($order | Where-Object { $_ -in $read })[0]
                $said = @($read | ForEach-Object { "$_ in $(@($byState[$_] | Sort-Object) -join ', ')" }) -join '; '
                $detail = $(if ($read.Count -gt 1) { "set differently by the assigned policies ($said)" } else { "set to $said" })
                if ($unreadBy.ContainsKey($name)) { $detail += ", and $(@($unreadBy[$name] | Sort-Object) -join ', ') sets it to a value TenantKeep does not read, which could disagree" }
                $uncertain[$name] = "$detail; on a device that gets policies that disagree, Intune applies none of them"
            }
            $f = [ordered]@{}
            $f.asrRulesKnown = $asrRules.Count
            # A rule whose state is not certain is counted where its weakest state fails it (audit, off), and otherwise
            # in asrRulesUncertain, never under block. Warn has a count of its own (since 2026-12-09; before, it
            # was counted under block): a user can go on past it.
            $f.asrRulesBlock = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'block' -and -not $uncertain.Contains($_) }).Count
            # A rule of the Standard Protection baseline whose weakest state is warn fails on that state alone, as audit and
            # off do, so it is counted there (under warn) and not as uncertain: each rule is counted once.
            $f.asrRulesWarn = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'warn' -and (-not $uncertain.Contains($_) -or $_ -in $standardRules) }).Count
            $f.asrRulesAudit = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'audit' }).Count
            $f.asrRulesOff = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'off' }).Count
            $f.asrRulesNotConfigured = @($asrRules | Where-Object { -not $state.ContainsKey($_) -and -not $uncertain.Contains($_) }).Count
            $f.asrRulesUncertain = @($asrRules | Where-Object { $uncertain.Contains($_) -and -not ($state.ContainsKey($_) -and ($state[$_] -in @('audit', 'off') -or ($state[$_] -eq 'warn' -and $_ -in $standardRules))) }).Count
            # Warn lets a user go on past the block. It is accepted for most rules, but not for the three rules of
            # Microsoft's Standard Protection baseline (vulnerable signed drivers, credential stealing from LSASS,
            # persistence through WMI event subscription), which Maester's MT.1178 asks to be in block or audit and ranks
            # warn below audit for. (verify) Microsoft does not offer warn for every rule.
            $f.asrStandardRulesWarn = @($standardRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'warn' }).Count
            $auditOver = $(if ($null -ne $t.maxAsrRulesAudit) { $f.asrRulesAudit -gt [int]$t.maxAsrRulesAudit } else { $null })
            # Fails on something no other value can take back: a rule off, warn on a Standard Protection rule, audit
            # beyond the threshold.
            $firm = $f.asrRulesOff -gt 0 -or $f.asrStandardRulesWarn -gt 0 -or $auditOver -eq $true
            $passes = $(if ($firm -or $f.asrRulesNotConfigured -gt 0) { $false } elseif ($uncertain.get_Count() -gt 0 -or $null -eq $auditOver) { $null } else { $true })
            $list = @($asrRules | Where-Object { $uncertain.Contains($_) -or -not $state.ContainsKey($_) -or $state[$_] -notin @('block', 'warn') -or ($state[$_] -eq 'warn' -and $_ -in $standardRules) } | ForEach-Object { [ordered]@{ name = $_; detail = $(if ($uncertain.Contains($_)) { $uncertain[$_] } elseif (-not $state.ContainsKey($_)) { 'not configured' } elseif ($state[$_] -eq 'warn') { 'warn, which this check does not accept for a rule of the Standard Protection baseline' } else { $state[$_] }) } })
            @{ facts = $f; uncertain = $uncertain; unreadRules = $unreadRules; readRules = $readRules; firm = $firm; passes = $passes; affected = $list }
        }

        # A legacy profile or a template intent whose reach is not known is worked out each way: reaching somebody,
        # reaching a Configuration Manager collection alone, and reaching nobody. Up to four such profiles, every
        # combination; the answer stands when every one gives it. Past four, a fail stands only on a rule none of them
        # sets. The counts published are those without the profiles, which is one of the ways, so no count rests on a
        # guess about whom they reach; with the ways apart, the check and the chart have no answer. With the ways agreed
        # on a fail and their counts apart, asrRulesUncertain has no answer, so the chart says it was read in part.
        $asrKnown = @($asrEntries | Where-Object { $_.role -ne 'open' })
        $asrOpen = @($asrEntries | Where-Object { $_.role -eq 'open' -and $_.rule -in $asrRules })
        $openKeys = @($asrOpen | ForEach-Object { $_.key } | Sort-Object -Unique)
        $asrOpenReason = $null
        $asrCountsApart = $false
        # The counts EP-008 publishes, for telling whether two ways count the rules alike.
        $asrCountKeys = @('asrRulesBlock', 'asrRulesWarn', 'asrRulesAudit', 'asrRulesOff', 'asrRulesNotConfigured', 'asrRulesUncertain', 'asrStandardRulesWarn')
        $countsAlike = {
            param($A, $B)
            foreach ($k in $asrCountKeys) {
                $x = $(if ($A -and $A.Contains($k)) { $A[$k] }); $y = $(if ($B -and $B.Contains($k)) { $B[$k] })
                if ($null -eq $x -or $null -eq $y) { if ($null -ne $x -or $null -ne $y) { return $false } }
                elseif ($x -ne $y) { return $false }
            }
            $true
        }
        if ($openKeys.Count -eq 0) { $asr = & $judgeAsr $asrKnown }
        else {
            $ways = @('credit', 'penalty', 'none')
            $results = [System.Collections.Generic.List[object]]::new()
            if ($openKeys.Count -le 4) {
                for ($combo = 0; $combo -lt [Math]::Pow(3, $openKeys.Count); $combo++) {
                    $pick = @{}; $n = $combo
                    foreach ($key in $openKeys) { $pick[$key] = $ways[$n % 3]; $n = [Math]::Floor($n / 3) }
                    $results.Add((& $judgeAsr @($asrKnown + @($asrOpen | Where-Object { $pick[$_.key] -ne 'none' } | ForEach-Object { @{ rule = $_.rule; state = $_.state; policy = $_.policy; role = $pick[$_.key]; key = $_.key } }))))
                }
                $asr = & $judgeAsr $asrKnown
                $answers = @($results | ForEach-Object { $_.passes })
                $settled = @($answers | Where-Object { $_ -eq $false }).Count -eq $answers.Count -or @($answers | Where-Object { $_ -eq $true }).Count -eq $answers.Count
                $asrCountsApart = @($results | Where-Object { -not (& $countsAlike $_.facts $asr.facts) }).Count -gt 0
                # Every way with no answer: the check has none whoever the profiles reach.
                $turns = $(if (@($answers | Where-Object { $null -ne $_ }).Count -eq 0) { '' } else { ', and the answer turns on it' })
            }
            else {
                $asr = & $judgeAsr $asrKnown
                $touched = @($asrOpen | ForEach-Object { $_.rule } | Sort-Object -Unique)
                $settled = @($asr.affected | Where-Object { $_.name -notin $touched -and -not $asr.uncertain.Contains($_.name) -and $_.detail -ne 'audit' }).Count -gt 0
                # The ways are not each worked out, so the counts may be apart.
                $asrCountsApart = $true
                $turns = ', and the answer may turn on it'
            }
            if (-not $settled) {
                # Named by kind: the legacy profiles' reach is read from the template profile list, the intents' from theirs.
                $legacyNames = @($asrOpen | Where-Object { $_.kind -eq 'legacy' } | ForEach-Object { $_.policy } | Sort-Object -Unique)
                $intentNames = @($asrOpen | Where-Object { $_.kind -eq 'intent' } | ForEach-Object { $_.policy } | Sort-Object -Unique)
                $named = @(
                    if ($legacyNames.Count -eq 1) { "the legacy Endpoint protection profile $($legacyNames[0])" } elseif ($legacyNames.Count -gt 1) { "the legacy Endpoint protection profiles $($legacyNames -join ', ')" }
                    if ($intentNames.Count -eq 1) { "the template profile $($intentNames[0])" } elseif ($intentNames.Count -gt 1) { "the template profiles $($intentNames -join ', ')" }
                )
                $lists = @($(if ($legacyNames.Count -gt 0) { '09-intune-config-profiles-templates.json' }), $(if ($intentNames.Count -gt 0) { '09-intune-intents.json' }) | Where-Object { $_ })
                $touchedRules = @($asrOpen | ForEach-Object { $_.rule } | Sort-Object -Unique)
                $asrOpenReason = "Whom $($named -join ' and ') $(if ($legacyNames.Count + $intentNames.Count -eq 1) { 'reaches' } else { 'reach' }) is not in $($lists -join ' or ')$($turns): $($touchedRules -join ', ') $(if ($touchedRules.Count -eq 1) { 'is' } else { 'are' }) set there. Check the assignments in the Intune admin center, then collect Intune again ($(Get-PostureResumeCommand -Collector Intune))."
            }
            # A rule the policies known to reach somebody leave unset, set by a profile whose reach is not known, is
            # listed with that profile, not as not configured.
            $openSaid = @{}; $openBy = @{}
            foreach ($e in $asrOpen) {
                if (-not $openSaid.ContainsKey($e.rule)) { $openSaid[$e.rule] = [System.Collections.Generic.List[string]]::new(); $openBy[$e.rule] = [System.Collections.Generic.HashSet[string]]::new() }
                $null = $openBy[$e.rule].Add([string]$e.key)
                $phrase = $(if ($e.state -eq 'unread') { "$($e.policy) sets it to a value TenantKeep does not read" } else { "$($e.policy) sets it to $($e.state)" })
                if (-not $openSaid[$e.rule].Contains($phrase)) { $openSaid[$e.rule].Add($phrase) }
            }
            foreach ($row in @($asr.affected)) {
                if ($row.detail -eq 'not configured' -and $openSaid.ContainsKey($row.name)) { $row.detail = "not configured by a policy known to reach anybody; $(@($openSaid[$row.name] | Sort-Object) -join '; '), and whom $(if ($openBy[$row.name].Count -eq 1) { 'it reaches' } else { 'they reach' }) is not known" }
            }
        }
        foreach ($k in @($asr.facts.Keys)) { $facts[$k] = $asr.facts[$k] }
        if ($asrCountsApart) { $facts.asrRulesUncertain = $null }
        $asrUncertain = $asr.uncertain
        # A rule judged at its weakest state, which would pass on its own, or one with only a value not read, gives
        # the check no answer: a fail on another rule stands, and a pass is none. When nothing else fails, the reason
        # names the rules and their policies, since a check with no answer lists no rows. A check named here has no
        # answer whatever its facts, so it is named only when the facts would otherwise pass. What collecting Intune
        # again settles ($asrAgain: the legacy profiles or the template intents not read) comes first in the reason,
        # because the AI brief keeps only the start of a long reason under a cause.
        $asrWhy = [System.Collections.Generic.List[string]]::new(); $asrAgain = [System.Collections.Generic.List[string]]::new(); $asrCause = $null
        if ($asrUncertain.get_Count() -gt 0 -and $facts.asrRulesNotConfigured -eq 0) {
            $facts.asrRulesNotConfigured = $null
            if (-not $asr.firm -and $null -ne $t.maxAsrRulesAudit) {
                $which = @($asrRules | Where-Object { $asrUncertain.Contains($_) } | ForEach-Object { "$_ is $($asrUncertain[$_])." }) -join ' '
                $unreadNamed = @($asrRules | Where-Object { $asrUncertain.Contains($_) -and $asr.unreadRules.ContainsKey($_) })
                $conflicts = @($asrRules | Where-Object { $asrUncertain.Contains($_) -and -not $asr.unreadRules.ContainsKey($_) })
                $asrCause = 'asrSettings'
                if ($unreadNamed.Count -eq 0) { $asrWhy.Add("$which Which devices the policies share is not in the policy data: where they are apart, each device holds a state this check accepts. Make the policies agree, or check in Intune that no device is in the groups of both.") }
                else {
                    # A value not read may be one this check does not accept, so nothing is said of what a device holds.
                    $unreadPolicies = @($unreadNamed | ForEach-Object { $asr.unreadRules[$_] } | Sort-Object -Unique)
                    $tail = "Check in Intune what $(if ($unreadPolicies.Count -eq 1) { 'that policy sets' } else { 'those policies set' }) the $(if ($unreadNamed.Count -eq 1) { 'rule' } else { 'rules' }) to."
                    $shared = $(if ($conflicts.Count -gt 0) { ' Which devices the policies share is not in the policy data. Make the policies that disagree agree, or check in Intune that no device is in the groups of both.' } elseif (@($unreadNamed | Where-Object { $asr.readRules.ContainsKey($_) }).Count -gt 0) { ' Which devices the policies share is not in the policy data.' } else { '' })
                    $asrWhy.Add("$which$shared $tail")
                }
            }
        }
        # With no answer for a reason no rule's count shows (whom a profile reaches, or the profiles not read), the
        # counts the chart would draw from are not known either.
        if ($asrOpenReason) { $facts.asrRulesNotConfigured = $null; $facts.asrRulesUncertain = $null; $asrWhy.Add($asrOpenReason); if (-not $asrCause) { $asrCause = 'unknownReach' } }
        # The legacy profiles not read: a profile can add a state to a rule, never take one away, so a fail on a rule
        # off, warn on a Standard Protection rule or audit beyond the threshold stands; any other answer is none.
        # Beside a fail that stands, the counts are still not known: a profile not read could configure a rule.
        if ($legacyUnread -and -not $asr.firm) { $facts.asrRulesNotConfigured = $null; $facts.asrRulesUncertain = $null; $asrAgain.Add($legacyUnread) }
        elseif ($legacyUnread) { $facts.asrRulesUncertain = $null }
        if (($intentUnread -or $intentNotRead.Count -gt 0) -and $asr.firm) { $facts.asrRulesUncertain = $null }
        # The template intents not read, by the same rule.
        if (($intentUnread -or $intentNotRead.Count -gt 0) -and -not $asr.firm) {
            $facts.asrRulesNotConfigured = $null; $facts.asrRulesUncertain = $null
            if ($intentUnread) { $asrAgain.Add($intentUnread) }
            if ($intentNotRead.Count -gt 0) {
                $notReadNames = @($intentNotRead | Sort-Object -Unique)
                $asrAgain.Add("The attack surface reduction rules that $(if ($notReadNames.Count -eq 1) { "the security baseline or endpoint security profile $($notReadNames[0]), made from a template, sets are" } else { "the security baselines or endpoint security profiles $($notReadNames -join ', '), made from templates, set are" }) not known: $(if ($notReadNames.Count -eq 1) { 'its' } else { 'their' }) settings are not in 09-intune-intent-settings.json, or they do not name the rules as TenantKeep knows them. Check $(if ($notReadNames.Count -eq 1) { 'its' } else { 'their' }) rules in the Intune admin center, then collect Intune again ($(Get-PostureResumeCommand -Collector Intune)).")
            }
        }
        $asrWhy.InsertRange(0, $asrAgain)
        if ($asrWhy.Count -gt 0) { $notEvaluated['EP-008'] = $asrWhy -join ' '; if ($asrCause) { $causes['EP-008'] = $asrCause } }
        $affected.asrRulesNotBlocking = $asr.affected
        $exclusions = @($winAny | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match 'attacksurfacereductiononlyexclusions$|_perruleexclusions$' } | ForEach-Object { $r = $_; ([string](Get-PostureValue $r 'Value')) -split '\|' | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = $_; detail = $(if ([string](Get-PostureValue $r 'SettingDefinitionId') -match '_perruleexclusions$') { 'exclusion for ' + (([string](Get-PostureValue $r 'SettingDefinitionId')) -replace '^.*attacksurfacereductionrules_', '' -replace '_perruleexclusions$', '') } else { 'ASR-only exclusion' }) } } })
        $facts.asrExclusions = $exclusions.Count
        $affected.asrExclusions = $exclusions

        # SmartScreen (EP-010), Office macros (EP-011). Confirmed 2026-10-14: the ADMX-backed ids end in l_blockmacroexecutionfrominternet per app.
        $facts.smartScreenShell = & $hasWin 'smartscreen_enablesmartscreeninshell$' '_1$'
        $facts.smartScreenNoOverride = & $hasWin 'smartscreen_preventoverrideforfilesinshell$' '_1$'
        $macroApps = @($all | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match 'blockmacro(s|execution)frominternet' -and [string](Get-PostureValue $_ 'Value') -match '_1$' } | ForEach-Object { $m = [regex]::Match([string](Get-PostureValue $_ 'SettingDefinitionId'), '(?i)(word|excel|powerpoint|access|visio|project|publisher|outlook)'); if ($m.Success) { $m.Value.ToLowerInvariant() } } | Sort-Object -Unique)
        $facts.officeMacroBlockApps = @($macroApps).Count

        # Windows Hello for Business (EP-012) and cloud Kerberos trust (EP-013). passportforwork_{tenantid}_policies_usepassportforwork confirmed 2026-10-14; usecloudtrustforonpremauth (verify)
        $whfb = & $load '09-intune-windows-hello'
        $tenantWide = [bool]($null -ne $whfb -and (& $v $whfb 'Present') -eq $true -and [string](& $v $whfb 'State') -eq 'enabled')
        # On by the tenant-wide setting or by a policy; unknown when neither says so and the tenant-wide setting was not read.
        $facts.windowsHelloEnabled = $(if ($tenantWide -or (& $hasWin 'passportforwork_.*_usepassportforwork$' '_true$')) { $true } elseif ($null -eq $whfb -or ((& $v $whfb 'Present') -ne $true -and -not [string](& $v $whfb 'ReadAs'))) { $null } else { $false })
        # Runs before 0.4.1 looked for the setting under a name Graph does not use, so their "not there" is no answer.
        if ($null -eq $facts.windowsHelloEnabled -and $null -ne $whfb) { $notEvaluated['EP-012'] = "09-intune-windows-hello.json was collected before 0.4.1, which looked for the tenant-wide setting under a name Microsoft does not use, and no assigned policy turns Windows Hello for Business on. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
        $facts.windowsHelloCloudTrust = & $hasWin 'usecloudtrustforonpremauth$' '_true$'

        # macOS (EP-015 FileVault, EP-016 hardening, EP-017 Platform SSO). Gatekeeper, firewall, escrow and Platform SSO ids confirmed 2026-10-14.
        # (verify) com.apple.mcx.filevault2_enable stores _0 on a policy that enables FileVault; confirm against one that disables it.
        $facts.macFileVaultPolicy = & $hasMac 'filevault2_enable$' '_(0|on|true)$'
        $facts.macFileVaultEscrow = & $hasMac 'fderecoverykeyescrow_location'
        $facts.macGatekeeper = & $hasMac 'com\.apple\.systempolicy\.control_enableassessment$' '_true$'
        $facts.macFirewall = & $hasMac 'com\.apple\.security\.firewall_enablefirewall$' '_true$'
        $facts.macPlatformSso = @($mac | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match 'extensiblesso.*platformsso' }).Count -gt 0
        # The rows of an assigned policy whose technologies hold every one named (-All) or any one (-Any). A row with an
        # empty policy id names no policy, even where a policy in the list has an empty id too.
        $ofPolicy = {
            param([object[]] $Rows, [string[]] $All = @(), [string[]] $Any = @())
            @($Rows | Where-Object {
                    $id = [string](Get-PostureValue $_ 'PolicyId')
                    if (-not $id) { return $false }
                    $p = $policyById[$id]
                    if ($null -eq $p -or -not (& $creditIn (& $reachOf $p))) { return $false }
                    $has = & $flags $p
                    -not @($All | Where-Object { $_ -notin $has }).Count -and ($Any.Count -eq 0 -or @($Any | Where-Object { $_ -in $has }).Count -gt 0)
                })
        }
        # Zero Trust 24568: the single sign-on extension is Microsoft's, Company Portal, on a macOS policy delivered
        # through MDM and Apple remote management. (verify) the identifier on a live Platform SSO policy.
        $companyPortal = @($mac | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -eq 'com.apple.extensiblesso_extensionidentifier' -and [string](Get-PostureValue $_ 'Value') -eq 'com.microsoft.CompanyPortalMac.ssoextension' })
        # One found is found; none found is an answer only when every policy says its technologies and every row of
        # the platform names its policy: a row that does not, or names it with an empty id, could belong to the policy
        # asked for.
        $foundOr = {
            param([bool] $Found, [object[]] $PlatformRows)
            $named = (Test-PostureRowValue $PlatformRows 'PolicyId') -and -not @($PlatformRows | Where-Object { -not [string](Get-PostureValue $_ 'PolicyId') }).Count
            if ($Found) { $true } elseif ($techKnown -and $named) { $false } else { $null }
        }
        $facts.macSsoCompanyPortal = & $foundOr (@(& $ofPolicy $companyPortal -All 'mdm', 'appleRemoteManagement').Count -gt 0) $mac

        # Local Users and Groups (EP-032, Zero Trust 24564): an assigned Windows policy that sets the membership of
        # local groups. Microsoft looks for the one setting, whatever it sets. It is a group of settings, which the
        # collector saves as a row for each setting inside it, so those rows carry its id with a suffix (verify the
        # ids inside it on a live policy).
        $facts.windowsLocalGroupsManaged = @($all | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)\bwindows10\b' -and [string](Get-PostureValue $_ 'SettingDefinitionId') -match '^device_vendor_msft_policy_config_localusersandgroups_configure($|_)' }).Count -gt 0

        # App Control for Business (EP-036, Zero Trust 41052 and 51018): an assigned endpoint security App Control
        # policy for Windows that chooses one way of building it (the built-in controls, XML entered or XML uploaded) and
        # enforces it. The built-in controls say audit only or enforced in one choice; XML is enforced unless it is a
        # supplemental policy or carries the Enabled:Audit Mode rule option. The ids and choice values are the ones
        # Microsoft's tests match (verify on a live policy). A managed installer policy of the same family chooses no way
        # of building it and allows apps; it blocks nothing, so it is not counted.
        $acPrefix = 'device_vendor_msft_policy_config_applicationcontrol'
        $acRows = @($all | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match "(?i)^$acPrefix" })
        # The XML is the tenant's own text, so it is read with limits: no DTD and no resolver, at most $acMaxXml
        # characters, and a forward reader that gives up past $acMaxDepth levels rather than walking a tree, so no
        # value, however it is built, can exhaust the stack. A policy Microsoft's tools write is tens to a few hundred
        # KB; 4 MB leaves room for a large signer list and bounds the work on anything else (verify the largest real
        # policy). Beyond either limit the mode is unknown, never enforced.
        $acMaxXml = 4MB; $acMaxDepth = 64
        $acXmlMode = {
            param([string] $Text)
            if ($Text.Length -gt $acMaxXml) { return 'unknown' }
            $candidates = [System.Collections.Generic.List[string]]::new(); $candidates.Add($Text)
            $bytes = $null
            try { $bytes = [Convert]::FromBase64String($Text) } catch { $bytes = $null }
            # Base64 of UTF-8 or of UTF-16 in either byte order, as Microsoft's own test tries them.
            if ($null -ne $bytes) { foreach ($enc in [Text.Encoding]::UTF8, [Text.Encoding]::Unicode, [Text.Encoding]::BigEndianUnicode) { $candidates.Add($enc.GetString($bytes)) } }
            foreach ($c in $candidates) {
                if ($c.Length -gt $acMaxXml) { continue }
                $readerSettings = [System.Xml.XmlReaderSettings]::new()
                $readerSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit; $readerSettings.XmlResolver = $null; $readerSettings.MaxCharactersInDocument = $acMaxXml
                $root = $null; $type = ''; $audit = $false; $tooDeep = $false; $nested = $false
                $capture = $null; $captureDepth = -1; $buffer = [System.Text.StringBuilder]::new()
                try {
                    $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($c.TrimStart([char]0xFEFF)), $readerSettings)
                    try {
                        while ($reader.Read()) {
                            if ($reader.Depth -gt $acMaxDepth) { $tooDeep = $true; break }
                            switch ($reader.NodeType) {
                                ([System.Xml.XmlNodeType]::Element) {
                                    # An element inside a captured Option or PolicyType hides what its text says,
                                    # so the policy's mode is not known.
                                    if ($null -ne $capture) { $nested = $true }
                                    elseif ($null -eq $root) { $root = $reader.LocalName; $type = [string]$reader.GetAttribute('PolicyType'); if ($root -ne 'SiPolicy') { break } }
                                    elseif (-not $reader.IsEmptyElement -and ($reader.LocalName -eq 'Option' -or ($reader.LocalName -eq 'PolicyType' -and $reader.Depth -eq 1))) { $capture = $reader.LocalName; $captureDepth = $reader.Depth; $null = $buffer.Clear() }
                                }
                                { $_ -in [System.Xml.XmlNodeType]::Text, [System.Xml.XmlNodeType]::CDATA, [System.Xml.XmlNodeType]::Whitespace, [System.Xml.XmlNodeType]::SignificantWhitespace } { if ($null -ne $capture) { $null = $buffer.Append($reader.get_Value()) } }
                                ([System.Xml.XmlNodeType]::EndElement) {
                                    if ($null -ne $capture -and $reader.Depth -eq $captureDepth) {
                                        $text = $buffer.ToString().Trim()
                                        if ($capture -eq 'Option' -and $text -eq 'Enabled:Audit Mode') { $audit = $true }
                                        if ($capture -eq 'PolicyType' -and -not $type) { $type = $text }
                                        $capture = $null
                                    }
                                }
                            }
                            if ($nested -or ($null -ne $root -and $root -ne 'SiPolicy')) { break }
                        }
                    }
                    finally { $reader.Dispose() }
                }
                catch { continue }
                if ($tooDeep -or $nested) { return 'unknown' }
                if ($root -ne 'SiPolicy') { continue }
                # PolicyType is an attribute of SiPolicy in the multiple policy format; a policy without one is the
                # older single policy format, which is a base policy.
                if ($type -and $type.Trim() -ne 'Base Policy') { return 'supplemental' }
                return $(if ($audit) { 'audit only' } else { 'enforced' })
            }
            'unknown'
        }
        $acPolicies = @($assigned | Where-Object { [string](Get-PostureValue $_ 'TemplateFamily') -eq 'endpointSecurityApplicationControl' -and [string](Get-PostureValue $_ 'Platforms') -match '(?i)\bwindows10\b' })
        $acResults = @(foreach ($p in $acPolicies) {
                $acId = [string](Get-PostureValue $p 'Id')
                $mine = @(if ($acId) { $acRows | Where-Object { [string](Get-PostureValue $_ 'PolicyId') -eq $acId } })
                $options = @($mine | Where-Object { [string](Get-PostureValue $_ 'Value') -match '(?i)_(built_in_controls|configure_xml|upload_xml)_selected$' })
                $mode = 'no way of building it chosen'
                if ($options.Count -gt 1) { $mode = 'unknown' }
                elseif ($options.Count -eq 1 -and [string](Get-PostureValue $options[0] 'Value') -match '(?i)_built_in_controls_selected$') {
                    $seen = @($mine | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -eq "$($acPrefix)_enable_app_control" } | ForEach-Object {
                            switch ([string](Get-PostureValue $_ 'Value')) { "$($acPrefix)_enable_app_control_enabled" { 'enforced' } "$($acPrefix)_enable_app_control_audit_only" { 'audit only' } default { 'unknown' } }
                        } | Sort-Object -Unique)
                    $mode = $(if ($seen.Count -eq 1) { $seen[0] } else { 'unknown' })
                }
                elseif ($options.Count -eq 1) {
                    # The XML is a text setting of the policy beside the choice; a secret one is saved with no value.
                    $xml = @($mine | Where-Object { $_ -ne $options[0] -and (Get-PostureValue $_ 'Value') -isnot [bool] -and [string](Get-PostureValue $_ 'Value') -notmatch '(?i)^device_vendor_msft_' })
                    $found = @($xml | ForEach-Object { $text = [string](Get-PostureValue $_ 'Value'); if ($text) { & $acXmlMode $text } else { 'unknown' } } | Where-Object { $_ -ne 'supplemental' } | Sort-Object -Unique)
                    $supplementalOnly = $xml.Count -gt 0 -and $found.Count -eq 0
                    $mode = $(if ($supplementalOnly) { 'supplemental policy only' } elseif ($found.Count -eq 1) { $found[0] } else { 'unknown' })
                }
                [ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = $(if ($mode -eq 'audit only') { 'audit only: apps are logged, not blocked' } else { $mode }) }
            })
        # A row of the family that does not name its policy could belong to one asked for.
        $acNamed = -not @($acRows | Where-Object { -not [string](Get-PostureValue $_ 'PolicyId') }).Count
        # A policy that does not say its id or its platforms could be an App Control policy for Windows.
        $facts.appControlEnforced = $(if (@($acResults | Where-Object { $_.detail -eq 'enforced' }).Count) { $true } elseif (@($acResults | Where-Object { $_.detail -eq 'unknown' }).Count -or -not $acNamed -or -not $platformsKnown) { $null } else { $false })
        $affected.appControlNotEnforced = @($acResults | Where-Object { $_.detail -notin 'enforced', 'unknown' })
        if ($null -eq $facts.appControlEnforced) { $notEvaluated['EP-036'] = 'An assigned App Control for Business policy does not say whether it is enforced or audit only (its XML was not saved, could not be read, or it chooses two ways of building it), or an App Control setting does not name its policy, or a settings catalog policy does not say its id or its platforms, and no policy is known to be enforced. Check it in Intune, Endpoint security, App Control for Business.' }

        # Apple update policies (EP-033 iOS and iPadOS, EP-034 macOS; Zero Trust 24554 and 24690): an assigned update
        # profile of the template kind, or an assigned settings catalog policy with one of the two declarative software
        # update settings Microsoft names. The ids are Microsoft's test's own, matched whole (verify on a live policy).
        # Microsoft's test looks for them among the children of a top-level group of settings; the collector saves a
        # setting at any depth, so a policy with one deeper down counts here too (verify that it cannot be there).
        $profileAssigned = { param([string] $Type) if (-not $templatesKnown) { return $null }; @(& $rows $templates | Where-Object { [string](Get-PostureValue $_ 'Type') -eq $Type -and [int](Get-PostureValue $_ 'Assignments') -gt 0 }).Count -gt 0 }
        $ddm = @($all | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -in @('ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion', 'enforcement_targetosversion') })
        $either = { param($A, $B) if ($A -eq $true -or $B -eq $true) { $true } elseif ($null -eq $A -or $null -eq $B) { $null } else { $false } }
        $iosRows = @($all | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)\bios\b' })
        $iosDdm = & $foundOr (@(& $ofPolicy @($ddm | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)\bios\b' }) -All 'mdm', 'appleRemoteManagement').Count -gt 0) $iosRows
        $facts.iosUpdatePolicyAssigned = & $either (& $profileAssigned 'iosUpdateConfiguration') $iosDdm
        # macOS, the declarative route (EP-034): a policy delivered through MDM or Apple remote management. One found
        # is found; none found is an answer only when every policy says its technologies and every setting its policy.
        $macDdmFound = @(& $ofPolicy @($ddm | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)\bmacos\b' }) -Any 'mdm', 'appleRemoteManagement').Count -gt 0
        $facts.macDdmUpdatePolicyAssigned = & $foundOr $macDdmFound $mac
        $noTemplates = "09-intune-config-profiles-templates.json was not collected, or a profile in it does not say its kind or how often it is assigned. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))."
        if ($null -eq $facts.iosUpdatePolicyAssigned -and -not $templatesKnown) { $notEvaluated['EP-033'] = $noTemplates }
    }

    # macOS updates, the profile route (EP-034, Zero Trust 24690): an assigned macOSSoftwareUpdateConfiguration, a kind
    # Microsoft documents on Graph beta only. One found is found; none found is an answer only in a list read on beta
    # (its summary says so) where every profile says its kind and how often it is assigned. EP-034 passes on either
    # route and fails only when both were read whole and found nothing. The settings file is optional to it: an
    # assigned update profile passes without it.
    $templatesSummary = & $load '09-intune-config-profiles-templates-summary'
    $templatesBeta = $null -ne $templatesSummary -and [string](& $v $templatesSummary 'ApiVersion') -eq 'beta'
    $macProfile = @(if ($null -ne $templates) { @(& $rows $templates | Where-Object { [string](Get-PostureValue $_ 'Type') -eq 'macOSSoftwareUpdateConfiguration' -and [int](Get-PostureValue $_ 'Assignments') -gt 0 }) })
    $facts.macUpdateProfileAssigned = $(if ($macProfile.Count -gt 0) { $true } elseif ($templatesKnown -and $templatesBeta) { $false } else { $null })
    if (-not $facts.Contains('macDdmUpdatePolicyAssigned')) { $facts.macDdmUpdatePolicyAssigned = $null }
    if ($null -eq $facts.macUpdateProfileAssigned -and $facts.macDdmUpdatePolicyAssigned -ne $true -and -not $notEvaluated.ContainsKey('EP-034')) {
        $notEvaluated['EP-034'] = $(if ($null -eq $templates) { '09-intune-config-profiles-templates.json was not collected, and no assigned declarative software update policy for macOS was found.' } elseif (-not $templatesBeta) { "09-intune-config-profiles-templates.json was read on Graph v1.0, before TenantKeep read it on beta, and Microsoft documents the macOS update profile on beta only, so one may be there unseen. No assigned declarative software update policy for macOS was found. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } else { 'A profile in 09-intune-config-profiles-templates.json does not say its kind or how often it is assigned.' })
    }
    elseif ($null -eq $facts.macDdmUpdatePolicyAssigned -and $facts.macUpdateProfileAssigned -eq $false -and -not $notEvaluated.ContainsKey('EP-034')) {
        $notEvaluated['EP-034'] = $(if ($null -eq $settings) { "No assigned macOS update profile was found, and 09-intune-policy-settings.json was not collected, so a declarative software update policy for macOS may be there unseen. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } else { "No assigned macOS update profile was found, and a settings catalog policy or setting does not say its id, its platforms, its technologies or its value, so a declarative software update policy for macOS may be there unseen. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." })
    }

    # Compliance policies: SIP on macOS (EP-016), jailbreak detection on iOS (EP-018) and root detection on Android (EP-046)
    $comp = & $load '09-intune-compliance-policy-settings'
    # Why a compliance setting fact has no answer, when the reason is its policy's assignment (named below).
    $compWhy = @{}
    # Not collected: unknown, never "off". A fact the settings catalog already answered stays.
    if ($null -eq $comp) { & $missing @('EP-018', 'EP-046') '09-intune-compliance-policy-settings'; if (-not $facts.Contains('macSip')) { $facts.macSip = $null }; $facts.iosJailbreakBlocked = $null; $facts.androidRootBlocked = $null }
    else {
        $c = @(& $rows $comp)
        # A row that does not say its policy type or its setting could be the one asked for.
        $compKnown = (Test-PostureRowValue $c 'Type', 'Setting') -and (Test-PostureRowPresent $c 'Value')
        if (-not $compKnown) { $c = @() }
        # Whether each row's policy is assigned, from the policy list. The collector saves the settings of a policy whose
        # count of assignments is not known (its row leaves Assignments out) with those of the assigned ones, and Maester
        # 3.0.0 (MT.1214, MT.1228) counts such a policy as assigned to nobody. A row counts when its policy is listed
        # with Assignments above 0, and does not when it is listed with 0. A row of a policy that does not say, of one
        # not in the list, or one that does not say its policy, could be either; so could every row without the list.
        $compList = & $load '09-intune-compliance-policies'
        $assignedOf = Get-PostureAssignedPolicy -Policies @(& $rows $compList)
        # The answer for the rows that match: true when a policy known to be assigned has one, false when no saved policy
        # has one, else null, with why it is not known (noList, unlisted, unsaid) for the reason given below.
        $assignedSets = {
            param([scriptblock] $Match)
            $why = $null; $answer = $false
            foreach ($r in @($c | Where-Object $Match)) {
                $policyId = [string](Get-PostureValue $r 'PolicyId')
                if ($null -eq $compList) { $why = 'noList' }
                elseif (-not $policyId -or -not $assignedOf.ContainsKey($policyId)) { if ($why -ne 'noList') { $why = 'unlisted' } }
                elseif ($assignedOf[$policyId] -eq $true) { $answer = $true }
                elseif ($null -eq $assignedOf[$policyId] -and -not $why) { $why = 'unsaid' }
            }
            if ($answer) { $why = $null } elseif ($why) { $answer = $null }
            @{ answer = $answer; why = $why }
        }
        $compTests = [ordered]@{
            macSip              = { [string](Get-PostureValue $_ 'Type') -eq 'macOSCompliancePolicy' -and [string](Get-PostureValue $_ 'Setting') -eq 'systemIntegrityProtectionEnabled' -and (Get-PostureValue $_ 'Value') -eq $true }
            iosJailbreakBlocked = { [string](Get-PostureValue $_ 'Type') -eq 'iosCompliancePolicy' -and [string](Get-PostureValue $_ 'Setting') -eq 'securityBlockJailbrokenDevices' -and (Get-PostureValue $_ 'Value') -eq $true }
            androidRootBlocked  = { [string](Get-PostureValue $_ 'Type') -match '^android' -and [string](Get-PostureValue $_ 'Setting') -eq 'securityBlockJailbrokenDevices' -and (Get-PostureValue $_ 'Value') -eq $true }
        }
        foreach ($name in @($compTests.get_Keys())) { $got = & $assignedSets $compTests[$name]; $facts[$name] = $got.answer; if ($compKnown -and $got.why) { $compWhy[$name] = $got.why } }
        if (-not $compKnown) { if ($facts.macSip -ne $true) { $facts.macSip = $null }; $facts.iosJailbreakBlocked = $null; $facts.androidRootBlocked = $null }
    }
    $platforms = @($OrgProfile['platforms'] | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    # EP-018 is iOS and EP-046 is Android, each judged on its own policies and applied only where the profile names the
    # platform. A profile that names no platform says nothing about phones, which is no answer, never nothing to protect.
    if ($platforms.Count -eq 0) { foreach ($id in 'EP-018', 'EP-039', 'EP-040', 'EP-046', 'EP-051', 'EP-058', 'EP-059', 'EP-060', 'EP-061', 'EP-062', 'EP-063', 'EP-064', 'EP-065', 'EP-066') { $notEvaluated[$id] = 'The profile names no platforms, so whether phones are in use is not known. Set platforms in profile.json.' } }
    # Each half that is missing, per platform; one that is not known is not listed.
    $mobileGaps = {
        param($Protected, $Blocked, [string] $Platform, [string] $Broken)
        @(@(, @('app protection policy', $Protected, "no assigned app protection policy for $Platform")) + @(, @('compliance policy', $Blocked, "no assigned compliance policy blocks $Broken")) | Where-Object { $_[1] -eq $false } | ForEach-Object { [ordered]@{ name = "$Platform $($_[0])"; detail = $_[2] } })
    }

    # App protection (EP-018 and EP-046, with byod mam or mdm)
    $app = & $load '09-intune-app-protection-policies'
    if ($null -eq $app) { & $missing @('EP-018', 'EP-046') '09-intune-app-protection-policies'; $facts.appProtectionIos = $null; $facts.appProtectionAndroid = $null }
    else {
        $a = @(& $rows $app | Where-Object { (Get-PostureValue $_ 'IsAssigned') -eq $true })
        # A policy that does not say its platform or whether it is assigned could be the one asked for.
        $appKnown = Test-PostureRowValue @(& $rows $app) 'IsAssigned', 'Type'
        $facts.appProtectionIos = $(if ($appKnown) { @($a | Where-Object { [string](Get-PostureValue $_ 'Type') -match '^ios' }).Count -gt 0 } else { $null })
        $facts.appProtectionAndroid = $(if ($appKnown) { @($a | Where-Object { [string](Get-PostureValue $_ 'Type') -match '^android' }).Count -gt 0 } else { $null })
    }

    # A compliance setting with no answer because its policy's assignment is not known, named for the check it decides:
    # only where the check's other facts leave its answer open, so a fail they already give stands.
    $compSaid = @{
        noList   = "09-intune-compliance-policies.json was not collected, so whether the compliance policy that sets this is assigned to anybody is not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))."
        unlisted = "A row of 09-intune-compliance-policy-settings.json that sets this names no policy, or one that 09-intune-compliance-policies.json does not list, so whether that policy is assigned is not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))."
        unsaid   = 'The compliance policy that sets this does not say whom it is assigned to in 09-intune-compliance-policies.json: Graph returned its assignments with no target, a target that does not say its kind or no id, or did not return them. Check the policy''s assignments in the Intune admin center; collecting again gives the same answer until they change.'
    }
    foreach ($pair in @(@('EP-016', 'macSip', @('macGatekeeper', 'macFirewall')), @('EP-018', 'iosJailbreakBlocked', @('appProtectionIos')), @('EP-046', 'androidRootBlocked', @('appProtectionAndroid')))) {
        $id = $pair[0]; $fact = $pair[1]
        if (-not $compWhy.ContainsKey($fact) -or $notEvaluated.ContainsKey($id)) { continue }
        if (@($pair[2] | Where-Object { $facts.Contains($_) -and $facts[$_] -eq $false }).Count -gt 0) { continue }
        $notEvaluated[$id] = $compSaid[$compWhy[$fact]]
    }
    $affected.iosProtectionGaps = @(& $mobileGaps $facts.appProtectionIos $facts.iosJailbreakBlocked 'iOS' 'jailbroken devices')
    $affected.androidProtectionGaps = @(& $mobileGaps $facts.appProtectionAndroid $facts.androidRootBlocked 'Android' 'rooted devices')

    # EP-039 (Zero Trust 51013): each phone platform in the profile has an assigned app protection policy that blocks or
    # wipes when the app cannot sign the person in. EP-040 (51019): one that checks access again within 30 minutes
    # (Microsoft's level 1 value) and asks for a PIN or work credentials. Only a warning, or a block where the setting is
    # supported, is not enough; null is a policy without the setting. A policy that could be the one, and does not say,
    # leaves its platform with no answer; a platform known to have none fails whatever another does not say.
    $access = & $load '09-intune-app-protection-access'; $conditions = & $load '09-intune-app-protection-device-conditions'
    if ($null -eq $access) { & $missing @('EP-039', 'EP-040') '09-intune-app-protection-access' }
    if ($null -eq $conditions) { & $missing @('EP-051', 'EP-066') '09-intune-app-protection-device-conditions' }
    # A test of one property: true, false, or null when the row does not have it. A null value is the test's to judge.
    $asks = { param($p, [string] $Name, [scriptblock] $Test) if (Test-PostureRowPresent @($p) $Name) { [bool](& $Test (Get-PostureValue $p $Name)) } else { $null } }
    $isTrue = { param($x) $x -eq $true }
    $every = { param([object[]] $Answers) if ($Answers -contains $false) { $false } elseif (@($Answers | Where-Object { $null -eq $_ }).Count -gt 0) { $null } else { $true } }
    if ($null -ne $access -or $null -ne $conditions) {
        $within30 = { param($x) if ([string]::IsNullOrWhiteSpace([string]$x)) { return $false }; try { [System.Xml.XmlConvert]::ToTimeSpan([string]$x).TotalMinutes -le 30 } catch { $false } }
        $gate = { param($p) $pin = & $asks $p 'PinRequired' $isTrue; $cred = & $asks $p 'OrganizationalCredentialsRequired' $isTrue; if ($pin -eq $true -or $cred -eq $true) { $true } elseif ($null -eq $pin -or $null -eq $cred) { $null } else { $false } }
        # EP-051 (Zero Trust 51014): on a jailbroken or rooted device the app blocks access or wipes, and on Android a
        # device that fails Google's integrity check for certified devices is blocked or wiped too: Microsoft's level 1,
        # the minimum it recommends (data protection framework, ms.date 2026-11-16). Microsoft's test asks less of Android:
        # basic integrity counts, and the rooted condition is not read.
        # EP-066 (Maester MT.1251) is the Android attestation alone, a check of its own so that it applies only where
        # the profile names Android: Maester fails a tenant with no Android policy that asks for basic integrity or
        # certified devices and blocks or wipes on a failure, and EP-051 could pass such a tenant on iOS alone. It asks
        # for certified devices, Microsoft's level 1, so it fails every policy Maester fails, and basic integrity too.
        $blocks = { param($x) [string]$x -in 'block', 'wipe' }
        $certified = { param($x) [string]$x -eq 'basicIntegrityAndDeviceCertification' }
        $accessTests = [ordered]@{
            appProtectionTamperedDevice = @{ rows = $conditions; detail = 'no assigned app protection policy blocks or wipes on a jailbroken or rooted device'; test = {
                    param($p, $of)
                    $asked = @((& $asks $p 'IsAssigned' $isTrue), (& $asks $p 'DeviceComplianceRequired' $isTrue), (& $asks $p 'AppActionIfDeviceComplianceRequired' $blocks))
                    if ($of -eq 'android') { $asked += @((& $asks $p 'RequiredAndroidSafetyNetDeviceAttestationType' $certified), (& $asks $p 'AppActionIfAndroidSafetyNetDeviceAttestationFailed' $blocks)) }
                    & $every $asked
                }
            }
            appProtectionPlayIntegrity  = @{ rows = $conditions; only = 'android'; detail = 'no assigned app protection policy asks Google''s Play Integrity check for certified devices and blocks or wipes on a failure'; test = { param($p) & $every @((& $asks $p 'IsAssigned' $isTrue), (& $asks $p 'RequiredAndroidSafetyNetDeviceAttestationType' $certified), (& $asks $p 'AppActionIfAndroidSafetyNetDeviceAttestationFailed' $blocks)) } }
            appProtectionSignInFailure = @{ rows = $access; detail = 'no assigned app protection policy blocks or wipes when the person can no longer sign in'; test = { param($p) & $every @((& $asks $p 'IsAssigned' $isTrue), (& $asks $p 'AppActionIfUnableToAuthenticateUser' { param($x) [string]$x -in 'block', 'wipe' })) } }
            appProtectionRecheck       = @{ rows = $access; detail = 'no assigned app protection policy checks access again within 30 minutes behind a PIN or work credentials'; test = { param($p) & $every @((& $asks $p 'IsAssigned' $isTrue), (& $asks $p 'PeriodOnlineBeforeAccessCheck' $within30), (& $gate $p)) } }
        }
        foreach ($name in @($accessTests.get_Keys())) {
            if ($null -eq $accessTests[$name].rows) { continue }
            $accessRows = @(& $rows $accessTests[$name].rows)
            $lacking = [System.Collections.Generic.List[object]]::new(); $unsure = $false; $judged = 0
            # A test of one platform (only) judges that one; the others judge each phone platform the profile names.
            foreach ($platform in @(@(@('ios', 'iOS'), @('android', 'Android')) | Where-Object { $platforms -contains $_[0] -and (-not $accessTests[$name].ContainsKey('only') -or $accessTests[$name].only -eq $_[0]) })) {
                $judged++
                $answers = @(foreach ($p in $accessRows) { $of = [string](Get-PostureValue $p 'Platform'); if (-not $of -or $of -eq $platform[0]) { $a = & $accessTests[$name].test $p $platform[0]; if (-not $of -and $a -eq $true) { 'unsure' } elseif ($null -eq $a) { 'unsure' } elseif ($a) { 'yes' } else { 'no' } } })
                if ($answers -contains 'yes') { continue }
                if ($answers -contains 'unsure') { $unsure = $true; continue }
                $lacking.Add([ordered]@{ name = $platform[1]; detail = [string]$accessTests[$name].detail })
            }
            $facts[$name] = $(if ($lacking.Count -gt 0) { $false } elseif ($unsure -or $judged -eq 0) { $null } else { $true })
            $affected["$($name)Lacking"] = @($lacking)
        }
    }

    # EP-058 to EP-065 (Maester MT.1238 to MT.1250): the PIN, data protection, conditional launch and device threat
    # settings of the app protection policies, one check for each section on each platform. One assigned policy of the
    # platform has to hold every setting of the section. Maester asks one policy to hold each of its tests' settings, so
    # a check that names several of its tests asks at least as much as each. Two bars are higher than Maester's:
    # - On iOS the data counts as encrypted only when it is protected whenever the device is locked (whenDeviceLocked,
    #   or whenDeviceLockedExceptOpenFiles for a file already open). afterDeviceRestart leaves it readable from the
    #   first unlock on, and useDeviceSettings leaves it to the device. The admin center's Encrypt org data set to
    #   Require writes whenDeviceLocked (verify).
    # - The device threat level counts at Low or Secured, the value Microsoft's enhanced data protection level gives
    #   (verify); Maester takes Medium.
    # A setting that is null is Microsoft's Not configured and fails its part; a property the row does not have leaves
    # that policy with no answer. Each check applies only where the profile names its platform (applicableWhen).
    $mamSettings = & $load '09-intune-app-protection-settings'; $mamThreat = & $load '09-intune-app-protection-threat'
    if ($null -eq $mamSettings) { & $missing @('EP-058', 'EP-059', 'EP-060', 'EP-062', 'EP-063', 'EP-064') '09-intune-app-protection-settings' }
    if ($null -eq $mamThreat) { & $missing @('EP-061', 'EP-065') '09-intune-app-protection-threat' }
    # A count as Graph sends it, a JSON number; anything else is none.
    $wholeNumber = { param($x) if ($x -is [int] -or $x -is [long]) { [long]$x } else { $null } }
    # An ISO 8601 duration as Graph writes Edm.Duration ('PT12H', 'P90D'); anything else is none.
    $duration = { param($x) if ([string]::IsNullOrWhiteSpace([string]$x)) { return $null }; try { [System.Xml.XmlConvert]::ToTimeSpan([string]$x) } catch { $null } }
    # Each part: the property, its test, and what the policy is without when the test fails.
    $mamParts = @{
        pin       = @(
            , @('PinRequired', $isTrue, 'a PIN required')
            , @('SimplePinBlocked', $isTrue, 'simple PINs blocked')
            , @('MinimumPinLength', { param($x) $n = & $wholeNumber $x; $null -ne $n -and $n -ge 6 }, 'a PIN of 6 or more')
            , @('MaximumPinRetries', { param($x) $n = & $wholeNumber $x; $null -ne $n -and $n -ge 1 -and $n -le 5 }, '5 tries or fewer')
        )
        data      = @(
            , @('AllowedOutboundDataTransferDestinations', { param($x) [string]$x -in 'managedApps', 'none' }, 'organization data kept to managed apps')
            , @('AllowedOutboundClipboardSharingLevel', { param($x) [string]$x -in 'managedApps', 'managedAppsWithPasteIn', 'blocked' }, 'cut, copy and paste kept to managed apps')
            , @('SaveAsBlocked', $isTrue, 'Save As blocked')
            , @('DataBackupBlocked', $isTrue, 'backups blocked')
        )
        dataIos   = @(, @('AppDataEncryptionType', { param($x) [string]$x -in 'whenDeviceLocked', 'whenDeviceLockedExceptOpenFiles' }, 'encryption when the device is locked'))
        # disableAppEncryptionIfDeviceEncryptionIsEnabled is a flag Graph does not leave null (verify); a null is not
        # taken for false.
        dataDroid = @(
            , @('EncryptAppData', $isTrue, 'organization data encrypted')
            , @('DisableAppEncryptionIfDeviceEncryptionIsEnabled', { param($x) $x -eq $false }, 'encryption kept on an encrypted device')
            , @('ScreenCaptureBlocked', $isTrue, 'screen capture blocked')
        )
        launch    = @(
            , @('MinimumRequiredOsVersion', { param($x) -not [string]::IsNullOrWhiteSpace([string]$x) }, 'a minimum operating system version')
            , @('MinimumRequiredAppVersion', { param($x) -not [string]::IsNullOrWhiteSpace([string]$x) }, 'a minimum app version')
            , @('PeriodOfflineBeforeAccessCheck', { param($x) $t = & $duration $x; $null -ne $t -and $t.TotalHours -gt 0 -and $t.TotalHours -le 12 }, 'an access check after 12 hours offline at most')
            , @('PeriodOfflineBeforeWipeIsEnforced', { param($x) $t = & $duration $x; $null -ne $t -and $t.TotalDays -gt 0 -and $t.TotalDays -le 90 }, 'a wipe after 90 days offline at most')
        )
        threat    = @(
            , @('MaximumAllowedDeviceThreatLevel', { param($x) [string]$x -in 'secured', 'low' }, 'a device threat level of Low at most')
            , @('MobileThreatDefenseRemediationAction', { param($x) [string]$x -in 'block', 'wipe' }, 'a block or wipe above it')
        )
    }
    $mamChecks = @(
        @{ fact = 'appProtectionPinIos'; rows = $mamSettings; platform = 'ios'; label = 'iOS'; parts = $mamParts.pin }
        @{ fact = 'appProtectionDataIos'; rows = $mamSettings; platform = 'ios'; label = 'iOS'; parts = @($mamParts.data) + @($mamParts.dataIos) }
        @{ fact = 'appProtectionLaunchIos'; rows = $mamSettings; platform = 'ios'; label = 'iOS'; parts = $mamParts.launch }
        @{ fact = 'appProtectionThreatIos'; rows = $mamThreat; platform = 'ios'; label = 'iOS'; parts = $mamParts.threat }
        @{ fact = 'appProtectionPinAndroid'; rows = $mamSettings; platform = 'android'; label = 'Android'; parts = $mamParts.pin }
        @{ fact = 'appProtectionDataAndroid'; rows = $mamSettings; platform = 'android'; label = 'Android'; parts = @($mamParts.data) + @($mamParts.dataDroid) }
        @{ fact = 'appProtectionLaunchAndroid'; rows = $mamSettings; platform = 'android'; label = 'Android'; parts = $mamParts.launch }
        @{ fact = 'appProtectionThreatAndroid'; rows = $mamThreat; platform = 'android'; label = 'Android'; parts = $mamParts.threat }
    )
    foreach ($check in $mamChecks) {
        if ($null -eq $check.rows) { continue }
        $answers = [System.Collections.Generic.List[string]]::new(); $lacking = [System.Collections.Generic.List[object]]::new()
        foreach ($p in @(& $rows $check.rows)) {
            # A policy that does not say its platform could be this platform's: it can leave the answer open, never settle it.
            $of = [string](Get-PostureValue $p 'Platform')
            if ($of -and $of -ne $check.platform) { continue }
            $assigned = & $asks $p 'IsAssigned' $isTrue
            $said = [System.Collections.Generic.List[object]]::new(); $said.Add($assigned)
            $without = [System.Collections.Generic.List[string]]::new()
            foreach ($part in $check.parts) { $held = & $asks $p $part[0] $part[1]; $said.Add($held); if ($held -eq $false) { $without.Add($part[2]) } }
            $a = & $every $said.ToArray()
            $answers.Add($(if ($null -eq $a -or (-not $of -and $a)) { 'unsure' } elseif ($a) { 'yes' } else { 'no' }))
            if ($of) {
                $why = @(@(if ($assigned -eq $false) { 'assigned to nobody' }) + @(if ($without.Count -gt 0) { "without $($without -join ', ')" }))
                if ($why.Count -gt 0) { $lacking.Add([ordered]@{ name = [string](Get-PostureValue $p 'DisplayName'); detail = $why -join '; ' }) }
            }
        }
        $facts[$check.fact] = $(if ($answers -contains 'yes') { $true } elseif ($answers -contains 'unsure') { $null } else { $false })
        $affected["$($check.fact)Lacking"] = @(if ($facts[$check.fact] -eq $false) { if ($lacking.Count -gt 0) { $lacking } else { [ordered]@{ name = $check.label; detail = "no app protection policy for $($check.label)" } } })
    }
    # EP-061 and EP-065 also need a mobile threat defense connector that is connected and whose data app protection
    # uses on the platform: without one Intune has no threat level to compare, and the setting acts on nothing. Any
    # partner counts, Defender or another. PartnerState enabled is a connector in use (available is one set up and not
    # in use, unresponsive one that stopped: mobileThreatPartnerTenantState, Graph beta). Ios- and
    # AndroidMobileApplicationManagementEnabled say its data is used in app protection evaluations; IosEnabled and
    # AndroidEnabled are for compliance and do not count here. A connector counts as connected only when Intune heard
    # from it recently enough (Get-PostureMtdHeartbeat, which DEV-012 reads too): within thresholds.maxMtdHeartbeatDays
    # of the read, or the tenant's own partnerUnresponsivenessThresholdInDays where that is smaller, after which Intune
    # ignores the partner's data. One that has gone quiet sends no threat level, whatever its state still says, and one
    # whose heartbeat Graph sent empty, or dated in year 1, has never reported (decided 2026-12-08).
    # A connector that does not say its state, its use or its heartbeat could be the one, so it leaves the answer open
    # unless another settles it, and no connector at all is a fail. The connector file is optional to both checks:
    # without it a policy that falls short still fails, and one that holds has no answer.
    $mtd = & $load '09-intune-mde-connector'
    $connectorName = { param($c) $cid = [string](Get-PostureValue $c 'Id'); if ($cid -eq 'fc780465-2017-40d4-a0c5-307022471b92') { 'Microsoft Defender for Endpoint connector' } else { "Mobile threat defense connector $cid" } }
    foreach ($pair in @(@('Ios', 'iOS', 'IosMobileApplicationManagementEnabled'), @('Android', 'Android', 'AndroidMobileApplicationManagementEnabled'))) {
        $fact = "mtdConnector$($pair[0])"; $threatFact = "appProtectionThreat$($pair[0])"; $id = $(if ($pair[0] -eq 'Ios') { 'EP-061' } else { 'EP-065' })
        $stale = [System.Collections.Generic.List[object]]::new()
        # What each connector that leaves the answer open does not say, and whether a collection by this version reads it.
        $unsaid = [System.Collections.Generic.List[string]]::new(); $collectAgain = $false
        $seen = @(if ($null -ne $mtd) {
                foreach ($c in @(& $rows $mtd)) {
                    $on = & $asks $c 'PartnerState' { param($x) [string]$x -eq 'enabled' }; $used = & $asks $c $pair[2] $isTrue
                    $heartbeat = Get-PostureMtdHeartbeat -Row $c -MaxDays ([int]$t.maxMtdHeartbeatDays)
                    $all = & $every @($on, $used, $heartbeat.recent)
                    if ($on -eq $true -and $used -eq $true -and $heartbeat.recent -eq $false) { $stale.Add([ordered]@{ name = (& $connectorName $c); detail = $heartbeat.detail }) }
                    if ($null -eq $all) {
                        $gaps = @(
                            if ($null -eq $on) { 'whether it is in use'; $collectAgain = $true }
                            if ($null -eq $used) { "whether app protection on $($pair[1]) uses its data (earlier runs did not read it)"; $collectAgain = $true }
                            if ($null -eq $heartbeat.recent) { $heartbeat.unsaid; if ($heartbeat.collectAgain) { $collectAgain = $true } }
                        )
                        $unsaid.Add("$(& $connectorName $c) does not say $($gaps -join ', or ')")
                        'unsure'
                    }
                    elseif ($all) { 'yes' } else { 'no' }
                }
            })
        $facts[$fact] = $(if ($null -eq $mtd) { $null } elseif ($seen -contains 'yes') { $true } elseif ($seen -contains 'unsure') { $null } else { $false })
        if ($facts[$fact] -eq $false) {
            $named = $(if ($stale.Count -gt 0) { @($stale) } else { @([ordered]@{ name = 'Mobile threat defense connector'; detail = "none connected whose data app protection uses on $($pair[1])"; moduleLabel = $true }) })
            $affected["$($threatFact)Lacking"] = @(@($affected["$($threatFact)Lacking"] | Where-Object { $_ }) + $named)
        }
        # Said only where the policy holds the bar, so a fail stands and a policy with no answer keeps its own reason.
        if ($null -eq $facts[$fact] -and $facts.Contains($threatFact) -and $facts[$threatFact] -eq $true -and -not $notEvaluated.ContainsKey($id)) {
            # A connector that does not say whether it is on, used or reporting is for the person to look at; a file
            # not collected is for a new collection.
            if ($null -ne $mtd) { $causes[$id] = 'mtdConnector' }
            $notEvaluated[$id] = $(if ($null -eq $mtd) { "09-intune-mde-connector.json was not collected, so whether a mobile threat defense connector feeds app protection on $($pair[1]) is not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." } else { "09-intune-mde-connector.json leaves open whether a mobile threat defense connector feeds app protection on $($pair[1]): $($unsaid -join '; ').$(if ($collectAgain) { " Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." })" })
        }
    }

    # Update rings and feature updates (EP-014)
    $cfg = & $load '09-intune-config-profile-settings'; $feature = & $load '09-intune-feature-update-profiles'
    if ($null -eq $cfg) { & $missing @('EP-014') '09-intune-config-profile-settings' }
    elseif (-not (Test-PostureRowValue @(& $rows $cfg) 'Type', 'PolicyId', 'Setting') -or -not (Test-PostureRowPresent @(& $rows $cfg) 'Value')) { $notEvaluated['EP-014'] = "A row of 09-intune-config-profile-settings.json does not say its profile, its kind, its setting or its value. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
    else {
        # A ring counts when 09-intune-config-profiles-templates lists it with Assignments above 0. The collector saves the
        # settings of a profile whose count of assignments it does not know with those of the assigned ones, and leaves
        # Assignments out of its row: a ring like that, or one the list does not have, could be assigned or not, so an
        # answer that rests on it alone is none. One listed with 0 is assigned to nobody.
        $rings = @(& $rows $cfg | Where-Object { [string](Get-PostureValue $_ 'Type') -eq 'windowsUpdateForBusinessConfiguration' })
        $ringAssigned = Get-PostureAssignedPolicy -Policies @(& $rows $templates)
        $ringIs = { param($Row) $ringId = [string](Get-PostureValue $Row 'PolicyId'); if ($null -ne $templates -and $ringAssigned.ContainsKey($ringId)) { $ringAssigned[$ringId] } else { $null } }
        # True when an assigned ring has a matching row, false when no ring that may be assigned has one, else null.
        $ringSets = {
            param([scriptblock] $Match)
            $said = @(foreach ($r in @($rings | Where-Object $Match)) { & $ringIs $r })
            if ($said -contains $true) { $true } elseif (@($said | Where-Object { $null -eq $_ }).Count -gt 0) { $null } else { $false }
        }
        $ringKnown = @($rings | Where-Object { (& $ringIs $_) -eq $true } | ForEach-Object { [string](Get-PostureValue $_ 'PolicyId') } | Sort-Object -Unique)
        $ringUnsure = @($rings | Where-Object { $null -eq (& $ringIs $_) } | ForEach-Object { [string](Get-PostureValue $_ 'PolicyId') } | Sort-Object -Unique)
        $facts.updateRingsAssigned = $(if ($ringKnown.Count -gt 0) { $ringKnown.Count } elseif ($ringUnsure.Count -gt 0) { $null } else { 0 })
        $facts.updateQualityDeadlineSet = & $ringSets { [string](Get-PostureValue $_ 'Setting') -eq 'deadlineForQualityUpdatesInDays' -and $null -ne (Get-PostureValue $_ 'Value') -and [int](Get-PostureValue $_ 'Value') -le [int]$t.maxQualityUpdateDeadlineDays }
        $facts.updateFeatureDeadlineSet = & $ringSets { [string](Get-PostureValue $_ 'Setting') -eq 'deadlineForFeatureUpdatesInDays' -and $null -ne (Get-PostureValue $_ 'Value') }
        $facts.featureUpdateProfileAssigned = $(if ($null -eq $feature -or -not (Test-PostureRowValue @(& $rows $feature) 'Assignments')) { $null } else { @(& $rows $feature | Where-Object { [int](Get-PostureValue $_ 'Assignments') -gt 0 }).Count -gt 0 })
    }
    # Feature update profiles past their end of support (EP-014, Maester MT.1102): every profile counts, assigned or
    # not, against the day of the evaluation. A profile that does not say its date, or says one that is not a date,
    # could be past it: with none known to be past, there is no answer. (verify) what Graph beta sends for a profile
    # with no date, whether the property left out or null; either reads here as not saying. (verify) whether the date
    # is the Enterprise and Education end of support or the shorter Home and Pro one: Microsoft's page does not say.
    # Maester compares the same property; if it is the Enterprise date, a Pro fleet is out of support before this fails.
    if ($null -ne $feature) {
        $past = [System.Collections.Generic.List[object]]::new(); $undated = 0
        foreach ($p in @(& $rows $feature)) {
            $end = $null
            try { $end = ConvertTo-PostureUtcDateTime (Get-PostureValue $p 'EndOfSupportDate') } catch { $end = $null }
            if ($null -eq $end) { $undated++; continue }
            if ($end -lt $AsOf.ToUniversalTime()) { $past.Add([ordered]@{ name = [string](Get-PostureValue $p 'DisplayName'); detail = "$([string](Get-PostureValue $p 'FeatureUpdateVersion')), out of support since $($end.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" }) }
        }
        $facts.featureUpdateProfilesPastSupport = $(if ($past.Count -gt 0) { $past.Count } elseif ($undated -gt 0) { $null } else { 0 })
        $affected.featureUpdateProfilesPastSupport = @($past)
    }
    # EP-014 with no answer because a ring's assignment is not known, where nothing else already fails it.
    if (-not $notEvaluated.ContainsKey('EP-014') -and $facts.Contains('updateRingsAssigned') -and ($null -eq $facts.updateRingsAssigned -or $null -eq $facts.updateQualityDeadlineSet) -and $facts.updateRingsAssigned -ne 0 -and $facts.updateQualityDeadlineSet -ne $false -and $facts.featureUpdateProfileAssigned -ne $false -and -not ($facts.Contains('featureUpdateProfilesPastSupport') -and $facts.featureUpdateProfilesPastSupport -gt 0)) {
        $notEvaluated['EP-014'] = $(if ($null -eq $templates) { "09-intune-config-profiles-templates.json was not collected, so whether the update ring in 09-intune-config-profile-settings.json is assigned to anybody is not known. Collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." }
            else { "An update ring in 09-intune-config-profile-settings.json does not say whom it is assigned to in 09-intune-config-profiles-templates.json, or is not listed there: Graph returned its assignments with no target, a target that does not say its kind or no id, or did not return them. Check the ring's assignments in the Intune admin center, then collect Intune again ($(Get-PostureResumeCommand -Collector Intune))." })
    }

    # ---------- Defender effective state (spec 4.11, the other half): what devices are doing, from advanced hunting ----------
    $defMissing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Defender; needs ThreatHunting.Read.All and Defender for Endpoint)." } }
    # The collector's own record of whether Defender returned every row it has (def-01-devices-summary, since 2026-11-21).
    # A summary that does not say whether the list was cut short is taken as cut short: whole is not known.
    $cutShort = { param([string] $Summary) $x = & $load $Summary; [bool]($null -ne $x -and (& $v $x 'Truncated') -ne $false) }
    $shortReason = { param([string] $Summary) $x = & $load $Summary; "Defender returned $(& $v $x 'RowsRead') of $(& $v $x 'RowsExpected') device rows, so the list is cut short and devices are missing from it. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }
    # Defender's device list a row at a time: the onboarded devices by their Entra device id, and the sensors that
    # are not healthy (the states of Defender's machine healthStatus, NoSensorDataImpairedCommunication being both
    # faults). Advanced hunting writes them in words: "No sensor data" on a live tenant (2026-12-10), so a state is
    # read by its letters alone, without case, and "communications" as "communication" (that hunting writes the other
    # states that way too is verify). The list has a row per device and is never loaded whole.
    # The per-device files (def-01-devices, 09-intune-managed-devices, def-02-av-state) are streamed once per
    # evaluation. A pass that works out the alternatives (-DeviceState) reads none of them and takes what the first
    # pass found from them: the facts, lists, counts and rulings this part adds, whatever it adds here in their place.
    $beforeDevices = @{}
    $deviceParts = [ordered]@{ facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated }
    foreach ($part in @($deviceParts.get_Keys())) { $beforeDevices[$part] = @($deviceParts[$part].get_Keys()) }
    $mde = @{ n = 0; onboarded = 0; unhealthy = 0; vague = 0; odd = 0 }
    $oddStates = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sensorKey = { param([string] $State) ($State -replace '[^A-Za-z]', '').ToLowerInvariant() -replace 'communications$', 'communication' }
    $byAad = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unhealthy = [System.Collections.Generic.List[object]]::new()
    $haveDef = $null -eq $DeviceState -and (Read-PostureEvidenceRow -Folder $Evidence -Name 'def-01-devices' -OnRow {
            param($x)
            $mde.n++
            # A device that does not say whether it is onboarded, which Entra device it is, or how its sensor is, cannot say.
            # AadDeviceId there and empty (null, or an empty CSV cell) is a device Entra does not know: Defender keeps the
            # Entra device id only for a device registered or joined there (verify on the DeviceInfo table's page). An
            # onboarded device reports how its sensor is, so for one that is onboarded an empty sensor state cannot say.
            if (-not (Test-PostureRowValue $x 'OnboardingStatus') -or -not (Test-PostureRowPresent $x 'AadDeviceId', 'SensorHealthState')) { $mde.vague++; return }
            if ([string](& $v $x 'OnboardingStatus') -ne 'Onboarded') { return }
            if (-not (Test-PostureRowValue $x 'SensorHealthState')) { $mde.vague++; return }
            $mde.onboarded++
            $k = [string](& $v $x 'AadDeviceId'); if ($k) { $null = $byAad.Add($k) }
            # A sensor state Defender does not document (Active, Inactive, ImpairedCommunication, NoSensorData,
            # NoSensorDataImpairedCommunication, Unknown; verify the list on the DeviceInfo table's page) cannot say the
            # sensor is healthy. The device is onboarded all the same, which is what EP-019 asks.
            $state = & $sensorKey ([string](& $v $x 'SensorHealthState'))
            if ($state -notin 'active', 'inactive', 'impairedcommunication', 'nosensordata', 'nosensordataimpairedcommunication', 'unknown') { $mde.odd++; $null = $oddStates.Add([string](& $v $x 'SensorHealthState')); return }
            if ($state -in 'inactive', 'impairedcommunication', 'nosensordata', 'nosensordataimpairedcommunication') {
                $mde.unhealthy++
                if ($unhealthy.Count -lt 500) { $unhealthy.Add([ordered]@{ name = [string](& $v $x 'DeviceName'); detail = "$(& $v $x 'OSPlatform'), sensor $(& $v $x 'SensorHealthState')$(if ($seenUtc = Format-PostureUtcTime (& $v $x 'LastSeen')) { ", last seen $seenUtc" })" }) }
            }
        })
    if (-not $haveDef) { & $defMissing @('EP-019', 'EP-020') 'def-01-devices' }
    elseif (& $cutShort 'def-01-devices-summary') { foreach ($id in 'EP-019', 'EP-020') { $notEvaluated[$id] = & $shortReason 'def-01-devices-summary' } }
    elseif ($mde.vague -gt 0) { foreach ($id in 'EP-019', 'EP-020') { $notEvaluated[$id] = "$(Format-PostureCount $mde.vague 'row of def-01-devices does' 'rows of def-01-devices do') not say whether the device is onboarded, which Entra device it is, or how its sensor is. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." } }
    else {
        $facts.mdeDevices = $mde.n
        $facts.mdeOnboarded = $mde.onboarded
        # Onboarding coverage against the Intune fleet: an Intune device with no onboarded Defender record is the gap. (verify) the join key AadDeviceId = azureADDeviceId
        # The Intune fleet a row at a time; only the first 500 devices with no onboarded Defender record are kept, and all are counted.
        $fleet = @{ n = 0; notOnboarded = 0; vague = 0 }; $notOnboarded = [System.Collections.Generic.List[object]]::new()
        # Defender's list holds the devices that reported in its window (WindowDays in the summary; seven days in
        # every run before the summary said so), so a device silent for longer has no record in it.
        $defSummary = & $load 'def-01-devices-summary'
        $windowSaid = $(if ($null -ne $defSummary) { Get-PostureValue $defSummary 'WindowDays' })
        $windowDays = $(if ($null -ne $windowSaid -and $null -ne ($windowSaid -as [int])) { $windowSaid -as [int] } else { 7 })
        $haveManaged = $null -eq $DeviceState -and (Read-PostureEvidenceRow -Folder $Evidence -Name '09-intune-managed-devices' -OnRow {
                param($_row)
                # AzureAdDeviceId there and empty is a device Intune manages that has no Entra device record, so it has no
                # Defender record to match (Graph: azureADDeviceId is the device's id in Entra; verify that it is empty
                # for a device that is not registered). Not there at all cannot say.
                if (-not (Test-PostureRowValue $_row 'OperatingSystem') -or -not (Test-PostureRowPresent $_row 'AzureAdDeviceId')) { $fleet.vague++; return }
                if ([string](Get-PostureValue $_row 'OperatingSystem') -notin @('Windows', 'macOS', 'Linux')) { return }
                $fleet.n++
                $aad = [string](Get-PostureValue $_row 'AzureAdDeviceId')
                if ($aad -and $byAad.Contains($aad)) { return }
                $fleet.notOnboarded++
                if ($notOnboarded.Count -lt 500) { $notOnboarded.Add([ordered]@{ name = [string](Get-PostureValue $_row 'DeviceName'); detail = "$((Get-PostureValue $_row 'OperatingSystem')), Intune-managed, no onboarded Defender record in the last $windowDays days" }) }
            })
        if ($haveManaged -and $fleet.vague -gt 0) { $notEvaluated['EP-019'] = "$(Format-PostureCount $fleet.vague 'row of 09-intune-managed-devices does' 'rows of 09-intune-managed-devices do') not say what the device runs or which Entra device it is." }
        elseif ($haveManaged) {
            $facts.mdeFleet = $fleet.n
            $facts.mdeOnboardedPct = $(if ($fleet.n -gt 0) { [Math]::Round(100.0 * ($fleet.n - $fleet.notOnboarded) / $fleet.n, 1) } else { $null })
            $affected.devicesNotOnboarded = @($notOnboarded); $affectedCounts.devicesNotOnboarded = $fleet.notOnboarded
            if ($null -eq $facts.mdeOnboardedPct) { $notEvaluated['EP-019'] = 'No Intune-managed Windows, macOS or Linux devices to compare against.' }
        }
        else { $notEvaluated['EP-019'] = '09-intune-managed-devices.json was not collected; the fleet to compare against is unknown.' }
        $facts.mdeSensorUnhealthy = $mde.unhealthy
        # No onboarded device is no sensor to be healthy.
        if ($mde.onboarded -eq 0) { $facts.mdeSensorUnhealthy = $null; $notEvaluated['EP-020'] = 'Defender lists no onboarded device, so there is no sensor to judge (EP-019 says which devices are missing).' }
        # A sensor in a state this report does not read could be unhealthy: one seen unhealthy fails all the same.
        elseif ($mde.odd -gt 0 -and $mde.unhealthy -eq 0) {
            $facts.mdeSensorUnhealthy = $null
            $notEvaluated['EP-020'] = "Defender reports $(Format-PostureCount $mde.odd 'onboarded device' 'onboarded devices') in def-01-devices with a sensor state this report does not read ($(@($oddStates) -join ', ')), so whether $(if ($mde.odd -eq 1) { 'its sensor is' } else { 'their sensors are' }) healthy is not known. Check the device health in the Microsoft Defender portal."
        }
        $affected.mdeSensorUnhealthy = @($unhealthy); $affectedCounts.mdeSensorUnhealthy = $mde.unhealthy
    }

    # Antivirus state, a row at a time. (verify) AvMode: 0 active, 1 passive, 2 disabled, 4 EDR block mode
    $avState = @{ n = 0; notActive = 0; noMode = 0; phones = 0; signatureOld = 0; vague = 0 }; $avNotActive = [System.Collections.Generic.List[object]]::new()
    $haveAv = $null -eq $DeviceState -and (Read-PostureEvidenceRow -Folder $Evidence -Name 'def-02-av-state' -OnRow {
            param($x)
            $avState.n++
            # The mode is empty for a device that did not report one; a row without the mode or the signature state cannot say.
            if (-not (Test-PostureRowPresent $x 'AvMode', 'AvIsSignatureUpToDate')) { $avState.vague++; return }
            $mode = [string](& $v $x 'AvMode')
            # A phone has no Defender Antivirus mode to report, so it is not one that is missing. Whether macOS and Linux
            # always report one is (verify): an empty one there is not known to be active.
            if ($mode -eq '' -and [string](& $v $x 'OSPlatform') -match '^(?i)(ios|ipados|android)') { $avState.phones++ }
            elseif ($mode -eq '') { $avState.noMode++ }
            elseif ($mode -ne '0') {
                $avState.notActive++
                if ($avNotActive.Count -lt 500) { $avNotActive.Add([ordered]@{ name = [string](& $v $x 'DeviceName'); detail = "antivirus mode $mode ($(switch ($mode) { '1' { 'passive' } '2' { 'disabled' } '4' { 'EDR block mode' } default { 'unknown' } }))" }) }
            }
            if ([string](& $v $x 'AvIsSignatureUpToDate') -eq 'false') { $avState.signatureOld++ }
        })
    if (-not $haveAv) { & $defMissing @('EP-021') 'def-02-av-state' }
    elseif (& $cutShort 'def-02-av-state-summary') { $notEvaluated['EP-021'] = & $shortReason 'def-02-av-state-summary' }
    elseif ($avState.vague -gt 0) { $notEvaluated['EP-021'] = "$(Format-PostureCount $avState.vague 'row of def-02-av-state does' 'rows of def-02-av-state do') not say the antivirus mode or whether its signatures are up to date." }
    else {
        $facts.avDevicesReporting = $avState.n
        $facts.avNotActive = $avState.notActive
        # A device that reported no mode is not known to run the antivirus, and no device at all is nothing to judge: one
        # found not active fails all the same.
        if ($avState.notActive -eq 0 -and ($avState.n -eq $avState.phones -or $avState.noMode -gt 0)) {
            $facts.avNotActive = $null
            $notEvaluated['EP-021'] = $(if ($avState.n -eq $avState.phones) { 'No computer reported its antivirus state to Defender, so there is nothing to judge (EP-019 says which devices are missing).' } else { "$($avState.noMode) of $($avState.n) devices in def-02-av-state reported no antivirus mode, so whether Defender Antivirus is active on them is not known." })
        }
        $affected.avNotActive = @($avNotActive); $affectedCounts.avNotActive = $avState.notActive
        $facts.avSignatureOutOfDate = $avState.signatureOld
    }

    $carried = @{}
    foreach ($part in @($deviceParts.get_Keys())) {
        $into = $deviceParts[$part]
        $added = @($into.get_Keys() | Where-Object { $_ -notin $beforeDevices[$part] })
        if ($DeviceState) {
            foreach ($k in $added) { $into.Remove($k) }
            $from = $DeviceState[$part]; foreach ($k in @($from.get_Keys())) { $into[$k] = $from[$k] }
        }
        else { $carried[$part] = @{}; foreach ($k in $added) { $carried[$part][$k] = $into[$k] } }
    }

    $cfg = & $load 'def-03-secure-config'
    if ($null -eq $cfg) { & $defMissing @('EP-022', 'EP-023') 'def-03-secure-config' }
    else {
        $c = @(& $rows $cfg | Where-Object { $null -ne (Get-PostureValue $_ 'CompliantPct') })
        # A configuration that does not say its name or subcategory could be one these checks read.
        if (-not (Test-PostureRowValue @(& $rows $cfg) 'ConfigurationName') -or -not (Test-PostureRowPresent @(& $rows $cfg) 'Subcategory', 'CompliantPct')) { $c = @(); foreach ($id in 'EP-022', 'EP-023') { $notEvaluated[$id] = 'A configuration in def-03-secure-config.json does not say its name, its subcategory or how many devices comply.' } }
        # Subcategory 'Attack Surface Reduction' and the core names confirmed on a live tenant 2026-10-15 (18 ASR configurations, cloud-delivered, real-time, tamper and network protection per platform).
        $asr = @($c | Where-Object { [string](Get-PostureValue $_ 'Subcategory') -match '(?i)attack surface reduction' })
        $facts.asrEffectiveConfigs = $asr.Count
        $asrBelow = @($asr | Where-Object { [double](Get-PostureValue $_ 'CompliantPct') -lt [double]$t.minEffectivePct })
        $facts.asrEffectiveBelowTarget = $asrBelow.Count
        # Microsoft's names for the attack surface reduction rules, as its rules reference writes them, and the one the
        # demo and a live tenant's assessment write without "(lsass.exe)" (verify: that the assessment names every rule
        # so). A configuration named so is listed by this text, the same in every tenant, and marked moduleLabel, so a
        # copy made to share keeps it (tests/ShareCopyPolicyName.Tests.ps1); one of any other name is the evidence's.
        $asrRuleTitles = @(
            'Block abuse of exploited vulnerable signed drivers', 'Block Adobe Reader from creating child processes', 'Block all Office applications from creating child processes'
            'Block credential stealing from the Windows local security authority subsystem (lsass.exe)', 'Block credential stealing from the Windows local security authority subsystem'
            'Block executable content from email client and webmail', 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion'
            'Block execution of potentially obfuscated scripts', 'Block JavaScript or VBScript from launching downloaded executable content'
            'Block Office applications from creating executable content', 'Block Office applications from injecting code into other processes'
            'Block Office communication application from creating child processes', 'Block persistence through WMI event subscription'
            'Block process creations originating from PSExec and WMI commands', 'Block rebooting machine in Safe Mode', 'Block untrusted and unsigned processes that run from USB'
            'Block use of copied or impersonated system tools', 'Block Webshell creation for Servers', 'Block Win32 API calls from Office macros', 'Use advanced protection against ransomware'
        )
        $affected.asrEffectiveBelowTarget = @($asrBelow | ForEach-Object {
                $said = [string](Get-PostureValue $_ 'ConfigurationName')
                $detail = "$((Get-PostureValue $_ 'Compliant')) of $((Get-PostureValue $_ 'Devices')) devices compliant ($((Get-PostureValue $_ 'CompliantPct'))%)"
                $title = @($asrRuleTitles | Where-Object { $_ -eq $said })
                if ($title.Count -eq 1) { [ordered]@{ name = $title[0]; detail = $detail; moduleLabel = $true } } else { [ordered]@{ name = $said; detail = $detail } }
            })
        $core = @($c | Where-Object { [string](Get-PostureValue $_ 'ConfigurationName') -match '(?i)tamper protection|real-time protection|cloud-delivered protection|network protection' })
        $facts.defenderCoreConfigs = $core.Count
        $coreBelow = @($core | Where-Object { [double](Get-PostureValue $_ 'CompliantPct') -lt [double]$t.minEffectivePct })
        $facts.defenderCoreBelowTarget = $coreBelow.Count
        $affected.defenderCoreBelowTarget = @($coreBelow | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'ConfigurationName'); detail = "$((Get-PostureValue $_ 'Compliant')) of $((Get-PostureValue $_ 'Devices')) devices compliant ($((Get-PostureValue $_ 'CompliantPct'))%)" } })
        if ($asr.Count -eq 0) { $notEvaluated['EP-022'] = 'No attack surface reduction configurations in the assessment (none applicable, or the names changed).' }
        if ($core.Count -eq 0) { $notEvaluated['EP-023'] = 'No tamper protection or real-time protection configurations in the assessment.' }
    }

    $vul = & $load 'def-04-vulnerabilities-summary'
    if ($null -eq $vul) { & $defMissing @('EP-024') 'def-04-vulnerabilities-summary' }
    else {
        $facts.criticalCves = Get-PostureNumber $vul 'CriticalCves'; $facts.criticalCvesOver30d = Get-PostureNumber $vul 'CriticalCvesOver30d'; $facts.devicesWithCriticalCvesOver30d = Get-PostureNumber $vul 'DevicesWithCriticalCvesOver30d'
        # No vulnerability is an answer only where Defender Vulnerability Management has devices to find one on.
        $assessed = Get-PostureNumber $vul 'DevicesAssessed'
        if ($facts.criticalCvesOver30d -eq 0 -and -not ($assessed -gt 0)) {
            $facts.criticalCvesOver30d = $null
            $notEvaluated['EP-024'] = $(if ($null -eq $assessed) { "def-04-vulnerabilities-summary.json does not say how many devices Defender assessed (runs before 0.4.1 did not read it), so no vulnerability found is no answer. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." } else { 'Defender Vulnerability Management has no device to assess, so no vulnerability found is no answer (EP-019 says which devices are missing).' })
        }
    }

    # The keys inside NodeProperties that an exposure query reads, by the kind of node that carries them. A key no node
    # carries reads as null in the query, and a filter on it keeps no row, so an answer with no rows is none only where
    # the file's counts (NodeKeys) say that every kind has no node, or has one that carries each key. A row found stands
    # whatever the counts say. Missing or partial counts are no proof.
    # Each pair is the kind of node and the key, as the collector names them in NodeKeys.
    $exposureKeys = @{
        'EP-041' = @(, @('device', 'rawData.exposureScore')) + @(, @('device', 'rawData.highRiskVulnerabilityInsights'))
        'EP-042' = @(, @('device', 'rawData.hasGuardMisconfigurations')) + @(, @('user', 'rawData.criticalityLevel.criticalityLevel'))
        'EP-056' = @(, @('user', 'rawData.criticalityLevel.criticalityLevel'))
        'EP-057' = @(, @('user', 'rawData.criticalityLevel.criticalityLevel'))
    }
    $keysUnproven = {
        param($Doc, [string] $Id, [string] $File)
        $counted = @(@(& $v $Doc 'NodeKeys') | Where-Object { $_ })
        $none = [System.Collections.Generic.List[string]]::new()
        foreach ($need in $exposureKeys[$Id]) {
            $kind, $key = $need
            $entry = @($counted | Where-Object { [string](& $v $_ 'Kind') -ceq $kind -and [string](& $v $_ 'Key') -ceq $key }) | Select-Object -First 1
            $nodes = $(if ($null -ne $entry) { Get-PostureNumber $entry 'Nodes' }); $with = $(if ($null -ne $entry) { Get-PostureNumber $entry 'WithKey' })
            if ($null -eq $nodes -or $null -eq $with) { return "$File.json does not say how many $kind nodes of the exposure graph carry $key, which the query reads (runs before 0.4.1 did not count them), so finding no device is no answer. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }
            if ($nodes -gt 0 -and $with -le 0) { $none.Add("$key (none of $nodes $kind nodes)") }
        }
        if ($none.Count -gt 0) { return "The exposure graph's nodes carry no $($none -join '; '), which the query reads, so finding no device is no answer. Microsoft may not send that key on this tenant's plan, or may have moved it, and collecting again gives the same answer until it does." }
    }

    # Exposure management (EP-041 to EP-043 and EP-056, Maester's MT.1087, MT.1089, MT.1085 and MT.1086): each row is a finding, and an answer
    # with no rows is none, where the keys its query reads are there. A file without its rows says nothing.
    foreach ($set in @(
            @{ id = 'EP-041'; file = 'def-09-exposed-devices'; fact = 'devicesExposedAndExploitable'; affected = { param($r) $cves = @(@(& $v $r 'CveList') | Where-Object { $_ }); $ports = @(@(& $v $r 'PublicOpenPortList') | Where-Object { $_ }); [ordered]@{ name = [string](& $v $r 'DeviceName'); detail = "$(Format-PostureCount $cves.Count 'exploitable CVE' 'exploitable CVEs')$(if ($cves.Count) { ": $(@($cves | Select-Object -First 5) -join ', ')" })$(if ($ports.Count) { "; reached from the internet on port $(@($ports | Select-Object -First 5) -join ', ')" })" } } }
            @{ id = 'EP-042'; file = 'def-10-critical-credentials'; fact = 'criticalCredentialsUnguarded'; affected = { param($r) [ordered]@{ name = [string](& $v $r 'DeviceName'); detail = "Credential Guard is not fully on; $(Format-PostureCount (& $v $r 'CriticalUsers') 'critical account' 'critical accounts') can be reached from it" } } }
            @{ id = 'EP-043'; file = 'def-08-critical-asset-approvals'; fact = 'criticalAssetApprovalsPending'; affected = { param($r) [ordered]@{ name = [string](& $v $r 'Classification'); detail = "$(Format-PostureCount (& $v $r 'PendingApproval') 'asset waits' 'assets wait') for a decision" } } }
            @{ id = 'EP-056'; file = 'def-15-shared-credentials'; fact = 'devicesSharingCriticalCredentials'; affected = { param($r) $c = Get-PostureNumber $r 'CriticalUsers'; $o = Get-PostureNumber $r 'OtherUsers'; [ordered]@{ name = [string](& $v $r 'DeviceName'); detail = "$c $(if ($c -eq 1) { 'account' } else { 'accounts' }) of the highest criticality and $o other $(if ($o -eq 1) { 'account' } else { 'accounts' }) can be reached from it" } } }
        )) {
        $exposure = & $load $set.file
        # A column the query reads that this tenant's advanced hunting does not have: the query was not sent, and
        # collecting again gives the same answer until the tenant has it.
        $absent = @(@(& $v $exposure 'MissingColumns') | Where-Object { $_ } | ForEach-Object { [string]$_ })
        if ($null -eq $exposure) { & $defMissing @($set.id) $set.file }
        elseif ($absent.Count -gt 0) {
            $named = @($absent | ForEach-Object { $table, $column = $_ -split '\.', 2; "$column in $table$(if ($column -eq 'EpssScore') { ' (the chance, by EPSS, that a vulnerability is exploited in the next 30 days)' })" }) -join '; '
            $notEvaluated[$set.id] = "Advanced hunting in this tenant has no column $named, which this check reads, so no device was judged. Microsoft adds such a column with a Defender plan or feature the tenant may not have, and collecting again gives the same answer until it does."
        }
        elseif (-not (Test-PostureValuePresent $exposure 'Rows')) { $notEvaluated[$set.id] = "$($set.file).json does not hold its rows. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }
        elseif ($exposureKeys.ContainsKey($set.id) -and @(@(& $v $exposure 'Rows') | Where-Object { $_ }).Count -eq 0 -and $null -ne (& $keysUnproven $exposure $set.id $set.file)) {
            $facts[$set.fact] = $null
            $notEvaluated[$set.id] = & $keysUnproven $exposure $set.id $set.file
        }
        else {
            $hits = @(@(& $v $exposure 'Rows') | Where-Object { $_ })
            $facts[$set.fact] = $hits.Count
            $affected[$set.fact] = @($hits | Select-Object -First 500 | ForEach-Object { & $set.affected $_ } | Sort-Object { $_.name })
            $affectedCounts[$set.fact] = $hits.Count
        }
    }

    # EP-057: devices with critical credentials that say they have no TPM. One that says nothing about a TPM is not known
    # to lack it, and is no answer when no other device says no.
    $tpm = & $load 'def-16-critical-credentials-tpm'
    if ($null -eq $tpm) { & $defMissing @('EP-057') 'def-16-critical-credentials-tpm' }
    elseif (-not (Test-PostureValuePresent $tpm 'Rows')) { $notEvaluated['EP-057'] = "def-16-critical-credentials-tpm.json does not hold its rows. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }
    else {
        $without = [System.Collections.Generic.List[object]]::new(); $silent = 0
        $tpmRows = @(@(& $v $tpm 'Rows') | Where-Object { $_ })
        # No row at all is none only where the users the query reads carry the key it filters them by.
        $unproven = $(if ($tpmRows.Count -eq 0) { & $keysUnproven $tpm 'EP-057' 'def-16-critical-credentials-tpm' })
        foreach ($r in $tpmRows) {
            $said = @('TpmSupported', 'TpmEnabled', 'TpmActivated' | ForEach-Object { ([string](& $v $r $_)).ToLowerInvariant() })
            if ($said -contains 'true') { continue }
            if ($said -contains 'false') { $without.Add($r) } else { $silent++ }
        }
        if ($without.Count -eq 0 -and $silent -gt 0) { $facts.criticalCredentialsWithoutTpm = $null; $notEvaluated['EP-057'] = "$(Format-PostureCount $silent 'device from which a critical account can be reached does not say whether it has' 'devices from which a critical account can be reached do not say whether they have') a TPM (a Mac has none to report), and none says it has no TPM." }
        elseif ($null -ne $unproven) { $facts.criticalCredentialsWithoutTpm = $null; $notEvaluated['EP-057'] = $unproven }
        else { $facts.criticalCredentialsWithoutTpm = $without.Count }
        $affected.criticalCredentialsWithoutTpm = @($without | Select-Object -First 500 | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'DeviceName'); detail = "Defender reports no TPM in use; $(Format-PostureCount (& $v $_ 'CriticalUsers') 'critical account' 'critical accounts') can be reached from it" } } | Sort-Object { $_.name })
        $affectedCounts.criticalCredentialsWithoutTpm = $without.Count
    }

    # EP-055: devices Defender discovered that can be onboarded and are not. One that an administrator excluded, or that
    # Defender calls transient (a visitor's, on the network now and then), is left out. Hunting may send a yes as 1.
    $found = & $load 'def-14-discovered-devices'
    if ($null -eq $found) { & $defMissing @('EP-055') 'def-14-discovered-devices' }
    elseif (-not (Test-PostureValuePresent $found 'Rows')) { $notEvaluated['EP-055'] = "def-14-discovered-devices.json does not hold its rows. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }
    else {
        $yesNo = { param($x) switch -Regex ([string]$x) { '^(?i:true|1)$' { $true; break } '^(?i:false|0)$' { $false; break } default { $null } } }
        $seen = @{ onboarded = 0; open = 0; unsaid = 0 }; $openKinds = @{}
        foreach ($r in @(@(& $v $found 'Rows') | Where-Object { $_ })) {
            $n = Get-PostureNumber $r 'Devices'
            $state = [string](& $v $r 'OnboardingStatus')
            if ($state -in 'Unsupported', 'Insufficient info') { continue }
            if ($state -eq 'Onboarded') { $seen.onboarded += [long]$n; continue }
            $out = @((& $yesNo (& $v $r 'IsExcluded')), (& $yesNo (& $v $r 'IsTransient')))
            if ($out -contains $true) { continue }
            if ($state -ne 'Can be onboarded' -or $null -eq $n -or @($out | Where-Object { $null -eq $_ }).Count -gt 0) { $seen.unsaid++; continue }
            $seen.open += $n
            $kind = @(@([string](& $v $r 'OSPlatform'), [string](& $v $r 'DeviceType')) | Where-Object { $_ }) -join ', '
            if (-not $kind) { $kind = 'Kind not known' }
            $openKinds[$kind] = $n + $(if ($openKinds.ContainsKey($kind)) { $openKinds[$kind] } else { 0 })
        }
        $facts.discoveredDevicesNotOnboarded = $seen.open
        if ($seen.open -eq 0 -and ($seen.unsaid -gt 0 -or $seen.onboarded -eq 0)) {
            $facts.discoveredDevicesNotOnboarded = $null
            $notEvaluated['EP-055'] = $(if ($seen.onboarded -eq 0) { 'Defender lists no onboarded device, and onboarded devices are what discovers the others (EP-019 says which devices are missing).' } else { "$(Format-PostureCount $seen.unsaid 'group of devices in def-14-discovered-devices.json does' 'groups of devices in def-14-discovered-devices.json do') not say how many they are, whether they can be onboarded, are excluded or are transient." })
        }
        $affected.discoveredDevicesNotOnboarded = @($openKinds.get_Keys() | Sort-Object | ForEach-Object { [ordered]@{ name = $_; detail = "$($openKinds[$_]) $(if ($openKinds[$_] -eq 1) { 'device that can be onboarded and is not' } else { 'devices that can be onboarded and are not' })" } })
    }

    $inc = & $load 'def-05-incidents-summary'
    if ($null -eq $inc) { & $defMissing @('EP-025') 'def-05-incidents-summary' }
    else { $facts.incidentsActive = Get-PostureNumber $inc 'Active'; $facts.incidentsOpenOver7Days = Get-PostureNumber $inc 'OpenOver7Days'; $facts.incidentsOpenOver7DaysUnassigned = Get-PostureNumber $inc 'OpenOver7DaysUnassigned' }

    # What became of what Defender found, counted at collection. A finding stands whatever else was not said; none found
    # with alerts or incidents that did not say what decides is no answer.
    $settled = {
        param([string] $Id, $Found, $Unknown, [string] $WhatOne, [string] $WhatMany, [string] $One = 'open alert', [string] $Many = 'open alerts')
        if ($null -eq $Found -or $Found -gt 0) { return $Found }
        if ($null -eq $Unknown) { return $null }
        if ($Unknown -gt 0) { $notEvaluated[$Id] = "$(Format-PostureCount $Unknown "$One did not say $WhatOne" "$Many did not say $WhatMany"), and none of the others is at fault."; return $null }
        return 0
    }
    $countsMissing = { param([string] $File, [string] $Scope, [string] $Product) "$File.json was not collected: the Defender collector reads it (needs $Scope, $Product, and Security Reader or Global Reader). Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }

    # EP-054 (Zero Trust 41041): the open mail incidents.
    $mailIncidents = & $load 'def-13-mail-incidents'
    if ($null -eq $mailIncidents) { $notEvaluated['EP-054'] = & $countsMissing 'def-13-mail-incidents' 'SecurityIncident.Read.All' 'Defender for Office 365 Plan 2' }
    else { $facts.mailIncidentsStale = & $settled 'EP-054' (Get-PostureNumber $mailIncidents 'Stale') (Get-PostureNumber $mailIncidents 'Unknown') 'which service raised it, who has it, or when it last changed' 'which service raised them, who has them, or when they last changed' 'open incident' 'open incidents' }

    # EP-052 and EP-053 (Zero Trust 41019 and 41022): the alerts of Defender for Identity.
    $identityAlerts = & $load 'def-12-identity-alerts'
    if ($null -eq $identityAlerts) { foreach ($id in 'EP-052', 'EP-053') { $notEvaluated[$id] = & $countsMissing 'def-12-identity-alerts' 'SecurityAlert.Read.All' 'Defender for Identity' } }
    else {
        $raised = Get-PostureNumber $identityAlerts 'Raised'; $openAlerts = Get-PostureNumber $identityAlerts 'Open'
        $running = Get-PostureNumber $identityAlerts 'CompromisedInProgress'
        $left = Get-PostureNumber $identityAlerts 'CompromisedNotRemediated'
        $facts.compromisedAccountsNotRemediated = & $settled 'EP-052' $left (Get-PostureNumber $identityAlerts 'CompromisedUnknown') 'which account is compromised or what was done about it' 'which account is compromised or what was done about it'
        if ($left -gt 0) {
            $overDay = Get-PostureNumber $identityAlerts 'CompromisedOverDay'; $ageUnsaid = Get-PostureNumber $identityAlerts 'CompromisedAgeUnknown'
            $ages = @(
                if ($overDay -gt 0) { "$overDay over a day old" } elseif ($overDay -eq 0 -and $ageUnsaid -eq 0) { 'none over a day old' }
                if ($ageUnsaid -gt 0) { "$ageUnsaid not saying when it was raised" }
            ) -join ', '
            $affected.compromisedAccountsNotRemediated = @([ordered]@{ moduleLabel = $true; name = 'Microsoft Defender for Identity'; detail = "$left $(if ($left -eq 1) { 'open alert that marks' } else { 'open alerts that mark' }) an account as compromised, with no remediation recorded$(if ($ages) { "; $ages" })" })
        }
        if ($facts.compromisedAccountsNotRemediated -eq 0) {
            if ($null -eq $running -or $null -eq $raised -or $null -eq $openAlerts) { $facts.compromisedAccountsNotRemediated = $null }
            elseif ($running -gt 0) { $facts.compromisedAccountsNotRemediated = $null; $notEvaluated['EP-052'] = "The remediation of the compromised accounts of $(Format-PostureCount $running 'open alert' 'open alerts') has not finished, and no other open alert names one nothing was done about. Run again when it has." }
            elseif ($raised -eq 0 -and $openAlerts -eq 0) {
                # No alert at all is an answer where Defender for Identity is known to be watching: a sensor that runs.
                $watching = @(@(& $load '13-mdi-sensors') | Where-Object { $_ -and [string](& $v $_ 'ServiceStatus') -eq 'running' }).Count -gt 0
                if (-not $watching) { $facts.compromisedAccountsNotRemediated = $null; $notEvaluated['EP-052'] = 'Defender for Identity has no open alert, raised none in the last 30 days, and no sensor is known to run, so whether it watches this tenant is not known (HY-036 judges its sensors).' }
            }
        }

        $stale = Get-PostureNumber $identityAlerts 'Stale'; $staleUnsaid = Get-PostureNumber $identityAlerts 'StaleUnknown'
        $classified = Get-PostureNumber $identityAlerts 'Classified'; $classifiedUnsaid = Get-PostureNumber $identityAlerts 'ClassifiedUnknown'
        $facts.identityAlertsStale = $(if ($stale -gt 0) { $stale } elseif ($null -ne $stale -and $staleUnsaid -eq 0) { 0 } else { $null })
        $facts.identityAlertsClassifiedPct = $null
        if ($null -ne $raised -and $null -ne $classified -and $null -ne $classifiedUnsaid -and $raised -gt 0) {
            # The share rounded down, never up to the bar. An alert that does not say how it was classified counts
            # neither way unless the answer is the same both ways.
            $pct = { param($n) [Math]::Floor(1000.0 * $n / $raised) / 10 }
            $bar = [double]$t.minIdentityAlertsClassifiedPct
            $least = & $pct $classified; $most = & $pct ($classified + $classifiedUnsaid)
            $facts.identityAlertsClassifiedPct = $(if ($least -ge $bar) { $least } elseif ($most -lt $bar) { $most } else { $null })
        }
        if ($null -ne $raised -and $raised -lt [int]$t.minIdentityAlerts) {
            $facts.identityAlertsStale = $null; $facts.identityAlertsClassifiedPct = $null
            # The list was read whole, or there would be no file.
            $notApplicable['EP-053'] = "Defender for Identity raised $(if ($raised -eq 1) { '1 alert' } else { "$raised alerts" }) in the last 30 days, too few to say how they are handled ($([int]$t.minIdentityAlerts) or more are judged)."
        }
        elseif ($null -eq $raised) { $facts.identityAlertsStale = $null }

        # EP-052 on a cloud-only tenant. Defender for Identity watches on-premises Active Directory (its sensors run on
        # domain controllers and the AD CS, AD FS and Entra Connect servers), so where the profile says cloud-only and
        # nothing collected shows an on-premises directory or a sensor, and Defender for Identity raised no alert in
        # 30 days, there is nothing for it to mark. Directory sync turned on, the AD collector's forest file, any
        # sensor or any alert is a sign of one, and the check stays as above; so does a profile that says hybrid or
        # does not say. The directory's own answer is needed: without 01-organization.json, or with one read in
        # part, or with a row that leaves onPremisesSyncEnabled out (null is there, and is how a directory that has
        # never synced answers), whether it syncs from Active Directory is not known, and the check stays as above.
        $model = [string]$(if ($OrgProfile.Contains('identityModel')) { $OrgProfile['identityModel'] })
        $organization = @(@(& $load '01-organization') | Where-Object { $_ })
        $organizationWhole = $organization.Count -gt 0 -and @($organization | Where-Object { -not (Resolve-PostureValuePath -Object $_ -Path 'onPremisesSyncEnabled').found }).Count -eq 0 -and '01-organization' -notin @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name })
        if ($model -eq 'cloud-only' -and $organizationWhole -and $raised -eq 0 -and $openAlerts -eq 0) {
            $synced = @($organization | Where-Object { $_ -and (& $v $_ 'onPremisesSyncEnabled') -eq $true }).Count -gt 0
            $sensors = @(@(& $load '13-mdi-sensors') | Where-Object { $_ }).Count -gt 0
            $forest = $null -ne (& $load 'ad-01-forest-domain')
            if (-not ($synced -or $sensors -or $forest)) {
                $facts.compromisedAccountsNotRemediated = $null; $notEvaluated.Remove('EP-052')
                $notApplicable['EP-052'] = 'The profile says identities are cloud-only, and nothing collected shows an on-premises Active Directory: no directory sync, no Defender for Identity sensor, no AD collection, and no alert in the last 30 days. Defender for Identity watches on-premises Active Directory, so it has no accounts here to mark as compromised.'
            }
        }
    }

    # EP-037 and EP-038: the open alerts (Zero Trust 41062 and 41121).
    $alerts = & $load 'def-08-alerts-summary'
    if ($null -eq $alerts) { foreach ($id in 'EP-037', 'EP-038') { $notEvaluated[$id] = "def-08-alerts-summary.json was not collected: the Defender collector reads it (needs SecurityAlert.Read.All, which an administrator approves on the sign-in's app registration, and Security Reader or Global Reader). Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." } }
    else {
        $alertGroups = @(& $rows (& $v $alerts 'Groups'))
        $service = { param([string] $Name) switch ($Name) { 'microsoftDefenderForEndpoint' { 'Microsoft Defender for Endpoint' } 'microsoftDefenderForOffice365' { 'Microsoft Defender for Office 365' } 'microsoftDefenderForIdentity' { 'Microsoft Defender for Identity' } 'microsoftDefenderForCloudApps' { 'Microsoft Defender for Cloud Apps' } 'microsoftDefenderForCloud' { 'Microsoft Defender for Cloud' } 'azureAdIdentityProtection' { 'Microsoft Entra ID Protection' } 'microsoftDefenderXDR' { 'Microsoft Defender XDR' } 'microsoft365Defender' { 'Microsoft Defender XDR' } 'dataLossPrevention' { 'Microsoft Purview Data Loss Prevention' } 'microsoftSentinel' { 'Microsoft Sentinel' } '' { 'Service not named' } default { $Name } } }
        $told = {
            param([string] $Kind, [string] $One, [string] $Many)
            foreach ($g in @($alertGroups | Where-Object { [string](& $v $_ 'Kind') -eq $Kind })) {
                $n = Get-PostureNumber $g 'Count'; $since = ConvertTo-PostureUtcDateTime (& $v $g 'OldestCreatedDateTime')
                [ordered]@{ name = (& $service ([string](& $v $g 'Service'))); detail = "$n $(if ($n -eq 1) { $One } else { $Many })$(if ($since) { ", the oldest open since $($since.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" })" }
            }
        }
        $facts.defenderAlertsOpen = Get-PostureNumber $alerts 'Open'
        $facts.defenderHighAlertsNotTriaged = & $settled 'EP-038' (Get-PostureNumber $alerts 'HighNotTriaged') (Get-PostureNumber $alerts 'HighNotTriagedUnknown') 'how severe it is, when it was raised, or whether somebody has it' 'how severe they are, when they were raised, or whether somebody has them'
        $affected.defenderHighAlertsNotTriaged = @(& $told 'highNotTriaged' 'high-severity alert' 'high-severity alerts')
        $waitingFound = Get-PostureNumber $alerts 'EndpointActionsWaiting'; $unfinishedFound = Get-PostureNumber $alerts 'EndpointActionsUnfinished'
        $stuck = $(if ($waitingFound -gt 0 -or $unfinishedFound -gt 0) { [long]$waitingFound + [long]$unfinishedFound } elseif ($null -eq $waitingFound -or $null -eq $unfinishedFound) { $null } else { 0 })
        $facts.defenderEndpointActionsStuck = & $settled 'EP-037' $stuck (Get-PostureNumber $alerts 'EndpointActionsUnknown') 'which service raised it, where its investigation stands, how severe it is, or when it changed' 'which service raised them, where their investigation stands, how severe they are, or when they changed'
        $affected.defenderEndpointActionsStuck = @(@(& $told 'actionWaiting' 'alert whose investigation waits for approval' 'alerts whose investigation waits for approval') + @(& $told 'actionUnfinished' 'alert whose investigation failed or stopped part way' 'alerts whose investigation failed or stopped part way'))
    }

    # Settings catalog policies that do not say whom they reach ($reachOf), and setting rows that name no policy in the
    # list: the facts at best and at worst, for the checks that read the settings catalog. With no policy, or no
    # setting, known to reach anybody, an answer on the settings catalog rests on them alone: a fail stands and says
    # it was judged without them, and a pass is none.
    $alternatives = $null; $partial = @{}
    # The checks whose answer turns on whom a settings catalog policy reaches. EP-048 and EP-049 read that from Targets
    # alone, which the policy's row has whatever its count says.
    $catalogIds = @(@('EP-001', 'EP-034', 'EP-035', 'EP-050') + @($settingIds | Where-Object { $_ -notin 'EP-048', 'EP-049' }))
    $strayRows = @(& $rows $settings | Where-Object { $rowPolicy = [string](Get-PostureValue $_ 'PolicyId'); -not ($rowPolicy -and $reachById.ContainsKey($rowPolicy)) })
    if (-not $UnknownReachAs -and ($unknownPolicies.Count -gt 0 -or $strayRows.Count -gt 0)) {
        # The sources: each policy whose reach is not known (those with no id together), and the rows that name no
        # policy in the list together. Each is worked out alone, twice, so that a check names only those that bear on
        # it (Get-PostureAlternativeSource). One source is the alternatives themselves. Past eight, each would cost two
        # more passes over the evidence, so they are taken as one source, and every one of them is named.
        $unknownName = { param($Policy) $policyName = [string](Get-PostureValue $Policy 'Name'); if ($policyName) { $policyName } else { [string](Get-PostureValue $Policy 'Id') } }
        $sources = [System.Collections.Generic.List[object]]::new()
        foreach ($key in @($unknownPolicies | ForEach-Object { & $sourceOf $_ } | Select-Object -Unique)) {
            $mine = @($unknownPolicies | Where-Object { (& $sourceOf $_) -eq $key })
            # The policies with no id are one source, and its reason names them together: a cause is given only when
            # every one of them has it, so that no sentence is said of a policy it is not true of. Without one, the
            # reason says plainly that whom they reach is not known (Get-PostureUnknownReachText).
            $theirCauses = @($mine | ForEach-Object { Get-PostureIntuneReachCause -Policy $_ } | Sort-Object -Unique)
            $sources.Add(@{ key = $key; kind = 'policy'; name = (@($mine | ForEach-Object { & $unknownName $_ }) -join ', '); count = $mine.Count; causes = $(if ($theirCauses.Count -eq 1) { $theirCauses } else { @() }) })
        }
        if ($strayRows.Count -gt 0) { $sources.Add(@{ key = ':rows'; kind = 'rows'; name = ''; count = $strayRows.Count }) }
        $bothWays = @(foreach ($case in 'Credit', 'Penalty') { Get-PostureEndpointFact -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds -AsOf $AsOf -UnknownReachAs $case -DeviceState $carried })
        # The ASR counts (EP-008) leave such a policy out, as the other facts do. Where it moves them, at best or at
        # worst, whether the rules it sets are configured or certain is not known, and the chart says it read them in
        # part rather than draw one of the ways as firm counts.
        # asrRulesNotConfigured loses its value only where the answer turns on it: a rule unset in the main facts and in
        # every way is a fail whoever the policy reaches, which the check keeps (the engine sees every way fail).
        if ($facts.Contains('asrRulesKnown') -and @($bothWays | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_['available'] -and (& $countsAlike $_['facts'] $facts)) }).Count -gt 0) {
            $unsetEverywhere = $facts.asrRulesNotConfigured -gt 0 -and @($bothWays | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_['available'] -and $_['facts'].Contains('asrRulesNotConfigured') -and $_['facts']['asrRulesNotConfigured'] -gt 0) }).Count -eq 0
            $facts.asrRulesUncertain = $null
            if (-not $unsetEverywhere) { $facts.asrRulesNotConfigured = $null }
        }
        if ($sources.Count -eq 1) { $sources[0].results = $bothWays }
        elseif ($sources.Count -le 8) { foreach ($source in $sources) { $source.results = @(foreach ($case in 'Credit', 'Penalty') { Get-PostureEndpointFact -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds -AsOf $AsOf -UnknownReachAs $case -OnlyUnknown $source.key -DeviceState $carried }) } }
        $said = Get-PostureUnknownReachText -Sources @($sources)
        $alternatives = @{
            reason    = $said.reason
            notJudged = $said.notJudged
            cause     = $said.cause
            results   = $bothWays
            # Only the checks that read the settings catalog: the others keep their answers and their exceptions.
            checks    = $catalogIds
        }
        if ($sources.Count -le 8) { $alternatives.sources = @($sources); $alternatives.describe = { param([object[]] $Sources) Get-PostureUnknownReachText -Sources $Sources } }
        # Why, and what the person can do: collect Intune again only where that can change the answer
        # (Get-PostureUnknownReachText).
        $next = (@($said.why, $said.next) | Where-Object { $_ }) -join ' '
        $said = $said.said
        if ($creditedPolicies -eq 0 -or ($null -ne $settings -and $creditedRows -eq 0)) {
            foreach ($id in $catalogIds) {
                $partial[$id] = @{ note = "Judged without what TenantKeep does not know: $said, and no other policy or setting is known to reach anybody."; noAnswer = "No answer: $said, and no other policy or setting is known to reach anybody. $next"; cause = 'unknownReach' }
            }
        }
    }

    return @{ alternatives = $alternatives; partial = $partial; available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; causes = $causes; notApplicable = $notApplicable; reasons = $reasons; evidence = @('09-intune-config-profiles-settings-catalog.json', '09-intune-policy-settings.json') }
}
