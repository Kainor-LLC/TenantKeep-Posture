# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureEndpointFact {
    <#
    .SYNOPSIS
        Fact provider for the endpoint domain (spec 4.11), policy state from Intune: security baselines, BitLocker,
        firewall, LAPS, Defender Antivirus settings, tamper protection, network protection, ASR rules and exclusions,
        SmartScreen, Office macros, Windows Hello for Business, update rings, macOS FileVault and hardening, Platform
        SSO, local group membership, iOS and macOS update policies, macOS antivirus, mobile app protection and
        jailbreak detection.
    .DESCRIPTION
        Reads the settings catalog rows the Intune collector flattens (09-intune-policy-settings) and matches on the
        setting definition ids, which are self-describing. The ids and choice values used here are from the settings
        catalog as documented; each is tagged (verify) in the code until a live run confirms it. Effective state from
        Defender (what devices actually do) is a later collector; the gap between the two is the finding the spec
        asks for. Feature update profiles are judged against -AsOf, the time of the evaluation. Thresholds read: maxAsrRulesAudit, minOfficeMacroApps, maxQualityUpdateDeadlineDays, minEffectivePct,
        minMdeOnboardedPct. The def-* files from the Defender collector carry the effective state.
        Profile read: platforms, identityModel, byod.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        [Parameter()] [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxAsrRulesAudit = 0; minOfficeMacroApps = 3; maxQualityUpdateDeadlineDays = 7; minEffectivePct = 95; minMdeOnboardedPct = 100 }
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
    # A list of affected devices holds 500 at most; affectedCounts carries how many there are.
    $affectedCounts = @{}
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Intune; check errors.txt and the scopes)." } }

    $catalog = & $load '09-intune-config-profiles-settings-catalog'
    if ($null -eq $catalog) { return @{ available = $false; reason = 'No Intune policy evidence in the folder (Invoke-PostureCollection -Collector Intune).' } }
    $assigned = @(& $rows $catalog | Where-Object { [int](Get-PostureValue $_ 'Assignments') -gt 0 })
    # A policy that does not say how often it is assigned, or which template it comes from, could be the one asked for.
    $catalogKnown = (Test-PostureRowValue @(& $rows $catalog) 'Assignments') -and (Test-PostureRowPresent @(& $rows $catalog) 'TemplateFamily', 'TemplateDisplayName')
    $known = { param($Answer) if ($catalogKnown) { $Answer } else { $null } }
    # A policy's technologies and platforms, for the checks that ask for a policy of one kind on one platform, as
    # Microsoft's Zero Trust Assessment does (EP-003, EP-005, EP-017, EP-033 to EP-035). A policy that does not say
    # its platforms, or its technologies where they count, could be the one asked for.
    $platformsKnown = $catalogKnown -and (Test-PostureRowValue @(& $rows $catalog) 'Id', 'Platforms')
    $techKnown = $platformsKnown -and (Test-PostureRowPresent @(& $rows $catalog) 'Technologies')
    $flags = { param($Policy) @(([string](Get-PostureValue $Policy 'Technologies')) -split '\s*,\s*' | Where-Object { $_ }) }
    $policyById = @{}
    foreach ($p in @(& $rows $catalog)) { $policyById[[string](Get-PostureValue $p 'Id')] = $p }
    # An assigned policy of the template family on the platform (a word of Platforms), with every technology named.
    $assignedOf = {
        param([string] $Family, [string] $Platform, [string[]] $Technologies = @())
        if (-not $platformsKnown -or ($Technologies.Count -gt 0 -and -not $techKnown)) { return $null }
        foreach ($p in $assigned) {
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
    $affected.baselinesMissing = @(@(@('Windows', $facts.baselineWindows), @('Defender for Endpoint', $facts.baselineDefender), @('Edge', $facts.baselineEdge)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = "$($_[0]) baseline"; detail = 'no assigned security baseline of this type' } })

    # Update profiles of the template kind (EP-033, EP-034): a profile that does not say its kind or how often it is
    # assigned could be the one asked for.
    $templates = & $load '09-intune-config-profiles-templates'
    $templatesKnown = $null -ne $templates -and (Test-PostureRowValue @(& $rows $templates) 'Type', 'Assignments')

    # Settings catalog rows: every match is "some assigned policy sets this".
    $settings = & $load '09-intune-policy-settings'
    $settingIds = @('EP-002', 'EP-003', 'EP-004', 'EP-005', 'EP-006', 'EP-007', 'EP-008', 'EP-009', 'EP-010', 'EP-011', 'EP-012', 'EP-013', 'EP-015', 'EP-016', 'EP-017', 'EP-026', 'EP-027', 'EP-028', 'EP-029', 'EP-030', 'EP-031', 'EP-032', 'EP-033')
    if ($null -eq $settings) { & $missing $settingIds '09-intune-policy-settings' }
    # A setting row that does not say its definition or its platforms, or does not carry its value (empty for a kind
    # of setting the collector does not read), could be the one asked for. So could a policy of the catalog.
    elseif (-not $catalogKnown -or -not (Test-PostureRowValue @(& $rows $settings) 'SettingDefinitionId') -or -not (Test-PostureRowPresent @(& $rows $settings) 'Value', 'Platforms')) { foreach ($id in $settingIds) { $notEvaluated[$id] = 'A row of 09-intune-policy-settings.json does not say its setting, its platforms or its value, or a policy does not say how often it is assigned. Collect Intune again (Resume-PostureRun -Collector Intune).' } }
    else {
        $all = @(& $rows $settings)
        $win = @($all | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)windows' })
        $mac = @($all | Where-Object { [string](Get-PostureValue $_ 'Platforms') -match '(?i)macos' })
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
        $affected.bitlockerGaps = @(@(@('require device encryption', $facts.bitlockerRequireEncryption), @('XTS-AES 256 for the OS drive', $facts.bitlockerXtsAes256Os), @('silent enablement', $facts.bitlockerSilent), @('TPM required at startup', $facts.bitlockerTpmStartup), @('recovery key escrow required before enabling', $facts.bitlockerEscrowRequired)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'not set in any assigned Windows policy' } })

        # Firewall (EP-003). Ids confirmed 2026-10-14: vendor_msft_firewall_mdmstore_<profile>profile_enablefirewall _true
        $facts.firewallDomain = & $hasWin 'firewall_mdmstore_domainprofile_enablefirewall$' '_true$'
        $facts.firewallPrivate = & $hasWin 'firewall_mdmstore_privateprofile_enablefirewall$' '_true$'
        $facts.firewallPublic = & $hasWin 'firewall_mdmstore_publicprofile_enablefirewall$' '_true$'
        $affected.firewallProfilesOff = @(@(@('domain', $facts.firewallDomain), @('private', $facts.firewallPrivate), @('public', $facts.firewallPublic)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = "$($_[0]) profile"; detail = 'firewall not enabled by an assigned policy' } })

        # LAPS (EP-004). Ids confirmed 2026-10-14: backupdirectory _1 is Entra; postauthenticationactions 1, 3, 5 include a password reset
        $facts.lapsBackupToEntra = & $hasWin 'laps_policies_backupdirectory$' '_1$'
        $facts.lapsResetAfterUse = & $hasWin 'laps_policies_postauthenticationactions$' '_(1|3|5)$'

        # Defender Antivirus (EP-005), tamper protection (EP-006), network protection (EP-007). Ids confirmed 2026-10-14.
        # schedulescanday: 0 is every day, 1 to 7 a weekday, 8 never. tamperprotection_options 0 is enabled.
        $facts.avRealTime = & $hasWin 'defender_allowrealtimemonitoring$' '_1$'
        $facts.avCloudProtection = & $hasWin 'defender_allowcloudprotection$' '_1$'
        $facts.avPua = & $hasWin 'defender_puaprotection$' '_1$'
        $facts.avSampleSubmission = & $hasWin 'defender_submitsamplesconsent$' '_(1|3)$'
        $facts.avScheduledScan = & $hasWin 'defender_schedulescanday$' '_([0-7])$'
        $affected.avGaps = @(@(@('real-time protection', $facts.avRealTime), @('cloud-delivered protection', $facts.avCloudProtection), @('PUA protection block', $facts.avPua), @('automatic sample submission', $facts.avSampleSubmission), @('scheduled scan day', $facts.avScheduledScan)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'not set in any assigned antivirus policy' } })
        $facts.tamperProtection = & $hasWin 'tamperprotection' '_0$'
        # EP-026 to EP-031: the rest of the Defender Antivirus policy. As for EP-005, each is "an assigned policy sets
        # this": a setting left at its default is not enforced, and a local administrator can change it. Numbers are
        # read from the settings that carry one (a timeout in seconds, an interval in hours, days of retention).
        $numbers = { param([string] $IdPattern) @($win | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match $IdPattern } | ForEach-Object { $n = 0; if ([int]::TryParse([string](Get-PostureValue $_ 'Value'), [ref]$n)) { $n } }) }
        $facts.avArchiveScanning = & $hasWin 'defender_allowarchivescanning$' '_1$'
        $facts.avEmailScanning = & $hasWin 'defender_allowemailscanning$' '_1$'
        $facts.avScriptScanning = & $hasWin 'defender_allowscriptscanning$' '_1$'
        $facts.avRemovableDriveScanning = & $hasWin 'defender_allowfullscanremovabledrivescanning$' '_1$'
        $facts.avNetworkFileScanning = & $hasWin 'defender_allowscanningnetworkfiles$' '_1$'
        $affected.avScanGaps = @(@(@('archives', $facts.avArchiveScanning), @('email', $facts.avEmailScanning), @('scripts', $facts.avScriptScanning), @('removable drives in a full scan', $facts.avRemovableDriveScanning), @('files on the network', $facts.avNetworkFileScanning)) | Where-Object { -not $_[1] } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'no assigned policy turns this scan on' } })
        $facts.avBehaviorMonitoring = & $hasWin 'defender_allowbehaviormonitoring$' '_1$'
        # realtimescandirection: 0 is both directions, 1 incoming files only, 2 outgoing only.
        $facts.avBothDirections = & $hasWin 'defender_realtimescandirection$' '_0$'
        # cloudblocklevel: 0 is the default, 2 High, 4 High Plus, 6 zero tolerance.
        $facts.avCloudBlockHigh = & $hasWin 'defender_cloudblocklevel$' '_(2|4|6)$'
        $timeouts = @(& $numbers 'defender_cloudextendedtimeout$')
        $facts.avCloudTimeoutSeconds = $(if ($timeouts.Count) { [int]($timeouts | Measure-Object -Maximum).Maximum } else { 0 })
        $facts.avSignaturesBeforeScan = & $hasWin 'defender_checkforsignaturesbeforerunningscan$' '_1$'
        $intervals = @(& $numbers 'defender_signatureupdateinterval$' | Where-Object { $_ -gt 0 })
        # The shortest interval a policy sets; none set reads as 0, which no threshold accepts.
        $facts.avSignatureIntervalHours = $(if ($intervals.Count) { [int]($intervals | Measure-Object -Minimum).Minimum } else { 0 })
        $facts.avLocalAdminMergeOff = & $hasWin 'defender_configuration_disablelocaladminmerge$' '_1$'
        # daystoretaincleanedmalware: a number of days, and 0 keeps quarantined items until someone removes them
        # (verify the meaning of 0 against the policy CSP on a device).
        $retained = @(& $numbers 'defender_daystoretaincleanedmalware$')
        $facts.avQuarantineKeptForever = @($retained | Where-Object { $_ -eq 0 }).Count -gt 0
        $facts.avQuarantineDays = $(if ($retained.Count) { [int]($retained | Measure-Object -Maximum).Maximum } else { 0 })
        $facts.networkProtectionBlock = & $hasWin 'defender_enablenetworkprotection$' '_1$'

        # ASR rules (EP-008) and exclusions (EP-009). The 19 rule ids as the settings catalog names them (18 confirmed on a live policy 2026-10-14;
        # blockwebshellcreationforservers (verify)). Per-rule exclusions sit under <rule>_perruleexclusions and count as exclusions.
        $asrRules = @('blockabuseofexploitedvulnerablesigneddrivers', 'blockadobereaderfromcreatingchildprocesses', 'blockallofficeapplicationsfromcreatingchildprocesses', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockexecutablecontentfromemailclientandwebmail', 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion', 'blockexecutionofpotentiallyobfuscatedscripts', 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent', 'blockofficeapplicationsfromcreatingexecutablecontent', 'blockofficeapplicationsfrominjectingcodeintootherprocesses', 'blockofficecommunicationappfromcreatingchildprocesses', 'blockpersistencethroughwmieventsubscription', 'blockprocesscreationsfrompsexecandwmicommands', 'blockrebootingmachineinsafemode', 'blockuntrustedunsignedprocessesthatrunfromusb', 'blockuseofcopiedorimpersonatedsystemtools', 'blockwebshellcreationforservers', 'blockwin32apicallsfromofficemacros', 'useadvancedprotectionagainstransomware')
        $asrRows = @($win | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match 'attacksurfacereductionrules_' -and [string](Get-PostureValue $_ 'SettingDefinitionId') -notmatch '_perruleexclusions$' })
        $state = @{}
        foreach ($r in $asrRows) {
            $name = ([string](Get-PostureValue $r 'SettingDefinitionId')) -replace '^.*attacksurfacereductionrules_', ''
            $val = ([string](Get-PostureValue $r 'Value')) -replace '^.*_', ''
            $rank = @{ block = 3; warn = 2; audit = 1; off = 0 }
            if (-not $rank.ContainsKey($val)) { continue }
            if (-not $state.ContainsKey($name) -or $rank[$val] -gt $rank[$state[$name]]) { $state[$name] = $val }
        }
        $facts.asrRulesKnown = $asrRules.Count
        $facts.asrRulesBlock = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -in @('block', 'warn') }).Count
        $facts.asrRulesAudit = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'audit' }).Count
        $facts.asrRulesOff = @($asrRules | Where-Object { $state.ContainsKey($_) -and $state[$_] -eq 'off' }).Count
        $facts.asrRulesNotConfigured = @($asrRules | Where-Object { -not $state.ContainsKey($_) }).Count
        $affected.asrRulesNotBlocking = @($asrRules | Where-Object { -not $state.ContainsKey($_) -or $state[$_] -notin @('block', 'warn') } | ForEach-Object { [ordered]@{ name = $_; detail = $(if ($state.ContainsKey($_)) { $state[$_] } else { 'not configured' }) } })
        $exclusions = @($win | Where-Object { [string](Get-PostureValue $_ 'SettingDefinitionId') -match 'attacksurfacereductiononlyexclusions$|_perruleexclusions$' } | ForEach-Object { $r = $_; ([string](Get-PostureValue $r 'Value')) -split '\|' | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = $_; detail = $(if ([string](Get-PostureValue $r 'SettingDefinitionId') -match '_perruleexclusions$') { 'exclusion for ' + (([string](Get-PostureValue $r 'SettingDefinitionId')) -replace '^.*attacksurfacereductionrules_', '' -replace '_perruleexclusions$', '') } else { 'ASR-only exclusion' }) } } })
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
        $facts.windowsHelloEnabled = $(if ($tenantWide -or (& $hasWin 'passportforwork_.*_usepassportforwork$' '_true$')) { $true } elseif ($null -eq $whfb) { $null } else { $false })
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
                    if ($null -eq $p -or [int](Get-PostureValue $p 'Assignments') -le 0) { return $false }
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
        $noTemplates = '09-intune-config-profiles-templates.json was not collected, or a profile in it does not say its kind or how often it is assigned. Collect Intune again (Resume-PostureRun -Collector Intune).'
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
        $notEvaluated['EP-034'] = $(if ($null -eq $templates) { '09-intune-config-profiles-templates.json was not collected, and no assigned declarative software update policy for macOS was found.' } elseif (-not $templatesBeta) { '09-intune-config-profiles-templates.json was read on Graph v1.0, before TenantKeep read it on beta, and Microsoft documents the macOS update profile on beta only, so one may be there unseen. No assigned declarative software update policy for macOS was found. Collect Intune again (Resume-PostureRun -Collector Intune).' } else { 'A profile in 09-intune-config-profiles-templates.json does not say its kind or how often it is assigned.' })
    }
    elseif ($null -eq $facts.macDdmUpdatePolicyAssigned -and $facts.macUpdateProfileAssigned -eq $false -and -not $notEvaluated.ContainsKey('EP-034')) {
        $notEvaluated['EP-034'] = $(if ($null -eq $settings) { 'No assigned macOS update profile was found, and 09-intune-policy-settings.json was not collected, so a declarative software update policy for macOS may be there unseen. Collect Intune again (Resume-PostureRun -Collector Intune).' } else { 'No assigned macOS update profile was found, and a settings catalog policy or setting does not say its id, its platforms, its technologies or its value, so a declarative software update policy for macOS may be there unseen. Collect Intune again (Resume-PostureRun -Collector Intune).' })
    }

    # Compliance policies: SIP on macOS (EP-016), jailbreak and root detection (EP-018)
    $comp = & $load '09-intune-compliance-policy-settings'
    # Not collected: unknown, never "off". A fact the settings catalog already answered stays.
    if ($null -eq $comp) { & $missing @('EP-018') '09-intune-compliance-policy-settings'; if (-not $facts.Contains('macSip')) { $facts.macSip = $null }; $facts.iosJailbreakBlocked = $null; $facts.androidRootBlocked = $null }
    else {
        $c = @(& $rows $comp)
        # A row that does not say its policy type or its setting could be the one asked for.
        $compKnown = (Test-PostureRowValue $c 'Type', 'Setting') -and (Test-PostureRowPresent $c 'Value')
        if (-not $compKnown) { $c = @() }
        $facts.macSip = @($c | Where-Object { [string](Get-PostureValue $_ 'Type') -eq 'macOSCompliancePolicy' -and [string](Get-PostureValue $_ 'Setting') -eq 'systemIntegrityProtectionEnabled' -and (Get-PostureValue $_ 'Value') -eq $true }).Count -gt 0
        $facts.iosJailbreakBlocked = @($c | Where-Object { [string](Get-PostureValue $_ 'Type') -eq 'iosCompliancePolicy' -and [string](Get-PostureValue $_ 'Setting') -eq 'securityBlockJailbrokenDevices' -and (Get-PostureValue $_ 'Value') -eq $true }).Count -gt 0
        $facts.androidRootBlocked = @($c | Where-Object { [string](Get-PostureValue $_ 'Type') -match '^android' -and [string](Get-PostureValue $_ 'Setting') -eq 'securityBlockJailbrokenDevices' -and (Get-PostureValue $_ 'Value') -eq $true }).Count -gt 0
        if (-not $compKnown) { if ($facts.macSip -ne $true) { $facts.macSip = $null }; $facts.iosJailbreakBlocked = $null; $facts.androidRootBlocked = $null }
    }
    $platforms = @($OrgProfile['platforms'] | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    # A platform out of scope needs nothing; one in scope is blocked, not blocked, or unknown when the policies were not read.
    $ios = $(if ($platforms -notcontains 'ios') { $true } else { $facts.iosJailbreakBlocked }); $android = $(if ($platforms -notcontains 'android') { $true } else { $facts.androidRootBlocked })
    $facts.mobileJailbreakBlocked = $(if ($ios -eq $false -or $android -eq $false) { $false } elseif ($null -eq $ios -or $null -eq $android) { $null } else { $true })
    $affected.mobilePlatformsWithoutJailbreakDetection = @(@(@('iOS', ($platforms -contains 'ios'), $facts.iosJailbreakBlocked), @('Android', ($platforms -contains 'android'), $facts.androidRootBlocked)) | Where-Object { $_[1] -and $_[2] -eq $false } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'no assigned compliance policy blocks jailbroken or rooted devices' } })

    # App protection (EP-018, with byod mam or mdm)
    $app = & $load '09-intune-app-protection-policies'
    if ($null -eq $app) { & $missing @('EP-018') '09-intune-app-protection-policies' }
    else {
        $a = @(& $rows $app | Where-Object { (Get-PostureValue $_ 'IsAssigned') -eq $true })
        # A policy that does not say its platform or whether it is assigned could be the one asked for.
        $appKnown = Test-PostureRowValue @(& $rows $app) 'IsAssigned', 'Type'
        $facts.appProtectionIos = $(if ($appKnown) { @($a | Where-Object { [string](Get-PostureValue $_ 'Type') -match '^ios' }).Count -gt 0 } else { $null })
        $facts.appProtectionAndroid = $(if ($appKnown) { @($a | Where-Object { [string](Get-PostureValue $_ 'Type') -match '^android' }).Count -gt 0 } else { $null })
        $facts.mobileAppProtection = $(if ($appKnown) { (($platforms -notcontains 'ios') -or $facts.appProtectionIos) -and (($platforms -notcontains 'android') -or $facts.appProtectionAndroid) } else { $null })
    }

    # Update rings and feature updates (EP-014)
    $cfg = & $load '09-intune-config-profile-settings'; $feature = & $load '09-intune-feature-update-profiles'
    if ($null -eq $cfg) { & $missing @('EP-014') '09-intune-config-profile-settings' }
    elseif (-not (Test-PostureRowValue @(& $rows $cfg) 'Type', 'PolicyId', 'Setting') -or -not (Test-PostureRowPresent @(& $rows $cfg) 'Value')) { $notEvaluated['EP-014'] = 'A row of 09-intune-config-profile-settings.json does not say its profile, its kind, its setting or its value. Collect Intune again (Resume-PostureRun -Collector Intune).' }
    else {
        $rings = @(& $rows $cfg | Where-Object { [string](Get-PostureValue $_ 'Type') -eq 'windowsUpdateForBusinessConfiguration' })
        $facts.updateRingsAssigned = @($rings | ForEach-Object { (Get-PostureValue $_ 'PolicyId') } | Sort-Object -Unique).Count
        $deadline = @($rings | Where-Object { [string](Get-PostureValue $_ 'Setting') -eq 'deadlineForQualityUpdatesInDays' -and $null -ne (Get-PostureValue $_ 'Value') -and [int](Get-PostureValue $_ 'Value') -le [int]$t.maxQualityUpdateDeadlineDays })
        $facts.updateQualityDeadlineSet = $deadline.Count -gt 0
        $facts.updateFeatureDeadlineSet = @($rings | Where-Object { [string](Get-PostureValue $_ 'Setting') -eq 'deadlineForFeatureUpdatesInDays' -and $null -ne (Get-PostureValue $_ 'Value') }).Count -gt 0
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
            if ($end -lt $AsOf.ToUniversalTime()) { $past.Add([ordered]@{ name = [string](Get-PostureValue $p 'DisplayName'); detail = "$([string](Get-PostureValue $p 'FeatureUpdateVersion')), out of support since $($end.ToString('yyyy-MM-dd'))" }) }
        }
        $facts.featureUpdateProfilesPastSupport = $(if ($past.Count -gt 0) { $past.Count } elseif ($undated -gt 0) { $null } else { 0 })
        $affected.featureUpdateProfilesPastSupport = @($past)
    }

    # ---------- Defender effective state (spec 4.11, the other half): what devices are doing, from advanced hunting ----------
    $defMissing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Defender; needs ThreatHunting.Read.All and Defender for Endpoint)." } }
    # The collector's own record of whether Defender returned every row it has (def-01-devices-summary, since 2026-11-21).
    # A summary that does not say whether the list was cut short is taken as cut short: whole is not known.
    $short = { param([string] $Summary) $x = & $load $Summary; [bool]($null -ne $x -and (& $v $x 'Truncated') -ne $false) }
    $shortReason = { param([string] $Summary) $x = & $load $Summary; "Defender returned $(& $v $x 'RowsRead') of $(& $v $x 'RowsExpected') device rows, so the list is cut short and devices are missing from it. Collect Defender again (Resume-PostureRun -Collector Defender)." }
    # Defender's device list a row at a time: the onboarded devices by their Entra device id, and the sensors that
    # are not healthy. The list has a row per device and is never loaded whole.
    $mde = @{ n = 0; onboarded = 0; unhealthy = 0; vague = 0 }
    $byAad = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unhealthy = [System.Collections.Generic.List[object]]::new()
    $haveDef = Read-PostureEvidenceRow -Folder $Evidence -Name 'def-01-devices' -OnRow {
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
        if ([string](& $v $x 'SensorHealthState') -in @('Inactive', 'ImpairedCommunication', 'NoSensorData')) {
            $mde.unhealthy++
            if ($unhealthy.Count -lt 500) { $unhealthy.Add([ordered]@{ name = [string](& $v $x 'DeviceName'); detail = "$(& $v $x 'OSPlatform'), sensor $(& $v $x 'SensorHealthState'), last seen $([string](& $v $x 'LastSeen'))" }) }
        }
    }
    if (-not $haveDef) { & $defMissing @('EP-019', 'EP-020') 'def-01-devices' }
    elseif (& $short 'def-01-devices-summary') { foreach ($id in 'EP-019', 'EP-020') { $notEvaluated[$id] = & $shortReason 'def-01-devices-summary' } }
    elseif ($mde.vague -gt 0) { foreach ($id in 'EP-019', 'EP-020') { $notEvaluated[$id] = "$($mde.vague) row(s) of def-01-devices do not say whether the device is onboarded, which Entra device it is, or how its sensor is. Collect Defender again (Resume-PostureRun -Collector Defender)." } }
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
        $haveManaged = Read-PostureEvidenceRow -Folder $Evidence -Name '09-intune-managed-devices' -OnRow {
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
        }
        if ($haveManaged -and $fleet.vague -gt 0) { $notEvaluated['EP-019'] = "$($fleet.vague) row(s) of 09-intune-managed-devices do not say what the device runs or which Entra device it is." }
        elseif ($haveManaged) {
            $facts.mdeFleet = $fleet.n
            $facts.mdeOnboardedPct = $(if ($fleet.n -gt 0) { [Math]::Round(100.0 * ($fleet.n - $fleet.notOnboarded) / $fleet.n, 1) } else { $null })
            $affected.devicesNotOnboarded = @($notOnboarded); $affectedCounts.devicesNotOnboarded = $fleet.notOnboarded
            if ($null -eq $facts.mdeOnboardedPct) { $notEvaluated['EP-019'] = 'No Intune-managed Windows, macOS or Linux devices to compare against.' }
        }
        else { $notEvaluated['EP-019'] = '09-intune-managed-devices.json was not collected; the fleet to compare against is unknown.' }
        $facts.mdeSensorUnhealthy = $mde.unhealthy
        $affected.mdeSensorUnhealthy = @($unhealthy); $affectedCounts.mdeSensorUnhealthy = $mde.unhealthy
    }

    # Antivirus state, a row at a time. (verify) AvMode: 0 active, 1 passive, 2 disabled, 4 EDR block mode
    $avState = @{ n = 0; notActive = 0; signatureOld = 0; vague = 0 }; $avNotActive = [System.Collections.Generic.List[object]]::new()
    $haveAv = Read-PostureEvidenceRow -Folder $Evidence -Name 'def-02-av-state' -OnRow {
        param($x)
        $avState.n++
        # The mode is empty for a device that did not report one; a row without the mode or the signature state cannot say.
        if (-not (Test-PostureRowPresent $x 'AvMode', 'AvIsSignatureUpToDate')) { $avState.vague++; return }
        $mode = [string](& $v $x 'AvMode')
        if ($mode -ne '0' -and $mode -ne '') {
            $avState.notActive++
            if ($avNotActive.Count -lt 500) { $avNotActive.Add([ordered]@{ name = [string](& $v $x 'DeviceName'); detail = "antivirus mode $mode ($(switch ($mode) { '1' { 'passive' } '2' { 'disabled' } '4' { 'EDR block mode' } default { 'unknown' } }))" }) }
        }
        if ([string](& $v $x 'AvIsSignatureUpToDate') -eq 'false') { $avState.signatureOld++ }
    }
    if (-not $haveAv) { & $defMissing @('EP-021') 'def-02-av-state' }
    elseif (& $short 'def-02-av-state-summary') { $notEvaluated['EP-021'] = & $shortReason 'def-02-av-state-summary' }
    elseif ($avState.vague -gt 0) { $notEvaluated['EP-021'] = "$($avState.vague) row(s) of def-02-av-state do not say the antivirus mode or whether its signatures are up to date." }
    else {
        $facts.avDevicesReporting = $avState.n
        $facts.avNotActive = $avState.notActive
        $affected.avNotActive = @($avNotActive); $affectedCounts.avNotActive = $avState.notActive
        $facts.avSignatureOutOfDate = $avState.signatureOld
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
        $affected.asrEffectiveBelowTarget = @($asrBelow | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'ConfigurationName'); detail = "$((Get-PostureValue $_ 'Compliant')) of $((Get-PostureValue $_ 'Devices')) devices compliant ($((Get-PostureValue $_ 'CompliantPct'))%)" } })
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
    else { $facts.criticalCves = Get-PostureNumber $vul 'CriticalCves'; $facts.criticalCvesOver30d = Get-PostureNumber $vul 'CriticalCvesOver30d'; $facts.devicesWithCriticalCvesOver30d = Get-PostureNumber $vul 'DevicesWithCriticalCvesOver30d' }

    $inc = & $load 'def-05-incidents-summary'
    if ($null -eq $inc) { & $defMissing @('EP-025') 'def-05-incidents-summary' }
    else { $facts.incidentsActive = Get-PostureNumber $inc 'Active'; $facts.incidentsOpenOver7Days = Get-PostureNumber $inc 'OpenOver7Days'; $facts.incidentsOpenOver7DaysUnassigned = Get-PostureNumber $inc 'OpenOver7DaysUnassigned' }

    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; evidence = @('09-intune-config-profiles-settings-catalog.json', '09-intune-policy-settings.json') }
}
