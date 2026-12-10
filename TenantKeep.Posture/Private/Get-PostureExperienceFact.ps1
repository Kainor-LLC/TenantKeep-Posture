# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureExperienceFact {
    <#
    .SYNOPSIS
        Fact provider for the user experience domain: how smoothly people sign in, get a new device and find their
        files, and whether the directory reads the way they expect. Improvements, not security gaps.
    .DESCRIPTION
        Reads the Intune settings catalog (OneDrive, Edge), the enrollment configurations (Enrollment Status Page,
        Windows settings restore), Autopilot profiles, company branding, the Conditional Access snapshot, the
        registration report and the user list, the authentication methods policy, update rings, app protection, groups,
        the Company Portal branding profiles and Exchange Online's mail settings. Thresholds read: minSsprEnabledPct, minSignInFrequencyHours,
        minProfileCompletePct, minUpdateGraceDays.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{}
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ minSsprEnabledPct = 95; minSignInFrequencyHours = 24; minProfileCompletePct = 80; minUpdateGraceDays = 1 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }
    $load = { param([string] $Name) Read-PostureEvidenceFile -Folder $Evidence -Name $Name }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $rows = { param($o) @($o | Where-Object { $_ }) }
    $has = { param($o, [string] $k) if ($o -is [System.Collections.IDictionary]) { $o.Contains($k) } elseif ($o) { $null -ne $o.PSObject.Properties[$k] } else { $false } }
    # The domain is about people and devices: without the user, registration, Intune or branding evidence, a CA
    # snapshot alone is not an experience assessment.
    if (@('06-users', '05-auth-registration', '09-intune-policy-settings', '01-company-branding', 'exo-01-orgconfig' | Where-Object { (Test-Path -LiteralPath (Join-Path $Evidence "$_.json")) -or (Test-Path -LiteralPath (Join-Path $Evidence "$_.csv")) }).Count -eq 0) {
        return @{ available = $false; reason = 'No Entra or Intune evidence in the folder (Invoke-PostureCollection -Collector Entra, Intune).' }
    }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    # A check with nothing to judge in this tenant (no update ring, no app protection policy for phones) is not
    # applicable: none of something is not a pass.
    $notApplicable = @{}
    # A fail judged on part of the data says how much (the engine carries it as the reason).
    $notes = @{}
    # A list of affected objects holds 500 at most; affectedCounts carries how many there are when the list is cut.
    $affectedCounts = @{}
    $before = { param([string[]] $Ids, [string] $File, [string] $Collector) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was collected before TenantKeep read what this check needs. Collect $Collector again ($(Get-PostureResumeCommand -Collector $Collector))." } }
    $missing = { param([string[]] $Ids, [string] $File, [string] $Collector) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (the $Collector collector; check errors.txt)." } }

    # OneDrive and Edge (UX-001, UX-002), Windows sign-in and reset (UX-014, UX-015) and the Apple single sign-on
    # extension (UX-016) from the settings catalog, by whom each policy reaches (Get-PostureIntuneReach), as the
    # endpoint domain reads it. A setting that helps people counts only from a policy that reaches a group, all users
    # or all devices; one assigned only to Configuration Manager collections does not, as Microsoft's Zero Trust test
    # 41051 reads it. A setting that gets in their way (UX-002, Edge sign-in turned off) counts from such a policy too,
    # because the devices of the collection get it. A policy that does not say whom it reaches, and a setting row that
    # names no policy in the list, are left out here and counted in the alternatives below, each way.
    $settings = & $load '09-intune-policy-settings'; $catalog = & $load '09-intune-config-profiles-settings-catalog'
    $settingAlternatives = $null
    if ($null -eq $settings -or $null -eq $catalog) { & $missing @('UX-001', 'UX-002', 'UX-014', 'UX-015', 'UX-016') '09-intune-policy-settings' 'Intune' }
    else {
        # A setting row that does not say its policy, its definition or its value, or a policy that does not say its
        # id, leaves every setting with no answer: the one asked for could be that row. The collector writes Value on
        # every row, empty for a kind of setting it does not read. A policy that does not say whom it reaches is
        # unknown there, not every setting.
        $rowsKnown = (Test-PostureRowValue @(& $rows $settings) 'PolicyId', 'SettingDefinitionId') -and (Test-PostureRowPresent @(& $rows $settings) 'Value') -and (Test-PostureRowValue @(& $rows $catalog) 'Id')
        $reachById = @{}; $policyOf = @{}; foreach ($p in & $rows $catalog) { $policyId = [string](& $v $p 'Id'); if ($policyId) { $reachById[$policyId] = Get-PostureIntuneReach -Policy $p; $policyOf[$policyId] = $p } }
        $listed = { param($Row) $policyId = [string](& $v $Row 'PolicyId'); [bool]($policyId -and $reachById.ContainsKey($policyId)) }
        $rowReach = { param($Row) if (& $listed $Row) { $reachById[[string](& $v $Row 'PolicyId')] } else { 'unknown' } }
        $signInPattern = 'onedrivengsc_silentaccountconfig$'; $folderPattern = 'onedrivengsc_(kfmsilentoptin|kfmoptinnowizard)$'; $edgePattern = 'microsoft_edge.*_browsersignin$'
        $passwordlessPattern = 'authentication_enablepasswordlessexperience$'; $resetPattern = 'authentication_allowaadpasswordreset$'; $ssoPattern = 'extensiblesso.*extensionidentifier$'
        $readPattern = "$signInPattern|$folderPattern|$edgePattern|$passwordlessPattern|$resetPattern|$ssoPattern"
        # The facts with rows of unknown reach counted toward what helps (Credit), toward what gets in the way
        # (Penalty), or toward neither. -Only counts those of one source alone (a row, as the alternatives name it).
        $judge = {
            param([string] $UnknownAs, [object[]] $Only = $null)
            $counted = { param($Row, [string] $As) $UnknownAs -eq $As -and (& $rowReach $Row) -eq 'unknown' -and ($null -eq $Only -or $Only -contains $Row) }
            $helps = @(& $rows $settings | Where-Object { (& $rowReach $_) -eq 'reaches' -or (& $counted $_ 'Credit') })
            $hinders = @(& $rows $settings | Where-Object { (& $rowReach $_) -in 'reaches', 'cmOnly' -or (& $counted $_ 'Penalty') })
            $setOn = { param([string] $Pattern, [string] $ValuePattern = '_1$') if (-not $rowsKnown) { return $null }; @($helps | Where-Object { [string](& $v $_ 'SettingDefinitionId') -match $Pattern -and [string](& $v $_ 'Value') -match $ValuePattern }).Count -gt 0 }
            $disabledEdge = @($hinders | Where-Object { [string](& $v $_ 'SettingDefinitionId') -match $edgePattern -and [string](& $v $_ 'Value') -match '_0$' })
            @{
                facts    = [ordered]@{
                    onedriveSilentSignIn = & $setOn $signInPattern; onedriveSilentFolderMove = & $setOn $folderPattern; edgeSignInDisabledPolicies = $(if ($rowsKnown) { $disabledEdge.Count } else { $null })
                    windowsPasswordlessExperience = & $setOn $passwordlessPattern; passwordResetFromSignInScreen = & $setOn $resetPattern
                    appleSsoExtension = & $setOn $ssoPattern '(?i)com\.microsoft\.(azureauthenticator|companyportalmac)\.ssoextension'
                }
                affected = @{ edgeSignInDisabledPolicies = @($disabledEdge | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'PolicyName'); detail = 'Browser sign-in is disabled' } }) }
            }
        }
        $own = & $judge ''
        foreach ($k in @($own.facts.get_Keys())) { $facts[$k] = $own.facts[$k] }
        $affected.edgeSignInDisabledPolicies = $own.affected.edgeSignInDisabledPolicies
        # The rows of unknown reach that set what one of these checks reads, by source: each policy whose reach is not
        # known, and each row that names no policy in the list.
        $unsure = @(& $rows $settings | Where-Object { (& $rowReach $_) -eq 'unknown' -and [string](& $v $_ 'SettingDefinitionId') -match $readPattern })
        if ($rowsKnown -and $unsure.Count -gt 0) {
            $sources = [System.Collections.Generic.List[object]]::new()
            foreach ($policyId in @($unsure | Where-Object { & $listed $_ } | ForEach-Object { [string](& $v $_ 'PolicyId') } | Sort-Object -Unique)) {
                $mine = @($unsure | Where-Object { [string](& $v $_ 'PolicyId') -eq $policyId })
                $policyName = @($mine | ForEach-Object { [string](& $v $_ 'PolicyName') } | Where-Object { $_ } | Select-Object -First 1)
                $sources.Add(@{ name = $(if ($policyName.Count) { $policyName[0] } else { $policyId }); kind = 'policy'; causes = @(Get-PostureIntuneReachCause -Policy $policyOf[$policyId]); results = @(foreach ($case in 'Credit', 'Penalty') { & $judge $case $mine }) })
            }
            foreach ($row in @($unsure | Where-Object { -not (& $listed $_) })) {
                $sources.Add(@{ name = [string](& $v $row 'PolicyId'); kind = 'rows'; count = 1; results = @(foreach ($case in 'Credit', 'Penalty') { & $judge $case @($row) }) })
            }
            $said = Get-PostureUnknownReachText -Sources @($sources)
            $settingAlternatives = @{
                reason    = $said.reason
                notJudged = $said.notJudged
                cause     = $said.cause
                results   = @(foreach ($case in 'Credit', 'Penalty') { & $judge $case })
                sources   = @($sources)
                describe  = { param([object[]] $Sources) Get-PostureUnknownReachText -Sources $Sources }
                checks    = @('UX-001', 'UX-002', 'UX-014', 'UX-015', 'UX-016')
            }
        }
    }

    # The Enrollment Status Page and Windows settings restore, from the enrollment configurations.
    $enroll = & $load '09-intune-enrollment-restrictions'
    if ($null -eq $enroll) { & $missing @('UX-003', 'UX-004') '09-intune-enrollment-restrictions' 'Intune' }
    elseif (-not (Test-PostureRowValue @(& $rows $enroll) 'Type', 'Assignments')) { foreach ($id in 'UX-003', 'UX-004') { $notEvaluated[$id] = 'An enrollment configuration in 09-intune-enrollment-restrictions.json does not say what kind it is, or how often it is assigned.' } }
    else {
        $esp = @(& $rows $enroll | Where-Object { [string](& $v $_ 'Type') -eq 'windows10EnrollmentCompletionPageConfiguration' -and [int](& $v $_ 'Assignments') -gt 0 })
        if ($esp.Count -and -not (& $has $esp[0] 'ShowInstallationProgress')) { & $before @('UX-003') '09-intune-enrollment-restrictions' 'Intune' }
        # One page that shows progress is enough. Without one, a page whose value is not known (the collector writes a
        # value that is neither true nor false as null) could be it, so the answer is not known either.
        elseif (@($esp | Where-Object { (& $v $_ 'ShowInstallationProgress') -eq $true }).Count -gt 0) { $facts.espShowsProgress = $true }
        elseif (@($esp | Where-Object { (& $v $_ 'ShowInstallationProgress') -isnot [bool] }).Count -gt 0) { $facts.espShowsProgress = $null }
        else { $facts.espShowsProgress = $false }
        $restore = @(& $rows $enroll | Where-Object { [string](& $v $_ 'Type') -eq 'windowsRestoreDeviceEnrollmentConfiguration' })
        if ($restore.Count -and -not (& $has $restore[0] 'State')) { & $before @('UX-004') '09-intune-enrollment-restrictions' 'Intune' }
        else { $facts.windowsRestoreOn = @($restore | Where-Object { [string](& $v $_ 'State') -eq 'enabled' }).Count -gt 0 }
    }

    # Autopilot profiles: every assigned one names devices by a template.
    $ap = & $load '09-autopilot-profiles'
    if ($null -eq $ap) { & $missing @('UX-005') '09-autopilot-profiles' 'Intune' }
    else {
        $noName = @(& $rows $ap | Where-Object { [int](& $v $_ 'Assignments') -gt 0 -and -not [string](& $v $_ 'DeviceNameTemplate') })
        # There and empty is a profile with no template; not there is a row that cannot say.
        $facts.autopilotProfilesWithoutNameTemplate = $(if ((Test-PostureRowValue @(& $rows $ap) 'Assignments') -and @(& $rows $ap | Where-Object { -not (Test-PostureValuePresent $_ 'DeviceNameTemplate') }).Count -eq 0) { $noName.Count } else { $null })
        $affected.autopilotProfilesWithoutNameTemplate = @($noName | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'DisplayName'); detail = 'no device name template' } })
    }

    # Company branding: the logo and a line of text on the sign-in page.
    $brand = & $load '01-company-branding'
    if ($null -eq $brand) { & $missing @('UX-006') '01-company-branding' 'Entra' }
    else {
        # Either logo will do. Not said is no answer, unless what was said already decides it.
        $banner = Get-PostureFlag $brand 'HasBannerLogo'; $square = Get-PostureFlag $brand 'HasSquareLogo'
        $logo = $(if ($banner -eq $true -or $square -eq $true) { $true } elseif ($banner -eq $false -and $square -eq $false) { $false } else { $null })
        $present = Get-PostureFlag $brand 'Present'; $text = Get-PostureFlag $brand 'HasSignInText'
        $facts.signInPageBranded = $(if ($present -eq $false -or $logo -eq $false -or $text -eq $false) { $false } elseif ($null -eq $present -or $null -eq $logo -or $null -eq $text) { $null } else { $true })
    }

    # Sign-in frequency on policies for everyone, all the time, for every app: shorter than a day means
    # prompts all day. Left out because short is right there: admin roles, sign-in and user risk (Microsoft recommends
    # every time), user actions and authentication contexts, policies on particular apps, and policies for some devices,
    # platforms or networks: Microsoft's template for unmanaged devices asks them for one hour (CA-022).
    $pol = & $load 'policies'
    # A condition that is not there is not set (-AbsentIsAnswer, as ConvertTo-PostureCaPolicyModel reads it).
    if ($null -eq $pol) { & $missing @('UX-007') 'policies' 'Conditional Access snapshot' }
    else {
        $items = @($(if ($pol -is [System.Collections.IDictionary] -and $pol.Contains('value')) { $pol['value'] } else { $pol }) | Where-Object { $_ })
        $short = @($items | Where-Object {
                $f = & $v $_ 'sessionControls.signInFrequency'
                [string](& $v $_ 'state') -eq 'enabled' -and $f -and (& $v $f 'isEnabled') -eq $true -and
                @(& $v $_ 'conditions.users.includeUsers') -contains 'All' -and @(& $v $_ 'conditions.users.includeRoles' | Where-Object { $_ }).Count -eq 0 -and
                @(& $v $_ 'conditions.signInRiskLevels' | Where-Object { $_ }).Count -eq 0 -and @(& $v $_ 'conditions.userRiskLevels' | Where-Object { $_ }).Count -eq 0 -and
                @(& $v $_ 'conditions.applications.includeUserActions' | Where-Object { $_ }).Count -eq 0 -and @(& $v $_ 'conditions.applications.includeAuthenticationContextClassReferences' | Where-Object { $_ }).Count -eq 0 -and
                @(& $v $_ 'conditions.applications.includeApplications') -contains 'All' -and
                -not [string](Get-PostureValue $_ 'conditions.devices.deviceFilter.mode' -AbsentIsAnswer) -and
                @(Get-PostureValue $_ 'conditions.platforms.includePlatforms' -AbsentIsAnswer | Where-Object { $_ -and $_ -ne 'all' }).Count -eq 0 -and
                @(Get-PostureValue $_ 'conditions.platforms.excludePlatforms' -AbsentIsAnswer | Where-Object { $_ }).Count -eq 0 -and
                @(Get-PostureValue $_ 'conditions.locations.includeLocations' -AbsentIsAnswer | Where-Object { $_ -and $_ -ne 'All' }).Count -eq 0 -and
                @(Get-PostureValue $_ 'conditions.locations.excludeLocations' -AbsentIsAnswer | Where-Object { $_ }).Count -eq 0 -and
                ([string](& $v $f 'frequencyInterval') -eq 'everyTime' -or ([string](& $v $f 'type') -eq 'hours' -and [int](& $v $f 'value') -lt [int]$t.minSignInFrequencyHours))
            })
        $facts.shortSignInFrequencyPolicies = $short.Count
        $affected.shortSignInFrequencyPolicies = @($short | ForEach-Object { $f = & $v $_ 'sessionControls.signInFrequency'; [ordered]@{ name = [string](& $v $_ 'displayName'); detail = $(if ([string](& $v $f 'frequencyInterval') -eq 'everyTime') { 'every time' } else { "every $(& $v $f 'value') hours" }) } })
    }

    # Self-service password reset: members the policy lets reset their own password.
    # Counted by the collector in its own pass over the report, or a row at a time for an older run; the report
    # itself is never loaded (Get-PostureRegistrationTally).
    $reg = Get-PostureRegistrationTally -Folder $Evidence
    if ($null -eq $reg) { & $missing @('UX-008') '05-auth-registration' 'Entra' }
    else {
        $facts.ssprEnabledPct = $(if ((Get-PostureValue $reg 'Users') -and $null -ne (Get-PostureValue $reg 'SsprEnabled')) { [Math]::Round(100.0 * (Get-PostureValue $reg 'SsprEnabled') / (Get-PostureValue $reg 'Users'), 1) } else { $null })
        if (-not (Get-PostureValue $reg 'Users')) { $notEvaluated['UX-008'] = 'The registration report lists no members, so there is no rate to judge.' }
    }

    # The directory as people read it: sign-in name and email the same, display names First Last. A row at a time.
    $upn = [System.Collections.Generic.List[object]]::new(); $lastFirst = [System.Collections.Generic.List[object]]::new()
    $state = @{ hasMail = $null; members = 0; upnCount = 0; nameCount = 0; profileComplete = 0; hasProfile = $null; vague = 0 }
    $read = Read-PostureEvidenceRow -Folder $Evidence -Name '06-users' -OnRow {
        param($u)
        if ($null -eq $state.hasMail) { $state.hasMail = (& $has $u 'Mail') }
        if (-not $state.hasMail) { return }
        # A row that does not say who it is, or what kind of account, cannot be judged either way. Mail there and
        # empty is an account with no email address (Graph's mail is null for a user without a mailbox; verify), which
        # has no address to differ from its sign-in name; not there at all cannot say.
        if (-not (Test-PostureRowValue $u 'UserPrincipalName', 'UserType', 'AccountEnabled', 'DisplayName') -or -not (Test-PostureValuePresent $u 'Mail')) { $state.vague++; return }
        if ([string](& $v $u 'UserType') -ne 'Member' -or -not (Test-PostureTrue (& $v $u 'AccountEnabled'))) { return }
        $state.members++
        if ($null -eq $state.hasProfile) { $state.hasProfile = (& $has $u 'JobTitle') }
        if ([string](& $v $u 'Department') -and [string](& $v $u 'JobTitle')) { $state.profileComplete++ }
        $name = [string](& $v $u 'UserPrincipalName'); $mail = [string](& $v $u 'Mail')
        if ($mail -and -not [string]::Equals($mail, $name, [System.StringComparison]::OrdinalIgnoreCase)) { $state.upnCount++; if ($upn.Count -lt 500) { $upn.Add([ordered]@{ name = $name; detail = "email $mail" }) } }
        $dn = [string](& $v $u 'DisplayName'); $sn = [string](& $v $u 'Surname')
        $reversed = $(if ($sn) { $dn -match ('^\s*' + [regex]::Escape($sn) + '\s*,') } else { $dn -match '^[^\s,]+,\s*\S' })
        if ($reversed) { $state.nameCount++; if ($lastFirst.Count -lt 500) { $lastFirst.Add([ordered]@{ name = $dn; detail = $name }) } }
    }
    if (-not $read) { & $missing @('UX-009', 'UX-010') '06-users' 'Entra' }
    elseif ($state.hasMail -eq $false) { & $before @('UX-009', 'UX-010', 'UX-020') '06-users' 'Entra' }
    elseif ($state.vague -gt 0) { foreach ($id in 'UX-009', 'UX-010', 'UX-020') { $notEvaluated[$id] = "$(Format-PostureCount $state.vague 'row of 06-users.json does' 'rows of 06-users.json do') not say who the account is, what kind it is, or its email address. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } }
    else {
        $facts.upnEmailMismatches = $state.upnCount; $affected.upnEmailMismatches = @($upn); $affectedCounts.upnEmailMismatches = $state.upnCount
        $facts.lastFirstDisplayNames = $state.nameCount; $affected.lastFirstDisplayNames = @($lastFirst); $affectedCounts.lastFirstDisplayNames = $state.nameCount
        if ($state.hasProfile) { $facts.profileCompletePct = $(if ($state.members -gt 0) { [Math]::Round(100.0 * $state.profileComplete / $state.members, 1) } else { 100 }) }
        else { & $before @('UX-020') '06-users' 'Entra' }
    }
    if (-not $read) { & $missing @('UX-020') '06-users' 'Entra' }

    # Sign-in without passwords and with fewer choices (UX-011 to UX-013), from the authentication methods policy.
    $amp = & $load '02-authentication-methods-policy'
    if ($null -eq $amp) { & $missing @('UX-011', 'UX-013') '02-authentication-methods-policy' 'Entra' }
    else {
        $methods = @(@(& $v $amp 'authenticationMethodConfigurations') | Where-Object { $_ })
        $a = @($methods | Where-Object { [string](& $v $_ 'id') -eq 'MicrosoftAuthenticator' })
        # A policy with no methods, a method that does not say which it is, or Authenticator on with targets that do
        # not say their mode, has no answer.
        $known = $methods.Count -gt 0 -and (Test-PostureRowValue $methods 'id', 'state') -and -not ($a.Count -and [string](& $v $a[0] 'state') -eq 'enabled' -and -not ((Test-PostureRowValue $a[0] 'includeTargets') -and (Test-PostureRowValue @(& $v $a[0] 'includeTargets') 'authenticationMode')))
        $facts.phoneSignInAvailable = $(if ($known) { [bool]($a.Count -and [string](& $v $a[0] 'state') -eq 'enabled' -and @(@(& $v $a[0] 'includeTargets') | Where-Object { [string](& $v $_ 'authenticationMode') -in 'any', 'deviceBasedPush' }).Count -gt 0) } else { $null })
        # Microsoft-managed (default) counts as on: Microsoft runs the campaign for people still on SMS or voice (verify).
        $campaign = & $v $amp 'registrationEnforcement.authenticationMethodsRegistrationCampaign.state'
        $facts.registrationCampaignOn = $(if ($null -eq $campaign) { $null } else { [string]$campaign -in 'enabled', 'default' })
    }
    $spm = & $load '02-auth-system-preferred'
    if ($null -eq $spm) { & $missing @('UX-012') '02-auth-system-preferred' 'Entra' }
    else { $facts.systemPreferredMfaOn = $(if ($null -eq (& $v $spm 'State')) { $null } else { [string](& $v $spm 'State') -in 'enabled', 'default' }) }

    $syncFeatures = & $load '01-onprem-sync-features'
    $hybridModel = [string]$(if ($OrgProfile.Contains('identityModel')) { $OrgProfile['identityModel'] }) -like 'hybrid*'
    $facts.passwordWritebackNeeded = $hybridModel
    # Unknown when the sync features were not collected; it only matters to a hybrid tenant.
    $facts.passwordWritebackOn = $(if ($null -eq $syncFeatures -or -not (Test-PostureRowValue @(& $rows $syncFeatures) 'features.passwordWritebackEnabled')) { $null } else { @(& $rows $syncFeatures | Where-Object { (& $v $_ 'features.passwordWritebackEnabled') -eq $true }).Count -gt 0 })

    # Restarts people can plan around (UX-017): every update ring gives at least a day's grace after the deadline.
    $cfgRows = & $load '09-intune-config-profile-settings'
    if ($null -eq $cfgRows) { & $missing @('UX-017') '09-intune-config-profile-settings' 'Intune' }
    elseif (-not (Test-PostureRowValue @(& $rows $cfgRows) 'Type', 'PolicyId', 'Setting')) { $notEvaluated['UX-017'] = 'A row of 09-intune-config-profile-settings.json does not say its profile, its kind or its setting.' }
    else {
        $rings = @(& $rows $cfgRows | Where-Object { [string](& $v $_ 'Type') -eq 'windowsUpdateForBusinessConfiguration' })
        # Whether each ring is assigned, from 09-intune-config-profiles-templates: the collector saves the settings of a
        # profile whose count of assignments it does not know with those of the assigned ones and leaves Assignments out
        # of its row. Only a ring listed with Assignments above 0 is judged; one listed with 0 reaches nobody. A ring the
        # list leaves without a count, or does not have, could be either: it can leave the check with no answer, never
        # fail it. Without the list, every ring is such a one.
        $templateRows = & $load '09-intune-config-profiles-templates'
        $ringAssigned = Get-PostureAssignedPolicy -Policies @(& $rows $templateRows)
        $ringIs = { param([string] $RingId) if ($null -ne $templateRows -and $ringAssigned.ContainsKey($RingId)) { $ringAssigned[$RingId] } else { $null } }
        $allRingIds = @($rings | ForEach-Object { [string](& $v $_ 'PolicyId') } | Sort-Object -Unique)
        $ringIds = @($allRingIds | Where-Object { (& $ringIs $_) -eq $true })
        $unsureRingIds = @($allRingIds | Where-Object { $null -eq (& $ringIs $_) })
        if ($ringIds.Count -eq 0 -and $unsureRingIds.Count -eq 0) { $notApplicable['UX-017'] = 'Intune has no assigned Windows update ring, so there is no grace period to judge. Updates set up some other way (Windows Autopatch, a feature or quality update policy) are not read here.' }
        $grace = @($rings | Where-Object { [string](& $v $_ 'Setting') -eq 'deadlineGracePeriodInDays' -and [string](& $v $_ 'PolicyId') -in $ringIds })
        $short = @($ringIds | Where-Object { $id = $_; $g = @($grace | Where-Object { [string](& $v $_ 'PolicyId') -eq $id }); -not $g.Count -or [int](& $v $g[0] 'Value') -lt [int]$t.minUpdateGraceDays })
        # A grace period that does not say how long has no answer, and neither do rings whose assignment is not known,
        # unless an assigned ring already falls short.
        $facts.updateRingsWithoutGrace = $(if (-not (Test-PostureRowValue $grace 'Value')) { $null } elseif ($short.Count -gt 0 -or $unsureRingIds.Count -eq 0) { $short.Count } else { $null })
        if ($null -eq $facts.updateRingsWithoutGrace -and $unsureRingIds.Count -gt 0 -and (Test-PostureRowValue $grace 'Value')) {
            $notEvaluated['UX-017'] = $(if ($null -eq $templateRows) { 'No assigned update ring falls short, and 09-intune-config-profiles-templates.json was not collected, so whether the other rings are assigned is not known. Collect Intune again.' }
                else { 'No assigned update ring falls short, and an update ring in 09-intune-config-profile-settings.json does not say whom it is assigned to in 09-intune-config-profiles-templates.json, or is not listed there: Graph returned its assignments with no target, a target that does not say its kind or no id, or did not return them. Check the ring''s assignments in the Intune admin center, then collect Intune again.' })
        }
        $affected.updateRingsWithoutGrace = @($short | ForEach-Object { $id = $_; $nm = @($rings | Where-Object { [string](& $v $_ 'PolicyId') -eq $id } | ForEach-Object { [string](& $v $_ 'PolicyName') } | Where-Object { $_ } | Select-Object -First 1); [ordered]@{ name = $(if ($nm.Count) { $nm[0] } else { $id }); detail = 'grace period after the deadline under a day' } })
    }

    # Work apps on phones unlocked with Face ID or a fingerprint (UX-018).
    $app = & $load '09-intune-app-protection-policies'
    if ($null -eq $app) { & $missing @('UX-018') '09-intune-app-protection-policies' 'Intune' }
    else {
        $policiesRead = @(& $rows $app)
        $phones = @($policiesRead | Where-Object { [string](& $v $_ 'Type') -match '(?i)(ios|android)ManagedAppProtection' })
        $mobile = @($phones | Where-Object { (& $v $_ 'IsAssigned') -eq $true })
        # A policy that does not say what kind it is, or a phone policy that does not say whether it is assigned,
        # could be one assigned to phones: only a list that says both of every policy can show there is none.
        $unsure = @($policiesRead | Where-Object { -not (Test-PostureRowValue @($_) 'Type') }).Count + @($phones | Where-Object { -not (Test-PostureRowValue @($_) 'IsAssigned') }).Count
        $unsureSay = "$unsure app protection $(if ($unsure -eq 1) { 'policy' } else { 'policies' }) in 09-intune-app-protection-policies.json $(if ($unsure -eq 1) { 'does not say what kind it is or whether it is' } else { 'do not say what kind they are or whether they are' }) assigned"
        # The collector writes Type and IsAssigned from what Graph returned, so a row Graph left them out of reads the
        # same on a new collection: after that, only the policy in Intune says.
        $unsureNext = "Collect Intune again ($(Get-PostureResumeCommand -Collector Intune)); if the answer stays, check $(if ($unsure -eq 1) { 'the policy' } else { 'each policy' }) in the Intune admin center."
        if ($mobile.Count -eq 0 -and $unsure -eq 0) { $notApplicable['UX-018'] = 'No app protection policy for iOS or Android is assigned, so there is no app PIN to unlock with Face ID or a fingerprint. EP-018 judges whether phones need one.' }
        elseif ($mobile.Count -eq 0) { $notEvaluated['UX-018'] = "No app protection policy for phones is known to be assigned, but $unsureSay. $unsureNext" }
        elseif (-not (& $has $mobile[0] 'PinRequired')) { & $before @('UX-018') '09-intune-app-protection-policies' 'Intune' }
        else {
            $typed = @($mobile | Where-Object { (& $v $_ 'PinRequired') -eq $true -and ((& $v $_ 'FingerprintBlocked') -eq $true -or (& $v $_ 'FaceIdBlocked') -eq $true) })
            # Android has no Face ID setting; iOS has both.
            $said = (Test-PostureRowValue $mobile 'PinRequired', 'FingerprintBlocked') -and (Test-PostureRowValue @($mobile | Where-Object { [string](& $v $_ 'Type') -match '(?i)ios' }) 'FaceIdBlocked') -and $unsure -eq 0
            $facts.appProtectionWithoutBiometrics = $(if ($said -or $typed.Count -gt 0) { $typed.Count } else { $null })
            $affected.appProtectionWithoutBiometrics = @($typed | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'DisplayName'); detail = 'PIN required, Face ID or fingerprint blocked' } })
            if ($unsure -gt 0 -and $typed.Count -gt 0) { $notes['UX-018'] = "Judged on the policies known to be assigned to phones; $unsureSay." }
            elseif ($unsure -gt 0) { $notEvaluated['UX-018'] = "No policy assigned to phones blocks biometrics, but $unsureSay. $unsureNext" }
        }
    }

    # Licences that follow people's groups (UX-019).
    $groupsSeen = @{ any = $false; licensed = 0; withColumn = $false }
    $haveGroups = Read-PostureEvidenceRow -Folder $Evidence -Name '07-groups' -OnRow { param($g) $groupsSeen.any = $true; if (& $has $g 'Licensed') { $groupsSeen.withColumn = $true }; if (Test-PostureTrue (& $v $g 'Licensed')) { $groupsSeen.licensed++ } }
    if (-not $haveGroups) { & $missing @('UX-019') '07-groups' 'Entra' }
    elseif ($groupsSeen.any -and -not $groupsSeen.withColumn) { & $before @('UX-019') '07-groups' 'Entra' }
    else { $facts.licensedGroups = $groupsSeen.licensed }

    # Mail that helps people decide (UX-021 to UX-024), from Exchange Online.
    $ext = & $load 'exo-13-external-in-outlook'
    if ($null -eq $ext) { & $missing @('UX-021') 'exo-13-external-in-outlook' 'Exchange' }
    else { $facts.externalSenderTagOn = $(if (Test-PostureRowValue @(& $rows $ext) 'Enabled') { @(& $rows $ext | Where-Object { (& $v $_ 'Enabled') -eq $true }).Count -gt 0 } else { $null }) }
    $org = & $load 'exo-01-orgconfig'; $org1 = @(& $rows $org | Select-Object -First 1)
    if ($org1.Count -eq 0) { & $missing @('UX-022', 'UX-024') 'exo-01-orgconfig' 'Exchange' }
    else {
        if (Test-PostureRowValue $org1[0] 'MailTipsExternalRecipientsTipsEnabled', 'MailTipsAllTipsEnabled') { $facts.mailTipsExternalOn = (& $v $org1[0] 'MailTipsAllTipsEnabled') -eq $true -and (& $v $org1[0] 'MailTipsExternalRecipientsTipsEnabled') -eq $true } else { & $before @('UX-022') 'exo-01-orgconfig' 'Exchange' }
        if (Test-PostureRowValue $org1[0] 'AutoExpandingArchiveEnabled') { $facts.autoExpandingArchiveOn = (& $v $org1[0] 'AutoExpandingArchiveEnabled') -eq $true } else { & $before @('UX-024') 'exo-01-orgconfig' 'Exchange' }
    }
    $rsp = & $load 'exo-13-report-submission'
    if ($null -eq $rsp) { & $missing @('UX-023') 'exo-13-report-submission' 'Exchange' }
    else {
        $on = @(& $rows $rsp | Where-Object { (& $v $_ 'EnableReportToMicrosoft') -eq $true -or (& $v $_ 'ReportPhishToCustomizedAddress') -eq $true -or (& $v $_ 'ReportJunkToCustomizedAddress') -eq $true })
        # Any one of the three on is enough; with none seen on, a row that does not say all three has no answer.
        $facts.reportButtonOn = $(if ($on.Count -gt 0) { $true } elseif (Test-PostureRowValue @(& $rows $rsp) 'EnableReportToMicrosoft', 'ReportPhishToCustomizedAddress', 'ReportJunkToCustomizedAddress') { $false } else { $null })
    }

    # UX-025: the Company Portal's branding. Maester's MT.1101 fails one profile that is not the default, none at all, and
    # a default that is the only profile and has neither the organisation name nor the privacy statement link; it passes
    # more than one profile whatever they hold. This check fails wherever it does, and also where every one of several
    # profiles is blank. Blank is neither the organisation name (HasDisplayName) nor the privacy statement link
    # (HasPrivacyUrl), the two the collector saves; a profile that did not send one of them is unknown, not blank.
    $branding = & $load '09-intune-branding'
    if ($null -eq $branding) { & $missing @('UX-025') '09-intune-branding' 'Intune' }
    else {
        $brandAll = @($branding)
        $facts.intuneBrandingProfiles = $brandAll.Count
        $facts.intuneBrandingCustomised = $(
            if ($brandAll.Count -eq 0) { $false }
            elseif ($brandAll.Count -eq 1 -and -not (Test-PostureRowValue $brandAll 'IsDefault')) { $null }
            elseif ($brandAll.Count -eq 1 -and (& $v $brandAll[0] 'IsDefault') -ne $true) { $false }
            elseif (@($brandAll | Where-Object { (& $v $_ 'HasDisplayName') -eq $true -or (& $v $_ 'HasPrivacyUrl') -eq $true }).Count -gt 0) { $true }
            elseif (Test-PostureRowValue $brandAll 'HasDisplayName', 'HasPrivacyUrl') { $false }
            else { $null }
        )
        # Zero Trust 24823: the default profile, which everyone outside a targeted group sees, has the organisation name
        # and a support phone number and email address. Microsoft's test also passes an assigned profile that is not the
        # default; the people outside its groups still have nobody to call, so this check does not.
        $defaultBrand = @($brandAll | Where-Object { (& $v $_ 'IsDefault') -eq $true })
        $support = @(foreach ($p in $defaultBrand) { $said = @('HasDisplayName', 'HasSupportPhone', 'HasSupportEmail' | ForEach-Object { & $v $p $_ }); if ($said -contains $false) { 'no' } elseif (@($said | Where-Object { $_ -isnot [bool] }).Count) { 'unsure' } else { 'yes' } })
        $facts.intuneBrandingSupportDetails = $(
            if ($support -contains 'no') { $false }
            elseif ($support -contains 'unsure' -or ($support.Count -eq 0 -and -not (Test-PostureRowValue $brandAll 'IsDefault'))) { $null }
            else { $support.Count -gt 0 }
        )
    }

    # The alternatives carry the settings catalog facts each way beside every other fact as it is, so that a check that
    # also reads another fact (UX-015, password writeback) is judged on the same values in each.
    if ($settingAlternatives) {
        $whole = {
            param($Judged)
            $all = [ordered]@{}; foreach ($k in @($facts.get_Keys())) { $all[$k] = $facts[$k] }
            foreach ($k in @($Judged.facts.get_Keys())) { $all[$k] = $Judged.facts[$k] }
            @{ facts = $all; affected = $Judged.affected; notEvaluated = @{} }
        }
        $settingAlternatives.results = @(foreach ($r in $settingAlternatives.results) { & $whole $r })
        foreach ($source in $settingAlternatives.sources) { $source.results = @(foreach ($r in $source.results) { & $whole $r }) }
    }
    return @{ alternatives = $settingAlternatives; available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; notApplicable = $notApplicable; notes = $notes; evidence = @('09-intune-policy-settings.json', '09-intune-enrollment-restrictions.json', '01-company-branding.json', '06-users.json') }
}
