# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Device-bound phishing-resistant methods: what AU-008 asks of every administrator and what the report's admin
# table and chart count as phishing-resistant. A synced passkey resists phishing too but lives in a consumer
# account's keychain, so for privileged accounts it is shown on its own, not counted here.
$script:PostureDeviceBoundMethods = @('fido2', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator', 'passKeyDeviceBoundWindowsHello', 'windowsHelloForBusiness', 'x509Certificate', 'x509CertificateMultiFactor')

function Get-PostureAuthFact {
    <#
    .SYNOPSIS
        Fact provider for the authentication methods domain (spec 4.2). Reads the authentication methods policy and
        the registration report from a collection folder.
    .DESCRIPTION
        Files read: 02-authentication-methods-policy, 02-auth-system-preferred, 05-auth-registration,
        05-auth-registration-summary, 04-role-assignments-active, and 07-groups by id (Find-PostureEvidenceRow).
        Thresholds read: minMfaRegisteredPct, minPasswordlessCapablePct, weakMethodsScope.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{}
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ weakMethodsScope = 'allUsers' }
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
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}; $notes = @{}
    # A list of affected accounts holds 500 at most; affectedCounts carries how many there are.
    $affectedCounts = @{}

    # AU-010: Report suspicious activity lets a person who gets an MFA prompt they did not start say so, which marks the
    # account as at risk. The setting comes with the beta policy (saved beside system-preferred MFA) and, where Graph
    # sends it, with the v1.0 policy. 'default' leaves it to Microsoft, which keeps it off for now (verify).
    $policyV1 = & $load '02-authentication-methods-policy'; $policyBeta = & $load '02-auth-system-preferred'
    $rsaState = $null; $rsaTarget = $null
    # Microsoft's Zero Trust Assessment (21841, release 3.1.0) asks the setting to target all users, so a target there
    # and empty fails, as a pilot group does; a target not there at all is a file that cannot say who the setting
    # covers. Whether Entra keeps the setting on with no target is not known (verify).
    $rsaTargetKnown = $true
    if ($policyBeta -is [System.Collections.IDictionary] -and $policyBeta.Contains('ReportSuspiciousActivityState')) { $rsaState = [string](& $v $policyBeta 'ReportSuspiciousActivityState'); $rsaTarget = & $v $policyBeta 'ReportSuspiciousActivityTarget'; $rsaTargetKnown = Test-PostureValuePresent $policyBeta 'ReportSuspiciousActivityTarget' }
    # In the v1.0 policy the target is an object, read as AU-002 reads one: a target Graph sent null names nobody, and a
    # target there without an id at all has no answer.
    if (-not $rsaState -and $null -ne $policyV1) {
        $rsaState = [string](& $v $policyV1 'reportSuspiciousActivitySettings.state')
        $rsaTarget = & $v $policyV1 'reportSuspiciousActivitySettings.includeTarget.id'
        $rsaTargetKnown = (Test-PostureValuePresent $policyV1 'reportSuspiciousActivitySettings.includeTarget') -and (
            $null -eq (& $v $policyV1 'reportSuspiciousActivitySettings.includeTarget') -or
            (Test-PostureValuePresent $policyV1 'reportSuspiciousActivitySettings.includeTarget.id'))
    }
    if (-not $rsaState) {
        $notEvaluated['AU-010'] = $(if ($null -eq $policyV1 -and $null -eq $policyBeta) { '02-authentication-methods-policy.json was not collected.' } else { "The authentication methods policy was collected before TenantKeep read Report suspicious activity. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." })
    }
    else {
        $facts.reportSuspiciousActivityState = $rsaState
        $facts.reportSuspiciousActivityOn = $(if ($rsaState -eq 'enabled' -and -not $rsaTargetKnown) { $null } else { [bool]($rsaState -eq 'enabled' -and [string]$rsaTarget -eq 'all_users') })
    }

    $policy = & $load '02-authentication-methods-policy'
    if ($null -eq $policy) {
        foreach ($id in 'AU-001', 'AU-002', 'AU-003', 'AU-004', 'AU-005', 'AU-011', 'AU-015', 'AU-016') { $notEvaluated[$id] = '02-authentication-methods-policy.json was not collected.' }
    }
    elseif (@(& $v $policy 'authenticationMethodConfigurations' | Where-Object { $_ }).Count -eq 0) {
        # The policy always lists its methods. A file without them is not a tenant with every method off.
        foreach ($id in 'AU-001', 'AU-002', 'AU-003', 'AU-004', 'AU-005', 'AU-011', 'AU-015', 'AU-016') { $notEvaluated[$id] = "02-authentication-methods-policy.json lists no authentication methods, so the policy was not read whole. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    }
    elseif (-not (Test-PostureRowValue @(& $v $policy 'authenticationMethodConfigurations' | Where-Object { $_ }) 'id', 'state')) {
        # A method that does not say which it is, or whether it is on, could be any of them.
        foreach ($id in 'AU-001', 'AU-002', 'AU-003', 'AU-004', 'AU-005', 'AU-011', 'AU-015', 'AU-016') { $notEvaluated[$id] = "A method in 02-authentication-methods-policy.json does not say which it is or whether it is on. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    }
    else {
        $configs = @(& $v $policy 'authenticationMethodConfigurations' | Where-Object { $_ })
        $cfg = { param([string] $Id) @($configs | Where-Object { [string](& $v $_ 'id') -eq $Id }) | Select-Object -First 1 }
        $enabled = { param($c) [bool]($c -and (& $v $c 'state') -eq 'enabled') }
        # On for someone: on, and naming at least one target. Microsoft's Zero Trust Assessment (21839, 21889) fails a
        # method that is on with no target. One that does not say whom it targets has no answer, and neither has one whose
        # list is null, or has a null in it and no target beside it: the null may stand for one.
        $enabledForSomeone = {
            param($c)
            if (-not $c -or (& $v $c 'state') -ne 'enabled') { return $false }
            if (-not (Test-PostureValuePresent $c 'includeTargets')) { return $null }
            # Resolved, not through Get-PostureValue, which hands a list of one null back as nothing.
            $list = (Resolve-PostureValuePath -Object $c -Path 'includeTargets').value
            if (@($list | Where-Object { $_ }).Count -gt 0) { return $true }
            if ($null -eq $list -or @($list).Count -gt 0) { return $null }
            return $false
        }

        # SMS, voice and email one-time passcodes (AU-001, AU-015), read so that a method row the code does not know
        # is never taken for one that is off. Graph's states for a method are enabled and disabled
        # (authenticationMethodState, read 2026-12-04); a target names a group by its object id, or all_users
        # (authenticationMethodTarget). The method ids are those Graph lists for the policy (v1.0 and beta, verify),
        # and an external authentication method, whose id is a GUID (verify). A method that is not listed is off,
        # unless the policy lists one whose id is none of these: that one could be it under another name.
        $methodIds = 'Sms', 'Voice', 'Email', 'Fido2', 'MicrosoftAuthenticator', 'TemporaryAccessPass', 'SoftwareOath', 'X509Certificate', 'HardwareOath', 'QRCodePin'
        $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        $oddIds = @($configs | ForEach-Object { [string](& $v $_ 'id') } | Where-Object { $_ -notin $methodIds -and $_ -notmatch $guid } | Select-Object -Unique)
        # Why a method has no answer, by its name.
        $oddWhy = [ordered]@{}
        # $true on, $false off, $null not known.
        $weakOn = {
            param($c, [string] $Name)
            if (-not $c) { if ($oddIds.Count -gt 0) { $oddWhy[$Name] = "$Name is not listed, and the policy lists $(@($oddIds | ForEach-Object { "'$_'" }) -join ', '), which TenantKeep does not know"; return $null }; return $false }
            $state = [string](& $v $c 'state')
            if ($state -eq 'enabled') { return $true }
            if ($state -eq 'disabled') { return $false }
            $oddWhy[$Name] = "$Name is in the state '$state', which TenantKeep does not know"; return $null
        }
        # On for everyone: on, and one of its targets is all users. A method that is on and does not say whom it
        # targets has no answer, and a target that is neither all users nor a group's id is not known to leave anyone out.
        $weakOnForAll = {
            param($c, [string] $Name)
            $on = & $weakOn $c $Name
            if ($on -ne $true) { return $on }
            if (-not (Test-PostureRowValue $c 'includeTargets') -or -not (Test-PostureRowValue @(& $v $c 'includeTargets') 'id')) { return $null }
            $ids = @(@(& $v $c 'includeTargets') | ForEach-Object { [string](& $v $_ 'id') })
            if ($ids -contains 'all_users') { return $true }
            $odd = @($ids | Where-Object { $_ -notmatch $guid })
            if ($odd.Count -gt 0) { $oddWhy[$Name] = "$Name targets $(@($odd | ForEach-Object { "'$_'" }) -join ', '), which is neither all users nor a group's id"; return $null }
            return $false
        }
        $sms = & $cfg 'Sms'; $voice = & $cfg 'Voice'
        $facts.smsEnabled = & $weakOn $sms 'SMS'
        $facts.smsEnabledForAllUsers = & $weakOnForAll $sms 'SMS'
        $facts.voiceEnabled = & $weakOn $voice 'Voice call'
        $facts.voiceEnabledForAllUsers = & $weakOnForAll $voice 'Voice call'
        # AU-001: the methods a phishing kit or a SIM swap gets past. thresholds.weakMethodsScope 'allUsers' (the
        # default) asks that SMS and voice are not on for everyone, so a group kept on them while it moves passes.
        # 'any' (CISA's baseline, MS.AAD.3.5) asks that SMS, voice and email one-time passcodes are off for everyone
        # and every group. There the policy has to list all three: one it leaves out is not known to be off.
        $email = & $cfg 'Email'
        $facts.emailOtpEnabled = & $weakOn $email 'Email one-time passcode'
        $facts.weakMethodsOff = $(if ([string]$t.weakMethodsScope -eq 'any') {
                if ($facts.smsEnabled -eq $true -or $facts.voiceEnabled -eq $true -or $facts.emailOtpEnabled -eq $true) { $false } elseif ($null -eq $sms -or $null -eq $voice -or $null -eq $email -or $null -eq $facts.smsEnabled -or $null -eq $facts.voiceEnabled -or $null -eq $facts.emailOtpEnabled) { $null } else { $true }
            }
            elseif ($facts.smsEnabledForAllUsers -eq $true -or $facts.voiceEnabledForAllUsers -eq $true) { $false }
            elseif ($null -eq $facts.smsEnabledForAllUsers -or $null -eq $facts.voiceEnabledForAllUsers) { $null }
            else { $true })
        # AU-015: the end of the move AU-001 allows, SMS and voice call off for everyone and every group, as
        # Microsoft's Zero Trust Assessment (21804) asks. A method the policy does not list is not on. One that is on
        # fails it whatever the other is.
        $facts.smsVoiceOffForEveryone = $(if ($facts.smsEnabled -eq $true -or $facts.voiceEnabled -eq $true) { $false } elseif ($null -eq $facts.smsEnabled -or $null -eq $facts.voiceEnabled) { $null } else { $true })
        # The reason, where a value the code does not know is what leaves either without an answer.
        $oddSaid = {
            param([string[]] $Names)
            $said = @($Names | Where-Object { $oddWhy.Contains($_) } | ForEach-Object { $oddWhy[$_] })
            if ($said.Count -gt 0) { "$($said -join '; '). Check the method in the Entra admin center, under Authentication methods, Policies; a later version of TenantKeep may know it." }
        }
        $weakNames = @('SMS', 'Voice call') + @($(if ([string]$t.weakMethodsScope -eq 'any') { 'Email one-time passcode' }))
        if ($null -eq $facts.weakMethodsOff -and (& $oddSaid $weakNames)) { $notEvaluated['AU-001'] = & $oddSaid $weakNames }
        if ($null -eq $facts.smsVoiceOffForEveryone -and (& $oddSaid 'SMS', 'Voice call')) { $notEvaluated['AU-015'] = & $oddSaid 'SMS', 'Voice call' }

        $auth = & $cfg 'MicrosoftAuthenticator'
        $facts.authenticatorEnabled = & $enabled $auth
        # Shown to everyone: the setting is on, its target is all users and it leaves nobody out, which Graph writes as
        # an exclusion with the all-zero id. Microsoft's Zero Trust Assessment (21802) passes nothing else, and Maester
        # (EIDSCA.AM07, AM10) reads the same target. A target or exclusion Microsoft sent naming nobody fails, as one
        # that names a group does; one, or an id, that is not there at all, like a state that is not there, has no answer.
        # A setting known to fail on one part fails, whatever the others say.
        # A target Graph sent null, or with its id null or empty, names nobody: false. A target, or an id, that is not
        # in the file at all has no answer.
        $targetIs = {
            param([string] $Path, [string] $Id)
            if (-not (Test-PostureValuePresent $auth $Path)) { return $null }
            if ($null -eq (& $v $auth $Path)) { return $false }
            if (-not (Test-PostureValuePresent $auth "$Path.id")) { return $null }
            return [string](& $v $auth "$Path.id") -eq $Id
        }
        $shownToAll = {
            param([string] $Setting)
            $base = "featureSettings.$Setting"
            $state = & $v $auth "$base.state"
            # Graph's state here is a non-nullable enum (advancedConfigState), so a state present and null should not
            # come back; if one does, it has no answer, like a state that is not there (verify).
            $on =$(if ($null -ne $state) { [string]$state -eq 'enabled' })
            $everyone = & $targetIs "$base.includeTarget" 'all_users'
            $nobodyOut = & $targetIs "$base.excludeTarget" '00000000-0000-0000-0000-000000000000'
            if ($on -eq $false -or $everyone -eq $false -or $nobodyOut -eq $false) { return $false }
            if ($null -eq $on -or $null -eq $everyone -or $null -eq $nobodyOut) { return $null }
            return $true
        }
        $facts.authenticatorAppInformation = $(if ($auth) { & $shownToAll 'displayAppInformationRequiredState' } else { $false })
        $facts.authenticatorLocationInformation = $(if ($auth) { & $shownToAll 'displayLocationInformationRequiredState' } else { $false })

        # AU-016: passwordless sign-in in Authenticator, offered to someone. Microsoft's Zero Trust Assessment (21889)
        # asks for a target whose authentication mode is any or deviceBasedPush; push alone keeps the password in use.
        # A mode Graph sent empty fails, as it does upstream; a target that does not carry the mode at all, or is null,
        # has no answer, unless another target already allows passwordless.
        $facts.authenticatorPasswordlessOffered = $(
            $on = & $enabledForSomeone $auth
            if ($on -ne $true) { $on }
            else {
                $targets = @((Resolve-PostureValuePath -Object $auth -Path 'includeTargets').value)
                if (@($targets | Where-Object { $_ -and [string](& $v $_ 'authenticationMode') -in 'any', 'deviceBasedPush' }).Count -gt 0) { $true }
                elseif (@($targets | Where-Object { $null -eq $_ -or -not (Test-PostureValuePresent $_ 'authenticationMode') }).Count -gt 0) { $null }
                else { $false }
            })

        $fido = & $cfg 'Fido2'
        $facts.fido2Enabled = & $enabled $fido
        # AU-003 and AU-016: passkeys on and naming whom they are for (21839, 21889).
        $facts.fido2Targeted = & $enabledForSomeone $fido
        $facts.fido2KeyRestrictionsEnforced = $(if ($fido) { Get-PostureFlag $fido 'keyRestrictions.isEnforced' } else { $false })
        $facts.fido2AttestationEnforced = $(if ($fido) { Get-PostureFlag $fido 'isAttestationEnforced' } else { $false })
        # AU-011 judges attestation only where passkeys are on; with them off there is nothing to attest, and that is AU-003's finding.
        if (-not $facts.fido2Enabled) { $notEvaluated['AU-011'] = 'Passkeys are not enabled, so there is no attestation to enforce. AU-003 comes first.' }
        elseif ($null -eq (& $v $fido 'isAttestationEnforced')) { $notEvaluated['AU-011'] = 'The authentication methods policy did not say whether passkey attestation is enforced.' }
        # AU-012 and AU-013: people can add a passkey themselves, and only the keys the organisation chose. A list of
        # keys is the AAGUIDs under key restrictions; how many are named is kept, never which.
        # Strict: the text "false", or an object, is not read as allowed (ConvertTo-PostureBool); neither true nor false is no answer.
        $facts.fido2SelfService = ConvertTo-PostureBool (& $v $fido 'isSelfServiceRegistrationAllowed')
        $facts.fido2RestrictedKeys = @(& $v $fido 'keyRestrictions.aaGuids' | Where-Object { $_ }).Count
        # Whether the list names the keys allowed or the keys refused (enforcementType allow or block). A list of keys
        # refused lets every other key in, so AU-013 asks for allow. Not said is unknown, never block.
        $facts.fido2KeyRestrictionType = $(if ($fido) { Get-PostureText $fido 'keyRestrictions.enforcementType' })
        if (-not $facts.fido2Enabled) { foreach ($id in 'AU-012', 'AU-013') { $notEvaluated[$id] = 'Passkeys are not enabled, so there is nothing to set here yet. AU-003 comes first.' } }
        else {
            $selfSaid = & $v $fido 'isSelfServiceRegistrationAllowed'
            if ($null -eq $selfSaid) { $notEvaluated['AU-012'] = 'The authentication methods policy did not say whether people may add a passkey themselves.' }
            elseif ($null -eq $facts.fido2SelfService) { $notEvaluated['AU-012'] = "The authentication methods policy gave '$selfSaid' for whether people may add a passkey themselves, which is neither true nor false." }
            if ($null -eq (& $v $fido 'keyRestrictions')) { $notEvaluated['AU-013'] = 'The authentication methods policy did not carry the passkey key restrictions.' }
            elseif ($facts.fido2KeyRestrictionsEnforced -eq $true -and $null -eq $facts.fido2KeyRestrictionType) { $notEvaluated['AU-013'] = "The passkey key restrictions are enforced, but the policy does not say whether the keys named are allowed or refused. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)), or check Restrict specific keys in Passkey (FIDO2), Configure." }
        }
        # AU-014: the six-digit code in Microsoft Authenticator. The setting is absent from older answers of the API.
        $otp = & $v $auth 'isSoftwareOathEnabled'
        if (-not $facts.authenticatorEnabled) { $notEvaluated['AU-014'] = 'Microsoft Authenticator is not enabled, so its one-time codes are not in use.' }
        elseif ($null -eq $otp) { $notEvaluated['AU-014'] = 'The authentication methods policy did not say whether Microsoft Authenticator one-time codes are allowed.' }
        elseif ($null -eq (ConvertTo-PostureBool $otp)) { $notEvaluated['AU-014'] = "The authentication methods policy gave '$otp' for whether Microsoft Authenticator one-time codes are allowed, which is neither true nor false." }
        else { $facts.authenticatorOtpAllowed = ConvertTo-PostureBool $otp }

        # AU-004. Microsoft documents three states (premigration, migrationInProgress, migrationComplete) and no
        # meaning for an empty one, before or after the legacy policies stopped managing methods on 30 September 2025
        # (authenticationMethodsPolicy resource and "Manage authentication methods", read 2026-11-29). So an empty
        # state is no answer, and the reason says what Microsoft sent, not that the run is old.
        $facts.policyMigrationState = Get-PostureText $policy 'policyMigrationState'
        if (-not $facts.policyMigrationState) {
            $facts.policyMigrationState = $null
            $after = 'so whether the legacy MFA and SSPR policies still apply is not known. Check Manage migration in the authentication methods policy in the Entra admin center.'
            $notEvaluated['AU-004'] = $(if (Test-PostureValuePresent $policy 'policyMigrationState') { "Microsoft returned the migration state of the authentication methods policy empty, and documents no meaning for that, $after" } else { "Microsoft's answer for the authentication methods policy has no migration state, $after" })
        }

        $tap = & $cfg 'TemporaryAccessPass'
        $facts.tapEnabled = & $enabled $tap
        $facts.tapOneTimeDefault = $(if ($tap) { Get-PostureFlag $tap 'isUsableOnce' } else { $false })

        $facts.methodsEnabled = (@($configs | Where-Object { (& $v $_ 'state') -eq 'enabled' } | ForEach-Object { & $v $_ 'id' }) -join ', ')
    }

    # AU-017: every group a method names still exists, as Maester's MT.1067 asks. Maester reads the include targets of
    # every method in the beta policy, on or off, takes each id that is a GUID (all_users is not) and fails on a group
    # it cannot read. The collector keeps those targets from the beta answer (MethodTargets); a run made before that has
    # only the v1.0 policy, which leaves out the methods only beta lists, so there a missing group still fails and
    # finding none is no answer. A group missing from 07-groups read whole is one that no longer exists; a list read in
    # part leaves the check with no answer (the engine, from the journal). Maester also fails a group it is refused,
    # which a reader with Directory.Read.All is not (verify). A resumed run can keep the groups read up to a day
    # earlier and read the policy again, so a group made and targeted in between shows as missing until the next full
    # collection; the detail says so (verify how often a resume does that).
    # Maester looks every GUID up as a group, whatever its target type, so a target that is not a group is looked up
    # too and fails when it is not in 07-groups, said as "no such group or user". Whether Entra ever returns a user
    # target in the authentication methods policy is not known (verify).
    $targetRows = $null; $targetSource = $null; $targetsUnknown = $null
    if ($policyBeta -is [System.Collections.IDictionary] -and $policyBeta.Contains('MethodTargets')) {
        $targetSource = 'beta'
        # Resolved, not through Get-PostureValue, which hands an empty list back as nothing: [] names no group, null is no answer.
        if ($null -eq (Resolve-PostureValuePath -Object $policyBeta -Path 'MethodTargets').value) { $targetsUnknown = "02-auth-system-preferred.json holds the method targets empty (null), so which groups the methods name is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        # A null row is kept: it is one that does not say its group.
        else { $targetRows = @(& $v $policyBeta 'MethodTargets') }
    }
    elseif ($null -ne $policy) {
        # Resolved, so a null in the list is a method that does not say whom it names, and a list not there is no method.
        $targetRows = @(foreach ($m in (Resolve-PostureValuePath -Object $policy -Path 'authenticationMethodConfigurations').value) {
                # As the collector writes the beta policy: a method whose targets were not sent, or sent null, is a row without an id, and so is a null target.
                if (-not (Test-PostureRowValue $m 'includeTargets')) { [ordered]@{ Method = [string](& $v $m 'id') }; continue }
                foreach ($target in @(& $v $m 'includeTargets')) { [ordered]@{ Method = [string](& $v $m 'id'); Id = [string](& $v $target 'id'); TargetType = [string](& $v $target 'targetType') } }
            })
        $targetSource = 'v1.0'
    }
    if ($targetsUnknown) { $notEvaluated['AU-017'] = $targetsUnknown }
    elseif ($null -eq $targetRows) { $notEvaluated['AU-017'] = 'The authentication methods policy was not collected (02-auth-system-preferred.json, 02-authentication-methods-policy.json).' }
    else {
        # An empty id is no id: the v1.0 rows above carry one for a target the policy gave none. A row without one could
        # name a deleted group, so nothing missing among the others is no answer; a group known to be missing fails.
        $unsaidSay = 'A method in the authentication methods policy, or one of its targets, does not say which group it names'
        # The Password method has no include targets: Microsoft documents passwordAuthenticationMethodConfiguration
        # (Graph beta, read 2026-12-10) with excludeTargets alone, applying tenant-wide, and Graph sends it so (a live
        # tenant, 2026-12-10). Its row, the method alone with no Id, names no group. One that carries an Id is read
        # like any other.
        $targetRows = @($targetRows | Where-Object { -not ($null -ne $_ -and [string](& $v $_ 'Method') -eq 'Password' -and -not (Test-PostureRowPresent @($_) 'Id')) })
        $saidRows = @($targetRows | Where-Object { (Test-PostureRowValue @($_) 'Id') -and [string](& $v $_ 'Id') -ne '' })
        $unsaid = @($targetRows).Count -gt $saidRows.Count
        # Collecting again helps only a run that has the v1.0 policy alone: a new run reads the beta one. Graph sends
        # the beta policy the same way again.
        $unsaidNext = $(if ($targetSource -eq 'v1.0') { "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } else { 'Graph sent it so; check the targets of each method in the Entra admin center (Authentication methods, Policies).' })
        $named = [ordered]@{}; $notGroup = @{}
        foreach ($row in $saidRows) {
            $gid = [string](& $v $row 'Id')
            if ($gid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { continue }
            if (-not $named.Contains($gid)) { $named[$gid] = [System.Collections.Generic.List[string]]::new() }
            $method = $(if (Test-PostureRowValue $row 'Method') { [string](& $v $row 'Method') } else { 'a method that does not say its name' })
            if (-not $named[$gid].Contains($method)) { $named[$gid].Add($method) }
            if ([string](& $v $row 'TargetType') -ne 'group') { $notGroup[$gid] = $true }
        }
        $groupIds = @($named.get_Keys())
        $found = $(if ($groupIds.Count -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '07-groups' -Key 'Id' -Value $groupIds } else { @{} })
        if ($null -eq $found) { $notEvaluated['AU-017'] = '07-groups was not collected (the Entra collector), so the groups the authentication methods name cannot be looked up.' }
        else {
            $gone = @($groupIds | Where-Object { -not $found.ContainsKey($_) })
            if ($gone.Count -eq 0 -and $unsaid) { $notEvaluated['AU-017'] = "$unsaidSay. $unsaidNext" }
            elseif ($gone.Count -eq 0 -and $targetSource -eq 'v1.0') {
                $notEvaluated['AU-017'] = "Every group the v1.0 authentication methods policy names exists, but that policy leaves out the methods only the beta policy lists. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            }
            else {
                if ($unsaid) { $notes['AU-017'] = "$unsaidSay, so another group may be missing too. $unsaidNext" }
                $facts.authMethodGroupsMissing = $gone.Count
                $affected.authMethodGroupsMissing = @($gone | ForEach-Object { [ordered]@{ name = $_; detail = "named by $(@($named[$_]) -join ', ') in the authentication methods policy; no such $(if ($notGroup.ContainsKey($_)) { 'group or user' } else { 'group' }) in the directory. A group created after the groups were read can show here until the next full collection." } })
            }
        }
    }

    $summary = & $load '05-auth-registration-summary'
    if ($null -eq $summary) { foreach ($id in 'AU-006', 'AU-007') { $notEvaluated[$id] = '05-auth-registration-summary.json was not collected (needs AuditLog.Read.All and UserAuthenticationMethod.Read.All).' } }
    else {
        $facts.mfaRegisteredPct = Get-PostureNumber $summary 'MfaRegisteredPct'
        # A summary from before 0.4.1 rounded the share to the nearest tenth, so in a tenant of 2,000 members or more a
        # 100 can hide people without MFA. It carries no count of who is registered; one that does was rounded down.
        $mfaMembers = Get-PostureNumber $summary 'TotalMembers'
        if ($facts.mfaRegisteredPct -eq 100 -and $mfaMembers -ge 2000 -and -not (Test-PostureRowValue $summary 'MfaRegistered')) {
            $facts.mfaRegisteredPct = $null
            $notEvaluated['AU-006'] = "05-auth-registration-summary.json was collected before TenantKeep stopped rounding the share up, so 100 per cent of $mfaMembers members may leave out a few. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
        }
        $facts.passwordlessCapablePct = Get-PostureNumber $summary 'PasswordlessCapablePct'
        $facts.ssprRegisteredPct = Get-PostureNumber $summary 'SsprRegisteredPct'
        $facts.totalMembers = Get-PostureNumber $summary 'TotalMembers'
        $facts.usersWithSms = Get-PostureNumber $summary 'UsersWithSms'
    }

    # The administrators' rows: the admin-only file the collector writes, or for a run made before it the same
    # rows read out of the full report a row at a time (Get-PostureAdminRow).
    $reg = Get-PostureAdminRow -Folder $Evidence -List Registration
    if ($null -eq $reg) { $notEvaluated['AU-008'] = '05-auth-registration.json was not collected.' }
    else {
        # Everyone who holds a role: directly, as eligible, or through a group (04-role-holders). Graph's own flag
        # as well, which covers a folder without the role files.
        $holders = Get-PostureRoleHolder -Folder $Evidence
        $adminUpns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($u in $holders.upns) { $null = $adminUpns.Add($u) }
        foreach ($r in @($reg | Where-Object { $_ -and (Get-PostureValue $_ 'IsAdmin') -eq $true })) { $null = $adminUpns.Add([string](Get-PostureValue $r 'UserPrincipalName')) }
        $phishing = $script:PostureDeviceBoundMethods
        # An administrator whose row does not say what is registered (empty when nothing is) is not known to lack a
        # phishing-resistant method; a row that does not say who it is, or whether it is an admin, could be anyone.
        $adminRows = @($reg | Where-Object { $_ -and $adminUpns.Contains([string](Get-PostureValue $_ 'UserPrincipalName')) })
        $regUnknown = @($adminRows | Where-Object { -not (Test-PostureValuePresent $_ 'MethodsRegistered') }).Count + @($reg | Where-Object { $_ -and -not (Test-PostureRowValue $_ 'UserPrincipalName', 'IsAdmin') }).Count
        $without = @($adminRows | Where-Object { Test-PostureValuePresent $_ 'MethodsRegistered' } | Where-Object {
                $methods = @(([string](Get-PostureValue $_ 'MethodsRegistered')) -split ';' | Where-Object { $_ })
                @($methods | Where-Object { $_ -in $phishing }).Count -eq 0
            })
        $facts.admins = $adminUpns.Count
        $facts.adminsWithoutPhishingResistant = $without.Count
        $affected.adminsWithoutPhishingResistant = @($without | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'UserPrincipalName'); detail = "registered: $(if ((Get-PostureValue $_ 'MethodsRegistered')) { (Get-PostureValue $_ 'MethodsRegistered') } else { 'nothing' })" } })
        # A group that holds a role and was not opened: its people are administrators nobody looked at.
        $gap = Get-PostureRoleHolderGap -Holder $holders
        # Without the role files the administrators are only those Graph's own flag names, and an administrator who
        # is eligible or holds a role through a group carries no flag (verify on a tenant with PIM). A role file
        # read in part (its step wrote it and then failed) leaves out whoever was not read.
        $roleFiles = '04-role-assignments-active', '04-role-assignments-pim-eligible', '04-role-holders', '04-role-holders-summary'
        $rolePart = @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -in $roleFiles } | ForEach-Object { "$([string]$_.name).json" })
        # An administrator the report has no row for, such as a new account (the report runs up to 36 hours behind,
        # howto-authentication-methods-activity, updated 2026-11-17), is not known to have a method. The report lists no
        # disabled account (same page), so one known to be off is left out by name.
        $rowUpns = [System.Collections.Generic.HashSet[string]]::new([string[]]@($reg | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'UserPrincipalName') }), [System.StringComparer]::OrdinalIgnoreCase)
        $off = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $adminUsers = Get-PostureAdminRow -Folder $Evidence -List Users
        foreach ($u in @($adminUsers | Where-Object { $_ -and (Get-PostureValue $_ 'AccountEnabled') -eq $false })) { $null = $off.Add([string](Get-PostureValue $u 'UserPrincipalName')) }
        foreach ($person in $holders.people.get_Values()) { if ($person.enabled -eq $false) { $null = $off.Add([string]$person.upn) } }
        $rowless = @($adminUpns | Where-Object { $_ -and -not $rowUpns.Contains($_) } | Sort-Object)
        $rowlessOff = @($rowless | Where-Object { $off.Contains($_) }); $rowless = @($rowless | Where-Object { -not $off.Contains($_) })
        $some = { param([string[]] $List) "$(@($List | Select-Object -First 5) -join ', ')$(if ($List.Count -gt 5) { " and $($List.Count - 5) more" })" }
        $gap = @(
            $gap
            $(if ($rowless.Count -gt 0) { "$(Format-PostureCount $rowless.Count 'administrator has' 'administrators have') no row in the registration report ($(& $some $rowless))" })
            # Without the role files the gap below says so already.
            $(if ($holders.available) { Get-PostureEligibleGap -Evidence $Evidence -OrgProfile $OrgProfile })
            $(if (-not $holders.available) { 'the role assignments were not collected (04-role-assignments-active.json, 04-role-holders.json), so only the administrators Graph flags in the registration report are known' })
            $(if ($rolePart.Count -gt 0) { "$($rolePart -join ', ') $(if ($rolePart.Count -eq 1) { 'was' } else { 'were' }) read in part" })
        ) | Where-Object { $_ }
        $gap = $(if (@($gap).Count -gt 0) { @($gap) -join '; ' } else { $null })
        if ($regUnknown -gt 0) { $gap = @(@($gap) + @("$(Format-PostureCount $regUnknown 'administrator row of the registration report does not say who it is' 'administrator rows of the registration report do not say who they are') or what is registered") | Where-Object { $_ }) -join '; ' }
        $offNote = $(if ($rowlessOff.Count -gt 0) { "Left out as disabled, which the registration report does not list: $(& $some $rowlessOff)." })
        if ($gap -and $without.Count -gt 0) { $notes['AU-008'] = "Judged on the $($adminUpns.Count) administrators that were read; $gap." }
        elseif ($gap) { $notEvaluated['AU-008'] = "No administrator without a phishing-resistant method among the $($adminUpns.Count) that were read, but $gap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        if ($offNote -and -not $notEvaluated.Contains('AU-008')) { $notes['AU-008'] = (@([string]$notes['AU-008'], $offNote) | Where-Object { $_ }) -join ' ' }
    }

    $perUser = & $load '05-per-user-mfa-summary'
    if ($null -eq $perUser) { $notEvaluated['AU-009'] = '05-per-user-mfa-summary.json was not collected (skipped with -SkipPerUserMfa, or UserAuthenticationMethod.Read.All missing).' }
    elseif (-not (Test-PostureRowValue $perUser 'Users', 'Errors')) { $notEvaluated['AU-009'] = '05-per-user-mfa-summary.json does not say how many accounts were read, or how many reads failed.' }
    elseif ([int](& $v $perUser 'Users') -gt 0 -and [int](& $v $perUser 'Errors') -ge [int](& $v $perUser 'Users')) {
        $notEvaluated['AU-009'] = "Every per-user MFA read failed ($(& $v $perUser 'FirstError')); the state is unknown."
    }
    else {
        $facts.perUserMfaEnforced = Get-PostureNumber $perUser 'Enforced'
        $facts.perUserMfaEnabled = Get-PostureNumber $perUser 'Enabled'
        $facts.perUserMfaReadErrors = Get-PostureNumber $perUser 'Errors'
        # A read that failed is an account whose state is unknown: one found on per-user MFA is a finding all the same,
        # none found is no answer.
        if ($facts.perUserMfaReadErrors -gt 0) {
            $failed = "$($facts.perUserMfaReadErrors) of the $(& $v $perUser 'Users') per-user MFA reads failed ($(& $v $perUser 'FirstError'))"
            if (($facts.perUserMfaEnforced + $facts.perUserMfaEnabled) -gt 0) { $notes['AU-009'] = "Judged on the accounts that were read; $failed." }
            elseif ($null -ne $facts.perUserMfaEnforced -and $null -ne $facts.perUserMfaEnabled) { $notEvaluated['AU-009'] = "No account on per-user MFA among those that were read, but $failed. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        # Above 5,000 members the read is a sample: every administrator and 1,000 members at random. The answer
        # says so, either way.
        if ([string](& $v $perUser 'Mode') -eq 'sample') {
            $read = [int](& $v $perUser 'Users'); $all = [int](& $v $perUser 'Members'); $with = $facts.perUserMfaEnforced + $facts.perUserMfaEnabled
            $admins = & $v $perUser 'SampledAdmins'
            $who = $(if ($null -ne $admins) { "every administrator ($([int]$admins)) and $([int](& $v $perUser 'SampledMembers')) other members at random" } else { 'every administrator and 1,000 other members at random' })
            $sampleNote = $(if ($with -gt 0) { "$with of the $read accounts sampled have per-user MFA; the tenant has $all members, and the sample is $who. Collect with -FullPerUserMfa to list every account." }
                else { "None of the $read accounts sampled has per-user MFA; the tenant has $all members, and the sample is $who. With none in 1,000 the rate is under 0.3 percent (95 percent confidence)." })
            $notes['AU-009'] = (@([string]$notes['AU-009'], $sampleNote) | Where-Object { $_ }) -join ' '
        }
        # The accounts behind those counts, a row at a time: the first 500 are kept for the report.
        $perUserList = [System.Collections.Generic.List[object]]::new(); $perUserCount = @{ n = 0 }
        $null = Read-PostureEvidenceRow -Folder $Evidence -Name '05-per-user-mfa' -OnRow {
            param($row)
            $state = [string](& $v $row 'PerUserMfaState')
            if ($state -notin @('enforced', 'enabled')) { return }
            $perUserCount.n++
            if ($perUserList.Count -lt 500) { $perUserList.Add([ordered]@{ name = [string](& $v $row 'UserPrincipalName'); detail = "per-user MFA $state" }) }
        }
        $affected.perUserMfaEnforced = @($perUserList); $affectedCounts.perUserMfaEnforced = $perUserCount.n
    }

    # A threshold that picks a reading, set to one the provider does not know, leaves its check with no answer.
    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'AU-001' = @{ name = 'weakMethodsScope'; values = 'allUsers', 'any' } }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; notes = $notes; evidence = @('02-authentication-methods-policy.json', '05-auth-registration.json', '05-auth-registration-summary.json') }
}
