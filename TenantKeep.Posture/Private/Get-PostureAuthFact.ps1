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
        Files read: 02-authentication-methods-policy, 05-auth-registration, 05-auth-registration-summary,
        04-role-assignments-active. Thresholds read: minMfaRegisteredPct, minPasswordlessCapablePct, weakMethodsScope.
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
    # A target there and empty is a setting that names nobody in particular, which is not held against it; a target
    # not there at all is a file that cannot say who the setting covers.
    $rsaTargetKnown = $true
    if ($policyBeta -is [System.Collections.IDictionary] -and $policyBeta.Contains('ReportSuspiciousActivityState')) { $rsaState = [string](& $v $policyBeta 'ReportSuspiciousActivityState'); $rsaTarget = & $v $policyBeta 'ReportSuspiciousActivityTarget'; $rsaTargetKnown = Test-PostureValuePresent $policyBeta 'ReportSuspiciousActivityTarget' }
    if (-not $rsaState -and $null -ne $policyV1) { $rsaState = [string](& $v $policyV1 'reportSuspiciousActivitySettings.state'); $rsaTarget = & $v $policyV1 'reportSuspiciousActivitySettings.includeTarget.id'; $rsaTargetKnown = $true }
    if (-not $rsaState) {
        $notEvaluated['AU-010'] = $(if ($null -eq $policyV1 -and $null -eq $policyBeta) { '02-authentication-methods-policy.json was not collected.' } else { 'The authentication methods policy was collected before TenantKeep read Report suspicious activity. Collect Entra again (Resume-PostureRun -Collector Entra).' })
    }
    else {
        $facts.reportSuspiciousActivityState = $rsaState
        $facts.reportSuspiciousActivityOn = $(if ($rsaState -eq 'enabled' -and -not $rsaTargetKnown) { $null } else { [bool]($rsaState -eq 'enabled' -and ($null -eq $rsaTarget -or [string]$rsaTarget -eq 'all_users')) })
    }

    $policy = & $load '02-authentication-methods-policy'
    if ($null -eq $policy) {
        foreach ($id in 'AU-001', 'AU-002', 'AU-003', 'AU-004', 'AU-005', 'AU-011') { $notEvaluated[$id] = '02-authentication-methods-policy.json was not collected.' }
    }
    elseif (@(& $v $policy 'authenticationMethodConfigurations' | Where-Object { $_ }).Count -eq 0) {
        # The policy always lists its methods. A file without them is not a tenant with every method off.
        foreach ($id in 'AU-001', 'AU-002', 'AU-003', 'AU-004', 'AU-005', 'AU-011') { $notEvaluated[$id] = '02-authentication-methods-policy.json lists no authentication methods, so the policy was not read whole. Collect Entra again (Resume-PostureRun -Collector Entra).' }
    }
    elseif (-not (Test-PostureRowValue @(& $v $policy 'authenticationMethodConfigurations' | Where-Object { $_ }) 'id', 'state')) {
        # A method that does not say which it is, or whether it is on, could be any of them.
        foreach ($id in 'AU-001', 'AU-002', 'AU-003', 'AU-004', 'AU-005', 'AU-011') { $notEvaluated[$id] = 'A method in 02-authentication-methods-policy.json does not say which it is or whether it is on. Collect Entra again (Resume-PostureRun -Collector Entra).' }
    }
    else {
        $configs = @(& $v $policy 'authenticationMethodConfigurations' | Where-Object { $_ })
        $cfg = { param([string] $Id) @($configs | Where-Object { [string](& $v $_ 'id') -eq $Id }) | Select-Object -First 1 }
        # On for everyone: on, and one of its targets is all users. A method that is on and does not say whom it
        # targets has no answer.
        $enabledForAll = {
            param($c)
            if (-not $c -or (& $v $c 'state') -ne 'enabled') { return $false }
            if (-not (Test-PostureRowValue $c 'includeTargets') -or -not (Test-PostureRowValue @(& $v $c 'includeTargets') 'id')) { return $null }
            return [bool](@(& $v $c 'includeTargets') | Where-Object { (& $v $_ 'id') -eq 'all_users' })
        }
        $enabled = { param($c) [bool]($c -and (& $v $c 'state') -eq 'enabled') }

        $sms = & $cfg 'Sms'; $voice = & $cfg 'Voice'
        $facts.smsEnabled = & $enabled $sms
        $facts.smsEnabledForAllUsers = & $enabledForAll $sms
        $facts.voiceEnabled = & $enabled $voice
        $facts.voiceEnabledForAllUsers = & $enabledForAll $voice
        # AU-001: the methods a phishing kit or a SIM swap gets past. thresholds.weakMethodsScope 'allUsers' (the
        # default) asks that SMS and voice are not on for everyone, so a group kept on them while it moves passes.
        # 'any' (CISA's baseline, MS.AAD.3.5) asks that SMS, voice and email one-time passcodes are off for everyone
        # and every group. There the policy has to list all three: one it leaves out is not known to be off.
        $email = & $cfg 'Email'
        $facts.emailOtpEnabled = & $enabled $email
        $facts.weakMethodsOff = $(if ([string]$t.weakMethodsScope -eq 'any') {
                if ($facts.smsEnabled -or $facts.voiceEnabled -or $facts.emailOtpEnabled) { $false } elseif ($null -eq $sms -or $null -eq $voice -or $null -eq $email) { $null } else { $true }
            }
            elseif ($facts.smsEnabledForAllUsers -eq $true -or $facts.voiceEnabledForAllUsers -eq $true) { $false }
            elseif ($null -eq $facts.smsEnabledForAllUsers -or $null -eq $facts.voiceEnabledForAllUsers) { $null }
            else { $true })

        $auth = & $cfg 'MicrosoftAuthenticator'
        $facts.authenticatorEnabled = & $enabled $auth
        # Shown to everyone: the setting is on and not scoped to a pilot group. A policy that names no target is not held against it.
        # A setting that does not say its state has no answer.
        $shownToAll = {
            param([string] $Setting)
            $state = & $v $auth "featureSettings.$Setting.state"
            if ($null -eq $state) { return $null }
            $target = & $v $auth "featureSettings.$Setting.includeTarget.id"
            [bool](($state -eq 'enabled') -and ($null -eq $target -or [string]$target -eq 'all_users'))
        }
        $facts.authenticatorAppInformation = $(if ($auth) { & $shownToAll 'displayAppInformationRequiredState' } else { $false })
        $facts.authenticatorLocationInformation = $(if ($auth) { & $shownToAll 'displayLocationInformationRequiredState' } else { $false })

        $fido = & $cfg 'Fido2'
        $facts.fido2Enabled = & $enabled $fido
        $facts.fido2KeyRestrictionsEnforced = $(if ($fido) { Get-PostureFlag $fido 'keyRestrictions.isEnforced' } else { $false })
        $facts.fido2AttestationEnforced = $(if ($fido) { Get-PostureFlag $fido 'isAttestationEnforced' } else { $false })
        # AU-011 judges attestation only where passkeys are on; with them off there is nothing to attest, and that is AU-003's finding.
        if (-not $facts.fido2Enabled) { $notEvaluated['AU-011'] = 'Passkeys are not enabled, so there is no attestation to enforce. AU-003 comes first.' }
        elseif ($null -eq (& $v $fido 'isAttestationEnforced')) { $notEvaluated['AU-011'] = 'The authentication methods policy did not say whether passkey attestation is enforced.' }
        # AU-012 and AU-013: people can add a passkey themselves, and only the keys the organisation chose. A list of
        # keys is the AAGUIDs under key restrictions; how many are named is kept, never which.
        $facts.fido2SelfService = $(if ($null -eq (& $v $fido 'isSelfServiceRegistrationAllowed')) { $null } else { [bool](& $v $fido 'isSelfServiceRegistrationAllowed') })
        $facts.fido2RestrictedKeys = @(& $v $fido 'keyRestrictions.aaGuids' | Where-Object { $_ }).Count
        # Whether the list names the keys allowed or the keys refused (enforcementType allow or block). A list of keys
        # refused lets every other key in, so AU-013 asks for allow. Not said is unknown, never block.
        $facts.fido2KeyRestrictionType = $(if ($fido) { Get-PostureText $fido 'keyRestrictions.enforcementType' })
        if (-not $facts.fido2Enabled) { foreach ($id in 'AU-012', 'AU-013') { $notEvaluated[$id] = 'Passkeys are not enabled, so there is nothing to set here yet. AU-003 comes first.' } }
        else {
            if ($null -eq $facts.fido2SelfService) { $notEvaluated['AU-012'] = 'The authentication methods policy did not say whether people may add a passkey themselves.' }
            if ($null -eq (& $v $fido 'keyRestrictions')) { $notEvaluated['AU-013'] = 'The authentication methods policy did not carry the passkey key restrictions.' }
            elseif ($facts.fido2KeyRestrictionsEnforced -eq $true -and $null -eq $facts.fido2KeyRestrictionType) { $notEvaluated['AU-013'] = 'The passkey key restrictions are enforced, but the policy does not say whether the keys named are allowed or refused. Collect Entra again (Resume-PostureRun -Collector Entra), or check Restrict specific keys in Passkey (FIDO2), Configure.' }
        }
        # AU-014: the six-digit code in Microsoft Authenticator. The setting is absent from older answers of the API.
        $otp = & $v $auth 'isSoftwareOathEnabled'
        if (-not $facts.authenticatorEnabled) { $notEvaluated['AU-014'] = 'Microsoft Authenticator is not enabled, so its one-time codes are not in use.' }
        elseif ($null -eq $otp) { $notEvaluated['AU-014'] = 'The authentication methods policy did not say whether Microsoft Authenticator one-time codes are allowed.' }
        else { $facts.authenticatorOtpAllowed = [bool]$otp }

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

    $summary = & $load '05-auth-registration-summary'
    if ($null -eq $summary) { foreach ($id in 'AU-006', 'AU-007') { $notEvaluated[$id] = '05-auth-registration-summary.json was not collected (needs AuditLog.Read.All and UserAuthenticationMethod.Read.All).' } }
    else {
        $facts.mfaRegisteredPct = Get-PostureNumber $summary 'MfaRegisteredPct'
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
        $gap = @(
            $gap
            $(if (-not $holders.available) { 'the role assignments were not collected (04-role-assignments-active.json, 04-role-holders.json), so only the administrators Graph flags in the registration report are known' })
            $(if ($rolePart.Count -gt 0) { "$($rolePart -join ', ') $(if ($rolePart.Count -eq 1) { 'was' } else { 'were' }) read in part" })
        ) | Where-Object { $_ }
        $gap = $(if (@($gap).Count -gt 0) { @($gap) -join '; ' } else { $null })
        if ($regUnknown -gt 0) { $gap = @(@($gap) + @("$regUnknown administrator row(s) of the registration report do not say who they are or what is registered") | Where-Object { $_ }) -join '; ' }
        if ($gap -and $without.Count -gt 0) { $notes['AU-008'] = "Judged on the $($adminUpns.Count) administrators that were read; $gap." }
        elseif ($gap) { $notEvaluated['AU-008'] = "No administrator without a phishing-resistant method among the $($adminUpns.Count) that were read, but $gap. Collect Entra again (Resume-PostureRun -Collector Entra)." }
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
        # Above 5,000 members the read is a sample: every administrator and 1,000 members at random. The answer
        # says so, either way.
        if ([string](& $v $perUser 'Mode') -eq 'sample') {
            $read = [int](& $v $perUser 'Users'); $all = [int](& $v $perUser 'Members'); $with = $facts.perUserMfaEnforced + $facts.perUserMfaEnabled
            $admins = & $v $perUser 'SampledAdmins'
            $who = $(if ($null -ne $admins) { "every administrator ($([int]$admins)) and $([int](& $v $perUser 'SampledMembers')) other members at random" } else { 'every administrator and 1,000 other members at random' })
            $notes['AU-009'] = $(if ($with -gt 0) { "$with of the $read accounts sampled have per-user MFA; the tenant has $all members, and the sample is $who. Collect with -FullPerUserMfa to list every account." }
                else { "None of the $read accounts sampled has per-user MFA; the tenant has $all members, and the sample is $who. With none in 1,000 the rate is under 0.3 percent (95 percent confidence)." })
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
