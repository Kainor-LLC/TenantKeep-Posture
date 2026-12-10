# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureOperationsFact {
    <#
    .SYNOPSIS
        Fact provider for the operations domain (spec 4.9 and the scores of 4.12): SIEM and backup decisions, the
        break-glass test and Message Center owner from the profile's operations answers, Secure Score against
        Microsoft's comparative average, and the expiry calendar built from the evidence already collected.
    .DESCRIPTION
        The expiry calendar gathers everything with a date: application credentials (10-app-registrations), SAML
        signing certificates (10-service-principals), the Apple push certificate, VPP tokens and ADE tokens
        (09-apple-*), trial subscriptions and subscriptions in their grace period (01-subscriptions). Thresholds
        read: expiryWarningDays, breakGlassTestMaxDays, maxSecureScoreDropPoints. Profile read: thirdParty.siem, thirdParty.backup,
        operations.breakGlassTestedUtc, operations.messageCenterOwner. Entra Connect Health comes from the Azure collector's file.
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
    $t = @{ expiryWarningDays = 30; breakGlassTestMaxDays = 90; maxSecureScoreDropPoints = 5; messageCenterWarningDays = 30 }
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
    # Checks judged on part of the data: the engine turns a pass into no answer and puts a note on a fail.
    $partial = @{}

    # Answers from the profile (the questionnaire half: nothing in the tenant says who owns the Message Center).
    $present = [bool]$OrgProfile['present']
    $third = $(if ($OrgProfile.Contains('thirdParty') -and $OrgProfile['thirdParty']) { $OrgProfile['thirdParty'] } else { @{} })
    $ops = $(if ($OrgProfile.Contains('operations') -and $OrgProfile['operations']) { $OrgProfile['operations'] } else { @{} })
    $siem = Get-PostureSiemAnswer -OrgProfile $OrgProfile
    $backup = [string]$(if ($third.Contains('backup')) { $third['backup'] })
    $facts.siemVendor = $siem.name
    $facts.siemInPlace = $(switch ($siem.state) { 'none' { $false } 'unanswered' { $null } default { $true } })
    if ($siem.state -eq 'unanswered') { $notEvaluated['OP-001'] = 'The profile does not say whether a SIEM is in place. Answer thirdParty.siem with the product''s name, or none (New-PostureProfile).' }
    $facts.backupDecision = $backup
    $facts.backupDecisionRecorded = [bool]($backup -and $backup -ne 'none')
    $tested = ConvertTo-PostureUtcDateTime $(if ($ops.Contains('breakGlassTestedUtc')) { $ops['breakGlassTestedUtc'] })
    $facts.breakGlassTestedUtc = $(if ($tested) { $tested.ToString('o') } else { $null })
    # A test dated after today has not happened: neither a pass nor a fail. Days are compared, as Set-PostureAttestation
    # compares them, so a test of today with an hour still to come is of today.
    $testAhead = [bool]($tested -and [string]::CompareOrdinal($tested.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture), $AsOf.ToUniversalTime().ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)) -gt 0)
    $facts.breakGlassTestAgeDays = $(if ($tested -and -not $testAhead) { [Math]::Max(0, [int][Math]::Floor(($AsOf - $tested).TotalDays)) } else { $null })
    $facts.breakGlassTestedRecently = $(if ($testAhead) { $null } else { [bool]($tested -and $facts.breakGlassTestAgeDays -le [int]$t.breakGlassTestMaxDays) })
    if ($testAhead) { $notEvaluated['OP-003'] = "The profile dates the last break-glass test $($tested.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)), which is in the future. Record the day the accounts were last signed in with (New-PostureProfile -BreakGlassTestedUtc)." }
    $owner = [string]$(if ($ops.Contains('messageCenterOwner')) { $ops['messageCenterOwner'] })
    $facts.messageCenterOwner = $owner
    $facts.messageCenterOwnerNamed = [bool]$owner
    if (-not $present) { foreach ($id in 'OP-001', 'OP-002', 'OP-003', 'OP-004') { $notEvaluated[$id] = 'No profile: the operations answers (SIEM, backup, break-glass test, Message Center owner) come from New-PostureProfile.' } }

    # Microsoft 365 Backup (OP-008), read by the Azure collector: on, and protecting all three workloads.
    $mb = & $load 'az-11-m365-backup'
    if ($null -eq $mb) {
        # A run that tried and was refused with the permission in hand has nothing to grant; say that, not "grant".
        $backupRefused = @(Read-PostureRunFailure -Folder $Evidence | Where-Object { $_ -and [string]$_['step'] -eq 'Microsoft 365 Backup' -and [string]$_['cause'] -eq 'notReadable' }).Count -gt 0
        $notEvaluated['OP-008'] = $(if ($backupRefused) { 'Microsoft 365 Backup could not be read with this sign-in (Run Health says why). A backup product named in the profile covers this check.' } else { 'az-11-m365-backup.json was not collected (the Azure collector reads it; set the profile''s azure answer and grant BackupRestore-Configuration.Read.All).' })
    }
    else {
        # The service's status is behind a permission the module does not ask for. When it was not read it is unknown:
        # the policies alone fail the check when a workload has none, and the check has no answer when all three have.
        $backupStatus = [string](& $v $mb 'ServiceStatus')
        if ((& $v $mb 'Billed') -eq $false) {
            # Judged from the bill: Backup is paid for through Azure and no other way, and no subscription the run
            # read was billed for it. The verdict says what it rests on, and what it cannot see.
            $facts.m365BackupEnabled = $false
            $facts.m365BackupWorkloadsProtected = 0
            $subscriptionsRead = [int](& $v $mb 'SubscriptionsRead')
            $partial['OP-008'] = @{
                note     = "$(if ($subscriptionsRead -eq 1) { 'The one Azure subscription this run read was not billed' } else { "None of the $subscriptionsRead Azure subscriptions this run read was billed" }) for Microsoft 365 Backup in the last 30 days, and Backup is paid for no other way. A subscription the account cannot see is not counted."
                noAnswer = 'The Azure subscriptions this run read do not say whether Microsoft 365 Backup is on.'
            }
        }
        else {
            $facts.m365BackupEnabled = $(if ($backupStatus) { $backupStatus -eq 'enabled' } else { $null })
            $facts.m365BackupWorkloadsProtected = $(if (Test-PostureRowValue $mb 'SharePointPolicies', 'OneDrivePolicies', 'ExchangePolicies') { @('SharePointPolicies', 'OneDrivePolicies', 'ExchangePolicies' | Where-Object { [int](& $v $mb $_) -gt 0 }).Count } else { $null })
        }
    }

    # Secure Score against the comparative average (OP-005)
    $ss = & $load 'def-06-secure-score'
    if ($null -eq $ss -or (& $v $ss 'Present') -ne $true) { $notEvaluated['OP-005'] = 'def-06-secure-score.json was not collected (Invoke-PostureCollection -Collector Defender; needs SecurityEvents.Read.All).' }
    else {
        $facts.secureScore = Get-PostureNumber $ss 'CurrentScore'; $facts.secureScoreMax = Get-PostureNumber $ss 'MaxScore'
        $facts.secureScorePct = $(if ($null -ne $facts.secureScore -and $facts.secureScoreMax -gt 0) { [Math]::Round(100.0 * $facts.secureScore / $facts.secureScoreMax, 1) } else { $null })
        # An average that does not say what it averages could be the one asked for.
        $averages = @(& $rows (& $v $ss 'AverageComparativeScores'))
        $avg = @($averages | Where-Object { [string](Get-PostureValue $_ 'Basis') -eq 'AllTenants' } | Select-Object -First 1)
        $facts.secureScoreAllTenantsAverage = $(if ($avg.Count -gt 0) { Get-PostureNumber $avg[0] 'AverageScore' } else { $null })
        # Microsoft's comparative averages read as a percentage of the maximum (54.04 against a score of 1,033 of
        # 1,226 points on a live tenant), so the tenant's percentage is what compares (verify against Graph docs).
        $facts.secureScoreAtOrAboveAverage = $(if ($null -ne $facts.secureScoreAllTenantsAverage -and $null -ne $facts.secureScorePct) { $facts.secureScorePct -ge $facts.secureScoreAllTenantsAverage } else { $null })
        if ($null -eq $facts.secureScorePct) { $notEvaluated['OP-005'] = 'def-06-secure-score.json does not carry the score and its maximum.' }
        elseif ($null -eq $facts.secureScoreAllTenantsAverage -and -not (Test-PostureRowValue $averages 'Basis')) { $notEvaluated['OP-005'] = 'A comparative average in def-06-secure-score.json does not say what it averages.' }
        elseif ($null -eq $facts.secureScoreAllTenantsAverage) { $notEvaluated['OP-005'] = 'Secure Score carries no all-tenant comparative average.' }
    }

    # Secure Score over the days Microsoft keeps (OP-009): how far the score has fallen from its highest point in
    # that time, as a percentage of the maximum, since the maximum moves when Microsoft adds a control.
    $history = & $load 'def-06-secure-score-history'
    if ($null -eq $history) { $notEvaluated['OP-009'] = 'def-06-secure-score-history.json was not collected (Invoke-PostureCollection -Collector Defender; needs SecurityEvents.Read.All).' }
    else {
        # A day without its date, its score or a maximum above zero is not a score of zero: it is left out, and counted as unread.
        $days = @(& $rows $history | ForEach-Object { [ordered]@{ date = (ConvertTo-PostureUtcDateTime (& $v $_ 'Date')); score = (Get-PostureNumber $_ 'CurrentScore'); max = (Get-PostureNumber $_ 'MaxScore') } })
        $unread = @($days | Where-Object { $null -eq $_.date -or $null -eq $_.score -or $null -eq $_.max -or $_.max -le 0 })
        $points = @($days | Where-Object { $_ -notin $unread } | ForEach-Object { [ordered]@{ date = $_.date; pct = [Math]::Round(100.0 * $_.score / $_.max, 1) } } | Sort-Object { $_.date })
        $facts.secureScoreHistoryDays = $points.Count
        if ($points.Count -lt 7) { $notEvaluated['OP-009'] = "Secure Score has $(Format-PostureCount $points.Count 'day' 'days') of history in this run; a week is needed to say whether it has fallen." }
        else {
            $peak = @($points | Sort-Object { $_.pct } -Descending)[0]
            $facts.secureScorePeakPct = $peak.pct
            $facts.secureScorePeakDate = $peak.date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
            $facts.secureScoreDropPoints = [Math]::Round([Math]::Max(0, $peak.pct - $points[-1].pct), 1)
            $facts.secureScoreHistory = @($points | ForEach-Object { [ordered]@{ label = $_.date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); value = $_.pct } })
            # Today's score is the newest day's, which a day with no date could be, and an unread day before it could have been the best: a fall that is
            # seen stands, and no fall seen is no answer.
            if (@($unread | Where-Object { $null -eq $_.date }).Count -gt 0) {
                $facts.secureScoreDropPoints = $null
                $notEvaluated['OP-009'] = 'A day of the history does not say its date, so which day is the newest is not known.'
            }
            elseif (@($unread | Where-Object { $_.date -gt $points[-1].date }).Count -gt 0) {
                $facts.secureScoreDropPoints = $null
                $notEvaluated['OP-009'] = 'The newest day of the Secure Score history does not say its score or a maximum above zero, so where the score is now is not known.'
            }
            elseif ($unread.Count -gt 0 -and $facts.secureScoreDropPoints -le [double]$t.maxSecureScoreDropPoints) {
                $notEvaluated['OP-009'] = "$($unread.Count) of the $($days.Count) days of Secure Score history $(if ($unread.Count -eq 1) { 'does' } else { 'do' }) not say the score or a maximum above zero, so the best day may not have been seen."
                $facts.secureScoreDropPoints = $null
            }
            elseif ($unread.Count -gt 0) {
                $dayGap = "$($days.Count - $unread.Count) of the $($days.Count) days of Secure Score history; the other $($unread.Count) $(if ($unread.Count -eq 1) { 'does' } else { 'do' }) not say the score or a maximum above zero"
                $partial['OP-009'] = @{ note = "Judged on $dayGap, so the fall may be larger."; noAnswer = "No answer yet: no fall was seen on $dayGap, so the best day may not have been seen." }
            }
        }
    }

    # Subscriptions (OP-010): one that is past its term is in a grace period (Warning), then suspended, then locked
    # out, and the features it pays for go with it. A subscription that was deleted is gone and is not counted.
    $subs = & $load '01-subscriptions'
    if ($null -eq $subs) { $notEvaluated['OP-010'] = '01-subscriptions.json was not collected (Invoke-PostureCollection -Collector Entra).' }
    else {
        $allSubs = @(& $rows $subs | Where-Object { [string](& $v $_ 'Status') -ne 'Deleted' })
        $pastTerm = @($allSubs | Where-Object { [string](& $v $_ 'Status') -in 'Warning', 'Suspended', 'LockedOut' })
        # A subscription that does not say its state could be past its term, and so could one in a state Microsoft does
        # not document for a subscription (Enabled, Warning, Suspended, Deleted, LockedOut).
        $oddStates = @(& $rows $subs | Where-Object { (Test-PostureRowValue @($_) 'Status') -and [string](& $v $_ 'Status') -notin 'Enabled', 'Warning', 'Suspended', 'Deleted', 'LockedOut' } | ForEach-Object { [string](& $v $_ 'Status') } | Sort-Object -Unique)
        $stated = (Test-PostureRowValue @(& $rows $subs) 'Status') -and $oddStates.Count -eq 0
        if ($oddStates.Count) { $notEvaluated['OP-010'] = "A subscription is in a state TenantKeep does not know ($($oddStates -join ', ')), which could be past its term." }
        $facts.subscriptions = $(if ($stated) { $allSubs.Count } else { $null })
        $facts.trialSubscriptions = $(if ($stated -and (Test-PostureRowValue $allSubs 'IsTrial')) { @($allSubs | Where-Object { (& $v $_ 'IsTrial') -eq $true -and [string](& $v $_ 'Status') -eq 'Enabled' }).Count } else { $null })
        $facts.subscriptionsPastTerm = $(if ($stated) { $pastTerm.Count } else { $null })
        $stateWords = @{ Warning = 'in its grace period'; Suspended = 'suspended'; LockedOut = 'locked out' }
        $affected.subscriptionsPastTerm = @($pastTerm | ForEach-Object {
                $next = ConvertTo-PostureUtcDateTime (& $v $_ 'NextLifecycleDateTime')
                [ordered]@{ name = [string](& $v $_ 'SkuPartNumber'); detail = "$($stateWords[[string](& $v $_ 'Status')]), $(Format-PostureCount ([int](& $v $_ 'TotalLicenses')) 'licence' 'licences')$(if ($next) { "; next change $($next.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" })" }
            })
    }

    # Expiry calendar (OP-006): everything with a date, soonest first.
    $calendar = [System.Collections.Generic.List[object]]::new()
    $add = { param([string] $Kind, [string] $Name, $When, [string] $Note = '') $d = ConvertTo-PostureUtcDateTime $When; if ($d) { $calendar.Add([ordered]@{ kind = $Kind; name = $Name; expiresUtc = $d.ToString('o'); days = [int][Math]::Floor(($d - $AsOf).TotalDays); note = $Note }) } }
    $sources = 0
    # The two lists with a row per application, a row at a time: each registration from its JSON, and the SAML
    # applications from the service principal summary the other domains share (Get-PostureServicePrincipalSummary).
    # An application runs on until its last credential lapses, so its date is the next one ahead (NextExpiry), or the day
    # the last one lapsed. A credential that lapsed long ago beside one that is valid is ID-010's, not the calendar's.
    # Evidence from before 0.4.1 has the earliest date only: it is the next one where none has lapsed, and where every one
    # has, the application stopped, on that day with one credential and on one not saved with more, which the row then says.
    # Otherwise the next date is not known.
    $apps = @{ unknown = 0 }
    if (Read-PostureEvidenceJsonRow -Folder $Evidence -Name '10-app-registrations' -OnRow {
            param($a)
            $name = [string](Get-PostureValue $a 'DisplayName'); $first = Get-PostureValue $a 'EarliestExpiry'
            $secrets = Get-PostureNumber $a 'Secrets'; $certs = Get-PostureNumber $a 'Certs'; $lapsed = Get-PostureNumber $a 'ExpiredCredentials'
            $held = $(if ($null -ne $secrets -and $null -ne $certs) { $secrets + $certs })
            $when = $null; $note = ''
            if ($held -eq 0) { return }
            if (Test-PostureValuePresent $a 'NextExpiry') { $when = Get-PostureValue $a 'NextExpiry'; if (-not $when) { $when = Get-PostureValue $a 'LatestExpiry' } }
            elseif ($null -ne $lapsed -and ($lapsed -eq 0 -or ($null -ne $held -and $lapsed -ge $held))) { $when = $first; if ($lapsed -gt 1) { $note = ', counted from the first of its credentials to lapse' } }
            if ($when) { & $add 'Application credential' $name $when $note } else { $apps.unknown++ }
        }) { $sources++ }
    $sps = Get-PostureServicePrincipalSummary -Evidence $Evidence
    if ($null -ne $sps) { $sources++; foreach ($s in @($sps.samlWithExpiry)) { & $add 'SAML signing certificate' ([string](Get-PostureValue $s 'DisplayName')) (Get-PostureValue $s 'SamlCertExpiry') } }
    $apns = & $load '09-apple-push-cert'
    if ($null -ne $apns) { $sources++; if ((& $v $apns 'Present') -eq $true) { & $add 'Apple push certificate' ([string](& $v $apns 'AppleIdentifier')) (& $v $apns 'ExpirationDateTime') } }
    $vpp = & $load '09-apple-vpp-tokens'
    if ($null -ne $vpp) { $sources++; foreach ($x in @(& $rows $vpp)) { & $add 'Apple VPP token' ([string](Get-PostureValue $x 'OrganizationName')) (Get-PostureValue $x 'ExpirationDateTime') } }
    $ade = & $load '09-apple-ade-tokens'
    if ($null -ne $ade) { $sources++; foreach ($x in @(& $rows $ade)) { & $add 'Apple ADE token' ([string](& $v $x 'TokenName')) (& $v $x 'TokenExpirationDateTime') } }
    # A trial ends on its date, and a subscription in its grace period is suspended on its date. A paid
    # subscription that is in good standing is not on the calendar: its date is its next renewal.
    if ($null -ne $subs) {
        $sources++
        foreach ($x in @(& $rows $subs)) {
            $status = [string](& $v $x 'Status')
            if ((& $v $x 'IsTrial') -eq $true -and $status -eq 'Enabled') { & $add 'Trial subscription' ([string](& $v $x 'SkuPartNumber')) (& $v $x 'NextLifecycleDateTime') }
            elseif ($status -eq 'Warning') { & $add 'Subscription in its grace period' ([string](& $v $x 'SkuPartNumber')) (& $v $x 'NextLifecycleDateTime') }
        }
    }
    # The token-signing certificate of each federated domain. One that could not be read is not a date that is
    # far off: the calendar is then everything else, and says so.
    $unreadDates = @()
    $federation = & $load '01-federation-settings'
    if ($null -ne $federation) {
        $sources++
        $unread = 0
        foreach ($x in @(& $rows $federation)) {
            $expires = & $v $x 'SigningCertificateExpiry'
            if ($expires) { & $add 'Federation signing certificate' ([string](& $v $x 'Domain')) $expires } else { $unread++ }
        }
        if ($unread -gt 0) { $unreadDates += "the signing certificate of $(Format-PostureCount $unread 'federated domain' 'federated domains') could not be read" }
    }
    if ($null -ne $sps -and $sps.samlExpiryUnknown -gt 0) { $unreadDates += "$(Format-PostureCount $sps.samlExpiryUnknown 'SAML application does not say when its' 'SAML applications do not say when their') signing certificate ends" }
    if ($apps.unknown -gt 0) { $unreadDates += "$(Format-PostureCount $apps.unknown 'application registration does not say when its' 'application registrations do not say when their') next credential ends" }
    if ($unreadDates.Count -gt 0) {
        $what = $unreadDates -join ', and '
        $partial['OP-006'] = @{
            note     = "$($what.Substring(0, 1).ToUpperInvariant())$($what.Substring(1)); the calendar is everything else, so at least this many are on it."
            noAnswer = "Nothing that was read is near its date, but $what."
        }
    }
    $sorted = @($calendar | Sort-Object { $_.days })
    $facts.expiryCalendarEntries = $sorted.Count
    $facts.expiryCalendarSources = $sources
    $soon = @($sorted | Where-Object { $_.days -le [int]$t.expiryWarningDays })
    $facts.expiringWithinWarning = $soon.Count
    $facts.expiryCalendar = @($sorted | Select-Object -First 50)
    $affected.expiringWithinWarning = @($soon | ForEach-Object { [ordered]@{ name = "$($_.kind): $($_.name)"; detail = $(if ($_.days -lt 0) { "expired $(Format-PostureCount (-$_.days) 'day' 'days') ago$($_.note)" } else { "expires in $(Format-PostureCount $_.days 'day' 'days')" }) } })
    if ($sources -eq 0) { $notEvaluated['OP-006'] = 'None of the expiry sources were collected (app registrations, service principals, Apple certificates and tokens, subscriptions, federation settings).' }

    # Message Center (OP-011): the posts with a date to act by that falls inside the warning window. Each is
    # Microsoft saying something changes on that day unless the organisation does something first.
    $posts = & $load '12-message-center'
    if ($null -eq $posts) { $notEvaluated['OP-011'] = '12-message-center.json was not collected (Invoke-PostureCollection -Collector Entra; needs ServiceMessage.Read.All).' }
    else {
        $due = @(& $rows $posts | ForEach-Object {
                $by = ConvertTo-PostureUtcDateTime (& $v $_ 'ActionRequiredByDateTime')
                if ($by) { $days = [int][Math]::Floor(($by - $AsOf).TotalDays); if ($days -ge 0 -and $days -le [int]$t.messageCenterWarningDays) { [ordered]@{ name = "$([string](& $v $_ 'Id')): $([string](& $v $_ 'Title'))"; detail = "act by $($by.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)), in $(Format-PostureCount $days 'day' 'days')$(if ([string](& $v $_ 'Services')) { "; $(([string](& $v $_ 'Services')) -replace ';', ', ')" })"; days = $days } } }
            } | Sort-Object { $_.days })
        # A post with no date to act by asks for nothing by a day: Graph leaves actionRequiredByDateTime empty then.
        # A post that does not carry the property at all cannot say.
        $facts.messageCenterActionsDue = $(if (Test-PostureRowPresent @(& $rows $posts) 'ActionRequiredByDateTime') { $due.Count } else { $null })
        $affected.messageCenterActionsDue = @($due | ForEach-Object { [ordered]@{ name = $_.name; detail = $_.detail } })
    }

    # Service health: what Microsoft had open when the run was made. Reported, never judged: it is not the tenant's posture.
    $health = & $load '12-service-health'
    if ($null -ne $health) {
        $facts.serviceIncidentsOpen = @(& $rows $health | Where-Object { [string](& $v $_ 'Classification') -eq 'incident' }).Count
        $facts.serviceAdvisoriesOpen = @(& $rows $health | Where-Object { [string](& $v $_ 'Classification') -ne 'incident' }).Count
    }

    # Entra Connect Health (OP-007) from the Azure collector. (verify) the service fields
    $health = & $load 'az-08-entra-connect-health'
    if ($null -eq $health) { $notEvaluated['OP-007'] = 'az-08-entra-connect-health.json was not collected (Invoke-PostureCollection -Collector Azure).' }
    else {
        $services = @(& $rows $health)
        $facts.entraConnectHealthServices = $services.Count
        # The collector writes ActiveAlerts empty for a service whose alerts it found none of; not there is unknown.
        $facts.entraConnectHealthActiveAlerts = $(if (Test-PostureRowPresent $services 'ActiveAlerts') { [int](@($services | ForEach-Object { [int]$(if ($null -ne (Get-PostureValue $_ 'ActiveAlerts')) { (Get-PostureValue $_ 'ActiveAlerts') } else { 0 }) }) | Measure-Object -Sum).Sum } else { $null })
        $facts.entraConnectHealthEnabled = $services.Count -gt 0
    }

    return @{ available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; partial = $partial; evidence = @('10-app-registrations.json', 'def-06-secure-score.json', 'def-06-secure-score-history.json', '01-subscriptions.json', '12-message-center.json') }
}
