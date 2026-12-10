# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureBriefFact {
    <#
    .SYNOPSIS
        What ai-brief.md says beyond the report model: how each prerequisite of the plan's work stands (held, missing
        or not known, with the evidence), how each answer of the profile stands (given, empty, at odds with the
        evidence), and the size of the tenant in counts.
    .DESCRIPTION
        Two parts. facts holds the module's own words, licence names and numbers, and no name from the tenant
        (ConvertTo-PostureRedactedReport leaves it as it is). answers holds what the customer wrote in the profile,
        which it redacts.

        A prerequisite counts when a check it is for fails or has no answer. A licence is held when the subscriptions
        hold any one of its tokens, missing when every subscription says its service plans and none brings one, and
        not known when the subscriptions were not read, were read in part, or one of them does not say (one whose
        list of plans is empty says nothing). A role is held when an enabled account holds it, can activate it or has
        it through a group; a group whose members were not read, a disabled account or an application is no holder,
        and not finding one is no answer, since Azure's roles are not in the role assignments. A subscription and Sentinel are held when the Azure read listed one.
        A profile's azure: none is not taken as an answer, since it is also the profile's default: with no subscription
        listed, the subscription is to confirm and marked profileSaysNone, for the brief to ask whether that none is
        right. Everything else is for the customer to say. An answer whose value is also the one New-PostureProfile
        writes when nobody answers is marked asDefault: the profile does not record whether anyone answered.

        A value the evidence does not hold is $null, which the brief writes as not known. Files left from an earlier
        attempt, or read in part, are not counted.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $OrgProfile,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Report
    )

    $ErrorActionPreference = 'Stop'
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $spoiled = @(@(Get-PostureStaleEvidence -Folder $Evidence) + @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name }))
    $load = {
        param([string] $Name)
        if ($Name -in $spoiled) { return $null }
        $parsed = Read-PostureEvidenceFile -Folder $Evidence -Name $Name
        if ($null -eq $parsed) { return $null }
        if ($parsed -is [array] -and $parsed.Count -eq 0) { return , @() }
        return $parsed
    }
    # A count a collector wrote: the number, or nothing when the file or the property is not there.
    $number = { param([string] $File, [string] $Property) $n = & $v (& $load $File) $Property; if ($null -eq $n -or "$n" -notmatch '^\d+$') { $null } else { [long]$n } }

    $check = @{}; foreach ($c in @($Catalog['checks'])) { $check[[string](& $v $c 'id')] = $c }
    # A check not applicable because the tenant does not hold its licence ("Requires ...") still waits on that licence:
    # it is open here, as one not evaluated is, so the plan says what the licence would bring.
    $status = @{}; foreach ($r in @($Report['results'])) { if ($r) { $status[[string]$r.id] = $(if ([string]$r.status -eq 'notApplicable' -and [string]$r.reason -match '^Requires ') { 'notEvaluated' } else { [string]$r.status }) } }
    $projects = @(Import-PostureProject -Catalog $Catalog)
    $projectOf = @{}; foreach ($p in $projects) { foreach ($c in @(& $v $p 'checks')) { $projectOf[[string]$c] = [string](& $v $p 'id') } }
    $projectName = @{}; foreach ($p in $projects) { $projectName[[string](& $v $p 'id')] = [string](& $v $p 'name') }
    $open = { param($Ids) @($Ids | ForEach-Object { [string]$_ } | Where-Object { $status[$_] -in 'fail', 'notEvaluated' }) }
    $projectsOf = { param($Ids) @($Ids | ForEach-Object { $projectOf[[string]$_] } | Where-Object { $_ } | Sort-Object -Unique -Culture '') }

    # Licences, by Test-PostureServicePlanHeld's rule: held needs an enabled subscription with licences in it that
    # lists a plan of the feature as set up. One that could bring it and does not say all that leaves it to confirm.
    $skuFile = '01-subscribed-skus'
    $listState = $(if ($skuFile -in @(Get-PostureStaleEvidence -Folder $Evidence)) { 'stale' } elseif ($skuFile -in $spoiled) { 'part' } else { 'whole' })
    $skus = & $load $skuFile
    $skuRows = @($skus | Where-Object { $_ })
    if ($listState -eq 'whole' -and $skuRows.Count -eq 0) { $listState = $(if ($null -ne $skus) { 'empty' } else { 'absent' }) }
    $data = Get-PostureLicensingData
    $bundleOf = @{}; foreach ($b in $data.bundles) { $bundleOf[[string](& $v $b 'sku')] = $b }
    $knownSku = Get-PostureKnownSku
    $named = { param([string] $Part, [bool] $Shared) if (-not $Part -or ($Shared -and -not $knownSku.Contains($Part))) { 'a subscription this report does not know' } else { $Part } }
    # The service plans that bring one of the wanted tokens' features, through a feature that includes or implies it too.
    $plansFor = {
        param([string[]] $Want)
        $ids = @($data.features.get_Values() | Where-Object { [string]$_.token -and [string]$_.token -in $Want } | ForEach-Object { [string]$_.id })
        do {
            $before = $ids.Count
            $ids = @($ids + @($data.features.get_Values() | Where-Object { $f = $_; @(@($f.includes) | Where-Object { $_ -in $ids }).Count } | ForEach-Object { [string]$_.id }) + @($data.features.get_Values() | Where-Object { [string]$_.id -in $ids -and $_.Contains('impliedBy') } | ForEach-Object { $_.impliedBy }) | Select-Object -Unique)
        } while ($ids.Count -gt $before)
        @($ids | ForEach-Object { $data.features[$_].plans } | Where-Object { $_ } | Select-Object -Unique)
    }
    # Every subscription brings a plan, so an empty list says as little as one that is not there: no feature and no suite.
    $silentRow = { param($Sku) -not (Test-PostureRowValue $Sku 'servicePlans') -or @(@(& $v $Sku 'servicePlans') | Where-Object { $_ }).Count -eq 0 -or @(@(& $v $Sku 'servicePlans') | Where-Object { [string]::IsNullOrWhiteSpace([string](& $v $_ 'servicePlanName')) }).Count -gt 0 }
    $silent = @($skuRows | Where-Object { & $silentRow $_ }).Count
    $profileTokens = @($OrgProfile['licenses'] | Where-Object { $_ })
    # What the profile lists, read as the licence gate reads it (Get-PostureHeldLicence): a suite name brings its
    # features and counts for its broad token, so Microsoft 365 E5 lists Entra ID P1 and Office 365 E5 an E5 plan.
    # What it cannot show (cannotShow: what a hand-written M365A5 or M365G5 could bring, or a detected profile's
    # licensesUnknown) the gate does not gate out, so the profile cannot say, rather than does not list it.
    $profileCannot = @()
    if ($profileTokens.Count -gt 0) {
        $profileHeld = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
        if ($profileHeld -and [string]$profileHeld.source -eq 'profile') { $profileTokens = @($profileHeld.gate | Where-Object { $_ }); $profileCannot = @($profileHeld.cannotShow | Where-Object { $_ }) }
    }
    $licence = {
        param([string[]] $Want)
        if ($skuRows.Count -eq 0) {
            $said = $(if ($profileTokens.Count -eq 0) { 'the profile lists no licences' } elseif (@($Want | Where-Object { $_ -in $profileTokens }).Count) { 'the profile lists it' } elseif (@($Want | Where-Object { $_ -in $profileCannot }).Count) { 'the profile cannot say whether it holds it' } else { 'the profile does not list it' })
            $t = "$skuFile.json $(if ($listState -eq 'empty') { 'is empty' } else { 'was not read whole' }); $said."
            return @{ state = 'unknown'; evidence = $t; shared = $t }
        }
        $plans = @(& $plansFor $Want)
        $by = @(); $doubt = [System.Collections.Generic.List[object]]::new()
        foreach ($s in $skuRows) {
            $part = [string](& $v $s 'skuPartNumber'); $state = [string](& $v $s 'capabilityStatus'); $units = & $v $s 'prepaidUnits.enabled'
            $listed = @(@(& $v $s 'servicePlans') | Where-Object { $_ -and [string](& $v $_ 'servicePlanName') -in $plans })
            $setUp = @($listed | Where-Object { [string](& $v $_ 'provisioningStatus') -eq 'Success' }).Count -gt 0
            $suite = $bundleOf.ContainsKey($part) -and [string](& $v $bundleOf[$part] 'token') -in $Want
            $brings = $listed.Count -gt 0 -or $suite -or @(Get-PostureLicenseToken -Sku @(@{ skuPartNumber = $part; capabilityStatus = 'Enabled'; servicePlans = @(& $v $s 'servicePlans' | Where-Object { $_ }) }) | Where-Object { $_ -in $Want }).Count -gt 0
            if (-not $brings) { continue }
            $why = $(
                if (-not $state) { 'does not say whether it is enabled' }
                elseif ($state -ne 'Enabled') { 'is not enabled' }
                elseif ("$units" -notmatch '^\d+$') { 'does not say how many licences it holds' }
                elseif ([long]$units -le 0) { 'has no licences in it' }
                elseif (& $silentRow $s) { 'does not list its service plans' }
                elseif ($listed.Count -and -not $setUp) { 'lists the plan as not set up' }
                elseif (-not $listed.Count -and -not $suite) { 'does not list the plan' })
            if ($why) { $doubt.Add(@{ sku = $part; why = $why }) } else { $by += $part }
        }
        if ($by.Count) {
            $say = { param([bool] $Shared) "$skuFile.json: $(@($by | ForEach-Object { & $named $_ $Shared } | Sort-Object -Unique -Culture '') -join ', ')." }
            return @{ state = 'held'; evidence = (& $say $false); shared = (& $say $true) }
        }
        if ($doubt.Count) {
            $say = { param([bool] $Shared) "$skuFile.json: $(@($doubt | ForEach-Object { "$(& $named $_.sku $Shared) $($_.why)" } | Sort-Object -Unique -Culture '') -join '; ')." }
            return @{ state = 'unknown'; evidence = (& $say $false); shared = (& $say $true) }
        }
        $t = $(if ($silent) { "$skuFile.json: a subscription in it does not list its service plans." } else { "$skuFile.json: none of the $($skuRows.Count) subscription$(if ($skuRows.Count -ne 1) { 's' }) includes it." })
        return @{ state = $(if ($silent) { 'unknown' } else { 'missing' }); evidence = $t; shared = $t }
    }
    # A role is held when an enabled account has it: assigned, eligible, or through a group the run opened
    # (Get-PostureRoleHolder). A group is not a holder by itself, a disabled account cannot act, and an application's role
    # does no work. The assignments do not say whether a person's account is on; the user list does. A role held for an
    # administrative unit alone counts too: the scope of an assignment (DirectoryScopeId) is not looked at, and the brief
    # offers what is held to be confirmed.
    $roleFiles = '04-role-assignments-active', '04-role-assignments-pim-eligible'
    $holderFiles = '04-role-holders', '04-role-holders-summary'
    # Files of the role holders read in part still name people who hold a role, and say which groups were not opened.
    $roleUnusable = @(@($roleFiles | Where-Object { $_ -in $spoiled }) + @($holderFiles | Where-Object { $_ -in @(Get-PostureStaleEvidence -Folder $Evidence) }))
    $holders = Get-PostureRoleHolder -Folder $Evidence
    $accountOn = @{}
    $userFile = $(if (Test-Path -LiteralPath (Join-Path $Evidence '06-users-admins.json') -PathType Leaf) { '06-users-admins' } else { '06-users' })
    if ($holders.available -and $userFile -notin $spoiled) {
        $userRows = Get-PostureAdminRow -Folder $Evidence -List Users
        foreach ($u in @($userRows | Where-Object { $_ })) { $upn = [string](& $v $u 'UserPrincipalName'); if ($upn) { $accountOn[$upn.ToLowerInvariant()] = Get-PostureFlag $u 'AccountEnabled' } }
    }
    $isOn = { param($Person) $on = Get-PostureFlag $Person 'enabled'; if ($null -eq $on) { $accountOn[([string]$Person.upn).ToLowerInvariant()] } else { $on } }
    $role = {
        param([string] $Name)
        $files = $(if ($holders.source -eq 'holders') { "$($roleFiles -join '.json, ').json and 04-role-holders.json" } else { "$($roleFiles -join '.json and ').json" })
        if ($roleUnusable.Count) { return @{ state = 'unknown'; evidence = "$files were not read whole." } }
        $people = @($holders.people.get_Values() | Where-Object { @($_.roles | Where-Object { $_.role -eq $Name }).Count })
        $on = @($people | Where-Object { (& $isOn $_) -eq $true }).Count
        if ($on) { return @{ state = 'held'; evidence = "${files}: $on enabled account$(if ($on -ne 1) { 's hold it or can activate it' } else { ' holds it or can activate it' })." } }
        $off = @($people | Where-Object { (& $isOn $_) -eq $false }).Count
        $unsaid = $people.Count - $off
        $closed = @($holders.unread | Where-Object { $_.missing -eq 'members' -and @($_.roles | Where-Object { $_.role -eq $Name }).Count }).Count
        $joinable = @($holders.unread | Where-Object { $_.missing -eq 'eligible' -and @($_.roles | Where-Object { $_.role -eq $Name }).Count }).Count
        $unopened = @($holders.unread | ForEach-Object { $_.name })
        $seenGroups = @($people | ForEach-Object { $_.roles } | Where-Object { $_.role -eq $Name } | ForEach-Object { $_.groupId })
        $bare = @($holders.groups | Where-Object { [string](& $v $_ 'Role') -eq $Name -and [string](& $v $_ 'PrincipalName') -notin $unopened -and [string](& $v $_ 'PrincipalId') -notin $seenGroups } | ForEach-Object { [string](& $v $_ 'PrincipalId') } | Select-Object -Unique).Count
        $apps = @($holders.servicePrincipals | Where-Object { [string](& $v $_ 'Role') -eq $Name } | ForEach-Object { [string](& $v $_ 'PrincipalId') } | Select-Object -Unique).Count
        $why = @(
            if ($off) { if ($off -eq 1) { '1 account holds it and is disabled' } else { "$off accounts hold it and are disabled" } }
            if ($unsaid) { if ($unsaid -eq 1) { '1 account holds it and the evidence does not say whether it is enabled' } else { "$unsaid accounts hold it and the evidence does not say whether they are enabled" } }
            if ($closed) { if ($closed -eq 1) { '1 group holds it and its members were not read' } else { "$closed groups hold it and their members were not read" } }
            if ($joinable) { "who can join $joinable group$(if ($joinable -ne 1) { 's that hold' } else { ' that holds' }) it was not read" }
            if ($bare) { if ($bare -eq 1) { '1 group holds it and nobody was found in it' } else { "$bare groups hold it and nobody was found in them" } }
            if ($apps) { if ($apps -eq 1) { '1 application holds it' } else { "$apps applications hold it" } }
        )
        if ($why.Count) { return @{ state = 'unknown'; evidence = "${files}: no enabled account is seen to hold it; $($why -join '; ')." } }
        return @{ state = 'unknown'; evidence = 'Not in what was collected.' }
    }

    $subRows = @((& $load 'az-01-subscriptions') | Where-Object { $_ })
    $enabledSubs = @($subRows | Where-Object { [string](& $v $_ 'State') -eq 'Enabled' } | ForEach-Object { [string](& $v $_ 'SubscriptionId') } | Where-Object { $_ })
    # A profile that says azure: none, with no subscription listed, answers nothing for sure: none is also what
    # New-PostureProfile writes before anyone is asked, and a first run skips Azure for reasons of its own. So the
    # subscription stays to confirm, and the brief asks whether the profile's none is right (profileSaysNone). A listed
    # subscription, or a list read in part or left from an earlier attempt, says more than the profile and is read as before.
    $azureNone = $(if ([string]$OrgProfile['azure'] -eq 'none' -and $subRows.Count -eq 0 -and 'az-01-subscriptions' -notin $spoiled) {
            $read = $(if ($null -eq (& $load 'az-01-subscriptions')) { 'az-01-subscriptions.json was not read' } else { 'az-01-subscriptions.json lists no subscription the account could see' })
            "The profile says Azure is not used, which is also what it holds before anyone is asked; $read."
        })

    # Everything the plan's work waits on besides other projects, once each, with every check and project waiting.
    $requires = [ordered]@{}
    foreach ($p in $projects) {
        foreach ($e in @($(if ($p.Contains('needs')) { (& $v $p 'needs') }) | Where-Object { $_ -and -not $_.Contains('project') })) {
            $kind = @('license', 'role', 'permission', 'service' | Where-Object { $e.Contains($_) })[0]
            $name = [string]$(if ($kind -eq 'license') { (& $v $e 'name') } else { $e[$kind] })
            $for = & $open $(if ($kind -eq 'license') {
                    $gate = (@((& $v $e 'license')) | Sort-Object -Culture '') -join '|'
                    @((& $v $p 'checks') | Where-Object { $entry = $check[[string]$_]; $entry -and ((@(& $v $entry 'license') | Where-Object { $_ } | Sort-Object -Culture '') -join '|') -eq $gate })
                }
                elseif ($e.Contains('checks')) { (& $v $e 'checks') } else { (& $v $p 'checks') })
            if (@($for).Count -eq 0) { continue }
            $key = "$kind|$name"
            if (-not $requires.Contains($key)) {
                $stand = @{ state = 'unknown'; evidence = 'Not in what was collected.' }
                if ($kind -eq 'license') { $stand = & $licence @((& $v $e 'license') | ForEach-Object { [string]$_ }) }
                elseif ($kind -eq 'role') { $stand = & $role $name }
                elseif ($azureNone -and $name -eq 'An Azure subscription') { $stand = @{ state = 'unknown'; evidence = $azureNone; profileSaysNone = $true } }
                elseif ($name -eq 'An Azure subscription') {
                    if ($enabledSubs.Count) { $stand = @{ state = 'held'; evidence = "az-01-subscriptions.json: $($enabledSubs.Count) enabled subscription$(if ($enabledSubs.Count -ne 1) { 's' }) the run could read." } }
                    elseif ($subRows.Count) { $stand = @{ state = 'unknown'; evidence = "az-01-subscriptions.json: $($subRows.Count) listed, and none of them is said to be enabled." } }
                    # Read whole and empty: the account could see no subscription, which is something read, not nothing.
                    elseif ($null -ne (& $load 'az-01-subscriptions')) { $stand = @{ state = 'unknown'; evidence = 'az-01-subscriptions.json lists no subscription the account could see.' } }
                }
                elseif ($name -eq 'Microsoft Sentinel') {
                    $spaces = @((& $load 'az-15-sentinel') | Where-Object { $_ })
                    $live = @($spaces | Where-Object { [string](& $v $_ 'SubscriptionId') -in $enabledSubs })
                    if ($live.Count) { $stand = @{ state = 'held'; evidence = "az-15-sentinel.json: $($live.Count) workspace$(if ($live.Count -ne 1) { 's' }) with Sentinel in an enabled subscription." } }
                    elseif ($spaces.Count) { $stand = @{ state = 'unknown'; evidence = "az-15-sentinel.json: $($spaces.Count) listed, and none is in a subscription said to be enabled." } }
                }
                $requires[$key] = [ordered]@{ kind = $kind; name = $name; state = $stand.state; evidence = $stand.evidence; evidenceShared = $(if ($stand.Contains('shared')) { $stand.shared } else { $stand.evidence }); why = [string](& $v $e 'why'); whys = @(); profileSaysNone = [bool]($stand.Contains('profileSaysNone') -and $stand.profileSaysNone); projects = @(); checks = @() }
            }
            # Every project's own reason, once: the brief gives the first and says when others have their own.
            $requires[$key].whys = @(@($requires[$key].whys) + [string](& $v $e 'why') | Where-Object { $_ } | Select-Object -Unique)
            $requires[$key].projects = @(@($requires[$key].projects) + [string](& $v $p 'id') | Select-Object -Unique)
            $requires[$key].checks = @(@($requires[$key].checks) + @($for) | Select-Object -Unique)
        }
    }

    # The profile. Which checks read an answer: those it decides the applicability of, those a named product can
    # cover, and the few that read it by name.
    $byProfile = { param([string] $Key) @(@($Catalog['checks']) | Where-Object { (& $v $_ 'applicableWhen') -is [System.Collections.IDictionary] -and (& $v $_ 'applicableWhen').Contains($Key) } | ForEach-Object { [string](& $v $_ 'id') }) }
    $byProduct = { param([string] $Category) @(@($Catalog['checks']) | Where-Object { @(& $v $_ 'coveredBy' | Where-Object { ([string]$_).Split(':')[0] -eq $Category }).Count } | ForEach-Object { [string](& $v $_ 'id') }) }
    $seen = @{}; $seenIn = @{}
    try { $discovery = Get-PostureProfileDiscovery -Evidence $Evidence; $seen = $discovery.facts }
    catch { Write-Verbose "The evidence was not compared with the profile: $($_.Exception.Message)" }
    # Compared only where the files the answer is read from are there and whole.
    $seenIn = [ordered]@{
        licenses = @('01-subscribed-skus'); platforms = @('09-intune-managed-devices', '08-entra-devices'); identityModel = @('01-organization', '01-domains')
        byod = @('09-intune-managed-devices', '09-intune-app-protection-policies'); externalCollaboration = @('06-users-summary'); copilot = @('01-subscribed-skus', '06-users-summary')
    }
    $usable = {
        param([string] $Key)
        if (-not $seen.Contains($Key)) { return $false }
        foreach ($f in @($seenIn[$Key])) { if ($f -in $spoiled -or -not (Test-Path -LiteralPath (Join-Path $Evidence "$f.json") -PathType Leaf)) { return $false } }
        # Null is Microsoft's own value for a tenant that never synced; a property that is not there is no answer.
        if ($Key -eq 'identityModel') { return [bool](Test-PostureValuePresent @((& $load '01-organization'))[0] 'onPremisesSyncEnabled') }
        if ($Key -eq 'externalCollaboration') { return [bool](Test-PostureRowValue (& $load '06-users-summary') 'Guests') -and $null -ne (Read-PostureSharePointSetting -Evidence $Evidence) }
        if ($Key -eq 'copilot') { return [bool](Test-PostureRowValue (& $load '06-users-summary') 'Members') }
        if ($Key -eq 'licenses') { return $skuRows.Count -gt 0 -and $silent -eq 0 }
        return $true
    }
    $same = {
        param([string] $Key, [string[]] $Said, [string[]] $Read)
        if ($Key -eq 'identityModel') { $Said = @($Said | ForEach-Object { $_ -replace 'hybrid-cloud-sync', 'hybrid-connect' }) }
        (@($Said | Sort-Object -Culture '') -join '|') -eq (@($Read | Sort-Object -Culture '') -join '|')
    }
    $thirdParty = $(if ($OrgProfile['thirdParty'] -is [System.Collections.IDictionary]) { $OrgProfile['thirdParty'] } else { @{} })
    $operations = $(if ($OrgProfile['operations'] -is [System.Collections.IDictionary]) { $OrgProfile['operations'] } else { @{} })
    $answers = [System.Collections.Generic.List[object]]::new(); $answerChecks = [ordered]@{}
    # What New-PostureProfile writes for an answer nobody gave (its defaults, which a first run's -NonInteractive keeps).
    # The profile does not record whether anyone answered, so a value equal to one of these may be nobody's word
    # (asDefault). tests/AiBrief.Tests.ps1 holds this list to what New-PostureProfile writes.
    $unasked = @{ platforms = @('windows'); identityModel = @('cloud-only'); byod = @('mam'); externalCollaboration = @('governed'); copilot = @('none'); azure = @('none') }
    $add = {
        param([string] $Id, [string] $Title, [string] $Why, $Value, [string[]] $Checks, [switch] $CountOnly)
        $said = @($Value | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { if ($_ -is [datetime]) { $_.ToUniversalTime().ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { [string]$_ } })
        $row = [ordered]@{ id = $Id; title = $Title; why = $Why; state = $(if ($said.Count) { 'given' } else { 'empty' }); value = $(if ($CountOnly -and $said.Count) { "$($said.Count) named" } else { $said -join ', ' }); seen = $null; more = ''; evidence = @(); asDefault = [bool]($said.Count -and $unasked.ContainsKey($Id) -and (& $same $Id $said $unasked[$Id])) }
        if ($seenIn.Contains($Id) -and (& $usable $Id)) {
            $read = @($seen[$Id] | Where-Object { $_ })
            $row.seen = $(if ($read.Count) { $read -join ', ' } else { 'none' }); $row.evidence = @($seenIn[$Id] | ForEach-Object { "$_.json" })
            # Read as held as well: the broad token of each suite name read (E5 beside M365E5 or O365E5), as the
            # subscriptions carry it for the licence gate (Get-PostureSubscriptionLicence), so a profile's E5 is part of
            # what was read.
            $readAlso = @($(if ($Id -eq 'licenses') { $suites = Get-PostureSuiteToken; @($read | Where-Object { $suites.ContainsKey($_) -and $suites[$_].suite } | ForEach-Object { $suites[$_].suite }) }))
            if ($said.Count -and -not (& $same $Id $said $read)) { $row.state = $(if ($Id -in 'licenses', 'platforms' -and @($said | Where-Object { $_ -notin $read -and $_ -notin $readAlso }).Count -eq 0) { 'more' } else { 'contradicted' }); $row.more = @($read | Where-Object { $_ -notin $said }) -join ', ' }
        }
        $answers.Add($row)
        $answerChecks[$Id] = @(& $open $Checks)
    }
    & $add 'licenses' 'Which licences does the organisation hold?' 'A check that needs a licence the profile does not list is not applicable.' $OrgProfile['licenses'] @($check.get_Keys() | Where-Object { @(& $v $check[$_] 'license' | Where-Object { $_ }).Count })
    & $add 'platforms' 'Which device platforms are in scope?' 'It decides which device and endpoint checks apply.' $OrgProfile['platforms'] (& $byProfile 'platforms')
    & $add 'identityModel' 'Is identity cloud-only, or synced from Active Directory (and how)?' 'It decides whether the Active Directory work is part of the path.' $OrgProfile['identityModel'] (& $byProfile 'identityModel')
    & $add 'byod' 'Do people use their own phones for work: not at all, with app protection only, or enrolled?' 'It decides between app protection and enrolment for phones.' $OrgProfile['byod'] (& $byProfile 'byod')
    & $add 'externalCollaboration' 'Is work with people outside locked, governed or open?' 'It sets how far guests and sharing are to be restricted.' $OrgProfile['externalCollaboration'] (& $byProfile 'externalCollaboration')
    & $add 'copilot' 'Is Microsoft 365 Copilot not used, in a pilot or deployed?' 'It decides whether the Copilot readiness work applies, and how soon.' $OrgProfile['copilot'] (& $byProfile 'copilot')
    & $add 'azure' 'Is Azure not used, a platform only, or home to workloads?' 'It decides whether the Azure work is part of the path.' $OrgProfile['azure'] (& $byProfile 'azure')
    $subs = $subRows.Count
    if ($enabledSubs.Count -and [string]$OrgProfile['azure'] -eq 'none') { $a = $answers[$answers.Count - 1]; $a.state = 'contradicted'; $a.seen = "$($enabledSubs.Count) enabled subscription$(if ($enabledSubs.Count -ne 1) { 's' })"; $a.evidence = @('az-01-subscriptions.json') }
    $goalSaid = @($(if ($OrgProfile.Contains('goals')) { $OrgProfile['goals'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $goalSort = Split-PostureGoal -Goal $goalSaid
    & $add 'goals' 'Which security goals should the licences cover?' 'The licence recommendation is worked out for them. With none, it uses the core goals.' $goalSort.known @()
    & $add 'frameworks' 'Which frameworks or regulations apply?' 'They set what the target has to satisfy and what has to be evidenced.' $OrgProfile['frameworks'] @()
    & $add 'breakGlass' 'Which accounts are the emergency access accounts?' 'Every sign-in policy has to leave them out, or a mistake locks everyone out.' $OrgProfile['breakGlass'] @('CA-012', 'OP-003') -CountOnly
    & $add 'breakGlassTested' 'When were the emergency accounts last tested?' 'The path starts with policies that only they can undo.' (& $v $operations 'breakGlassTestedUtc') @('OP-003')
    & $add 'messageCenterOwner' 'Who reads Microsoft''s announced changes?' 'A path that runs for months meets changes Microsoft announces on the way.' $(if (& $v $operations 'messageCenterOwner') { 'named' }) @(@($Catalog['checks']) | Where-Object { [string](& $v $_ 'pass') -match 'messageCenterOwner' } | ForEach-Object { [string](& $v $_ 'id') })
    & $add 'partnerDomains' 'Which suppliers and partners would an attacker pretend to be?' 'Impersonation protection covers the domains that are named.' $OrgProfile['partnerDomains'] @('EM-048') -CountOnly
    # Products named, per category. "none" is also what the profile holds before anyone was asked.
    $categories = @('email', 'edr', 'mfa', 'mdm', 'macMdm', 'siem', 'backup', 'swg', 'ztna', 'cspm', 'training') + @($thirdParty.get_Keys() | ForEach-Object { [string]$_ }) | Select-Object -Unique
    $label = @{ email = 'Email security'; edr = 'Endpoint detection and response'; mfa = 'Multifactor authentication'; mdm = 'Device management'; macMdm = 'Device management for Macs'; siem = 'SIEM'; backup = 'Microsoft 365 backup'; swg = 'Secure web gateway'; ztna = 'Private access'; cspm = 'Cloud security posture'; training = 'Phishing training' }
    $products = @(foreach ($c in $categories) {
            $given = $(if ($thirdParty.Contains($c)) { ([string]$thirdParty[$c]).Trim() } else { '' })
            [ordered]@{ id = $(if ($label.ContainsKey($c)) { $c } else { 'other' }); title = $(if ($label.ContainsKey($c)) { $label[$c] } else { 'Other' }); state = $(if (-not $given) { 'empty' } elseif ($given -eq 'none') { 'none' } else { 'given' }); value = $given }
            $answerChecks["product:$c"] = @(& $open (& $byProduct $c))
        })

    # Size, in counts. Devices by platform, from what Entra holds and from what Intune manages.
    $platform = { param([string] $os) switch -Regex ($os) { '^(Windows|WindowsMDM)' { 'Windows'; break } '^(macOS|MacMDM|Mac)' { 'macOS'; break } '^(iOS|iPadOS|iPhone|iPad)' { 'iOS and iPadOS'; break } '^Android' { 'Android'; break } '(?i)linux|ubuntu' { 'Linux'; break } default { 'other' } } }
    $tally = {
        param([string] $File, [string] $Part)
        $rows = & $load $File
        if ($null -eq $rows) { return $null }
        $sum = @{}
        foreach ($r in @($rows | Where-Object { $_ })) {
            if (-not (Test-PostureRowValue $r 'Name', 'Count')) { return $null }
            $name = [string](& $v $r 'Name')
            $os = & $platform $(if ($Part -eq 'last') { ($name -split ' / ')[-1] } else { ($name -split ', ')[0] })
            $sum[$os] = [long](& $v $r 'Count') + $(if ($sum.ContainsKey($os)) { $sum[$os] } else { 0 })
        }
        $(if ($sum.get_Count()) { @('Windows', 'macOS', 'iOS and iPadOS', 'Android', 'Linux', 'other' | Where-Object { $sum.ContainsKey($_) } | ForEach-Object { "$_ $($sum[$_])" }) -join ', ' } else { 'none' })
    }
    $size = @(
        @('Accounts', (& $number '06-users-summary' 'Total'), '06-users-summary.json'), @('Members', (& $number '06-users-summary' 'Members'), '06-users-summary.json'),
        @('Members enabled', (& $number '06-users-summary' 'EnabledMembers'), '06-users-summary.json'), @('Guests', (& $number '06-users-summary' 'Guests'), '06-users-summary.json'),
        @('Members synced from Active Directory', (& $number '06-users-summary' 'Synced'), '06-users-summary.json'),
        @('Groups', (& $number '07-groups-summary' 'Groups'), '07-groups-summary.json'), @('Mailboxes', (& $number 'exo-09-mailboxes-summary' 'Mailboxes'), 'exo-09-mailboxes-summary.json'),
        @('SharePoint sites', (& $number 'spo-sites-summary' 'Sites'), 'spo-sites-summary.json'), @('OneDrives', (& $number 'spo-sites-summary' 'OneDrives'), 'spo-sites-summary.json'),
        @('App registrations', (& $number '10-app-registrations-summary' 'Applications'), '10-app-registrations-summary.json'),
        @('Devices in Entra', (& $tally '08-entra-devices-by-join-os' 'last'), '08-entra-devices-by-join-os.json'), @('Devices managed by Intune', (& $tally '09-intune-summary-compliance' 'first'), '09-intune-summary-compliance.json'),
        @('Azure subscriptions the run could read', $(if ($null -ne (& $load 'az-01-subscriptions')) { $subs } else { $null }), 'az-01-subscriptions.json')
    )

    # Steps that name hardware: the catalog records no prerequisite of that kind, so it is asked.
    $hardware = @(@($Report['results']) | Where-Object { $_ -and $_.status -eq 'fail' -and $check.ContainsKey([string]$_.id) -and -not ($check[[string]$_.id].Contains('custom') -and (& $v $check[[string]$_.id] 'custom')) -and (@(& $v $check[[string]$_.id] 'steps') -join ' ') -match '(?i)\b(FIDO2 (security )?keys?|security keys?|TPM|smart ?cards?|hardware)\b' } | ForEach-Object { [string]$_.id } | Sort-Object -Culture '')

    $waits = [ordered]@{}; foreach ($k in $answerChecks.get_Keys()) { $waits[$k] = @{ projects = @(& $projectsOf $answerChecks[$k]); checks = @($answerChecks[$k]).Count } }
    return @{
        facts   = [ordered]@{
            requires = @($requires.get_Values()); waits = $waits; hardware = $hardware; projectOf = $projectOf; projectName = $projectName
            size = @(foreach ($s in $size) { [ordered]@{ name = $s[0]; value = $s[1]; evidence = $s[2] } })
            licencesRead = [bool]($skuRows.Count -gt 0); licenceList = $listState
        }
        answers = [ordered]@{ profile = @($answers); products = $products; unknownGoals = @($goalSort.unknown); present = [bool]$OrgProfile['present'] }
    }
}
