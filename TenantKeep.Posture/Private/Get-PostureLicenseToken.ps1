# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The licensing data files, read once per session.
$script:PostureLicensingData = $null

function Get-PostureLicensingData {
    <#
    .SYNOPSIS
        licensing/features.json, bundles.json, goals.json, free-licences.json and suite-tokens.json, read once per
        session: the one place plan names, SKUs, goals, the free licences and the licence names of suites live.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([string] $Path)

    $ErrorActionPreference = 'Stop'
    if (-not $Path) { $Path = Get-PostureDataFolder -Name 'licensing' }
    if ($script:PostureLicensingData -and $script:PostureLicensingData.path -eq $Path) { return $script:PostureLicensingData }
    $read = { param([string] $Name) Get-Content -Raw -LiteralPath (Join-Path $Path $Name) | ConvertFrom-Json -AsHashtable -Depth 10 }
    $features = & $read 'features.json'; $bundles = & $read 'bundles.json'; $goals = & $read 'goals.json'
    # Free licences (free-licences.json). A licensing folder without the file has none listed.
    $free = $(if (Test-Path -LiteralPath (Join-Path $Path 'free-licences.json')) { & $read 'free-licences.json' } else { @{ licences = @() } })
    # The licence names of suites a broad token stands for more than one of (suite-tokens.json). A licensing folder
    # without the file has none.
    $suites = $(if (Test-Path -LiteralPath (Join-Path $Path 'suite-tokens.json')) { & $read 'suite-tokens.json' } else { @{ tokens = @() } })
    $byId = [ordered]@{}; foreach ($f in $features.features) { $byId[[string]$f.id] = $f }
    # The features a SKU brings that its service plans do not show (bundle-list.json, adds), by part number. bundles.json
    # holds them among the SKU's features, so one of them missing cannot tell that SKU is missing. A licensing folder
    # without the file has no record ($null), and then nothing is ruled out that way (Get-PostureUnshownLicence).
    $adds = $null
    if (Test-Path -LiteralPath (Join-Path $Path 'bundle-list.json')) {
        $adds = @{}
        foreach ($s in @((& $read 'bundle-list.json').skus)) { if ($s -is [System.Collections.IDictionary] -and $s.Contains('adds')) { $adds[[string]$s.sku] = @($s.adds | ForEach-Object { [string]$_ }) } }
    }
    $script:PostureLicensingData = @{
        path = $Path; features = $byId; bundles = @($bundles.bundles); goals = @($goals.goals); free = @($free.licences | Where-Object { $_ }); suiteTokens = @($suites.tokens | Where-Object { $_ }); adds = $adds
        reviewed = @{ features = [string]$features.reviewed; bundles = [string]$bundles.reviewed; goals = [string]$goals.reviewed }
    }
    return $script:PostureLicensingData
}

function Get-PostureKnownSku {
    <#
    .SYNOPSIS
        The part numbers the report knows: the bundles and the free licences. Any other is hidden in a copy made to share.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param()

    $ErrorActionPreference = 'Stop'
    $data = Get-PostureLicensingData
    return , [System.Collections.Generic.HashSet[string]]::new([string[]]@(@(@($data.bundles) + @($data.free)) | ForEach-Object { [string](Get-PostureValue $_ 'sku') } | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
}

function Get-PosturePartNumberKind {
    <#
    .SYNOPSIS
        The kind of name a licence's part number is in a copy made to share: keep for one the report knows
        (Get-PostureKnownSku), which stays whole, and licence for any other, which is hidden.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $PartNumber)

    $ErrorActionPreference = 'Stop'
    if ((Get-PostureKnownSku).Contains($PartNumber.Trim())) { 'keep' } else { 'licence' }
}

function Get-PostureOwnedFeature {
    <#
    .SYNOPSIS
        The licensed features a tenant holds, from its subscribed SKUs' service plans, with what each Plan 2 includes
        and what Copilot implies. Suspended and deleted SKUs do not count.
    .PARAMETER Sku
        Objects shaped like Graph subscribedSkus (skuPartNumber, servicePlans[].servicePlanName, capabilityStatus) or
        the 01-subscribed-skus evidence rows (SkuPartNumber, ServicePlans as a ';'-joined string).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter()] [AllowEmptyCollection()] [object[]] $Sku = @())

    $ErrorActionPreference = 'Stop'
    $data = Get-PostureLicensingData
    $plans = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $have = [System.Collections.Generic.HashSet[string]]::new()
    $bundleOf = @{}; foreach ($b in $data.bundles) { $bundleOf[[string]$b.sku] = $b }
    foreach ($s in $Sku) {
        if ($null -eq $s) { continue }
        $status = [string](Get-PostureValue $s 'capabilityStatus'); if (-not $status) { $status = [string](Get-PostureValue $s 'CapabilityStatus') }
        if ($status -in 'Suspended', 'Deleted', 'LockedOut') { continue }
        # A SKU the advisor knows brings its features even when its plans were not recorded.
        $part = [string](Get-PostureValue $s 'skuPartNumber'); if (-not $part) { $part = [string](Get-PostureValue $s 'SkuPartNumber') }
        if ($part -and $bundleOf.ContainsKey($part)) { foreach ($f in @($bundleOf[$part].features)) { $null = $have.Add([string]$f) } }
        $sp = Get-PostureValue $s 'servicePlans'; if ($null -eq $sp) { $sp = Get-PostureValue $s 'ServicePlans' }
        $names = $(if ($sp -is [string]) { @($sp -split ';') } else { @($sp | ForEach-Object { if ($_ -is [string]) { $_ } else { Get-PostureValue $_ 'servicePlanName' } }) })
        foreach ($n in $names) { if ($n) { $null = $plans.Add(([string]$n).Trim()) } }
    }
    foreach ($f in $data.features.Values) { if (@($f.plans | Where-Object { $plans.Contains([string]$_) }).Count) { $null = $have.Add([string]$f.id) } }
    do {
        $before = $have.Count
        foreach ($f in $data.features.Values) {
            if ($have.Contains([string]$f.id) -and $f.Contains('includes')) { foreach ($i in @($f.includes)) { $null = $have.Add([string]$i) } }
            if ($f.Contains('impliedBy') -and @($f.impliedBy | Where-Object { $have.Contains([string]$_) }).Count) { $null = $have.Add([string]$f.id) }
        }
    } while ($have.Count -gt $before)
    return @($data.features.Keys | Where-Object { $have.Contains($_) })
}

function Test-PostureFeatureHeld {
    <#
    .SYNOPSIS
        Whether the subscriptions hold a licensed feature (an id of licensing/features.json): true, false, or null when a
        subscription that counts does not name its service plans, or there is none to read.
    .PARAMETER Sku
        The rows of 01-subscribed-skus.json. With none, the answer is null: every tenant has a subscription.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter()] [AllowNull()] [AllowEmptyCollection()] [object[]] $Sku, [Parameter(Mandatory)] [string] $Feature)

    $ErrorActionPreference = 'Stop'
    $skuRows = @($Sku | Where-Object { $_ })
    if ((Get-PostureOwnedFeature -Sku $skuRows) -contains $Feature) { return $true }
    $counted = @($skuRows | Where-Object { [string](Get-PostureValue $_ 'capabilityStatus') -notin 'Suspended', 'Deleted', 'LockedOut' })
    if ($skuRows.Count -eq 0) { return $null }
    foreach ($s in $counted) {
        if (-not (Test-PostureRowValue $s 'servicePlans')) { return $null }
        if (@(@(Get-PostureValue $s 'servicePlans') | Where-Object { [string]::IsNullOrWhiteSpace([string](Get-PostureValue $_ 'servicePlanName')) }).Count -gt 0) { return $null }
    }
    return $false
}

function Test-PostureServicePlanHeld {
    <#
    .SYNOPSIS
        Whether an enabled subscription includes one of the named service plans and Microsoft has set it up: true, false,
        or null when a subscription that does not say its state, its plans or a plan's state could be the one.
    .PARAMETER Sku
        The rows of 01-subscribed-skus.json. With none, or null, the answer is null: every tenant has a subscription.
    .PARAMETER Counted
        The subscription states that count as held: Enabled, and for a caller that counts a subscription in its grace
        period as the licence gate does (Get-PostureLicenseToken), Warning too.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter()] [AllowNull()] [AllowEmptyCollection()] [object[]] $Sku, [Parameter(Mandatory)] [string[]] $Plan, [string[]] $Counted = @('Enabled'))

    $ErrorActionPreference = 'Stop'
    $skuRows = @($Sku | Where-Object { $_ })
    $unsure = $skuRows.Count -eq 0
    foreach ($s in $skuRows) {
        $state = [string](Get-PostureValue $s 'capabilityStatus')
        if ($state -and $state -notin $Counted) { continue }
        if (-not (Test-PostureValuePresent $s 'servicePlans')) { $unsure = $true; continue }
        foreach ($p in @(@(Get-PostureValue $s 'servicePlans') | Where-Object { $_ })) {
            $name = [string](Get-PostureValue $p 'servicePlanName'); $setUp = [string](Get-PostureValue $p 'provisioningStatus')
            if ($name -and $name -notin $Plan) { continue }
            if ($name -and $state -and $setUp -eq 'Success') { return $true }
            if (-not $name -or -not $state -or -not $setUp) { $unsure = $true }
        }
    }
    if ($unsure) { return $null }
    return $false
}

function Get-PostureSuiteToken {
    <#
    .SYNOPSIS
        The licence names of suites (licensing/suite-tokens.json), by token: name, suite (the broad token a check's
        licence list names for it, or empty), skus, servicePlans, and brings, the tokens of the features every one of
        its part numbers carries in bundles.json.
    .DESCRIPTION
        A part number bundles.json does not list adds nothing to brings. A token none of whose part numbers it lists
        (resolved false) brings nothing as held; in a profile written by hand what it would bring is not known
        (Get-PostureUnresolvedLicence).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $ErrorActionPreference = 'Stop'
    $data = Get-PostureLicensingData
    $bundleOf = @{}; foreach ($b in $data.bundles) { $bundleOf[[string]$b.sku] = $b }
    $out = @{}
    foreach ($t in @($data.suiteTokens)) {
        $listed = @(@($t.skus) | Where-Object { $bundleOf.ContainsKey([string]$_) } | ForEach-Object { $bundleOf[[string]$_] })
        $features = $(if ($listed.Count -eq 0) { @() } else { @(@($listed[0].features) | Where-Object { $f = $_; @($listed | Where-Object { @($_.features) -notcontains $f }).Count -eq 0 }) })
        $brings = @($features | ForEach-Object { $data.features[[string]$_] } | Where-Object { $_ -and $_.token } | ForEach-Object { [string]$_.token } | Sort-Object -Unique)
        # resolved: bundles.json lists one of its part numbers, so what it brings is known. Otherwise it is not known
        # (Get-PostureUnresolvedLicence), never "nothing".
        $out[[string]$t.token] = @{
            resolved = $listed.Count -gt 0; name = [string]$t.name; suite = [string](Get-PostureValue $t 'suite'); skus = @($t.skus | ForEach-Object { [string]$_ })
            servicePlans = @($(if ($t.Contains('servicePlans')) { $t.servicePlans }) | Where-Object { $_ } | ForEach-Object { [string]$_ }); brings = $brings
        }
    }
    return $out
}

function Expand-PostureLicenceToken {
    <#
    .SYNOPSIS
        The licence tokens a list stands for: the list, and what each suite licence name in it brings
        (Get-PostureSuiteToken: M365E5 brings P1, P2, Intune, MDE2 and the rest of Microsoft 365 E5's features).
    .DESCRIPTION
        For a profile's list, which names a suite by its token alone when written by hand. A broad token (E5) is not
        expanded: it stands for Office 365 E5 as much as for Microsoft 365 E5, and is read where it was read before.
        Neither is a suite name expanded to its broad token, so a reader that takes E5 for Microsoft 365 E5 never
        takes Office 365 E5 for it.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter()] [AllowEmptyCollection()] [AllowNull()] [string[]] $Token)

    $ErrorActionPreference = 'Stop'
    $named = @($Token | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if ($named.Count -eq 0) { return @() }
    $suites = Get-PostureSuiteToken
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $named) {
        if (-not $out.Contains($t)) { $out.Add($t) }
        if ($suites.ContainsKey($t)) { foreach ($b in @($suites[$t].brings)) { if (-not $out.Contains($b)) { $out.Add($b) } } }
    }
    return @($out)
}

function Get-PostureUnresolvedLicence {
    <#
    .SYNOPSIS
        For a profile written by hand, the suite names in its list whose part numbers bundles.json does not list
        (M365A5 and M365G5 today), and the tokens such a suite could bring, which are therefore not known: every
        feature and bundle token the list does not hold.
    .DESCRIPTION
        Such a suite brings nothing as held, and nothing it might bring is missing either: the licence gate does not
        gate a check out on it, and a reader of P1 or P2 has no answer. Listing a feature beside it settles that
        feature as held; nothing settles one as missing in a profile written by hand.
        A profile that carries a licensesUnknown record (any value, an empty one included) was made by detection
        from the subscriptions (New-PostureProfile -Evidence or -FromGraph): its list is every licence they show, and
        what they cannot show is in that record. For it the answer is empty, and an unresolved suite name is read as
        its features listed beside it. New-PostureProfile drops the record when a person adds such a suite name that
        detection did not write, so a name added by hand is read as here.
    .PARAMETER OrgProfile
        The profile (Import-PostureProfile): its licenses, and whether it carries licensesUnknown.
    .PARAMETER Held
        What the list holds (Expand-PostureLicenceToken), left out of the tokens not known.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter()] [AllowNull()] [System.Collections.IDictionary] $OrgProfile, [Parameter()] [AllowEmptyCollection()] [AllowNull()] [string[]] $Held)

    $ErrorActionPreference = 'Stop'
    $none = @{ suites = @(); tokens = @() }
    if ($null -eq $OrgProfile) { return $none }
    if ($OrgProfile.Contains('licensesUnknown') -and $OrgProfile['licensesUnknown'] -is [System.Collections.IDictionary]) { return $none }
    $token = @($(if ($OrgProfile.Contains('licenses')) { $OrgProfile['licenses'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $suites = Get-PostureSuiteToken
    $unresolved = @($token | Where-Object { $suites.ContainsKey($_) -and -not $suites[$_].resolved } | Select-Object -Unique)
    if ($unresolved.Count -eq 0) { return $none }
    $data = Get-PostureLicensingData
    $all = @(@($data.features.get_Values() | ForEach-Object { [string]$_.token }) + @($data.bundles | ForEach-Object { [string](Get-PostureValue $_ 'token') }) | Where-Object { $_ } | Select-Object -Unique)
    return @{ suites = $unresolved; tokens = @($all | Where-Object { $_ -notin @($Held) }) }
}

function Get-PostureLicenseToken {
    <#
    .SYNOPSIS
        Maps subscribed SKUs to the licence tokens the check catalog gates on (P1, P2, Intune, MDE2, Purview, ...).
    .DESCRIPTION
        Feature tokens come from the service plans (licensing/features.json), so a bundle such as Business Premium
        yields P1, Intune, MDO1 and MDEBusiness; bundle tokens (E3, E5, BusinessPremium, EntraSuite, IntuneSuite,
        Copilot) come from the SKU itself (licensing/bundles.json). A part number licensing/suite-tokens.json lists
        gives its suite's own name (M365E5, O365E5, M365A5, M365G5, DefenderSuite) in place of the bundle token, so a
        profile made from it says which E5 the tenant has.
    .PARAMETER Sku
        As for Get-PostureOwnedFeature.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter()] [AllowEmptyCollection()] [object[]] $Sku = @())

    $ErrorActionPreference = 'Stop'
    $data = Get-PostureLicensingData
    $tokens = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in Get-PostureOwnedFeature -Sku $Sku) { if ($data.features[$id].token) { $null = $tokens.Add([string]$data.features[$id].token) } }
    $bundleToken = @{}; foreach ($b in $data.bundles) { if ($b.Contains('token')) { $bundleToken[[string]$b.sku] = [string]$b.token } }
    # A suite's own name wins over the broad token bundles.json gives its part number.
    foreach ($t in @($data.suiteTokens)) { foreach ($part in @($t.skus)) { $bundleToken[[string]$part] = [string]$t.token } }
    foreach ($s in $Sku) {
        if ($null -eq $s) { continue }
        $status = [string](Get-PostureValue $s 'capabilityStatus'); if (-not $status) { $status = [string](Get-PostureValue $s 'CapabilityStatus') }
        if ($status -in 'Suspended', 'Deleted', 'LockedOut') { continue }
        $part = [string](Get-PostureValue $s 'skuPartNumber'); if (-not $part) { $part = [string](Get-PostureValue $s 'SkuPartNumber') }
        if ($part -and $bundleToken.ContainsKey($part)) { $null = $tokens.Add($bundleToken[$part]) }
    }
    return @($tokens | Sort-Object)
}

function Get-PostureUnshownLicence {
    <#
    .SYNOPSIS
        The licence tokens a list of subscriptions cannot show either way, each with the names in the list that leave
        it unknown: the plan names carried under a suffix, or the part numbers the report does not know. An ordered
        dictionary, token to names; a token no name accounts for (SAM) has none.
    .DESCRIPTION
        No check is gated on such a token and no profile is told to drop it:
          - a feature with no service plan Microsoft names (SAM, licensing/features.json), unless held through what
            implies it;
          - a feature whose plan is carried under its name with a suffix the report does not list (INTUNE_A_GOV-like
            names of a government or sovereign cloud), on a subscription that is not suspended;
          - the tokens that come from a part number alone (bundles.json: E3, E5, BusinessPremium, EntraSuite; and the
            suite names of suite-tokens.json), while an enabled subscription's part number is one the report does not
            know (Get-PostureKnownSku): an education or government suite carries the same features under a name of
            its own. Not an add-on token (Entra Suite) every licence of which needs a feature whose plan no
            subscription carries: an add-on is sold under its own part number, never without those plans (verify).
            Microsoft's licensing CSV of 2026-12-10 lists the step-up for Entra ID P2 with exactly its Governance,
            Internet Access, Private Access and Verifiable Credentials plans, and the Internet Access and Private
            Access plans on that step-up and Microsoft 365 E7 only, with no _GOV form. It does not list the main
            Entra Suite part number, whose plans bundle-list.json takes from Microsoft's announcement.
    .PARAMETER Sku
        The rows of 01-subscribed-skus.json, or Graph's subscribedSkus.
    .PARAMETER Held
        The tokens the rows carry (Get-PostureLicenseToken), which are never unknown.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter()] [AllowEmptyCollection()] [object[]] $Sku = @(), [Parameter()] [AllowEmptyCollection()] [string[]] $Held = @())

    $ErrorActionPreference = 'Stop'
    $rows = @($Sku | Where-Object { $null -ne $_ })
    $data = Get-PostureLicensingData
    # A suite name held holds its broad token too: E5 is not unknown beside M365E5.
    $suites = Get-PostureSuiteToken
    $Held = @(@($Held) + @($Held | Where-Object { $suites.ContainsKey($_) -and $suites[$_].suite } | ForEach-Object { $suites[$_].suite }))
    $cannot = [ordered]@{}
    $planned = @($data.features.get_Values() | Where-Object { @($_.plans | Where-Object { $_ }).Count -gt 0 } | ForEach-Object { [string]$_.token } | Where-Object { $_ })
    foreach ($f in $data.features.get_Values()) { $t = [string]$f.token; if ($t -and $t -notin $planned -and $t -notin $Held -and -not $cannot.Contains($t)) { $cannot[$t] = @() } }
    # A plan named as one of a feature's plans with a suffix (INTUNE_A_GOV beside INTUNE_A, in a government or
    # sovereign cloud) on a subscription that is not suspended: the feature may be held under a name this report does
    # not list, so it is not known to be missing.
    $carriedPlans = @(foreach ($r in $rows) { if ([string](Get-PostureValue $r 'capabilityStatus') -notin 'Suspended', 'Deleted', 'LockedOut') { foreach ($sp in @(Get-PostureValue $r 'servicePlans')) { [string](Get-PostureValue $sp 'servicePlanName') } } })
    foreach ($f in $data.features.get_Values()) {
        $t = [string]$f.token
        if (-not $t -or $t -in $Held -or $cannot.Contains($t)) { continue }
        $like = @(@($f.plans | Where-Object { $_ }) | ForEach-Object { [string]$_ })
        $suffixed = @($carriedPlans | Where-Object { $p = $_; $p -and @($like | Where-Object { $p -ne $_ -and $p.StartsWith("$($_)_", [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 } | Sort-Object -Unique)
        if ($suffixed.Count -gt 0) { $cannot[$t] = $suffixed }
    }
    $known = Get-PostureKnownSku
    $unknownRows = @($rows | Where-Object { [string](Get-PostureValue $_ 'capabilityStatus') -notin 'Suspended', 'Deleted', 'LockedOut' -and -not $known.Contains(([string](Get-PostureValue $_ 'skuPartNumber')).Trim()) })
    if ($unknownRows.Count -gt 0) {
        $unknownParts = @($unknownRows | ForEach-Object { ([string](Get-PostureValue $_ 'skuPartNumber')).Trim() } | Where-Object { $_ } | Sort-Object -Unique)
        $partTokens = @(@($data.bundles | ForEach-Object { [string](Get-PostureValue $_ 'token') }) + @($data.suiteTokens | ForEach-Object { [string]$_.token }))
        # Still known to be missing: an add-on token (Entra Suite) every licence of which (bundles.json) is an add-on
        # that needs a feature whose service plan no subscription carries, read as the feature tokens above are. A
        # suite (E3, E5, Business Premium and the suite names) stays not known beside a part number the report does not
        # know, as an education or government suite may carry it under a name of its own. An add-on is sold under its
        # own part number, and never without the plans that make it (verify: Microsoft's CSV of 2026-12-10 confirms the
        # step-up's plans and lists Internet and Private Access on no other add-on, but not the main Entra Suite part
        # number, whose plans bundle-list.json takes from the announcement). A plan carried under a suffix is not
        # missing: it is in $cannot, so it never counts as lacking. A feature the licence brings without showing its
        # plan (bundle-list.json, adds) proves nothing, and with no record of those nothing is ruled out.
        $skusOf = @{}; foreach ($s in @($data.suiteTokens)) { $skusOf[[string]$s.token] = @($s.skus | ForEach-Object { [string]$_ }) }
        $ruledOut = {
            param([string] $Token)
            if ($null -eq $data.adds) { return $false }
            $licences = @($data.bundles | Where-Object { [string](Get-PostureValue $_ 'token') -eq $Token -or ($skusOf.ContainsKey($Token) -and [string](Get-PostureValue $_ 'sku') -in $skusOf[$Token]) })
            if ($licences.Count -eq 0 -or @($licences | Where-Object { [string](Get-PostureValue $_ 'kind') -ne 'addon' }).Count -gt 0) { return $false }
            foreach ($b in $licences) {
                $sku = [string](Get-PostureValue $b 'sku')
                $unshown = @($(if ($data.adds.ContainsKey($sku)) { $data.adds[$sku] }))
                $lacking = @(@(Get-PostureValue $b 'features') | Where-Object { [string]$_ -notin $unshown -and $data.features.Contains([string]$_) } | ForEach-Object { [string]$data.features[[string]$_].token } | Where-Object { $_ -and $_ -in $planned -and $_ -notin $Held -and -not $cannot.Contains($_) })
                if ($lacking.Count -eq 0) { return $false }
            }
            return $true
        }
        foreach ($t in $partTokens) { if ($t -and $t -notin $planned -and $t -notin $Held -and -not $cannot.Contains($t) -and -not (& $ruledOut $t)) { $cannot[$t] = $unknownParts } }
    }
    return $cannot
}

function Get-PostureSubscriptionLicence {
    <#
    .SYNOPSIS
        The licence tokens a tenant's subscriptions carry, for the licence gate when the profile lists none and for
        the Run Health note on a profile's licences: held, and which tokens the subscriptions cannot show, or $null
        when 01-subscribed-skus was not read whole.
    .DESCRIPTION
        Read whole: the file is there, not read in part, not left from an earlier attempt, has a row, and every row
        says its state (capabilityStatus) and its service plans by name. held is Get-PostureLicenseToken of the rows,
        with the broad token of each suite name among them (E5 for M365E5 or O365E5), as the subscriptions carried it
        before the suite names, so a profile's E5 is never told to go. cannotShow is Get-PostureUnshownLicence.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence)

    $ErrorActionPreference = 'Stop'
    $name = '01-subscribed-skus'
    if ($name -in @(Get-PostureStaleEvidence -Folder $Evidence)) { return $null }
    if (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq $name }).Count -gt 0) { return $null }
    $rows = @(@($(Read-PostureEvidenceFile -Folder $Evidence -Name $name)) | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return $null }
    $silent = @($rows | Where-Object { -not [string](Get-PostureValue $_ 'capabilityStatus') -or -not (Test-PostureValuePresent $_ 'servicePlans') -or @(@(Get-PostureValue $_ 'servicePlans') | Where-Object { -not [string](Get-PostureValue $_ 'servicePlanName') }).Count -gt 0 })
    if ($silent.Count -gt 0) { return $null }
    $held = [System.Collections.Generic.List[string]]::new([string[]]@(Get-PostureLicenseToken -Sku $rows))
    $suites = Get-PostureSuiteToken
    foreach ($t in @($held)) { if ($suites.ContainsKey($t) -and $suites[$t].suite -and -not $held.Contains($suites[$t].suite)) { $held.Add($suites[$t].suite) } }
    $cannot = Get-PostureUnshownLicence -Sku $rows -Held @($held)
    return @{ held = @($held); cannotShow = @($cannot.get_Keys()) }
}

function Get-PostureHeldLicence {
    <#
    .SYNOPSIS
        The licence tokens the tenant holds, from the one source the licence gate reads: the profile's list when a
        profile is there and names licences, else what the subscriptions carry when 01-subscribed-skus was read whole
        (Get-PostureSubscriptionLicence). $null when neither says.
    .DESCRIPTION
        Returns held (the tokens), cannotShow (tokens the source cannot tell either way), gate (held, with the broad
        token of each suite name in it, which is what a check's licence list is matched against) and source
        ('profile' or 'subscriptions'). The engine gates checks on this answer, and a fact provider that weighs a
        licence reads it too, so the two never disagree about what the tenant holds.
        From the profile, held is its list with what each suite name in it brings (Expand-PostureLicenceToken), and
        cannotShow is what the profile records as not known (licensesUnknown: what New-PostureProfile found the
        subscriptions could not show), less what the list names and what this run's subscriptions, read whole, show
        is not held, and, in a profile written by hand (no licensesUnknown
        record), what a suite name in the list whose part numbers bundles.json does not list could bring
        (Get-PostureUnresolvedLicence). A token there is neither held nor missing.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [AllowNull()] [System.Collections.IDictionary] $OrgProfile
    )

    $ErrorActionPreference = 'Stop'
    $named = @($(if ($null -ne $OrgProfile -and $OrgProfile.Contains('licenses')) { $OrgProfile['licenses'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $suites = Get-PostureSuiteToken
    $gateOf = { param([string[]] $Held) @(@($Held) + @($Held | Where-Object { $suites.ContainsKey($_) -and $suites[$_].suite } | ForEach-Object { $suites[$_].suite }) | Select-Object -Unique) }
    if ($null -ne $OrgProfile -and $OrgProfile.Contains('present') -and $OrgProfile['present'] -and $named.Count -gt 0) {
        $held = @(Expand-PostureLicenceToken -Token $named)
        $unknownMap = $(if ($OrgProfile.Contains('licensesUnknown')) { $OrgProfile['licensesUnknown'] })
        $unknown = @($(if ($unknownMap -is [System.Collections.IDictionary]) { @($unknownMap.get_Keys()) }) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Where-Object { $_ -notin $held })
        # What the profile records as not known is what the subscriptions it was made from could not show. Where this
        # run's subscriptions, read whole, show such a token is not held (neither held nor one they cannot show), it is
        # settled: the profile's list holds every licence they show, and it does not list the token. One they show is
        # held stays not known: the profile is behind, and is not read as saying the licence is missing.
        if ($unknown.Count -gt 0) {
            $now = Get-PostureSubscriptionLicence -Evidence $Evidence
            if ($now) { $unknown = @($unknown | Where-Object { $_ -in @($now.held) -or $_ -in @($now.cannotShow) }) }
        }
        # A suite name bundles.json cannot resolve (M365A5, M365G5) in a profile written by hand: what it brings is not
        # known, never nothing. A detected profile's list is complete apart from its licensesUnknown record.
        $unknown = @(@($unknown) + @((Get-PostureUnresolvedLicence -OrgProfile $OrgProfile -Held $held).tokens) | Select-Object -Unique)
        return @{ held = $held; cannotShow = $unknown; gate = @(& $gateOf $held); source = 'profile' }
    }
    $fromSubscriptions = Get-PostureSubscriptionLicence -Evidence $Evidence
    if ($fromSubscriptions) { return @{ held = @($fromSubscriptions.held); cannotShow = @($fromSubscriptions.cannotShow); gate = @(& $gateOf @($fromSubscriptions.held)); source = 'subscriptions' } }
    return $null
}

function Test-PostureHeldToken {
    <#
    .SYNOPSIS
        Whether the tenant holds one of the licence tokens, from Get-PostureHeldLicence's answer: true, false, or $null
        when that answer is $null or a token asked for is one the subscriptions cannot show.
    .DESCRIPTION
        For a fact provider that weighs a licence, so it reads the licences the way the engine's licence gate reads
        them and never takes "not known" for "not held".
    .PARAMETER Held
        What Get-PostureHeldLicence returned (held, cannotShow, source), or $null.
    .PARAMETER Token
        The tokens any one of which answers yes.
    .PARAMETER SubscriptionToken
        The tokens to ask instead when the answer came from the subscriptions, where a token can be read more exactly
        than a profile names it: a profile's E5 may mean Microsoft 365 E5, while the subscriptions tell Office 365 E5
        apart from it by its service plans.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter()] [AllowNull()] [System.Collections.IDictionary] $Held,
        [Parameter(Mandatory)] [string[]] $Token,
        [Parameter()] [string[]] $SubscriptionToken
    )

    $ErrorActionPreference = 'Stop'
    if ($null -eq $Held) { return $null }
    $want = $(if ([string]$Held['source'] -eq 'subscriptions' -and $PSBoundParameters.ContainsKey('SubscriptionToken')) { $SubscriptionToken } else { $Token })
    if (@(@($Held['held']) | Where-Object { $_ -in $want }).Count -gt 0) { return $true }
    if (@(@($Held['cannotShow']) | Where-Object { $_ -in $want }).Count -gt 0) { return $null }
    return $false
}

function Get-PostureMaesterLicence {
    <#
    .SYNOPSIS
        Two licence answers read from the subscribed SKUs the way Maester 3.0.0 reads them (Get-MtLicenseInformation),
        for the checks that must judge exactly the tenants Maester's tests judge.
    .DESCRIPTION
        Only a SKU whose capabilityStatus is Enabled counts, as in Maester. mdoPlan2 is true when such a SKU, or one
        of its service plans, has the id of Defender for Office 365 Plan 2 (THREAT_INTELLIGENCE, or its Government
        plan). exchangeLicences adds up prepaidUnits.enabled of each such SKU that holds an Exchange Online service
        plan, each SKU counted once; Maester counts trials too, so this does as well, though Microsoft speaks of
        non-trial licences for delicensing resiliency.
        A row that does not say what an answer needs makes that answer unknown ($null), never "no" or zero: a row
        without capabilityStatus or servicePlans leaves both unknown (unless Plan 2 is already seen on another row), as
        does a service plan without its id (the count only when no other plan of the row is Exchange's),
        and an enabled Exchange row without prepaidUnits.enabled leaves the count unknown. unknown says why.
    .PARAMETER Sku
        The rows of 01-subscribed-skus.json, as Graph returned them (skuId, capabilityStatus, prepaidUnits,
        servicePlans[].servicePlanId).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter()] [AllowEmptyCollection()] [object[]] $Sku = @())

    $ErrorActionPreference = 'Stop'
    $mdoPlan2 = @('8e0c0a52-6a6c-4d40-8370-dd62790dcd70', '900018f1-0cdb-4ecb-94d4-90281760fdc6')
    $exchange = @('efb87545-963c-4e0d-99df-69c6916d9eb0', '9aaf7827-d63c-4b61-89c3-182f06f82e5c', '8c3069c0-ccdb-44be-ab77-986203a67df2', 'e9b4930a-925f-45e2-ac2a-3f7788ca6fdd', '4a82b400-a79f-41a4-b4e2-e94f5787b113', '1126bef5-da20-4f07-b45e-ad25d2581aa8', '90b5e015-709a-4b8b-b08e-3200f994494c', '176a09a6-7ec5-4039-ac02-b2791c6ba793')
    $plan2 = $false; $count = [long]0; $plan2Unknown = $null; $countUnknown = $null
    foreach ($s in @($Sku | Where-Object { $null -ne $_ })) {
        $name = [string](Get-PostureValue $s 'skuPartNumber'); if (-not $name) { $name = 'a subscription' }
        if (-not (Test-PostureValuePresent $s 'capabilityStatus') -or -not [string](Get-PostureValue $s 'capabilityStatus')) {
            $why = "$name does not say its state (capabilityStatus)"; if (-not $plan2Unknown) { $plan2Unknown = $why }; if (-not $countUnknown) { $countUnknown = $why }; continue
        }
        if ([string](Get-PostureValue $s 'capabilityStatus') -ne 'Enabled') { continue }
        if (([string](Get-PostureValue $s 'skuId')).ToLowerInvariant() -in $mdoPlan2) { $plan2 = $true }
        if (-not (Test-PostureValuePresent $s 'servicePlans')) {
            $why = "$name does not list its service plans (servicePlans)"; if (-not $plan2Unknown) { $plan2Unknown = $why }; if (-not $countUnknown) { $countUnknown = $why }; continue
        }
        $plans = @(@(Get-PostureValue $s 'servicePlans') | Where-Object { $_ } | ForEach-Object { ([string](Get-PostureValue $_ 'servicePlanId')).ToLowerInvariant() })
        if (@($plans | Where-Object { $_ -in $mdoPlan2 }).Count -gt 0) { $plan2 = $true }
        $hasExchange = @($plans | Where-Object { $_ -in $exchange }).Count -gt 0
        # A plan without an id could be either.
        if (@($plans | Where-Object { -not $_ }).Count -gt 0) {
            $why = "$name lists a service plan without its id (servicePlanId)"
            if (-not $plan2Unknown) { $plan2Unknown = $why }
            if (-not $hasExchange -and -not $countUnknown) { $countUnknown = $why }
        }
        if ($hasExchange) {
            $enabled = Get-PostureValue $s 'prepaidUnits.enabled'
            if ($null -eq $enabled -or "$enabled" -eq '') { if (-not $countUnknown) { $countUnknown = "$name does not say how many licences it holds (prepaidUnits.enabled)" } }
            elseif ([long]$enabled -gt 0) { $count += [long]$enabled }
        }
    }
    return @{
        mdoPlan2 = $(if ($plan2) { $true } elseif ($plan2Unknown) { $null } else { $false })
        exchangeLicences = $(if ($countUnknown) { $null } else { $count })
        unknown = @{ mdoPlan2 = $(if ($plan2) { $null } else { $plan2Unknown }); exchangeLicences = $countUnknown }
    }
}
