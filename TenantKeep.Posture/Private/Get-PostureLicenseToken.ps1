# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The licensing data files, read once per session.
$script:PostureLicensingData = $null

function Get-PostureLicensingData {
    <#
    .SYNOPSIS
        licensing/features.json, bundles.json, goals.json and free-licences.json, read once per session: the one place
        plan names, SKUs, goals and the free licences live.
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
    $byId = [ordered]@{}; foreach ($f in $features.features) { $byId[[string]$f.id] = $f }
    $script:PostureLicensingData = @{
        path = $Path; features = $byId; bundles = @($bundles.bundles); goals = @($goals.goals); free = @($free.licences | Where-Object { $_ })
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

function Get-PostureLicenseToken {
    <#
    .SYNOPSIS
        Maps subscribed SKUs to the licence tokens the check catalog gates on (P1, P2, Intune, MDE2, Purview, ...).
    .DESCRIPTION
        Feature tokens come from the service plans (licensing/features.json), so a bundle such as Business Premium
        yields P1, Intune, MDO1 and MDEBusiness; bundle tokens (E3, E5, BusinessPremium, EntraSuite, IntuneSuite,
        Copilot) come from the SKU itself (licensing/bundles.json).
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
    foreach ($s in $Sku) {
        if ($null -eq $s) { continue }
        $status = [string](Get-PostureValue $s 'capabilityStatus'); if (-not $status) { $status = [string](Get-PostureValue $s 'CapabilityStatus') }
        if ($status -in 'Suspended', 'Deleted', 'LockedOut') { continue }
        $part = [string](Get-PostureValue $s 'skuPartNumber'); if (-not $part) { $part = [string](Get-PostureValue $s 'SkuPartNumber') }
        if ($part -and $bundleToken.ContainsKey($part)) { $null = $tokens.Add($bundleToken[$part]) }
    }
    return @($tokens | Sort-Object)
}

function Get-PostureSubscriptionLicence {
    <#
    .SYNOPSIS
        The licence tokens a tenant's subscriptions carry, for the licence gate when the profile lists none and for
        the Run Health note on a profile's licences: held, and which tokens the subscriptions cannot show, or $null
        when 01-subscribed-skus was not read whole.
    .DESCRIPTION
        Read whole: the file is there, not read in part, not left from an earlier attempt, has a row, and every row
        says its state (capabilityStatus) and its service plans by name. held is Get-PostureLicenseToken of the rows.
        cannotShow is what the subscriptions cannot tell either way, so no check is gated on it and no profile is told
        to drop it:
          - a feature with no service plan Microsoft names (SAM, licensing/features.json), unless held through what
            implies it;
          - a feature whose plan is carried under its name with a suffix the report does not list (INTUNE_A_GOV-like
            names of a government or sovereign cloud), on a subscription that is not suspended;
          - the suite tokens that come from a part number alone (bundles.json: E3, E5, BusinessPremium, EntraSuite),
            while an enabled subscription's part number is one the report does not know (Get-PostureKnownSku): an
            education or government suite carries the same features under a name of its own.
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
    $held = @(Get-PostureLicenseToken -Sku $rows)
    $data = Get-PostureLicensingData
    $planned = @($data.features.get_Values() | Where-Object { @($_.plans | Where-Object { $_ }).Count -gt 0 } | ForEach-Object { [string]$_.token } | Where-Object { $_ })
    $cannot = [System.Collections.Generic.List[string]]::new()
    foreach ($f in $data.features.get_Values()) { $t = [string]$f.token; if ($t -and $t -notin $planned -and $t -notin $held -and -not $cannot.Contains($t)) { $cannot.Add($t) } }
    # A plan named as one of a feature's plans with a suffix (INTUNE_A_GOV beside INTUNE_A, in a government or
    # sovereign cloud) on a subscription that is not suspended: the feature may be held under a name this report does
    # not list, so it is not known to be missing.
    $carriedPlans = @(foreach ($r in $rows) { if ([string](Get-PostureValue $r 'capabilityStatus') -notin 'Suspended', 'Deleted', 'LockedOut') { foreach ($sp in @(Get-PostureValue $r 'servicePlans')) { [string](Get-PostureValue $sp 'servicePlanName') } } })
    foreach ($f in $data.features.get_Values()) {
        $t = [string]$f.token
        if (-not $t -or $t -in $held -or $cannot.Contains($t)) { continue }
        $like = @(@($f.plans | Where-Object { $_ }) | ForEach-Object { [string]$_ })
        if (@($carriedPlans | Where-Object { $p = $_; @($like | Where-Object { $p -ne $_ -and $p.StartsWith("$($_)_", [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }).Count -gt 0) { $cannot.Add($t) }
    }
    $known = Get-PostureKnownSku
    $unknownSuite = @($rows | Where-Object { [string](Get-PostureValue $_ 'capabilityStatus') -notin 'Suspended', 'Deleted', 'LockedOut' -and -not $known.Contains(([string](Get-PostureValue $_ 'skuPartNumber')).Trim()) }).Count -gt 0
    if ($unknownSuite) { foreach ($b in $data.bundles) { $t = [string](Get-PostureValue $b 'token'); if ($t -and $t -notin $planned -and $t -notin $held -and -not $cannot.Contains($t)) { $cannot.Add($t) } } }
    return @{ held = $held; cannotShow = @($cannot) }
}

function Get-PostureHeldLicence {
    <#
    .SYNOPSIS
        The licence tokens the tenant holds, from the one source the licence gate reads: the profile's list when a
        profile is there and names licences, else what the subscriptions carry when 01-subscribed-skus was read whole
        (Get-PostureSubscriptionLicence). $null when neither says.
    .DESCRIPTION
        Returns held (the tokens), cannotShow (tokens the subscriptions cannot tell either way, empty for the profile)
        and source ('profile' or 'subscriptions'). The engine gates checks on this answer, and a fact provider that
        weighs a licence reads it too, so the two never disagree about what the tenant holds.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [AllowNull()] [System.Collections.IDictionary] $OrgProfile
    )

    $ErrorActionPreference = 'Stop'
    $named = @($(if ($null -ne $OrgProfile -and $OrgProfile.Contains('licenses')) { $OrgProfile['licenses'] }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if ($null -ne $OrgProfile -and $OrgProfile.Contains('present') -and $OrgProfile['present'] -and $named.Count -gt 0) { return @{ held = $named; cannotShow = @(); source = 'profile' } }
    $fromSubscriptions = Get-PostureSubscriptionLicence -Evidence $Evidence
    if ($fromSubscriptions) { return @{ held = @($fromSubscriptions.held); cannotShow = @($fromSubscriptions.cannotShow); source = 'subscriptions' } }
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
        Two licence answers read from the subscribed SKUs the way Maester 2.3.0 reads them (Get-MtLicenseInformation),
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
