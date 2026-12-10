# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# What docs/accuracy.md says about each shipped check, and the rules of the tests it reports on, in one place.
#
# The page says, for every check, which automated proof exists. Each column is worked out from the same data and the
# same rules the test it names runs on, and the tests use the rules from here, so the page cannot claim coverage a
# test does not give:
#   - the violation fixtures: Get-ViolationFixtureCase, which ReferenceViolations.Tests.ps1 and its two other parts run
#     a case for each of;
#   - the tenant EvidenceDegradation.Tests.ps1 takes evidence away from: New-DegradationTenant, with Get-AccuracyStatus
#     for its first evaluation, and what each check needs of it: Get-EvidenceNeed;
#   - the checks PropertyContract.Tests.ps1 finds depending on a property: Get-PropertyContractCheck, read from that
#     test's own list;
#   - the checks PartialReadFixture.Tests.ps1 shows on a file read in part, and losing their answer when a file is
#     gone, each on a fixture of its own: Get-PartialReadFixtureCheck and Get-MissingFileFixtureCheck, read from that
#     test's own two lists.
# build.ps1 -Task Accuracy writes the page (Get-AccuracyPage); Accuracy.Tests.ps1 holds the committed page to it.
#
# Dot-sourced after the module is imported. Nothing here signs in or reads a tenant: the tenant is the made-up demo.

function New-DegradationTenant {
    <#
    .SYNOPSIS
        Builds the made-up tenant EvidenceDegradation.Tests.ps1 takes evidence away from, under a folder.
    .DESCRIPTION
        The demo with its Active Directory half (samples/demo -Hybrid), with the Azure collector's files from the
        made-up tenant of the Azure collection tests (tests/Fixtures/AzureFixture.ps1), and a profile that runs
        workloads in Azure, so that the Azure checks are judged too. Only Azure files the demo does not have are
        added. Microsoft's services are stood in for by functions defined for the one collection, in the module's
        scope, so no session and no test framework is needed: build.ps1 builds the same tenant as the test.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [string] $Path)

    if (-not $PSCmdlet.ShouldProcess($Path, 'Build the made-up tenant')) { return }
    $made = & (Join-Path $PSScriptRoot '..' '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $Path 'fernquill') -Hybrid
    $azure = Join-Path $Path 'azure'
    & (Get-Module TenantKeep.Posture) {
        param([string] $Out, [string] $AzureFixture)
        # Defined in this scope, these answer every call the collection makes below it, and are gone after.
        . $AzureFixture
        $graph = Get-Command -Name Invoke-PostureGraphRequest -CommandType Function
        function Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
        function Test-PostureAzureSession { param([string] $TenantId) $true }
        function Invoke-PostureAzureQuery { param([Parameter(Mandatory)] [string] $Query, [int] $PageSize = 1000) @(Get-AzureFixtureQuery -Query $Query) }
        function Invoke-PostureAzureRequest { param([Parameter(Mandatory)] [string] $Path, [switch] $Single) @(Get-AzureFixtureRequest -Path $Path) }
        function Invoke-PostureCostQuery { param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [System.Collections.IDictionary] $Query) if ($Path -match '/subscriptions/sub-1/') { @([ordered]@{ Cost = 12.5; ServiceName = 'Microsoft 365 Backup'; Currency = 'USD' }) } else { @() } }
        function Invoke-PostureGraphRequest {
            param([Parameter(Mandatory)] [string] $Uri, [string] $Method = 'GET', [hashtable] $Body, [Parameter(Mandatory)] [string] $ApiVersion, [switch] $Single, [scriptblock] $OnPage, [string] $StartAt, [string] $Label, [hashtable] $Headers)
            if ($Uri -like 'solutions/backupRestore*') { if ($Uri -match 'ProtectionPolicies') { @(@{ status = 'active' }) } else { @{ serviceStatus = @{ status = 'enabled' } } } }
            else { & $graph @PSBoundParameters }
        }
        $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $Out -WarningAction SilentlyContinue 6>$null
    } $azure (Join-Path $PSScriptRoot 'AzureFixture.ps1')
    foreach ($f in @(Get-ChildItem -LiteralPath $azure -Recurse -File -Filter 'az-*.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $made.Evidence $f.Name))) { Copy-Item -LiteralPath $f.FullName -Destination $made.Evidence }
    }
    $profileDoc = Get-Content -Raw -LiteralPath (Join-Path $made.Client 'profile.json') | ConvertFrom-Json -AsHashtable
    $profileDoc['azure'] = 'workloads'
    $profilePath = Join-Path $Path 'profile.json'
    [System.IO.File]::WriteAllText($profilePath, (ConvertTo-Json -InputObject $profileDoc -Depth 10))
    [pscustomobject]@{ Evidence = $made.Evidence; ProfilePath = $profilePath; Client = $made.Client }
}

function Get-AccuracyStatus {
    <#
    .SYNOPSIS
        Evaluates every shipped check once against a tenant, as EvidenceDegradation.Tests.ps1 does first: the standard
        baseline, no exceptions, the full tier. Returns each check's status by id.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence, [Parameter(Mandatory)] [string] $ProfilePath)

    & (Get-Module TenantKeep.Posture) {
        param([string] $Ev, [string] $ProfilePath)
        $held = Get-Variable -Scope Script -Name PostureEntitlementOverride -ValueOnly -ErrorAction SilentlyContinue
        $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
        try {
            Clear-PostureEvidenceCache -Confirm:$false
            $run = Invoke-PostureCheckEvaluation -Catalog (Import-PostureCheckCatalog) -Baseline (Import-PostureBaseline -Baseline 'standard') -OrgProfile (Import-PostureProfile -Path $ProfilePath) -Exception @() -Evidence $Ev -Entitlement (Get-PostureEntitlement -Evidence $Ev)
            $status = @{}
            foreach ($r in @($run.results)) { $status[[string]$r.id] = [string]$r.status }
            $status
        }
        finally {
            Clear-PostureEvidenceCache -Confirm:$false
            $script:PostureEntitlementOverride = $held
        }
    } $Evidence $ProfilePath
}

function Get-EvidenceNeed {
    <#
    .SYNOPSIS
        What each check names and needs of a folder's evidence files, by the evidence contract.
    .DESCRIPTION
        A check needs a file in its evidence that is neither optional nor in an any-of group, and the only member of
        an any-of group that is in the folder. Returns, by check id: Named (every name it gives: evidence, optional and
        any-of), Needs (the names it needs), and Spread (how many of its any-of groups have two or more members in the
        folder, so that taking one away leaves the check another to judge on). Names are without .json or .csv.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Catalog, [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Files)

    $name = { param($x) ([string]$x) -replace '\.(json|csv)$', '' }
    $out = @{}
    foreach ($c in $Catalog['checks']) {
        $groups = [System.Collections.Generic.List[object]]::new()
        if ($c.Contains('evidenceAnyOf') -and $null -ne $c['evidenceAnyOf']) { foreach ($g in [object[]]$c['evidenceAnyOf']) { $groups.Add(@(@($g) | ForEach-Object { & $name $_ })) } }
        $grouped = @(foreach ($g in $groups) { foreach ($n in $g) { $n } })
        $optional = @($(if ($c.Contains('evidenceOptional')) { $c['evidenceOptional'] }) | ForEach-Object { & $name $_ })
        $evidence = @($c['evidence'] | ForEach-Object { & $name $_ })
        $wanted = @($evidence | Where-Object { $_ -notin $optional -and $_ -notin $grouped })
        $spread = 0
        foreach ($g in $groups) {
            $there = @($g | Where-Object { $_ -in $Files })
            if ($there.Count -eq 1) { $wanted += $there } elseif ($there.Count -gt 1) { $spread++ }
        }
        $out[[string]$c['id']] = [pscustomobject]@{
            Named  = @(@($evidence) + @($optional) + @($grouped) | Select-Object -Unique)
            Needs  = @($wanted | Select-Object -Unique)
            Spread = $spread
        }
    }
    $out
}

function Get-ViolationFixtureCase {
    <#
    .SYNOPSIS
        The violation fixtures of tests/Fixtures/reference-violations/, one case each, as the
        ReferenceViolations test files run them.
    .DESCRIPTION
        For each item of CISA SCuBA, Maester and the Zero Trust Assessment that a check covers: <item id>.json, and
        each <item id>__<case>.json beside it. -Owed says of an item with no <item id>.json whether it is owed one; an
        owed item gets a case naming the file it should have, which those files fail. Without -Owed only fixtures that
        are there are returned.
    #>
    [CmdletBinding()]
    [OutputType([hashtable[]])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Coverage, [Parameter(Mandatory)] [string] $FixtureRoot, [scriptblock] $Owed)

    foreach ($reference in @($Coverage | Where-Object { $_.name -in 'cisa-scuba', 'maester', 'zero-trust-assessment' })) {
        foreach ($item in @($reference.items | Where-Object { $_.checks.Count -gt 0 })) {
            $file = Join-Path $FixtureRoot $reference.name "$($item.id).json"
            $owedHere = $(if ($Owed) { [bool](& $Owed $reference.name $item.id) } else { $false })
            if ($owedHere -or (Test-Path -LiteralPath $file)) { @{ Reference = $reference.name; Id = $item.id; Checks = @($item.checks); File = $file; CheckList = ($item.checks -join ', '); Case = '' } }
            # A second way to break the same item, where one fixture cannot show every reading: <item id>__<case>.json
            # (no item id holds two underscores; Maester's hold hyphens).
            foreach ($more in @(Get-ChildItem -LiteralPath (Join-Path $FixtureRoot $reference.name) -Filter "$($item.id)__*.json" -ErrorAction SilentlyContinue | Sort-Object Name)) {
                @{ Reference = $reference.name; Id = $item.id; Checks = @($item.checks); File = $more.FullName; CheckList = ($item.checks -join ', '); Case = " ($($more.BaseName.Substring($item.id.Length + 2)))" }
            }
        }
    }
}

function Get-PropertyContractCheck {
    <#
    .SYNOPSIS
        The checks PropertyContract.Tests.ps1 finds depending on a property of a file: its own list, read from the test.
    .DESCRIPTION
        The test fails when a check on the list is no longer found depending on a property, and when a property a
        check depends on is taken away and the check keeps its answer. The list is read from the -ForEach of the test
        named "finds <_> depending on a property of a file", so the page and the test use the one list.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path)

    Get-TestForEachList -Path $Path -Name 'finds <_> depending on a property of a file'
}

function Get-PartialReadFixtureCheck {
    <#
    .SYNOPSIS
        The checks PartialReadFixture.Tests.ps1 shows on a file read in part, each on a fixture of its own: its own list.
    .DESCRIPTION
        The test fails when a check on the list keeps a fail on a file read in part without declaring its findings
        stand, or passes on one. The list is read from the -ForEach of the test named "shows <_> on a file read in part:
        a fail stands only where its findings stand, and it never passes", so the page and the test use the one list.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path)

    Get-TestForEachList -Path $Path -Name 'shows <_> on a file read in part: a fail stands only where its findings stand, and it never passes'
}

function Get-MissingFileFixtureCheck {
    <#
    .SYNOPSIS
        The checks PartialReadFixture.Tests.ps1 shows losing their answer when a file they need is gone, each on a
        fixture of its own: its own list.
    .DESCRIPTION
        The test fails when a check on the list keeps an answer with a file it needs taken away. The list is read from
        the -ForEach of the test named "shows <_> losing its answer when a file it needs is gone", so the page and the
        test use the one list.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path)

    Get-TestForEachList -Path $Path -Name 'shows <_> losing its answer when a file it needs is gone'
}

function Get-TestForEachList {
    <#
    .SYNOPSIS
        The strings of the -ForEach list of the one test (It) of a file with the name given. Throws when the file has no
        such test, or more than one, or the test has no list: an empty answer would mark every check no.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Name)

    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
    $its = @($ast.FindAll({
                param($n)
                $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'It' -and
                @($n.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.Value -eq $Name }).Count -gt 0
            }, $true))
    if ($its.Count -ne 1) { throw "$Path has $($its.Count) tests named '$Name'; expected one." }
    $elements = @($its[0].CommandElements)
    $at = [array]::IndexOf(@($elements | ForEach-Object { $(if ($_ -is [System.Management.Automation.Language.CommandParameterAst]) { $_.ParameterName } else { '' }) }), 'ForEach')
    if ($at -lt 0 -or $at + 1 -ge $elements.Count) { throw "The test '$Name' in $Path has no -ForEach list." }
    $ids = @($elements[$at + 1].FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
    if ($ids.Count -eq 0) { throw "The -ForEach list of '$Name' in $Path names no check." }
    $ids
}

function Get-AccuracyBaseline {
    <#
    .SYNOPSIS
        The one evaluation docs/accuracy.md needs: the tenant of EvidenceDegradation.Tests.ps1, built in a folder of
        its own and evaluated once. Returns the evidence names in it and each check's status.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [string] $Path)

    $tenant = New-DegradationTenant -Path $Path
    $files = @(Get-ChildItem -LiteralPath $tenant.Evidence -File | Where-Object { $_.Extension -in '.json', '.csv' } | ForEach-Object { $_.BaseName } | Sort-Object -Unique)
    [pscustomobject]@{ Files = $files; Status = (Get-AccuracyStatus -Evidence $tenant.Evidence -ProfilePath $tenant.ProfilePath) }
}

function Get-AccuracyPage {
    <#
    .SYNOPSIS
        The text of docs/accuracy.md: for every shipped check, which automated proof exists, and every gap.
    .DESCRIPTION
        -Root is the repository, -FixtureRoot the violation fixtures (tests/Fixtures/reference-violations unless
        given), -PropertyContract and -PartialReadFixture the test files whose lists are read
        (tests/PropertyContract.Tests.ps1 and tests/PartialReadFixture.Tests.ps1 unless given), and -Baseline what
        Get-AccuracyBaseline returned. Returns the page as Markdown, with the rows it was made from.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Root,
        [Parameter(Mandatory)] [pscustomobject] $Baseline,
        [string] $FixtureRoot = (Join-Path $Root 'tests' 'Fixtures' 'reference-violations'),
        [string] $PropertyContract = (Join-Path $Root 'tests' 'PropertyContract.Tests.ps1'),
        [string] $PartialReadFixture = (Join-Path $Root 'tests' 'PartialReadFixture.Tests.ps1')
    )

    $catalog = & (Get-Module TenantKeep.Posture) { Import-PostureCheckCatalog }
    $coverage = & (Get-Module TenantKeep.Posture) { param($Catalog) Get-PostureReferenceCoverage -Catalog $Catalog } $catalog
    $labels = @{ 'cisa-scuba' = 'SCuBA'; maester = 'Maester'; 'zero-trust-assessment' = 'Zero Trust' }

    # Fails on a violation, and passes when compliant: a check named by an item with a fixture fails on the fixture,
    # and passes on the base the fixture starts from (References.Tests.ps1, 'starts from a base where every check a
    # fixture judges passes').
    $fixtureOf = @{}
    foreach ($case in @(Get-ViolationFixtureCase -Coverage @($coverage) -FixtureRoot $FixtureRoot)) {
        foreach ($id in $case.Checks) {
            if (-not $fixtureOf.ContainsKey($id)) { $fixtureOf[$id] = [System.Collections.Generic.List[string]]::new() }
            $label = "$($labels[$case.Reference]) $($case.Id)"
            if (-not $fixtureOf[$id].Contains($label)) { $fixtureOf[$id].Add($label) }
        }
    }
    $property = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-PropertyContractCheck -Path $PropertyContract), [System.StringComparer]::Ordinal)
    $partialFixture = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-PartialReadFixtureCheck -Path $PartialReadFixture), [System.StringComparer]::Ordinal)
    $missingFixture = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-MissingFileFixtureCheck -Path $PartialReadFixture), [System.StringComparer]::Ordinal)
    $need = Get-EvidenceNeed -Catalog $catalog -Files $Baseline.Files

    $catalogDoc = Get-Content -Raw -LiteralPath (Join-Path $Root 'checks' 'catalog.json') | ConvertFrom-Json
    $order = @($catalogDoc.domains | ForEach-Object { [string]$_.key })
    $domainLabel = @{}; foreach ($d in @($catalogDoc.domains)) { $domainLabel[[string]$d.key] = [string]$d.label }
    $checks = @($catalog['checks'] | Sort-Object { [array]::IndexOf($order, [string]$_['domain']) }, { [string]$_['id'] })

    $rows = foreach ($c in $checks) {
        $id = [string]$c['id']
        $n = $need[$id]
        $judged = $Baseline.Status.ContainsKey($id) -and $Baseline.Status[$id] -in 'pass', 'fail'
        $present = @($n.Needs | Where-Object { $_ -in $Baseline.Files })
        # Taking a file away (EvidenceDegradation.Tests.ps1, 'takes answers away'): every file a judged check needs is
        # taken away alone, and the check must lose its answer. An any-of group with two or more members in the tenant
        # never has all of them taken away at once. A check the tenant does not judge is shown the same way when
        # PartialReadFixture.Tests.ps1 lists it, on a fixture of its own, which it refuses for a check with an any-of
        # group.
        $missing = $(if ($n.Needs.Count -eq 0 -and $n.Spread -eq 0) { 'none needed' }
            elseif ((-not $judged -or $present.Count -eq 0) -and -not $missingFixture.Contains($id)) { 'no' }
            elseif ($n.Spread -gt 0) { 'partly' }
            else { 'yes' })
        # Read in part (EvidenceDegradation.Tests.ps1, 'passes no check that needs a file read in part'): a judged check
        # never passes; one that does not say its findings stand has no answer. A check the tenant does not judge is
        # shown the same way when PartialReadFixture.Tests.ps1 lists it, on a fixture of its own.
        $stands = [string]$(if ($c.Contains('evidencePartial')) { $c['evidencePartial'] }) -eq 'findingsStand'
        $partial = $(if ($n.Needs.Count -eq 0 -and $n.Spread -eq 0) { 'none needed' }
            elseif ((-not $judged -or $present.Count -eq 0) -and -not $partialFixture.Contains($id)) { 'no' }
            elseif ($stands) { 'never passes' }
            else { 'no answer' })
        [pscustomobject]@{
            Id = $id; Title = [string]$c['title']; Domain = [string]$c['domain']
            Fixtures = @($(if ($fixtureOf.ContainsKey($id)) { $fixtureOf[$id] }))
            Property = $property.Contains($id); Missing = $missing; Partial = $partial; Stands = $stands
        }
    }
    $rows = @($rows)

    $esc = { param([string] $x) $x -replace '\|', '\|' }
    $count = { param([scriptblock] $Where) @($rows | Where-Object $Where).Count }
    $total = $rows.Count
    $md = [System.Collections.Generic.List[string]]::new()
    $add = { param([string[]] $Line) foreach ($l in $Line) { $md.Add($l) } }

    & $add '# Assessment accuracy', ''
    & $add "Generated by ``build.ps1 -Task Accuracy`` from the catalog, the test fixtures and the tests' own lists; never edited by hand. ``tests/Accuracy.Tests.ps1`` fails when this page and the generator disagree.", ''
    & $add '## What correct means', ''
    & $add 'Every check gives one of three answers about the tenant: pass, fail or not applicable (the check does not apply to this tenant, its licence or its profile). There is a fourth answer, not evaluated, for a check that could not be judged: a file it needs was not collected, a value it reads was not there, or a read failed. Two more answers record a decision rather than a reading: covered by another product, and an accepted risk. Missing data never reads as pass or fail. A check that cannot see what it needs says so and names what was missing.', ''
    & $add 'This page says, for every check the product ships, which automated test proves which part of that. A column says yes only when a test fails if the claim stops being true. The tests run on made-up evidence: the demo tenant in `samples/demo` and fixtures built from it. No column here was seen against a live tenant; behaviour against Microsoft''s real services is not what these tests prove.', ''
    & $add '## The tests', ''
    & $add '- [`tests/References.Tests.ps1`](../tests/References.Tests.ps1), with its cases in [`tests/ReferenceViolations.Tests.ps1`](../tests/ReferenceViolations.Tests.ps1), [`tests/ReferenceViolationsSecond.Tests.ps1`](../tests/ReferenceViolationsSecond.Tests.ps1) and [`tests/ReferenceViolationsThird.Tests.ps1`](../tests/ReferenceViolationsThird.Tests.ps1) and the fixtures in [`tests/Fixtures/reference-violations/`](../tests/Fixtures/reference-violations/): for an item of CISA SCuBA, Maester or Microsoft''s Zero Trust Assessment that a check covers, a fixture breaks the item on purpose in the demo tenant''s evidence, and every check that names the item must fail. Each fixture starts from a base that brings the demo up to every item, and every check a fixture judges must pass on that base. That gives the first two columns.'
    & $add '- [`tests/EvidenceDegradation.Tests.ps1`](../tests/EvidenceDegradation.Tests.ps1): over the demo tenant with its Active Directory half and made-up Azure files, every evidence file is taken away in turn, and then marked as read in part (written by a step that then failed). A check that was judged and needs the file must lose its answer when it is gone; when it is read in part, no check that needs it may pass, and one that does not say its findings stand (`evidencePartial: "findingsStand"`) must have no answer. No fail may ever turn into a pass. That gives the third and fifth columns. Those columns rest on the run over every file, which CI''s property-contract job and the release workflow make (`-FullEvidence`, which sets `TKP_EVIDENCE_FULL=1`); by default, in the gate, the pre-push hook and CI''s test matrix, the test takes a fixed sample instead: for each domain the file the most of its checks need, the two subscription lists and a list read a row at a time (on the demo tenant, which writes no CSV, that list is read through its JSON).'
    & $add '- [`tests/PartialReadFixture.Tests.ps1`](../tests/PartialReadFixture.Tests.ps1): the same read-in-part and missing-file rules for a check the demo tenant leaves with no answer, on evidence written for it: each file it needs is marked read in part, a fail stands only where its findings stand, and it never passes; and each is taken away, and the check has no answer. It lists no check with an any-of group. The checks on its two lists count in the File gone and Read in part columns too.'
    & $add '- [`tests/PropertyContract.Tests.ps1`](../tests/PropertyContract.Tests.ps1): every property a check reads is changed and then taken out of every row of its file, and a check that depends on it must then have no answer, or only a fail that says it was judged on part of the data; it may never pass. A read whose caller marks it `-AbsentIsAnswer`, because the property not being there is itself the answer, is exempt, and so are the seven reads on the test''s written list where an empty CSV cell is Microsoft''s answer of no value. The test lists the checks it must find depending on a property and fails when one drops out. That gives the fourth column. It runs in its own CI job (`TKP_PROPERTY_CONTRACT=1`).'
    & $add '- [`tests/FailedReads.Tests.ps1`](../tests/FailedReads.Tests.ps1): each collector is run with reads refused, and no file a failed read wrote may be taken as whole. It also holds the read-in-part rule on the cloud-only demo, and that a check whose findings stand keeps a fail there. It is not counted separately below.'
    & $add '- [`tests/EvidenceContract.Tests.ps1`](../tests/EvidenceContract.Tests.ps1) and [`tests/EvidenceContractSecond.Tests.ps1`](../tests/EvidenceContractSecond.Tests.ps1): the same missing-file rule on the demo''s hybrid half without Azure, and that a file a check does not name never changes its answer.', ''
    & $add 'To run them again:', ''
    & $add '```powershell', './build.ps1 -Task Test -FullEvidence -TestPath tests/References.Tests.ps1, tests/ReferenceViolations.Tests.ps1, tests/ReferenceViolationsSecond.Tests.ps1, tests/ReferenceViolationsThird.Tests.ps1, tests/EvidenceDegradation.Tests.ps1, tests/PartialReadFixture.Tests.ps1, tests/FailedReads.Tests.ps1, tests/PropertyContract.Tests.ps1', './build.ps1 -Task Accuracy   # writes this page again', '```', ''
    & $add '## What this page does not count', ''
    & $add '- A check''s answer in the demo tenant itself. No test pins it check by check, so a pass or fail there is not proof of anything and is not shown.'
    & $add '- The tests of each domain''s facts (for example `tests/EmailFacts.Tests.ps1`), which judge many checks on made-up evidence written for the case. Which checks they prove cannot be worked out from data, so they are left out rather than guessed at. A check marked no here may still be tested there.'
    & $add '- An any-of group (`evidenceAnyOf`) with two or more of its files in the tenant: taking one away leaves the check another to judge on, and the test never takes them all away at once. Such a check is marked partly. The Read in part column holds for files a check needs outright: a whole any-of group is never marked read in part.'
    & $add '- A profile that names no licences. The tenant these tests use states its licences, so the engine never takes them from the subscription list. With no licences in the profile it does, and taking `01-subscribed-skus` away then leaves the licences not known: every check that names a licence is not evaluated, and says the licences are not known. EvidenceDegradation.Tests.ps1 holds that case on its own, apart from the rules above.', ''
    & $add '## Reading the score', ''
    & $add 'The report''s score is a weighted pass rate over the checks that were judged. A check with no answer leaves the score altogether, so losing evidence can raise it: take away the Azure subscription list, for example, and the failing Azure checks are no longer judged, so the score goes up. Every score, overall and on each domain''s scorecard, in the HTML report, report.md, the AI brief and findings.json, is therefore shown with its coverage: the checks judged (pass, fail, accepted risk) out of those plus the checks not evaluated, as "455 of 566 checks judged (80%)". Not applicable and covered checks count in neither. Below 90% coverage the score is labelled partial, and the label names the critical and high checks that could not be judged. EvidenceDegradation.Tests.ps1 holds that the points earned and possible never rise when evidence is lost, that a score rises only when its coverage falls, and that a score whose coverage falls below 90% is labelled partial. ScoreCoverage.Tests.ps1 fails if a score is written anywhere without its coverage.', ''

    & $add '## Totals', ''
    & $add '| Proof | Checks |', '|---|---|'
    & $add "| Checks shipped | $total |"
    & $add "| Fails on a violation fixture | $(& $count { $_.Fixtures.Count -gt 0 }) |"
    & $add "| Passes on the compliant base of a fixture | $(& $count { $_.Fixtures.Count -gt 0 }) |"
    & $add "| No answer when a file it needs is missing: every file | $(& $count { $_.Missing -eq 'yes' }) |"
    & $add "| No answer when a file it needs is missing: some files (an any-of group not taken whole) | $(& $count { $_.Missing -eq 'partly' }) |"
    & $add "| Needs no evidence file (judged from optional files or the profile) | $(& $count { $_.Missing -eq 'none needed' }) |"
    & $add "| No answer, or only a fail judged on part of the data, when a property it reads is missing; never a pass | $(& $count { $_.Property }) |"
    & $add "| Read in part: no answer | $(& $count { $_.Partial -eq 'no answer' }) |"
    & $add "| Read in part: findings stand, never passes | $(& $count { $_.Partial -eq 'never passes' }) |"
    & $add ''

    & $add '## Every check', ''
    & $add 'Columns: **Violation** names the reference items whose fixture the check fails on. **Compliant**: it passes on the base those fixtures start from. **File gone**: it loses its answer when a file it needs is taken away. **Property gone**: when a property it reads is taken away, it has no answer or only a fail that says it was judged on part of the data, never a pass (a read whose absence is itself the answer is exempt). **Read in part**: what it answers when a file it needs was read in part; no means no test exercised it.', ''
    foreach ($dom in $order) {
        $inDomain = @($rows | Where-Object { $_.Domain -eq $dom })
        if ($inDomain.Count -eq 0) { continue }
        & $add "### $($domainLabel[$dom]) ($($inDomain.Count))", ''
        & $add '| ID | Check | Violation | Compliant | File gone | Property gone | Read in part |', '|---|---|---|---|---|---|---|'
        foreach ($r in $inDomain) {
            $violation = $(if ($r.Fixtures.Count -eq 0) { 'no' } elseif ($r.Fixtures.Count -le 3) { $r.Fixtures -join ', ' } else { "$(@($r.Fixtures)[0..2] -join ', ') and $($r.Fixtures.Count - 3) more" })
            & $add "| $($r.Id) | $(& $esc $r.Title) | $violation | $(if ($r.Fixtures.Count -gt 0) { 'yes' } else { 'no' }) | $($r.Missing) | $(if ($r.Property) { 'yes' } else { 'no' }) | $($r.Partial) |"
        }
        & $add ''
    }

    & $add '## Gaps', ''
    & $add 'Each check missing a kind of proof, by kind. A check that needs no evidence file is not a gap for the file and read-in-part columns.', ''
    $gap = {
        param([string] $Heading, [string] $Why, [scriptblock] $Where)
        $ids = @($rows | Where-Object $Where | ForEach-Object { $_.Id })
        & $add "### $Heading ($($ids.Count))", '', $Why, ''
        & $add $(if ($ids.Count) { $ids -join ', ' } else { 'None.' }), ''
    }
    & $gap 'No violation fixture' 'No fixture breaks an item these checks are named by, so no test shows them failing on a violation or passing on a compliant base.' { $_.Fixtures.Count -eq 0 }
    & $gap 'Not shown losing its answer when a file it needs is gone' 'Not judged in the tenant EvidenceDegradation.Tests.ps1 uses (not applicable there, covered by another product, or a file it needs is not in it), or every file it can judge on has another beside it, so taking one file away shows nothing for these, and PartialReadFixture.Tests.ps1 has no fixture for them.' { $_.Missing -eq 'no' }
    & $gap 'Shown for some of its files only' 'An any-of group of these checks has two or more files in the tenant, and the group is never taken away whole.' { $_.Missing -eq 'partly' }
    & $gap 'Not on the property list' 'PropertyContract.Tests.ps1 does not find these depending on a property of a file in its tenant.' { -not $_.Property }
    & $gap 'Not shown on a file read in part' 'Not judged in the tenant EvidenceDegradation.Tests.ps1 uses, or every file it can judge on has another beside it, so marking one file read in part shows nothing for these, and PartialReadFixture.Tests.ps1 has no fixture for them.' { $_.Partial -eq 'no' }

    [pscustomobject]@{ Markdown = (($md -join "`n").TrimEnd() + "`n"); Rows = $rows }
}
