#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
  Build script for TenantKeep.Posture.
.DESCRIPTION
  Tasks: Analyze, Test, Build, Sign, Verify, Integrity, Package, Sbom (the CycloneDX software bill of materials of the zip Package
  wrote, written beside it as <zip name>.cdx.json; docs/supply-chain.md), Catalog (the public catalog page for the website), Publish (the
  PowerShell Gallery), LicensingData (licensing/bundles.json from licensing/bundle-list.json and Microsoft's service plan CSV), AttackData
  (checks/attack.json, the MITRE ATT&CK techniques the checks name, checked against MITRE's release), ScubaData
  (checks/references/cisa-scuba.json, every policy of CISA's SCuBA baselines from a ScubaGear release), SecureScoreData
  (checks/references/secure-score.json, Microsoft's Secure Score actions by id from a run's control list), MaesterData
  (checks/references/maester.json, the ids and titles of Maester's tests from a Maester release), ZeroTrustData
  (checks/references/zero-trust-assessment.json, the same for Microsoft's Zero Trust Assessment), GraphInventory
  (upkeep/graph-inventory.json, every Microsoft Graph read in the module's code with its version, path and $select), CmdletInventory
  (upkeep/cmdlet-inventory.json, every cmdlet of a service module the code calls), AzureInventory (upkeep/azure-inventory.json, every
  api-version the code pins, by provider namespace), Upkeep (a report of what has gone stale: Microsoft's licensing list, ATT&CK,
  module versions, the cmdlets against the Gallery, the Graph SDK's AuthType values, the Graph reads against Microsoft's published schema, the permission scopes
  against Microsoft's permissions reference, the reference releases, the Azure api-versions against azure-rest-api-specs, Learn
  links, each source marked checked, failed or skipped; run weekly on GitHub by .github/workflows/upkeep.yml, never by the module), Demo (the sample report and the website's screenshots from
  Fernquill Engineering, the made-up tenant samples/demo/New-PostureDemoRun.ps1 writes), Accuracy (docs/accuracy.md, which
  automated test proves what for every shipped check, and every gap; tests/Accuracy.Tests.ps1 holds the page to it). Package and Publish need Sign or Verify in the same run, or -Unsigned said explicitly; the integrity
  manifest is required either way. Sign needs a local
  code-signing certificate and is the emergency path; releases are signed by the release workflow through Azure Artifact Signing,
  after which Verify checks that every staged file carries a valid Authenticode signature. Integrity needs the licence signing key (PEM
  or Key Vault) and writes the signed integrity.json the module checks at import (docs/licensing.md, Hardening). Package refuses to run
  without integrity.json and without Sign or Verify in the same run. Sign and Verify are Windows-only; the rest runs everywhere.
.EXAMPLE
  ./build.ps1 -Task Analyze, Test
.EXAMPLE
  ./build.ps1 -Task LicensingData -LicensingCsv './Product names and service plan identifiers for licensing.csv'
  # the CSV from learn.microsoft.com/entra/identity/users/licensing-service-plan-reference; review the diff before committing
.EXAMPLE
  ./build.ps1 -Task AttackData -AttackStix ./enterprise-attack-20.1.json
  # MITRE's STIX bundle for the version checks/catalog.json pins, from github.com/mitre-attack/attack-stix-data
.EXAMPLE
  ./build.ps1 -Task Demo
  # out/demo/fernquill (run folder and report) and out/demo/screens/*.png; screenshots need Edge or Chrome
.EXAMPLE
  ./build.ps1 -Task Accuracy
  # docs/accuracy.md, from the catalog, the test fixtures and one evaluation of a made-up tenant; commit it with the change
.EXAMPLE
  ./build.ps1 -Task Package -CertificatePath ./signing.pfx
  # password from TENANTKEEP_SIGNING_PASSWORD
.EXAMPLE
  ./build.ps1 -Task Package -CertificateThumbprint ABC123...
  # Windows cert store, or TENANTKEEP_SIGNING_THUMBPRINT
.NOTES
  checks/ and baselines/ are staged into the module at Build time once they exist (the layout in docs/conventions.md keeps them at the root). (verify) PowerShell Gallery layout for sibling data folders.
#>
[CmdletBinding()]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Build script output is for the console, not the pipeline.')]
param(
    [ValidateSet('Analyze', 'Test', 'Build', 'Sign', 'Verify', 'Integrity', 'Package', 'Sbom', 'Clean', 'Catalog', 'Publish', 'LicensingData', 'AttackData', 'ScubaData', 'SecureScoreData', 'MaesterData', 'ZeroTrustData', 'GraphInventory', 'CmdletInventory', 'AzureInventory', 'Upkeep', 'Demo', 'Accuracy')]
    [string[]] $Task = @('Analyze', 'Test'),

    [string] $CertificateThumbprint = $env:TENANTKEEP_SIGNING_THUMBPRINT,
    [string] $CertificatePath       = $env:TENANTKEEP_SIGNING_PFX,
    [string] $TimestampServer       = 'http://timestamp.digicert.com',

    [switch] $SkipInstall,

    # Test task: leave out the dynamic part of tests/PropertyContract.Tests.ps1, which changes every property the
    # fact providers read on the demo tenant (about two minutes on sixteen cores, more on fewer). CI's test matrix
    # leaves it out and runs it in a job of its own; the pre-push hook and a release run it.
    [switch] $SkipPropertyContract,

    # Test task: take every evidence file away in turn in tests/EvidenceDegradation.Tests.ps1, rather than its fixed
    # sample (TKP_EVIDENCE_FULL=1). Off by default; CI's property-contract job and a release run it.
    [switch] $FullEvidence,

    # Test task: the test files to run instead of the whole tests folder.
    [string[]] $TestPath,

    # Catalog task only: where catalog.md and catalog.html land. Default: out/.
    [string] $CatalogPath,

    # LicensingData task: Microsoft's "Product names and service plan identifiers for licensing" CSV, downloaded by hand.
    [string] $LicensingCsv,

    # AttackData task: MITRE's enterprise ATT&CK STIX bundle (enterprise-attack-<version>.json), downloaded by hand.
    [string] $AttackStix,

    # ScubaData task: the folder PowerShell/ScubaGear/baselines from a ScubaGear release, downloaded by hand.
    [string] $ScubaBaselines,

    # SecureScoreData task: a run's def-06-secure-score-controls.json. Only each action's id and title are read.
    [string] $SecureScoreControls,

    # MaesterData task: the tests folder of a Maester release (github.com/maester365/maester), downloaded by hand.
    [string] $MaesterTests,

    # ZeroTrustData task: src/powershell/tests of a Zero Trust Assessment release (github.com/microsoft/zerotrustassessment).
    [string] $ZeroTrustTests,

    # Upkeep task: where the report goes (default out/upkeep.md; the sources' states go beside it as upkeep.json), and
    # -Offline to skip every check that needs the network.
    [string] $UpkeepReport,
    [switch] $Offline,

    # Publish task: the PowerShell Gallery API key (TENANTKEEP_GALLERY_KEY).
    [string] $GalleryApiKey = $env:TENANTKEEP_GALLERY_KEY,

    # Package and Publish without Authenticode signatures, said out loud. The integrity manifest is still required, so the build
    # reads as a release in every report; only the OS-level signature is missing. Used until the signing account is validated.
    [switch] $Unsigned,

    # Integrity task: the licence signing key that signs integrity.json. A PEM path (TENANTKEEP_LICENCE_KEY) or a Key Vault key.
    [string] $LicenseKeyPath = $env:TENANTKEEP_LICENCE_KEY,
    [string] $LicenseKeyId   = 'kainor-2026-10',
    [string] $VaultName,
    [string] $KeyName
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root       = $PSScriptRoot
$ModuleName = 'TenantKeep.Posture'
$SrcPath    = Join-Path $Root $ModuleName
$OutRoot    = Join-Path $Root 'out'
$Manifest   = Join-Path $SrcPath "$ModuleName.psd1"

function Write-Task([string] $Name) { Write-Host "`n==> $Name" -ForegroundColor Cyan }

function Install-BuildDependency {
    param([string] $Name, [string] $MinimumVersion)
    $have = Get-Module -ListAvailable -Name $Name | Where-Object { $_.Version -ge [version]$MinimumVersion } | Select-Object -First 1
    if ($have) { return }
    if ($SkipInstall) { throw "$Name >= $MinimumVersion is required. Install it or drop -SkipInstall." }
    Write-Host "Installing $Name >= $MinimumVersion"
    if (Get-Command Install-PSResource -ErrorAction SilentlyContinue) {
        Install-PSResource -Name $Name -Version "[$MinimumVersion,)" -Scope CurrentUser -TrustRepository -Quiet
    }
    else {
        Install-Module -Name $Name -MinimumVersion $MinimumVersion -Scope CurrentUser -Force
    }
}

function Get-ModuleVersion {
    (Import-PowerShellDataFile -Path $Manifest).ModuleVersion
}

function Get-SigningCertificate {
    <#
      Resolves the code-signing certificate or throws. This is the gate: no cert, no Sign, no Package.
    #>
    $cert = $null

    if ($CertificatePath) {
        if (-not (Test-Path -LiteralPath $CertificatePath)) { throw "Signing certificate not found at '$CertificatePath'." }
        $password = $env:TENANTKEEP_SIGNING_PASSWORD
        if (-not $password) { throw 'TENANTKEEP_SIGNING_PASSWORD is not set; it must hold the PFX password.' }
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            (Resolve-Path -LiteralPath $CertificatePath).Path, $password,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
    }
    elseif ($CertificateThumbprint) {
        if (-not $IsWindows) { throw 'Certificate store lookup by thumbprint is Windows-only. Use -CertificatePath on this platform.' }
        $cert = Get-ChildItem -Path 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
            Where-Object Thumbprint -eq $CertificateThumbprint | Select-Object -First 1
        if (-not $cert) { throw "No certificate with thumbprint '$CertificateThumbprint' in CurrentUser\My or LocalMachine\My." }
    }
    else {
        throw 'No signing certificate. Pass -CertificatePath (PFX) or -CertificateThumbprint, or set TENANTKEEP_SIGNING_PFX / TENANTKEEP_SIGNING_THUMBPRINT. Releases must be Authenticode-signed (spec section 6).'
    }

    if (-not $cert.HasPrivateKey) { throw "Certificate '$($cert.Subject)' has no private key." }
    $codeSigningOid = '1.3.6.1.5.5.7.3.3'
    $eku = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] }
    $hasCodeSigning = $eku -and ($eku.EnhancedKeyUsages | Where-Object Value -eq $codeSigningOid)
    if (-not $hasCodeSigning) { throw "Certificate '$($cert.Subject)' is not a code-signing certificate (missing EKU $codeSigningOid)." }
    if ($cert.NotAfter -lt (Get-Date)) { throw "Certificate '$($cert.Subject)' expired on $($cert.NotAfter.ToString('u'))." }

    Write-Host "Signing with: $($cert.Subject) (expires $($cert.NotAfter.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)))"
    return $cert
}

function Invoke-Publish {
    <#
      Publishes the staged module to the PowerShell Gallery. The stage must carry integrity.json (a release build), and the run
      must have signed it (Sign), verified it (Verify) or said -Unsigned. A version already on the Gallery is left alone, so a
      rerun is safe. The API key comes from -GalleryApiKey or TENANTKEEP_GALLERY_KEY and is never written anywhere.
    #>
    param([string] $Stage)
    Write-Task 'Publish'
    if (-not $Stage) { $Stage = Join-Path $OutRoot $ModuleName (Get-ModuleVersion) }
    $manifestPath = Join-Path $Stage "$ModuleName.psd1"
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw "No staged module at $Stage; run Build first." }
    if (-not $GalleryApiKey) { throw 'Publish needs the PowerShell Gallery API key: -GalleryApiKey or TENANTKEEP_GALLERY_KEY.' }
    $data = Import-PowerShellDataFile -Path $manifestPath
    $pre = [string]$data.PrivateData.PSData.Prerelease
    $full = "$($data.ModuleVersion)$(if ($pre) { "-$pre" })"
    if (-not (Test-Path -LiteralPath (Join-Path $Stage 'integrity.json'))) { throw 'The stage has no integrity.json; run Integrity before Publish so the build reads as a release.' }
    if (-not $script:Verified -and $tasks -notcontains 'Sign' -and -not $Unsigned) { throw 'Publish needs Sign or Verify in the same run, or -Unsigned to publish without Authenticode signatures on purpose.' }
    # The newest PSResourceGet installed, loaded explicitly: the one built into the Windows runner image answered the Gallery
    # push with 404 on 2026-10-27 where 1.2.0 on the Mac had published fine the day before.
    $prg = Get-Module -ListAvailable -Name Microsoft.PowerShell.PSResourceGet | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $prg) { throw 'Publish needs Microsoft.PowerShell.PSResourceGet; install it first.' }
    if ($prg.Version -lt [version]'1.1.0') { throw "Microsoft.PowerShell.PSResourceGet $($prg.Version) is too old to publish reliably; install 1.1.0 or later." }
    Import-Module -Name $prg.Path -Force
    Write-Host "Publishing with Microsoft.PowerShell.PSResourceGet $($prg.Version)"
    $existing = Find-PSResource -Name $ModuleName -Version $full -Prerelease -Repository PSGallery -ErrorAction SilentlyContinue
    if ($existing) { Write-Host "$ModuleName $full is already on the PowerShell Gallery; nothing to publish."; return }
    if ($Unsigned -and -not $script:Verified -and $tasks -notcontains 'Sign') { Write-Warning "Publishing $full without Authenticode signatures (-Unsigned)." }
    # The Gallery answers intermittent 404s from CI runners (2026-10-27, on a search and on a push, minutes apart). Retry a few
    # times, checking first whether an earlier attempt landed, so a retry never tries to push the same version twice.
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        try { Publish-PSResource -Path $Stage -Repository PSGallery -ApiKey $GalleryApiKey -ErrorAction Stop; break }
        catch {
            Start-Sleep -Seconds (20 * $attempt)
            if (Find-PSResource -Name $ModuleName -Version $full -Prerelease -Repository PSGallery -ErrorAction SilentlyContinue) { Write-Host "Attempt $attempt reported an error but $full is on the Gallery."; break }
            if ($attempt -eq 4) { throw }
            Write-Warning "Gallery push failed (attempt $attempt, retrying): $($_.Exception.Message)"
        }
    }
    Write-Host "Published $ModuleName $full to the PowerShell Gallery"
}

function Invoke-LicensingData {
    # bundles.json: for each SKU the advisor compares, its name and the features its service plans grant. Built from
    # Microsoft's CSV so no plan list is typed by hand; a SKU the CSV lacks keeps the plans written in bundle-list.json.
    Write-Task 'LicensingData'
    if (-not $LicensingCsv -or -not (Test-Path -LiteralPath $LicensingCsv)) { throw '-LicensingCsv: the service plan CSV from learn.microsoft.com/entra/identity/users/licensing-service-plan-reference' }
    $dir = Join-Path $Root 'licensing'
    $features = @((Get-Content -Raw (Join-Path $dir 'features.json') | ConvertFrom-Json -AsHashtable).features)
    $list = Get-Content -Raw (Join-Path $dir 'bundle-list.json') | ConvertFrom-Json -AsHashtable
    $rows = @(Import-Csv -LiteralPath $LicensingCsv)
    $plansOf = @{}; $nameOf = @{}
    foreach ($r in $rows) {
        if (-not $plansOf.ContainsKey($r.String_Id)) { $plansOf[$r.String_Id] = [System.Collections.Generic.HashSet[string]]::new(); $nameOf[$r.String_Id] = $r.Product_Display_Name }
        $null = $plansOf[$r.String_Id].Add($r.Service_Plan_Name.Trim())
    }
    $out = foreach ($s in $list.skus) {
        $id = [string]$s.sku
        $plans = $(if ($plansOf.ContainsKey($id)) { @($plansOf[$id]) } elseif ($s.Contains('plans')) { @($s.plans) } elseif ($s.Contains('features')) { @() } else { throw "bundle-list.json: $id is not in the CSV and names no plans or features" })
        $have = [System.Collections.Generic.HashSet[string]]::new()
        # A SKU Microsoft's list does not have yet can name its features directly (marked verify).
        if (-not $plansOf.ContainsKey($id) -and $s.Contains('features')) { foreach ($x in @($s.features)) { $null = $have.Add([string]$x) } }
        foreach ($f in $features) { if (@($f.plans | Where-Object { $_ -in $plans }).Count) { $null = $have.Add($f.id) } }
        # Features Microsoft has said the licence includes that its service plan list does not show on this SKU
        # (adds, with the source in addsNote): Microsoft 365 E5 gained Intune capabilities in July 2026 that way.
        if ($s.Contains('adds')) {
            foreach ($x in @($s.adds)) {
                if (@($features | Where-Object { $_.id -eq $x }).Count -eq 0) { throw "bundle-list.json: $id adds $x, which features.json does not have" }
                $null = $have.Add([string]$x)
            }
        }
        # Included and implied features (Plan 2 includes Plan 1; Copilot implies SharePoint Advanced Management).
        do {
            $before = $have.Count
            foreach ($f in $features) {
                if ($have.Contains($f.id) -and $f.Contains('includes')) { foreach ($i in @($f.includes)) { $null = $have.Add($i) } }
                if ($f.Contains('impliedBy') -and @($f.impliedBy | Where-Object { $have.Contains($_) }).Count) { $null = $have.Add($f.id) }
            }
        } while ($have.Count -gt $before)
        $b = [ordered]@{ sku = $id; name = $(if ($s.Contains('name')) { $s.name } else { $nameOf[$id] }); kind = $s.kind; features = @($features | Where-Object { $have.Contains($_.id) } | ForEach-Object { $_.id }) }
        foreach ($k in 'token', 'seatCap', 'verify', 'requiresBase', 'companion', 'addsNote', 'madeOf') { if ($s.Contains($k)) { $b[$k] = $s[$k] } }
        if ($s.Contains('madeOf')) { foreach ($part in @($s.madeOf)) { if ([string]$part -notin @($list.skus | ForEach-Object { [string]$_.sku })) { throw "bundle-list.json: $id is made of $part, which the list does not have" } } }
        $b
    }
    $doc = [ordered]@{ description = 'Generated by build.ps1 -Task LicensingData from bundle-list.json and Microsoft''s service plan CSV. Do not edit by hand.'; reviewed = $list.reviewed; source = 'https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference'; bundles = @($out) }
    $path = Join-Path $dir 'bundles.json'
    [System.IO.File]::WriteAllText($path, ($doc | ConvertTo-Json -Depth 6) + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Wrote $path ($(@($out).Count) SKUs)"
}

function Invoke-ScubaData {
    # checks/references/cisa-scuba.json: every policy id and statement of CISA's SCuBA baselines, read from the Markdown
    # files of the ScubaGear release the file's version names. items is written here; notCovered and the rest are kept.
    # To move releases: change version and source in the file, run this with that release's baselines folder, then run
    # the tests, which name every policy that is new, gone or renumbered until the checks and notCovered agree again.
    Write-Task 'ScubaData'
    if (-not $ScubaBaselines -or -not (Test-Path -LiteralPath $ScubaBaselines -PathType Container)) { throw '-ScubaBaselines: the folder PowerShell/ScubaGear/baselines from a release of github.com/cisagov/ScubaGear' }
    $file = Join-Path $Root 'checks' 'references' 'cisa-scuba.json'
    $doc = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 10
    $found = @{}
    foreach ($md in Get-ChildItem -LiteralPath $ScubaBaselines -Filter '*.md' | Where-Object { $_.Name -ne 'removedpolicies.md' } | Sort-Object Name) {
        $lines = [System.IO.File]::ReadAllLines($md.FullName)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            # A policy is a heading that is its id, followed by its statement on the next line with text.
            if ($lines[$i].Trim() -notmatch '^#{3,5}\s+(MS\.[A-Z]+\.\d+\.\d+v\d+)$') { continue }
            $id = $Matches[1]
            $text = ''
            for ($j = $i + 1; $j -lt [Math]::Min($i + 8, $lines.Count); $j++) { $t = $lines[$j].Trim(); if ($t -and -not $t.StartsWith('<')) { $text = $t; break } }
            # A mail address in a statement is written as words: the repository's commit guard lets no real mail domain in,
            # and the one policy that names a mailbox applies to US federal agencies only.
            $found[$id] = ($text -replace '`?[\w.+-]+@[\w-]+(\.[\w-]+)+`?', 'the mailbox CISA names')
        }
    }
    if ($found.Count -lt 50) { throw "Only $($found.Count) policy ids under $ScubaBaselines; that is not a ScubaGear baselines folder." }
    $items = [ordered]@{}
    foreach ($id in ($found.get_Keys() | Sort-Object { ($_ -split '\.')[1] }, { [int]($_ -split '\.')[2] }, { [int](($_ -split '\.')[3] -replace 'v\d+$') })) { $items[$id] = $found[$id] }
    $out = [ordered]@{}
    foreach ($k in 'name', 'title', 'source', 'version', 'notice', 'checkKeys') { $out[$k] = $doc[$k] }
    $out['items'] = $items
    $out['notCovered'] = $(if ($doc.Contains('notCovered') -and $doc['notCovered']) { $doc['notCovered'] } else { [ordered]@{} })
    [System.IO.File]::WriteAllText($file, ((ConvertTo-Json -InputObject $out -Depth 10) -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "  $($items.Count) policies of $($doc['title']) $($doc['version']) written to checks/references/cisa-scuba.json"
}

function Invoke-SecureScoreData {
    # checks/references/secure-score.json: Microsoft's Secure Score actions by id, with Microsoft's title, so a check
    # can only name an action that exists. Microsoft publishes no list; a tenant's own control profiles are the list,
    # and each tenant has the actions for its products. So this adds what the given run has and removes nothing, and
    # reads the id and the title only, never a score or a state.
    Write-Task 'SecureScoreData'
    if (-not $SecureScoreControls -or -not (Test-Path -LiteralPath $SecureScoreControls -PathType Leaf)) { throw '-SecureScoreControls: def-06-secure-score-controls.json from a run''s evidence folder' }
    $file = Join-Path $Root 'checks' 'references' 'secure-score.json'
    $doc = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 10
    $all = @{}
    if ($doc['items'] -is [System.Collections.IDictionary]) { foreach ($k in @($doc['items'].get_Keys())) { $all[[string]$k] = [string]$doc['items'][$k] } }
    $before = $all.Count
    foreach ($control in @(Get-Content -Raw -LiteralPath $SecureScoreControls | ConvertFrom-Json)) {
        $id = [string]$control.Id
        if ($id -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{1,79}$') { continue }
        $all[$id] = (([string]$control.Title) -replace '\s+', ' ').Trim()
    }
    if ($all.Count -lt 50) { throw "Only $($all.Count) actions in $SecureScoreControls; that is not a Secure Score control list." }
    $items = [ordered]@{}
    foreach ($id in ($all.get_Keys() | Sort-Object { $_.ToLowerInvariant() }, { $_ })) { $items[$id] = $all[$id] }
    $out = [ordered]@{}
    foreach ($k in 'name', 'title', 'source') { $out[$k] = $doc[$k] }
    $out['version'] = [datetime]::UtcNow.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
    foreach ($k in 'notice', 'passThrough', 'checkKeys') { $out[$k] = $doc[$k] }
    $out['items'] = $items
    $out['notCovered'] = $(if ($doc.Contains('notCovered') -and $doc['notCovered']) { $doc['notCovered'] } else { [ordered]@{} })
    [System.IO.File]::WriteAllText($file, ((ConvertTo-Json -InputObject $out -Depth 10) -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "  $($items.Count) Secure Score actions in checks/references/secure-score.json ($($items.Count - $before) new)"
}

function Invoke-MaesterData {
    # checks/references/maester.json: the id and title of every Maester test in the families the file lists, read from
    # the tests folder of the Maester release the file's version names. items is written here; families, notCovered
    # and the rest are kept. A family is a folder under tests (eidsca, orca, maester, ...), or one level below it where
    # Maester keeps it inside another (from 3.0, xspm is tests/maester/xspm; its tests are read with maester's too, and
    # an id read twice is written once): add one to families once its tests have been compared with the catalog, run
    # this, then run the tests, which name each one that still has neither a check nor a reason. Both of Maester's
    # layouts are read: a test function with a MaesterTest attribute, and the older It "ID: title". From 3.0 the tests
    # that run once for each user, recommendation or health issue (MT.1024, MT.1033, MT.1034, MT.1059) carry the
    # attribute too, so no id is listed here by hand.
    Write-Task 'MaesterData'
    if (-not $MaesterTests -or -not (Test-Path -LiteralPath $MaesterTests -PathType Container)) { throw '-MaesterTests: the tests folder of a release of github.com/maester365/maester' }
    $file = Join-Path $Root 'checks' 'references' 'maester.json'
    $doc = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 10
    $families = @($doc['families'] | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $found = [ordered]@{}
    foreach ($family in $families) {
        # Under tests and one level below, together: a family in both places is two folders, not the top one.
        $top = @(Get-ChildItem -LiteralPath $MaesterTests -Directory)
        $folder = @(@($top) + @($top | Get-ChildItem -Directory) | Where-Object { $_.Name.ToLowerInvariant() -eq $family })
        if ($folder.Count -eq 0) { throw "No folder '$family' under $MaesterTests." }
        if ($folder.Count -gt 1) { throw "Two or more folders named '$family' under $MaesterTests ($(@($folder.FullName) -join ', ')); say in Invoke-MaesterData which one is the family." }
        $ofFamily = @{}
        foreach ($script in Get-ChildItem -LiteralPath $folder[0].FullName -Recurse -Filter '*.ps1' | Sort-Object FullName) {
            $text = [System.IO.File]::ReadAllText($script.FullName)
            foreach ($m in [regex]::Matches($text, '(?s)\[MaesterTest\((.*?)\)\]')) {
                $id = [regex]::Match($m.Groups[1].Value, "Id\s*=\s*'([^']+)'").Groups[1].Value
                $title = [regex]::Match($m.Groups[1].Value, "Title\s*=\s*'((?:[^']|'')*)'").Groups[1].Value.Replace("''", "'")
                if ($id -and -not $ofFamily.ContainsKey($id)) { $ofFamily[$id] = $title }
            }
            foreach ($m in [regex]::Matches($text, '(?m)^\s*It\s+(["''])((?:(?!\1).)+)\1')) {
                $named = [regex]::Match($m.Groups[2].Value, '^([A-Z][A-Za-z]*(?:[.\-][A-Za-z0-9]+)+)\s*:\s*(.+)$')
                if ($named.Success -and -not $ofFamily.ContainsKey($named.Groups[1].Value)) { $ofFamily[$named.Groups[1].Value] = $named.Groups[2].Value }
            }
        }
        if ($ofFamily.Count -eq 0) { throw "No test ids found in $($folder[0].FullName)." }
        # In the order a reader expects: letters, then the numbers in them as numbers (ORCA.99 before ORCA.100).
        $natural = { param([string] $id) [regex]::Replace($id, '\d+', { param($n) $n.Value.PadLeft(8, '0') }) }
        foreach ($id in ($ofFamily.get_Keys() | Sort-Object { & $natural $_ })) {
            # A title ends where Maester adds its own link, and the commit guard lets no stray address in.
            $found[$id] = ((($ofFamily[$id] -replace '\s*See https?://\S+\s*$', '') -replace '\s+', ' ').Trim()).TrimEnd('.')
        }
        Write-Host "  $family`: $($ofFamily.Count) tests"
    }
    $out = [ordered]@{}
    foreach ($k in 'name', 'title', 'source', 'version', 'notice', 'families', 'checkKeys') { $out[$k] = $doc[$k] }
    $out['items'] = $found
    $out['notCovered'] = $(if ($doc.Contains('notCovered') -and $doc['notCovered']) { $doc['notCovered'] } else { [ordered]@{} })
    [System.IO.File]::WriteAllText($file, ((ConvertTo-Json -InputObject $out -Depth 10) -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "  $($found.Count) tests of Maester $($doc['version']) written to checks/references/maester.json"
}

function Invoke-ZeroTrustData {
    # checks/references/zero-trust-assessment.json: the id and title of every test of Microsoft's Zero Trust Assessment,
    # read from the ZtTest attribute of each test in the release the file's version names. items is written here;
    # notCovered and the rest are kept. To move releases: change version and source in the file, run this with that
    # release's src/powershell/tests folder, then run the tests and work through what they name.
    Write-Task 'ZeroTrustData'
    if (-not $ZeroTrustTests -or -not (Test-Path -LiteralPath $ZeroTrustTests -PathType Container)) { throw '-ZeroTrustTests: src/powershell/tests of a release of github.com/microsoft/zerotrustassessment' }
    $file = Join-Path $Root 'checks' 'references' 'zero-trust-assessment.json'
    $doc = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 10
    $found = @{}
    foreach ($script in Get-ChildItem -LiteralPath $ZeroTrustTests -Filter '*.ps1' | Sort-Object Name) {
        $text = [System.IO.File]::ReadAllText($script.FullName)
        $attribute = [regex]::Match($text, '(?s)\[ZtTest\((.*?)\)\]')
        if (-not $attribute.Success) { continue }
        $id = [regex]::Match($attribute.Groups[1].Value, 'TestId\s*=\s*[''"]?(\d+)').Groups[1].Value
        $title = [regex]::Match($attribute.Groups[1].Value, "Title\s*=\s*'((?:[^']|'')*)'").Groups[1].Value.Replace("''", "'")
        # Microsoft doubles a typographic apostrophe in some titles; one is meant.
        if ($id) { $found[$id] = (($title.Replace([string][char]0x2019 + [string][char]0x2019, [string][char]0x2019) -replace '\s+', ' ').Trim()) }
    }
    if ($found.Count -lt 100) { throw "Only $($found.Count) tests under $ZeroTrustTests; that is not the assessment's tests folder." }
    $items = [ordered]@{}
    foreach ($id in ($found.get_Keys() | Sort-Object { [int]$_ })) { $items[$id] = $found[$id] }
    $out = [ordered]@{}
    foreach ($k in 'name', 'title', 'source', 'version', 'notice', 'checkKeys') { $out[$k] = $doc[$k] }
    $out['items'] = $items
    $out['notCovered'] = $(if ($doc.Contains('notCovered') -and $doc['notCovered']) { $doc['notCovered'] } else { [ordered]@{} })
    [System.IO.File]::WriteAllText($file, ((ConvertTo-Json -InputObject $out -Depth 10) -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "  $($items.Count) tests of the Zero Trust Assessment $($doc['version']) written to checks/references/zero-trust-assessment.json"
}

function Invoke-AttackData {
    # checks/attack.json: each MITRE ATT&CK technique a check names, with its name and tactics, from MITRE's STIX release
    # of the version checks/catalog.json pins. An id the release lacks, revoked or deprecated fails the task with the
    # check named, so a mapping cannot go stale quietly. MITRE ships in April and October: move the pin, rerun, fix.
    Write-Task 'AttackData'
    if (-not $AttackStix -or -not (Test-Path -LiteralPath $AttackStix)) { throw '-AttackStix: enterprise-attack-<version>.json from github.com/mitre-attack/attack-stix-data' }
    $dir = Join-Path $Root 'checks'
    $pin = [string](Get-Content -Raw (Join-Path $dir 'catalog.json') | ConvertFrom-Json -AsHashtable).attack.version
    $objects = @((Get-Content -Raw -LiteralPath $AttackStix | ConvertFrom-Json -AsHashtable -Depth 20).objects)
    $release = [string](@($objects | Where-Object { $_.type -eq 'x-mitre-collection' })[0].x_mitre_version)
    # What a caller reads (the Upkeep task, the tests) goes out as plain lines first, here and for the mappings below:
    # the error view joins a message's lines and wraps them to the console's width, which differs by machine.
    if ($release -ne $pin) {
        Write-Host "ATT&CK release: the bundle is $release, checks/catalog.json pins $pin"
        throw "$AttackStix is ATT&CK $release; checks/catalog.json pins $pin. Change attack.version there to move releases, then run this again."
    }
    $idOf = { param($o) [string]@($o.external_references | Where-Object { $_.source_name -eq 'mitre-attack' })[0].external_id }
    $byRef = @{}; foreach ($o in $objects) { $byRef[[string]$o.id] = $o }
    $tech = @{}
    foreach ($o in $objects | Where-Object { $_.type -eq 'attack-pattern' }) {
        $id = & $idOf $o
        # A revoked object keeps its old id; a live one with the same id wins.
        if (-not $tech.ContainsKey($id) -or $tech[$id].Contains('revoked')) { $tech[$id] = $o }
    }
    $revokedBy = @{}; foreach ($r in $objects | Where-Object { $_.type -eq 'relationship' -and $_.relationship_type -eq 'revoked-by' }) { $revokedBy[[string]$r.source_ref] = $byRef[[string]$r.target_ref] }
    $tactics = @(@($objects | Where-Object { $_.type -eq 'x-mitre-matrix' })[0].tactic_refs | ForEach-Object { $t = $byRef[[string]$_]; [ordered]@{ id = & $idOf $t; key = [string]$t.x_mitre_shortname; name = [string]$t.name } })
    $order = @($tactics | ForEach-Object { $_.key })

    $used = [ordered]@{}; $problems = [System.Collections.Generic.List[string]]::new()
    foreach ($f in Get-ChildItem -Path $dir -Filter '*.json' | Where-Object { $_.Name -notin 'attack.json', 'catalog.json', 'chains.json', 'facts.json', 'journeys.json', 'layers.json', 'outcomes.json', 'projects.json' }) {
        foreach ($c in @((Get-Content -Raw $f.FullName | ConvertFrom-Json -AsHashtable -Depth 20).checks)) {
            if (-not $c.Contains('attack')) { continue }
            foreach ($id in @($c.attack)) {
                $o = $tech[[string]$id]
                if (-not $o) { $problems.Add("$($c.id) names $id, which ATT&CK $release does not have"); continue }
                if ($o.Contains('revoked') -and $o.revoked) {
                    $next = $revokedBy[[string]$o.id]
                    $problems.Add("$($c.id) names $id, revoked in ATT&CK $release$(if ($next) { " by $(& $idOf $next) ($($next.name))" })"); continue
                }
                if ($o.Contains('x_mitre_deprecated') -and $o.x_mitre_deprecated) { $problems.Add("$($c.id) names $id, deprecated in ATT&CK $release"); continue }
                $used[[string]$id] = $o
            }
        }
    }
    if ($problems.Count) {
        foreach ($p in $problems) { Write-Host "ATT&CK mapping: $p" }
        throw "ATT&CK mappings to fix:`n  $($problems -join "`n  ")"
    }

    $out = foreach ($id in @($used.Keys | Sort-Object)) {
        $o = $used[$id]
        $name = [string]$o.name
        if ($id.Contains('.')) { $name = "$($tech[$id.Split('.')[0]].name): $name" }
        $phases = @($o.kill_chain_phases | Where-Object { $_.kill_chain_name -eq 'mitre-attack' } | ForEach-Object { [string]$_.phase_name })
        [ordered]@{ id = $id; name = $name; tactics = @($order | Where-Object { $_ -in $phases }); url = "https://attack.mitre.org/techniques/$($id.Replace('.', '/'))/" }
    }
    # MITRE's terms of use: a copy carries the copyright designation and the licence (attack.mitre.org/resources/legal-and-branding/terms-of-use).
    $year = ([datetime]@($objects | Where-Object { $_.type -eq 'x-mitre-collection' })[0].modified).Year
    $doc = [ordered]@{
        description = 'Generated by build.ps1 -Task AttackData from the checks'' attack ids and MITRE''s STIX release. Do not edit by hand.'
        version     = $release
        domain      = 'enterprise-attack'
        source      = 'https://github.com/mitre-attack/attack-stix-data'
        notice      = "$([char]0x00A9) $year The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation."
        license     = 'The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE''s copyright designation and this license in any such copy.'
        tactics     = $tactics
        techniques  = @($out)
    }
    $path = Join-Path $dir 'attack.json'
    # Line feeds whichever platform runs the task, so the committed file does not change with the machine.
    [System.IO.File]::WriteAllText($path, (($doc | ConvertTo-Json -Depth 6) -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Wrote $path (ATT&CK $release, $(@($out).Count) techniques)"
}

function Invoke-GraphInventory {
    # upkeep/graph-inventory.json: every Microsoft Graph read in the module's code, with its version, method, path and
    # $select, worked out by tests/Fixtures/GraphInventory.ps1 with PowerShell's parser. A call whose address the parser
    # cannot follow must be in upkeep/graph-inventory-rules.json with the reason, and the task fails on one that is not.
    # tests/GraphInventory.Tests.ps1 fails when the committed file and this disagree; the Upkeep task checks the file
    # against Microsoft's published schema each week.
    Write-Task 'GraphInventory'
    . (Join-Path $Root 'tests' 'Fixtures' 'GraphInventory.ps1')
    $result = Get-GraphInventory -ModuleRoot $SrcPath -RulesPath (Join-Path $Root 'upkeep' 'graph-inventory-rules.json')
    if ($result.Problems.Count) {
        foreach ($p in $result.Problems) { Write-Host "Graph inventory: $p" }
        throw "The Graph inventory was not written: $($result.Problems.Count) $(if ($result.Problems.Count -eq 1) { 'call' } else { 'calls' }) to settle first."
    }
    $path = Join-Path $Root 'upkeep' 'graph-inventory.json'
    [System.IO.File]::WriteAllText($path, (ConvertTo-GraphInventoryJson -Document $result.Document), [System.Text.UTF8Encoding]::new($false))
    Write-Host "Wrote $path ($(@($result.Document.reads).Count) reads, $(@($result.Document.unparsed).Count) listed by hand)"
}

function Invoke-CmdletInventory {
    # upkeep/cmdlet-inventory.json: every cmdlet of a service module the code of the module and of collectors/windows
    # (the two collectors the build packages into it) names, with the module it comes from, worked out by
    # tests/Fixtures/CmdletInventory.ps1 with PowerShell's parser. A name that is neither the
    # module's own nor PowerShell's must be placed by upkeep/cmdlet-inventory-rules.json, and the task fails on one that
    # is not. tests/CmdletInventory.Tests.ps1 fails when the committed file and this disagree; the Upkeep task checks the
    # file against the PowerShell Gallery each week.
    Write-Task 'CmdletInventory'
    . (Join-Path $Root 'tests' 'Fixtures' 'CmdletInventory.ps1')
    $result = Get-CmdletInventory -ModuleRoot $SrcPath, (Join-Path $Root 'collectors' 'windows') -RulesPath (Join-Path $Root 'upkeep' 'cmdlet-inventory-rules.json')
    if ($result.Problems.Count) {
        foreach ($p in $result.Problems) { Write-Host "Cmdlet inventory: $p" }
        throw "The cmdlet inventory was not written: $($result.Problems.Count) $(if ($result.Problems.Count -eq 1) { 'name or rule' } else { 'names or rules' }) to settle first."
    }
    $path = Join-Path $Root 'upkeep' 'cmdlet-inventory.json'
    [System.IO.File]::WriteAllText($path, (ConvertTo-CmdletInventoryJson -Document $result.Document), [System.Text.UTF8Encoding]::new($false))
    Write-Host "Wrote $path ($(@($result.Document.cmdlets).Count) cmdlets, $(@($result.Document.cmdlets | Where-Object { $_.live }).Count) of them live only, $(@($result.Document.cmdlets | Where-Object { $_.windows }).Count) shipping with Windows)"
}

function Invoke-AzureInventory {
    # upkeep/azure-inventory.json: every api-version the module's code pins, by provider namespace, worked out by
    # tests/Fixtures/AzureInventory.ps1 with PowerShell's parser. An address whose namespace the code does not show must
    # be in upkeep/azure-inventory-rules.json with the reason, and the task fails on one that is not.
    # tests/AzureInventory.Tests.ps1 fails when the committed file and this disagree; the Upkeep task looks each
    # version up in azure-rest-api-specs each week.
    Write-Task 'AzureInventory'
    . (Join-Path $Root 'tests' 'Fixtures' 'AzureInventory.ps1')
    $result = Get-AzureInventory -ModuleRoot $SrcPath -RulesPath (Join-Path $Root 'upkeep' 'azure-inventory-rules.json')
    if ($result.Problems.Count) {
        foreach ($p in $result.Problems) { Write-Host "Azure inventory: $p" }
        throw "The Azure inventory was not written: $($result.Problems.Count) $(if ($result.Problems.Count -eq 1) { 'address or rule' } else { 'addresses or rules' }) to settle first."
    }
    $path = Join-Path $Root 'upkeep' 'azure-inventory.json'
    [System.IO.File]::WriteAllText($path, (ConvertTo-AzureInventoryJson -Document $result.Document), [System.Text.UTF8Encoding]::new($false))
    Write-Host "Wrote $path ($(@($result.Document.versions).Count) namespace versions)"
}

function Invoke-Upkeep {
    # What has gone stale since the data was last reviewed, as a Markdown report: Microsoft's licensing list against
    # bundles.json, a newer ATT&CK release or a mapped technique MITRE withdrew, newer major or minor versions of the
    # modules the collectors were tested with, each cmdlet of upkeep/cmdlet-inventory.json (the module's and
    # collectors/windows') the newest version of its module no longer exports, an AuthType value the newest Graph SDK, or
    # the version the module is tested with, has or lacks against the list the module reads (Get-PostureGraphAuthType), every Graph read of upkeep/graph-inventory.json against Microsoft's published schema
    # (missing, deprecated, or on beta and now in v1.0) and a beta Graph type a check waits on reaching v1.0, a Graph
    # permission of the sign-in manifests or an application permission of requirements.json Microsoft's permissions
    # reference no longer lists, a newer release of a
    # reference checks/references pins, an api-version of upkeep/azure-inventory.json azure-rest-api-specs no longer
    # publishes, Learn links that no longer answer, and data files past their review date. Runs on GitHub
    # (.github/workflows/upkeep.yml), which files the report as an issue; the module never calls out.
    # Each source ends checked, failed (with the reason) or skipped (-Offline). The report lists them, and a JSON file
    # beside it (<report>.json) carries the same for the workflow, which closes the issue only when every source was
    # checked and nothing was found, and fails the run when a source failed.
    Write-Task 'Upkeep'
    $target = $(if ($UpkeepReport) { $UpkeepReport } else { Join-Path $OutRoot 'upkeep.md' })
    New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
    $findings = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    $sources = [System.Collections.Generic.List[object]]::new()
    $record = { param([string] $Name, [string] $State, [string] $Detail = '') $sources.Add([ordered]@{ name = $Name; state = $State; detail = $Detail }) }
    # A source's own steps: a failure anywhere in it makes it failed, with the first line of what went wrong.
    $check = {
        param([string] $Name, [scriptblock] $Body)
        if ($Offline) { & $record $Name 'skipped' 'run with -Offline'; return }
        try { & $Body; & $record $Name 'checked' }
        catch { & $record $Name 'failed' ((([string]$_.Exception.Message) -split "`r?`n")[0]) }
    }
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-upkeep-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $temp -Force | Out-Null
    try {
        # Review dates in the licensing data (180 days, like the test that skips past them).
        try {
            foreach ($f in Get-ChildItem (Join-Path $Root 'licensing') -Filter '*.json') {
                $j = Get-Content -Raw $f.FullName | ConvertFrom-Json
                if ($j.PSObject.Properties['reviewed'] -and ([datetime]::UtcNow - [datetime]$j.reviewed).TotalDays -gt 180) { $findings.Add("licensing/$($f.Name) was last reviewed on $($j.reviewed): check it against Microsoft's service plan list and bump 'reviewed'.") }
            }
            & $record 'Licensing review dates' 'checked'
        }
        catch { & $record 'Licensing review dates' 'failed' ((([string]$_.Exception.Message) -split "`r?`n")[0]) }

        # Microsoft's licensing list: rebuild bundles.json from it into a copy and compare (verify the download URL stays put).
        & $check 'Licensing list' {
            $csv = Join-Path $temp 'plans.csv'
            Invoke-WebRequest -Uri 'https://download.microsoft.com/download/e/3/e/e3e9faf2-f28b-490a-9ada-c6089a1fc5b0/Product%20names%20and%20service%20plan%20identifiers%20for%20licensing.csv' -OutFile $csv -UseBasicParsing
            $copy = Join-Path $temp 'repo'
            New-Item -ItemType Directory -Path $copy -Force | Out-Null
            Copy-Item -Path (Join-Path $Root 'licensing') -Destination $copy -Recurse
            Copy-Item -Path (Join-Path $Root 'build.ps1') -Destination $copy
            $out = & pwsh -NoProfile -File (Join-Path $copy 'build.ps1') -Task LicensingData -LicensingCsv $csv 2>&1 | Out-String
            # A rebuild that failed leaves the old bundles.json in the copy, which would compare as no change.
            if ($LASTEXITCODE -ne 0) { throw "build.ps1 -Task LicensingData failed on the new list: $(@($out -split "`r?`n" | Where-Object { $_.Trim() })[-1])" }
            $old = Get-Content -Raw (Join-Path $Root 'licensing' 'bundles.json') | ConvertFrom-Json
            $new = Get-Content -Raw (Join-Path $copy 'licensing' 'bundles.json') | ConvertFrom-Json
            foreach ($b in $new.bundles) {
                $was = @($old.bundles | Where-Object sku -eq $b.sku)
                if ($was.Count -eq 0) { continue }
                $added = @($b.features | Where-Object { $_ -notin @($was[0].features) }); $gone = @($was[0].features | Where-Object { $_ -notin @($b.features) })
                if ($added.Count -or $gone.Count) { $findings.Add("Microsoft's licensing list changes $($b.sku): $(if ($added.Count) { "adds $($added -join ', ')" })$(if ($added.Count -and $gone.Count) { '; ' })$(if ($gone.Count) { "drops $($gone -join ', ')" }). Run build.ps1 -Task LicensingData with the new CSV.") }
            }
        }

        # ATT&CK: a newer release than the pin, and any mapped id it revoked or deprecated.
        & $check 'ATT&CK' {
            $index = Invoke-RestMethod -Uri 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json'
            $latest = @(@($index.collections | Where-Object { $_.name -match 'Enterprise' })[0].versions | Sort-Object { [version]$_.version } -Descending)[0]
            $pin = (Get-Content -Raw (Join-Path $Root 'checks' 'catalog.json') | ConvertFrom-Json).attack.version
            if ([version]$latest.version -gt [version]$pin) {
                $stix = Join-Path $temp 'enterprise-attack.json'
                Invoke-WebRequest -Uri $latest.url -OutFile $stix -UseBasicParsing
                $copy = Join-Path $temp 'attack'
                New-Item -ItemType Directory -Path $copy -Force | Out-Null
                Copy-Item -Path (Join-Path $Root 'checks') -Destination $copy -Recurse
                Copy-Item -Path (Join-Path $Root 'build.ps1') -Destination $copy
                $cat = Join-Path $copy 'checks' 'catalog.json'
                (Get-Content -Raw $cat) -replace ('"version": "' + [regex]::Escape($pin) + '"'), ('"version": "' + $latest.version + '"') | Set-Content $cat
                $out = & pwsh -NoProfile -File (Join-Path $copy 'build.ps1') -Task AttackData -AttackStix $stix 2>&1 | Out-String
                # The task's own lines, one problem each; the error text under them is wrapped and would be cut.
                $problems = @([regex]::Matches($out, '(?m)^ATT&CK mapping: ([^\r\n]+)') | ForEach-Object { $_.Groups[1].Value.Trim() })
                # A failure that names no mapping is the task failing for some other reason: nothing was learnt about the mappings.
                if ($LASTEXITCODE -ne 0 -and -not $problems.Count) { throw "build.ps1 -Task AttackData failed on ATT&CK $($latest.version): $(@($out -split "`r?`n" | Where-Object { $_.Trim() })[-1])" }
                $findings.Add("ATT&CK $($latest.version) is out; the catalog pins $pin. $(if ($problems.Count) { 'Mappings to fix first: ' + ($problems -join '; ') + '.' } else { 'Every mapped technique is still current: move the pin and run build.ps1 -Task AttackData.' })")
            }
        }

        # Modules: a newer major or minor version than the one the collectors were tested with.
        & $check 'Module versions' {
            $tested = @{}
            foreach ($m in [regex]::Matches((Get-Content -Raw (Join-Path $SrcPath 'Private' 'Get-PostureModuleRequirement.ps1')), "name = '([^']+)'; tested = '([^']+)'")) { $tested[$m.Groups[1].Value] = [version]$m.Groups[2].Value }
            if (-not $tested.Count) { throw 'no module rows found in Get-PostureModuleRequirement.ps1' }
            $missed = [System.Collections.Generic.List[string]]::new()
            foreach ($name in $tested.Keys | Sort-Object) {
                try {
                    $g = Find-Module -Name $name -Repository PSGallery -ErrorAction Stop
                    $v = [version]$g.Version
                    if ($v.Major -gt $tested[$name].Major -or ($v.Major -eq $tested[$name].Major -and $v.Minor -gt $tested[$name].Minor)) { $findings.Add("$name $v is out; the collectors were tested with $($tested[$name]). Test a collection with it and bump 'tested' in Get-PostureModuleRequirement.") }
                }
                catch { $missed.Add("$name ($((([string]$_.Exception.Message) -split "`r?`n")[0]))") }
            }
            if ($missed.Count) { throw "not looked up on the PowerShell Gallery: $($missed -join '; ')" }
        }

        # Cmdlets: each one upkeep/cmdlet-inventory.json lists against the commands the newest version of its module
        # exports, from the Gallery's feed entry for that version (its PSCommand_ tags; no sign-in). The Exchange and
        # Purview session cmdlets are not listed there and are noted as live only; the Active Directory and Group
        # Policy cmdlets of collectors/windows ship with Windows, are not on the Gallery, and are noted as not checked.
        & $check 'Cmdlets' {
            . (Join-Path $Root 'tests' 'Fixtures' 'CmdletInventory.ps1')
            $inventory = Get-Content -Raw (Join-Path $Root 'upkeep' 'cmdlet-inventory.json') | ConvertFrom-Json -AsHashtable
            $tested = @{}
            foreach ($m in [regex]::Matches((Get-Content -Raw (Join-Path $SrcPath 'Private' 'Get-PostureModuleRequirement.ps1')), "name = '([^']+)'; tested = '([^']+)'")) { $tested[$m.Groups[1].Value] = $m.Groups[2].Value }
            $gallery = @{}
            foreach ($name in @($inventory['cmdlets'] | Where-Object { -not $_['live'] -and -not ($_.Contains('windows') -and $_['windows']) } | ForEach-Object { [string]$_['module'] } | Sort-Object -Unique -CaseSensitive)) {
                $newest = [string](Find-Module -Name $name -Repository PSGallery -ErrorAction Stop).Version
                $entry = Join-Path $temp "gallery-$name.xml"
                Invoke-WebRequest -Uri "https://www.powershellgallery.com/api/v2/Packages(Id='$name',Version='$newest')" -OutFile $entry -UseBasicParsing
                $gallery[$name] = Read-GalleryCommand -Path $entry
            }
            $result = Test-CmdletInventoryGallery -Inventory $inventory -Gallery $gallery -Tested $tested
            foreach ($f in $result.Findings) { $findings.Add($f) }
            foreach ($n in $result.Notes) { $notes.Add($n) }
        }

        # The Graph SDK's AuthType values: the list the module reads (Get-PostureGraphAuthType, which
        # Test-PostureAppOnlySignIn and Assert-PostureGraphSessionPermission rely on) against the AuthenticationType enum
        # of the newest Microsoft.Graph.Authentication, and of the version the module is tested with
        # (Get-PostureModuleRequirement) when that is another, each read from the assemblies of its Gallery package
        # without loading them. A value added or removed is a finding: a new kind of sign-in would otherwise be read as
        # a person's, and a list that is wrong for the tested version is wrong for the runs made with it.
        & $check 'Graph AuthType values' {
            . (Join-Path $Root 'tests' 'Fixtures' 'UpkeepSources.ps1')
            $expected = Get-ExpectedGraphAuthType -Path (Join-Path $SrcPath 'Private' 'Test-PostureAppOnlySignIn.ps1')
            $pin = [regex]::Match((Get-Content -Raw (Join-Path $SrcPath 'Private' 'Get-PostureModuleRequirement.ps1')), "name = '$([regex]::Escape($expected.Module))'; tested = '([^']+)'")
            if (-not $pin.Success) { throw "no tested version of $($expected.Module) found in Get-PostureModuleRequirement.ps1" }
            $tested = $pin.Groups[1].Value
            $newest = [string](Find-Module -Name $expected.Module -Repository PSGallery -ErrorAction Stop).Version
            $readEnum = {
                param([string] $Version)
                $package = Join-Path $temp "graph-authentication-$Version.zip"
                Invoke-WebRequest -Uri "https://www.powershellgallery.com/api/v2/package/$($expected.Module)/$Version" -OutFile $package -UseBasicParsing
                $unpacked = Join-Path $temp "graph-authentication-$Version"
                Expand-Archive -LiteralPath $package -DestinationPath $unpacked -Force
                , (Read-GraphAuthTypeEnum -Path $unpacked)
            }
            $result = Test-GraphAuthType -Expected $expected -Found (& $readEnum $newest) -Version $newest
            foreach ($f in $result.Findings) { $findings.Add($f) }
            # The same version is read once, and what it says is reported once, above.
            if ($tested -ne $newest) {
                $result = Test-GraphAuthType -Expected $expected -Found (& $readEnum $tested) -Version $tested -Tested
                foreach ($f in $result.Findings) { $findings.Add($f) }
            }
        }

        # Microsoft Graph: every read of upkeep/graph-inventory.json against the schema Microsoft publishes
        # (github.com/microsoftgraph/msgraph-metadata, no sign-in), and the beta types a check waits on. Downloaded
        # here, on GitHub; the module itself never calls out.
        & $check 'Graph schema' {
            . (Join-Path $Root 'tests' 'Fixtures' 'GraphInventory.ps1')
            $base = 'https://raw.githubusercontent.com/microsoftgraph/msgraph-metadata/master'
            $v1File = Join-Path $temp 'graph-v1.0.xml'; $betaFile = Join-Path $temp 'graph-beta.xml'
            Invoke-WebRequest -Uri "$base/clean_v10_metadata/cleanMetadataWithDescriptionsAndAnnotationsv1.0.xml" -OutFile $v1File -UseBasicParsing
            Invoke-WebRequest -Uri "$base/clean_beta_metadata/cleanMetadataWithDescriptionsAndAnnotationsbeta.xml" -OutFile $betaFile -UseBasicParsing
            $v1 = Read-GraphSchema -Path $v1File
            $beta = Read-GraphSchema -Path $betaFile
            # A file that parsed to nothing is not a schema: every read would be reported missing.
            foreach ($s in @(@{ Name = 'v1.0'; Schema = $v1 }, @{ Name = 'beta'; Schema = $beta })) {
                if (-not $s.Schema.Sets.Count -or -not $s.Schema.Types.Count) { throw "the $($s.Name) schema has no entity sets or types" }
            }
            $inventory = Get-Content -Raw (Join-Path $Root 'upkeep' 'graph-inventory.json') | ConvertFrom-Json -AsHashtable
            $rules = Get-Content -Raw (Join-Path $Root 'upkeep' 'graph-inventory-rules.json') | ConvertFrom-Json -AsHashtable
            $result = Test-GraphInventorySchema -Inventory $inventory -V1 $v1 -Beta $beta -Rules $rules
            foreach ($f in $result.Findings) { $findings.Add($f) }
            foreach ($n in $result.Notes) { $notes.Add($n) }
            # Graph APIs a check waits on: in beta only today, so the check asks for an attestation instead. When the
            # type appears in the v1.0 schema, the check can read it.
            $waiting = @(
                @{ Type = 'copilotPolicySetting'; Check = 'CP-015'; What = 'the Copilot policy settings (web search, image generation and the rest)'; Then = 'read the settings it covers in the collector (delegated CopilotPolicySettings.Read) and keep the attestation for agents and connectors' }
            )
            foreach ($w in $waiting) {
                if (@($v1.Types.get_Keys() | Where-Object { $_.EndsWith(".$($w.Type)", [System.StringComparison]::Ordinal) }).Count) { $findings.Add("$($w.Check): Microsoft Graph v1.0 now has $($w.Type), $($w.What). Time to $($w.Then).") }
            }
        }

        # Permission scopes: every delegated permission the sign-in manifests ask for, and every application permission
        # requirements.json says a step is read with (the scheduled run's identity), against Microsoft's Graph
        # permissions reference (github.com/microsoftgraph/microsoft-graph-docs-contrib, regenerated weekly by
        # Microsoft). The other APIs publish no such list and are noted as not checked.
        & $check 'Permission scopes' {
            . (Join-Path $Root 'tests' 'Fixtures' 'UpkeepSources.ps1')
            $file = Join-Path $temp 'permissions-reference.md'
            Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/microsoftgraph/microsoft-graph-docs-contrib/main/concepts/permissions-reference.md' -OutFile $file -UseBasicParsing
            $reference = Read-GraphPermissionReference -Path $file
            $scopes = Get-ManifestScope -Path @(Get-ChildItem -LiteralPath $SrcPath -Filter 'app*.json' | Sort-Object Name | ForEach-Object FullName)
            $applicationScopes = Get-RequirementApplicationScope -Path (Join-Path $SrcPath 'requirements.json')
            $result = Test-PermissionScope -Scopes $scopes -Reference $reference -ApplicationScopes $applicationScopes
            foreach ($f in $result.Findings) { $findings.Add($f) }
            foreach ($n in $result.Notes) { $notes.Add($n) }
        }

        # References: the release each file in checks/references pins (SCuBA, Maester, the Zero Trust Assessment)
        # against the newest release of its GitHub repository. GitHub's API answers without a token; the workflow
        # passes its own read-only one so that the hourly limit for anonymous calls is not shared with other jobs.
        & $check 'References' {
            . (Join-Path $Root 'tests' 'Fixtures' 'UpkeepSources.ps1')
            $pins = @(Get-ReferencePin -Folder (Join-Path $Root 'checks' 'references'))
            if (-not $pins.Count) { throw 'no reference in checks/references names a GitHub release' }
            $headers = @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
            if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
            $latest = @{}
            foreach ($p in $pins) { $latest["$($p.Owner)/$($p.Repo)"] = Invoke-RestMethod -Uri "https://api.github.com/repos/$($p.Owner)/$($p.Repo)/releases/latest" -Headers $headers }
            $result = Test-ReferenceRelease -Pins $pins -Latest $latest
            foreach ($f in $result.Findings) { $findings.Add($f) }
        }

        # Azure api-versions: each one upkeep/azure-inventory.json lists against the file list of
        # github.com/Azure/azure-rest-api-specs, read from a clone that fetches folders and no file contents (about
        # 11 MB). Whether a published version is retired is not in the specifications, so that is never claimed.
        & $check 'Azure api-versions' {
            . (Join-Path $Root 'tests' 'Fixtures' 'AzureInventory.ps1')
            $specs = Join-Path $temp 'azure-rest-api-specs'
            $out = & git clone --quiet --filter=blob:none --no-checkout --depth 1 https://github.com/Azure/azure-rest-api-specs.git $specs 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { throw "git clone of azure-rest-api-specs failed: $(@($out -split "`r?`n" | Where-Object { $_.Trim() })[-1])" }
            $paths = @(& git -C $specs ls-tree -r --name-only HEAD)
            if ($LASTEXITCODE -ne 0) { throw 'git ls-tree of azure-rest-api-specs failed' }
            $inventory = Get-Content -Raw (Join-Path $Root 'upkeep' 'azure-inventory.json') | ConvertFrom-Json -AsHashtable
            $rules = Get-Content -Raw (Join-Path $Root 'upkeep' 'azure-inventory-rules.json') | ConvertFrom-Json -AsHashtable
            $result = Test-AzureInventorySpec -Inventory $inventory -Paths $paths -Rules $rules
            foreach ($f in $result.Findings) { $findings.Add($f) }
            foreach ($n in $result.Notes) { $notes.Add($n) }
        }

        # Learn links in the catalog that no longer answer. learn.microsoft.com is asked about some five hundred links in
        # a row and may answer 429 for a while, which says nothing about the links. So there is a short pause between
        # links; any answer that is not a success is asked again once, after the wait Retry-After gives (two minutes
        # at most) or a few seconds; a link is gone only when both answers are 404 or 410, and a link whose first answer
        # was anything else and whose second is 404 or 410 counts as unreached. A link that still gives no
        # usable answer fails the source, and so does a link still refused for the rate: five of those in a row stop
        # the source as "rate limited" rather than turning into hundreds of dead links.
        & $check 'Learn links' {
            $links = @(Get-ChildItem (Join-Path $Root 'checks') -Filter '*.json' | Where-Object { $_.Name -notin 'attack.json', 'catalog.json', 'chains.json', 'facts.json', 'journeys.json', 'layers.json', 'outcomes.json', 'projects.json' } | ForEach-Object { (Get-Content -Raw $_.FullName | ConvertFrom-Json).checks } | Where-Object { $_.learn } | Group-Object learn)
            # One look at a link: HEAD, then GET when HEAD gives no usable answer (some servers refuse HEAD). The status,
            # or -1 for no answer at all, and the seconds Retry-After asks for (0 when it does not).
            $ask = {
                param([string] $Url)
                $code = 0; $wait = 0
                foreach ($method in 'Head', 'Get') {
                    $wait = 0
                    try { $code = [int](Invoke-WebRequest -Uri $Url -Method $method -MaximumRedirection 5 -UseBasicParsing -ErrorAction Stop).StatusCode }
                    catch {
                        $response = $(if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $_.Exception.Response })
                        $code = $(if ($response) { [int]$response.StatusCode } else { -1 })
                        try {
                            $after = $(if ($response -and $response.PSObject.Properties['Headers'] -and $response.Headers) { $response.Headers.RetryAfter })
                            if ($after -and $after.Delta) { $wait = [int][Math]::Ceiling($after.Delta.TotalSeconds) }
                            elseif ($after -and $after.Date) { $wait = [int][Math]::Ceiling(($after.Date - [DateTimeOffset]::UtcNow).TotalSeconds) }
                        }
                        catch { $wait = 0 }
                    }
                    if ($code -ge 200 -and $code -lt 400 -or $code -in 404, 410, 429) { break }
                }
                @{ Code = $code; Wait = [Math]::Max(0, $wait) }
            }
            $unreached = [System.Collections.Generic.List[string]]::new()
            $limited = [System.Collections.Generic.List[string]]::new()
            $inARow = 0; $asked = 0
            foreach ($l in $links) {
                if ($asked -gt 0) { Start-Sleep -Milliseconds 200 }
                $asked++
                $a = & $ask $l.Name
                $first = $a.Code
                if (-not ($a.Code -ge 200 -and $a.Code -lt 400)) {
                    $pause = $(if ($a.Wait -gt 0) { [Math]::Min($a.Wait, 120) } elseif ($a.Code -eq 429) { 30 } else { 3 })
                    Start-Sleep -Seconds $pause
                    $a = & $ask $l.Name
                }
                if ($a.Code -eq 429) {
                    $limited.Add($l.Name); $inARow++
                    if ($inARow -ge 5) { break }
                    continue
                }
                $inARow = 0
                if ($a.Code -in 404, 410 -and $first -notin 404, 410) { $unreached.Add("$($l.Name) ($(if ($first -lt 0) { 'no answer' } else { $first }), then $($a.Code))") }
                elseif ($a.Code -in 404, 410) { $findings.Add("Learn link gone ($($a.Code)) for $(@($l.Group | ForEach-Object { $_.id }) -join ', '): $($l.Name)") }
                elseif ($a.Code -lt 200 -or $a.Code -ge 400) { $unreached.Add("$($l.Name) ($(if ($a.Code -lt 0) { 'no answer' } else { $a.Code }))") }
            }
            if ($limited.Count) { throw "rate limited by learn.microsoft.com: $($limited.Count) $(if ($limited.Count -eq 1) { 'link' } else { 'links' }) still answered 429 after a wait$(if ($asked -lt $links.Count) { ", and $($links.Count - $asked) of $($links.Count) were not asked once $inARow in a row had" }). Run it again later." }
            if ($unreached.Count) { throw "$($unreached.Count) of $($links.Count) $(if ($links.Count -eq 1) { 'link' } else { 'links' }) gave no usable answer after a retry, the first: $($unreached[0])" }
        }
    }
    finally { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }

    $failed = @($sources | Where-Object { $_.state -eq 'failed' })
    $unchecked = @($sources | Where-Object { $_.state -ne 'checked' })
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add("# Weekly upkeep, $([datetime]::UtcNow.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))"); $md.Add('')
    if ($findings.Count) { $md.Add("$($findings.Count) $(if ($findings.Count -eq 1) { 'thing' } else { 'things' }) to look at:"); $md.Add(''); foreach ($f in $findings) { $md.Add("- [ ] $f") } }
    elseif ($unchecked.Count) { $md.Add("Nothing found in the sources that were checked, but $($unchecked.Count) of $($sources.Count) $(if ($sources.Count -eq 1) { 'source' } else { 'sources' }) $(if ($unchecked.Count -eq 1) { 'was' } else { 'were' }) not checked, so this is not an all clear.") }
    else { $md.Add('Nothing has gone stale: every source was checked.') }
    if ($failed.Count) { $md.Add(''); $md.Add("Could not be checked: $(@($failed | ForEach-Object { $_.name }) -join ', '). Look at the run, then run it again."); }
    $md.Add(''); $md.Add('Sources:'); $md.Add('')
    foreach ($s in $sources) { $md.Add("- $($s.name): $($s.state)$(if ($s.detail) { " ($($s.detail))" })") }
    if ($notes.Count) { $md.Add(''); $md.Add('For information, nothing to do:'); $md.Add(''); foreach ($n in $notes) { $md.Add("- $n") } }
    $md.Add(''); $md.Add('Written by build.ps1 -Task Upkeep. The module itself never calls out; this runs on GitHub only.')
    [System.IO.File]::WriteAllText($target, ($md -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    $status = [ordered]@{ date = [datetime]::UtcNow.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); findings = @($findings); sources = @($sources); notes = @($notes) }
    $statusPath = [System.IO.Path]::ChangeExtension($target, '.json')
    [System.IO.File]::WriteAllText($statusPath, ((ConvertTo-Json -InputObject $status -Depth 5) -replace "`r`n", "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Upkeep: $($findings.Count) $(if ($findings.Count -eq 1) { 'finding' } else { 'findings' }), $($failed.Count) $(if ($failed.Count -eq 1) { 'source' } else { 'sources' }) not checked -> $target"
    foreach ($s in $failed) { Write-Warning "Upkeep could not check $($s.name): $($s.detail)" }
}

function Find-DemoPathLeak {
    # The first path in a sample's text that comes from a machine, or nothing. From this machine: each folder given
    # (the home folder, the repository, the temporary folder) as it is spelled, with backslashes doubled as JSON
    # writes them or as forward slashes, in any case on Windows; and a folder under the home folder written from ~,
    # as the report writes it (~/src/tenantkeep-posture/out/demo names this machine's folders). From any machine: a
    # home folder, /Users/<name>, /home/<name> or <drive>:\Users\<name>. Any other path that starts at ~ is the form
    # the sample is meant to show (~/tenantkeep/clients/fernquill), and the portal's own links have /~/ in them.
    param([string] $Text, [string[]] $Folder, [string] $HomeFolder)
    if (-not $Text) { return $null }
    $homeDir = ([string]$HomeFolder).TrimEnd('\', '/')
    foreach ($f in @($Folder | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('\', '/') })) {
        if (-not $f -or $f -match '^[A-Za-z]:$') { continue }
        $windows = $f -match '^[A-Za-z]:|\\'
        $sep = $(if ($windows) { '(?:\\\\|\\|/)' } else { '/' })
        $spell = { param([string] $Path) @($Path -split '[\\/]' | ForEach-Object { [regex]::Escape($_) }) -join $sep }
        $forms = @(& $spell $f)
        $compare = $(if ($windows) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal })
        $under = $homeDir -and $f.Length -gt $homeDir.Length + 1 -and $f[$homeDir.Length] -in '/', '\' -and $f.StartsWith($homeDir, $compare)
        if ($under) { $forms += '~' + $sep + (& $spell $f.Substring($homeDir.Length + 1)) }
        $options = $(if ($windows) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else { [System.Text.RegularExpressions.RegexOptions]::None })
        foreach ($form in $forms) { $m = [regex]::Match($Text, $form, $options); if ($m.Success) { return $m.Value } }
    }
    # A name starts with a letter or a digit, so a placeholder (<name>) is not one; Graph's /users/ is lower case.
    foreach ($any in '(?<![\w.-])(?:/Users|/home)/[A-Za-z0-9][\w.-]*', '(?i)(?<![\w.])[A-Z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[A-Z0-9][\w.-]*') {
        $m = [regex]::Match($Text, $any)
        if ($m.Success) { return $m.Value }
    }
    return $null
}

function Invoke-Demo {
    # The sample report and the website's screenshots, from the made-up tenant in samples/demo. Never a real tenant:
    # public screenshots come from here only. The demo carries no licence file, so the full tier is set for the render
    # alone, the way the tests do, and the header says the data is made up.
    Write-Task 'Demo'
    $demo = Join-Path $OutRoot 'demo'
    if (Test-Path -LiteralPath $demo) { Remove-Item -LiteralPath $demo -Recurse -Force }
    $run = Join-Path $demo 'fernquill'
    $made = & (Join-Path $Root 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path $run
    Import-Module $Manifest -Force
    & (Get-Module $ModuleName) {
        $script:PostureEntitlementOverride = @{ licensed = $true; tier = 'full'; customer = 'Fernquill Engineering (demo)'; licenceId = 'demo'; expiresUtc = '2027-12-31T00:00:00Z'; source = 'demo tenant, made-up data' }
        $script:PostureBuildState = @{ state = 'demo'; detail = 'Sample report: Fernquill Engineering is a made-up tenant and every value in it is invented.'; version = $script:ModuleVersion; changed = @() }
    }
    # The Trend view, for one picture. The sample report is one run, so its Trend view only says what a second run
    # would add. For the picture the same tenant is built as it was three months earlier, with five settings as they
    # were before they were fixed and one as it was before it slipped, and the sample's evidence is rendered once
    # more against it into a folder of its own. Neither folder is published.
    $earlier = Join-Path $demo 'fernquill-earlier'
    $trend = Join-Path $demo 'fernquill-trend'
    try {
        $null = New-PostureReport -Evidence $run -Client $made.Client
        # The demo is dated from the day it is built, so its findings do not age; the earlier run is 91 days before it.
        $before = & (Join-Path $Root 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path $earlier -AsOf $made.AsOf.AddDays(-91)
        $was = {
            param([string] $File, [scriptblock] $Change)
            $path = Join-Path $earlier 'evidence' $File
            $data = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable -Depth 30 -NoEnumerate
            & $Change $data
            [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $data -Depth 30), [System.Text.UTF8Encoding]::new($false))
        }
        & $was 'pbi-01-tenant-settings.json' { param($d) ($d | Where-Object { $_.SettingName -eq 'PublishToWeb' }).Enabled = $true }
        & $was 'dns-01-mail-records.json' { param($d) $d[0].SPF = 'v=spf1 include:spf.protection.outlook.com ~all' }
        & $was '02-auth-system-preferred.json' { param($d) $d.ReportSuspiciousActivityState = 'disabled' }
        & $was 'spo-tenant-settings.json' { param($d) $d.EmailAttestationRequired = $false; $d.DefaultSharingLinkType = 'Direct' }
        & $was 'teams-meeting-policy-global.json' { param($d) $d.AllowAnonymousUsersToDialOut = $true }
        $null = New-PostureReport -Evidence $earlier -Client $before.Client -Format Html
        $null = New-PostureReport -Evidence $run -Client $made.Client -Previous $earlier -OutputPath $trend -Format Html
    }
    finally { Remove-Module $ModuleName -Force -ErrorAction SilentlyContinue }
    $report = Join-Path $run 'report.html'
    # The report names the folders it was built from. A published sample shows where they sit on a customer's machine
    # instead, and nothing from this one: the build stops if a path from this machine is left.
    $stamp = { param([datetime] $When) '~/tenantkeep/evidence/' + $When.ToString('yyyy-MM-dd-HHmm', [cultureinfo]::InvariantCulture) }
    $shown = [ordered]@{ $made.Client = '~/tenantkeep/clients/fernquill'; $earlier = (& $stamp $made.AsOf.AddDays(-91)); $trend = (& $stamp $made.AsOf); $run = (& $stamp $made.AsOf) }
    foreach ($f in @(Get-ChildItem -LiteralPath $run -File | Where-Object { $_.Extension -in '.html', '.md', '.json', '.csv' }) + @(Get-Item -LiteralPath (Join-Path $trend 'report.html'))) {
        $text = [System.IO.File]::ReadAllText($f.FullName)
        foreach ($k in $shown.Keys) { $text = $text.Replace($k, $shown[$k]).Replace($k.Replace($HOME, '~'), $shown[$k]) }
        [System.IO.File]::WriteAllText($f.FullName, $text, [System.Text.UTF8Encoding]::new($false))
        $leak = Find-DemoPathLeak -Text $text -Folder @($HOME, $Root, [System.IO.Path]::GetTempPath()) -HomeFolder $HOME
        if ($leak) { throw "$($f.Name) still holds a path from a machine ($leak); the sample cannot be published." }
    }
    Write-Host "Demo report: $report ($($made.Files) evidence files, $($made.Users) users, $($made.Devices) devices)"

    # Screenshots: headless Edge or Chrome, light theme, one per view.
    $browser = @($env:TENANTKEEP_BROWSER, '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe', 'C:\Program Files\Google\Chrome\Application\chrome.exe', '/usr/bin/microsoft-edge', '/usr/bin/google-chrome', '/usr/bin/chromium') |
        Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
    if (-not $browser) { Write-Warning 'No Edge or Chrome found (set TENANTKEEP_BROWSER): the report is written, the screenshots are not.'; return }
    $screens = Join-Path $demo 'screens'
    New-Item -ItemType Directory -Path $screens -Force | Out-Null
    # A file URL by hand: [uri] reads a bare Unix path as relative. Each segment escaped, a Windows drive kept as is.
    $fileUrl = { param([string] $Path) 'file:///' + ((($Path -replace '\\', '/').TrimStart('/') -split '/' | ForEach-Object { if ($_ -match '^[A-Za-z]:$') { $_ } else { [uri]::EscapeDataString($_) } }) -join '/') }
    $url = & $fileUrl $report
    foreach ($view in 'overview', 'recommendations', 'domains', 'checks', 'admins', 'ca', 'attack', 'copilot', 'inventory', 'licensing', 'health') {
        $png = Join-Path $screens "$view.png"
        & $browser --headless=new --disable-gpu --hide-scrollbars --blink-settings=preferredColorScheme=1 --force-device-scale-factor=2 '--window-size=1280,860' "--screenshot=$png" "$url#$view" 2>$null | Out-Null
        if (Test-Path -LiteralPath $png) { Write-Host "  $view.png" } else { Write-Warning "No screenshot for $view." }
    }
    # The one picture of the Trend view, from the render against the earlier run.
    $png = Join-Path $screens 'trend.png'
    & $browser --headless=new --disable-gpu --hide-scrollbars --blink-settings=preferredColorScheme=1 --force-device-scale-factor=2 '--window-size=1280,860' "--screenshot=$png" "$(& $fileUrl (Join-Path $trend 'report.html'))#trend" 2>$null | Out-Null
    if (Test-Path -LiteralPath $png) { Write-Host '  trend.png' } else { Write-Warning 'No screenshot for trend.' }
}

function Invoke-Accuracy {
    # docs/accuracy.md: for every shipped check, which automated test proves what, and every gap. Worked out by
    # tests/Fixtures/AccuracyCoverage.ps1 from the catalog, the violation fixtures, PropertyContract.Tests.ps1's list
    # and one evaluation of the made-up tenant EvidenceDegradation.Tests.ps1 uses, by the rules those tests run on.
    # tests/Accuracy.Tests.ps1 fails when the committed page and this disagree. No tenant is read.
    Write-Task 'Accuracy'
    Import-Module $Manifest -Force
    . (Join-Path $Root 'tests' 'Fixtures' 'AccuracyCoverage.ps1')
    $work = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-accuracy-$([guid]::NewGuid().ToString('n'))"
    try {
        $page = Get-AccuracyPage -Root $Root -Baseline (Get-AccuracyBaseline -Path $work)
        $target = Join-Path $Root 'docs' 'accuracy.md'
        [System.IO.File]::WriteAllText($target, $page.Markdown, [System.Text.UTF8Encoding]::new($false))
    }
    finally {
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
        Remove-Module $ModuleName -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Accuracy: $(@($page.Rows).Count) checks -> $target"
}

function Invoke-Catalog {
    # The public catalog page for the website (docs/conventions.md, Licensing): ids, titles, the narrative and the licence required.
    # No pass logic, no remediation, no framework mappings: those are the product.
    Write-Task 'Catalog'
    $target = $(if ($CatalogPath) { $CatalogPath } else { $OutRoot })
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    $catalogDoc = Get-Content -Raw (Join-Path $Root 'checks' 'catalog.json') | ConvertFrom-Json
    $labels = @{}; foreach ($d in @($catalogDoc.domains)) { $labels[[string]$d.key] = [string]$d.label }
    $order = @($catalogDoc.domains | ForEach-Object { [string]$_.key })
    $version = (Get-Content -Raw (Join-Path $Root 'checks' 'catalog.json') | ConvertFrom-Json).version
    $files = Get-ChildItem -Path (Join-Path $Root 'checks') -Filter '*.json' | Where-Object { $_.Name -notin 'attack.json', 'catalog.json', 'chains.json', 'facts.json', 'journeys.json', 'layers.json', 'outcomes.json', 'projects.json' }
    $byDomain = @{}
    foreach ($f in $files) { $d = Get-Content -Raw $f.FullName | ConvertFrom-Json; $byDomain[[string]$d.domain] = @($d.checks) }
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add("# TenantKeep Posture check catalog $version"); $md.Add('')
    $md.Add('Every check the product evaluates, by domain. The pass logic, remediation and framework mappings are part of the product; this page lists what is checked and the licence each check needs.'); $md.Add('')
    $total = 0
    $esc = { param([string] $x) $x -replace '\|', '\|' }
    foreach ($dom in $order) {
        if (-not $byDomain.ContainsKey($dom)) { continue }
        $checks = @($byDomain[$dom]); $total += $checks.Count
        $md.Add("## $($labels[$dom]) ($($checks.Count))"); $md.Add(''); $md.Add('| ID | Check | Severity | Licence | What it means |'); $md.Add('|---|---|---|---|---|')
        foreach ($c in $checks) { $md.Add("| $($c.id) | $(& $esc $c.title) | $($c.severityDefault) | $(if (@($c.license).Count -gt 0) { @($c.license) -join ', ' } else { 'none' }) | $(& $esc $c.narrative) |") }
        $md.Add('')
    }
    $md.Add("$total checks in $($order.Where({ $byDomain.ContainsKey($_) }).Count) domains. Generated by build.ps1 -Task Catalog from checks/; never edited by hand.")
    $mdPath = Join-Path $target 'catalog.md'
    [System.IO.File]::WriteAllText($mdPath, ($md -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    $h = { param([string] $x) [System.Net.WebUtility]::HtmlEncode($x) }
    $html = [System.Collections.Generic.List[string]]::new()
    $html.Add('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TenantKeep Posture check catalog</title><style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1b1b1b}table{border-collapse:collapse;width:100%;margin-bottom:2rem}th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top;font-size:.92rem}th{background:#f3f3f3}h2{margin-top:2rem}</style></head><body>')
    $html.Add("<h1>TenantKeep Posture check catalog $(& $h $version)</h1><p>Every check the product evaluates, by domain. The pass logic, remediation and framework mappings are part of the product; this page lists what is checked and the licence each check needs.</p>")
    foreach ($dom in $order) {
        if (-not $byDomain.ContainsKey($dom)) { continue }
        $checks = @($byDomain[$dom])
        $html.Add("<h2>$(& $h $labels[$dom]) ($($checks.Count))</h2><table><thead><tr><th>ID</th><th>Check</th><th>Severity</th><th>Licence</th><th>What it means</th></tr></thead><tbody>")
        foreach ($c in $checks) { $html.Add("<tr><td>$(& $h $c.id)</td><td>$(& $h $c.title)</td><td>$(& $h $c.severityDefault)</td><td>$(& $h $(if (@($c.license).Count -gt 0) { @($c.license) -join ', ' } else { 'none' }))</td><td>$(& $h $c.narrative)</td></tr>") }
        $html.Add('</tbody></table>')
    }
    $html.Add("<p>$total checks. Generated by build.ps1 -Task Catalog from checks/; never edited by hand.</p></body></html>")
    $htmlPath = Join-Path $target 'catalog.html'
    [System.IO.File]::WriteAllText($htmlPath, ($html -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Catalog: $total checks -> $mdPath, $htmlPath"
}

function Invoke-Clean {
    Write-Task 'Clean'
    if (Test-Path $OutRoot) { Remove-Item -LiteralPath $OutRoot -Recurse -Force }
}

function Invoke-Analyze {
    Write-Task 'Analyze'
    Install-BuildDependency -Name PSScriptAnalyzer -MinimumVersion 1.22.0
    # Runner images ship an older PSScriptAnalyzer next to the one installed above; auto-loading between the two failed
    # twice on ubuntu-latest inside Invoke-ScriptAnalyzer with internal errors (2026-10-25). Load the newest explicitly.
    $analyzer = Get-Module -ListAvailable -Name PSScriptAnalyzer | Sort-Object Version -Descending | Select-Object -First 1
    Import-Module -Name $analyzer.Path -Force
    Write-Host "PSScriptAnalyzer $($analyzer.Version) from $($analyzer.ModuleBase)"
    $settings = Join-Path $Root 'PSScriptAnalyzerSettings.psd1'
    $paths = @($SrcPath, (Join-Path $Root 'tests'), (Join-Path $Root '.githooks'), (Join-Path $Root 'deploy'), (Join-Path $Root 'build.ps1'))

    # A file that does not parse is a hard failure; Invoke-ScriptAnalyzer does not reliably report that.
    $parseErrors = foreach ($file in (Get-ChildItem -Path $paths -Recurse -Include '*.ps1', '*.psm1', '*.psd1')) {
        $tokens = $null; $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
        foreach ($e in @($errors)) { "$($file.FullName):$($e.Extent.StartLineNumber):$($e.Extent.StartColumnNumber) $($e.Message)" }
    }
    if ($parseErrors) { $parseErrors | Write-Host; throw "$(@($parseErrors).Count) parse $(if (@($parseErrors).Count -eq 1) { 'error' } else { 'errors' })." }
    # An exception here is the analyzer failing, not a finding; one retry after a reload, with the warning left in the log.
    $results = try { foreach ($p in $paths) { Invoke-ScriptAnalyzer -Path $p -Recurse -Settings $settings } }
    catch {
        Write-Warning "Invoke-ScriptAnalyzer failed and is retried once: $($_.Exception.Message)"
        Import-Module -Name $analyzer.Path -Force
        foreach ($p in $paths) { Invoke-ScriptAnalyzer -Path $p -Recurse -Settings $settings }
    }
    if ($results) {
        $results | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 200 | Write-Host
        throw "PSScriptAnalyzer reported $(@($results).Count) $(if (@($results).Count -eq 1) { 'finding' } else { 'findings' })."
    }
    Write-Host 'PSScriptAnalyzer: clean'
}

function Clear-GitHookEnvironment {
    # Under a git hook, git's own variables are set, and from a linked worktree GIT_DIR is this repository's
    # absolute path: a test that makes a throwaway repository would then commit to this one. Tests run without them.
    $names = @(& git rev-parse --local-env-vars 2>$null)
    if (-not $names.Count) { $names = @('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_PREFIX', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES') }
    foreach ($name in $names) { if ($name -and (Test-Path "Env:$name")) { Remove-Item "Env:$name" } }
}

function Invoke-Test {
    Write-Task 'Test'
    Clear-GitHookEnvironment
    Install-BuildDependency -Name Pester -MinimumVersion 5.5.0
    Import-Module Pester
    New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null

    $config = New-PesterConfiguration
    $config.Run.Path = $(if ($TestPath) { @($TestPath | ForEach-Object { Join-Path $Root $_ }) } else { Join-Path $Root 'tests' })
    # tests/PropertyContract.Tests.ps1 runs its dynamic part only when this says so.
    $env:TKP_PROPERTY_CONTRACT = $(if ($SkipPropertyContract) { '0' } else { '1' })
    # tests/EvidenceDegradation.Tests.ps1 takes every evidence file away only when this says so, a fixed sample otherwise.
    $env:TKP_EVIDENCE_FULL = $(if ($FullEvidence) { '1' } else { '0' })
    $config.Run.Exit = $false
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Detailed'
    $config.TestResult.Enabled = $true
    $config.TestResult.OutputFormat = 'NUnitXml'
    $config.TestResult.OutputPath = Join-Path $OutRoot 'test-results.xml'

    $result = Invoke-Pester -Configuration $config
    if ($result.FailedCount -gt 0) { throw "$($result.FailedCount) $(if ($result.FailedCount -eq 1) { 'test' } else { 'tests' }) failed." }
}

function Invoke-Build {
    Write-Task 'Build'
    $version = Get-ModuleVersion
    $stage = Join-Path $OutRoot $ModuleName $version
    if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    Copy-Item -Path (Join-Path $SrcPath '*') -Destination $stage -Recurse -Exclude '.gitkeep'
    foreach ($data in 'checks', 'baselines', 'templates', 'licensing') {
        $src = Join-Path $Root $data
        if (Test-Path $src) { Copy-Item -Path $src -Destination (Join-Path $stage $data) -Recurse -Exclude '.gitkeep' }
    }
    # The Windows collectors ship inside the module, so Export-PostureCollector can hand one over with its
    # instructions wherever the module is installed, and a signed release signs them with everything else.
    $windowsCollectors = Join-Path $Root 'collectors' 'windows'
    if (Test-Path $windowsCollectors) {
        New-Item -ItemType Directory -Path (Join-Path $stage 'collectors' 'windows') -Force | Out-Null
        Copy-Item -Path (Join-Path $windowsCollectors '*.ps1') -Destination (Join-Path $stage 'collectors' 'windows')
    }
    # The scheduling scripts ship inside the module so a runbook can find them next to the manifest.
    $schedules = Join-Path $Root 'deploy' 'schedules'
    if (Test-Path $schedules) {
        New-Item -ItemType Directory -Path (Join-Path $stage 'schedules') -Force | Out-Null
        Copy-Item -Path (Join-Path $schedules '*.ps1') -Destination (Join-Path $stage 'schedules')
    }

    # The export list is derived from Public/, so the manifest can never drift from the source tree.
    $publicFunctions = @(Get-ChildItem -Path (Join-Path $stage 'Public') -Filter '*.ps1' | Select-Object -ExpandProperty BaseName | Sort-Object)
    Update-ModuleManifest -Path (Join-Path $stage "$ModuleName.psd1") -FunctionsToExport $publicFunctions
    $null = Test-ModuleManifest -Path (Join-Path $stage "$ModuleName.psd1")

    Write-Host "Staged $ModuleName $version with $($publicFunctions.Count) exported $(if ($publicFunctions.Count -eq 1) { 'function' } else { 'functions' }) at $stage"
    return $stage
}

function Invoke-Sign {
    param([string] $Stage)
    Write-Task 'Sign'
    $cert = Get-SigningCertificate
    if (-not $IsWindows) {
        throw 'Authenticode signing (Set-AuthenticodeSignature) is only available on Windows. Run Sign or Package on a Windows machine or runner.'
    }
    $files = Get-ChildItem -Path $Stage -Recurse -Include '*.ps1', '*.psm1', '*.psd1'
    foreach ($f in $files) {
        $sig = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer -IncludeChain All
        if ($sig.Status -ne 'Valid') { throw "Signing failed for $($f.FullName): $($sig.Status) $($sig.StatusMessage)" }
    }
    Write-Host "Signed $($files.Count) $(if ($files.Count -eq 1) { 'file' } else { 'files' })"
}

function Invoke-Verify {
    <#
      Every staged .ps1, .psm1 and .psd1 must carry a valid Authenticode signature. This is the gate for a stage signed outside this
      script (the release workflow, Azure Artifact Signing): Package accepts Verify in place of Sign.
    #>
    param([string] $Stage)
    Write-Task 'Verify'
    if (-not $Stage) { $Stage = Join-Path $OutRoot $ModuleName (Get-ModuleVersion) }
    if (-not (Test-Path -LiteralPath (Join-Path $Stage "$ModuleName.psd1"))) { throw "No staged module at $Stage; run Build first." }
    if (-not $IsWindows) { throw 'Verify checks Authenticode signatures with Get-AuthenticodeSignature, which is Windows-only.' }
    $files = @(Get-ChildItem -Path $Stage -Recurse -Include '*.ps1', '*.psm1', '*.psd1')
    $bad = foreach ($f in $files) {
        $sig = Get-AuthenticodeSignature -FilePath $f.FullName
        if ($sig.Status -ne 'Valid') { "$($f.FullName): $($sig.Status) $($sig.StatusMessage)" }
    }
    if ($bad) { $bad | Write-Host; throw "$(@($bad).Count) $(if (@($bad).Count -eq 1) { 'file' } else { 'files' }) without a valid Authenticode signature." }
    $signer = (Get-AuthenticodeSignature -FilePath $files[0].FullName).SignerCertificate
    Write-Host "Verified $($files.Count) signed $(if ($files.Count -eq 1) { 'file' } else { 'files' }). Signer: $($signer.Subject) (expires $($signer.NotAfter.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)))"
    $script:Verified = $true
}

function Invoke-Integrity {
    param([string] $Stage)
    Write-Task 'Integrity'
    if (-not $Stage) { $Stage = Join-Path $OutRoot $ModuleName (Get-ModuleVersion) }
    if (-not (Test-Path -LiteralPath (Join-Path $Stage "$ModuleName.psd1"))) { throw "No staged module at $Stage; run Build first." }
    Import-Module (Join-Path $SrcPath "$ModuleName.psd1") -Force
    $m = Get-Module $ModuleName
    if ($VaultName -and $KeyName) {
        $vault = $VaultName; $key = $KeyName
        $signer = {
            param([byte[]] $bytes)
            $digest = [System.Security.Cryptography.SHA256]::HashData($bytes)
            $all = & az keyvault key sign --vault-name $vault --name $key --algorithm ES256 --digest ([Convert]::ToBase64String($digest)) --output json 2>&1
            if ($LASTEXITCODE -ne 0) { throw "az keyvault key sign failed: $all" }
            # az writes its warnings and notices to the error stream; only its output is the JSON.
            $raw = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
            $b64 = ([string](($raw | ConvertFrom-Json).signature)).Replace('-', '+').Replace('_', '/'); while ($b64.Length % 4) { $b64 += '=' }   # base64url, confirmed with azure-cli 2.90
            , [Convert]::FromBase64String($b64)
        }.GetNewClosure()
        $path = & $m { param($Root, $KeyId, $Signer) New-PostureIntegrityManifest -ModuleRoot $Root -KeyId $KeyId -Signer $Signer } $Stage $LicenseKeyId $signer
    }
    else {
        if (-not $LicenseKeyPath) { throw 'Integrity needs the licence signing key: -LicenseKeyPath (or TENANTKEEP_LICENCE_KEY), or -VaultName and -KeyName.' }
        if (-not (Test-Path -LiteralPath $LicenseKeyPath -PathType Leaf)) { throw "Licence signing key not found: $LicenseKeyPath" }
        $path = & $m { param($Root, $KeyId, $Pem) New-PostureIntegrityManifest -ModuleRoot $Root -KeyId $KeyId -PrivateKeyPath $Pem } $Stage $LicenseKeyId $LicenseKeyPath
    }
    $state = & $m { param($Root) Test-PostureIntegrity -ModuleRoot $Root } $Stage
    if ($state.state -ne 'release') { throw "Integrity manifest written but the staged module does not verify as a release: $($state.detail)" }
    Write-Host "Integrity manifest: $path ($($state.detail))"
}

function Invoke-Package {
    param([string] $Stage)
    Write-Task 'Package'
    $version = Get-ModuleVersion
    if (-not (Test-Path -LiteralPath (Join-Path $OutRoot $ModuleName $version 'integrity.json'))) { throw 'No integrity.json in the staged module; run Integrity before Package.' }
    if (-not $script:Verified -and $tasks -notcontains 'Sign' -and -not $Unsigned) { throw 'Package needs Sign (local certificate) or Verify (a stage signed by the release workflow) in the same run, or -Unsigned to package without Authenticode signatures on purpose.' }
    $suffix = $(if ($script:Verified -or $tasks -contains 'Sign') { '' } else { Write-Warning 'Packaging without Authenticode signatures (-Unsigned). The integrity manifest still makes this a release build.'; '-unsigned' })
    $pre = [string](Import-PowerShellDataFile -Path $Manifest).PrivateData.PSData.Prerelease
    $zip = Join-Path $OutRoot "$ModuleName-$version$(if ($pre) { "-$pre" })$suffix.zip"
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $OutRoot $ModuleName) -DestinationPath $zip
    $hash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash
    # Lower case and a bare newline, so shasum -c and sha256sum -c read it on every platform (a Windows runner wrote CRLF, 2026-10-27).
    [System.IO.File]::WriteAllText("$zip.sha256", "$($hash.ToLowerInvariant())  $(Split-Path $zip -Leaf)`n", [System.Text.UTF8Encoding]::new($false))
    $script:PackagedZip = $zip
    Write-Host "Packaged $zip`nSHA256 $hash"
}

function Get-ReleaseWorkflowPin {
    <#
      What a workflow file pins: BUILD_DEPENDENCIES ("Name@1.2.3 Name@4.5.6", the modules installed at those versions and no
      other) and every action, "uses: owner/repo@<commit> # v1.2.3", each action once in the order first used. An action not
      pinned that way stops it: the bill of materials names nothing it cannot name exactly (tests/ReleaseWorkflow.Tests.ps1
      holds the workflows to the same rule).
    #>
    param([Parameter(Mandatory)] [string] $Path)
    $dependencies = [ordered]@{}
    $actions = [ordered]@{}
    $listed = 0
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\s*BUILD_DEPENDENCIES:\s*(?<list>.+?)\s*$') {
            $listed++
            foreach ($entry in -split $Matches['list']) {
                $module, $exact = $entry -split '@', 2
                if ($exact -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw "BUILD_DEPENDENCIES in $(Split-Path -Leaf $Path) gives $module no exact version: '$entry'." }
                $dependencies[$module] = $exact
            }
            continue
        }
        if ($line -notmatch '^\s*(?:-\s+)?uses:\s*(?<value>.*?)\s*$') { continue }
        $value = $Matches['value']
        if ($value -notmatch '^(?<name>[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@(?<commit>[0-9a-f]{40})\s+#\s*(?<version>v[0-9]+\.[0-9]+\.[0-9]+)$') {
            throw "$(Split-Path -Leaf $Path) runs '$value', which is not pinned to a full commit with its version in a comment."
        }
        $key = "$($Matches['name'])@$($Matches['commit'])"
        if (-not $actions.Contains($key)) { $actions[$key] = [pscustomobject]@{ Name = $Matches['name']; Commit = $Matches['commit']; Version = $Matches['version'] } }
    }
    if ($listed -ne 1) { throw "$(Split-Path -Leaf $Path) names BUILD_DEPENDENCIES $listed times; the bill of materials needs it once." }
    [pscustomobject]@{ BuildDependencies = $dependencies; Actions = @($actions.Values) }
}

function Get-SbomDocument {
    <#
      The CycloneDX 1.6 bill of materials of a release zip, as an ordered table for ConvertTo-Json. It names the module as the
      zip (its file name and SHA-256, never a path), the modules the manifest requires (scope required), the other service
      modules the collectors use (scope optional, with the range Install-PostureRequirement installs), the build modules at the
      versions the workflows pin, and the actions the release workflow runs at their commits. The build modules and the
      actions are scope excluded: they make the release and are not in it. Each component says which of the four it is in
      the property tenantkeep:dependency. The serial number is worked out from the zip's hash, so the same zip gets the same
      one.
    #>
    param(
        [Parameter(Mandatory)] [string] $ZipPath,
        [Parameter(Mandatory)] [hashtable] $Manifest,
        [Parameter(Mandatory)] [object[]] $ModuleRequirement,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $BuildDependency,
        [Parameter(Mandatory)] [object[]] $Action,
        [datetime] $Timestamp = [datetime]::UtcNow
    )
    $pre = [string]$Manifest.PrivateData.PSData.Prerelease
    $full = "$($Manifest.ModuleVersion)$(if ($pre) { "-$pre" })"
    $hash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $supplier = [string]$Manifest.CompanyName
    $gallery = 'https://www.powershellgallery.com/api/v2'
    # A version 4 UUID shape from the first 16 bytes of the zip's hash.
    $bytes = [Convert]::FromHexString($hash.Substring(0, 32))
    $bytes[6] = ($bytes[6] -band 0x0f) -bor 0x40
    $bytes[8] = ($bytes[8] -band 0x3f) -bor 0x80
    $hex = [Convert]::ToHexString($bytes).ToLowerInvariant()
    $serial = "urn:uuid:$($hex.Substring(0, 8))-$($hex.Substring(8, 4))-$($hex.Substring(12, 4))-$($hex.Substring(16, 4))-$($hex.Substring(20, 12))"

    function Get-SbomPropertyEntry([string] $Name, [string] $Value) { [ordered]@{ name = $Name; value = $Value } }
    function Get-SbomModuleEntry([string] $Name, [string] $Version, [string] $Scope, [string] $Kind, [string] $Range, [string] $Note) {
        $component = [ordered]@{
            type       = 'library'
            'bom-ref'  = "${Kind}:$Name"
            name       = $Name
            version    = $Version
            scope      = $Scope
            purl       = "pkg:nuget/$Name@${Version}?repository_url=$([uri]::EscapeDataString($gallery))"
            properties = @((Get-SbomPropertyEntry 'tenantkeep:dependency' $Kind), (Get-SbomPropertyEntry 'tenantkeep:versionRange' $Range))
        }
        if ($Note) { $component['description'] = $Note }
        $component
    }

    $required = [ordered]@{}
    foreach ($r in @($Manifest.RequiredModules)) {
        if ($r -is [string]) { throw "RequiredModules names $r without a version; the bill of materials needs the range it accepts." }
        $required[[string]$r.ModuleName] = [string]$r.ModuleVersion
    }
    $components = [System.Collections.Generic.List[object]]::new()
    foreach ($name in $required.get_Keys()) {
        $row = @($ModuleRequirement | Where-Object { $_.name -eq $name })
        if ($row.Count -ne 1) { throw "$name is required by the manifest but has no row in Get-PostureModuleRequirement, so its tested version is unknown." }
        $components.Add((Get-SbomModuleEntry -Name $name -Version $row[0].tested -Scope 'required' -Kind 'runtime' -Range "[$($required[$name]),)" -Note 'Required by the module manifest. The version is the one the collectors were tested with; the range is what the manifest accepts.'))
    }
    foreach ($row in $ModuleRequirement) {
        if ($required.Contains($row.name)) { continue }
        $tested = [version]$row.tested
        $components.Add((Get-SbomModuleEntry -Name $row.name -Version $row.tested -Scope 'optional' -Kind 'runtime-optional' -Range "[$tested, $($tested.Major + 1).0.0)" -Note "Used by the $($row.collectors -join ', ') collector$(if (@($row.collectors).Count -gt 1) { 's' }) when installed. The version is the one they were tested with; the range is what Install-PostureRequirement installs."))
    }
    foreach ($name in $BuildDependency.get_Keys()) {
        $components.Add((Get-SbomModuleEntry -Name $name -Version $BuildDependency[$name] -Scope 'excluded' -Kind 'build' -Range "[$($BuildDependency[$name])]" -Note 'Installed by the CI and release workflows at exactly this version to analyze, test, build or publish. Not in the release.'))
    }
    foreach ($a in $Action) {
        $parts = $a.Name -split '/'
        $repository = "$($parts[0])/$($parts[1])"
        $purl = "pkg:github/$repository@$($a.Commit)$(if ($parts.Count -gt 2) { '#' + (($parts | Select-Object -Skip 2) -join '/') })"
        $components.Add([ordered]@{
                type               = 'application'
                'bom-ref'          = "ci-action:$($a.Name)@$($a.Commit)"
                name               = $a.Name
                version            = $a.Version
                scope              = 'excluded'
                description        = 'A GitHub Action the release workflow runs, pinned to this commit. Not in the release.'
                purl               = $purl
                externalReferences = @([ordered]@{ type = 'vcs'; url = "https://github.com/$repository" })
                properties         = @((Get-SbomPropertyEntry 'tenantkeep:dependency' 'ci-action'), (Get-SbomPropertyEntry 'tenantkeep:commit' $a.Commit))
            })
    }

    # The main component's hash is the release zip's, so its package URL names the GitHub release that zip is attached
    # to (tag v<version>). The Gallery package is a different file; it stays as a distribution reference below. The
    # package URL spec's github type is case-insensitive, and its canonical form has the owner and repository in
    # lowercase; the version stays as the tag writes it. A trailing slash or .git on the address is dropped.
    $project = [string]$Manifest.PrivateData.PSData.ProjectUri
    if ($project -notmatch '^https://github\.com/(?<repo>[^/]+/[^/]+?)(\.git)?/?$') { throw "The manifest's ProjectUri ('$project') is not a GitHub repository address, and the SBOM names the release by it." }
    $moduleRef = "pkg:github/$($Matches['repo'].ToLowerInvariant())@v$full"
    $references = @(
        $(if ($Manifest.PrivateData.PSData.ProjectUri) { [ordered]@{ type = 'vcs'; url = [string]$Manifest.PrivateData.PSData.ProjectUri } })
        $(if ($Manifest.PrivateData.PSData.LicenseUri) { [ordered]@{ type = 'license'; url = [string]$Manifest.PrivateData.PSData.LicenseUri } })
        [ordered]@{ type = 'distribution'; url = 'https://www.powershellgallery.com/packages/TenantKeep.Posture' }
    )
    [ordered]@{
        '$schema'    = 'http://cyclonedx.org/schema/bom-1.6.schema.json'
        bomFormat    = 'CycloneDX'
        specVersion  = '1.6'
        serialNumber = $serial
        version      = 1
        metadata     = [ordered]@{
            timestamp  = $Timestamp.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            lifecycles = @([ordered]@{ phase = 'build' })
            tools      = [ordered]@{ components = @([ordered]@{ type = 'application'; name = 'build.ps1 -Task Sbom'; version = $full; supplier = [ordered]@{ name = $supplier } }) }
            supplier   = [ordered]@{ name = $supplier; url = @('https://tenantkeep.com') }
            component  = [ordered]@{
                type               = 'library'
                'bom-ref'          = $moduleRef
                supplier           = [ordered]@{ name = $supplier; url = @('https://tenantkeep.com') }
                publisher          = $supplier
                name               = 'TenantKeep.Posture'
                version            = $full
                description        = [string]$Manifest.Description
                hashes             = @([ordered]@{ alg = 'SHA-256'; content = $hash })
                # PolyForm Shield is not on the SPDX licence list, so it is named, with its address, rather than given an SPDX id.
                licenses           = @([ordered]@{ license = [ordered]@{ name = 'PolyForm-Shield-1.0.0'; url = 'https://polyformproject.org/licenses/shield/1.0.0' } })
                purl               = $moduleRef
                externalReferences = $references
                properties         = @(Get-SbomPropertyEntry 'tenantkeep:package' (Split-Path -Leaf $ZipPath))
            }
        }
        components   = @($components)
        dependencies = @([ordered]@{ ref = $moduleRef; dependsOn = @($components | Where-Object { $_.scope -ne 'excluded' } | ForEach-Object { $_['bom-ref'] }) })
    }
}

function Invoke-Sbom {
    <#
      Writes <zip name>.cdx.json beside the zip Package wrote, from the staged manifest, the module's own table of service
      modules (Get-PostureModuleRequirement, read from the stage without importing the module) and what
      .github/workflows/release.yml pins. The release workflow attaches it to the release and attests it with the zip.
    #>
    Write-Task 'Sbom'
    $version = Get-ModuleVersion
    $stage = Join-Path $OutRoot $ModuleName $version
    $manifestPath = Join-Path $stage "$ModuleName.psd1"
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw "No staged module at $stage; run Build and Package first." }
    $data = Import-PowerShellDataFile -Path $manifestPath
    $data['ModuleName'] = $ModuleName
    $pre = [string]$data.PrivateData.PSData.Prerelease
    $zip = $script:PackagedZip
    if (-not $zip) {
        $zips = @('', '-unsigned' | ForEach-Object { Join-Path $OutRoot "$ModuleName-$version$(if ($pre) { "-$pre" })$_.zip" } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        if ($zips.Count -eq 0) { throw "No package of $ModuleName $version in $OutRoot; run Package first." }
        if ($zips.Count -gt 1) { throw "Both a signed and an unsigned package of $ModuleName $version are in $OutRoot, so which one ships is unclear. Run Clean, then package again with Sbom in the same run." }
        $zip = $zips[0]
    }
    $source = Join-Path $stage 'Private' 'Get-PostureModuleRequirement.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-PostureModuleRequirement' }, $true)
    if (-not $fn) { throw "The staged module has no Get-PostureModuleRequirement in $source." }
    . ([scriptblock]::Create($fn.Extent.Text))
    $pins = Get-ReleaseWorkflowPin -Path (Join-Path $Root '.github' 'workflows' 'release.yml')
    $bom = Get-SbomDocument -ZipPath $zip -Manifest $data -ModuleRequirement @(Get-PostureModuleRequirement) -BuildDependency $pins.BuildDependencies -Action $pins.Actions
    $path = [System.IO.Path]::ChangeExtension($zip, '.cdx.json')
    $json = ($bom | ConvertTo-Json -Depth 20) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($path, "$json`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Bill of materials: $path ($(@($bom.components).Count) components)"
}

# Package implies Build and Sign. Sign implies Build. The cert check runs first so a missing cert fails fast.
$script:Verified = $false
$script:PackagedZip = $null
$tasks = [System.Collections.Generic.List[string]]::new($Task)
if ($tasks -contains 'Package' -and $tasks -notcontains 'Sign' -and $tasks -notcontains 'Verify' -and -not $Unsigned) { $tasks.Add('Sign') }
if ($tasks -contains 'Sign'    -and $tasks -notcontains 'Build') { $tasks.Add('Build') }
if ($tasks -contains 'Sign') { $null = Get-SigningCertificate }

$stage = $null
foreach ($t in @('LicensingData', 'AttackData', 'ScubaData', 'SecureScoreData', 'MaesterData', 'ZeroTrustData', 'GraphInventory', 'CmdletInventory', 'AzureInventory', 'Upkeep', 'Demo', 'Accuracy', 'Clean', 'Analyze', 'Test', 'Build', 'Sign', 'Verify', 'Integrity', 'Package', 'Sbom', 'Catalog', 'Publish')) {
    if ($tasks -notcontains $t) { continue }
    switch ($t) {
        'Clean' { Invoke-Clean }
        'Analyze' { Invoke-Analyze }
        'Test' { Invoke-Test }
        'Build' { $stage = Invoke-Build }
        'Sign' { Invoke-Sign -Stage $stage }
        'Verify' { Invoke-Verify -Stage $stage }
        'Integrity' { Invoke-Integrity -Stage $stage }
        'Package' { Invoke-Package -Stage $stage }
        'Sbom' { Invoke-Sbom }
        'Catalog' { Invoke-Catalog }
        'LicensingData' { Invoke-LicensingData }
        'AttackData' { Invoke-AttackData }
        'ScubaData' { Invoke-ScubaData }
        'SecureScoreData' { Invoke-SecureScoreData }
        'MaesterData' { Invoke-MaesterData }
        'ZeroTrustData' { Invoke-ZeroTrustData }
        'GraphInventory' { Invoke-GraphInventory }
        'CmdletInventory' { Invoke-CmdletInventory }
        'AzureInventory' { Invoke-AzureInventory }
        'Upkeep' { Invoke-Upkeep }
        'Demo' { Invoke-Demo }
        'Accuracy' { Invoke-Accuracy }
        'Publish' { Invoke-Publish -Stage $stage }
    }
}
Write-Host "`nDone: $($tasks -join ', ')" -ForegroundColor Green
