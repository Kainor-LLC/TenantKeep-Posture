# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# What 'A covered reference item fails its checks when it fails' starts from, in References.Tests.ps1 and in each test
# file that runs a part of its cases (tests/Fixtures/ReferenceViolationCases.ps1): one base run folder per reference,
# a fast copy of one, and an evaluation of the checks a fixture names. Dot-sourced in the Describe's BeforeAll, after
# the module is imported. The Describe's AfterAll clears the entitlement override and calls
# $script:AssertCatalogUnchanged.
. (Join-Path $PSScriptRoot 'ReferenceViolationFixture.ps1')
$script:FixtureRoot = Join-Path $PSScriptRoot 'reference-violations'
$script:FixtureBaseline = @{ 'cisa-scuba' = 'cisa-scuba'; maester = 'standard'; 'zero-trust-assessment' = 'standard' }
InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
. (Join-Path $PSScriptRoot 'SharedCatalog.ps1')
$catalog = $script:SharedCatalog
$script:CheckDomain = @{}
foreach ($c in @($catalog.checks)) { $script:CheckDomain[[string]$c['id']] = [string]$c['domain'] }
$script:Coverage = InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $catalog } { param($Catalog) Get-PostureReferenceCoverage -Catalog $Catalog }

# One base run folder per reference: the demo tenant, then the reference's base.json.
$script:BaseRun = @{}
foreach ($name in @($script:FixtureBaseline.get_Keys())) {
    $basePath = Join-Path $script:FixtureRoot $name 'base.json'
    if (-not (Test-Path -LiteralPath $basePath)) { continue }
    # A base says which half of the demo it starts from: the cloud-only tenant, or with "demo": "hybrid" the same
    # tenant synced from an Active Directory domain, for the items that read Active Directory.
    $base = Read-ReferenceViolationFixture -Path $basePath
    $demo = $(if ($base.Contains('demo')) { [string]$base['demo'] } else { 'cloud' })
    if ($demo -notin 'cloud', 'hybrid') { throw "$name/base.json names demo '$demo'; expected cloud or hybrid." }
    $made = & (Join-Path $PSScriptRoot '..' '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive "base-$name") -Hybrid:($demo -eq 'hybrid')
    Set-ReferenceViolationEdit -RunFolder $made.Path -Fixture $base -Name "$name/base.json" -Confirm:$false
    $script:BaseRun[$name] = $made.Path
}
# A copy of a base run for one fixture. Copy-Item takes seconds for the same two hundred files.
$script:CopyRun = {
    param([string] $From, [string] $To)
    foreach ($d in @($From) + @([System.IO.Directory]::EnumerateDirectories($From, '*', 'AllDirectories'))) { $null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::Combine($To, [System.IO.Path]::GetRelativePath($From, $d))) }
    foreach ($f in [System.IO.Directory]::EnumerateFiles($From, '*', 'AllDirectories')) { [System.IO.File]::Copy($f, [System.IO.Path]::Combine($To, [System.IO.Path]::GetRelativePath($From, $f))) }
}
$script:Evaluate = {
    param([string] $Run, [string] $Reference, [string[]] $Checks)
    $domains = @($Checks | ForEach-Object { $script:CheckDomain[$_] } | Sort-Object -Unique)
    $out = Invoke-PostureChecks -Evidence (Join-Path $Run 'evidence') -ProfilePath (Join-Path $Run 'client' 'profile.json') -Baseline $script:FixtureBaseline[$Reference] -Domain $domains -OutputPath (Join-Path $Run 'logs') -PassThru
    $status = @{}
    foreach ($r in @($out.results)) { $status[[string]$r['id']] = $r }
    $status
}
