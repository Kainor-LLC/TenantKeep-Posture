# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The cases of 'A covered reference item fails its checks when it fails': every item a violation fixture is owed or
# has. References.Tests.ps1 holds what is said of all of them; the cases themselves run in parts, one test file each
# (ReferenceViolations, ReferenceViolationsSecond and ReferenceViolationsThird .Tests.ps1), so that the gate can run
# them at once. Dot-sourced in a BeforeDiscovery. With $script:ViolationPart set (0 for the first part), the part's
# cases, every $script:ViolationParts-th one from there, are in $script:ViolationPartCases.
#
# Every item a violation fixture is owed or has: each covered CISA SCuBA policy, each covered Zero Trust Assessment
# test but those on the written list below, and each Maester test with a fixture (Maester's are added over the next
# releases; tests/Fixtures/ReferenceViolationFixture.ps1 says how).
$script:ViolationParts = 3
Import-Module (Join-Path $PSScriptRoot '..' '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
$fixtures = Join-Path $PSScriptRoot 'reference-violations'
$coverage = & (Get-Module TenantKeep.Posture) { Get-PostureReferenceCoverage -Catalog (Import-PostureCheckCatalog) }
# The covered Zero Trust Assessment tests still owed a fixture. Each reads evidence the demo tenant does not have:
# Azure (AZ-012, ID-073, the firewall, WAF, Sentinel and Defender plan checks), Global Secure Access (NET-*), Defender for Identity
# (HY-034, HY-036) and a Workload ID licence (CA-026). A fixture for one takes its id off this list; the cases below fail
# on an id here that has a fixture, or that no check covers.
$zeroTrustPending = @('21788', '21860', '21883', '25370', '25380', '25382', '25405', '25410', '25412', '25422', '25537', '25539', '26879', '26880', '26881', '26882', '26884', '26885', '26887',
    '26888', '26889', '27001', '27002', '27015', '27016', '27017', '27018', '27019', '27020', '27024', '41002', '41003', '41018', '41020', '41204', '41205', '41206', '41207', '41208', '41209', '41210', '41211', '41212', '41213', '41217', '61004', '61022')
$zeroTrust = @($coverage | Where-Object { $_.name -eq 'zero-trust-assessment' })[0]
$script:ZeroTrustPendingCases = foreach ($id in $zeroTrustPending) {
    @{ Id = $id; Covered = [bool]@($zeroTrust.items | Where-Object { $_.id -eq $id -and $_.checks.Count -gt 0 }); File = (Join-Path $fixtures 'zero-trust-assessment' "$id.json") }
}
# The cases, by the rule docs/accuracy.md counts fixtures with (tests/Fixtures/AccuracyCoverage.ps1).
. (Join-Path $PSScriptRoot 'AccuracyCoverage.ps1')
$owed = { param([string] $Reference, [string] $Id) $Reference -eq 'cisa-scuba' -or ($Reference -eq 'zero-trust-assessment' -and $Id -notin $zeroTrustPending) }.GetNewClosure()
$script:ViolationCases = @(Get-ViolationFixtureCase -Coverage @($coverage) -FixtureRoot $fixtures -Owed $owed)
$part = Get-Variable -Scope Script -Name ViolationPart -ValueOnly -ErrorAction SilentlyContinue
if ($null -ne $part) {
    $script:ViolationPartCases = @(for ($i = [int]$part; $i -lt $script:ViolationCases.Count; $i += $script:ViolationParts) { $script:ViolationCases[$i] })
}
