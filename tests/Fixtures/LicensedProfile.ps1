# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# A profile that names licences, for the tests that judge made-up evidence with no subscription list. Since
# 2026-12-04 the engine takes the licences from the profile, or else from a whole 01-subscribed-skus.json; with
# neither, every check that names a licence is not evaluated. These tests are about what a check finds in its
# evidence, not about the licence gate (CheckEngine, EvidenceDegradation and ScoreCoverage hold that), so their judge
# is given a tenant that holds every licence the catalog names: no check is gated, and each is judged on its facts as
# it was before.

function Get-TestLicenceToken {
    # Every licence token the catalog can name: each feature's, and each suite's (bundles.json).
    $root = Join-Path $PSScriptRoot '..' '..' 'licensing'
    $features = (Get-Content -Raw -LiteralPath (Join-Path $root 'features.json') | ConvertFrom-Json -AsHashtable).features
    $bundles = (Get-Content -Raw -LiteralPath (Join-Path $root 'bundles.json') | ConvertFrom-Json -AsHashtable).bundles
    @(@($features | ForEach-Object { $_['token'] }) + @($bundles | Where-Object { $_.Contains('token') } | ForEach-Object { $_['token'] }) | Where-Object { $_ } | Sort-Object -Unique)
}

function Write-TestLicensedProfile {
    # Writes profile.json naming -Licenses (every token by default) into -Folder, with -Extra merged in, and returns
    # its path. A folder the evidence is read from is fine: the engine never reads profile.json as evidence.
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [string[]] $Licenses = @(Get-TestLicenceToken),
        [hashtable] $Extra = @{},
        [string] $Name = 'profile.json'
    )
    if (-not (Test-Path -LiteralPath $Folder)) { New-Item -ItemType Directory -Path $Folder -Force | Out-Null }
    $doc = [ordered]@{ licenses = @($Licenses) }
    foreach ($k in $Extra.Keys) { $doc[$k] = $Extra[$k] }
    $path = Join-Path $Folder $Name
    $doc | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path
    return $path
}
