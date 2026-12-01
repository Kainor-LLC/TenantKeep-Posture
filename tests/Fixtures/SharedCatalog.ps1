# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The shipped catalog, read once for a test file that judges with it many times: reading and checking it was most of
# the time of each Invoke-PostureChecks in those files. Dot-sourced in a BeforeAll after the module is imported, it
# answers every read of the shipped catalog in the file with the one copy. A read of another catalog, or with custom
# checks, goes to the module as before. What the loader does is tested in CheckCatalog and Invoke-PostureChecks.
#
# The copy is shared, so nothing may write to it. $script:AssertCatalogUnchanged throws when something did; the file's
# AfterAll calls it, and a block that throws fails the file.
$script:SharedCatalog = InModuleScope TenantKeep.Posture { Import-PostureCheckCatalog }
$script:SharedCatalogText = ConvertTo-Json -InputObject $script:SharedCatalog -Depth 20 -Compress
Mock -ModuleName TenantKeep.Posture Import-PostureCheckCatalog { $script:SharedCatalog } -ParameterFilter { -not $PesterBoundParameters['Path'] -and @($PesterBoundParameters['CustomPath'] | Where-Object { $_ }).Count -eq 0 }
$script:AssertCatalogUnchanged = {
    if ((ConvertTo-Json -InputObject $script:SharedCatalog -Depth 20 -Compress) -cne $script:SharedCatalogText) { throw 'A test changed the catalog this file''s tests share (tests/Fixtures/SharedCatalog.ps1).' }
}
