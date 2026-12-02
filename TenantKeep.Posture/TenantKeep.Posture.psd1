# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
@{
    RootModule        = 'TenantKeep.Posture.psm1'
    ModuleVersion     = '0.4.1'
    GUID              = '3f1c2a7e-9b64-4e0d-a5c1-7d2e8f6b0c41'
    Author            = 'Connor Johnson'
    CompanyName       = 'Kainor LLC'
    Copyright         = '(c) 2026 Kainor LLC. PolyForm Shield 1.0.0, see LICENSE.md.'
    Description       = 'Read-only Microsoft 365 security posture report with Conditional Access documentation and diff.'
    PowerShellVersion = '7.4'
    CompatiblePSEditions = @('Core')

    RequiredModules   = @(
        @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.0.0' }
    )

    # Maintained by build.ps1 from the Public/ folder. Keep in sync by hand for Import-Module from src/.
    FunctionsToExport = @(
        'Add-PostureException',
        'Compare-PostureCaSnapshot',
        'Connect-PostureSession',
        'Disconnect-PostureSession',
        'Export-PostureCaSnapshot',
        'Export-PostureCollector',
        'Export-PostureDiagnostics',
        'Export-PostureFindings',
        'Get-PostureLicense',
        'Get-PostureCheckCatalog',
        'Get-PostureException',
        'Get-PostureRequirement',
        'Import-PostureEvidence',
        'Import-PostureSharingReport',
        'Initialize-PostureClient',
        'Invoke-PostureChecks',
        'Invoke-PostureCollection',
        'New-PostureCaDocument',
        'New-PostureProfile',
        'New-PostureReport',
        'Remove-PostureException',
        'Resume-PostureRun',
        'Set-PostureAttestation',
        'Start-PostureRun'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags         = @('Microsoft365', 'EntraID', 'ConditionalAccess', 'Security', 'Posture', 'Audit', 'PSEdition_Core', 'MacOS', 'Linux', 'Windows')
            LicenseUri   = 'https://github.com/Kainor-LLC/TenantKeep-Posture/blob/main/LICENSE.md'
            ProjectUri   = 'https://github.com/Kainor-LLC/TenantKeep-Posture'
            ReleaseNotes = 'Pre-release, Authenticode-signed by Kainor LLC, the first since 0.3.0-alpha. 566 checks in 16 domains (catalog 2026.12.0), a report that draws what it used to list, runs that carry on where they stopped, and checks that never pass on evidence that is missing or was read in part. The consent changed: Azure, Teams and Power Platform are read through a second app, and the TenantKeep app holds read-only permissions only, some of them new, so an admin approves again. See CHANGELOG.md.'
            Prerelease   = 'alpha'
        }
    }
}
