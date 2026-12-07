# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
@{
    RootModule        = 'TenantKeep.Posture.psm1'
    ModuleVersion     = '0.4.3'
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
        'Install-PostureRequirement',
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
            ReleaseNotes = 'Pre-release, Authenticode-signed by Kainor LLC. 572 checks in 16 domains (catalog 2026.12.0), six of them new: ID-088, GV-023, DEV-049, DEV-050, EM-050 and AZ-060. Every sign-in by a person refuses a token that carries a permission that can write, before anything is read, and so does every cmdlet that reads Graph through a Connect-MgGraph session a person opened: remove that consent from the app, or sign in with Connect-PostureSession, whose -AllowPermission lets named permissions through. A copy that differs from its signed manifest no longer loads. When the tenant''s licences are not known, a check that needs a licence has no answer instead of being judged: name the licences with New-PostureProfile -Licenses, or collect again. An Intune policy whose only assignments exclude a group no longer counts as assigned, once Intune is collected again. A run can sign in through the organisation''s own app registration. No permission was added or taken off since 0.4.2-alpha, so there is nothing new to approve. See CHANGELOG.md.'
            Prerelease   = 'alpha'
        }
    }
}
