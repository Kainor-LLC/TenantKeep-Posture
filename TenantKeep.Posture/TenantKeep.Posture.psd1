# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
@{
    RootModule        = 'TenantKeep.Posture.psm1'
    ModuleVersion     = '0.5.0'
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
            ReleaseNotes = 'Pre-release, Authenticode-signed by Kainor LLC. 582 checks in 16 domains (catalog 2026.12.1), ten of them new: EP-058 to EP-066 (app protection on iOS and Android) and EM-051 (Exchange application access policies), and 241 Maester 3.0.0 tests are covered. The Intune checks read whom each policy reaches: a policy assigned only to Configuration Manager collections gets no credit, and one whose reach is not known gives no answer where the answer turns on it. Collect Intune and Exchange again, since evidence from 0.4.3-alpha has neither the app protection settings nor the application access policies. EP-008 reads every source of attack surface reduction rules, and a rule two policies set differently is no longer judged at the stronger state. findings.json is schemaVersion 4, with generatedUtc and collectedUtc in ISO 8601 UTC, and the JSON block of ai-brief.md is schemaVersion 2: a tool of your own that read the old date form needs the new one. Messages that give a count of steps or scopes now use the singular or the plural that agrees with it, so a script that matched the old wording needs the new one. The copy made to share, Copy for Support and the diagnostics zip hide the folders above the run, the account and machine names, and SharePoint addresses in every cloud. A collection that crashed at exit or hung, and a resume refused right after a killed run, are fixed. No permission was added or taken off since 0.4.3-alpha, so there is nothing new to approve. See CHANGELOG.md.'
            Prerelease   = 'alpha'
        }
    }
}
