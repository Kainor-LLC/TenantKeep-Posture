# TenantKeep Posture

Read-only Microsoft 365 security posture report, with Conditional Access documentation and diff.
PowerShell 7. Mac first; Windows and Linux supported.

**Source published, not open source.** Read every line, run it, change it for your own use; you may not build a competing product on it. PolyForm Shield 1.0.0, see [LICENSE.md](LICENSE.md).

## Status

Pre-release 0.4.3-alpha on the [PowerShell Gallery](https://www.powershellgallery.com/packages/TenantKeep.Posture). Each release carries a signed list of its files, and its release page says whether the files themselves are Authenticode-signed. Everything in [CHANGELOG.md](CHANGELOG.md) runs today:
one command, every collector (Entra, Intune, Defender, Exchange Online, SharePoint, Teams, Purview, Azure, Power BI
and Power Platform, plus two Windows-only scripts for Active Directory and the SharePoint admin read), more than five
hundred checks in sixteen domains, the interactive report with its remediation plan and licence recommendation, the
findings list, the Conditional Access snapshot, document and diff, and the Azure Automation deployment for scheduled
runs. Next: the Marketplace listing, the trial licence on first run.

## Use

Two lines. Every sign-in is delegated, and the module only reads. Azure, Teams and Power Platform are read through a second app with a sign-in of its own, because Microsoft offers no read-only permission for them. Exchange and Purview sign in through Microsoft's Exchange module, which may open one more window, and two Teams app settings need the Teams module's own sign-in, made only when asked for (docs/guide.md).

```powershell
Install-PSResource TenantKeep.Posture -Prerelease   # or Install-Module TenantKeep.Posture -AllowPrerelease; from a clone: Import-Module ./TenantKeep.Posture
Start-PostureRun                                    # sign in, collect everything the account can read, open report.html (ai-brief.md beside it is for an AI)
```

With a licence, or a folder of your own choosing, one more line first:

```powershell
Initialize-PostureClient -LicensePath ~/Downloads/tenantkeep.lic          # or -Path <folder> -ClientName 'Contoso Ltd'
```

Useful switches: `-TenantId` refuses any other tenant, `-Collector Entra, Intune, Exchange` runs a subset,
`-DeviceCode` signs in without a browser, `-Client` names the client folder. The step-by-step guide, including the
manual path with your own sessions, is [docs/guide.md](docs/guide.md). The pieces on their own:

```powershell
Export-PostureCaSnapshot                                                   # ~/tenantkeep/evidence/<stamp>-ca/, raw wire JSON
New-PostureCaDocument -Snapshot <stamp>-ca -Format Pdf -Brand ./brand.json  # ca-document.md, .html, .pdf
Compare-PostureCaSnapshot -Before <older>-ca -After <newer>-ca -FailOnRiskRelevantChange
Invoke-PostureCollection -OutRoot ~/tenantkeep/evidence                    # the evidence folder, every collector with a session
Invoke-PostureChecks -Evidence <stamp> -Baseline cisa-scuba                # checks.json
New-PostureReport -Evidence <stamp> -ProfilePath <client>/profile.json -Previous <last>/checks.json   # report.html with trend
Export-PostureFindings -Path <stamp>/checks.json                         # findings.csv, the findings list
Add-PostureException -TenantId <tenant id> -Check EM-016                   # accept a risk; rebuilds the newest report
Import-PostureSharingReport -TenantId <tenant id> -Path ./SitePermissions.csv   # Anyone and Everyone sharing per site
Resume-PostureRun -Path <stamp>                                            # collect again only what failed, same folder
Get-PostureCheckCatalog -Domain ca | Format-Table Id, Severity, Title
Get-PostureRequirement | Format-Table Name, Installed, Tested, Status      # service modules here against the tested versions
Install-PostureRequirement -WhatIf                                         # what it would install of the missing or older ones, for the current user
```

Nothing the module reads leaves the customer's environment: the licence is a signed file verified offline
([docs/licensing.md](docs/licensing.md)), there is no telemetry, and the scheduled deployment runs as a managed
identity in the customer's own subscription ([docs/scheduling.md](docs/scheduling.md),
[docs/footprint.md](docs/footprint.md)). Three things reach outside it, each when you act, and the footprint names
them: the confirmation page an app approval lands on, the trial link, and the public DNS lookups of the mail checks.
How the parts fit: [docs/architecture.md](docs/architecture.md). For a security team deciding whether
to allow it: [docs/security-review.md](docs/security-review.md). Dependencies, the bill of materials each release
carries, build provenance and how to verify a release: [docs/supply-chain.md](docs/supply-chain.md). Where the
evidence is kept, who can read it and how long to keep it: [docs/evidence-handling.md](docs/evidence-handling.md).

## Develop

```powershell
git config core.hooksPath .githooks            # once per clone: secret and company-information scan on every commit, message and push; analyzer and tests before push
./build.ps1 -Task Analyze, Test
./build.ps1 -Task Package -CertificatePath ./signing.pfx   # release zip; fails without a code-signing cert
```

Conventions for maintainers are in [docs/conventions.md](docs/conventions.md). Issues are welcome; pull requests are not accepted yet
([CONTRIBUTING.md](CONTRIBUTING.md)). Security problems go to [SECURITY.md](SECURITY.md).
