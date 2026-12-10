# TenantKeep Posture: supply chain

What TenantKeep Posture depends on, how each dependency is pinned and watched, how a release is built, signed,
attested and approved, and how you can check a release you downloaded. For a security or procurement team, and for
anyone reviewing the repository. Everything here can be confirmed in the source.

## The short answers

| Question | Answer |
|---|---|
| What does the module need to run? | PowerShell 7.4 or later and Microsoft.Graph.Authentication. Every other module is optional: each collector that needs one is skipped, with the install line, when it is missing. |
| Does it bundle third-party code? | No. The release zip holds the module's own scripts, its check catalog, baselines, report template and data files. Modules it uses are installed separately, from the PowerShell Gallery. |
| Is there a bill of materials? | Yes. Every release attaches a CycloneDX 1.6 JSON SBOM beside the zip. |
| Can I prove where a release was built? | Yes. The zip and the SBOM carry a GitHub build provenance attestation: `gh attestation verify` says which workflow run, commit and repository built them. |
| Is the code signed? | Releases built with signing on carry an Authenticode signature on every script, module and manifest, through Azure Artifact Signing. Every release, signed or not, carries an integrity manifest signed with Kainor's key, which the module checks each time it loads. |
| Can one person ship a release alone? | Today, yes, in two deliberate steps. The job that signs, packages, attests and publishes does not run until a maintainer approves it in the `release` environment. While the repository has one maintainer, that approval is a second step, not a second person (see Known limits). |
| How are updates watched? | Dependabot for the GitHub Actions, a weekly upkeep report for the PowerShell modules, and a weekly CI run that installs the newest of each build module. OpenSSF Scorecard rates the repository each week. |

## The modules

Generated from the repository's own lists and held to them by `tests/SupplyChain.Tests.ps1`, so a version changed in
one place and not here fails the build.

- **Runtime, required**: what the module manifest's `RequiredModules` names. PowerShell will not load the module
  without it.
- **Runtime, optional**: the other service modules the collectors use, from `Get-PostureModuleRequirement`. The
  version is the one the collectors were last tested with on a live tenant; an older one is warned about, not refused.
- **Build**: what the CI and release workflows install to analyze, test, build and publish. None of it is in the
  release.

Ranges are written the way PowerShell's `Install-PSResource` reads them: `[a,)` is a and later, `[a, b)` is a up to
b without b, and `[a]` is exactly a.

| Module | Kind | Version | Range | Pinned in |
|---|---|---|---|---|
| Microsoft.Graph.Authentication | Runtime, required | 2.39.0 | `[2.0.0,)` | the module manifest (RequiredModules); tested version in Get-PostureModuleRequirement |
| ExchangeOnlineManagement | Runtime, optional | 3.10.1 | `[3.10.1, 4.0.0)` | Get-PostureModuleRequirement; the range is what Install-PostureRequirement installs |
| PnP.PowerShell | Runtime, optional | 3.2.0 | `[3.2.0, 4.0.0)` | Get-PostureModuleRequirement; the range is what Install-PostureRequirement installs |
| MicrosoftTeams | Runtime, optional | 7.9.0 | `[7.9.0, 8.0.0)` | Get-PostureModuleRequirement; the range is what Install-PostureRequirement installs |
| Az.Accounts | Runtime, optional | 5.5.3 | `[5.5.3, 6.0.0)` | Get-PostureModuleRequirement; the range is what Install-PostureRequirement installs |
| Az.ResourceGraph | Runtime, optional | 1.3.0 | `[1.3.0, 2.0.0)` | Get-PostureModuleRequirement; the range is what Install-PostureRequirement installs |
| PSScriptAnalyzer | Build | 1.25.0 | `[1.25.0]` | BUILD_DEPENDENCIES in ci.yml and release.yml |
| Pester | Build | 6.2.0 | `[6.2.0]` | BUILD_DEPENDENCIES in ci.yml and release.yml |
| Microsoft.Graph.Authentication | Build | 2.39.0 | `[2.39.0]` | BUILD_DEPENDENCIES in ci.yml and release.yml |
| Microsoft.PowerShell.PSResourceGet | Build | 1.3.1 | `[1.3.1]` | BUILD_DEPENDENCIES in ci.yml and release.yml |

Two collectors run outside the module, on a Windows machine, and use what Windows and Microsoft provide there:
`collectors/windows/Get-ADBaseline.ps1` uses the ActiveDirectory and GroupPolicy modules (RSAT), and
`collectors/windows/Get-SpoBaseline.ps1` uses Microsoft.Online.SharePoint.PowerShell. They are not in the table above or
the SBOM; see Known limits.

## The actions

Every GitHub Action the workflows run, pinned to a full commit, with the release that commit is beside it in a
comment. Held to the workflow files by `tests/SupplyChain.Tests.ps1`.

| Action | Version | Commit | Workflows |
|---|---|---|---|
| actions/attest-build-provenance | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` | release.yml |
| actions/cache | v6.1.0 | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | ci.yml |
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | ci.yml, release.yml, scorecard.yml, upkeep.yml |
| actions/upload-artifact | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | ci.yml, scorecard.yml |
| azure/artifact-signing-action | v2.0.0 | `c7ab2a863ab5f9a846ddb8265964877ef296ee82` | release.yml |
| azure/login | v3.1.0 | `a641126d1b8aa4d1fa005f4f92df94a3a4c4c906` | release.yml |
| ossf/scorecard-action | v2.6.0 | `23f22cd43608bae7a1f1fa2603d7314dee9538a5` | scorecard.yml |

The sample workflow customers copy for a scheduled run, `deploy/schedules/github-action.yml`, pins its actions the
same way, at the same commits.

## How each is pinned

- **Actions: by commit.** A tag can be moved to other code; a commit cannot. `tests/ReleaseWorkflow.Tests.ps1` fails
  the build on an action named by a tag or a branch, on one without its version beside it, and on a workflow file it
  does not read.
- **Build modules: by exact version.** `BUILD_DEPENDENCIES` at the top of `ci.yml` and `release.yml` names each module
  at one version, and every job installs through one helper that asks the Gallery for exactly that version. A test
  fails when the two lists differ, when a version is not exact, and when a script installs a module any other way.
- **PowerShell for the oldest-version job: by version and SHA-256.** CI also runs the suite under PowerShell 7.4, the
  oldest the module supports, from a fixed patch release whose download is checked against a fixed SHA-256.
- **Runtime modules: by range, on purpose.** A customer's machine already has its own copies of Microsoft's modules,
  updated by its own process. The manifest asks only for a minimum Graph version, and the collectors warn when a
  service module is older than the tested version. Each run records the version of every module it used in
  `collection.json`.

## How updates are watched

- **Dependabot** (`.github/dependabot.yml`) proposes a new commit and version for each action every Monday, as a pull
  request a maintainer reviews.
- **CI's Monday run** installs the newest version of every build module, at or above the pinned one, and runs the
  analyzer and the whole suite. A failure there means the list cannot move yet; a pass means it can. The pins are
  moved by hand after that.
- **The weekly upkeep report** (`.github/workflows/upkeep.yml`, `build.ps1 -Task Upkeep`) files one issue listing what
  has gone stale. Its sources:
  - the review dates in `licensing/`, offline;
  - Microsoft's licensing list, rebuilt into a copy of `licensing/bundles.json` and compared;
  - MITRE ATT&CK, a newer release than the catalog pins and any mapped technique it withdrew;
  - the service modules, whose newest major or minor version on the Gallery is newer than the one the collectors were
    tested with (a newer patch release is not reported);
  - the cmdlets the collectors call: every one in `upkeep/cmdlet-inventory.json` (generated by
    `build.ps1 -Task CmdletInventory` from the code of the module and of `collectors/windows`, the two Windows
    collectors the build packages into it) against the commands the newest version of its module exports, as the
    Gallery's feed entry for that version lists them. A cmdlet that version no longer exports is a finding. The
    SharePoint collector's cmdlets (`Get-SPOTenant`, `Get-SPOTenantRestrictedSearchMode` and the rest) are checked
    against `Microsoft.Online.SharePoint.PowerShell`, whose Gallery entry lists its commands (checked 2026-12-05;
    if a later entry lists none, the source fails rather than reporting them gone). The Exchange and Purview cmdlets other than the module's
    own (`Connect-ExchangeOnline`, `Get-EXOMailbox` and the rest) come from the service when a session opens and are
    not on the Gallery's list; the inventory marks them live and the report names them as checked on a tenant only.
    The Active Directory and Group Policy cmdlets of the jump-box collector come with Windows (RSAT or a server role)
    and are not on the Gallery either; the inventory marks them windows and the report names them as not checked;
  - the Graph SDK's sign-in kinds: the AuthType values the module tells a person's sign-in from an application's by
    (`Get-PostureGraphAuthType`, the values of Microsoft.Graph.Authentication 2.39.0) against the `AuthenticationType`
    enum of the newest Microsoft.Graph.Authentication and of the version the module is tested with (the `tested`
    version in `Get-PostureModuleRequirement`, which the build dependencies of CI and release pin too), each read from
    the assemblies of its Gallery package with .NET's metadata reader, which loads nothing. When the two are the same
    version it is downloaded and reported once. A value added or removed is a finding naming the version, and a
    package whose assemblies do not define the enum fails the source rather than reading as no change;
  - Microsoft Graph: every read in `upkeep/graph-inventory.json` (the path, version and `$select` of each Graph call
    in the module's code, generated by `build.ps1 -Task GraphInventory`) against the schema Microsoft publishes in
    github.com/microsoftgraph/msgraph-metadata, for v1.0 and beta. It reports a path or property the schema does not
    have, anything the schema marks deprecated, with its dates, and a beta read whose path and selected properties are
    now in v1.0. The two schema files are downloaded by the workflow; the module never calls out. A beta read that
    stays on beta for a reason, and a known finding that stands, are listed with the reason in
    `upkeep/graph-inventory-rules.json` and appear in the report as notes. CP-015's wait for `copilotPolicySetting` in
    v1.0 is read from the same schema;
  - the permissions the sign-in apps ask for: every Microsoft Graph scope in `app.json`, `app-services.json` and
    `app-sharepoint.json` against Microsoft's permissions reference (`concepts/permissions-reference.md` in
    github.com/microsoftgraph/microsoft-graph-docs-contrib). A scope it no longer lists, or lists only as an
    application permission, is a finding. So is an application permission `requirements.json` names for a step (what
    the scheduled run's identity reads it with, such as `OrganizationalBranding.Read.All`) that the reference no
    longer lists, or lists only as a delegated permission. Power BI, the Teams admin API, Azure Service Management, Power Platform and
    SharePoint publish no machine-readable list of their permissions, so the report names their scopes as not checked;
    `deploy/setup/New-PostureClientApp.ps1` reads each API's own list when a customer sets the apps up;
  - the references the catalog maps to: the release `checks/references/cisa-scuba.json`, `maester.json` and
    `zero-trust-assessment.json` each pin, against the newest release of its GitHub repository (GitHub's API, which
    leaves out drafts and pre-releases). A newer release is a finding, naming the build task that reads it. The
    workflow passes the job's own token for this, so the hourly limit for anonymous calls is not shared with other
    jobs; its permissions stay `contents: read` and `issues: write`;
  - the Azure api-versions: every one in `upkeep/azure-inventory.json` (generated by `build.ps1 -Task AzureInventory`,
    each provider namespace with the versions the module pins) against github.com/Azure/azure-rest-api-specs, read
    from a clone that fetches the folder list and no file contents. Providers lay their folders out differently, so the
    check relies on two things only: the namespace's `resource-manager/<namespace>` folder, and a `stable/<version>` or
    `preview/<version>` folder under it. A version the namespace no longer has is a finding, unless
    `upkeep/azure-inventory-rules.json` accepts it with the reason; a namespace the specifications do not have, the
    Power Platform admin API (which is not Resource Manager) and a preview with a newer stable version are notes. The
    specifications do not say when a published version is retired, so that is never claimed (verify that removal from
    the specifications tracks retirement);
  - the Learn link of every check, where a link that is gone (404 or 410 on both tries) is a finding; a link whose
    first answer was something else and whose second is 404 or 410 counts as not reached. learn.microsoft.com is
    asked about some five hundred links in a row, so there is a short pause between links, any answer that is not a
    success is asked again once after the wait `Retry-After` gives (or a few seconds), and five links in a row still
    refused for the rate stop the source as rate limited rather than reporting dead links.

  Each source ends checked, failed (with the reason) or skipped (`-Offline`), and the report lists them, with a
  `upkeep.json` beside it for the workflow. The issue is closed only when every source was checked and nothing was
  found. A source that failed keeps the issue open, or opens it, says which, and fails the run, so a week the network
  checks could not run never reads as all clear. What cannot be checked from GitHub at all (the Exchange session
  cmdlets, the Active Directory and Group Policy cmdlets, the scopes of the APIs other than Graph, the Power Platform api-versions) is listed under "For information"
  and does not keep the issue open.
- **Limits.** Dependabot has no PowerShell Gallery support, so nothing proposes module updates automatically, and
  GitHub's vulnerability alerts do not cover PowerShell modules. The upkeep report says a newer version exists; it does
  not say whether the older one has a known vulnerability. The PowerShell Gallery has no security advisory feed to
  check against (verify). The Graph check sees what the code names: the path and the `$select` of each call. A
  property read from an answer without being selected, a property whose meaning changes under the same name, and a
  private preview that answers but is missing from the published schema are not seen. The Azure check sees whether
  the specifications still publish a version, not whether the resource type the module reads is in it, nor whether
  Microsoft has announced its retirement. The Power Platform and Fabric APIs, the Exchange and Purview session cmdlets,
  the Active Directory and Group Policy cmdlets, and what any cmdlet returns have no published description of this kind to check against, and are seen only on a
  tenant.

## How a release is made

`.github/workflows/release.yml`, on a tag `v<version>`:

1. **Draft.** Checks the tag is a release tag and matches the manifest, checks the changelog has the version's
   section, runs the analyzer and the whole suite, and opens a draft release with the notes and the catalog page.
2. **Approval.** The package job runs in the `release` environment and waits until a maintainer approves it.
3. **Build.** Stages the module with the current `build.ps1`, whatever tag is being built.
4. **Authenticode.** With the repository variable `RELEASE_SIGNING` on, the job runs on Windows and signs every staged
   `.ps1`, `.psm1` and `.psd1` through Azure Artifact Signing, then `build.ps1 -Task Verify` checks every signature.
   Microsoft holds the certificate; the job signs in through OpenID Connect with a short-lived token. With signing
   off, the zip is named `-unsigned` and the release notes say so.
5. **Integrity manifest.** `build.ps1 -Task Integrity` writes `integrity.json`, the SHA-256 of every file in the
   module, signed with Kainor's licence key in Key Vault, again through OpenID Connect. No key or certificate is a file
   at any point.
6. **Package.** The zip and its `.sha256` file.
7. **SBOM.** `build.ps1 -Task Sbom` writes the bill of materials beside the zip.
8. **Attestation.** `actions/attest-build-provenance` signs a statement (SLSA build provenance) naming the workflow,
   the commit, the run and the repository that built the zip and the SBOM, with a short-lived certificate GitHub issues
   for that job, and stores it with the repository's attestations. On a manual run that repackages an older tag, the
   attestation names the workflow's commit (the head of the branch the run started from), not the tag's.
9. **Attach and publish.** The zip, its `.sha256` and the SBOM go on the release, and the module goes to the PowerShell
   Gallery when publishing is turned on.

Each job has only the permissions it uses. In this workflow, the package job alone gets the OpenID Connect token and the
right to write attestations; the Scorecard job also gets a token (see OpenSSF Scorecard below). Tests fail on any other
write grant in any workflow, and on a workflow that does not set its permissions at the top (it would get the
repository's default token permissions).

## Checking a release you downloaded

**Where it was built.** With the GitHub CLI:

```
gh attestation verify TenantKeep.Posture-<version>.zip --repo Kainor-LLC/TenantKeep-Posture
gh attestation verify TenantKeep.Posture-<version>.cdx.json --repo Kainor-LLC/TenantKeep-Posture
```

Add `--signer-workflow Kainor-LLC/TenantKeep-Posture/.github/workflows/release.yml` to require that the release workflow
signed it. A zip that was changed after it was built has no attestation and fails. For a release repackaged by a manual
run from an older tag, the attestation names the commit of the branch the run started from, not the tag's commit.

**That it is the file published.** Compare its SHA-256 with the `.sha256` file on the release, or with the hash in the
SBOM:

```
shasum -a 256 -c TenantKeep.Posture-<version>.zip.sha256
```

On Windows: `(Get-FileHash .\TenantKeep.Posture-<version>.zip -Algorithm SHA256).Hash`.

**The Authenticode signatures**, on Windows, after extracting the zip:

```powershell
Get-ChildItem -Recurse -Include *.ps1, *.psm1, *.psd1 | Get-AuthenticodeSignature | Where-Object Status -ne 'Valid'
```

No output means every file is signed and unchanged. With the execution policy set to `AllSigned`, Windows refuses to
run a file that was edited.

**The integrity manifest**, on any platform, every time the module loads. The report header and appendix say
`Signed release <version>` when every file matches the signed manifest and `Development build` for a source checkout.
A copy with a file changed, added or removed refuses to load (`docs/licensing.md`, Hardening).

## The bill of materials

`TenantKeep.Posture-<version>.cdx.json`, CycloneDX 1.6 JSON, written by `build.ps1 -Task Sbom` from the staged
manifest, `Get-PostureModuleRequirement` and `release.yml`. It holds:

- the module, as the zip it ships in: name, version, the zip's SHA-256, the supplier (Kainor LLC) and the licence
  (PolyForm Shield 1.0.0, named with its address, because it is not on the SPDX licence list);
- the required module, `scope: required`, at the tested version, with the range the manifest accepts;
- the optional service modules, `scope: optional`, at the tested versions, with the range
  `Install-PostureRequirement` installs;
- the build modules, `scope: excluded`, at the exact versions the workflows install;
- each action `release.yml` runs, `scope: excluded`, at its commit (in the package URL and a property).

Each component says which of the four it is in the property `tenantkeep:dependency`. It holds no tenant data, no
secret and no path from the machine that built it; a test checks that, and validates the file against CycloneDX's own
schema and SPDX licence list (vendored unchanged in `tests/Fixtures/cyclonedx`, Apache 2.0).

## What Install-PostureRequirement installs

`Install-PostureRequirement` is the only command in the module that installs anything, and only when you run it. It
looks at the optional service modules above, and for each one that is missing or older than the tested version it
asks, then installs it from the PowerShell Gallery for the current user, in the range shown. Those modules bring the
modules they depend on, at whatever version each asks for, which the range does not limit (`docs/footprint.md` names
an example). `-WhatIf` lists what it would install. A run never installs anything.

## OpenSSF Scorecard

`.github/workflows/scorecard.yml` runs OpenSSF Scorecard each Monday and on every push to main. It checks the
repository's practice against OpenSSF's list: pinned dependencies, token permissions, branch protection, signed
releases, dangerous workflow patterns and more. The results are published to the OpenSSF Scorecard API, where anyone
can read them, and kept as a workflow artifact for 30 days. Publishing needs the job to prove which repository and
workflow sent the results, so that job gets an OpenID Connect token; it runs no script of its own, only the checkout,
the analysis and the upload. Results are not sent to GitHub code scanning, which the repository does not use.

## Known limits

- **No PowerShell module vulnerability feed.** Nothing automated tells us a pinned or tested module version has a
  known vulnerability. The weekly checks say when a newer version exists.
- **Runtime modules are not bundled or pinned exactly.** The customer's machine supplies them. A newer major version
  of a service module is not installed by `Install-PostureRequirement`, but one installed some other way is used, with
  its version recorded in the run.
- **Transitive dependencies are not listed.** The SBOM names the modules TenantKeep Posture uses directly. What those
  modules depend on in turn, and the PowerShell runtime itself, are not in it.
- **The Windows collectors' modules are not in the SBOM.** ActiveDirectory, GroupPolicy and
  Microsoft.Online.SharePoint.PowerShell are Windows and Microsoft components the collectors find where they run, and
  the module has no table of tested versions for them.
- **The attestation says where a release was built, not that its code is safe.** It ties the zip to a workflow run in
  this repository; review of what went into that commit is a separate matter.
- **Scorecard is a measure, not a guarantee.** Some of its checks (branch protection, for one) need more than the
  default token can read, so their results there may be incomplete (verify).
- **One maintainer approves releases.** The `release` environment has one required reviewer and lets that person
  approve their own run, because the repository has one maintainer. The approval keeps a pushed tag from becoming a
  release by itself; it does not put a second person between a change and a release. "Prevent self-review" goes on
  once there is a second maintainer.
- **An unsigned release can exist.** When `RELEASE_SIGNING` is off the zip has no Authenticode signatures, and its name
  and the release notes say so. The integrity manifest and the attestation are there either way.
