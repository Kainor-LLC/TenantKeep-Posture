# TenantKeep Posture: security review

For the security team deciding whether an administrator may run TenantKeep Posture against your Microsoft 365
tenant. It says what the tool reads, as whom, where the results go, how read-only is enforced, and how you can check a
run afterwards in your own logs. Everything here can be confirmed in the source, which is public.

## The short answers

| Question | Answer |
|---|---|
| Does it change anything in the tenant? | No. Every request is a read, and the module has no code path that writes. The functions that send its Graph, Azure Resource Manager, Power BI and Power Platform requests refuse anything but one of its reads, and any address on another host, before the request is sent. Its tests fail the build on a write command from the modules it uses, on a request written with `-Method PATCH`, `PUT` or `DELETE`, and when one of those functions sends a write, a POST to another address or a request to another host instead of refusing it. |
| Does any data leave your environment? | What the module reads does not. The report and the evidence are files on the machine that runs it. There is no telemetry, no analytics and no licence server: the licence is a signed file checked offline. Three things reach outside, each when you act: approving an app sends the browser to Kainor's confirmation page with the tenant id and the approved permissions in the address (the page shows the tenant id, and its own code sends nothing on and keeps nothing); the trial link carries the tenant id when you open it; the mail checks look up your custom domains' public DNS records through your machine's resolver. The confirmation page and the trial page also load from other services, which the footprint names. |
| Does it store credentials? | No. It signs in as the administrator running it, with delegated permissions, and keeps the tokens in memory for the run. The apps it signs in to have no secrets or certificates. |
| Can it act on its own? | No. Every token belongs to the signed-in administrator and is bounded by that person's own roles. The optional Azure Automation deployment runs as a managed identity in your subscription. |
| Can we read the code? | Yes. The repository is public under PolyForm Shield 1.0.0: read it, run it, change it. |
| Is the release what Kainor published? | Every release carries an integrity manifest signed with Kainor's key, listing every file with its hash; the module checks it before any of its code loads, and a copy with a changed, added or removed file refuses to load. A source checkout has no manifest and loads as a development copy, which every report says. Since v0.3.0-alpha (2026-10-27) the module's PowerShell files in a release are also Authenticode-signed through Azure Artifact Signing, where Microsoft issues and holds the certificate; a zip built without that signing says unsigned in its name. |

## How a run works

An administrator runs `Start-PostureRun` on a machine you choose. The module signs that person in, reads
configuration from Microsoft's APIs, writes the evidence and a report into a folder on that machine, and stops. Nothing
is installed in the tenant beyond the consent records for the apps below, and nothing is scheduled unless you deploy
the Azure Automation option yourself.

| Sign-in | What it reads | Permissions |
|---|---|---|
| **TenantKeep** (Kainor's multi-tenant public client, shared with the TenantKeep On-Call app for what that reads) | Entra, Intune, Defender, SharePoint tenant settings through Graph, and Power BI where approved | Delegated permissions that are read-only by name, on every API. Posture's are under `resources` in `TenantKeep.Posture/app.json`, and the approval link names exactly those. On-Call's are under `sharedWith` and are approved from On-Call's own link. Nothing on the app can write; a test fails if that changes. No SharePoint, Azure, Teams or Power Platform permission. |
| **TenantKeep Posture for Azure, Teams and Power Platform** (Kainor's second public client, Posture's alone) | Azure subscriptions, Teams policies and, where approved, Power Platform settings | The one delegated permission each of those three APIs offers, listed in `TenantKeep.Posture/app-services.json`. None is read-only by name, which is why they are not on the app above. Approved separately; an organisation that reads none of the three never approves it. |
| **TenantKeep Posture for SharePoint** (optional, Kainor's second public client) | The SharePoint settings Graph does not return: default links, Anyone link expiry, guest expiry, the site list | Delegated SharePoint `AllSites.FullControl` plus the sign-in scopes, listed in `TenantKeep.Posture/app-sharepoint.json`. See below. |
| **Exchange Online PowerShell** (Microsoft's own app, through the ExchangeOnlineManagement module) | Exchange Online and Purview configuration | The administrator's own Exchange and Purview roles. The module runs `Get-` commands only. |
| **Azure** (through Az.Accounts, with a token from the second app above) | Subscriptions, Defender for Cloud, policy, role assignments, Microsoft 365 pay-as-you-go spend | The administrator's own Azure roles: Reader and Security Reader. Reader also covers the budgets and the pay-as-you-go spend (verify for the spend query); Cost Management Reader is enough for those two reads alone. |
| **Microsoft Teams PowerShell** (Microsoft's own app, through the MicrosoftTeams module; only with `Start-PostureRun -TeamsAppSignIn`) | The two Teams app settings: the org-wide app defaults and each app's availability | The administrator's own Teams roles. A browser window on Windows, a device code elsewhere. The module runs the two app reads only. |

Delegated means the app can never do more than the administrator signed in to it could do anyway, and only while that
person is signed in.

## SharePoint, and why it is separate

Microsoft offers no read-only permission for most SharePoint tenant settings: the SharePoint admin read needs
SharePoint Administrator and, for a third-party app, `AllSites.FullControl`. TenantKeep Posture does not ask for it by
default. Out of the box the SharePoint checks read Graph's read-only SharePoint settings, and the report names each
check that needs more. For full coverage you choose one of:

1. **The TenantKeep Posture for SharePoint app, granted to named administrators only.**
   `deploy/setup/Grant-PostureSharePointAccess.ps1` adds it to your tenant, requires assignment (so an account that is
   not assigned cannot sign in to it at all) and grants it one administrator at a time. It never consents for the
   organisation, and `-RemoveOrganizationWideGrant` removes such a grant if someone made one in the portal. `-Disable`
   turns sign-in to the app off between runs and `-Enable` turns it back on.
2. **The Windows collector on Microsoft's own shell.** `collectors/windows/Get-SpoBaseline.ps1` runs on a Windows
   machine (a cloud PC works) as a SharePoint administrator, through Microsoft's SharePoint Online Management Shell.
   No third-party app is involved. It runs `Get-SPO` commands only, and a test fails the build on any other. Its output
   is brought into the run with `Import-PostureEvidence`, which checks the tenant and every file's SHA-256.

Either way, the person running the SharePoint read holds SharePoint Administrator while they do. No tool can remove
that: reading those settings needs the role. What you can control is how long they hold it (activate it in PIM for the
run) and what the record shows afterwards (below).

## How read-only is enforced

- **One entry point per service.** Exchange and Purview commands (`Get-` only), PnP commands (`Get-PnP` only), Teams
  commands (`Get-Cs`, `Get-Team` and the two app availability reads, `Get-AllM365TeamsApps` and
  `Get-M365UnifiedTenantSettings`), and the Power BI and Power Platform requests (GET to their admin addresses, and
  one POST to a fixed address) each go through functions that refuse anything else. Azure Resource Graph, which
  only reads, has an entry point of its own. Graph requests and Azure Resource Manager requests each go through one
  function as well, and each refuses anything but a read before it is sent: a GET, or one of the POSTs that are
  reads (below), and only to its own service, `https://graph.microsoft.com/` or `https://management.azure.com/`,
  the links to further pages included. A Graph batch is sent only when every request in it is a GET to an address relative to
  the batch. The POSTs that are reads are listed once in the module: the request functions refuse every other POST
  by that list, and the count of a run's requests (below) calls a POST a read by the same list.
- **Read-only by what the module calls, not by what the session could do.** Exchange and Purview through
  Microsoft's Exchange module, the Teams app settings through the Teams module, and Azure, Teams and Power Platform
  through the second app each sign in as the administrator, with every right that account holds. The entry points
  above keep the run to reads; the session itself could do whatever the account may. So give the account a reader
  role (below): then nothing it signs in to could change the tenant, through the module or outside it.
- **Tests that fail the build.** The module's test suite fails on a request written with `-Method PATCH`, `PUT` or
  `DELETE`, and on a POST that is not marked in the code as a read. Five POSTs are marked: Graph batches of reads,
  advanced hunting queries, directory lookups by id, the Cost Management cost query, and the listing of the Power
  Platform tenant settings, which Microsoft made a POST and which goes to one fixed address with no body. The scan
  reads the source a line at a time, so it does not catch a method passed in a table of parameters, the form the
  Azure Resource Manager requests are written in, and it does not check where a marked POST goes. The same tests
  fail on a SharePoint, Teams or Exchange command that is not a read, and on any connection made outside the sign-in
  code. What the scan cannot see, tests of the request functions hold: they ask the Graph, Azure Resource Manager,
  Power BI and Power Platform functions for a write, a POST to another address and a request to another host, and
  fail unless each is refused before anything is sent.
- **Where Microsoft offers no read-only permission, a separate app and the code are the limit.** Three APIs have
  none: the Teams admin API, Azure Service Management, and the Power Platform admin API. Their permissions are not
  on the TenantKeep app, which holds read-only permissions on every API. They are on a second app, TenantKeep
  Posture for Azure, Teams and Power Platform, which an organisation approves separately and only Posture signs in
  to. The reason is how refresh tokens work: one for an app can be redeemed for any API the organisation granted
  that app, so a broader permission on the shared app would reach every tenant that approved it. On the second app
  the entry points above are what keep the run to reads. Power Platform's permission is optional within it and
  approved from a link of its own. Power BI's optional permission, Tenant.Read.All, is read-only by name and is on
  the TenantKeep app.
- **A tenant that approved an earlier version can remove what the app no longer asks for.** Taking a permission off
  the registration does not take it away from an organisation that had approved it. The manifest lists every
  permission taken off the TenantKeep app under `retired`, with the date: until 2026-11-23 the app named the Azure,
  Teams and Power Platform permissions itself, and on 2026-11-24 Group.Read.All and Organization.Read.All went.
  `deploy/setup/Remove-PostureStaleGrant.ps1 -WhatIf` lists the retired permissions the app holds in your tenant;
  without `-WhatIf` it lists them, asks once and removes them. It removes nothing else: not a permission the copy of
  the manifest you run it from does not know, which a newer release or TenantKeep On-Call may have added, and not
  one the manifest still asks for.
- **A token that could write is refused.** Every token the module's own sign-in obtains (the TenantKeep apps, or an
  app registration of your own named with `-ClientId`) is checked before it is used: if it carries any permission
  that can write, by its name, the sign-in is refused, the message names the permission and the API, and nothing is
  read with it. This holds for your own registration as well, so adding a write permission to it stops the run
  rather than widening it. A Graph session you open yourself with `Connect-MgGraph`, as a person, is held to the same
  rule before anything is read with it. It carries every permission the tenant granted the app it signed in through,
  not only those named in `-Scopes`, so one left over from a setup script stops the run until that consent is removed
  from the app or you sign in with `Connect-PostureSession` instead. An application's own session (the scheduled
  run's managed identity) is not judged this way: its roles are the ones you granted it, `Mail.Send` among them when
  email alerts go through Graph, and the entry points above are what keep it to reads. Nor is a token you obtained
  yourself and passed with `Connect-MgGraph -AccessToken`, whether or not a `Connect-PostureSession` sign-in is open:
  the session does not say whether that token is a person's or an application's, so check its permissions
  (`(Get-MgContext).Scopes`) before a run, or sign in with `Connect-PostureSession`.
- **Your own app registration, if your policy allows no third-party app.** `deploy/setup/New-PostureOwnApp.ps1`
  registers a single-tenant app in your tenant with the same read permissions as the TenantKeep app, no secret, no
  certificate and no web redirect, and refuses any permission the module would refuse on a token. Runs then sign
  in through it (`clientId` in the profile) and never through a Kainor app.
- **Releases are checked before they load.** The integrity manifest lists every file with its hash, signed with
  Kainor's key; the module checks it before any of its code runs, and a copy with a file changed, added or removed,
  or a manifest whose signature fails, refuses to load (`docs/licensing.md`, Hardening). The module's PowerShell files also
  carry an Authenticode signature through Azure Artifact Signing, live since v0.3.0-alpha (2026-10-27); a zip built
  without it is named unsigned.
- **The only tenant writes in the repository** are the customer-side setup scripts under `deploy/setup/` (adding the
  apps, granting roles). Your administrator runs them knowingly; the module never does.

## Checking a run afterwards

- **What the run did.** Every request a run sends is counted by service, method and target in `logs/calls.json` in
  the run folder, with ids and accounts replaced by placeholders. The report's Run Health view shows it, with a
  verdict: every request was a read, or a list of any that were not (there should never be any).
- **Your own audit logs.** `deploy/verify/Test-PostureReadOnly.ps1` is a short script that does not load the module.
  Signed in with your own audit log access, it reads the unified audit log, Entra's directory audit log and Entra's
  sign-in log for the account that ran the report, over the window the run took, and lists any change that account
  made. Exchange records only commands that change something, and Entra's directory audit log holds only changes, so
  the expected answer is none. Run it the day after the run, because audit records can take hours to arrive.
- **Sign-in logs.** The account's sign-ins during the run show exactly which apps it used, by app id.

The audit log names the account, not the tool. Run the report with an account that does nothing else in that window,
or anything else it did shows up too.

**Seen on a live tenant.** (verify: to be filled in from the first run of `Test-PostureReadOnly.ps1` after a full
run on a test tenant, with counts only.)

## Recommended setup for the account that runs it

- A **dedicated account** for posture runs, with phishing-resistant MFA, used for nothing else.
- **Global Reader**, which covers Entra, Intune, Defender, Exchange and most Purview reads. Eligible in PIM, or
  permanent if your policy allows a read-only role standing. `Get-PostureRequirement` lists each step's least role.
- **SharePoint Administrator eligible in PIM**, activated only for the SharePoint read, or held only by the person who
  runs the Windows collector.
- **Purview role groups** for Insider Risk, Communication Compliance, audit retention and eDiscovery only if you want
  those checks; Azure Reader and Security Reader on the subscriptions only if you want the Azure domain.
- **A Conditional Access policy for the account**: phishing-resistant MFA and a compliant device, so the run happens on
  a managed machine or cloud PC and the evidence stays inside your environment.
- **The SharePoint app turned off between runs** (`Grant-PostureSharePointAccess.ps1 -Disable`) if you use it.
- **Device code sign-in blocked** in Conditional Access is compatible: the module signs in through the browser by
  default. Only its `-DeviceCode` option needs device code flow.

## What the evidence holds

Configuration and object metadata: policy settings, user principal names and display names, group and device names,
site addresses, role assignments, licence counts, and sign-in tallies (counts by day, country and result). Not mail or
file content, not passwords or secrets. For BitLocker the collector reads which devices have a recovery key escrowed,
never the keys themselves (`BitlockerKey.ReadBasic.All`). The banned password list is kept as a count only.

The evidence and the report are files in the folder the administrator chose, and every folder the module creates for
them is readable by its owner only. You decide how long they are kept; delete the folder to remove them.
[evidence-handling.md](evidence-handling.md) sets out the storage, access and retention to require: what each file
holds, the owner-only folders, full-disk encryption, synced folders, and the commands to delete a run or a client. `New-PostureReport -Redact` writes a copy of the report for sharing outside the team, with
every name the run's evidence holds replaced by a placeholder (`docs/guide.md`, For tools and AI, says what it
cannot know).

## Dependencies

| Module | Publisher | Used for |
|---|---|---|
| Microsoft.Graph.Authentication | Microsoft | Graph requests |
| ExchangeOnlineManagement | Microsoft | Exchange Online and Purview reads |
| MicrosoftTeams | Microsoft | Teams settings |
| Az.Accounts, Az.ResourceGraph | Microsoft | Azure reads |
| PnP.PowerShell | PnP community (open source) | SharePoint admin read through the optional SharePoint app |
| Microsoft.Online.SharePoint.PowerShell | Microsoft | SharePoint admin read in the Windows collector |

Each run records the versions it used in `collection.json`. `Get-PostureRequirement` lists the versions tested.

How every dependency is pinned and watched, the bill of materials each release carries, the build provenance
attestation and how to verify a release are in [supply-chain.md](supply-chain.md).

## Reporting a security problem

See `SECURITY.md`: security@kainor.com, acknowledged within three business days.
