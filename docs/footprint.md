# What gets installed, and where

The complete inventory of what TenantKeep Posture puts in a customer's environment, per way of running it, and how to
remove every piece. Nothing on this page phones home. Three things reach outside your environment, each when you act,
and [What Kainor holds](#what-kainor-holds) names them. The pictures come first, then the inventory they summarise.

## The whole system

<div class="flow" role="img" aria-label="The module on your machine reads Microsoft as your administrator and writes files to your disk. No Kainor service takes part.">
  <div class="node"><b>Microsoft</b> <span>Entra ID for sign-in. Graph, Exchange, SharePoint, Teams, Purview and Azure for your tenant's settings</span></div>
  <div class="hop"><span>reads only,<br>as your admin</span></div>
  <div class="node you"><b>Your machine</b> <span>PowerShell with the TenantKeep.Posture module</span></div>
  <div class="hop"><span>files</span></div>
  <div class="node you"><b>Your disk</b> <span>The evidence folder, the report and the findings list</span></div>
</div>

That is all of it for a run on your own machine. No Kainor server sits between the module and Microsoft. The report
is one file that loads nothing from anywhere, and the licence is a file checked on your machine. Nothing the run reads
is sent to Kainor, and nothing is written to your tenant.

## On a schedule, in your own Azure

<div class="flow" role="img" aria-label="An Automation account in your subscription reads Microsoft as its managed identity and writes each run to a storage account beside it.">
  <div class="node"><b>Microsoft</b> <span>The same reads</span></div>
  <div class="hop"><span>reads only, as a<br>managed identity</span></div>
  <div class="node you"><b>Automation account</b> <span>In your subscription. Conditional Access nightly, the full report monthly</span></div>
  <div class="hop"><span>files</span></div>
  <div class="node you"><b>Storage account</b> <span>In the same resource group. Every run, report and findings list</span></div>
</div>

The schedule exists so that the reads have somewhere to run as an identity instead of as a person. A change alert, if
you turn alerts on, goes to your own Teams channel or mailbox through your own webhook or mail, never through Kainor.

## Who it reads as

<div class="flow" role="img" aria-label="Your administrator signs in to the TenantKeep app, which holds read-only permissions only, for Microsoft Graph and Power BI.">
  <div class="node you"><b>Your administrator</b> <span>One sign-in in the browser</span></div>
  <div class="hop"><span>TenantKeep,<br>read-only app</span></div>
  <div class="node"><b>Graph and Power BI</b> <span>Every permission on this app is read-only by its name</span></div>
</div>
<div class="flow" role="img" aria-label="The same administrator signs in to a second app for Azure, Teams and Power Platform, which offer no read-only permission.">
  <div class="node you"><b>The same administrator</b> <span>A second sign-in, only when a run reads one of these</span></div>
  <div class="hop"><span>second app,<br>Posture only</span></div>
  <div class="node"><b>Azure, Teams, Power Platform</b> <span>Three APIs that offer no read-only permission. The module only reads through it</span></div>
</div>

Every token is your administrator's and reaches no further than their roles. Neither app has a secret or a
certificate, so there is nothing in either to steal. Exchange and Purview sign the same administrator in through
Microsoft's own Exchange Online PowerShell app, and the SharePoint admin settings through a third app that is
optional and granted to named administrators only. The two Teams app settings are read only when the run is started
with `-TeamsAppSignIn`, through the Microsoft Teams module's own sign-in as the same administrator (a browser window
on Windows, a device code elsewhere). The scheduled run signs in to none of them: it reads as its managed identity.

An organisation that consents to no third-party app can sign in through app registrations of its own instead, with
the same permissions (docs/guide.md, section 11); nothing of Kainor's is then in the tenant. Every sign-in, through
Kainor's apps or your own, is refused before anything is read when its token carries a permission that can write.

## What Kainor holds

<div class="flow" role="img" aria-label="Kainor signs a licence file for your tenant id and emails it. The module checks it on your machine and contacts nobody.">
  <div class="node kainor"><b>Kainor</b> <span>Signs a licence file for your tenant id</span></div>
  <div class="hop"><span>one file,<br>by email</span></div>
  <div class="node you"><b>Your client folder</b> <span>tenantkeep.lic, beside your profile</span></div>
  <div class="hop"><span>checked<br>offline</span></div>
  <div class="node you"><b>The module</b> <span>Compares the signature with public keys built into it</span></div>
</div>

That file is the only thing that travels from Kainor to you. Nothing the module reads travels back: no licence
server, no telemetry, no callbacks. Kainor also publishes the sign-in apps. It controls their names, redirect
addresses and permission lists, all of which are in the source, and it holds no credential for any of them.

Three things do reach outside your environment, each when you act:

- **Approving an app.** After an administrator approves the TenantKeep app or the second app, Microsoft sends the
  browser to Kainor's confirmation page, tenantkeep.app/consent/, with your tenant id and the list of approved
  permissions in the address. The page shows the tenant id. Its own code sends nothing on and keeps nothing, and
  the site's host receives the address as any web host does. An organisation that registers its own app instead
  (`deploy/setup/New-PostureOwnApp.ps1`) never reaches this page: its registration has no web redirect, and consent
  is granted in its own tenant, by the script through Graph or in its own Entra admin center.
- **The trial link.** The trial link in the report carries your tenant id to tenantkeep.app when you open it
  ([licensing.md](licensing.md)).
- **The mail checks.** They look up the public DNS records of your custom domains, so those domain names reach the
  resolver your machine uses.

The confirmation page and the trial page also load their fonts from Google, and the trial page loads Cloudflare's
bot check. Like any service a page loads from, those see your IP address and the site's name. With a browser's
usual settings the font requests do not carry the page's address, so Google does not see the tenant id in it.
Cloudflare's bot check is a script that runs in the trial page, so it can read what the page holds, the tenant id
included (verify what it records).

## A domain on premises

<div class="flow" role="img" aria-label="A script run once on a domain-joined Windows machine writes a folder, which you carry to the run.">
  <div class="node you"><b>A domain-joined machine</b> <span>One read-only script, run as a domain user</span></div>
  <div class="hop"><span>a folder<br>you carry</span></div>
  <div class="node you"><b>The run</b> <span>Its files join the evidence folder</span></div>
</div>

## Running it locally (no Azure needed)

An admin runs the module on their own machine with their own sign-in. Nothing is installed in the tenant except the
consent record for the one app the sign-in goes through.

| Where | What | Why | Remove |
|---|---|---|---|
| The admin's machine | The `TenantKeep.Posture` PowerShell module, an evidence folder per run, a client folder per tenant (profile.json, brand.json, exceptions.json, tenantkeep.lic, imports/) | Everything the report needs stays here | Delete the folders ([evidence-handling.md](evidence-handling.md)) |
| The admin's machine, optional | The service modules the collectors use (ExchangeOnlineManagement, PnP.PowerShell, MicrosoftTeams, Az.Accounts, Az.ResourceGraph, Microsoft.Graph.Authentication), installed for the current user from the PowerShell Gallery only when the admin runs `Install-PostureRequirement` and answers yes for each one, and only those missing or older than the tested version, together with the modules those depend on (ExchangeOnlineManagement brings PackageManagement and PowerShellGet, for example). A dependency comes at whatever version the module asks for, not the range the command gives the six: Az.ResourceGraph accepts any Az.Accounts from 5.5.0 up, so it can bring one of a later major version. A run never installs a module | The collectors that read through them | `Uninstall-PSResource -Name <module> -Scope CurrentUser` |
| Entra ID, enterprise applications | **TenantKeep**: the consent record (service principal) for Kainor's multi-tenant public client, which this report and the TenantKeep On-Call app both sign in to for what they read. It holds what an administrator approved and nothing else. The link Posture gives names Posture's permissions only, the ones under `resources` in the module's app.json: the Graph read scopes the collectors use (SharePoint tenant settings through Graph's read-only SharePointTenantSettings.Read.All), and eight more reads added on 2026-11-29, three of which a collector step reads with (the table below this one). Every permission on this app is read-only by its name, on every API. No SharePoint, Azure, Teams or Power Platform permission: those are on the apps below. A customer who also uses On-Call approves its reads from On-Call's own link, by name (`sharedWith` in app.json lists them; two reveal a LAPS password or a BitLocker key to an administrator who already holds the role for it). In such a tenant a token for either product carries what was approved for both, because Microsoft issues one set of permissions per app. Nothing on this app can write, and a test in the repository fails if a scope that is not read-only by name is added, on any API. A permission taken off it goes on the `retired` list in app.json, with the date (Group.Read.All and Organization.Read.All on 2026-11-24; Reports.Read.All and ReportSettings.Read.All on 2026-11-30), and stays granted in an organisation that approved it until removed. No credentials exist for it anywhere | The sign-in for everything read through Microsoft Graph; the app acts as the admin, never on its own | Delete the enterprise application; the next run says consent is needed. That also signs On-Call out of this tenant. To keep it and take away only the retired permissions, run `deploy/setup/Remove-PostureStaleGrant.ps1`: it lists them, asks once and removes nothing else |
| Entra ID, the same enterprise application, optional | One more permission on **TenantKeep**, approved from a link of its own and only by a customer who wants the Power BI checks: Tenant.Read.All on the Power BI Service, read-only by name | The Power BI checks | Revoke the permission on the enterprise application, or never open the link |
| Entra ID, enterprise applications, only where Azure, Teams or Power Platform is read | **TenantKeep Posture for Azure, Teams and Power Platform**: Kainor's second public client (`app-services.json` in the module), which Posture alone signs in to. Three APIs offer no read-only permission, only one to act as the signed-in administrator, and this app holds those: user_impersonation on Azure Service Management and on the Teams tenant admin API, and, from a link of its own for a customer who wants the Power Platform checks, User on the PowerApps Service. Beside them, the Graph scopes for signing in and no Graph read. The Teams module wants a Graph token and a Teams token from one app, so it is handed this app's Graph token, which carries the sign-in and nothing else; every Graph read of the run goes through **TenantKeep**. They are kept off **TenantKeep** so that app holds read-only permissions only: a refresh token for an app can be redeemed for any API the organisation granted that app, so one broader permission there would reach every tenant that approved it. The module reads each of the three through one entry point that refuses anything but a read (docs/security-review.md). No credentials exist for it anywhere | The Azure and Teams collectors and the Power Platform checks | Delete the enterprise application; the next run skips those three and gives the link. An organisation that approved **TenantKeep** before 2026-11-23, when it still named Azure and Teams, removes those older grants with `deploy/setup/Remove-PostureStaleGrant.ps1`, which removes what app.json lists as retired and nothing else |
| Entra ID, enterprise applications, optional | **TenantKeep Posture for SharePoint**: Kainor's second public client, the only one that asks for SharePoint full control (AllSites.FullControl, delegated, plus the Graph sign-in scopes). Never consented for the organisation: `deploy/setup/Grant-PostureSharePointAccess.ps1` adds it, requires assignment and grants it to named admins one at a time, and can turn sign-in to it off between runs. No credentials exist for it anywhere | The SharePoint admin read (default links, Anyone link expiry, guest expiry, sites, restricted search), which Graph does not return | The same script with `-Remove`, or delete the enterprise application |
| Entra ID, app registrations, optional | **TenantKeep Posture (SharePoint)**: a customer-owned public client for the manual path without the Kainor app (Graph User.Read, Sites.Read.All; SharePoint AllSites.FullControl). One registered before 2026-11-24 also asked for Group.Read.All, which nothing reads with; remove it from the registration and its consent | PnP.PowerShell needs an app id to sign the admin in | Delete the app registration |
| Entra ID, app registrations, optional | **TenantKeep Posture (own registration)** and, where Azure, Teams or Power Platform is read, **TenantKeep Posture for Azure, Teams and Power Platform (own registration)**: single-tenant public clients the customer registers in its own tenant with `deploy/setup/New-PostureOwnApp.ps1`, in place of Kainor's apps, for an organisation that allows no third-party multi-tenant app. They carry the delegated permissions under `resources` in app.json and app-services.json, no secret and no certificate, and the script refuses a permission the module would refuse on a token. They have no web redirect, so no TenantKeep website is involved at any point: admin consent is granted through Graph when the script's session can, and otherwise in the organisation's own Entra admin center, which is what the script and every run's messages say instead of a link. The client ids go in the profile (`clientId`, `servicesClientId`). Running the script again after an upgrade adds what the new release names and takes off what it no longer names, along with the web redirect to TenantKeep's consent page that the script's first version added; consent already granted for a permission taken off stays until removed | The sign-in for every run of that client | Delete the app registrations; the next run fails to sign in through them and says so. Take `clientId` and `servicesClientId` out of the profile to go back to Kainor's apps. `deploy/setup/Remove-PostureStaleGrant.ps1 -ClientId <id>` removes grants for retired permissions and keeps the registration |
| Entra ID, roles on the admin | Global Reader covers Entra, Intune and Defender reads; SharePoint Administrator for the SharePoint collector; Global Reader also covers Exchange (Get-ArcConfig, Get-HostedOutboundSpamFilterRule and Get-TeamsProtectionPolicy, read since 0.4.1, not yet seen on a run with Global Reader: verify) and most Purview reads, with Purview role groups for Insider Risk, Communication Compliance (its policies and, since 0.4.1, its rules: verify), audit retention and eDiscovery; Reader and Security Reader on Azure subscriptions only if the Azure domain is wanted; Fabric Administrator (on an account with a Power BI or Fabric licence, Microsoft Fabric (Free) counts) and Power Platform Administrator only if the Power Platform and Power BI domain is wanted, since neither product has a read-only role for these settings | The module reads as the signed-in admin | Standard role removal |
| A domain-joined Windows machine, hybrid tenants only | Nothing installed: `Get-ADBaseline.ps1` runs once as a domain user with RSAT and writes a folder. It asks each domain controller for its SMB settings over WinRM, which answers only an administrator of it (verify), and goes on without; a refusal leaves a failed sign-in or an access denied entry in that domain controller's logs | The AD facts for the hybrid domain | Delete the folder |

### The reads added on 2026-11-29

Eight Microsoft Graph permissions were added to the TenantKeep app on 2026-11-29, each read-only by its name. A collector
step reads with RoleManagementAlert.Read.Directory, SecurityAlert.Read.All, SecurityIdentitiesSensors.Read.All,
Synchronization.Read.All and IdentityRiskyServicePrincipal.Read.All; the steps for the other three come in later
releases. A tenant that approved the app before then holds none of them. A run that has a step for a permission
the tenant has not approved gives the link, and an administrator approves the app again from it. Until then, the checks
it feeds give no answer, and Run Health names the permission that is missing.

| Permission | What it is read for | In the scheduled run |
|---|---|---|
| SecurityAlert.Read.All | The open Defender alerts, and the Defender for Identity alerts of the last 30 days, counted (EP-037, EP-038, EP-052, EP-053). What an open Defender for Identity alert says of the accounts in it is read to count them. No title, person, device or file is saved | Yes, as an application role |
| DirectoryRecommendations.Read.All | Entra directory recommendations | Yes, as an application role |
| RoleManagementAlert.Read.Directory | PIM alerts: the alerts for administrators who do not use their privileged roles, for stale accounts in one and for roles assigned outside PIM (read since 0.4.1, for ID-081, ID-084 and ID-085) | Yes, as an application role |
| Synchronization.Read.All | Provisioning: how many synchronization jobs an application with single sign-on and no assignment has, and whether each is scoped (GV-018). No job's status, secret or mapping is saved | Yes, as an application role |
| TeamworkAppSettings.Read.All | Teams app settings, among them resource-specific consent | No: the application permission TeamworkAppSettings.Read.All exists, but Microsoft's page for `GET /teamwork/teamsAppSettings` does not accept it (application: not supported), so the scheduled run's identity is not granted it and does not read these settings. Whether the resource-specific consent setting Microsoft's Zero Trust Assessment reads takes this permission is not documented (verify) |
| SecurityIdentitiesSensors.Read.All | Defender for Identity sensors, by server (HY-036), on a tenant that syncs from a domain | Yes, as an application role |
| IdentityRiskyServicePrincipal.Read.All | Risky service principals (Entra ID Protection for workload identities; read since 0.4.1, for ID-087, with Workload ID Premium) | Yes, as an application role |
| CustomSecAttributeAssignment.Read.All | Custom security attributes assigned to users and apps | Yes, as an application role |

Two more were added with them and taken off on 2026-11-30, because nothing reads with them: Reports.Read.All (usage
reports) and ReportSettings.Read.All (report settings). A tenant that approved the app in between keeps them until
`deploy/setup/Remove-PostureStaleGrant.ps1` is run there.

### The reads added on 2026-11-30

These need no new permission. Entra: one query of the synced users whose name starts with krbtgt, in a tenant that syncs.
Exchange: the anti-phishing rules, the role assignment policies and the management role assignments. Azure: the root
management group's hierarchy settings and the Intune diagnostic settings. On premises: the flags of krbtgt, and each
domain controller's SMB settings over WinRM, which takes an administrator of that domain controller (verify); the
collector goes on without one.

### The reads added on 2026-12-01

These need no new permission. Defender: with Defender for Office 365 Plan 2, the open incidents
of the last 30 days with the service of their alerts (SecurityIncident.Read.All); with Defender for Identity,
its open alerts and those of the last 30 days (SecurityAlert.Read.All); and three more advanced hunting queries, two on
the exposure graph and one on DeviceInfo (ThreatHunting.Read.All). Incidents, alerts and people are kept as counts.

### The reads added on 2026-12-07

These need no new permission or role. Entra, both on Graph beta under permissions the app already holds: the federated
identity credentials of each app registration (Application.Read.All), and the rule processing status of each dynamic
group (Directory.Read.All), read 20 groups to a batch request since Microsoft returns the status only for a group read
by itself. Exchange: the management role assignments of applications (RBAC for Applications), with the scope of each,
through the same cmdlet the role assignment policies are read with, and the application access policies (which app each
restricts to a group or denies one, without its description). Azure: the tenant's subscription policy
(Microsoft.Subscription/policies/default), which Microsoft's page on subscription policies says every user can read;
the exempted users in it are not read. Azure, on the same Reader role: the user-assigned managed identities, listed by
Resource Graph, and the federated identity credentials of each, one request per identity to
Microsoft.ManagedIdentity/userAssignedIdentities/{name}/federatedIdentityCredentials on api-version 2024-11-30, for
ID-088 beside the app registrations. The Exchange and Azure reads are not yet seen on a tenant (verify).

Azure is optional here. With `azure: none` in the profile, the Azure collector is skipped and the Azure domain reads
as not applicable; no Azure role is needed.

What is on the admin's machine is the tenant's whole directory in files: every user, device, group, mailbox and site,
the report, and for a hybrid tenant the domain's accounts. Every folder the module creates for them is its owner's
alone: mode 700 on macOS and Linux, and on Windows an access list of you, SYSTEM and Administrators with inheritance
from the parent turned off. A folder that was already there keeps its permissions, so an output root you choose
elsewhere should be yours. While a list is being read there are also `.part` files and, in `logs/`, a
cursor for a list that stopped part way; both hold rows of that list and go when it finishes. The sign-in read's
checkpoint holds no account names, only keyed hashes. Nothing is encrypted at rest by the module: use the disk's own
encryption (FileVault, BitLocker), and delete a run folder when its report has been delivered.
[evidence-handling.md](evidence-handling.md) says what each file holds, who can read it, where to keep it and how long,
with the commands to delete a run or a client.

## Running it on a schedule (the customer's own Azure subscription)

The deployment puts one small resource group in the customer's subscription. It is the only Azure footprint, and it
exists because the schedule needs somewhere to run as a managed identity instead of as a person.

| Where | What | Why | Remove |
|---|---|---|---|
| Azure, resource group `rg-tenantkeep` | Automation account `aa-tenantkeep-<env>` with a system-assigned managed identity, a PowerShell 7.6 runtime environment holding the module and its dependencies, two runbooks (`Invoke-CaSnapshotCycle` nightly, `Invoke-PostureCycle` monthly), schedules, variables (container URLs, organisation, SharePoint admin URL, Purview app id and certificate URL, optional Teams webhook and email settings) | Runs the cycles | Delete the resource group |
| Azure, same resource group | Storage account with containers `ca-snapshots`, `posture-runs`, `client`, `modules`; shared-key access disabled, RBAC only | Evidence, reports, the findings lists, the client files, the module zips | Same |
| Azure, same resource group | Key Vault `kv-<name>` (RBAC, soft delete) holding one certificate, `tenantkeep-purview`, generated inside the vault | Purview has no managed identity sign-in; the identity reads this certificate at run time | Same; the app registration stops working the moment the vault is gone |
| Azure RBAC | On the storage account: Storage Blob Data Contributor to the identity (and to the deployer, for uploads). On the vault: Key Vault Secrets User to the identity, Certificates Officer to the deployer. On each subscription the Azure domain should cover: Reader and Security Reader to the identity | Read access and nothing more | Role assignment removal, or deleting the resource group for the first two |
| Entra ID, the managed identity | Graph application roles, all read, by the names Entra shows: for the Conditional Access cycle Policy.Read.All and Directory.Read.All; with `-IncludePosture` also User.Read.All, OnPremDirectorySynchronization.Read.All (on-premises directory sync), AuditLog.Read.All, UserAuthenticationMethod.Read.All, RoleManagement.Read.Directory, IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All, DeviceManagementManagedDevices.Read.All, DeviceManagementConfiguration.Read.All, DeviceManagementServiceConfig.Read.All, DeviceManagementApps.Read.All, BitlockerKey.ReadBasic.All (which devices have a key, never the key), AttackSimulation.Read.All, AccessReview.Read.All, EntitlementManagement.Read.All, LifecycleWorkflows.Read.All, PrivilegedEligibilitySchedule.Read.AzureADGroup (PIM for Groups), AdministrativeUnit.Read.All, NetworkAccess.Read.All (Global Secure Access), BackupRestore-Configuration.Read.All (Microsoft 365 Backup configuration), ThreatHunting.Read.All, SecurityIncident.Read.All, SecurityEvents.Read.All, OrganizationalBranding.Read.All (company branding), Application.Read.All, SharePointTenantSettings.Read.All, DeviceManagementRBAC.Read.All (Intune roles and multi-admin approval), SecurityIdentitiesHealth.Read.All (Defender for Identity health), ServiceHealth.Read.All, ServiceMessage.Read.All (Message Center), Domain-InternalFederation.Read.All (federation settings), AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All and AgentIdentityBlueprintPrincipal.Read.All (agent identities and their blueprints); and, since 2026-11-29, SecurityAlert.Read.All (Defender alerts), DirectoryRecommendations.Read.All (directory recommendations), RoleManagementAlert.Read.Directory (PIM alerts), Synchronization.Read.All (provisioning), SecurityIdentitiesSensors.Read.All (Defender for Identity sensors), IdentityRiskyServicePrincipal.Read.All (risky service principals) and CustomSecAttributeAssignment.Read.All (custom security attributes), granted when the grant script is run again with `-IncludePosture`; and, since 2026-11-30, Policy.Read.DeviceConfiguration (the device registration policy: who may join a device to Entra and who becomes its local administrator), granted the same way. A person reads that policy with Policy.Read.All, so it is not on the TenantKeep app; an application cannot (verify). No role is granted for the Teams app settings: Microsoft's read of them takes no application permission, so the scheduled run does not read them. An identity set up before 2026-11-24 also holds Group.Read.All and Organization.Read.All, and one granted its roles on 2026-11-29 or 2026-11-30 may hold Reports.Read.All and ReportSettings.Read.All; nothing reads with any of them now. The grant script does not take them away, so an administrator removes them. Exchange.ManageAsApp on Office 365 Exchange Online. application_access on the Teams tenant admin API. The Global Reader directory role. Only when the admin asks for it with `-IncludeSharePointAdminRead`, for the site list in the scheduled run: Sites.FullControl.All on SharePoint Online, a standing permission over every site's content that the module only reads with | Each collector's reads as the identity | Deleting the Automation account deletes the identity and every assignment with it |
| Entra ID, app registrations | **TenantKeep Posture (Purview)**: single-tenant, trusts the vault certificate, Exchange.ManageAsApp on Office 365 Exchange Online and on Microsoft Exchange Online Protection, and Global Reader. Optional, and only if an admin runs the commands `deploy/setup/New-PosturePurviewApp.ps1` prints at its end (the script does not run them): a Purview role group **TenantKeep Posture (view only)** with View-Only Audit Logs, Insider Risk Management Audit and the view-only retention, DLP and information barrier roles | App-only Purview reads | Delete the app registration, and the role group if one was made |
| Entra ID, enterprise applications | **TenantKeep** and **TenantKeep Posture for Azure, Teams and Power Platform**, as in the local table, if the same customer also runs it locally. The scheduled run signs in to neither: it reads as the managed identity | The sign-ins for local runs | Delete them |
| Optional, Power BI in the scheduled run | A security group, **TenantKeep Posture (Power BI read)**, with the identity as its one member, named by a Fabric administrator in the Fabric tenant setting "Service principals can access read-only admin APIs". No role and no API permission on the identity. Power Platform is never read on a schedule | The Power BI checks in the scheduled report | Remove the group from the tenant setting and delete the group |
| Optional, email alerts | Mail.Send on the identity, restricted by an Exchange application access policy to one sender mailbox the customer names | Change alerts and the monthly report by email | Remove the role and the policy |
| Retired, relayed alerts | The Automation variables `RELAY_SENDER_KEY` and `RELAY_PAIRING_CODES`, if set up before 2026-11-15 | Nothing reads them now; phone alerts are TenantKeep On-Call's Instant alerts | Delete the two variables |
| Optional, hybrid tenants | The AD collector's files uploaded to `client/hybrid/` in the storage account; a Hybrid Runbook Worker on the AD box is the planned automation | The hybrid domain in the scheduled report | Delete the files |

Not in the customer's environment, ever: the licence signing key (Kainor's Key Vault), the Stripe webhook function
(Kainor's tenant), the websites. The customer's deployment never contacts any of them.

## Removing everything

1. Delete the resource group: the Automation account, its identity and every role assignment to it, the storage
   account with every run, the vault and the certificate.
2. Delete the Purview app registration and its role group if one was made, and the TenantKeep enterprise application (keep it if the
   organisation uses TenantKeep On-Call, which signs in to the same one).
3. Delete the client and evidence folders on the admin's machine.

No residue remains: no agents, no scheduled tasks, no browser extensions, no DNS records, no mailboxes.
