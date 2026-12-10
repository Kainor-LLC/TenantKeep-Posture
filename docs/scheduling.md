# Scheduling the Conditional Access snapshot (spec 5.4)

There is no Kainor server. The nightly cycle runs where the customer already runs things. All three schedulers
call the same script, `deploy/schedules/ca-snapshot-cycle.ps1`, which takes the snapshot, writes the document,
compares with the previous run, notifies, and prunes old runs. Notifications are opt-in and go only to the
customer's own services: a Teams Workflows webhook, email through Graph from a mailbox in their tenant, or email
through an SMTP relay they already run. `-FailOnRiskRelevantChange` additionally fails the job so the scheduler's
own alerting fires.

## Email

Two methods, both customer-side. The module itself stays read-only; sending lives in `deploy/schedules/ca-notifications.ps1`.

| Method | What it needs | Notes |
|---|---|---|
| `-EmailMethod Graph` (default) | `Mail.Send` application permission on the identity, admin consented, plus a sender mailbox (`-EmailFrom`) | `Mail.Send` lets an app send as any mailbox, so restrict it to the sender mailbox with an Exchange application access policy: `New-ApplicationAccessPolicy -AppId <id> -PolicyScopeGroupId ca-monitor@contoso.example -AccessRight RestrictAccess`. The cycle refuses to send if the scope is missing and says what to grant. `saveToSentItems` is false. |
| `-EmailMethod Smtp` | `-SmtpServer`, `-SmtpPort` (587), `-SmtpCredential` from the scheduler's secret store, STARTTLS on by default | No Graph permission at all. Uses the customer's existing relay. |

Graph email is for a scheduler that signs in as an application (the Automation deployment's managed identity, or
the GitHub Action's app registration). A person's delegated sign-in, as in the launchd sample, cannot use it: the
module refuses a delegated Graph session that carries `Mail.Send`, and a `Connect-MgGraph` sign-in carries every
permission the tenant granted the app, so consenting `Mail.Send` there would stop every later collection too. The
launchd sample signs in with read permissions only and sends email through SMTP (`EMAIL_TO`, `EMAIL_FROM`,
`SMTP_SERVER`, and `SMTP_SECRET` naming a credential in a SecretManagement vault, or empty for a relay that needs no
sign-in). With `EMAIL_TO` and `EMAIL_FROM` set and `SMTP_SERVER` empty, the job stops at the start and says
`SMTP_SERVER` is required, before it signs in or takes a snapshot.

The message carries the summary counts and the risk table in the body and `ca-changes.html` as an attachment.
By default it is sent only when a risk-relevant change exists; `-EmailAlways` turns it into a daily digest. A run
whose snapshot could not be read whole sends a notice instead, with or without `-EmailAlways` (see below).

## Alerts on an administrator's phone

Retired from Posture on 2026-11-15. Conditional Access changes, break-glass sign-ins and security incidents reach
an administrator's phone through TenantKeep On-Call's Instant alerts, which the organization turns on in the app
(`docs/INSTANT-ALERTS.md` in the TenantKeep On-Call repository). Posture's own alerts stay in the customer's
services: Teams and email, above. A deployment that had the Automation variables `RELAY_SENDER_KEY` and
`RELAY_PAIRING_CODES` can delete them; nothing reads them now.

| Scheduler | Identity | Snapshots live in | Alert path | Sample |
|---|---|---|---|---|
| Azure Automation runbook | System-assigned managed identity with application permissions | Blob container; the runbook downloads the newest run that read the whole snapshot and uploads the new one | Teams webhook or email, plus an alert rule on job failure | `deploy/automation/` (Bicep, deploy.ps1, grant script) and `deploy/schedules/automation-runbook.ps1` |
| GitHub Action | App registration with a federated credential (OIDC), no secret | A private repo, one commit per run | Teams webhook, plus GitHub's failed-workflow notification | `deploy/schedules/github-action.yml` |
| macOS launchd | The admin's own delegated sign-in, token cache reused | `~/tenantkeep/evidence` | Teams webhook or email through SMTP, plus the `.err` log | `deploy/schedules/launchd/` |

## Deploying the Automation variant

```powershell
az login --tenant <tenant id>
./deploy/automation/deploy.ps1 -ResourceGroup rg-posture -Location centralus -WhatIf     # preview
./deploy/automation/deploy.ps1 -ResourceGroup rg-posture -Location centralus -EmailTo secops@contoso.example -EmailFrom ca-monitor@contoso.example
# then, once, as a Global Administrator:
Connect-MgGraph -TenantId <tenant id> -Scopes AppRoleAssignment.ReadWrite.All, Application.Read.All
./deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -TenantId <tenant id> -PrincipalId <printed id> -IncludeMailSend
az automation runbook start -g rg-posture --automation-account-name <automationAccountName output> -n Invoke-CaSnapshotCycle
```

`rg-posture` stands for the resource group you choose. The Automation account's name comes from the template,
`aa-<BaseName>-<EnvName>`, and deploy.ps1 prints it on its "Automation account" line.

Since 0.4.1 the grant script takes `-TenantId` and refuses a Graph session in any other tenant, before it reads or
grants anything. A command line saved from an earlier release stops at the missing parameter; add the tenant id to it:

```powershell
./deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -TenantId <tenant id> -PrincipalId <printed id> -IncludePosture
```

The deployer needs Owner (or Contributor plus User Access Administrator) on the resource group; the template grants
the deployer blob data access so the module zip can be uploaded, and the account's identity Storage Blob Data
Contributor on the snapshots. Dev deployments upload an unsigned zip of the staged module; releases are signed.

## The monthly posture cycle (Automation, full report)

`deploy.ps1 -IncludePosture` adds a second runbook, `Invoke-PostureCycle`, on a monthly schedule, with two more
containers: `posture-runs` (one folder per run: evidence, report.html, report.md, ai-brief.md, checks.json, findings.csv) and
`client` (what the customer maintains: profile.json, brand.json, exceptions.json, tenantkeep.lic; hybrid tenants also drop the Windows collector's ad-*
files under `hybrid/`). The job signs in everywhere as the managed identity, runs every collector whose sign-in
succeeded, builds the report against the previous run for the trend, exports the findings list and uploads the lot. A
collector that could not sign in is named in the job output and in the report's "not collected" list.

```powershell
./deploy/automation/deploy.ps1 -ResourceGroup rg-posture -IncludePosture -Organization contoso.onmicrosoft.com -ClientFolder ~/tenantkeep/clients/contoso
Connect-MgGraph -TenantId <tenant id> -Scopes AppRoleAssignment.ReadWrite.All, Application.Read.All, RoleManagement.ReadWrite.Directory
./deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -TenantId <tenant id> -PrincipalId <printed id> -IncludePosture
az role assignment create --assignee-object-id <printed id> --assignee-principal-type ServicePrincipal --role Reader --scope /subscriptions/<id>
az role assignment create --assignee-object-id <printed id> --assignee-principal-type ServicePrincipal --role "Security Reader" --scope /subscriptions/<id>
az automation runbook start -g rg-posture --automation-account-name <automationAccountName output> -n Invoke-PostureCycle
```

What the identity gets with -IncludePosture: the Graph application roles the collectors use (every one
Invoke-PostureCollection warns about, OrganizationalBranding.Read.All for company branding and
Policy.Read.DeviceConfiguration for the device registration policy), Exchange.ManageAsApp for app-only Exchange and
Purview, the Teams tenant admin API role, and the Global Reader directory role. All read. An identity set up before
2026-11-30 gets Policy.Read.DeviceConfiguration when the script is run again with -IncludePosture.
The script only grants: an identity set up before 2026-11-24 also holds Group.Read.All and Organization.Read.All,
which nothing reads with now, until an administrator removes them (Entra admin center, Enterprise applications, the
identity, Permissions; verify the path). The runtime environment also gets
ExchangeOnlineManagement, PnP.PowerShell, MicrosoftTeams and Az.ResourceGraph from the Gallery; package imports finish
in the background, so wait for them to show Available before the first job.

SharePoint in the scheduled run. By default the identity reads the SharePoint tenant settings through Graph
(`SharePointTenantSettings.Read.All`, part of -IncludePosture) and nothing else of SharePoint: the sharing and
access checks are judged, and the checks on the site list say not evaluated. The site list, restricted search and
the settings Graph does not carry need the SharePoint admin read, which for an identity means
`Sites.FullControl.All` on SharePoint Online: a standing permission to read and change every file in every site
(verify: no smaller application permission lets the tenant reads work). It is opt-in, in two places that go
together: `deploy.ps1 -SharePointAdminUrl https://contoso-admin.sharepoint.com` and
`Grant-ManagedIdentityGraphRole.ps1 -IncludePosture -IncludeSharePointAdminRead`. The other way to get the site list
into the report keeps that permission off the identity: an admin runs `collectors/windows/Get-SpoBaseline.ps1` by
hand and brings the folder in with `Import-PostureEvidence`.

Power BI in the scheduled run. Opt-in, and it grants the identity nothing: no role and no API permission. Power BI
lets a service principal call its read-only admin APIs when it is in a security group that the Fabric tenant setting
"Service principals can access read-only admin APIs" names. Three things go together:
`deploy.ps1 -IncludePosture -IncludePowerBI`, which sets the variable the runbook looks for;
`Grant-ManagedIdentityGraphRole.ps1 -IncludePosture -IncludePowerBI`, which creates the security group TenantKeep
Posture (Power BI read) and puts the identity in it (the Graph session needs Group.ReadWrite.All for that); and one
click by a Fabric administrator, in the Fabric admin portal under Tenant settings, Admin API settings, to turn the
setting on for that group. The identity must hold no Power BI permission of its own, or Power BI refuses it; the
scripts give it none. Without the variable the run does not try, and the Power BI checks say not evaluated.

Power Platform is not read by a scheduled run. Its admin API accepts an unattended identity only when it is
registered as a management application, which Microsoft treats like a Power Platform Administrator with no way to
limit it. An administrator collects it with `Start-PostureRun` or `Resume-PostureRun -Path <run folder> -Collector PowerPlatform`.

A job that is stopped carries on. Azure Automation stops a sandbox job after three hours and starts it again from
the top, up to three times (verify the number of restarts for the PowerShell 7 runtime). The runbook copies the run to the
`posture-runs` container as it goes: each evidence file when its step closes, with the run's journal and error files.
A job that starts and finds a run in the container that began less than a day ago, with a journal and no report,
downloads it and continues in it: the domains that finished are left alone, and a long list that finished (users,
devices, mailboxes, sites) is kept and not read again. A list that was part way through is read again from its
start. The Conditional Access snapshot is finished only when it was read whole: one with a read that failed, or a
group whose members could not be read, is taken again. Three hours for each of four starts is what a run in the sandbox has.

The size line. The sandbox also has 400 MB of memory and 1 GB of disk. The report for 300,000
users peaks near 520 MB and its evidence is over 1 GB, so a tenant of that size does not fit whatever the time.
Until it is measured on a live tenant, take 20,000 users as the line (verify): above it, run the posture runbook on
a Hybrid Runbook Worker, a machine of the customer's that has neither limit. The nightly Conditional Access cycle
stays in the sandbox at any size.

```powershell
# The worker group and its machine are the customer's to create (an Azure VM or an Arc-enabled server with the Hybrid
# Worker extension, PowerShell 7.4 or later, and the modules: Install-Module TenantKeep.Posture, Microsoft.Graph.Authentication,
# ExchangeOnlineManagement, PnP.PowerShell, MicrosoftTeams, Az.Accounts, Az.ResourceGraph).
./deploy/automation/deploy.ps1 -ResourceGroup rg-posture -IncludePosture -Organization contoso.onmicrosoft.com -HybridWorkerGroup posture-workers -HybridWorkerPrincipalId <object id of the worker machine's identity>
./deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -TenantId <tenant id> -PrincipalId <the same object id> -IncludePosture
az automation runbook start -g rg-posture --automation-account-name <automationAccountName output> -n Invoke-PostureCycle --run-on posture-workers
```

`-HybridWorkerGroup` makes the monthly schedule start the same runbook on that group; running the script again
without it moves the schedule back to the sandbox. On a worker the runbook signs in as the machine's managed
identity, not the Automation account's (verify on the first worker run), so that identity is the one that gets the
tenant roles, the Azure Reader roles, and, through `-HybridWorkerPrincipalId`, the storage and vault roles. The
script refuses to point the schedule at a group that does not exist.

Learned on the first Kainor runs (2026-10-15), all baked into the runbook:

- The sandbox is a custom .NET host with no pwsh executable, so everything runs in one process and the order matters.
  Every Graph call happens before PnP.PowerShell is imported (its old Microsoft.Graph.Core breaks the Graph SDK), and
  Exchange signs in and warms up its REST cmdlets before anything else loads Microsoft.OData.Core.
- Az.Storage and ExchangeOnlineManagement each ship a Microsoft.OData.Core and cannot both load, so the runbook talks to
  blob storage over REST with the identity's token and never imports Az.Storage. Az.ResourceGraph comes with the
  runtime's Az rollup; importing a newer one separately breaks it.
- Purview needs one more setup step: ExchangeOnlineManagement has no managed identity sign-in for Connect-IPPSSession,
  only a certificate app. The deployment creates a Key Vault in the customer's resource group; the admin runs
  `deploy/setup/New-PosturePurviewApp.ps1` once, which generates the certificate inside that vault, registers the
  app with its public half, consents Exchange.ManageAsApp, assigns Global Reader and sets two Automation variables
  (the app id and the certificate's vault URL). The runbook reads the certificate in memory at run time. Without the
  step, Purview reads as not collected and the report says so. This is the one carve-out from "delegated or managed
  identity only" (docs/conventions.md), and the credential is the customer's, in the customer's vault.

  ```powershell
  ./deploy/setup/New-PosturePurviewApp.ps1 -ResourceGroup rg-posture -AutomationAccount <automationAccountName output> -VaultName <purviewVaultName output>
  ```

  Proven in Kainor on 2026-10-15. With Global Reader the app-only session reads labels, label policies, DLP, retention
  and the audit configuration; auto-labeling policies, Insider Risk policies, information barriers, audit retention
  policies and eDiscovery cases are not exposed to it and read as not evaluated (verify the view-only role groups that
  would expose them to a service principal).
- Roles granted to the identity reach a sandbox's cached token after up to a day; a job started right after the grant
  sees the old token, names only the collectors whose roles it has, and the schedule picks up the rest next time.
- Two warnings are licence facts, not faults: lifecycle workflows need Entra ID Governance, restricted SharePoint
  search needs SharePoint Advanced Management.

Still (verify): whether a smaller SharePoint application permission than Sites.FullControl.All lets the tenant reads
work; how many times the sandbox restarts a stopped job on the PowerShell 7 runtime; the size line, on a live tenant;
which identity a runbook signs in as on a Hybrid Runbook Worker.

## Permissions

Application permissions for the managed identity or the app registration: `Policy.Read.All` and
`Directory.Read.All`, admin consented; Directory.Read.All reads the groups the policies name and their members.
Delegated scopes of the same names for the launchd case. Read-only in every case. `Group.Read.All`, which these
lines named until 2026-11-24, is no longer needed.

## Cycle script parameters

| Parameter | Purpose |
|---|---|
| `-OutRoot` | Durable folder holding `<yyyyMMdd-HHmm>-ca` runs. The previous run is the newest other folder in it that holds the whole snapshot. |
| `-Brand` | brand.json for the document and the change report. |
| `-BreakGlass` | UPNs or names of the break-glass accounts; default is the name heuristic. |
| `-NamePattern` | Naming convention regex for the document and the naming check. |
| `-Baseline`, `-Profile`, `-Exceptions` | Inputs for the checks (spec 10): baseline name or path, profile.json, exceptions.json. Passed to the document's coverage page and to checks.json. |
| `-IncludeMembers` | Store group member lists so the diff shows who joined or left an exclusion group. |
| `-TeamsWebhookUrl` | Teams Workflows webhook. Receives an Adaptive Card with the risk-relevant changes. (verify) payload shape against the Workflows connector |
| `-EmailTo`, `-EmailFrom` | Recipients and the sender mailbox. Turns email on. |
| `-EmailMethod`, `-SmtpServer`, `-SmtpPort`, `-SmtpCredential`, `-SmtpUseTls` | Graph (default) or Smtp, and the relay settings for Smtp. |
| `-EmailAlways` | Send the email on every run, not only when something is risk-relevant. |
| `-KeepRuns` | Delete the oldest runs beyond this count. 0 keeps everything. A run that could not read the whole snapshot never deletes the last run that did, even beyond the count, because the next run is compared with it; the Automation runbook's `TENANTKEEP_KEEP_RUNS` keeps it the same way. |
| `-FailOnRiskRelevantChange` | Throw at the end when the diff found risk-relevant changes, when the comparison did not say how many it found, or when the snapshot could not be read whole and nothing was compared, so the job fails. Each has its own message, and a night that read nothing is never called a risk-relevant change. A night that read the whole snapshot and found nothing risk-relevant ends normally. |

The cycle returns a summary. Its `HasRiskRelevantChanges` is `$true` or `$false` on a night that was compared, and
`$null`, with `RiskRelevantCount` `$null` too, when whether anything risk-relevant changed is not known: the snapshot
could not be read whole, or the comparison did not say how many risk-relevant changes it found. A script that reads
the summary itself treats `$null` as not known, never as no change. When the count is not known, Teams gets a card
and email goes out (with or without `-EmailAlways`) titled "could not tell how many risk-relevant changes", and the
Automation runbook fails the job after it has uploaded the folder, as it does on a change.

The GitHub Action commits each run's folder without its `checks.json`, which names the runner's folder and which no later
run reads; one that an earlier run committed leaves the branch with the next commit and stays in its history. The
Action in a repository set up before 0.4.1 is a copy: take the Commit step from `github-action.yml` again.

## What a risky night looks like

1. The snapshot and document are written as usual.
2. `ca-changes.md` and `ca-changes.html` land in the new run folder with the risk-relevant changes at the top.
3. Teams gets a card and email goes out with the report attached, whichever are configured.
4. With `-FailOnRiskRelevantChange`, the job fails and the scheduler's own notification goes out too.

## A night the snapshot could not be read

A read that Graph refuses, or that fails, leaves its file out of the snapshot. Written as an empty list, a refused
policies read would say the tenant has no policies, and the comparison would report every policy as removed. When
a file is missing:

1. The run folder holds what was read, `metadata.json`, and `errors.txt`, which says why each read failed. No
   document is written, and `checks.json` marks the Conditional Access checks not evaluated.
2. Nothing is compared, so no change is reported.
3. Teams gets a card and email goes out, whichever are configured and with or without `-EmailAlways`, saying that
   the snapshot could not read the policies (or the whole snapshot) and which files are missing.
4. With `-FailOnRiskRelevantChange`, the job fails. When the policies could not be read, the message starts
   "Nothing was read tonight" and names the missing files; when the policies were read and another file was not, it
   says the snapshot could not be read whole. Neither is reported as a risk-relevant change. A snapshot that cannot
   start at all (no Graph session because the sign-in failed, or a scope missing) writes no folder and fails the job
   with "Nothing was read tonight" too, with or without the switch. A snapshot that starts and then stops part way
   leaves a folder with what it read and also fails the job with or without the switch, saying it did not finish: with "Nothing was
   read tonight" when it had not read the policies, and otherwise that nothing was compared. When the sign-in to
   Graph itself fails, in the Automation runbook or in the GitHub Action's sign-in step, the job fails with
   "Nothing was read tonight: the sign-in to Microsoft Graph failed", and the sign-in's own error in brackets. The
   Automation runbook fails the job in any case, with the same messages, after it has uploaded the folder.
5. The next run is compared with the newest earlier run that holds the whole snapshot, never with this one, so a
   change made in between is still reported. The Automation runbook downloads that run, not simply the newest, and
   neither `-KeepRuns` nor `TENANTKEEP_KEEP_RUNS` deletes it while the runs after it could not be read.

## After granting the identity's Graph roles

The sandbox caches the managed identity's token. A job that lands in a sandbox whose token was issued before the
grant fails at the scope check with "Graph session is missing scope" (or "scopes") even though the roles are in place, while
a job in a fresh sandbox succeeds. Seen on the dev account on 2026-10-14: job 1 after the grant completed, job 2
failed on the stale token, with the download of the previous run working in both. The cached token expires on
its own (managed identity tokens live up to 24 hours), so leave the nightly schedule alone rather than restarting
jobs by hand. (verify) exact sandbox token cache lifetime.

## Things to verify on first deployment

- Automation: deployed and import verified through `deploy/automation/deploy.ps1` (custom PowerShell 7.6 runtime environment since 2026-10-26, 7.4 before; system environments stop at 7.2). Still to verify on the first job: `Connect-MgGraph -Identity`, the Az version in the runtime, the blob round trip.
- GitHub: the federated credential token exchange in the sample; `azure/login` plus `Get-AzAccessToken -ResourceTypeName MSGraph` is the alternative.
- launchd: how long the cached refresh token survives under the tenant's own sign-in frequency policy.
