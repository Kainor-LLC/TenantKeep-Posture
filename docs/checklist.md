# Build checklist

Tracks the spec's section 9 plan at the deliverable level. Updated at every checkpoint commit. One line per item:
status, what, commit. Statuses: `[x]` done and tested, `[~]` in progress, `[ ]` not started, `[-]` deferred with a reason.

## Weeks 1 to 2: CA snapshot, document, diff (spec 5)

### Scaffold
- [x] Module layout per CLAUDE.md, manifest, root module, private helpers (6ff7e9e)
- [x] build.ps1: Analyze (with parse check), Test, Build, Sign, Package; Sign and Package refuse without a cert (6ff7e9e, e459304)
- [x] Pester and PSScriptAnalyzer wired locally and in CI on three OSes (6ff7e9e)
- [x] Pre-commit secret scanner with tests, enabled per clone with `git config core.hooksPath .githooks` (6ff7e9e)
- [x] LICENSE.md placeholder for the source-available license, D22 (6ff7e9e)
- [x] Spec and scrubbed audit plan committed; oncall spec gitignored (60c234d)
- [ ] Lawyer pass on LICENSE.md before first release
- [ ] Partner Center enrollment started (spec 9, runs in the background)

### 5.1 Export-PostureCaSnapshot
- [x] Seven files per run, raw wire JSON, scope check, errors.txt, metadata with API versions (386314d)
- [x] Name resolution: users, groups, service principals, roles, apps, locations, strengths, contexts; deleted flagged (386314d)
- [x] group-scope: transitive count plus SHA-256 of sorted ids; UPNs only with -IncludeMembers (386314d)
- [x] Run against the Kainor tenant on 2026-10-13: 15 policies, 0 errors, all references resolved; `$select=id` on transitiveMembers, `appId in (...)` filter and role definitions with Directory.Read.All all confirmed. Still open: whether insider risk conditions need `-ApiVersion beta` (no such policy in the tenant)

### 5.2 New-PostureCaDocument
- [x] Snapshot reader, resolved policy model, plain-English summary, health flags (9943dc4)
- [x] Markdown: per-policy pages, health table, policy matrix, naming report with proposed names, locations, strengths, contexts, appendix (cebd0f8)
- [x] Summary line reviewed against 15 real policies; session-only policies now say which session controls apply (this checkpoint)
- [x] brand.json: prepared-by, client, colors, font, logo, confidentiality, footer, caNamePattern (cebd0f8, e459304)
- [x] Self-contained HTML, light and dark, print stylesheet, CSP (e459304)
- [x] PDF through headless Edge or Chrome, verified on macOS (e459304)
- [x] Coverage findings page: New-PostureCaDocument runs the 15 CA checks on its snapshot with the same thresholds, -Baseline, -Profile and -Exceptions; the cycle writes checks.json next to the snapshot (weeks 3 to 4 checkpoint C)
- [ ] Policy matrix column set configurable from brand.json or profile (spec 5.2 says configurable; today only -MatrixColumn)
- [ ] "Changed by" from the audit log on the CA page (spec 7.2) once Compare exists

### 5.3 Compare-PostureCaSnapshot
- [x] Added, removed, renamed, state changed, modified; field-level before and after with resolved names (935b730)
- [x] Named location, auth strength and auth context changes (935b730)
- [x] Scope drift from group hashes; member-level diff when both snapshots have members (935b730)
- [x] Risk-relevant change rules: the seven from 5.3 plus enabledPolicyRemoved; -BreakGlass list or name heuristic (935b730)
- [ ] Field-level diff covers the resolved model; a Graph property outside the model (new in a later API version) is not diffed (verify whether a raw fallback is wanted)
- [x] Markdown and HTML change report, email-ready, risk-relevant changes first (this checkpoint)
- [x] Non-zero exit code when risk-relevant changes exist: -FailOnRiskRelevantChange throws after writing the report; verified with pwsh -Command (this checkpoint)
- [ ] "Changed by" from the audit log (spec 7.2) needs AuditLog.Read.All and a directory audit pull per changed policy; not in the snapshot today

### 5.4 Scheduling samples
- [x] Shared cycle script deploy/schedules/ca-snapshot-cycle.ps1: snapshot, document, compare with previous, notify, prune; tested with Export mocked (this checkpoint)
- [x] Azure Automation runbook with managed identity, blob-backed runs (download previous, upload new, prune) (this checkpoint)
- [x] deploy/automation: Bicep (account, system identity, custom PowerShell 7.4 runtime environment, RBAC-only storage, variables, schedule, runbook shell, deployer blob role) plus deploy.ps1 (module zip upload, package import through a user-delegation SAS, Gallery dependency, runbook publish, schedule link) and Grant-ManagedIdentityGraphRole.ps1. Deployed to Example-Subscription rg-tenantkeep-dev on 2026-10-13 (this checkpoint)
- [x] Test job on 2026-10-13: PowerShell 7.4.6 runtime, module import, Connect-AzAccount -Identity, Connect-MgGraph -Identity and the blob listing all work; the cycle stops at the scope check as designed until the roles are granted
- [x] First real Automation job on 2026-10-14 after the role grant: Completed; full snapshot and document uploaded to the ca-snapshots container (run 20261014-0332-ca)
- [x] Second job on 2026-10-14 downloaded the previous run from blob, then failed at the scope check on a cached pre-grant identity token (documented in docs/scheduling.md)
- [x] Third job on 2026-10-14 ran the full cycle in Automation: previous run downloaded, new snapshot, compare, ca-changes.md and .html uploaded (run 20261014-0336-ca). Spec 5.4 Automation path confirmed end to end
- [x] After the check engine: module redeployed to the dev account and a job uploaded checks.json with the run (20261014-0423-ca)
- [ ] Dev deployment is unsigned (zip of the staged module); releases must go through Package with the signing cert
- [x] GitHub Action sample with a federated credential (verify the token exchange; azure/login is the alternative)
- [x] macOS launchd sample reusing the admin's token cache (verify cache lifetime under sign-in frequency)
- [x] Teams Workflows webhook card on risk-relevant changes (verify card payload against the Workflows connector)
- [x] Email, opt-in, customer-side: Graph sendMail with Mail.Send scoped by an application access policy, or the customer's SMTP relay; report attached; -EmailAlways for a digest (this checkpoint). SMTP path is built but not exercised end to end (verify)
- [x] docs/scheduling.md

## Weeks 3 to 4: check engine and identity report
- [x] Check catalog schema (checks/README.md) and the catalog test over every shipped file; loader rejects a missing field, bad severity, duplicate id (this checkpoint)
- [x] Expression evaluator for pass rules: own parser, no Invoke-Expression; facts.* and thresholds.* only (this checkpoint)
- [x] Invoke-PostureChecks and Get-PostureCheckCatalog with baseline (name or path), profile.json, exceptions.json (check-level and object-level, expiry), custom check folders, checks.json output; baselines/standard.json (this checkpoint)
- [x] checks/ca.json: the 15 checks from spec 4.3 with narrative, remediation, Learn link, NIST CSF 2 / ISO 27001 / CMMC / SCuBA references
- [x] CA fact provider from a snapshot folder; verified on the sample (13 of 15 fail as designed) and on the Kainor tenant (12 pass, 2 fail, 1 not evaluated) (this checkpoint)
- [ ] (verify) the 14 administrator roles in CA-003 against Microsoft's current recommended list, and the SCuBA ids
- [x] Invoke-PostureCollection with the Entra collector (A.1 sections 1, 2, 4, 5, 6, 7, 10, 11) and the CA snapshot in the same folder; users and PIM fallbacks; collection.json manifest; docs/collection.md (checkpoint E)
- [x] First real collection against the Kainor tenant on 2026-10-14: 32 files, PIM path, 4 active and 2 eligible roles, 2 permanent Global Administrators; the only failure was the hybrid sync step without OnPremDirectorySynchronization.Read.All, now listed as an optional scope. Caught and fixed: isPrivileged is beta-only on role definitions; the Graph wrapper now surfaces Graph's error text
- [x] Intune collector (A.1 section 9 plus the 4.4 additions: enrollment restrictions, endpoint security policy families, MDE connector, cleanup rule, BitLocker key presence) (checkpoint I)
- [x] Devices domain: checks/devices.json (14 checks from spec 4.4) and Get-PostureDevicesFact (checkpoint I)
- [x] First real Intune collection on Kainor on 2026-10-14: 55 files, 0 errors; confirmed: managedDeviceCleanupRules is the readable cleanup endpoint (managedDeviceCleanupSettings is forbidden for delegated reads), the ASR template family is endpointSecurityAttackSurfaceReduction, the MDE connector reports partnerState enabled, a missing APNs certificate is a 404. All four domains: 53 checks, 40 pass, 10 fail, 2 not evaluated, 1 not applicable
- [ ] (verify) remaining: the newer per-platform enrollment restriction shape on tenants that use it; FileVault escrow per Mac from the Intune encryption report
- [ ] Legacy sign-ins (A.1 section 12), optional
- [x] Identity domain: checks/identity.json (15 checks from spec 4.1) and Get-PostureIdentityFact over the A.1 files; ID-006 (PIM settings) and ID-014 (log export) stay not evaluated until their collectors exist (checkpoint F)
- [x] Authentication domain: checks/auth.json (9 checks from spec 4.2) and Get-PostureAuthFact; AU-009 (per-user MFA) not evaluated until collected (checkpoint F)
- [x] All three domains on the Kainor collection: 39 checks, 28 pass, 8 fail, 3 not evaluated with named reasons
- [x] A.1 additions: PIM role management policies (ID-006), legacy per-user MFA state through batched reads (AU-009), Entra devices section 8 (checkpoint H)
- [x] Azure diagnostic settings with the Azure collector (ID-014), and Entra Connect Health for OP-007 (checkpoint R)
- [ ] (verify) SCuBA ids on the identity and auth checks
- [x] New-PostureProfile wizard (spec 10.2): twelve questions, every answer a parameter, -NonInteractive, edit in place, licenses detected from evidence or Graph and confirmed; docs/profile.md (checkpoint D)
- [ ] (verify) service plan names for Entra Suite, Intune Suite and SharePoint Advanced Management in Get-PostureLicenseToken
- [ ] New-PostureProfile wizard
- [x] New-PostureReport G1: report model (weighted score with the method stated, headline numbers, domain scorecards, top risks, four recommendation buckets, admins table, CA matrix, appendix), Markdown output, -Client folder, checks.json beside it; Kainor scores 81 (B) over 36 checks (checkpoint G1)
- [x] New-PostureReport G2: self-contained interactive HTML (templates/report.css, report.js, CSP default-src none), eleven views with the uncollected ones shown as such, checks explorer with filters and search, check detail drawer with the exception snippet and CSV export, executive mode toggle, print view, PDF; verified on the Kainor report (checkpoint G2)
- [x] findings.csv export: Export-PostureFindings writes the Appendix E register from checks.json, risk-ordered, and merges Owner, Status, Effort and Dependency from an earlier register by ID (checkpoint S)
- [x] Trend across runs: New-PostureReport -Previous <checks.json> adds a Trend view with the score and domain deltas, checks that started or stopped failing, and affected counts that moved (checkpoint T)
- [x] Portal deep links on every check (Entra, Intune, Defender, Exchange admin, SharePoint admin, Teams admin, Purview, Azure portal pages; static, not tenant-specific), shown beside the Learn link in the report and the register (checkpoint V)
- [ ] (verify) the portal deep links resolve on current portal builds; Microsoft moves blade paths
- [x] Exchange Online collector (A.2 exo-01 to exo-10 plus attack simulations and the mail DNS records with MTA-STS and TLS-RPT): one Get-only entry point, never connects, skipped with a warning without a session; `-Collector Exchange`, `-SkipMailboxEnumeration` (checkpoint J)
- [x] Email domain: checks/email.json (21 checks from spec 4.10; the inbox-rule check waits for an audit search collector) and Get-PostureEmailFact; MDO delivery checks covered by a third-party gateway from the profile, DNS, forwarding, protocol and audit checks evaluated regardless (checkpoint J)
- [x] First real Exchange collection on Kainor on 2026-10-14: 87 files across all three collectors, 0 errors; email domain 16 pass, 4 fail (no EOP or MDO preset policy, MTA-STS and TLS-RPT unpublished, POP and IMAP on by default per mailbox), 1 not evaluated (attack simulation without the scope). All five domains: 74 checks, 56 pass, 14 fail, 3 not evaluated, 1 not applicable. Caught and fixed: the evidence root is now a full provider path, so a tilde or relative root works from a script
- [ ] Inbox rules forwarding externally (spec 4.10) through an audit search, not Get-InboxRule
- [ ] (verify) SCuBA MS.EXO ids on the email checks; the remaining 144 checks without a SCuBA id
- [x] Framework baselines first pass (spec 10.6): nist-csf-2, iso-27001-2022, nist-800-171, cmmc-2, cisa-scuba, hipaa (through the HHS crosswalk to CSF, verify) and copilot-readiness; baselines select by framework reference or domain so they grow with the catalog; a crosswalk appendix groups results by function, control family or the customer's own control names (checkpoint U)
- [x] Intune policy state for endpoint security (spec 4.11, the Intune half): settings catalog values flattened per assigned policy, template and compliance policy scalars, Windows Hello config, app protection policies, feature update profiles (checkpoint K)
- [x] Endpoint domain: checks/endpoint.json (18 policy-state checks: baselines, BitLocker, firewall, LAPS, Defender AV, tamper protection, network protection, ASR rules and exclusions, SmartScreen, Office macros, Hello and cloud Kerberos trust, update rings, FileVault, macOS hardening, Platform SSO, mobile) and Get-PostureEndpointFact (checkpoint K)
- [x] First live run of the endpoint domain on Kainor on 2026-10-14 (93 files, 0 errors) confirmed the settings catalog ids for BitLocker (XTS child is encryptionmethodwithxtsosdropdown_name, TPM is configuretpmusagedropdown_name _1), firewall, LAPS, Defender AV (schedulescanday 0 is every day, 8 never), tamper protection (_options _0), network protection, all 19 ASR rule names (prevalenceagetrustedlistcriterion has no 'a'), per-rule exclusions, SmartScreen, Office macros (l_blockmacroexecutionfrominternet), passportforwork, macOS Gatekeeper, firewall, escrow and Platform SSO, SIP in compliance, update ring deadlines. Endpoint domain after the corrections: 14 pass, 3 fail (no security baselines, one ASR per-rule exclusion, no mobile app protection or iOS compliance policy), 1 not applicable
- [ ] (verify) usecloudtrustforonpremauth; com.apple.mcx.filevault2_enable _0 meaning On; baseline template display names
- [x] SharePoint app setup script (deploy/setup/New-PostureSharePointApp.ps1): registers the PnP app with read-only delegated permissions, reuses an existing one through Graph, records sharePointClientId in the profile, prints the manual remainder. Connor asked for setup to be as automated as possible (2026-10-14); it stays outside the module because it writes to the tenant (checkpoint L1)
- [x] First live registration on Kainor on 2026-10-14: the app was created on the first run; the profile write then failed on a tilde path, fixed in the script and in the two module cmdlets that resolved paths with GetFullPath; a rerun with -ClientId recorded it
- [x] Admin consent landed on the Kainor app: Connect-PnPOnline to the admin site with AllSites.Read succeeded on 2026-10-14. Connect-MicrosoftTeams with a browser fails on macOS (kernel32.dll); Azure CLI tokens or device authentication work, documented in docs/collection.md
- [x] AllSites.Read is not enough: Get-PnPTenant and Get-PnPTenantSite were denied on Kainor on 2026-10-14. The setup script now requests delegated AllSites.FullControl by default (-ReadOnlyPermission keeps Read) and can add it to an existing registration through Graph
- [x] SharePoint and Teams collectors (A.3 spo-* and teams-* files, plus the group lifecycle policy and ownerless groups in the Entra collector): Get-only entry points, never connect, skipped with a warning without a session; `-Collector SharePoint, Teams`, `-SkipSiteEnumeration` (checkpoint L2)
- [x] Collaboration domain: checks/collaboration.json (14 checks from spec 4.6) and Get-PostureCollaborationFact (checkpoint L2)
- [x] First live SharePoint and Teams collection on Kainor on 2026-10-14 in three processes (Graph with PnP and Teams; Exchange alone; SharePoint again after the permission change): the adminconsent URL fails for the PnP public client (localhost reply address), so the setup script now grants consent through Graph; collaboration domain 1 pass, 12 fail, 1 not evaluated (SAM), with real values behind each (Anyone sharing, open federation, no expiration policy, ownerless sites). All seven domains: 106 checks, 71 pass, 29 fail, 4 not evaluated, 2 not applicable
- [ ] (verify) Get-PnPTenantSite returned an empty Owner for every Kainor site including the root; the collector now reads Owner, OwnerEmail, OwnerLoginName and OwnerName, judges group-connected sites through their group and skips system templates. Confirm on the next SharePoint run that real owners show up
- [x] Tenant guard for machines holding sessions to several tenants: profile.json carries tenantId (New-PostureProfile -TenantId, recorded by -FromGraph) and Invoke-PostureCollection -ProfilePath refuses a Graph session in any other tenant before reading anything. The SharePoint app is named Tenantkeep Posture (SharePoint) so admins can tell whose it is (Connor, 2026-10-15)
- [x] First the first customer run on 2026-10-15 (E5, with their agreement): three processes, 74 then 108 files, 0 collection errors; the SharePoint app registered and consented through Graph on the first pass. Caught and fixed: the CA health flags read .deleted on the guest type object (includeGuestsOrExternalUsers), which Kainor never had, and took the CA domain and the report down; references are now read through Get-PostureValue and a sample policy with that shape, an authentication context and MicrosoftAdminPortals is in the tests. All seven domains: 106 checks, 45 pass, 53 fail, 3 not evaluated, 5 not applicable
- [x] CA-015 without a configured pattern now judges the names themselves (prefix-and-number structure, eight in ten or more counts as a convention) and reports free-text names; a tenant with no naming convention is a finding (Connor, 2026-10-15). EP-018 applies whenever a mobile platform is in scope, whatever the BYOD stance
- [x] Profile discovery (Connor, 2026-10-15): New-PostureProfile -Evidence reads licenses, platforms, identity model, BYOD, external collaboration, Copilot status, tenant id and name from the evidence, prints each with its source, and asks only thresholds, third-party controls, break-glass, frameworks, audience, cadence and Azure; -AskAll re-asks the discovered ones. Copilot implies SAM in the license tokens (verify). The Entra collector reads the verified domains for federation
- [ ] (verify) the platform floor (5 devices or 2%), Cloud Sync versus Connect, and the Copilot-includes-SAM plan name on a live tenant
- [x] Governance domain (spec 4.8): checks/governance.json (11 checks: inactive members, role and guest access reviews, access packages, lifecycle workflows, PIM for Groups, SSO protocol mix, SAML certificate expiry, administrative units, application owners, HR connector) and Get-PostureGovernanceFact; the Entra collector adds the gov-* reads behind their optional scopes and the owner count on service principals (checkpoint M)
- [ ] Governance interview items not measurable yet: deprovisioning SLA, orphan accounts against an HR extract, SCIM provisioning errors per app
- [ ] (verify) access review scope query shapes for role and guest reviews, the PIM for Groups v1.0 path, HR connector names
- [x] Operations domain (spec 4.9 and the scores of 4.12): checks/operations.json (7 checks: SIEM, backup decision, break-glass test, Message Center owner, Secure Score against the all-tenant average, the expiry calendar, Entra Connect Health) and Get-PostureOperationsFact; the questionnaire gains the break-glass test date and the Message Center owner (checkpoint O)
- [ ] Expiry calendar sources still missing: Entra Connect agent and certificate, domain renewals; Entra Connect Health through the Azure collector
- [x] Purview collector (A.2 pv-01 to pv-08 through Connect-IPPSSession, in its own process) and the purview domain: checks/purview.json (8 checks: audit log and retention, labels published, auto-labeling, container labels, DLP by workload, retention, insider risk, compliance administrators) and Get-PosturePurviewFact (checkpoint P)
- [ ] Purview items without a collector: Endpoint DLP device onboarding, DSPM for AI (portal evidence)
- [x] First live Purview collection on the first customer on 2026-10-15 (Connect-IPPSSession in its own process, no errors): 5 labels, 1 policy to all users, 2 enforced DLP policies, 4 retention policies, 3 insider risk policies. Fixed: comma-separated workload strings are now split
- [x] Copilot readiness domain (spec 4.7): checks/copilot.json (18 gates with a `gate` field, five hard) and Get-PostureCopilotFact reading the SharePoint, Purview, Exchange and governance evidence; the SharePoint collector adds restricted search and the content discovery flag (checkpoint Q)
- [x] Copilot readiness page in the report: Blocked while any hard gate is not passed (not evaluated counts as not passed, and says why), readiness percentage over evaluated gates, every gate with its code, the not-evaluated rows listed, the stopgap narrative; headline cell shows Blocked or the percentage (checkpoint Q)
- [ ] Copilot gates without a collector: the oversharing baseline and site access reviews (SAM data access governance reports import), DSPM for AI and Copilot settings (portal evidence), restricted content discovery per site (verify PnP property)
- [x] Azure domain (spec 4.13): checks/azure.json (22 checks: hierarchy, benchmark, Defender plans and CSPM, contacts, activity log export, locks, tags, orphans, owners, standing root rights, guests, service principals, orphaned assignments, custom roles, classic administrators, resource-scope grants, Key Vault, storage, SQL, management plane Conditional Access) and Get-PostureAzureFact; the Azure collector through Resource Graph and Resource Manager GET entry points on a Connect-AzAccount session (checkpoint R)
- [x] First live Azure run on the first customer on 2026-10-15 (Az.Accounts through an Azure CLI token with the classic audience; 16 subscriptions, 14 management groups, 879 resources): confirmed the pricings plan names, the ADHybridHealthService endpoint (one healthy sync service, OP-007 passes) and the Entra diagnostic settings (ID-014 passes); the classicAdministrators resource type is gone (404 InvalidResourceType), now read as none left; security contacts carry notificationsSources in the preview shape, now read. Azure domain: 5 pass, 15 fail, 2 not evaluated; standing root rights, missing contacts and exports, 0.2% tagged, 59 storage accounts off the model. All twelve domains: 179 checks, 74 pass, 92 fail, 12 not evaluated, 1 not applicable
- [ ] Azure items without a collector: PIM for Azure resources eligibility, permissions creep (Defender CSPM), cost anomaly alerts
- [x] Hybrid domain (spec 4.14, v1.1 brought forward): collectors/windows/Get-ADBaseline.ps1, a read-only Windows-only script for the jump box, and Get-PostureHybridFact with checks/hybrid.json (25 checks: sync features, federation, Connect Health; privileged groups, admin hygiene, krbtgt, built-in accounts, machine quota, delegation, roasting, LAPS, functional levels, domain controllers, recycle bin, stale and never-expiring accounts, password policy, trusts, seamless SSO key, AD CS ESC1, cpassword). Not run on a real domain yet (checkpoint W)
- [x] First real run of Get-ADBaseline.ps1 on the the first customer AD box (2026-10-15): 15 files, 21 checks evaluated. Two fixes from it: the LAPS step now reads the schema before asking for the LAPS attributes (an unextended schema failed the whole step), and the GPO step names the RSAT capability to install. Stale and never-expiring users now list the affected accounts (checkpoint X)
- [ ] Rerun Get-ADBaseline.ps1 on the AD box after the LAPS fix (and with the Group Policy RSAT tools) so HY-020 and HY-030 evaluate
- [x] Default folders moved under one parent: ~/tenantkeep/evidence/<stamp> and ~/tenantkeep/clients/<name>/ (profile.json, brand.json, exceptions.json, findings.csv); every example and default updated (checkpoint X)
- [x] Customer guide (docs/guide.md, step by step) and the public catalog page generated by build.ps1 -Task Catalog, for kainor.com (checkpoint W)
- [ ] Website: tabs for LAPSlock, the on-call app and Tenantkeep Posture, the guide and the catalog page published; needs the site repository and its stack
- [x] Licence: Test-PostureLicense (ECDSA P-256 over canonical fields, key table, tenant binding, expiry against the later of clock and collection time), Get-PostureEntitlement (free CA domain, Full tier for the rest, file lookup order), Get-PostureLicense, the gate in the engine and both report cmdlets, the licence line and banner in the report, deploy/licensing/New-PostureLicense.ps1 (PEM or Key Vault signing), docs/licensing.md (checkpoint Y)
- [x] Licence hardening (docs/licensing.md, Hardening): signed integrity.json from build.ps1 -Task Integrity (Package refuses without it), build state (release, development, modified) in every report header and appendix with a banner for modified; licence id, customer and tier in the header, appendix and every findings row; the report model and the findings export re-verify the licence from its file; AllSigned guidance (checkpoint Z)
- [x] Monthly posture cycle in Automation (spec 11 option B, full posture): includePosture in main.bicep (second runbook, monthly schedule, posture-runs and client containers, variables), deploy/schedules/posture-runbook.ps1 (every sign-in as the managed identity, client files, collect, report with trend, register merge, upload, prune, Teams and email), deploy.ps1 -IncludePosture (session modules into the runtime environment, client folder upload), Grant-ManagedIdentityGraphRole.ps1 -IncludePosture (every collector role, Exchange.ManageAsApp, SharePoint, Teams, Global Reader). Not deployed yet (checkpoint AA)
- [x] Posture cycle runs end to end in Kainor's rg-tenantkeep-dev (2026-10-15, seven jobs to get there): deployed by Connor, roles granted through the CLI; one process with a fixed order (Graph before PnP, Exchange warmed up before anything loads OData), blob storage over REST instead of Az.Storage, Az.ResourceGraph from the Az rollup only, Purview not collected (no managed identity sign-in), the signed integrity manifest reads as a release in the sandbox; last run 226 files, trend against the previous run, two licence-related warnings only (checkpoint AB)
- [ ] the first customer posture deployment with their agreement (given 2026-10-15); verify Sites.FullControl.All as the least SharePoint app permission; a certificate app for Purview in Automation is a later decision
- [ ] errors.txt is append-only across processes into one folder, so a step that failed in an earlier process and succeeded later still counts in the manifest; decide whether a later success should retire the line
- [ ] Oversharing views from SharePoint Advanced Management reports: sites shared with Everyone except external users, active anonymous links, inactive sites (spec 4.6, SAM)
- [ ] (verify) Teams app permission policy shape on tenants moved to app centric management; SCuBA MS.SHAREPOINT and MS.TEAMS ids on the collaboration checks
- [x] Defender effective state through Graph (checkpoint N): advanced hunting for devices, antivirus mode, secure configuration assessment and vulnerabilities, plus incidents and Secure Score with its control profiles; seven endpoint checks (EP-019 to EP-025) compare what devices do with what policy says. No Defender API app registration needed: ThreatHunting.Read.All on the Graph session
- [x] First live governance and Defender run on the first customer on 2026-10-15 (Graph only, one sign-in, into the existing folder): 50 files, one error. Confirmed: DeviceTvmInfoGathering AvMode 0 active and 1 passive (empty on 17 devices), the secure configuration subcategory Attack Surface Reduction with 18 rules and the core protection names per platform, the AadDeviceId join (fleet onboarding 91.6%), 165 configurations, Secure Score with 462 control profiles. Fixed: the PIM for Groups endpoint needs a groupId filter, so it is read per role-assignable group. Results: governance 6 pass, 3 fail, 2 not evaluated; Defender half 1 pass, 6 fail. All eight domains: 124 checks, 56 pass, 64 fail, 3 not evaluated, 1 not applicable
- [ ] (verify) whether MDE P1 answers the DeviceInfo table; the AvMode value for EDR block mode
- [ ] Defender settings without a read API in Graph: EDR in block mode, automated investigation level, device discovery mode (spec 4.11)
- [ ] Effective-state device checks waiting on reports: BitLocker and FileVault encryption report, Credential Guard and HVCI, update compliance, local admin population, recovery key access audit
- [x] Coverage findings page in the CA document fed from the engine (checkpoint C)

## Later weeks
See spec section 9 for weeks 5 to 12 and v1.1. Not broken down until weeks 3 to 4 are underway.

## Open decisions and verifications
- Entitlement: decided 2026-10-15, signed offline licence file (docs/licensing.md). The kainor-2026-10 key is in a Key Vault in the Kainor tenant (rg-tenantkeep-dev, RBAC, soft delete 90 days; Key Vault signing verified end to end 2026-10-15). Purge protection enabled 2026-10-15; the local private key copy is deleted. Issuing automation is live (repo kainorllc/tenantkeep-licensing, private: Azure Function in rg-tenantkeep-dev, Stripe webhook, eight payment links, licensing@kainor.com shared mailbox with Mail.Send limited by an application access policy; verified 2026-10-15). Open: how the licence reaches the Automation runbook for the CA tier (an Automation variable feeding TENANTKEEP_LICENSE, verify); the scheduled cycle script is not yet gated on the ca tier.
- CIS: removed entirely on 2026-10-15. Benchmark content is licensed through CIS SecureSuite and Kainor is not joining; the cis-m365 framework key, the planned cis-m365 and cis-azure baselines and the spec row are gone. SCuBA, NIST and ISO carry the mappings.
- Kainor-hosted email relay (Connor, 2026-10-13): not built. It would be the first data path out of the customer's environment besides the license check and contradicts CLAUDE.md and spec 11. If it ships, it carries a count and a link only, is opt-in, and the privacy statement changes. Decide before the licensed tier (weeks 11 to 12).
- Gallery packaging of checks/, baselines/ and templates/ as sibling folders inside the module (verify)
- PowerShell Gallery terms for non-open-source modules (verify, spec 6)
- Automation module contentLink flow in Bicep (verify, spec 6)
